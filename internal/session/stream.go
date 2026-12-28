package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
	"time"

	"rift/internal/protocol"
)

const (
	defaultMaxWindowFrames = 128
	defaultInitialWindow   = 64
	delayedAckThreshold    = 15 * time.Millisecond
	fastRetransmitSacks    = 3
	maxFrameRetries        = 15
	maxStreamRetransmitAge = 30 * time.Second
	streamLingerDuration   = 2 * time.Second
	zeroWinProbeInterval   = 300 * time.Millisecond
)

var (
	ErrStreamClosed  = errors.New("rift: stream closed")
	ErrStreamReset   = errors.New("rift: stream reset by peer")
	ErrStreamTimeout = errors.New("rift: stream timed out")
	ErrDeadline      = osTimeoutError{}
)

type osTimeoutError struct{}

func (osTimeoutError) Error() string   { return "rift: i/o timeout" }
func (osTimeoutError) Timeout() bool   { return true }
func (osTimeoutError) Temporary() bool { return true }

// OpenError represents a remote connection error returned in an OPEN_ERR frame.
type OpenError struct {
	Code   uint8
	Reason string
}

func (e *OpenError) Error() string {
	return fmt.Sprintf("rift: remote dial failed (code=%d): %s", e.Code, e.Reason)
}

type txFrame struct {
	seq           uint32
	pktType       protocol.PacketType
	body          []byte // body WITHOUT the 4-byte StreamSeq prefix
	firstSent     time.Time
	lastSent      time.Time
	retries       int
	retransmitted bool
	sacked        bool
}

type rxFrame struct {
	pktType protocol.PacketType
	body    []byte
}

type openOutcome struct {
	boundAddr protocol.TargetAddr
	err       error
}

type outPacket struct {
	pktType protocol.PacketType
	flags   uint8
	ackNum  uint32
	window  uint16
	payload []byte
}

// Stream is a reliable, ordered, flow-controlled, multiplexed full-duplex stream
// running inside an encrypted RIFT Layer-3 session.
type Stream struct {
	id           uint16
	sess         *Session
	chunkSize    int
	maxWindow    int
	maxRecvBytes int

	mu        sync.Mutex
	readCond  *sync.Cond
	writeCond *sync.Cond

	// Send side
	sendNext         uint32
	inflight         map[uint32]*txFrame
	remoteWindow     uint16
	localFIN         bool
	localFINSeq      uint32
	localFINAcked    bool
	openErrOnly      bool // server sent OPEN_ERR at seq 0; close once ACKed
	writersWaiting   int
	lastZeroWinProbe time.Time

	// Receive side
	recvNext          uint32
	ooo               map[uint32]rxFrame
	oooBytes          int
	readyBuf          []byte
	readyOff          int
	remoteFIN         bool
	remoteFINSeq      uint32
	openResultCh      chan openOutcome
	openDelivered     bool
	inOrderSinceAck   int
	ackPending        bool
	ackPendingSince   time.Time
	lastAdvertisedWin uint16

	// Lifecycle & deadlines
	closed        bool
	readClosed    bool
	resetErr      error
	lingerUntil   time.Time
	readDeadline  time.Time
	writeDeadline time.Time
	readTimer     *time.Timer
	writeTimer    *time.Timer
}

func newStream(sess *Session, id uint16, initialRecvNext uint32) *Stream {
	chunk := sess.chunkSize
	if chunk <= 0 {
		chunk = protocol.MaxChunkSize(protocol.DefaultMTU)
	}
	st := &Stream{
		id:                id,
		sess:              sess,
		chunkSize:         chunk,
		maxWindow:         defaultMaxWindowFrames,
		maxRecvBytes:      defaultMaxWindowFrames * chunk,
		inflight:          make(map[uint32]*txFrame),
		remoteWindow:      defaultInitialWindow,
		recvNext:          initialRecvNext,
		ooo:               make(map[uint32]rxFrame),
		openResultCh:      make(chan openOutcome, 1),
		lastAdvertisedWin: defaultMaxWindowFrames,
	}
	st.readCond = sync.NewCond(&st.mu)
	st.writeCond = sync.NewCond(&st.mu)
	return st
}

func (s *Stream) ID() uint16 { return s.id }

func (s *Stream) LocalAddr() net.Addr  { return &net.IPAddr{IP: s.sess.localIP} }
func (s *Stream) RemoteAddr() net.Addr { return &net.IPAddr{IP: s.sess.peerIP} }

func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	_ = s.SetWriteDeadline(t)
	return nil
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readDeadline = t
	if s.readTimer != nil {
		s.readTimer.Stop()
		s.readTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			s.readCond.Broadcast()
		} else {
			s.readTimer = time.AfterFunc(d, func() {
				s.mu.Lock()
				s.readCond.Broadcast()
				s.mu.Unlock()
			})
		}
	}
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeDeadline = t
	if s.writeTimer != nil {
		s.writeTimer.Stop()
		s.writeTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			s.writeCond.Broadcast()
		} else {
			s.writeTimer = time.AfterFunc(d, func() {
				s.mu.Lock()
				s.writeCond.Broadcast()
				s.mu.Unlock()
			})
		}
	}
	return nil
}

// readyLenLocked returns the number of unread in-order bytes currently buffered.
func (s *Stream) readyLenLocked() int {
	return len(s.readyBuf) - s.readyOff
}

// availWindowLocked computes how many additional frames beyond recvNext we can buffer.
func (s *Stream) availWindowLocked() uint16 {
	readyBytes := s.readyLenLocked()
	readyFrames := (readyBytes + s.chunkSize - 1) / s.chunkSize
	used := readyFrames + len(s.ooo)
	if used >= s.maxWindow {
		return 0
	}
	return uint16(s.maxWindow - used)
}

func (s *Stream) buildSACKMaskLocked() uint64 {
	var mask uint64
	for seq := range s.ooo {
		if protocol.SeqGT(seq, s.recvNext) {
			delta := uint32(seq - s.recvNext)
			if delta >= 1 && delta <= 64 {
				mask |= uint64(1) << (delta - 1)
			}
		}
	}
	return mask
}

func (s *Stream) makeAckLocked(needAck bool) outPacket {
	win := s.availWindowLocked()
	s.lastAdvertisedWin = win
	s.ackPending = false
	s.inOrderSinceAck = 0
	var flags uint8
	if needAck {
		flags |= protocol.FlagNeedAck
	}
	return outPacket{
		pktType: protocol.TypeAck,
		flags:   flags,
		ackNum:  s.recvNext,
		window:  win,
		payload: protocol.EncodeAckPayload(protocol.AckPayload{SACKMask: s.buildSACKMaskLocked()}),
	}
}

func (s *Stream) makeSequencedPacketLocked(f *txFrame, retransmit bool, needAck bool) outPacket {
	win := s.availWindowLocked()
	s.lastAdvertisedWin = win
	s.ackPending = false
	s.inOrderSinceAck = 0

	flags := protocol.FlagPiggyAck
	if retransmit {
		flags |= protocol.FlagRetransmit
	}
	if needAck {
		flags |= protocol.FlagNeedAck
	}
	return outPacket{
		pktType: f.pktType,
		flags:   flags,
		ackNum:  s.recvNext,
		window:  win,
		payload: protocol.EncodeSequencedPayload(f.seq, f.body),
	}
}

func (s *Stream) sendOutPackets(pkts []outPacket) {
	for _, p := range pkts {
		_ = s.sess.sendEncrypted(p.pktType, p.flags, s.id, p.ackNum, p.window, p.payload)
	}
}

func (s *Stream) sendBaseLocked() uint32 {
	if len(s.inflight) == 0 {
		return s.sendNext
	}
	first := true
	var minSeq uint32
	for seq := range s.inflight {
		if first || protocol.SeqLT(seq, minSeq) {
			minSeq = seq
			first = false
		}
	}
	return minSeq
}

func (s *Stream) canSendLocked() bool {
	win := int(s.remoteWindow)
	if win > s.maxWindow {
		win = s.maxWindow
	}
	if win <= 0 {
		return false
	}
	base := s.sendBaseLocked()
	span := int(uint32(s.sendNext - base))
	return span < win
}

// sendControlFrame queues a reliable control frame (OPEN, OPEN_OK, OPEN_ERR) at the current sendNext.
func (s *Stream) sendControlFrame(pktType protocol.PacketType, body []byte, openErrOnly bool) error {
	s.mu.Lock()
	if s.closed || s.resetErr != nil {
		err := s.writeErrLocked()
		s.mu.Unlock()
		return err
	}
	now := time.Now()
	seq := s.sendNext
	s.sendNext++
	f := &txFrame{
		seq:       seq,
		pktType:   pktType,
		body:      append([]byte(nil), body...),
		firstSent: now,
		lastSent:  now,
	}
	s.inflight[seq] = f
	if openErrOnly {
		s.openErrOnly = true
		s.localFIN = true
		s.localFINSeq = seq
	}
	pkt := s.makeSequencedPacketLocked(f, false, true)
	s.mu.Unlock()

	return s.sess.sendEncrypted(pkt.pktType, pkt.flags, s.id, pkt.ackNum, pkt.window, pkt.payload)
}

// SendOpenOK sends a reliable OPEN_OK confirmation for StreamSeq 0 on the server side.
func (s *Stream) SendOpenOK(bound protocol.TargetAddr) error {
	body, err := protocol.EncodeOpenBody(bound)
	if err != nil {
		return err
	}
	return s.sendControlFrame(protocol.TypeOpenOK, body, false)
}

// SendOpenErr sends a reliable OPEN_ERR refusal for StreamSeq 0 on the server side.
func (s *Stream) SendOpenErr(code uint8, reason string) error {
	return s.sendControlFrame(protocol.TypeOpenErr, protocol.EncodeOpenErrBody(code, reason), true)
}

// sendInitialAck sends an immediate ACK (used by server immediately after accepting OPEN).
func (s *Stream) sendInitialAck() {
	s.mu.Lock()
	pkt := s.makeAckLocked(false)
	s.mu.Unlock()
	s.sendOutPackets([]outPacket{pkt})
}

// waitOpen blocks until the server responds with OPEN_OK or OPEN_ERR (or ctx/stream cancels).
func (s *Stream) waitOpen(ctx context.Context) (protocol.TargetAddr, error) {
	select {
	case res := <-s.openResultCh:
		return res.boundAddr, res.err
	case <-ctx.Done():
		_ = s.Reset(ctx.Err())
		return protocol.TargetAddr{}, ctx.Err()
	case <-s.sess.done:
		return protocol.TargetAddr{}, ErrStreamClosed
	}
}

func (s *Stream) writeErrLocked() error {
	if s.resetErr != nil {
		return s.resetErr
	}
	return ErrStreamClosed
}

// Write reliably transmits p over the RIFT stream, chunking to MTU and obeying flow control.
func (s *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	written := 0
	for written < len(p) {
		end := written + s.chunkSize
		if end > len(p) {
			end = len(p)
		}
		chunk := p[written:end]
		isTail := end == len(p)

		s.mu.Lock()
		for !s.closed && s.resetErr == nil && !s.localFIN && !s.canSendLocked() {
			if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
				s.mu.Unlock()
				return written, ErrDeadline
			}
			s.writersWaiting++
			s.writeCond.Wait()
			s.writersWaiting--
		}
		if s.closed || s.resetErr != nil || s.localFIN {
			err := s.writeErrLocked()
			s.mu.Unlock()
			return written, err
		}

		now := time.Now()
		seq := s.sendNext
		s.sendNext++
		f := &txFrame{
			seq:       seq,
			pktType:   protocol.TypeData,
			body:      append([]byte(nil), chunk...),
			firstSent: now,
			lastSent:  now,
		}
		s.inflight[seq] = f
		pkt := s.makeSequencedPacketLocked(f, false, isTail)
		s.mu.Unlock()

		if err := s.sess.sendEncrypted(pkt.pktType, pkt.flags, s.id, pkt.ackNum, pkt.window, pkt.payload); err != nil {
			if errors.Is(err, ErrSessionClosed) || errors.Is(err, protocol.ErrPacketNumberExhausted) {
				s.forceCloseLocal(err)
				return written, err
			}
			// Transient raw-socket error (e.g. ENOBUFS): frame is already tracked in inflight
			// and will be retransmitted cleanly by ARQ, just like an on-wire drop.
		}
		written = end
	}
	return written, nil
}

// Read returns ordered application bytes from the stream, sending window updates when drained.
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	s.mu.Lock()
	for s.readyLenLocked() == 0 {
		if s.resetErr != nil {
			err := s.resetErr
			s.mu.Unlock()
			return 0, err
		}
		if s.remoteFIN || s.closed {
			s.mu.Unlock()
			return 0, io.EOF
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			s.mu.Unlock()
			return 0, ErrDeadline
		}
		s.readCond.Wait()
	}

	n := copy(p, s.readyBuf[s.readyOff:])
	s.readyOff += n
	if s.readyOff == len(s.readyBuf) {
		s.readyBuf = s.readyBuf[:0]
		s.readyOff = 0
	} else if s.readyOff > 65536 && s.readyOff*2 >= len(s.readyBuf) {
		rem := copy(s.readyBuf, s.readyBuf[s.readyOff:])
		s.readyBuf = s.readyBuf[:rem]
		s.readyOff = 0
	}

	// Send an immediate window update ACK if receive window reopened from zero or grew noticeably.
	var ackPkt *outPacket
	if !s.remoteFIN && !s.closed {
		newWin := s.availWindowLocked()
		if (s.lastAdvertisedWin == 0 && newWin > 0) || int(newWin)-int(s.lastAdvertisedWin) >= s.maxWindow/4 {
			pkt := s.makeAckLocked(false)
			ackPkt = &pkt
		}
	}
	s.mu.Unlock()

	if ackPkt != nil {
		s.sendOutPackets([]outPacket{*ackPkt})
	}
	return n, nil
}

// CloseWrite performs a graceful half-close by enqueueing a reliable FIN frame.
func (s *Stream) CloseWrite() error {
	s.mu.Lock()
	if s.localFIN || s.closed || s.resetErr != nil {
		s.mu.Unlock()
		return nil
	}
	now := time.Now()
	seq := s.sendNext
	s.sendNext++
	s.localFIN = true
	s.localFINSeq = seq
	f := &txFrame{
		seq:       seq,
		pktType:   protocol.TypeFin,
		firstSent: now,
		lastSent:  now,
	}
	s.inflight[seq] = f
	pkt := s.makeSequencedPacketLocked(f, false, true)
	s.writeCond.Broadcast()
	s.mu.Unlock()

	return s.sess.sendEncrypted(pkt.pktType, pkt.flags, s.id, pkt.ackNum, pkt.window, pkt.payload)
}

// Close closes the stream. If remote has already sent FIN, completes graceful close;
// otherwise sends FIN (if not sent), marks local reader closed, clears unread buffers,
// and resets the stream if the remote continues sending unread data.
func (s *Stream) Close() error {
	s.mu.Lock()
	alreadyDone := s.closed || s.resetErr != nil
	remoteDone := s.remoteFIN
	localDone := s.localFIN
	s.mu.Unlock()

	if alreadyDone {
		return nil
	}
	if !localDone {
		_ = s.CloseWrite()
	}
	if !remoteDone {
		var sendRST bool
		s.mu.Lock()
		if !s.remoteFIN && s.resetErr == nil {
			s.readClosed = true
			s.closed = true
			s.readyBuf = nil
			s.readyOff = 0
			s.ooo = make(map[uint32]rxFrame)
			s.oooBytes = 0
			if s.lingerUntil.IsZero() {
				s.lingerUntil = time.Now().Add(streamLingerDuration)
			}
			// If our local FIN wasn't even ACKed yet and we are tearing down early while
			// remote hasn't finished, send RST so the remote side stops sending unread data.
			sendRST = !s.localFINAcked
			s.readCond.Broadcast()
			s.writeCond.Broadcast()
		}
		s.mu.Unlock()
		if sendRST {
			_ = s.sess.sendEncrypted(protocol.TypeRst, 0, s.id, 0, 0, nil)
		}
	}
	return nil
}

// Reset immediately aborts the stream and sends an encrypted RST packet to the peer.
func (s *Stream) Reset(cause error) error {
	if cause == nil {
		cause = ErrStreamReset
	}
	s.mu.Lock()
	wasReset := s.resetErr != nil
	if !wasReset {
		s.resetErr = cause
		s.closed = true
		s.inflight = make(map[uint32]*txFrame)
		s.ooo = make(map[uint32]rxFrame)
		s.oooBytes = 0
		s.readyBuf = nil
		s.readyOff = 0
		s.lingerUntil = time.Now().Add(streamLingerDuration)
		s.deliverOpenOutcomeLocked(openOutcome{err: cause})
		s.readCond.Broadcast()
		s.writeCond.Broadcast()
	}
	s.mu.Unlock()

	if !wasReset {
		_ = s.sess.sendEncrypted(protocol.TypeRst, 0, s.id, 0, 0, nil)
	}
	return nil
}

// forceCloseLocal shuts down the stream locally when the parent session terminates.
func (s *Stream) forceCloseLocal(cause error) {
	s.mu.Lock()
	if s.resetErr == nil {
		s.resetErr = cause
	}
	s.closed = true
	s.inflight = make(map[uint32]*txFrame)
	s.deliverOpenOutcomeLocked(openOutcome{err: cause})
	if s.readTimer != nil {
		s.readTimer.Stop()
	}
	if s.writeTimer != nil {
		s.writeTimer.Stop()
	}
	s.readCond.Broadcast()
	s.writeCond.Broadcast()
	s.mu.Unlock()
}

func (s *Stream) deliverOpenOutcomeLocked(res openOutcome) {
	if s.openDelivered {
		return
	}
	s.openDelivered = true
	select {
	case s.openResultCh <- res:
	default:
	}
}

func (s *Stream) checkCompleteLocked(now time.Time) {
	if s.openErrOnly && s.localFINAcked {
		s.closed = true
		if s.lingerUntil.IsZero() {
			s.lingerUntil = now.Add(streamLingerDuration)
		}
		s.readCond.Broadcast()
		s.writeCond.Broadcast()
		return
	}
	if s.localFINAcked && s.remoteFIN {
		s.closed = true
		if s.lingerUntil.IsZero() {
			s.lingerUntil = now.Add(streamLingerDuration)
		}
		s.readCond.Broadcast()
		s.writeCond.Broadcast()
	}
}

// handlePacket processes an authenticated incoming packet targeting this Stream.
func (s *Stream) handlePacket(hdr protocol.Header, plaintext []byte) {
	now := time.Now()
	var toSend []outPacket

	s.mu.Lock()

	switch hdr.Type {
	case protocol.TypeRst:
		if s.resetErr == nil {
			s.resetErr = ErrStreamReset
		}
		s.closed = true
		s.inflight = make(map[uint32]*txFrame)
		s.ooo = make(map[uint32]rxFrame)
		s.lingerUntil = now.Add(streamLingerDuration)
		s.deliverOpenOutcomeLocked(openOutcome{err: ErrStreamReset})
		s.readCond.Broadcast()
		s.writeCond.Broadcast()
		s.mu.Unlock()
		return

	case protocol.TypeAck:
		ackPayload, err := protocol.DecodeAckPayload(plaintext)
		if err != nil {
			s.mu.Unlock()
			return
		}
		toSend = append(toSend, s.processAckLocked(hdr.AckNumber, hdr.Window, ackPayload.SACKMask, true, now)...)
		if (hdr.Flags & protocol.FlagNeedAck) != 0 {
			toSend = append(toSend, s.makeAckLocked(false))
		}
		s.checkCompleteLocked(now)
		s.mu.Unlock()
		s.sendOutPackets(toSend)
		return

	case protocol.TypeOpen, protocol.TypeOpenOK, protocol.TypeOpenErr, protocol.TypeData, protocol.TypeFin:
		if (hdr.Flags & protocol.FlagPiggyAck) != 0 {
			toSend = append(toSend, s.processAckLocked(hdr.AckNumber, hdr.Window, 0, false, now)...)
		}

		seq, body, err := protocol.DecodeSequencedPayload(plaintext)
		if err != nil {
			s.mu.Unlock()
			s.sendOutPackets(toSend)
			return
		}

		// Strict frame-type validation by stream role and sequence number.
		if !s.isValidIncomingFrameLocked(hdr.Type, seq) {
			s.mu.Unlock()
			s.sendOutPackets(toSend)
			return
		}

		// If local reader already closed abruptly while peer keeps sending DATA, reply with RST.
		if s.readClosed && hdr.Type == protocol.TypeData {
			s.mu.Unlock()
			s.sendOutPackets(toSend)
			_ = s.sess.sendEncrypted(protocol.TypeRst, 0, s.id, 0, 0, nil)
			return
		}

		needImmediateAck := (hdr.Flags&protocol.FlagNeedAck) != 0 ||
			hdr.Type == protocol.TypeOpen ||
			hdr.Type == protocol.TypeOpenOK ||
			hdr.Type == protocol.TypeOpenErr ||
			hdr.Type == protocol.TypeFin

		if protocol.SeqLT(seq, s.recvNext) {
			// Duplicate of an already-received frame: always ACK so peer stops retransmitting.
			needImmediateAck = true
		} else if seq == s.recvNext {
			// Enforce hard memory cap on DATA frames to prevent unbounded receive-buffer growth.
			if hdr.Type == protocol.TypeData && s.readyLenLocked()+len(body) > s.maxRecvBytes*2 {
				// Drop without advancing recvNext; advertise current (zero) window so peer backs off.
				toSend = append(toSend, s.makeAckLocked(false))
				s.mu.Unlock()
				s.sendOutPackets(toSend)
				return
			}
			// Expected in-order frame!
			s.deliverFrameLocked(hdr.Type, seq, body)
			s.recvNext++
			s.inOrderSinceAck++

			// Drain contiguous out-of-order buffered frames.
			for {
				next, ok := s.ooo[s.recvNext]
				if !ok {
					break
				}
				delete(s.ooo, s.recvNext)
				s.oooBytes -= len(next.body)
				s.deliverFrameLocked(next.pktType, s.recvNext, next.body)
				s.recvNext++
				s.inOrderSinceAck++
			}
			if s.inOrderSinceAck >= 2 {
				needImmediateAck = true
			}
		} else {
			// Out-of-order future frame: buffer only if within window AND memory cap.
			dist := int(uint32(seq - s.recvNext))
			if dist > 0 && dist <= s.maxWindow && s.readyLenLocked()+s.oooBytes+len(body) <= s.maxRecvBytes*2 {
				if _, exists := s.ooo[seq]; !exists {
					s.ooo[seq] = rxFrame{
						pktType: hdr.Type,
						body:    append([]byte(nil), body...),
					}
					s.oooBytes += len(body)
				}
			}
			// Immediately send SACK on out-of-order arrival to trigger fast retransmit quickly.
			needImmediateAck = true
		}

		if needImmediateAck {
			toSend = append(toSend, s.makeAckLocked(false))
		} else if !s.ackPending {
			s.ackPending = true
			s.ackPendingSince = now
		}

		s.checkCompleteLocked(now)
		s.mu.Unlock()
		s.sendOutPackets(toSend)
		return
	}

	s.mu.Unlock()
}

func (s *Stream) isValidIncomingFrameLocked(pktType protocol.PacketType, seq uint32) bool {
	if s.remoteFIN && protocol.SeqGT(seq, s.remoteFINSeq) {
		return false
	}
	if seq == 0 {
		if s.sess.isServer {
			return pktType == protocol.TypeOpen
		}
		return pktType == protocol.TypeOpenOK || pktType == protocol.TypeOpenErr
	}
	return pktType == protocol.TypeData || pktType == protocol.TypeFin
}

func (s *Stream) deliverFrameLocked(pktType protocol.PacketType, seq uint32, body []byte) {
	switch pktType {
	case protocol.TypeOpenOK:
		addr, err := protocol.DecodeOpenBody(body)
		s.deliverOpenOutcomeLocked(openOutcome{boundAddr: addr, err: err})
	case protocol.TypeOpenErr:
		code, reason, err := protocol.DecodeOpenErrBody(body)
		if err != nil {
			s.deliverOpenOutcomeLocked(openOutcome{err: err})
		} else {
			s.deliverOpenOutcomeLocked(openOutcome{err: &OpenError{Code: code, Reason: reason}})
		}
		s.remoteFIN = true
		s.remoteFINSeq = seq
		s.readCond.Broadcast()
	case protocol.TypeData:
		if len(body) > 0 && !s.readClosed {
			s.readyBuf = append(s.readyBuf, body...)
			s.readCond.Broadcast()
		}
	case protocol.TypeFin:
		s.remoteFIN = true
		s.remoteFINSeq = seq
		s.readCond.Broadcast()
	}
}

func (s *Stream) processAckLocked(ackNum uint32, remoteWin uint16, sackMask uint64, hasSACK bool, now time.Time) []outPacket {
	// Reject impossible future ack numbers beyond sendNext.
	if protocol.SeqGT(ackNum, s.sendNext) {
		return nil
	}
	prevWin := s.remoteWindow
	s.remoteWindow = remoteWin

	freed := false
	for seq, f := range s.inflight {
		if protocol.SeqLT(seq, ackNum) {
			// Cumulatively acknowledged!
			if !f.retransmitted && !f.sacked {
				s.sess.rtt.Observe(now.Sub(f.firstSent))
			}
			delete(s.inflight, seq)
			freed = true
			if s.localFIN && seq == s.localFINSeq {
				s.localFINAcked = true
			}
			continue
		}
		if hasSACK && protocol.SeqGT(seq, ackNum) {
			delta := uint32(seq - ackNum)
			if delta >= 1 && delta <= 64 && (sackMask&(uint64(1)<<(delta-1))) != 0 {
				if !f.sacked {
					if !f.retransmitted {
						s.sess.rtt.Observe(now.Sub(f.firstSent))
					}
					f.sacked = true
				}
			}
		}
	}

	if freed || (prevWin == 0 && remoteWin > 0) {
		s.writeCond.Broadcast()
	}

	// Fast Retransmit check when SACK information is present.
	var fastRetx []outPacket
	if hasSACK && len(s.inflight) > 1 {
		// Sort inflight sequence numbers to count higher SACKed frames cleanly.
		seqs := make([]uint32, 0, len(s.inflight))
		for seq := range s.inflight {
			seqs = append(seqs, seq)
		}
		sort.Slice(seqs, func(i, j int) bool { return protocol.SeqLT(seqs[i], seqs[j]) })

		srtt := s.sess.rtt.SRTT()
		minGap := srtt / 2
		if minGap < 20*time.Millisecond {
			minGap = 20 * time.Millisecond
		}

		sackedAbove := 0
		for i := len(seqs) - 1; i >= 0; i-- {
			f := s.inflight[seqs[i]]
			if f.sacked {
				sackedAbove++
			} else if sackedAbove >= fastRetransmitSacks && now.Sub(f.lastSent) >= minGap {
				f.lastSent = now
				f.retransmitted = true
				s.sess.Retransmits.Add(1)
				fastRetx = append(fastRetx, s.makeSequencedPacketLocked(f, true, true))
			}
		}
	}
	return fastRetx
}

// tick performs periodic retransmission, delayed-ACK flushing, zero-window probing, and linger reaping.
// Returns true if the stream is completely finished and should be removed from the session.
func (s *Stream) tick(now time.Time) bool {
	var toSend []outPacket
	var timedOut bool

	s.mu.Lock()

	if !s.lingerUntil.IsZero() && now.After(s.lingerUntil) {
		s.mu.Unlock()
		return true
	}

	// Delayed ACK flush.
	if s.ackPending && now.Sub(s.ackPendingSince) >= delayedAckThreshold {
		toSend = append(toSend, s.makeAckLocked(false))
	}

	// RTO retransmissions.
	if len(s.inflight) > 0 && s.resetErr == nil {
		baseRTO := s.sess.rtt.RTO()
		// Collect due frames in sequence order so earliest missing frame goes first.
		var due []*txFrame
		for _, f := range s.inflight {
			if f.sacked {
				continue
			}
			shift := f.retries
			if shift > 5 {
				shift = 5
			}
			rto := baseRTO << shift
			if rto > maxRTO {
				rto = maxRTO
			}
			if now.Sub(f.lastSent) >= rto {
				if f.retries >= maxFrameRetries || now.Sub(f.firstSent) >= maxStreamRetransmitAge {
					timedOut = true
					break
				}
				due = append(due, f)
			}
		}
		if timedOut {
			s.resetErr = ErrStreamTimeout
			s.closed = true
			s.inflight = make(map[uint32]*txFrame)
			s.lingerUntil = now.Add(streamLingerDuration)
			s.deliverOpenOutcomeLocked(openOutcome{err: ErrStreamTimeout})
			s.readCond.Broadcast()
			s.writeCond.Broadcast()
		} else if len(due) > 0 {
			sort.Slice(due, func(i, j int) bool { return protocol.SeqLT(due[i].seq, due[j].seq) })
			// Cap burst per tick to avoid flooding on congestion.
			limit := len(due)
			if limit > 8 {
				limit = 8
			}
			for i := 0; i < limit; i++ {
				f := due[i]
				f.retries++
				f.lastSent = now
				f.retransmitted = true
				s.sess.Retransmits.Add(1)
				toSend = append(toSend, s.makeSequencedPacketLocked(f, true, true))
			}
		}
	}

	// Zero-window persist probe to guarantee recovery if a window-update ACK was dropped.
	if !timedOut && !s.closed && s.resetErr == nil && s.remoteWindow == 0 && len(s.inflight) == 0 && s.writersWaiting > 0 {
		if now.Sub(s.lastZeroWinProbe) >= zeroWinProbeInterval {
			s.lastZeroWinProbe = now
			toSend = append(toSend, s.makeAckLocked(true))
		}
	}

	s.mu.Unlock()

	if timedOut {
		_ = s.sess.sendEncrypted(protocol.TypeRst, 0, s.id, 0, 0, nil)
		return false
	}
	s.sendOutPackets(toSend)
	return false
}
