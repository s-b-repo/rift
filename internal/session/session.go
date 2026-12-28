package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"rift/internal/protocol"
	"rift/internal/transport"
)

const (
	sessionTickInterval     = 20 * time.Millisecond
	defaultMaxStreamsPerSes = 256
)

var (
	ErrSessionClosed = errors.New("rift: session closed")
)

// OnOpenStreamFunc is invoked on the server when a client opens a new proxied TCP stream.
type OnOpenStreamFunc func(sess *Session, stream *Stream, target protocol.TargetAddr)

// Session manages an authenticated, encrypted Layer-3 RIFT session multiplexing
// up to 65,535 reliable streams over raw IP packets.
type Session struct {
	id         uint16
	isServer   bool
	localIP    net.IP
	peerIP     net.IP
	tx         transport.PacketTransport
	cs         *protocol.CipherSuite
	chunkSize  int
	maxStreams int
	rtt        *RTTEstimator
	onOpen     OnOpenStreamFunc

	txPktNum atomic.Uint32
	pulseSeq atomic.Uint32

	// Telemetry counters
	TxPackets   atomic.Uint64
	RxPackets   atomic.Uint64
	TxBytes     atomic.Uint64
	RxBytes     atomic.Uint64
	Retransmits atomic.Uint64

	mu           sync.Mutex
	streams      map[uint16]*Stream
	nextStreamID uint16
	lastRx       time.Time
	closed       bool
	pulseWaiters map[uint32]chan time.Duration

	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func NewSession(
	id uint16,
	isServer bool,
	peerIP net.IP,
	tx transport.PacketTransport,
	cs *protocol.CipherSuite,
	mtu int,
	onOpen OnOpenStreamFunc,
) *Session {
	if mtu <= 0 {
		mtu = protocol.DefaultMTU
	}
	now := time.Now()
	s := &Session{
		id:           id,
		isServer:     isServer,
		localIP:      tx.LocalIP(),
		peerIP:       append(net.IP(nil), peerIP...),
		tx:           tx,
		cs:           cs,
		chunkSize:    protocol.MaxChunkSize(mtu),
		maxStreams:   defaultMaxStreamsPerSes,
		rtt:          NewRTTEstimator(),
		onOpen:       onOpen,
		streams:      make(map[uint16]*Stream),
		nextStreamID: 1,
		lastRx:       now,
		pulseWaiters: make(map[uint32]chan time.Duration),
		done:         make(chan struct{}),
	}
	s.wg.Add(1)
	go s.timerLoop()
	return s
}

// SetMaxStreams sets the maximum concurrent streams permitted in this session.
func (s *Session) SetMaxStreams(limit int) {
	if limit <= 0 {
		limit = defaultMaxStreamsPerSes
	}
	s.mu.Lock()
	s.maxStreams = limit
	s.mu.Unlock()
}

func (s *Session) ID() uint16         { return s.id }
func (s *Session) PeerIP() net.IP     { return s.peerIP }
func (s *Session) SRTT() time.Duration { return s.rtt.SRTT() }
func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) LastActivity() time.Time {
	s.mu.Lock()
	t := s.lastRx
	s.mu.Unlock()
	return t
}

func (s *Session) ActiveStreams() int {
	s.mu.Lock()
	n := len(s.streams)
	s.mu.Unlock()
	return n
}

func (s *Session) sendEncrypted(pktType protocol.PacketType, flags uint8, streamID uint16, ackNum uint32, window uint16, plaintext []byte) error {
	select {
	case <-s.done:
		return ErrSessionClosed
	default:
	}

	pktNum := s.txPktNum.Add(1)
	if pktNum == 0 || pktNum >= protocol.MaxPacketNumber {
		go func() { _ = s.Close(false) }()
		return protocol.ErrPacketNumberExhausted
	}

	hdr := protocol.Header{
		Version:      protocol.Version,
		Type:         pktType,
		Flags:        flags,
		SessionID:    s.id,
		StreamID:     streamID,
		PacketNumber: pktNum,
		AckNumber:    ackNum,
		Window:       window,
	}
	wire, err := s.cs.SealPacket(hdr, plaintext)
	if err != nil {
		return err
	}
	if err := s.tx.WritePacket(wire, s.peerIP); err != nil {
		return err
	}
	s.TxPackets.Add(1)
	s.TxBytes.Add(uint64(len(wire)))
	return nil
}

// OpenStream opens a new reliable multiplexed stream to target through the RIFT server.
func (s *Session) OpenStream(ctx context.Context, target protocol.TargetAddr) (*Stream, protocol.TargetAddr, error) {
	openBody, err := protocol.EncodeOpenBody(target)
	if err != nil {
		return nil, protocol.TargetAddr{}, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, protocol.TargetAddr{}, ErrSessionClosed
	}
	var streamID uint16
	for tries := 0; tries < 65535; tries++ {
		cand := s.nextStreamID
		s.nextStreamID++
		if s.nextStreamID == 0 {
			s.nextStreamID = 1
		}
		if cand == 0 {
			continue
		}
		if _, exists := s.streams[cand]; !exists {
			streamID = cand
			break
		}
	}
	if streamID == 0 {
		s.mu.Unlock()
		return nil, protocol.TargetAddr{}, errors.New("rift: no free stream IDs")
	}
	st := newStream(s, streamID, 0)
	s.streams[streamID] = st
	s.mu.Unlock()

	if err := st.sendControlFrame(protocol.TypeOpen, openBody, false); err != nil {
		s.removeStream(streamID)
		return nil, protocol.TargetAddr{}, err
	}

	boundAddr, err := st.waitOpen(ctx)
	if err != nil {
		return nil, protocol.TargetAddr{}, err
	}
	return st, boundAddr, nil
}

// SendPulse sends an encrypted Layer-3 PULSE probe and waits for its PULSE_REPLY.
func (s *Session) SendPulse(ctx context.Context) (time.Duration, uint32, error) {
	seq := s.pulseSeq.Add(1)
	ch := make(chan time.Duration, 1)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, seq, ErrSessionClosed
	}
	s.pulseWaiters[seq] = ch
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.pulseWaiters, seq)
		s.mu.Unlock()
	}()

	payload := protocol.EncodePulsePayload(protocol.PulsePayload{
		Seq:       seq,
		Timestamp: time.Now().UnixNano(),
	})
	if err := s.sendEncrypted(protocol.TypePulse, 0, 0, 0, 0, payload); err != nil {
		return 0, seq, err
	}

	select {
	case rtt := <-ch:
		return rtt, seq, nil
	case <-ctx.Done():
		return 0, seq, ctx.Err()
	case <-s.done:
		return 0, seq, ErrSessionClosed
	}
}

// HandleRawEncrypted decrypts an incoming wire packet for this session and dispatches it.
func (s *Session) HandleRawEncrypted(hdr protocol.Header, ciphertext []byte) error {
	plaintext, err := s.cs.OpenPacket(hdr, ciphertext)
	if err != nil {
		return err
	}

	s.RxPackets.Add(1)
	s.RxBytes.Add(uint64(protocol.HeaderSize + len(ciphertext)))

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	s.lastRx = time.Now()
	s.mu.Unlock()

	switch hdr.Type {
	case protocol.TypePulse:
		// Echo PULSE payload directly back as PULSE_REPLY (authenticated Layer-3 Echo).
		_ = s.sendEncrypted(protocol.TypePulseReply, 0, 0, 0, 0, plaintext)
		return nil

	case protocol.TypePulseReply:
		p, err := protocol.DecodePulsePayload(plaintext)
		if err != nil {
			return err
		}
		rtt := time.Since(time.Unix(0, p.Timestamp))
		if rtt < 0 {
			rtt = time.Millisecond
		}
		s.rtt.Observe(rtt)
		s.mu.Lock()
		ch, ok := s.pulseWaiters[p.Seq]
		if ok {
			delete(s.pulseWaiters, p.Seq)
		}
		s.mu.Unlock()
		if ok {
			select {
			case ch <- rtt:
			default:
			}
		}
		return nil

	case protocol.TypeClose:
		_ = s.Close(false)
		return nil

	case protocol.TypeOpen:
		if !s.isServer || hdr.StreamID == 0 {
			return nil
		}
		s.mu.Lock()
		existing, ok := s.streams[hdr.StreamID]
		if ok {
			s.mu.Unlock()
			existing.handlePacket(hdr, plaintext)
			return nil
		}
		seq, body, err := protocol.DecodeSequencedPayload(plaintext)
		if err != nil || seq != 0 {
			s.mu.Unlock()
			return nil
		}
		target, err := protocol.DecodeOpenBody(body)
		if err != nil || target.Port == 0 {
			s.mu.Unlock()
			return nil
		}
		if s.maxStreams > 0 && len(s.streams) >= s.maxStreams {
			s.mu.Unlock()
			// Reject gracefully without allocating stream state.
			errBody := protocol.EncodeSequencedPayload(0, protocol.EncodeOpenErrBody(protocol.ErrCodeNotAllowed, "stream limit exceeded"))
			_ = s.sendEncrypted(protocol.TypeOpenErr, protocol.FlagPiggyAck, hdr.StreamID, 1, 0, errBody)
			return nil
		}
		// New stream! StreamSeq 0 (OPEN) has just been received -> initial recvNext = 1.
		st := newStream(s, hdr.StreamID, 1)
		s.streams[hdr.StreamID] = st
		onOpen := s.onOpen
		s.mu.Unlock()

		st.sendInitialAck()
		if onOpen != nil {
			onOpen(s, st, target)
		} else {
			_ = st.sendControlFrame(protocol.TypeOpenErr, protocol.EncodeOpenErrBody(protocol.ErrCodeNotAllowed, "no handler"), true)
		}
		return nil

	case protocol.TypeOpenOK, protocol.TypeOpenErr, protocol.TypeData, protocol.TypeAck, protocol.TypeFin, protocol.TypeRst:
		if hdr.StreamID == 0 {
			return nil
		}
		s.mu.Lock()
		st, ok := s.streams[hdr.StreamID]
		s.mu.Unlock()
		if !ok {
			// Unknown/already-closed stream: notify sender with RST so it stops retransmitting.
			if hdr.Type != protocol.TypeRst && hdr.Type != protocol.TypeAck {
				_ = s.sendEncrypted(protocol.TypeRst, 0, hdr.StreamID, 0, 0, nil)
			}
			return nil
		}
		st.handlePacket(hdr, plaintext)
		return nil

	default:
		return fmt.Errorf("rift: unexpected encrypted packet type %v", hdr.Type)
	}
}

func (s *Session) removeStream(id uint16) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

func (s *Session) timerLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(sessionTickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.done:
			return
		case now := <-ticker.C:
			s.mu.Lock()
			list := make([]*Stream, 0, len(s.streams))
			for _, st := range s.streams {
				list = append(list, st)
			}
			s.mu.Unlock()

			var toRemove []uint16
			for _, st := range list {
				if st.tick(now) {
					toRemove = append(toRemove, st.id)
				}
			}
			if len(toRemove) > 0 {
				s.mu.Lock()
				for _, id := range toRemove {
					delete(s.streams, id)
				}
				s.mu.Unlock()
			}
		}
	}
}

// Close tears down the session and all active streams. If sendClose is true,
// sends an encrypted CLOSE packet to the peer first.
func (s *Session) Close(sendClose bool) error {
	s.closeOnce.Do(func() {
		if sendClose {
			// Best-effort double send in case of single packet loss.
			_ = s.sendEncrypted(protocol.TypeClose, 0, 0, 0, 0, nil)
			_ = s.sendEncrypted(protocol.TypeClose, 0, 0, 0, 0, nil)
		}

		s.mu.Lock()
		s.closed = true
		list := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			list = append(list, st)
		}
		s.streams = make(map[uint16]*Stream)
		s.mu.Unlock()

		close(s.done)
		for _, st := range list {
			st.forceCloseLocal(ErrSessionClosed)
		}
	})
	s.wg.Wait()
	return nil
}
