package session

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"syscall"
	"time"

	"rift/internal/protocol"
	"rift/internal/transport"
)

const (
	defaultSessionTimeout = 60 * time.Second
	defaultDialTimeout    = 10 * time.Second
	defaultMaxSessions    = 1024
	defaultMaxHelloCache  = 4096
)

// ServerConfig configures a RIFT Layer-3 proxy server.
type ServerConfig struct {
	PSK                  []byte
	MTU                  int
	SessionTimeout       time.Duration
	DialTimeout          time.Duration
	MaxSessions          int
	MaxHelloCache        int
	MaxStreamsPerSession int
	Egress               *EgressPolicy
	DialContext          func(ctx context.Context, network, addr string) (net.Conn, error)
	Logger               *log.Logger
}

type helloCacheKey struct {
	srcIP       string
	handshakeID uint32
	clientRnd   [protocol.RandomSize]byte
}

type helloCacheEntry struct {
	welcomeWire []byte
	sessionID   uint16
	expiresAt   time.Time
}

// Server accepts authenticated RIFT sessions over a raw IP PacketTransport
// and proxies multiplexed streams to destination TCP endpoints.
type Server struct {
	tx  transport.PacketTransport
	cfg ServerConfig

	mu         sync.Mutex
	closing    bool
	sessions   map[uint16]*Session
	helloCache map[helloCacheKey]helloCacheEntry

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewServer(tx transport.PacketTransport, cfg ServerConfig) (*Server, error) {
	if len(cfg.PSK) == 0 {
		return nil, protocol.ErrEmptyPSK
	}
	if cfg.MTU <= 0 {
		cfg.MTU = protocol.DefaultMTU
	}
	if cfg.SessionTimeout <= 0 {
		cfg.SessionTimeout = defaultSessionTimeout
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = defaultMaxSessions
	}
	if cfg.MaxHelloCache <= 0 {
		cfg.MaxHelloCache = defaultMaxHelloCache
	}
	if cfg.MaxStreamsPerSession <= 0 {
		cfg.MaxStreamsPerSession = defaultMaxStreamsPerSes
	}
	if cfg.DialContext == nil {
		if cfg.Egress != nil {
			cfg.DialContext = cfg.Egress.Dialer(cfg.DialTimeout).DialContext
		} else {
			d := &net.Dialer{Timeout: cfg.DialTimeout, KeepAlive: 30 * time.Second}
			cfg.DialContext = d.DialContext
		}
	} else if cfg.Egress != nil {
		cfg.DialContext = cfg.Egress.WrapDialContext(cfg.DialContext)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		tx:         tx,
		cfg:        cfg,
		sessions:   make(map[uint16]*Session),
		helloCache: make(map[helloCacheKey]helloCacheEntry),
		ctx:        ctx,
		cancel:     cancel,
	}, nil
}

func (s *Server) logf(format string, args ...any) {
	if s.cfg.Logger != nil {
		s.cfg.Logger.Printf(format, args...)
	}
}

// Serve runs the raw IP receive and session reaper loops until Close is called.
func (s *Server) Serve() error {
	s.wg.Add(1)
	go s.reapLoop()

	bufSize := s.cfg.MTU + 512
	if bufSize < 8192 {
		bufSize = 8192
	}
	buf := make([]byte, bufSize)

	for {
		n, srcIP, err := s.tx.ReadPacket(buf)
		if err != nil {
			select {
			case <-s.ctx.Done():
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		if n < protocol.HeaderSize || srcIP == nil {
			continue
		}

		hdr, payload, err := protocol.DecodePacket(buf[:n])
		if err != nil {
			continue
		}

		// Ignore outbound server packets (critical for raw-socket loopback testing!).
		if (hdr.Flags & protocol.FlagFromServer) != 0 {
			continue
		}

		if hdr.Type == protocol.TypeHello {
			s.handleHello(srcIP, hdr, payload)
			continue
		}

		if hdr.SessionID == 0 {
			continue
		}

		s.mu.Lock()
		sess := s.sessions[hdr.SessionID]
		s.mu.Unlock()
		if sess == nil || !sess.PeerIP().Equal(srcIP) {
			continue
		}

		_ = sess.HandleRawEncrypted(hdr, payload)
	}
}

func (s *Server) handleHello(srcIP net.IP, hdr protocol.Header, payload []byte) {
	now := time.Now()
	hello, err := protocol.ParseAndVerifyHello(s.cfg.PSK, hdr, payload, now)
	if err != nil {
		// Silently drop unauthenticated / malformed / stale probes.
		return
	}

	cacheKey := helloCacheKey{
		srcIP:       srcIP.String(),
		handshakeID: hdr.PacketNumber,
		clientRnd:   hello.ClientRandom,
	}

	s.mu.Lock()
	if cached, ok := s.helloCache[cacheKey]; ok && now.Before(cached.expiresAt) {
		welcomeCopy := append([]byte(nil), cached.welcomeWire...)
		s.mu.Unlock()
		_ = s.tx.WritePacket(welcomeCopy, srcIP)
		return
	}

	if len(s.sessions) >= s.cfg.MaxSessions {
		s.mu.Unlock()
		s.logf("dropping HELLO from %s: max sessions (%d) reached", srcIP, s.cfg.MaxSessions)
		return
	}

	// Evict expired helloCache entries if approaching cap.
	if len(s.helloCache) >= s.cfg.MaxHelloCache {
		for k, entry := range s.helloCache {
			if now.After(entry.expiresAt) {
				delete(s.helloCache, k)
			}
		}
		if len(s.helloCache) >= s.cfg.MaxHelloCache {
			s.mu.Unlock()
			s.logf("dropping HELLO from %s: handshake cache full (%d)", srcIP, s.cfg.MaxHelloCache)
			return
		}
	}

	sessionID, err := s.allocSessionIDLocked()
	if err != nil {
		s.mu.Unlock()
		return
	}

	welcomeWire, cs, err := protocol.BuildWelcome(s.cfg.PSK, sessionID, hdr.PacketNumber, hello)
	if err != nil {
		s.mu.Unlock()
		return
	}

	sess := NewSession(sessionID, true, srcIP, s.tx, cs, s.cfg.MTU, s.spawnOpenStream)
	sess.SetMaxStreams(s.cfg.MaxStreamsPerSession)
	s.sessions[sessionID] = sess
	s.helloCache[cacheKey] = helloCacheEntry{
		welcomeWire: append([]byte(nil), welcomeWire...),
		sessionID:   sessionID,
		expiresAt:   now.Add(protocol.HandshakeMaxSkew),
	}
	s.mu.Unlock()

	s.logf("session 0x%04x established from %s (proto %d)", sessionID, srcIP, s.tx.Proto())
	_ = s.tx.WritePacket(welcomeWire, srcIP)
}

func (s *Server) allocSessionIDLocked() (uint16, error) {
	var b [2]byte
	for i := 0; i < 64; i++ {
		if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
			return 0, err
		}
		id := binary.BigEndian.Uint16(b[:])
		if id == 0 {
			continue
		}
		if _, exists := s.sessions[id]; !exists {
			return id, nil
		}
	}
	for id := uint16(1); id != 0; id++ {
		if _, exists := s.sessions[id]; !exists {
			return id, nil
		}
	}
	return 0, errors.New("rift: session table full")
}

func (s *Server) spawnOpenStream(sess *Session, st *Stream, target protocol.TargetAddr) {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		s.handleOpenStream(sess, st, target)
	}()
}

func (s *Server) handleOpenStream(sess *Session, st *Stream, target protocol.TargetAddr) {
	dialCtx, cancel := context.WithTimeout(s.ctx, s.cfg.DialTimeout)
	defer cancel()

	conn, err := s.cfg.DialContext(dialCtx, "tcp", target.String())
	if err != nil {
		code := mapDialErrCode(err)
		s.logf("session 0x%04x stream %d dial %s failed: %v", sess.ID(), st.ID(), target, err)
		_ = st.SendOpenErr(code, err.Error())
		return
	}

	boundAddr := protocol.TargetAddr{Type: protocol.AddrTypeIPv4, Host: "0.0.0.0", Port: 0}
	if tcpAddr, ok := conn.LocalAddr().(*net.TCPAddr); ok && tcpAddr.IP != nil {
		if parsed, perr := protocol.ParseTargetAddr(tcpAddr.IP.String(), uint16(tcpAddr.Port)); perr == nil {
			boundAddr = parsed
		}
	}

	if err := st.SendOpenOK(boundAddr); err != nil {
		_ = conn.Close()
		return
	}
	s.logf("session 0x%04x stream %d -> %s connected", sess.ID(), st.ID(), target)

	bridgeStreamAndTCP(st, conn)
}

// bridgeStreamAndTCP performs full-duplex bidirectional forwarding with TCP half-close preservation.
func bridgeStreamAndTCP(st *Stream, conn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	// RIFT Stream -> Target TCP
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, err := io.CopyBuffer(conn, st, buf)
		if err != nil && !errors.Is(err, io.EOF) {
			_ = conn.Close()
			return
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	// Target TCP -> RIFT Stream
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, err := io.CopyBuffer(st, conn, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			_ = st.Reset(err)
			return
		}
		_ = st.CloseWrite()
	}()

	wg.Wait()
	_ = conn.Close()
	_ = st.Close()
}

func mapDialErrCode(err error) uint8 {
	if errors.Is(err, ErrEgressBlocked) {
		return protocol.ErrCodeNotAllowed
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return protocol.ErrCodeConnRefused
	}
	if errors.Is(err, syscall.ENETUNREACH) {
		return protocol.ErrCodeNetworkUnreachable
	}
	if errors.Is(err, syscall.EHOSTUNREACH) {
		return protocol.ErrCodeHostUnreachable
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return protocol.ErrCodeTimeout
	}
	return protocol.ErrCodeGeneral
}

func (s *Server) reapLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			var stale []*Session
			s.mu.Lock()
			for id, sess := range s.sessions {
				select {
				case <-sess.Done():
					delete(s.sessions, id)
					continue
				default:
				}
				if now.Sub(sess.LastActivity()) > s.cfg.SessionTimeout {
					delete(s.sessions, id)
					stale = append(stale, sess)
				}
			}
			for k, entry := range s.helloCache {
				if now.After(entry.expiresAt) {
					delete(s.helloCache, k)
				}
			}
			s.mu.Unlock()

			for _, sess := range stale {
				s.logf("session 0x%04x (%s) timed out", sess.ID(), sess.PeerIP())
				_ = sess.Close(true)
			}
		}
	}
}

func (s *Server) ActiveSessions() int {
	s.mu.Lock()
	n := len(s.sessions)
	s.mu.Unlock()
	return n
}

func (s *Server) Close() error {
	s.cancel()

	s.mu.Lock()
	s.closing = true
	list := make([]*Session, 0, len(s.sessions))
	for id, sess := range s.sessions {
		list = append(list, sess)
		delete(s.sessions, id)
	}
	s.mu.Unlock()

	err := s.tx.Close()
	for _, sess := range list {
		_ = sess.Close(true)
	}
	s.wg.Wait()
	return err
}

func (s *Server) String() string {
	return fmt.Sprintf("RIFTServer(local=%s, proto=%d)", s.tx.LocalIP(), s.tx.Proto())
}
