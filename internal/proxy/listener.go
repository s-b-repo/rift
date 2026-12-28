package proxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"rift/internal/protocol"
	"rift/internal/session"
)

// StreamDialer opens multiplexed RIFT streams to remote TCP targets.
type StreamDialer interface {
	OpenStream(ctx context.Context, target protocol.TargetAddr) (*session.Stream, protocol.TargetAddr, error)
}

const (
	defaultMaxProxyConns    = 512
	defaultHandshakeTimeout = 15 * time.Second
)

// Config configures the unified SOCKS5 + HTTP/HTTPS CONNECT local proxy server.
type Config struct {
	ListenAddr       string
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration
	MaxConns         int
	Username         string
	Password         string
	Logger           *log.Logger
}

// Server accepts local TCP proxy connections and auto-detects SOCKS5 vs HTTP/HTTPS CONNECT,
// forwarding all traffic over RIFT Layer-3 streams.
type Server struct {
	cfg    Config
	dialer StreamDialer
	ln     net.Listener
	sem    chan struct{}

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewServer(dialer StreamDialer, cfg Config) (*Server, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:1080"
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultMaxProxyConns
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		cfg:    cfg,
		dialer: dialer,
		ln:     ln,
		sem:    make(chan struct{}, cfg.MaxConns),
		ctx:    ctx,
		cancel: cancel,
	}, nil
}

func (s *Server) Addr() net.Addr { return s.ln.Addr() }

func (s *Server) authEnabled() bool {
	return s.cfg.Username != "" || s.cfg.Password != ""
}

func (s *Server) checkCredentials(user, pass string) bool {
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.cfg.Username)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(s.cfg.Password)) == 1
	return uOK && pOK
}

func (s *Server) logf(format string, args ...any) {
	if s.cfg.Logger != nil {
		s.cfg.Logger.Printf(format, args...)
	}
}

// Serve accepts incoming proxy connections until Close is called.
func (s *Server) Serve() error {
	for {
		conn, err := s.ln.Accept()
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
		select {
		case s.sem <- struct{}{}:
		default:
			s.logf("rejecting proxy connection from %s: max concurrent connections (%d) reached", conn.RemoteAddr(), s.cfg.MaxConns)
			_ = conn.Close()
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			defer c.Close()
			s.handleConn(c)
		}(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	// Keep the handshake deadline active across the entire SOCKS5 / HTTP request parsing
	// phase to prevent Slowloris stalls; handlers clear it once proxying begins.
	_ = conn.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	br := bufio.NewReaderSize(conn, 8192)
	first, err := br.Peek(1)
	if err != nil {
		return
	}

	if first[0] == socks5Version {
		s.handleSOCKS5(conn, br)
		return
	}
	s.handleHTTP(conn, br)
}

func (s *Server) Close() error {
	s.cancel()
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

// pipeConnAndStream bridges a local TCP connection (with optional buffered prefix in br)
// and a RIFT Stream bidirectionally with clean TCP half-close propagation.
func pipeConnAndStream(conn net.Conn, br *bufio.Reader, st *session.Stream) {
	var wg sync.WaitGroup
	wg.Add(2)

	// Local TCP -> RIFT Stream
	go func() {
		defer wg.Done()
		var src io.Reader = conn
		if br != nil && br.Buffered() > 0 {
			src = br
		}
		buf := make([]byte, 32*1024)
		_, err := io.CopyBuffer(st, src, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			_ = st.Reset(err)
			return
		}
		_ = st.CloseWrite()
	}()

	// RIFT Stream -> Local TCP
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

	wg.Wait()
	_ = st.Close()
}
