package session

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"rift/internal/protocol"
	"rift/internal/transport"
)

const (
	defaultKeepaliveInterval = 5 * time.Second
	defaultDeadTimeout       = 20 * time.Second
	defaultHandshakeTimeout  = 10 * time.Second
)

// ClientConfig configures a RIFT Layer-3 client.
type ClientConfig struct {
	ServerIP          net.IP
	PSK               []byte
	MTU               int
	KeepaliveInterval time.Duration
	DeadTimeout       time.Duration
	HandshakeTimeout  time.Duration
	Logger            *log.Logger
}

type welcomeEvent struct {
	hdr     protocol.Header
	payload []byte
}

// Client maintains a persistent, auto-reconnecting encrypted RIFT Layer-3 session
// to a RIFT server over a raw IP PacketTransport.
type Client struct {
	tx  transport.PacketTransport
	cfg ClientConfig

	connectMu sync.Mutex // serializes concurrent Connect/reconnect attempts

	mu         sync.Mutex
	active     *Session
	handshakes map[uint32]chan welcomeEvent

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewClient(tx transport.PacketTransport, cfg ClientConfig) (*Client, error) {
	if len(cfg.PSK) == 0 {
		return nil, protocol.ErrEmptyPSK
	}
	if cfg.ServerIP == nil {
		return nil, errors.New("rift: server IP is required")
	}
	if ip4 := cfg.ServerIP.To4(); ip4 != nil {
		cfg.ServerIP = append(net.IP(nil), ip4...)
	} else {
		cfg.ServerIP = append(net.IP(nil), cfg.ServerIP...)
	}
	if cfg.MTU <= 0 {
		cfg.MTU = protocol.DefaultMTU
	}
	if cfg.KeepaliveInterval <= 0 {
		cfg.KeepaliveInterval = defaultKeepaliveInterval
	}
	if cfg.DeadTimeout <= 0 {
		cfg.DeadTimeout = defaultDeadTimeout
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeTimeout
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		tx:         tx,
		cfg:        cfg,
		handshakes: make(map[uint32]chan welcomeEvent),
		ctx:        ctx,
		cancel:     cancel,
	}
	c.wg.Add(2)
	go c.rxLoop()
	go c.keepaliveLoop()
	return c, nil
}

func (c *Client) logf(format string, args ...any) {
	if c.cfg.Logger != nil {
		c.cfg.Logger.Printf(format, args...)
	}
}

func (c *Client) rxLoop() {
	defer c.wg.Done()
	bufSize := c.cfg.MTU + 512
	if bufSize < 8192 {
		bufSize = 8192
	}
	buf := make([]byte, bufSize)

	for {
		n, srcIP, err := c.tx.ReadPacket(buf)
		if err != nil {
			select {
			case <-c.ctx.Done():
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < protocol.HeaderSize || srcIP == nil || !srcIP.Equal(c.cfg.ServerIP) {
			continue
		}

		hdr, payload, err := protocol.DecodePacket(buf[:n])
		if err != nil {
			continue
		}

		// Ignore outbound client packets (loopback raw-socket echo immunity!).
		if (hdr.Flags & protocol.FlagFromServer) == 0 {
			continue
		}

		if hdr.Type == protocol.TypeWelcome {
			c.mu.Lock()
			ch := c.handshakes[hdr.PacketNumber]
			c.mu.Unlock()
			if ch != nil {
				ev := welcomeEvent{
					hdr:     hdr,
					payload: append([]byte(nil), payload...),
				}
				select {
				case ch <- ev:
				default:
				}
			}
			continue
		}

		c.mu.Lock()
		sess := c.active
		c.mu.Unlock()
		if sess == nil || sess.ID() != hdr.SessionID {
			continue
		}

		_ = sess.HandleRawEncrypted(hdr, payload)
	}
}

// Connect establishes a RIFT session using a 1-RTT X25519+PSK handshake with retries.
// If an active healthy session already exists, it returns it immediately.
func (c *Client) Connect(ctx context.Context) (*Session, error) {
	if sess := c.currentSession(); sess != nil {
		return sess, nil
	}

	c.connectMu.Lock()
	defer c.connectMu.Unlock()

	if sess := c.currentSession(); sess != nil {
		return sess, nil
	}

	hsCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		hsCtx, cancel = context.WithTimeout(ctx, c.cfg.HandshakeTimeout)
		defer cancel()
	}

	helloWire, clientPriv, clientRnd, hsID, err := protocol.BuildHello(c.cfg.PSK, time.Now())
	if err != nil {
		return nil, err
	}

	ch := make(chan welcomeEvent, 4)
	c.mu.Lock()
	c.handshakes[hsID] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.handshakes, hsID)
		c.mu.Unlock()
	}()

	retryDelay := 300 * time.Millisecond
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-hsCtx.Done():
			return nil, fmt.Errorf("rift: handshake with %s timed out: %w", c.cfg.ServerIP, hsCtx.Err())
		case <-c.ctx.Done():
			return nil, ErrSessionClosed
		case <-timer.C:
			if err := c.tx.WritePacket(helloWire, c.cfg.ServerIP); err != nil {
				return nil, fmt.Errorf("rift: send HELLO: %w", err)
			}
			timer.Reset(retryDelay)
			if retryDelay < 2*time.Second {
				retryDelay = retryDelay * 3 / 2
			}
		case ev := <-ch:
			sessID, cs, err := protocol.ParseAndVerifyWelcome(c.cfg.PSK, clientPriv, clientRnd, hsID, ev.hdr, ev.payload)
			if err != nil {
				continue
			}
			sess := NewSession(sessID, false, c.cfg.ServerIP, c.tx, cs, c.cfg.MTU, nil)
			c.mu.Lock()
			old := c.active
			c.active = sess
			c.mu.Unlock()
			if old != nil {
				go func() { _ = old.Close(false) }()
			}
			c.logf("connected to RIFT server %s (proto %d, session 0x%04x)", c.cfg.ServerIP, c.tx.Proto(), sessID)
			return sess, nil
		}
	}
}

func (c *Client) currentSession() *Session {
	c.mu.Lock()
	sess := c.active
	c.mu.Unlock()
	if sess == nil {
		return nil
	}
	select {
	case <-sess.Done():
		return nil
	default:
		return sess
	}
}

// OpenStream opens a proxied TCP stream via the RIFT server, auto-connecting if needed.
func (c *Client) OpenStream(ctx context.Context, target protocol.TargetAddr) (*Stream, protocol.TargetAddr, error) {
	sess, err := c.Connect(ctx)
	if err != nil {
		return nil, protocol.TargetAddr{}, err
	}
	st, bound, err := sess.OpenStream(ctx, target)
	if errors.Is(err, ErrSessionClosed) {
		// Session died right as we opened; retry once with a fresh handshake.
		sess, err = c.Connect(ctx)
		if err != nil {
			return nil, protocol.TargetAddr{}, err
		}
		return sess.OpenStream(ctx, target)
	}
	return st, bound, err
}

// Ping sends an authenticated encrypted RIFT PULSE probe and measures Layer-3 RTT.
func (c *Client) Ping(ctx context.Context) (rtt time.Duration, sessionID uint16, seq uint32, err error) {
	sess, err := c.Connect(ctx)
	if err != nil {
		return 0, 0, 0, err
	}
	rtt, seq, err = sess.SendPulse(ctx)
	return rtt, sess.ID(), seq, err
}

func (c *Client) Session() *Session {
	return c.currentSession()
}

func (c *Client) keepaliveLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(c.cfg.KeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			sess := c.currentSession()
			if sess == nil {
				continue
			}
			if time.Since(sess.LastActivity()) > c.cfg.DeadTimeout {
				c.logf("session 0x%04x unresponsive for %v; resetting for reconnect", sess.ID(), c.cfg.DeadTimeout)
				_ = sess.Close(false)
				continue
			}
			c.wg.Add(1)
			go func(s *Session) {
				defer c.wg.Done()
				pctx, cancel := context.WithTimeout(c.ctx, c.cfg.KeepaliveInterval)
				defer cancel()
				_, _, _ = s.SendPulse(pctx)
			}(sess)
		}
	}
}

func (c *Client) Close() error {
	c.cancel()
	c.mu.Lock()
	sess := c.active
	c.active = nil
	c.mu.Unlock()
	if sess != nil {
		_ = sess.Close(true)
	}
	err := c.tx.Close()
	c.wg.Wait()
	return err
}
