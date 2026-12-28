package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"rift/internal/protocol"
	"rift/internal/transport"
)

func startEchoTCPServer(t *testing.T) (string, uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestLoopbackSharedIPAndPing(t *testing.T) {
	// Attach BOTH server and client to 127.0.0.1 to faithfully reproduce Linux SOCK_RAW loopback echo!
	sim := transport.NewSimNetwork(protocol.DefaultIPProto, transport.SimProfile{
		BaseLatency: 2 * time.Millisecond,
		Seed:        42,
	})
	loopIP := net.ParseIP("127.0.0.1")
	serverEP := sim.AddEndpoint(loopIP)
	clientEP := sim.AddEndpoint(loopIP)

	psk := []byte("test-loopback-psk")
	srv, err := NewServer(serverEP, ServerConfig{PSK: psk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	cli, err := NewClient(clientEP, ClientConfig{
		ServerIP:          loopIP,
		PSK:               psk,
		KeepaliveInterval: 1 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for i := 1; i <= 3; i++ {
		rtt, sessID, seq, err := cli.Ping(ctx)
		if err != nil {
			t.Fatalf("Ping %d failed: %v", i, err)
		}
		if sessID == 0 || seq != uint32(i) || rtt <= 0 {
			t.Fatalf("unexpected ping result: sess=0x%x seq=%d rtt=%v", sessID, seq, rtt)
		}
	}
}

func TestHostileNetworkMultiplexedTransfer(t *testing.T) {
	host, port, stopEcho := startEchoTCPServer(t)
	defer stopEcho()

	// Brutal Layer-3 impairment: 12% packet loss, 5% dup, 3% bit corruption, 2..20ms jitter (reordering)!
	sim := transport.NewSimNetwork(protocol.DefaultIPProto, transport.SimProfile{
		LossRate:    0.12,
		DupRate:     0.05,
		CorruptRate: 0.03,
		BaseLatency: 2 * time.Millisecond,
		Jitter:      18 * time.Millisecond,
		Seed:        1337,
	})
	srvIP := net.ParseIP("10.253.0.1")
	cliIP := net.ParseIP("10.253.0.2")

	psk := []byte("hostile-network-secret")
	srv, err := NewServer(sim.AddEndpoint(srvIP), ServerConfig{PSK: psk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	cli, err := NewClient(sim.AddEndpoint(cliIP), ClientConfig{
		ServerIP:          srvIP,
		PSK:               psk,
		KeepaliveInterval: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	const numStreams = 6
	const payloadSize = 48 * 1024 // 48 KB x 6 streams = 288 KB round-tripped (576 KB total over lossy L3!)

	target, err := protocol.ParseTargetAddr(host, port)
	if err != nil {
		t.Fatalf("ParseTargetAddr: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)

	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()

			st, _, err := cli.OpenStream(ctx, target)
			if err != nil {
				errCh <- err
				return
			}
			defer st.Close()

			data := make([]byte, payloadSize)
			if _, err := rand.Read(data); err != nil {
				errCh <- err
				return
			}
			wantHash := sha256.Sum256(data)

			// Write concurrently while reading echoed bytes to exercise full-duplex + flow control.
			writeDone := make(chan error, 1)
			go func() {
				_, werr := st.Write(data)
				if werr == nil {
					werr = st.CloseWrite()
				}
				writeDone <- werr
			}()

			got, rerr := io.ReadAll(st)
			werr := <-writeDone
			if werr != nil {
				errCh <- werr
				return
			}
			if rerr != nil {
				errCh <- rerr
				return
			}
			gotHash := sha256.Sum256(got)
			if gotHash != wantHash {
				errCh <- errors.New("sha256 mismatch on echoed stream data")
				return
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("stream failed under hostile network: %v", err)
	}

	t.Logf("hostile transfer complete: tx=%d dropped=%d corrupt=%d dup=%d retransmits=%d",
		sim.TxPackets.Load(), sim.DroppedPackets.Load(), sim.CorruptPackets.Load(), sim.DupPackets.Load(),
		cli.Session().Retransmits.Load())
}

func TestHalfCloseAndDialErrorAndReconnect(t *testing.T) {
	// Target server reads until client EOF, then replies with a banner and closes.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, _ := io.ReadAll(conn)
				_, _ = conn.Write(append([]byte("ACK:"), req...))
			}(c)
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)

	// Allocate and immediately close a port so dialing it returns ECONNREFUSED.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed port: %v", err)
	}
	closedPort := uint16(closedLn.Addr().(*net.TCPAddr).Port)
	_ = closedLn.Close()

	sim := transport.NewSimNetwork(protocol.DefaultIPProto, transport.SimProfile{Seed: 9})
	srvIP := net.ParseIP("10.253.1.1")
	cliIP := net.ParseIP("10.253.1.2")
	psk := []byte("halfclose-reconnect-key")

	srv, err := NewServer(sim.AddEndpoint(srvIP), ServerConfig{PSK: psk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	cli, err := NewClient(sim.AddEndpoint(cliIP), ClientConfig{
		ServerIP: srvIP,
		PSK:      psk,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Half-close test.
	target, _ := protocol.ParseTargetAddr("127.0.0.1", uint16(tcpAddr.Port))
	st, _, err := cli.OpenStream(ctx, target)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if _, err := st.Write([]byte("half-close-payload")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	resp, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(resp, []byte("ACK:half-close-payload")) {
		t.Fatalf("unexpected half-close reply: %q", resp)
	}
	_ = st.Close()

	// 2. Dial refusal -> OpenError with ErrCodeConnRefused.
	badTarget, _ := protocol.ParseTargetAddr("127.0.0.1", closedPort)
	_, _, err = cli.OpenStream(ctx, badTarget)
	var openErr *OpenError
	if !errors.As(err, &openErr) {
		t.Fatalf("expected *OpenError, got %v", err)
	}
	if openErr.Code != protocol.ErrCodeConnRefused {
		t.Fatalf("expected ErrCodeConnRefused (%d), got %d (%s)", protocol.ErrCodeConnRefused, openErr.Code, openErr.Reason)
	}

	// 3. Reconnect test: force-close current session and confirm next OpenStream auto-reconnects!
	oldID := cli.Session().ID()
	_ = cli.Session().Close(true)

	st2, _, err := cli.OpenStream(ctx, target)
	if err != nil {
		t.Fatalf("OpenStream after reconnect failed: %v", err)
	}
	_, _ = st2.Write([]byte("after-reconnect"))
	_ = st2.CloseWrite()
	resp2, err := io.ReadAll(st2)
	if err != nil || string(resp2) != "ACK:after-reconnect" {
		t.Fatalf("unexpected reply after reconnect: %q, err=%v", resp2, err)
	}
	_ = st2.Close()
	t.Logf("auto-reconnected cleanly: old session 0x%04x -> new session 0x%04x", oldID, cli.Session().ID())
}
