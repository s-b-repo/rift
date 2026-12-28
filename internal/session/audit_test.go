package session

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"rift/internal/protocol"
	"rift/internal/transport"
)

func TestEgressPolicyBlocksPrivateAndMappedMetadata(t *testing.T) {
	policy := &EgressPolicy{BlockPrivate: true}

	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.1",
		"169.254.169.254",        // Cloud instance metadata service
		"::ffff:169.254.169.254", // IPv4-mapped IPv6 metadata bypass attempt!
		"::ffff:127.0.0.1",       // IPv4-mapped IPv6 loopback bypass attempt!
		"100.64.0.1",             // CGNAT
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if err := policy.CheckAddr(addr); !errors.Is(err, ErrEgressBlocked) {
			t.Fatalf("expected %s to be blocked, got %v", raw, err)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if err := policy.CheckAddr(addr); err != nil {
			t.Fatalf("expected public IP %s to be allowed, got %v", raw, err)
		}
	}

	// Verify explicit allow/deny CIDR rules.
	allowList, err := ParseCIDRList("93.184.216.0/24, 1.1.1.1")
	if err != nil {
		t.Fatalf("ParseCIDRList allow: %v", err)
	}
	denyList, err := ParseCIDRList("93.184.216.34/32")
	if err != nil {
		t.Fatalf("ParseCIDRList deny: %v", err)
	}
	strict := &EgressPolicy{
		BlockPrivate: true,
		AllowCIDRs:   allowList,
		DenyCIDRs:    denyList,
	}
	if err := strict.CheckAddr(netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("1.1.1.1 should be allowed: %v", err)
	}
	if err := strict.CheckAddr(netip.MustParseAddr("93.184.216.34")); !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("explicitly denied IP should be blocked, got %v", err)
	}
	if err := strict.CheckAddr(netip.MustParseAddr("8.8.8.8")); !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("IP outside allowlist should be blocked, got %v", err)
	}
}

func TestServerEgressPolicyEndToEndBlocksLoopback(t *testing.T) {
	host, port, stopEcho := startEchoTCPServer(t)
	defer stopEcho()

	sim := transport.NewSimNetwork(protocol.DefaultIPProto, transport.SimProfile{Seed: 5})
	srvIP := net.ParseIP("10.253.5.1")
	cliIP := net.ParseIP("10.253.5.2")
	psk := []byte("egress-policy-secret-key")

	srv, err := NewServer(sim.AddEndpoint(srvIP), ServerConfig{
		PSK:    psk,
		Egress: &EgressPolicy{BlockPrivate: true},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	cli, err := NewClient(sim.AddEndpoint(cliIP), ClientConfig{ServerIP: srvIP, PSK: psk})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Dialing localhost via direct IP AND via "localhost" domain must BOTH be blocked with ErrCodeNotAllowed!
	for _, h := range []string{host, "localhost"} {
		target, _ := protocol.ParseTargetAddr(h, port)
		_, _, err := cli.OpenStream(ctx, target)
		var oe *OpenError
		if !errors.As(err, &oe) {
			t.Fatalf("dial %s:%d expected *OpenError, got %v", h, port, err)
		}
		if oe.Code != protocol.ErrCodeNotAllowed {
			t.Fatalf("dial %s:%d expected ErrCodeNotAllowed (%d), got %d (%s)", h, port, protocol.ErrCodeNotAllowed, oe.Code, oe.Reason)
		}
	}
}

func TestServerMaxSessionsAndMaxStreamsCaps(t *testing.T) {
	host, port, stopEcho := startEchoTCPServer(t)
	defer stopEcho()

	sim := transport.NewSimNetwork(protocol.DefaultIPProto, transport.SimProfile{Seed: 77})
	srvIP := net.ParseIP("10.253.6.1")
	cli1IP := net.ParseIP("10.253.6.2")
	cli2IP := net.ParseIP("10.253.6.3")
	psk := []byte("resource-cap-test-key-123456")

	srv, err := NewServer(sim.AddEndpoint(srvIP), ServerConfig{
		PSK:                  psk,
		MaxSessions:          1,
		MaxStreamsPerSession: 2,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	cli1, _ := NewClient(sim.AddEndpoint(cli1IP), ClientConfig{ServerIP: srvIP, PSK: psk})
	defer cli1.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := cli1.Connect(ctx); err != nil {
		t.Fatalf("cli1 Connect: %v", err)
	}

	// Second client must be rejected (handshake times out because server drops HELLO at MaxSessions=1).
	cli2, _ := NewClient(sim.AddEndpoint(cli2IP), ClientConfig{
		ServerIP:         srvIP,
		PSK:              psk,
		HandshakeTimeout: 450 * time.Millisecond,
	})
	defer cli2.Close()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel2()
	if _, err := cli2.Connect(ctx2); err == nil {
		t.Fatal("expected second session to be rejected when MaxSessions=1")
	}

	// First client can open 2 streams, but 3rd must fail with ErrCodeNotAllowed ("stream limit exceeded").
	target, _ := protocol.ParseTargetAddr(host, port)
	st1, _, err := cli1.OpenStream(ctx, target)
	if err != nil {
		t.Fatalf("open stream 1: %v", err)
	}
	defer st1.Close()
	st2, _, err := cli1.OpenStream(ctx, target)
	if err != nil {
		t.Fatalf("open stream 2: %v", err)
	}
	defer st2.Close()

	_, _, err = cli1.OpenStream(ctx, target)
	var oe *OpenError
	if !errors.As(err, &oe) || oe.Code != protocol.ErrCodeNotAllowed {
		t.Fatalf("expected 3rd stream to fail with ErrCodeNotAllowed, got %v", err)
	}
}

func TestStreamRejectsForgedFutureAckAndInvalidSeqTypes(t *testing.T) {
	sim := transport.NewSimNetwork(protocol.DefaultIPProto, transport.SimProfile{Seed: 88})
	srvIP := net.ParseIP("10.253.7.1")
	cliIP := net.ParseIP("10.253.7.2")
	psk := []byte("stream-validation-key-123456")

	// Build a minimal server/client pair to inspect stream state directly.
	helloWire, cPriv, cRnd, hsID, _ := protocol.BuildHello(psk, time.Now())
	hHdr, hPl, _ := protocol.DecodePacket(helloWire)
	hMsg, _ := protocol.ParseAndVerifyHello(psk, hHdr, hPl, time.Now())
	wWire, _, _ := protocol.BuildWelcome(psk, 1, hsID, hMsg)
	wHdr, wPl, _ := protocol.DecodePacket(wWire)
	_, cCS, _ := protocol.ParseAndVerifyWelcome(psk, cPriv, cRnd, hsID, wHdr, wPl)

	sess := NewSession(1, false, srvIP, sim.AddEndpoint(cliIP), cCS, protocol.DefaultMTU, nil)
	defer sess.Close(false)

	st := newStream(sess, 1, 0)
	_ = st.sendControlFrame(protocol.TypeOpen, []byte{1, 1, 1, 1, 1, 0, 80}, false) // sendNext is now 1

	// Future ACK claiming ackNum=999 (> sendNext=1) MUST be ignored; inflight[0] must remain intact!
	st.handlePacket(protocol.Header{
		Type:      protocol.TypeAck,
		StreamID:  1,
		AckNumber: 999,
		Window:    64,
	}, protocol.EncodeAckPayload(protocol.AckPayload{}))

	st.mu.Lock()
	_, stillInflight := st.inflight[0]
	st.mu.Unlock()
	if !stillInflight {
		t.Fatal("forged future AckNumber prematurely cleared inflight frame!")
	}

	// DATA frame arriving at seq=0 on a client stream (before OPEN_OK) MUST be rejected!
	st.handlePacket(protocol.Header{
		Type:     protocol.TypeData,
		StreamID: 1,
	}, protocol.EncodeSequencedPayload(0, []byte("forged-early-data")))

	st.mu.Lock()
	recvNext := st.recvNext
	bufLen := st.readyLenLocked()
	st.mu.Unlock()
	if recvNext != 0 || bufLen != 0 {
		t.Fatalf("DATA at seq 0 should have been rejected: recvNext=%d bufLen=%d", recvNext, bufLen)
	}
}
