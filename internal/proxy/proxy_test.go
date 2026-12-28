package proxy

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"rift/internal/protocol"
	"rift/internal/session"
	"rift/internal/transport"
)

func setupEndToEndProxy(t *testing.T, user, pass string, loss float64) (*Server, func()) {
	t.Helper()
	sim := transport.NewSimNetwork(protocol.DefaultIPProto, transport.SimProfile{
		LossRate:    loss,
		DupRate:     loss / 3,
		BaseLatency: 1 * time.Millisecond,
		Jitter:      6 * time.Millisecond,
		Seed:        2026,
	})
	srvIP := net.ParseIP("10.253.9.1")
	cliIP := net.ParseIP("10.253.9.2")
	psk := []byte("e2e-proxy-secret-key")

	riftSrv, err := session.NewServer(sim.AddEndpoint(srvIP), session.ServerConfig{PSK: psk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = riftSrv.Serve() }()

	riftCli, err := session.NewClient(sim.AddEndpoint(cliIP), session.ClientConfig{
		ServerIP: srvIP,
		PSK:      psk,
	})
	if err != nil {
		_ = riftSrv.Close()
		t.Fatalf("NewClient: %v", err)
	}

	proxySrv, err := NewServer(riftCli, Config{
		ListenAddr: "127.0.0.1:0",
		Username:   user,
		Password:   pass,
	})
	if err != nil {
		_ = riftCli.Close()
		_ = riftSrv.Close()
		t.Fatalf("proxy.NewServer: %v", err)
	}
	go func() { _ = proxySrv.Serve() }()

	cleanup := func() {
		_ = proxySrv.Close()
		_ = riftCli.Close()
		_ = riftSrv.Close()
	}
	return proxySrv, cleanup
}

func TestHTTPForwardAndHTTPSConnectEndToEnd(t *testing.T) {
	proxySrv, cleanup := setupEndToEndProxy(t, "", "", 0.08)
	defer cleanup()

	// Target plain HTTP server
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Via", "RIFT-Test")
		_, _ = fmt.Fprintf(w, "HTTP:%s:%s:%s", r.Method, r.URL.RequestURI(), string(body))
	}))
	defer httpTarget.Close()

	// Target HTTPS (TLS) server — forces HTTP CONNECT tunneling!
	httpsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "HTTPS:%s:%s", r.Method, r.URL.Path)
	}))
	defer httpsTarget.Close()

	proxyURL, _ := url.Parse("http://" + proxySrv.Addr().String())
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// 1. Plain HTTP POST through proxy.
	resp, err := client.Post(httpTarget.URL+"/hello?x=1", "text/plain", strings.NewReader("payload-123"))
	if err != nil {
		t.Fatalf("HTTP POST through RIFT proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "HTTP:POST:/hello?x=1:payload-123" {
		t.Fatalf("unexpected HTTP body: %q", body)
	}

	// 2. HTTPS GET via HTTP CONNECT tunnel through RIFT Layer-3 proxy (with 8% packet loss!).
	resp2, err := client.Get(httpsTarget.URL + "/secure/path")
	if err != nil {
		t.Fatalf("HTTPS GET through RIFT CONNECT proxy failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(body2) != "HTTPS:GET:/secure/path" {
		t.Fatalf("unexpected HTTPS body: %q", body2)
	}
}

func TestSOCKS5NoAuthAndUserPassAuth(t *testing.T) {
	// Target HTTP server to reach through SOCKS5.
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "SOCKS5-OVER-RIFT-OK")
	}))
	defer httpTarget.Close()
	targetAddr := httpTarget.Listener.Addr().(*net.TCPAddr)

	// Subtest 1: No-auth SOCKS5
	t.Run("NoAuth", func(t *testing.T) {
		proxySrv, cleanup := setupEndToEndProxy(t, "", "", 0.05)
		defer cleanup()

		resp := doSOCKS5HTTPGet(t, proxySrv.Addr().String(), "", "", targetAddr.IP.To4(), uint16(targetAddr.Port))
		if !strings.Contains(resp, "SOCKS5-OVER-RIFT-OK") {
			t.Fatalf("unexpected SOCKS5 response: %q", resp)
		}
	})

	// Subtest 2: Username/Password authenticated SOCKS5 + HTTP 407 check
	t.Run("Authenticated", func(t *testing.T) {
		proxySrv, cleanup := setupEndToEndProxy(t, "alice", "hunter2", 0.05)
		defer cleanup()

		// Valid SOCKS5 credentials succeed.
		resp := doSOCKS5HTTPGet(t, proxySrv.Addr().String(), "alice", "hunter2", targetAddr.IP.To4(), uint16(targetAddr.Port))
		if !strings.Contains(resp, "SOCKS5-OVER-RIFT-OK") {
			t.Fatalf("unexpected authenticated SOCKS5 response: %q", resp)
		}

		// Wrong HTTP credentials receive 407.
		badProxyURL, _ := url.Parse("http://alice:wrong@" + proxySrv.Addr().String())
		badClient := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(badProxyURL)},
		}
		httpResp, err := badClient.Get(httpTarget.URL)
		if err == nil {
			_ = httpResp.Body.Close()
			if httpResp.StatusCode != http.StatusProxyAuthRequired {
				t.Fatalf("expected 407, got %d", httpResp.StatusCode)
			}
		}

		// Valid HTTP credentials succeed.
		goodProxyURL, _ := url.Parse("http://alice:hunter2@" + proxySrv.Addr().String())
		goodClient := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(goodProxyURL)},
		}
		httpResp2, err := goodClient.Get(httpTarget.URL)
		if err != nil {
			t.Fatalf("authenticated HTTP proxy failed: %v", err)
		}
		b, _ := io.ReadAll(httpResp2.Body)
		_ = httpResp2.Body.Close()
		if string(b) != "SOCKS5-OVER-RIFT-OK" {
			t.Fatalf("unexpected authenticated HTTP body: %q", b)
		}
	})
}

func doSOCKS5HTTPGet(t *testing.T, proxyAddr, user, pass string, targetIP net.IP, targetPort uint16) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	// Greeting
	if user == "" {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	} else {
		_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		t.Fatalf("read method select: %v", err)
	}
	if sel[0] != 0x05 {
		t.Fatalf("bad socks version: %d", sel[0])
	}
	if user != "" {
		if sel[1] != 0x02 {
			t.Fatalf("expected auth method 0x02, got 0x%x", sel[1])
		}
		var authBuf bytes.Buffer
		authBuf.WriteByte(0x01)
		authBuf.WriteByte(byte(len(user)))
		authBuf.WriteString(user)
		authBuf.WriteByte(byte(len(pass)))
		authBuf.WriteString(pass)
		_, _ = conn.Write(authBuf.Bytes())
		var authRep [2]byte
		if _, err := io.ReadFull(conn, authRep[:]); err != nil || authRep[1] != 0x00 {
			t.Fatalf("socks5 auth failed: %v, rep=%v", err, authRep)
		}
	} else if sel[1] != 0x00 {
		t.Fatalf("expected no-auth 0x00, got 0x%x", sel[1])
	}

	// CONNECT request (IPv4)
	req := make([]byte, 10)
	req[0] = 0x05
	req[1] = 0x01
	req[2] = 0x00
	req[3] = 0x01
	copy(req[4:8], targetIP.To4())
	binary.BigEndian.PutUint16(req[8:10], targetPort)
	_, _ = conn.Write(req)

	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		t.Fatalf("read socks5 connect reply: %v", err)
	}
	if rep[1] != 0x00 {
		t.Fatalf("socks5 connect failed with reply code 0x%x", rep[1])
	}

	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n")
	rawResp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read HTTP over SOCKS5: %v", err)
	}
	return string(rawResp)
}

func TestProxySlowlorisHandshakeTimeoutAndPortZeroReject(t *testing.T) {
	sim := transport.NewSimNetwork(protocol.DefaultIPProto, transport.SimProfile{Seed: 303})
	srvIP := net.ParseIP("10.253.8.1")
	cliIP := net.ParseIP("10.253.8.2")
	psk := []byte("slowloris-regression-key")

	riftSrv, _ := session.NewServer(sim.AddEndpoint(srvIP), session.ServerConfig{PSK: psk})
	go func() { _ = riftSrv.Serve() }()
	defer riftSrv.Close()

	riftCli, _ := session.NewClient(sim.AddEndpoint(cliIP), session.ClientConfig{ServerIP: srvIP, PSK: psk})
	defer riftCli.Close()

	proxySrv, err := NewServer(riftCli, Config{
		ListenAddr:       "127.0.0.1:0",
		HandshakeTimeout: 150 * time.Millisecond,
		MaxConns:         2,
	})
	if err != nil {
		t.Fatalf("proxy.NewServer: %v", err)
	}
	go func() { _ = proxySrv.Serve() }()
	defer proxySrv.Close()

	// 1. Slowloris regression: send 1 byte ('0x05') and stall -> server MUST close within HandshakeTimeout!
	slowConn, err := net.DialTimeout("tcp", proxySrv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial slowloris: %v", err)
	}
	defer slowConn.Close()
	_, _ = slowConn.Write([]byte{0x05})
	_ = slowConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	var tmp [1]byte
	if _, err := slowConn.Read(tmp[:]); err == nil {
		t.Fatal("expected slowloris connection to be closed by handshake timeout")
	}

	// 2. SOCKS5 port 0 MUST be rejected with AddrUnsupp (0x08).
	p0Conn, err := net.DialTimeout("tcp", proxySrv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial port0: %v", err)
	}
	defer p0Conn.Close()
	_, _ = p0Conn.Write([]byte{0x05, 0x01, 0x00})
	var sel [2]byte
	_, _ = io.ReadFull(p0Conn, sel[:])
	// CONNECT 127.0.0.1:0
	_, _ = p0Conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00})
	var rep [10]byte
	if _, err := io.ReadFull(p0Conn, rep[:]); err != nil {
		t.Fatalf("read port0 reply: %v", err)
	}
	if rep[1] != socks5RepAddrUnsupp {
		t.Fatalf("expected socks5RepAddrUnsupp (0x08) for port 0, got 0x%02x", rep[1])
	}
}
