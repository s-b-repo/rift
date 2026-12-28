package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"rift/internal/protocol"
)

func (s *Server) handleHTTP(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if s.authEnabled() && !s.checkHTTPProxyAuth(req) {
		_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"RIFT\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	if req.Method == http.MethodConnect {
		s.handleHTTPConnect(conn, br, req)
		return
	}
	s.handleHTTPForward(conn, req)
}

func (s *Server) checkHTTPProxyAuth(req *http.Request) bool {
	hdr := req.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(hdr, "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[len("Basic "):]))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	return s.checkCredentials(user, pass)
}

func (s *Server) handleHTTPConnect(conn net.Conn, br *bufio.Reader, req *http.Request) {
	target, err := parseHostPortTarget(req.Host, 443)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	dialCtx, cancel := context.WithTimeout(s.ctx, s.cfg.DialTimeout)
	st, _, err := s.dialer.OpenStream(dialCtx, target)
	cancel()
	if err != nil {
		s.logf("http-connect %s -> %s failed: %v", conn.RemoteAddr(), target, err)
		msg := fmt.Sprintf("RIFT tunnel error: %v\n", err)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
		return
	}

	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = st.Reset(err)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	s.logf("http-connect %s -> %s (stream %d)", conn.RemoteAddr(), target, st.ID())

	pipeConnAndStream(conn, br, st)
}

func (s *Server) handleHTTPForward(conn net.Conn, req *http.Request) {
	hostPort := req.URL.Host
	if hostPort == "" {
		hostPort = req.Host
	}
	target, err := parseHostPortTarget(hostPort, 80)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	dialCtx, cancel := context.WithTimeout(s.ctx, s.cfg.DialTimeout)
	st, _, err := s.dialer.OpenStream(dialCtx, target)
	cancel()
	if err != nil {
		s.logf("http-forward %s -> %s failed: %v", conn.RemoteAddr(), target, err)
		msg := fmt.Sprintf("RIFT upstream error: %v\n", err)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
		return
	}
	defer st.Close()
	_ = conn.SetDeadline(time.Time{})
	s.logf("http-forward %s -> %s %s (stream %d)", conn.RemoteAddr(), req.Method, target, st.ID())

	// Rewrite proxy request to origin-form and strip RFC 9110 hop-by-hop headers.
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.RequestURI = ""
	stripHopByHopHeaders(req.Header)
	req.Header.Set("Connection", "close")
	req.Close = true

	if err := req.Write(st); err != nil {
		_ = st.Reset(err)
		return
	}
	_ = st.CloseWrite()

	_, _ = io.Copy(conn, st)
}

func stripHopByHopHeaders(h http.Header) {
	// Remove any headers explicitly nominated by Connection: <hdr1>, <hdr2>.
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if f := strings.TrimSpace(field); f != "" {
				h.Del(f)
			}
		}
	}
	for _, hop := range []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Proxy-Connection",
		"Te",
		"Trailers",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(hop)
	}
}

func parseHostPortTarget(hostPort string, defaultPort uint16) (protocol.TargetAddr, error) {
	if hostPort == "" {
		return protocol.TargetAddr{}, protocol.ErrInvalidAddress
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		// No explicit port; strip brackets if bare IPv6 literal.
		host = strings.TrimPrefix(strings.TrimSuffix(hostPort, "]"), "[")
		return protocol.ParseTargetAddr(host, defaultPort)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return protocol.TargetAddr{}, protocol.ErrInvalidAddress
	}
	return protocol.ParseTargetAddr(host, uint16(p))
}
