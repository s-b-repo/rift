package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"rift/internal/protocol"
	"rift/internal/session"
)

const (
	socks5Version        = 0x05
	socks5AuthNone       = 0x00
	socks5AuthUserPass   = 0x02
	socks5AuthNoAccept   = 0xFF
	socks5UserPassVer    = 0x01
	socks5CmdConnect     = 0x01
	socks5RepSuccess     = 0x00
	socks5RepGeneral     = 0x01
	socks5RepNotAllowed  = 0x02
	socks5RepNetUnreach  = 0x03
	socks5RepHostUnreach = 0x04
	socks5RepConnRefused = 0x05
	socks5RepCmdUnsupp   = 0x07
	socks5RepAddrUnsupp  = 0x08
)

func (s *Server) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	// 1. Greeting: VER | NMETHODS | METHODS...
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != socks5Version {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	needAuth := s.authEnabled()
	chosen := byte(socks5AuthNoAccept)
	for _, m := range methods {
		if needAuth && m == socks5AuthUserPass {
			chosen = socks5AuthUserPass
			break
		}
		if !needAuth && m == socks5AuthNone {
			chosen = socks5AuthNone
			break
		}
	}
	if _, err := conn.Write([]byte{socks5Version, chosen}); err != nil || chosen == socks5AuthNoAccept {
		return
	}

	// 2. Optional RFC 1929 Username/Password authentication.
	if chosen == socks5AuthUserPass {
		if !s.handleSOCKS5UserPass(conn, br) {
			return
		}
	}

	// 3. Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != socks5Version {
		return
	}
	if reqHdr[1] != socks5CmdConnect {
		_ = writeSOCKS5Reply(conn, socks5RepCmdUnsupp, protocol.TargetAddr{Type: protocol.AddrTypeIPv4, Host: "0.0.0.0", Port: 0})
		return
	}

	target, err := readSOCKS5Addr(br, reqHdr[3])
	if err != nil {
		_ = writeSOCKS5Reply(conn, socks5RepAddrUnsupp, protocol.TargetAddr{Type: protocol.AddrTypeIPv4, Host: "0.0.0.0", Port: 0})
		return
	}

	dialCtx, cancel := context.WithTimeout(s.ctx, s.cfg.DialTimeout)
	st, boundAddr, err := s.dialer.OpenStream(dialCtx, target)
	cancel()
	if err != nil {
		s.logf("socks5 %s -> %s failed: %v", conn.RemoteAddr(), target, err)
		_ = writeSOCKS5Reply(conn, mapOpenErrToSOCKS5(err), protocol.TargetAddr{Type: protocol.AddrTypeIPv4, Host: "0.0.0.0", Port: 0})
		return
	}

	if err := writeSOCKS5Reply(conn, socks5RepSuccess, boundAddr); err != nil {
		_ = st.Reset(err)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	s.logf("socks5 %s -> %s (stream %d)", conn.RemoteAddr(), target, st.ID())

	pipeConnAndStream(conn, br, st)
}

func (s *Server) handleSOCKS5UserPass(conn net.Conn, br *bufio.Reader) bool {
	var verLen [2]byte
	if _, err := io.ReadFull(br, verLen[:]); err != nil || verLen[0] != socks5UserPassVer {
		return false
	}
	uBuf := make([]byte, int(verLen[1]))
	if _, err := io.ReadFull(br, uBuf); err != nil {
		return false
	}
	pLen, err := br.ReadByte()
	if err != nil {
		return false
	}
	pBuf := make([]byte, int(pLen))
	if _, err := io.ReadFull(br, pBuf); err != nil {
		return false
	}
	if !s.checkCredentials(string(uBuf), string(pBuf)) {
		_, _ = conn.Write([]byte{socks5UserPassVer, 0x01})
		return false
	}
	_, err = conn.Write([]byte{socks5UserPassVer, 0x00})
	return err == nil
}

func readSOCKS5Addr(r *bufio.Reader, atyp byte) (protocol.TargetAddr, error) {
	var target protocol.TargetAddr
	switch atyp {
	case protocol.AddrTypeIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return target, err
		}
		target.Type = protocol.AddrTypeIPv4
		target.Host = net.IP(ip[:]).String()

	case protocol.AddrTypeIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return target, err
		}
		target.Type = protocol.AddrTypeIPv6
		target.Host = net.IP(ip[:]).String()

	case protocol.AddrTypeDomain:
		dlen, err := r.ReadByte()
		if err != nil || dlen == 0 {
			return target, errors.New("invalid domain length")
		}
		dom := make([]byte, int(dlen))
		if _, err := io.ReadFull(r, dom); err != nil {
			return target, err
		}
		target.Type = protocol.AddrTypeDomain
		target.Host = string(dom)

	default:
		return target, errors.New("unsupported address type")
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return target, err
	}
	target.Port = binary.BigEndian.Uint16(portBuf[:])
	if target.Port == 0 {
		return target, errors.New("invalid destination port 0")
	}
	return target, nil
}

func writeSOCKS5Reply(w io.Writer, rep byte, bound protocol.TargetAddr) error {
	addrBytes, err := protocol.EncodeOpenBody(bound)
	if err != nil {
		addrBytes = []byte{protocol.AddrTypeIPv4, 0, 0, 0, 0, 0, 0}
	}
	reply := make([]byte, 3+len(addrBytes))
	reply[0] = socks5Version
	reply[1] = rep
	reply[2] = 0x00
	copy(reply[3:], addrBytes)
	_, err = w.Write(reply)
	return err
}

func mapOpenErrToSOCKS5(err error) byte {
	var oe *session.OpenError
	if errors.As(err, &oe) {
		switch oe.Code {
		case protocol.ErrCodeNotAllowed:
			return socks5RepNotAllowed
		case protocol.ErrCodeNetworkUnreachable:
			return socks5RepNetUnreach
		case protocol.ErrCodeHostUnreachable:
			return socks5RepHostUnreach
		case protocol.ErrCodeConnRefused:
			return socks5RepConnRefused
		case protocol.ErrCodeUnsupportedAddr:
			return socks5RepAddrUnsupp
		}
	}
	return socks5RepGeneral
}
