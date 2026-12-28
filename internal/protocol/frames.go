package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// Address types matching SOCKS5 / RIFT OPEN frame encoding.
const (
	AddrTypeIPv4   uint8 = 1
	AddrTypeDomain uint8 = 3
	AddrTypeIPv6   uint8 = 4
)

// Open error codes sent in OPEN_ERR frames.
const (
	ErrCodeGeneral            uint8 = 1
	ErrCodeNotAllowed         uint8 = 2
	ErrCodeNetworkUnreachable uint8 = 3
	ErrCodeHostUnreachable    uint8 = 4
	ErrCodeConnRefused        uint8 = 5
	ErrCodeTimeout            uint8 = 6
	ErrCodeUnsupportedAddr    uint8 = 8
)

var (
	ErrMalformedFrame = errors.New("rift: malformed frame payload")
	ErrInvalidAddress = errors.New("rift: invalid target address")
)

// TargetAddr represents a remote TCP destination (IPv4, IPv6, or domain + port).
type TargetAddr struct {
	Type uint8
	Host string // IP string or domain name
	Port uint16
}

func (a TargetAddr) String() string {
	return net.JoinHostPort(a.Host, fmt.Sprintf("%d", a.Port))
}

// ParseTargetAddr converts a host and port into a TargetAddr.
func ParseTargetAddr(host string, port uint16) (TargetAddr, error) {
	if host == "" {
		return TargetAddr{}, ErrInvalidAddress
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return TargetAddr{Type: AddrTypeIPv4, Host: ip4.String(), Port: port}, nil
		}
		return TargetAddr{Type: AddrTypeIPv6, Host: ip.To16().String(), Port: port}, nil
	}
	if len(host) > 255 {
		return TargetAddr{}, fmt.Errorf("%w: domain too long (%d)", ErrInvalidAddress, len(host))
	}
	return TargetAddr{Type: AddrTypeDomain, Host: host, Port: port}, nil
}

// EncodeSequencedPayload prefixes a 4-byte StreamSeq onto body.
func EncodeSequencedPayload(seq uint32, body []byte) []byte {
	out := make([]byte, StreamSeqOverhead+len(body))
	binary.BigEndian.PutUint32(out[0:4], seq)
	copy(out[4:], body)
	return out
}

// DecodeSequencedPayload splits a 4-byte StreamSeq and body from payload.
func DecodeSequencedPayload(payload []byte) (uint32, []byte, error) {
	if len(payload) < StreamSeqOverhead {
		return 0, nil, ErrMalformedFrame
	}
	return binary.BigEndian.Uint32(payload[0:4]), payload[4:], nil
}

// EncodeOpenBody encodes TargetAddr for an OPEN or OPEN_OK frame body (without StreamSeq).
func EncodeOpenBody(addr TargetAddr) ([]byte, error) {
	switch addr.Type {
	case AddrTypeIPv4:
		ip := net.ParseIP(addr.Host).To4()
		if ip == nil {
			return nil, ErrInvalidAddress
		}
		out := make([]byte, 1+4+2)
		out[0] = AddrTypeIPv4
		copy(out[1:5], ip)
		binary.BigEndian.PutUint16(out[5:7], addr.Port)
		return out, nil

	case AddrTypeIPv6:
		ip := net.ParseIP(addr.Host).To16()
		if ip == nil {
			return nil, ErrInvalidAddress
		}
		out := make([]byte, 1+16+2)
		out[0] = AddrTypeIPv6
		copy(out[1:17], ip)
		binary.BigEndian.PutUint16(out[17:19], addr.Port)
		return out, nil

	case AddrTypeDomain:
		if len(addr.Host) == 0 || len(addr.Host) > 255 {
			return nil, ErrInvalidAddress
		}
		out := make([]byte, 1+1+len(addr.Host)+2)
		out[0] = AddrTypeDomain
		out[1] = uint8(len(addr.Host))
		copy(out[2:2+len(addr.Host)], addr.Host)
		binary.BigEndian.PutUint16(out[2+len(addr.Host):], addr.Port)
		return out, nil

	default:
		return nil, ErrInvalidAddress
	}
}

// DecodeOpenBody decodes TargetAddr from an OPEN or OPEN_OK frame body.
func DecodeOpenBody(b []byte) (TargetAddr, error) {
	if len(b) < 1 {
		return TargetAddr{}, ErrMalformedFrame
	}
	switch b[0] {
	case AddrTypeIPv4:
		if len(b) != 1+4+2 {
			return TargetAddr{}, ErrMalformedFrame
		}
		ip := net.IP(make([]byte, 4))
		copy(ip, b[1:5])
		return TargetAddr{
			Type: AddrTypeIPv4,
			Host: ip.String(),
			Port: binary.BigEndian.Uint16(b[5:7]),
		}, nil

	case AddrTypeIPv6:
		if len(b) != 1+16+2 {
			return TargetAddr{}, ErrMalformedFrame
		}
		ip := net.IP(make([]byte, 16))
		copy(ip, b[1:17])
		return TargetAddr{
			Type: AddrTypeIPv6,
			Host: ip.String(),
			Port: binary.BigEndian.Uint16(b[17:19]),
		}, nil

	case AddrTypeDomain:
		if len(b) < 2 {
			return TargetAddr{}, ErrMalformedFrame
		}
		dlen := int(b[1])
		if dlen == 0 || len(b) != 2+dlen+2 {
			return TargetAddr{}, ErrMalformedFrame
		}
		return TargetAddr{
			Type: AddrTypeDomain,
			Host: string(b[2 : 2+dlen]),
			Port: binary.BigEndian.Uint16(b[2+dlen : 4+dlen]),
		}, nil

	default:
		return TargetAddr{}, ErrInvalidAddress
	}
}

// EncodeOpenErrBody encodes an OPEN_ERR frame body (1-byte code + UTF-8 reason).
func EncodeOpenErrBody(code uint8, reason string) []byte {
	if len(reason) > 200 {
		reason = reason[:200]
	}
	out := make([]byte, 1+len(reason))
	out[0] = code
	copy(out[1:], reason)
	return out
}

// DecodeOpenErrBody decodes an OPEN_ERR frame body.
func DecodeOpenErrBody(b []byte) (uint8, string, error) {
	if len(b) < 1 {
		return 0, "", ErrMalformedFrame
	}
	return b[0], string(b[1:]), nil
}

// AckPayload carries selective acknowledgment metadata inside an ACK packet.
type AckPayload struct {
	SACKMask uint64 // Bit i (0..63) confirms receipt of (Header.AckNumber + 1 + i)
}

func EncodeAckPayload(a AckPayload) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, a.SACKMask)
	return out
}

func DecodeAckPayload(b []byte) (AckPayload, error) {
	if len(b) != 8 {
		return AckPayload{}, ErrMalformedFrame
	}
	return AckPayload{SACKMask: binary.BigEndian.Uint64(b)}, nil
}

// PulsePayload carries a Layer-3 heartbeat / RTT measurement token (ICMP Echo's successor).
type PulsePayload struct {
	Seq       uint32
	Timestamp int64 // monotonic / unix nanoseconds echoed verbatim by responder
}

func EncodePulsePayload(p PulsePayload) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint32(out[0:4], p.Seq)
	binary.BigEndian.PutUint64(out[4:12], uint64(p.Timestamp))
	return out
}

func DecodePulsePayload(b []byte) (PulsePayload, error) {
	if len(b) != 12 {
		return PulsePayload{}, ErrMalformedFrame
	}
	return PulsePayload{
		Seq:       binary.BigEndian.Uint32(b[0:4]),
		Timestamp: int64(binary.BigEndian.Uint64(b[4:12])),
	}, nil
}
