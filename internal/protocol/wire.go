package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// DefaultIPProto is RFC 3692 experimental IP protocol number 253.
	// RIFT operates directly atop IPv4/IPv6 using raw IP sockets just like ICMP (proto 1).
	DefaultIPProto = 253

	// Version is the RIFT wire protocol version (4-bit field).
	Version uint8 = 1

	// HeaderSize is the fixed size in bytes of a RIFT Layer-3 packet header.
	//
	// Wire layout (20 bytes, network byte order / big-endian):
	//
	//  0                   1                   2                   3
	//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
	// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	// | Ver|  Type    |     Flags     |      RFC 1071 Checksum        |
	// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	// |         Session ID            |          Stream ID            |
	// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	// |                        Packet Number                          |
	// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	// |                        Ack Number                             |
	// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	// |          Window               |         Payload Len           |
	// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	HeaderSize = 20

	// DefaultMTU is the default conservative IP packet MTU (safe over Ethernet, PPPoE, and VPNs).
	DefaultMTU = 1420

	// IPv4HeaderOverhead is the standard IPv4 header size without options.
	IPv4HeaderOverhead = 20

	// AEADTagSize is the AES-256-GCM authentication tag size.
	AEADTagSize = 16

	// StreamSeqOverhead is the 4-byte per-stream sequence number prepended to sequenced frames.
	StreamSeqOverhead = 4

	// MaxPacketSize is the hard upper bound on a single RIFT wire packet.
	MaxPacketSize = 65507
)

// PacketType identifies the RIFT Layer-3 message type (4-bit field, 0..15).
type PacketType uint8

const (
	TypeHello      PacketType = 0x1 // Client -> Server handshake initiation (X25519 + PSK MAC)
	TypeWelcome    PacketType = 0x2 // Server -> Client handshake response (X25519 + SessionID + MAC)
	TypeData       PacketType = 0x3 // Encrypted reliable stream data frame
	TypeAck        PacketType = 0x4 // Encrypted stream ACK + 64-bit SACK bitmap + window update
	TypeOpen       PacketType = 0x5 // Encrypted stream open request (target host:port)
	TypeOpenOK     PacketType = 0x6 // Encrypted stream open confirmation
	TypeOpenErr    PacketType = 0x7 // Encrypted stream open error
	TypeFin        PacketType = 0x8 // Encrypted stream graceful half-close
	TypeRst        PacketType = 0x9 // Encrypted stream immediate reset
	TypePulse      PacketType = 0xA // Encrypted Layer-3 RTT / keepalive probe (ICMP Echo successor)
	TypePulseReply PacketType = 0xB // Encrypted Layer-3 RTT / keepalive reply
	TypeClose      PacketType = 0xC // Encrypted graceful session teardown
)

func (t PacketType) String() string {
	switch t {
	case TypeHello:
		return "HELLO"
	case TypeWelcome:
		return "WELCOME"
	case TypeData:
		return "DATA"
	case TypeAck:
		return "ACK"
	case TypeOpen:
		return "OPEN"
	case TypeOpenOK:
		return "OPEN_OK"
	case TypeOpenErr:
		return "OPEN_ERR"
	case TypeFin:
		return "FIN"
	case TypeRst:
		return "RST"
	case TypePulse:
		return "PULSE"
	case TypePulseReply:
		return "PULSE_REPLY"
	case TypeClose:
		return "CLOSE"
	default:
		return fmt.Sprintf("UNKNOWN(0x%x)", uint8(t))
	}
}

// Header flag bits (8-bit field, analogous to ICMP Code).
const (
	FlagEncrypted  uint8 = 1 << 0 // Payload is AES-256-GCM encrypted with header AAD
	FlagPiggyAck   uint8 = 1 << 1 // Header AckNumber carries a valid cumulative stream ACK
	FlagRetransmit uint8 = 1 << 2 // Packet carries a retransmitted frame (excluded from RTT via Karn's rule)
	FlagNeedAck    uint8 = 1 << 3 // Request an immediate ACK (used for tail/probe/zero-window recovery)
	FlagFromServer uint8 = 1 << 7 // Direction bit: 0 = Client->Server, 1 = Server->Client (prevents loopback echo)
)

var (
	ErrPacketTooShort    = errors.New("rift: packet shorter than header")
	ErrUnsupportedVer    = errors.New("rift: unsupported protocol version")
	ErrInvalidChecksum   = errors.New("rift: RFC 1071 checksum mismatch")
	ErrLengthMismatch    = errors.New("rift: payload length mismatch")
	ErrPayloadTooLarge   = errors.New("rift: payload exceeds uint16 max length")
	ErrInvalidPacketType = errors.New("rift: invalid packet type")
)

// Header represents the decoded 20-byte RIFT Layer-3 packet header.
type Header struct {
	Version      uint8
	Type         PacketType
	Flags        uint8
	Checksum     uint16
	SessionID    uint16
	StreamID     uint16
	PacketNumber uint32
	AckNumber    uint32
	Window       uint16
	PayloadLen   uint16
}

// InternetChecksum computes the RFC 1071 one's-complement checksum over data,
// using the exact same algorithm as ICMP (RFC 792) and IPv4 headers.
func InternetChecksum(data []byte) uint16 {
	var sum uint32
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// VerifyChecksum returns true if data has a valid RFC 1071 checksum embedded in it.
func VerifyChecksum(data []byte) bool {
	return InternetChecksum(data) == 0
}

// MarshalHeader encodes h into dst (which must be at least HeaderSize bytes) with
// the checksum field set to zero. Used both for AAD construction and wire encoding.
func MarshalHeaderZeroChecksum(dst []byte, h Header) {
	ver := h.Version
	if ver == 0 {
		ver = Version
	}
	dst[0] = (ver << 4) | (uint8(h.Type) & 0x0F)
	dst[1] = h.Flags
	dst[2] = 0
	dst[3] = 0
	binary.BigEndian.PutUint16(dst[4:6], h.SessionID)
	binary.BigEndian.PutUint16(dst[6:8], h.StreamID)
	binary.BigEndian.PutUint32(dst[8:12], h.PacketNumber)
	binary.BigEndian.PutUint32(dst[12:16], h.AckNumber)
	binary.BigEndian.PutUint16(dst[16:18], h.Window)
	binary.BigEndian.PutUint16(dst[18:20], h.PayloadLen)
}

// EncodePacket serializes a RIFT header and payload into a wire packet and
// fills in the RFC 1071 Internet Checksum across the full packet.
func EncodePacket(h Header, payload []byte) ([]byte, error) {
	if len(payload) > 0xFFFF {
		return nil, ErrPayloadTooLarge
	}
	if h.Version == 0 {
		h.Version = Version
	}
	h.PayloadLen = uint16(len(payload))

	pkt := make([]byte, HeaderSize+len(payload))
	MarshalHeaderZeroChecksum(pkt[:HeaderSize], h)
	copy(pkt[HeaderSize:], payload)

	csum := InternetChecksum(pkt)
	binary.BigEndian.PutUint16(pkt[2:4], csum)
	return pkt, nil
}

// DecodePacket validates the RFC 1071 checksum and decodes a RIFT packet into
// its header and a slice pointing to the raw payload bytes within pkt.
func DecodePacket(pkt []byte) (Header, []byte, error) {
	if len(pkt) < HeaderSize {
		return Header{}, nil, ErrPacketTooShort
	}

	ver := pkt[0] >> 4
	if ver != Version {
		return Header{}, nil, fmt.Errorf("%w: got %d", ErrUnsupportedVer, ver)
	}

	payloadLen := binary.BigEndian.Uint16(pkt[18:20])
	totalLen := HeaderSize + int(payloadLen)
	if len(pkt) < totalLen {
		return Header{}, nil, fmt.Errorf("%w: header claims %d bytes, packet has %d", ErrLengthMismatch, totalLen, len(pkt))
	}
	// Trim any trailing link-layer padding beyond declared totalLen before checksum verification.
	wire := pkt[:totalLen]
	if !VerifyChecksum(wire) {
		return Header{}, nil, ErrInvalidChecksum
	}

	h := Header{
		Version:      ver,
		Type:         PacketType(pkt[0] & 0x0F),
		Flags:        pkt[1],
		Checksum:     binary.BigEndian.Uint16(pkt[2:4]),
		SessionID:    binary.BigEndian.Uint16(pkt[4:6]),
		StreamID:     binary.BigEndian.Uint16(pkt[6:8]),
		PacketNumber: binary.BigEndian.Uint32(pkt[8:12]),
		AckNumber:    binary.BigEndian.Uint32(pkt[12:16]),
		Window:       binary.BigEndian.Uint16(pkt[16:18]),
		PayloadLen:   payloadLen,
	}
	if h.Type < TypeHello || h.Type > TypeClose {
		return Header{}, nil, fmt.Errorf("%w: 0x%x", ErrInvalidPacketType, uint8(h.Type))
	}
	return h, wire[HeaderSize:], nil
}

// MaxChunkSize calculates the maximum stream application data bytes per DATA packet for an MTU.
func MaxChunkSize(mtu int) int {
	overhead := IPv4HeaderOverhead + HeaderSize + StreamSeqOverhead + AEADTagSize
	chunk := mtu - overhead
	if chunk < 256 {
		return 256
	}
	if chunk > 60000 {
		return 60000
	}
	return chunk
}

// Modular 32-bit sequence number comparisons (RFC 1982 serial number arithmetic).
func SeqLT(a, b uint32) bool { return int32(a-b) < 0 }
func SeqLE(a, b uint32) bool { return int32(a-b) <= 0 }
func SeqGT(a, b uint32) bool { return int32(a-b) > 0 }
func SeqGE(a, b uint32) bool { return int32(a-b) >= 0 }
