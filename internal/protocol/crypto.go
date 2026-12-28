package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	// HandshakePayloadSizes
	PubKeySize       = 32
	RandomSize       = 16
	MACSize          = 32
	HelloPayloadSize = PubKeySize + RandomSize + 8 + MACSize // 88 bytes
	WelcomeSize      = PubKeySize + RandomSize + MACSize     // 80 bytes

	// HandshakeMaxSkew is the maximum allowed clock skew for HELLO anti-replay timestamps.
	HandshakeMaxSkew = 120 * time.Second

	// MaxPacketNumber guards against 32-bit nonce counter wraparound.
	MaxPacketNumber uint32 = 0xFFFFFFF0

	replayWindowWords = 32
	replayWindowBits  = replayWindowWords * 64 // 2048 packets
)

var (
	ErrAuthFailed             = errors.New("rift: packet authentication failed")
	ErrReplayDetected         = errors.New("rift: replayed or expired packet number")
	ErrUnencryptedPacket      = errors.New("rift: expected encrypted packet")
	ErrInvalidTimestamp       = errors.New("rift: handshake timestamp outside allowed skew")
	ErrPacketNumberExhausted  = errors.New("rift: session packet number space exhausted")
	ErrEmptyPSK               = errors.New("rift: pre-shared key cannot be empty")
	ErrInvalidHandshakeLength = errors.New("rift: invalid handshake payload length")
)

// deriveAuthKey derives a domain-separated HMAC key from the user's PSK.
func deriveAuthKey(psk []byte) []byte {
	h := sha256.New()
	h.Write([]byte("rift-v1-psk-auth:"))
	h.Write(psk)
	return h.Sum(nil)
}

// HelloMessage represents a decoded client HELLO handshake payload.
type HelloMessage struct {
	ClientPub    [PubKeySize]byte
	ClientRandom [RandomSize]byte
	Timestamp    int64
	MAC          [MACSize]byte
}

// WelcomeMessage represents a decoded server WELCOME handshake payload.
type WelcomeMessage struct {
	ServerPub    [PubKeySize]byte
	ServerRandom [RandomSize]byte
	MAC          [MACSize]byte
}

func computeHelloMAC(psk []byte, hdr Header, pub [PubKeySize]byte, rnd [RandomSize]byte, ts int64) [MACSize]byte {
	var hdrBuf [HeaderSize]byte
	hdr.PayloadLen = HelloPayloadSize
	MarshalHeaderZeroChecksum(hdrBuf[:], hdr)

	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(ts))

	mac := hmac.New(sha256.New, deriveAuthKey(psk))
	mac.Write([]byte("RIFT-V1-HELLO"))
	mac.Write(hdrBuf[:])
	mac.Write(pub[:])
	mac.Write(rnd[:])
	mac.Write(tsBuf[:])
	var out [MACSize]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func computeWelcomeMAC(psk []byte, hdr Header, clientPub [PubKeySize]byte, clientRnd [RandomSize]byte, serverPub [PubKeySize]byte, serverRnd [RandomSize]byte) [MACSize]byte {
	var hdrBuf [HeaderSize]byte
	hdr.PayloadLen = WelcomeSize
	MarshalHeaderZeroChecksum(hdrBuf[:], hdr)

	mac := hmac.New(sha256.New, deriveAuthKey(psk))
	mac.Write([]byte("RIFT-V1-WELCOME"))
	mac.Write(hdrBuf[:])
	mac.Write(clientPub[:])
	mac.Write(clientRnd[:])
	mac.Write(serverPub[:])
	mac.Write(serverRnd[:])
	var out [MACSize]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// BuildHello constructs an authenticated HELLO wire packet and returns the wire bytes,
// ephemeral X25519 private key, client random, and handshake ID (Header.PacketNumber).
func BuildHello(psk []byte, now time.Time) (wire []byte, priv *ecdh.PrivateKey, clientRnd [RandomSize]byte, handshakeID uint32, err error) {
	if len(psk) == 0 {
		return nil, nil, clientRnd, 0, ErrEmptyPSK
	}
	priv, err = ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, clientRnd, 0, err
	}
	if _, err = io.ReadFull(rand.Reader, clientRnd[:]); err != nil {
		return nil, nil, clientRnd, 0, err
	}
	var idBuf [4]byte
	if _, err = io.ReadFull(rand.Reader, idBuf[:]); err != nil {
		return nil, nil, clientRnd, 0, err
	}
	handshakeID = binary.BigEndian.Uint32(idBuf[:])
	if handshakeID == 0 {
		handshakeID = 1
	}

	var pub [PubKeySize]byte
	copy(pub[:], priv.PublicKey().Bytes())
	ts := now.Unix()

	hdr := Header{
		Version:      Version,
		Type:         TypeHello,
		Flags:        0, // Client -> Server
		SessionID:    0,
		StreamID:     0,
		PacketNumber: handshakeID,
		PayloadLen:   HelloPayloadSize,
	}
	mac := computeHelloMAC(psk, hdr, pub, clientRnd, ts)

	payload := make([]byte, HelloPayloadSize)
	copy(payload[0:32], pub[:])
	copy(payload[32:48], clientRnd[:])
	binary.BigEndian.PutUint64(payload[48:56], uint64(ts))
	copy(payload[56:88], mac[:])

	wire, err = EncodePacket(hdr, payload)
	return wire, priv, clientRnd, handshakeID, err
}

// ParseAndVerifyHello validates a received HELLO packet against the PSK and current wall clock.
func ParseAndVerifyHello(psk []byte, hdr Header, payload []byte, now time.Time) (HelloMessage, error) {
	if len(psk) == 0 {
		return HelloMessage{}, ErrEmptyPSK
	}
	if hdr.Type != TypeHello || (hdr.Flags&FlagFromServer) != 0 {
		return HelloMessage{}, ErrAuthFailed
	}
	if len(payload) != HelloPayloadSize {
		return HelloMessage{}, ErrInvalidHandshakeLength
	}

	var msg HelloMessage
	copy(msg.ClientPub[:], payload[0:32])
	copy(msg.ClientRandom[:], payload[32:48])
	msg.Timestamp = int64(binary.BigEndian.Uint64(payload[48:56]))
	copy(msg.MAC[:], payload[56:88])

	expected := computeHelloMAC(psk, hdr, msg.ClientPub, msg.ClientRandom, msg.Timestamp)
	if !hmac.Equal(msg.MAC[:], expected[:]) {
		return HelloMessage{}, ErrAuthFailed
	}

	skew := now.Sub(time.Unix(msg.Timestamp, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > HandshakeMaxSkew {
		return HelloMessage{}, fmt.Errorf("%w: skew=%v", ErrInvalidTimestamp, skew)
	}
	return msg, nil
}

// BuildWelcome constructs a server WELCOME wire packet and derives the server-side CipherSuite.
func BuildWelcome(psk []byte, sessionID uint16, handshakeID uint32, hello HelloMessage) (wire []byte, cs *CipherSuite, err error) {
	if len(psk) == 0 {
		return nil, nil, ErrEmptyPSK
	}
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	clientPub, err := ecdh.X25519().NewPublicKey(hello.ClientPub[:])
	if err != nil {
		return nil, nil, fmt.Errorf("rift: invalid client X25519 key: %w", err)
	}
	shared, err := serverPriv.ECDH(clientPub)
	if err != nil {
		return nil, nil, err
	}

	var serverRnd [RandomSize]byte
	if _, err = io.ReadFull(rand.Reader, serverRnd[:]); err != nil {
		return nil, nil, err
	}
	var serverPub [PubKeySize]byte
	copy(serverPub[:], serverPriv.PublicKey().Bytes())

	hdr := Header{
		Version:      Version,
		Type:         TypeWelcome,
		Flags:        FlagFromServer,
		SessionID:    sessionID,
		StreamID:     0,
		PacketNumber: handshakeID,
		PayloadLen:   WelcomeSize,
	}
	mac := computeWelcomeMAC(psk, hdr, hello.ClientPub, hello.ClientRandom, serverPub, serverRnd)

	payload := make([]byte, WelcomeSize)
	copy(payload[0:32], serverPub[:])
	copy(payload[32:48], serverRnd[:])
	copy(payload[48:80], mac[:])

	wire, err = EncodePacket(hdr, payload)
	if err != nil {
		return nil, nil, err
	}

	cs, err = DeriveCipherSuite(shared, psk, hello.ClientRandom, serverRnd, sessionID, true)
	clear(shared)
	if err != nil {
		return nil, nil, err
	}
	return wire, cs, nil
}

// ParseAndVerifyWelcome verifies a server WELCOME packet and derives the client-side CipherSuite.
func ParseAndVerifyWelcome(psk []byte, clientPriv *ecdh.PrivateKey, clientRnd [RandomSize]byte, expectedHandshakeID uint32, hdr Header, payload []byte) (uint16, *CipherSuite, error) {
	if len(psk) == 0 {
		return 0, nil, ErrEmptyPSK
	}
	if hdr.Type != TypeWelcome || (hdr.Flags&FlagFromServer) == 0 || hdr.PacketNumber != expectedHandshakeID || hdr.SessionID == 0 {
		return 0, nil, ErrAuthFailed
	}
	if len(payload) != WelcomeSize {
		return 0, nil, ErrInvalidHandshakeLength
	}

	var msg WelcomeMessage
	copy(msg.ServerPub[:], payload[0:32])
	copy(msg.ServerRandom[:], payload[32:48])
	copy(msg.MAC[:], payload[48:80])

	var clientPub [PubKeySize]byte
	copy(clientPub[:], clientPriv.PublicKey().Bytes())

	expected := computeWelcomeMAC(psk, hdr, clientPub, clientRnd, msg.ServerPub, msg.ServerRandom)
	if !hmac.Equal(msg.MAC[:], expected[:]) {
		return 0, nil, ErrAuthFailed
	}

	serverPub, err := ecdh.X25519().NewPublicKey(msg.ServerPub[:])
	if err != nil {
		return 0, nil, fmt.Errorf("rift: invalid server X25519 key: %w", err)
	}
	shared, err := clientPriv.ECDH(serverPub)
	if err != nil {
		return 0, nil, err
	}

	cs, err := DeriveCipherSuite(shared, psk, clientRnd, msg.ServerRandom, hdr.SessionID, false)
	clear(shared)
	if err != nil {
		return 0, nil, err
	}
	return hdr.SessionID, cs, nil
}

// CipherSuite holds directional AES-256-GCM AEAD ciphers, IV prefixes, and replay protection.
type CipherSuite struct {
	isServer   bool
	txAEAD     cipher.AEAD
	rxAEAD     cipher.AEAD
	txIVPrefix [4]byte
	rxIVPrefix [4]byte
	replay     ReplayWindow
}

// DeriveCipherSuite uses HKDF-SHA256 over (ECDH shared secret || PSK) to produce
// distinct client-to-server and server-to-client AES-256-GCM keys and IV prefixes.
func DeriveCipherSuite(sharedSecret, psk []byte, clientRnd, serverRnd [RandomSize]byte, sessionID uint16, isServer bool) (*CipherSuite, error) {
	ikm := make([]byte, len(sharedSecret)+len(psk))
	defer clear(ikm)
	copy(ikm, sharedSecret)
	copy(ikm[len(sharedSecret):], psk)

	salt := make([]byte, RandomSize*2)
	copy(salt[0:RandomSize], clientRnd[:])
	copy(salt[RandomSize:], serverRnd[:])

	var infoBuf [14]byte
	copy(infoBuf[0:12], "rift-v1-keys")
	binary.BigEndian.PutUint16(infoBuf[12:14], sessionID)

	material, err := hkdf.Key(sha256.New, ikm, salt, string(infoBuf[:]), 72)
	if err != nil {
		return nil, err
	}
	defer clear(material)

	c2sKey := material[0:32]
	s2cKey := material[32:64]
	c2sIV := material[64:68]
	s2cIV := material[68:72]

	c2sBlock, err := aes.NewCipher(c2sKey)
	if err != nil {
		return nil, err
	}
	c2sAEAD, err := cipher.NewGCM(c2sBlock)
	if err != nil {
		return nil, err
	}

	s2cBlock, err := aes.NewCipher(s2cKey)
	if err != nil {
		return nil, err
	}
	s2cAEAD, err := cipher.NewGCM(s2cBlock)
	if err != nil {
		return nil, err
	}

	cs := &CipherSuite{isServer: isServer}
	if isServer {
		cs.txAEAD = s2cAEAD
		cs.rxAEAD = c2sAEAD
		copy(cs.txIVPrefix[:], s2cIV)
		copy(cs.rxIVPrefix[:], c2sIV)
	} else {
		cs.txAEAD = c2sAEAD
		cs.rxAEAD = s2cAEAD
		copy(cs.txIVPrefix[:], c2sIV)
		copy(cs.rxIVPrefix[:], s2cIV)
	}
	return cs, nil
}

func makeNonce(ivPrefix [4]byte, pktNum uint32) [12]byte {
	var nonce [12]byte
	copy(nonce[0:4], ivPrefix[:])
	// bytes 4..7 remain 0x00000000
	binary.BigEndian.PutUint32(nonce[8:12], pktNum)
	return nonce
}

// SealPacket encrypts plaintext with AES-256-GCM using the 20-byte header (zero checksum) as AAD,
// and encodes the complete wire packet with its RFC 1071 Internet Checksum.
// Caller must supply a strictly monotonic, non-zero PacketNumber (< MaxPacketNumber).
func (cs *CipherSuite) SealPacket(h Header, plaintext []byte) ([]byte, error) {
	if h.PacketNumber == 0 || h.PacketNumber >= MaxPacketNumber {
		return nil, ErrPacketNumberExhausted
	}
	if len(plaintext)+AEADTagSize > 0xFFFF {
		return nil, ErrPayloadTooLarge
	}

	h.Version = Version
	h.Flags |= FlagEncrypted
	if cs.isServer {
		h.Flags |= FlagFromServer
	} else {
		h.Flags &^= FlagFromServer
	}
	h.PayloadLen = uint16(len(plaintext) + AEADTagSize)

	var aad [HeaderSize]byte
	MarshalHeaderZeroChecksum(aad[:], h)

	nonce := makeNonce(cs.txIVPrefix, h.PacketNumber)
	ciphertext := cs.txAEAD.Seal(nil, nonce[:], plaintext, aad[:])

	return EncodePacket(h, ciphertext)
}

// OpenPacket verifies replay eligibility, decrypts and authenticates an encrypted RIFT packet,
// and only advances the anti-replay window after AEAD verification succeeds.
func (cs *CipherSuite) OpenPacket(h Header, ciphertext []byte) ([]byte, error) {
	if (h.Flags & FlagEncrypted) == 0 {
		return nil, ErrUnencryptedPacket
	}
	// Verify direction matches expected peer.
	fromServer := (h.Flags & FlagFromServer) != 0
	if cs.isServer && fromServer {
		return nil, ErrAuthFailed
	}
	if !cs.isServer && !fromServer {
		return nil, ErrAuthFailed
	}
	if h.PacketNumber == 0 {
		return nil, ErrReplayDetected
	}
	if !cs.replay.Check(h.PacketNumber) {
		return nil, ErrReplayDetected
	}

	var aad [HeaderSize]byte
	MarshalHeaderZeroChecksum(aad[:], h)

	nonce := makeNonce(cs.rxIVPrefix, h.PacketNumber)
	plaintext, err := cs.rxAEAD.Open(nil, nonce[:], ciphertext, aad[:])
	if err != nil {
		return nil, ErrAuthFailed
	}

	// Commit to replay window ONLY after cryptographic authentication succeeds.
	if !cs.replay.Accept(h.PacketNumber) {
		return nil, ErrReplayDetected
	}
	return plaintext, nil
}

// ReplayWindow implements a 2048-bit sliding anti-replay window (RFC 6479 style).
type ReplayWindow struct {
	mu          sync.Mutex
	initialized bool
	maxSeq      uint32
	bitmap      [replayWindowWords]uint64
}

// Check returns true if seq is not a known duplicate and not older than the 2048-packet window.
func (w *ReplayWindow) Check(seq uint32) bool {
	if seq == 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.checkLocked(seq)
}

func (w *ReplayWindow) checkLocked(seq uint32) bool {
	if !w.initialized {
		return true
	}
	if seq > w.maxSeq {
		return true
	}
	diff := w.maxSeq - seq
	if diff >= replayWindowBits {
		return false
	}
	word := diff / 64
	bit := diff % 64
	return (w.bitmap[word] & (uint64(1) << bit)) == 0
}

// Accept records seq as seen if valid; returns false if already seen or too old.
func (w *ReplayWindow) Accept(seq uint32) bool {
	if seq == 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.initialized {
		w.initialized = true
		w.maxSeq = seq
		w.bitmap[0] = 1
		return true
	}
	if seq > w.maxSeq {
		shift := seq - w.maxSeq
		if shift >= replayWindowBits {
			w.bitmap = [replayWindowWords]uint64{}
		} else {
			wordShift := int(shift / 64)
			bitShift := uint(shift % 64)
			for i := replayWindowWords - 1; i >= 0; i-- {
				var v uint64
				src := i - wordShift
				if src >= 0 {
					v = w.bitmap[src] << bitShift
					if bitShift > 0 && src-1 >= 0 {
						v |= w.bitmap[src-1] >> (64 - bitShift)
					}
				}
				w.bitmap[i] = v
			}
		}
		w.bitmap[0] |= 1
		w.maxSeq = seq
		return true
	}

	diff := w.maxSeq - seq
	if diff >= replayWindowBits {
		return false
	}
	word := diff / 64
	bit := diff % 64
	mask := uint64(1) << bit
	if (w.bitmap[word] & mask) != 0 {
		return false
	}
	w.bitmap[word] |= mask
	return true
}
