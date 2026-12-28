package protocol

import (
	"bytes"
	"errors"
	"testing"
)

func TestInternetChecksumRFC1071(t *testing.T) {
	// Classic RFC 1071 Section 3 test vector: 00 01 f2 03 f4 f5 f6 f7 -> sum 0xddf2 -> ~sum 0x220d
	vec := []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}
	got := InternetChecksum(vec)
	if got != 0x220d {
		t.Fatalf("RFC 1071 vector mismatch: got 0x%04x, want 0x220d", got)
	}

	// Odd-length packet verification.
	hdr := Header{
		Type:         TypePulse,
		Flags:        FlagEncrypted,
		SessionID:    0xBEEF,
		StreamID:     0,
		PacketNumber: 42,
		AckNumber:    7,
		Window:       128,
	}
	payload := []byte("odd-length-payload!")
	pkt, err := EncodePacket(hdr, payload)
	if err != nil {
		t.Fatalf("EncodePacket: %v", err)
	}
	if !VerifyChecksum(pkt) {
		t.Fatal("VerifyChecksum failed on valid odd-length packet")
	}

	decHdr, decPayload, err := DecodePacket(pkt)
	if err != nil {
		t.Fatalf("DecodePacket: %v", err)
	}
	if decHdr.Type != hdr.Type || decHdr.SessionID != hdr.SessionID || decHdr.PacketNumber != hdr.PacketNumber || decHdr.Window != hdr.Window {
		t.Fatalf("decoded header mismatch: got %+v, want %+v", decHdr, hdr)
	}
	if !bytes.Equal(decPayload, payload) {
		t.Fatalf("payload mismatch: got %q, want %q", decPayload, payload)
	}

	// Single-bit corruption anywhere in header or payload must fail checksum.
	for i := range pkt {
		corrupted := append([]byte(nil), pkt...)
		corrupted[i] ^= 0x01
		if _, _, err := DecodePacket(corrupted); err == nil {
			t.Fatalf("expected error on 1-bit corruption at byte %d, got nil", i)
		}
	}
}

func TestDecodePacketErrors(t *testing.T) {
	if _, _, err := DecodePacket([]byte{1, 2, 3}); !errors.Is(err, ErrPacketTooShort) {
		t.Fatalf("expected ErrPacketTooShort, got %v", err)
	}

	pkt, _ := EncodePacket(Header{Type: TypeData}, []byte("hello"))
	// Wrong version
	badVer := append([]byte(nil), pkt...)
	badVer[0] = (2 << 4) | uint8(TypeData)
	if _, _, err := DecodePacket(badVer); !errors.Is(err, ErrUnsupportedVer) {
		t.Fatalf("expected ErrUnsupportedVer, got %v", err)
	}

	// Truncated payload
	if _, _, err := DecodePacket(pkt[:len(pkt)-1]); !errors.Is(err, ErrLengthMismatch) {
		t.Fatalf("expected ErrLengthMismatch, got %v", err)
	}

	// Trailing padding should still decode cleanly.
	padded := append(append([]byte(nil), pkt...), 0x00, 0x00, 0xAA, 0xBB)
	_, pl, err := DecodePacket(padded)
	if err != nil {
		t.Fatalf("padded DecodePacket failed: %v", err)
	}
	if string(pl) != "hello" {
		t.Fatalf("padded payload mismatch: %q", pl)
	}
}

func TestSeqComparisons(t *testing.T) {
	if !SeqLT(1, 2) || !SeqGT(2, 1) || !SeqLE(2, 2) || !SeqGE(2, 2) {
		t.Fatal("basic seq comparisons failed")
	}
	// Wraparound across uint32 boundary.
	if !SeqLT(0xFFFFFFFE, 0x00000002) {
		t.Fatal("wraparound SeqLT failed")
	}
	if !SeqGT(0x00000002, 0xFFFFFFFE) {
		t.Fatal("wraparound SeqGT failed")
	}
}
