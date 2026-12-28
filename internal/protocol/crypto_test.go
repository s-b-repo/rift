package protocol

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestHandshakeAndAEADRoundtrip(t *testing.T) {
	psk := []byte("super-secret-rift-key-2026")
	now := time.Now()

	helloWire, clientPriv, clientRnd, hsID, err := BuildHello(psk, now)
	if err != nil {
		t.Fatalf("BuildHello: %v", err)
	}
	hHdr, hPayload, err := DecodePacket(helloWire)
	if err != nil {
		t.Fatalf("DecodePacket(HELLO): %v", err)
	}

	// Wrong PSK must be rejected.
	if _, err := ParseAndVerifyHello([]byte("wrong-key"), hHdr, hPayload, now); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed with wrong PSK, got %v", err)
	}

	// Excessive timestamp skew must be rejected.
	if _, err := ParseAndVerifyHello(psk, hHdr, hPayload, now.Add(5*time.Minute)); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp, got %v", err)
	}

	helloMsg, err := ParseAndVerifyHello(psk, hHdr, hPayload, now)
	if err != nil {
		t.Fatalf("ParseAndVerifyHello: %v", err)
	}

	welcomeWire, serverCS, err := BuildWelcome(psk, 0x1337, hHdr.PacketNumber, helloMsg)
	if err != nil {
		t.Fatalf("BuildWelcome: %v", err)
	}
	wHdr, wPayload, err := DecodePacket(welcomeWire)
	if err != nil {
		t.Fatalf("DecodePacket(WELCOME): %v", err)
	}

	sessID, clientCS, err := ParseAndVerifyWelcome(psk, clientPriv, clientRnd, hsID, wHdr, wPayload)
	if err != nil {
		t.Fatalf("ParseAndVerifyWelcome: %v", err)
	}
	if sessID != 0x1337 {
		t.Fatalf("SessionID mismatch: got 0x%x, want 0x1337", sessID)
	}

	// Client -> Server encrypted DATA.
	msgC2S := []byte("hello over raw IP protocol 253!")
	c2sWire, err := clientCS.SealPacket(Header{
		Type:         TypeData,
		SessionID:    sessID,
		StreamID:     1,
		PacketNumber: 1,
		Window:       64,
	}, msgC2S)
	if err != nil {
		t.Fatalf("client SealPacket: %v", err)
	}

	dHdr, dCipher, err := DecodePacket(c2sWire)
	if err != nil {
		t.Fatalf("DecodePacket(C2S): %v", err)
	}
	// Client should reject its own loopback echo (wrong direction bit).
	if _, err := clientCS.OpenPacket(dHdr, dCipher); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected client to reject own C2S packet, got %v", err)
	}

	plain, err := serverCS.OpenPacket(dHdr, dCipher)
	if err != nil {
		t.Fatalf("server OpenPacket: %v", err)
	}
	if !bytes.Equal(plain, msgC2S) {
		t.Fatalf("plaintext mismatch: got %q, want %q", plain, msgC2S)
	}

	// Replaying the exact same packet must fail.
	if _, err := serverCS.OpenPacket(dHdr, dCipher); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on replay, got %v", err)
	}

	// Tampering with an AAD header field (e.g. StreamID) and recomputing checksum MUST fail AEAD!
	tamperedHdr := dHdr
	tamperedHdr.StreamID = 99
	tamperedHdr.PacketNumber = 2 // bypass replay check to test AAD specifically
	if _, err := serverCS.OpenPacket(tamperedHdr, dCipher); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on AAD header tampering, got %v", err)
	}
	// Verify failed tamper with PacketNumber=2 did NOT pollute replay window!
	c2sWire2, err := clientCS.SealPacket(Header{
		Type:         TypeData,
		SessionID:    sessID,
		StreamID:     1,
		PacketNumber: 2,
		Window:       64,
	}, []byte("legit pkt 2"))
	if err != nil {
		t.Fatalf("SealPacket 2: %v", err)
	}
	dHdr2, dCipher2, _ := DecodePacket(c2sWire2)
	if p2, err := serverCS.OpenPacket(dHdr2, dCipher2); err != nil || string(p2) != "legit pkt 2" {
		t.Fatalf("valid pkt 2 rejected after forged pkt 2 tamper attempt: %q, err=%v", p2, err)
	}

	// Server -> Client encrypted DATA.
	msgS2C := []byte("response from RIFT server")
	s2cWire, err := serverCS.SealPacket(Header{
		Type:         TypeData,
		SessionID:    sessID,
		StreamID:     1,
		PacketNumber: 1,
		Window:       128,
	}, msgS2C)
	if err != nil {
		t.Fatalf("server SealPacket: %v", err)
	}
	rHdr, rCipher, err := DecodePacket(s2cWire)
	if err != nil {
		t.Fatalf("DecodePacket(S2C): %v", err)
	}
	plainS2C, err := clientCS.OpenPacket(rHdr, rCipher)
	if err != nil {
		t.Fatalf("client OpenPacket: %v", err)
	}
	if !bytes.Equal(plainS2C, msgS2C) {
		t.Fatalf("S2C plaintext mismatch: got %q, want %q", plainS2C, msgS2C)
	}
}

func TestReplayWindowBoundaries(t *testing.T) {
	var rw ReplayWindow
	if rw.Accept(0) {
		t.Fatal("seq 0 must be rejected")
	}
	// Out-of-order acceptance across word boundaries (63, 64, 65).
	order := []uint32{1, 3, 2, 65, 64, 63, 128, 127, 4, 2048, 2047}
	for _, s := range order {
		if !rw.Accept(s) {
			t.Fatalf("expected seq %d to be accepted", s)
		}
		if rw.Accept(s) {
			t.Fatalf("expected duplicate seq %d to be rejected", s)
		}
	}
	// seq 1 is within 2048 window when maxSeq=2048 (diff=2047) and was already accepted.
	if rw.Accept(1) {
		t.Fatal("seq 1 duplicate must be rejected")
	}
	// seq 5 is within window (diff=2043) and NOT yet accepted.
	if !rw.Accept(5) {
		t.Fatal("seq 5 should still be accepted inside 2048 window")
	}
	// Advance maxSeq to 2054 -> diff for seq 6 is 2048 (outside window!).
	if !rw.Accept(2054) {
		t.Fatal("seq 2054 should be accepted")
	}
	if rw.Accept(6) {
		t.Fatal("seq 6 should be outside 2048-bit window when maxSeq=2054")
	}
	if !rw.Accept(7) {
		t.Fatal("seq 7 should be at exact edge of 2048-bit window when maxSeq=2054")
	}
	// Big jump >= 2048 clears window cleanly.
	if !rw.Accept(10000) {
		t.Fatal("big jump seq 10000 should be accepted")
	}
	if rw.Accept(10000) {
		t.Fatal("duplicate seq 10000 must be rejected")
	}
	if rw.Accept(7952) {
		t.Fatal("seq 7952 (diff 2048) must be rejected")
	}
	if !rw.Accept(7953) {
		t.Fatal("seq 7953 (diff 2047) must be accepted")
	}
}
