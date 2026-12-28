package protocol

import "testing"

func TestOpenFrameRoundtrip(t *testing.T) {
	cases := []struct {
		host string
		port uint16
		typ  uint8
	}{
		{"93.184.216.34", 443, AddrTypeIPv4},
		{"2001:db8::1", 8080, AddrTypeIPv6},
		{"example.com", 80, AddrTypeDomain},
	}
	for _, tc := range cases {
		addr, err := ParseTargetAddr(tc.host, tc.port)
		if err != nil {
			t.Fatalf("ParseTargetAddr(%s:%d): %v", tc.host, tc.port, err)
		}
		if addr.Type != tc.typ {
			t.Fatalf("type mismatch for %s: got %d, want %d", tc.host, addr.Type, tc.typ)
		}
		enc, err := EncodeOpenBody(addr)
		if err != nil {
			t.Fatalf("EncodeOpenBody: %v", err)
		}
		dec, err := DecodeOpenBody(enc)
		if err != nil {
			t.Fatalf("DecodeOpenBody: %v", err)
		}
		if dec != addr {
			t.Fatalf("roundtrip mismatch: got %+v, want %+v", dec, addr)
		}
	}
}

func TestAckAndPulseRoundtrip(t *testing.T) {
	ack := AckPayload{SACKMask: 0xDEAD_BEEF_CAFE_BABE}
	decAck, err := DecodeAckPayload(EncodeAckPayload(ack))
	if err != nil || decAck != ack {
		t.Fatalf("AckPayload mismatch: got %+v, err=%v", decAck, err)
	}

	pulse := PulsePayload{Seq: 77, Timestamp: 1735340000123456789}
	decPulse, err := DecodePulsePayload(EncodePulsePayload(pulse))
	if err != nil || decPulse != pulse {
		t.Fatalf("PulsePayload mismatch: got %+v, err=%v", decPulse, err)
	}
}
