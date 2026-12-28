# RIFT v1 Protocol Specification

**RIFT (Raw IP Framing Transport)** is an encrypted, reliable, multiplexed Layer-3 transport protocol designed to operate directly on top of IPv4 or IPv6 using raw IP sockets (`SOCK_RAW`), defaulting to IANA experimental IP protocol number **253** (RFC 3692).

---

## 1. Layering & Transport

RIFT inherits ICMP's Layer-3 architectural model:

- No TCP or UDP transport header; no Layer-4 port numbers.
- Every packet is carried directly inside an IPv4 (`proto=253`) or IPv6 (`Next Header=253`) datagram.
- Sessions are demultiplexed by `(PeerIP, SessionID)`.
- Up to 65,535 concurrent full-duplex reliable streams are multiplexed inside one session via `StreamID` (`1..65535`); `StreamID = 0` is reserved for session control messages.

### Recommended MTU & Overhead Budget

| Component | Size |
|-----------|------|
| Outer IPv4 header (no options) | 20 B |
| RIFT fixed header | 20 B |
| `StreamSeq` prefix (sequenced frames) | 4 B |
| AES-256-GCM authentication tag | 16 B |
| **Total per-packet overhead** | **60 B** |

At the default MTU of `1420` bytes (safe across Ethernet, PPPoE, and GRE/VPN paths), each `DATA` frame carries up to `1360` bytes of application payload without triggering IP fragmentation.

---

## 2. Fixed Header (20 Bytes, Big-Endian)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Ver|  Type    |     Flags     |      RFC 1071 Checksum        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Session ID            |          Stream ID            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Packet Number                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Ack Number                             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Window               |         Payload Len           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **`Ver` (4 bits)**: Protocol version. Must be `1`.
- **`Type` (4 bits)**: Message type (`0x1`–`0xC`).
- **`Flags` (8 bits)**:
  - `0x01` `FLAG_ENCRYPTED`: Payload is encrypted with AES-256-GCM (all post-handshake packets).
  - `0x02` `FLAG_PIGGY_ACK`: Header `AckNumber` and `Window` carry a cumulative stream acknowledgment.
  - `0x04` `FLAG_RETRANSMIT`: Frame is a retransmission (excluded from RTT estimation per Karn's rule).
  - `0x08` `FLAG_NEED_ACK`: Requests an immediate `ACK` reply (used on tail frames and zero-window probes).
  - `0x80` `FLAG_FROM_SERVER`: Direction indicator (`0` = Client → Server, `1` = Server → Client). Prevents raw-socket loopback echo collisions when client and server share a host.
- **`Checksum` (16 bits)**: RFC 1071 one's-complement checksum over the 20-byte header (with checksum zeroed) plus the exact `PayloadLen` bytes of payload. Trailing link-layer padding beyond `20 + PayloadLen` is ignored.
- **`SessionID` (16 bits)**: Server-assigned session identifier (`0` during `HELLO`, `1..65535` after `WELCOME`).
- **`StreamID` (16 bits)**: `0` for session control; `1..65535` for proxied TCP streams.
- **`PacketNumber` (32 bits)**:
  - On `HELLO`/`WELCOME`: random 32-bit `HandshakeID` correlating request and response.
  - On encrypted packets: strictly monotonic per-direction wire packet counter starting at `1` (hard limit `0xFFFFFFF0` to prevent nonce reuse). Retransmissions always allocate a fresh `PacketNumber`.
- **`AckNumber` (32 bits)**: Cumulative next-expected `StreamSeq` for `StreamID` when `Type == ACK` or `FLAG_PIGGY_ACK` is set.
- **`Window` (16 bits)**: Receiver's remaining frame buffer credit for `StreamID`.
- **`PayloadLen` (16 bits)**: Exact length of the wire payload in bytes (ciphertext + 16-byte GCM tag for encrypted packets).

---

## 3. Cryptographic Handshake & Key Schedule

RIFT uses a **1-RTT hybrid X25519 + PSK handshake** providing forward secrecy and mutual authentication.

### Authentication Key

```text
AuthKey = SHA-256("rift-v1-psk-auth:" || PSK)
```

### `HELLO` (Client → Server, `Type=0x1`, 88-byte payload)

| Field | Size | Description |
|-------|------|-------------|
| `ClientPub` | 32 B | Ephemeral X25519 public key |
| `ClientRandom` | 16 B | CSPRNG nonce |
| `Timestamp` | 8 B | Big-endian signed Unix seconds (server rejects `\|skew\| > 120s`) |
| `MAC` | 32 B | `HMAC-SHA256(AuthKey, "RIFT-V1-HELLO" \|\| HeaderZeroChecksum \|\| ClientPub \|\| ClientRandom \|\| Timestamp)` |

Unauthenticated, malformed, or stale `HELLO` packets are silently dropped without response. Valid retransmitted `HELLO` packets matching `(ClientIP, HandshakeID, ClientRandom)` within the 120-second window receive the cached `WELCOME` idempotently.

### `WELCOME` (Server → Client, `Type=0x2`, 80-byte payload)

| Field | Size | Description |
|-------|------|-------------|
| `ServerPub` | 32 B | Ephemeral X25519 public key |
| `ServerRandom` | 16 B | CSPRNG nonce |
| `MAC` | 32 B | `HMAC-SHA256(AuthKey, "RIFT-V1-WELCOME" \|\| HeaderZeroChecksum \|\| ClientPub \|\| ClientRandom \|\| ServerPub \|\| ServerRandom)` |

### Session Key Derivation (HKDF-SHA256)

```text
SharedSecret = X25519(LocalPriv, PeerPub)
IKM          = SharedSecret || PSK
Salt         = ClientRandom || ServerRandom
Info         = "rift-v1-keys" || uint16_be(SessionID)
Material     = HKDF-SHA256(IKM, Salt, Info, 72 bytes)

c2sKey       = Material[0:32]   // AES-256-GCM key (Client -> Server)
s2cKey       = Material[32:64]  // AES-256-GCM key (Server -> Client)
c2sIVPrefix  = Material[64:68]  // 4-byte nonce prefix (Client -> Server)
s2cIVPrefix  = Material[68:72]  // 4-byte nonce prefix (Server -> Client)
```

### Per-Packet AEAD & Replay Protection

- **Nonce (12 bytes)**: `txIVPrefix[0:4] || 0x00000000 || uint32_be(Header.PacketNumber)`
- **AAD (20 bytes)**: The 20-byte RIFT header with the `Checksum` field zeroed and `PayloadLen` set to `len(plaintext) + 16`.
- **Anti-Replay Window**: Each direction maintains a 2048-bit sliding bitmap (`ReplayWindow`). Packets with `PacketNumber == 0`, already seen, or older than `maxSeq - 2047` are dropped. The window is mutated **only after** AES-256-GCM authentication succeeds.

---

## 4. Stream Framing & Reliability

Sequenced frames (`OPEN`, `OPEN_OK`, `OPEN_ERR`, `DATA`, `FIN`) begin with a 4-byte big-endian `StreamSeq` inside the encrypted plaintext:

- **Client → Server**: `StreamSeq 0` = `OPEN`; `StreamSeq 1..N-1` = `DATA`; `StreamSeq N` = `FIN`.
- **Server → Client**: `StreamSeq 0` = `OPEN_OK` or `OPEN_ERR`; `StreamSeq 1..M-1` = `DATA`; `StreamSeq M` = `FIN`.

### Address Encoding (`OPEN` & `OPEN_OK` body)

| `AddrType` | Layout |
|------------|--------|
| `1` (IPv4) | `0x01 \| IPv4(4B) \| Port(2B)` |
| `3` (Domain) | `0x03 \| Len(1B) \| Domain(Len B) \| Port(2B)` |
| `4` (IPv6) | `0x04 \| IPv6(16B) \| Port(2B)` |

### `OPEN_ERR` Error Codes

| Code | Meaning |
|------|---------|
| `1` | General failure |
| `2` | Connection not allowed by egress policy / stream limit |
| `3` | Network unreachable |
| `4` | Host unreachable |
| `5` | Connection refused |
| `6` | Dial timeout |
| `8` | Unsupported address type |

### ARQ, SACK, Flow Control, and Keepalives

- **Sequence arithmetic**: Wrap-safe RFC 1982 signed 32-bit modular comparisons.
- **SACK (`ACK` payload, 8 bytes)**: 64-bit bitmask where bit `i` (`0..63`) acknowledges `AckNumber + 1 + i`.
- **Fast retransmit**: Triggered when an un-SACKed in-flight frame has ≥ 3 higher-sequence frames SACKed and at least `max(SRTT/2, 20ms)` has elapsed since its previous send.
- **Adaptive RTO**: RFC 6298 Jacobson/Karels estimator (`initial=250ms`, `min=40ms`, `max=4s`) fed by `PULSE_REPLY` and non-retransmitted ACKed frames, with exponential backoff on timeout.
- **Flow control**: Per-stream sliding window (128 frames) with hard byte cap (`2 * 128 * chunkSize`) and 300ms zero-window persist probes (`ACK` with `FLAG_NEED_ACK`) to prevent zero-window deadlocks.
- **Keepalive (`PULSE` / `PULSE_REPLY`, 12 bytes)**: `Seq(4B) || TimestampUnixNano(8B)` on `StreamID = 0`.
