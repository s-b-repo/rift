# RIFT — Raw IP Framing Transport

**RIFT** is an original Layer-3 encrypted, reliable, multiplexed proxy protocol built on the exact same foundation as **ICMP** — pure raw IP sockets (`SOCK_RAW`) directly atop IPv4/IPv6 with **no TCP or UDP layer** and **no ports**, using IANA's RFC 3692 experimental IP protocol number **`253`** by default.

It exposes a unified local **SOCKS5 + HTTP/HTTPS CONNECT** proxy on the client side and tunnels multiplexed TCP connections across raw IP packets with forward-secret AEAD encryption, RFC 1071 checksums, selective acknowledgments (SACK), adaptive RTO retransmission, and per-stream flow control.

---

## How RIFT Builds on ICMP (and What Makes It Original)

Like ICMP (IP protocol `1`), RIFT operates directly at Layer 3 over raw IP sockets with a fixed big-endian header carrying message `Type`, `Flags` (analogous to ICMP `Code`), an **RFC 1071 one's-complement Internet Checksum**, and a session/sequence structure.

Unlike ICMP, RIFT is purpose-built for secure, reliable, multiplexed stream proxying:

- **Pure Layer-3 Raw IP (`ip4:253` / `ip6:253`)**: Zero TCP or UDP headers on the wire.
- **1-RTT Forward-Secret Handshake (`HELLO` / `WELCOME`)**: Ephemeral **X25519 ECDH** + Pre-Shared Key (**PSK**) mixed via **HKDF-SHA256**, with constant-time HMAC authentication, ±120s timestamp anti-replay, and silent drop of unauthenticated probes.
- **Authenticated Encryption + Header Integrity**: Every post-handshake packet is encrypted with **AES-256-GCM** using distinct directional keys/IVs, strictly monotonic wire `PacketNumber` nonces (never reused even on retransmissions), and the 20-byte RIFT header as **AAD**.
- **2048-Bit Sliding Anti-Replay Window**: Defeats Layer-3 replay attacks while tolerating high-burst packet reordering; only advances after AEAD verification succeeds.
- **Per-Stream Reliable Delivery (No Head-of-Line Blocking)**: Up to 65,535 concurrent proxied TCP streams per session, each with its own sequence space, **64-bit SACK bitmask**, **fast retransmit**, **RFC 6298 Jacobson/Karels adaptive RTO**, piggybacked ACKs, TCP half-close (`FIN`), and zero-window persist probing.
- **Loopback Raw-Socket Safe**: Header `FLAG_FROM_SERVER` (`0x80`) isolates client and server traffic cleanly even when both run on `127.0.0.1`.
- **Unified Local Proxy**: A single local TCP listener auto-detects **SOCKS5** (RFC 1928 + optional RFC 1929 auth) and **HTTP/HTTPS CONNECT** (with optional Basic proxy auth).
- **Zero External Dependencies**: Built entirely on the Go standard library (`crypto/ecdh`, `crypto/hkdf`, `crypto/aes`, `crypto/cipher`, `net.ListenIP`).

---

## Wire Format (IP Protocol 253)

Every RIFT packet sits immediately after the IPv4/IPv6 header:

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
|   Payload (Handshake or AES-256-GCM Ciphertext + 16B Tag)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Packet Types (`Type`, 4 bits)

| Type | Name | Direction | Purpose |
|------|------|-----------|---------|
| `0x1` | `HELLO` | C → S | Ephemeral X25519 pubkey, 16B random, timestamp, PSK HMAC |
| `0x2` | `WELCOME` | S → C | Ephemeral X25519 pubkey, 16B random, assigned `SessionID`, PSK HMAC |
| `0x3` | `DATA` | Both | Encrypted sequenced stream payload (`StreamSeq(4B) + bytes`) |
| `0x4` | `ACK` | Both | Cumulative `AckNumber`, receive `Window`, and 64-bit `SACKMask` |
| `0x5` | `OPEN` | C → S | Open remote TCP stream (`StreamSeq=0`, IPv4/IPv6/domain + port) |
| `0x6` | `OPEN_OK` | S → C | Remote TCP connection established (`StreamSeq=0`, bound addr) |
| `0x7` | `OPEN_ERR` | S → C | Remote TCP connection failed (`StreamSeq=0`, error code + reason) |
| `0x8` | `FIN` | Both | Reliable graceful stream half-close |
| `0x9` | `RST` | Both | Immediate stream abort |
| `0xA` | `PULSE` | Both | Encrypted Layer-3 RTT / keepalive probe (`StreamID=0`) |
| `0xB` | `PULSE_REPLY` | Both | Echoes `PULSE` token back for live RTT estimation & `rift ping` |
| `0xC` | `CLOSE` | Both | Encrypted graceful session teardown |

### Header Flags (`Flags`, 8 bits)

| Bit | Mask | Meaning |
|-----|------|---------|
| 0 | `0x01` | `FLAG_ENCRYPTED` — payload encrypted with AES-256-GCM |
| 1 | `0x02` | `FLAG_PIGGY_ACK` — `AckNumber` & `Window` carry a piggybacked stream ACK |
| 2 | `0x04` | `FLAG_RETRANSMIT` — retransmitted frame (excluded from RTT via Karn's rule) |
| 3 | `0x08` | `FLAG_NEED_ACK` — requests immediate ACK / window update |
| 7 | `0x80` | `FLAG_FROM_SERVER` — direction bit (`0` = client→server, `1` = server→client) |

---

## Documentation

- [Protocol Specification (RFC-style wire format & crypto)](docs/PROTOCOL.md)
- [Security & Code Audit Report](docs/AUDIT.md)
- [Hardened VM Deployment, Sandboxing & Cloudflare Networking Guide](docs/DEPLOYMENT.md)
- Hardening templates: [systemd unit](deploy/rift-server.service), [nftables firewall](deploy/nftables-rift.conf), and [local hardened QEMU/KVM micro-VM launcher](deploy/vm/run-vm.sh)

---

## Build & Run

### 1. Build

```bash
go build -o rift ./cmd/rift
```

### 2. Grant Raw Socket Capability (or use `sudo`)

Raw IP sockets (`SOCK_RAW`, protocol 253) require `root` or Linux `CAP_NET_RAW`:

```bash
sudo setcap cap_net_raw+ep ./rift
```

### 3. Generate a Pre-Shared Key

```bash
./rift keygen
# Example: export RIFT_KEY=<64-hex-char-key>
```

### 4. Start the Server (Exit Host)

```bash
export RIFT_KEY="your-generated-key"
sudo RIFT_KEY="$RIFT_KEY" ./rift server --bind 0.0.0.0 --proto 253
```

Security hardening enabled by default on `rift server`:
- `--block-private=true` blocks outbound dialing to loopback, RFC 1918 private LANs, link-local, and cloud metadata (`169.254.169.254`, including IPv4-mapped IPv6 and DNS-rebinding bypasses). Pass `--block-private=false` only for local lab testing.
- `--allow-cidr` / `--deny-cidr` restrict outbound destinations to explicit CIDR ranges.
- `--max-sessions=1024` and `--max-streams=256` cap concurrent sessions and streams.

If the server runs a host firewall, allow IP protocol `253` strictly from your client IP (see `deploy/nftables-rift.conf`).

### 5. Test Layer-3 Connectivity (`rift ping`)

```bash
export RIFT_KEY="your-generated-key"
sudo ./rift ping --server <SERVER_IP> --proto 253 -c 4
```

### 6. Start the Client Proxy

```bash
export RIFT_KEY="your-generated-key"
sudo ./rift client --server <SERVER_IP> --proto 253 --listen 127.0.0.1:1080
```

You can also test both server and client locally on `127.0.0.1` in two terminals!

Use the unified proxy with either **SOCKS5** or **HTTP/HTTPS CONNECT** on the same port:

```bash
# SOCKS5 (remote DNS resolution via socks5h)
curl --socks5-hostname 127.0.0.1:1080 https://example.com

# HTTP / HTTPS CONNECT proxy
curl -x http://127.0.0.1:1080 https://example.com
```

Optional local proxy authentication:

```bash
sudo ./rift client --server <SERVER_IP> --listen 127.0.0.1:1080 \
  --proxy-user alice --proxy-pass secret
```

---

## Testing

Run the full unit and end-to-end test suite (including hostile simulated Layer-3 packet loss, bit corruption, duplication, jitter/reordering, loopback echo filtering, SOCKS5, HTTP forward proxy, and HTTPS CONNECT tunneling) with the Go race detector:

```bash
go test -race -v ./...
```
