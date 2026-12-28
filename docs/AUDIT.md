# RIFT Security & Code Audit Report

This document records the findings from a full line-by-line security and reliability audit of the RIFT codebase, along with the remediations implemented and verified via automated regression tests.

---

## Summary of Findings

| ID | Severity | Area | Issue | Status |
|----|----------|------|-------|--------|
| AUD-01 | **High** | Exit Server (`session/server.go`) | Unfiltered outbound TCP dialing allowed SSRF to loopback, RFC 1918, link-local, and cloud metadata (`169.254.169.254`) including via DNS rebinding and IPv4-mapped IPv6 (`::ffff:...`) | **Fixed** (`EgressPolicy` + `Dialer.Control`, enabled by default via `--block-private=true`) |
| AUD-02 | **High** | Stream Layer (`session/stream.go`) | Receive buffer byte ceiling (`maxRecvBytes`) was stored but never enforced, allowing a misbehaving peer ignoring `Window=0` to grow `readyBuf`/`ooo` unboundedly | **Fixed** (hard cap at `2 * maxRecvBytes` across `readyBuf + oooBytes`) |
| AUD-03 | **Medium** | Local Proxy (`proxy/listener.go`) | Handshake read deadline was cleared after `Peek(1)`, enabling Slowloris connection/goroutine exhaustion by sending 1 byte and stalling | **Fixed** (deadline persists across entire SOCKS5/HTTP handshake; cleared only when proxying starts) |
| AUD-04 | **Medium** | Server / Proxy DoS (`server.go`, `session.go`, `listener.go`) | Unbounded active sessions, `helloCache` entries, per-session streams, and concurrent proxy TCP connections | **Fixed** (`MaxSessions=1024`, `MaxHelloCache=4096`, `MaxStreamsPerSession=256`, `MaxConns=512`) |
| AUD-05 | **Medium** | Stream Validation (`session/stream.go`) | Forged/buggy future `AckNumber > sendNext` could prematurely clear in-flight frames; `DATA` at `seq=0` on client streams or frames after `remoteFIN` were not rejected | **Fixed** (strict `SeqLE(ackNum, sendNext)` check + role/seq frame validation + `remoteFINSeq` guard) |
| AUD-06 | **Medium** | Stream Teardown (`session/stream.go`) | Early `Stream.Close()` while remote was still sending retained unread buffers and did not signal `RST` if peer kept transmitting | **Fixed** (`readClosed` flag clears unread buffers immediately and sends `RST` on early teardown / subsequent `DATA`) |
| AUD-07 | **Medium** | Stream Write Path (`session/stream.go`) | Immediate socket send error in `Write()` returned partial byte count while leaving frame in `inflight` for ARQ delivery | **Fixed** (distinguishes fatal session close/nonce exhaustion from transient raw-socket drops handled by ARQ) |
| AUD-08 | **Low-Med** | Crypto / Handshake (`crypto.go`, `server.go`, `main.go`) | Temporary ECDH/HKDF key slices were not cleared after cipher init; `helloCache` key omitted `handshakeID`; weak PSK and unauthenticated non-loopback proxy binds had no warnings | **Fixed** (`clear()` key zeroization, exact `handshakeID` cache key, CLI security warnings) |
| AUD-09 | **Low-Med** | Proxy / Concurrency (`socks5.go`, `http.go`, `server.go`, `client.go`) | SOCKS5 allowed destination port `0`; HTTP forward proxy did not strip `Connection`-nominated hop-by-hop headers; stream handler & keepalive goroutines weren't tracked in `WaitGroup` | **Fixed** (port 0 rejected, RFC 9110 hop-by-hop stripping, race-safe `WaitGroup` tracking) |

---

## Detailed Remediation Notes

### AUD-01: SSRF & Cloud Metadata Protection (`internal/session/egress.go`)
- Implemented `EgressPolicy` enforcing IP restrictions inside `net.Dialer.Control`, which executes **after DNS resolution** directly on the socket's resolved IP before `connect(2)`. This eliminates DNS-rebinding TOCTOU races.
- All addresses are unmapped via `netip.Addr.Unmap()` before policy checks so IPv4-mapped IPv6 literals (`::ffff:169.254.169.254`, `::ffff:127.0.0.1`) cannot bypass IPv4 deny rules.
- `rift server` enables `--block-private=true` by default, blocking `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, and `ff00::/8`. Operators can also supply `--allow-cidr` and `--deny-cidr`.

### AUD-02 through AUD-09 Verification
Regression tests added in:
- `internal/session/audit_test.go`:
  - `TestEgressPolicyBlocksPrivateAndMappedMetadata`
  - `TestServerEgressPolicyEndToEndBlocksLoopback` (direct IP and `localhost` DNS)
  - `TestServerMaxSessionsAndMaxStreamsCaps`
  - `TestStreamRejectsForgedFutureAckAndInvalidSeqTypes`
- `internal/proxy/proxy_test.go`:
  - `TestProxySlowlorisHandshakeTimeoutAndPortZeroReject`

All tests execute cleanly under `go test -race -count=1 ./...` and `go vet ./...`.

---

## Residual Risks & Architectural Limitations

1. **No In-Session Rekeying**: A session terminates cleanly before `PacketNumber` reaches `0xFFFFFFF0` (~4.29 billion packets, ~5.5 TB) and the client automatically performs a fresh X25519 handshake. Long-lived sessions do not yet perform periodic time-based key rotation mid-session.
2. **Layer-3 NAT & ISP Filtering**: Because RIFT uses raw IP protocol `253` without TCP/UDP ports, consumer NAT routers and some cloud/ISP networks drop non-TCP/UDP/ICMP IP protocols. RIFT works best between directly routable hosts, inside private VPCs/VLANs, or across a Layer-3 tunnel (e.g., WireGuard/GRE).
3. **PSK Compromise Scope**: Compromise of the static PSK allows establishing new sessions (past sessions remain confidential due to ephemeral X25519 forward secrecy). Always rotate `RIFT_KEY` if suspected exposed and restrict protocol 253 source IPs at the host firewall (`nftables`).
4. **Local Proxy Exposure**: The client proxy listens on `127.0.0.1:1080` by default. Never bind `--listen` to `0.0.0.0` without strong `--proxy-user`/`--proxy-pass` credentials and TLS/access-control termination in front of it.
