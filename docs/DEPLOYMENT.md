# Hardened Sandbox VM Deployment & Networking Guide

This guide covers running **RIFT** inside a hardened Linux VM with least-privilege isolation, testing raw IP protocol `253` safely in a sandboxed network namespace, and explains how RIFT interacts with **Cloudflare** endpoints.

---

## 1. Important Note on Cloudflare Endpoints & IP Protocol 253

**Cloudflare Tunnel (`cloudflared`) and standard Cloudflare orange-cloud DNS CANNOT proxy raw Layer-3 IP Protocol `253`.**

Why:
- Standard Cloudflare Tunnel and Cloudflare CDN operate at **Layer 7 (HTTP/HTTPS)** and **Layer 4 (TCP/UDP via Spectrum or WARP)**.
- RIFT travels directly over **Layer 3 IP Protocol `253`** with no TCP or UDP header. Any Layer-4/Layer-7 reverse proxy (including `cloudflared`, nginx, or HAProxy) cannot accept or forward raw IP protocol 253 packets.

### Supported Architectures

1. **Direct Hardened VM / VPS (Recommended for RIFT Layer-3)**
   - Run `rift server` on a hardened cloud VM/VPS with a public IPv4/IPv6 address and firewall rules allowing **only IP protocol `253`** from your allowlisted client IP(s) (`deploy/nftables-rift.conf`).
   - Run `rift client` locally (or inside a second VM) connecting directly to the server's public IP over IP protocol `253`.

2. **Cloudflare Zero Trust Access in Front of an Authenticated HTTP/Proxy Ingress (Optional Layer-7 Front-Door)**
   - If you specifically want a Cloudflare hostname in front of the **client-side HTTP proxy** (not the Layer-3 RIFT link), you can place `cloudflared` + **Cloudflare Zero Trust Access** (SSO/service-token policy) in front of a locally bound `rift client --listen 127.0.0.1:1080 --proxy-user ... --proxy-pass ...` inside your hardened VM.
   - **Never expose an unauthenticated proxy endpoint to the public internet.** An open proxy will be discovered and abused within minutes and violates Cloudflare's Terms of Service. Always enforce both Cloudflare Access authentication (Access Policy / Service Token) **and** `--proxy-user`/`--proxy-pass`, plus `--block-private=true` on `rift server`.

---

## 2. Hardened Local QEMU/KVM Micro-VM (No Host Root Required)

To run RIFT inside an isolated, ephemeral, RAM-only Linux micro-VM directly on your local PC (using `qemu-system-x86_64` + `/dev/kvm`), run:

```bash
# Build static binary + minimal initramfs and start hardened VM in background
./deploy/vm/run-vm.sh --daemon

# Check status and generated credentials (stored mode 0600 in vm/proxy-creds.env)
./deploy/vm/run-vm.sh --status

# Stop the VM cleanly
./deploy/vm/run-vm.sh --stop
```

What `deploy/vm/run-vm.sh` enforces automatically:
- **Hardware VM isolation** via KVM (`-enable-kvm`) with no host disk mounts or shared folders.
- **Host QEMU seccomp sandbox**: `-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`.
- **RAM-only ephemeral initramfs**: only the static `rift` binary, minimal `busybox` + `setpriv`, and virtual NIC kernel modules — no SSH, no package manager, no writable disk.
- **Guest least privilege**: `rift server` and `rift client` drop root via `setpriv` to UID `1000` with **only `CAP_NET_RAW`** and `NoNewPrivileges`.
- **Real kernel Layer-3 IP Protocol `253`**: verifies live `rift ping --proto 253` on boot and exposes the authenticated SOCKS5 + HTTP/HTTPS CONNECT proxy strictly to host `127.0.0.1:1080` (with auto-generated credentials in `vm/proxy-creds.env`).

---

## 3. Alternative Local Testing (Linux Network Namespaces)

Before deploying to a VM, you can test **real Linux kernel raw IP Protocol 253 sockets** safely without touching the public internet by isolating the server and client in separate Linux network namespaces connected by a virtual Ethernet pair:

```bash
# Create isolated client & server namespaces
sudo ip netns add rift-srv
sudo ip netns add rift-cli

# Create a veth pair connecting only the two namespaces
sudo ip link add veth-srv type veth peer name veth-cli
sudo ip link set veth-srv netns rift-srv
sudo ip link set veth-cli netns rift-cli

# Assign isolated point-to-point IPs
sudo ip netns exec rift-srv ip addr add 10.253.0.1/30 dev veth-srv
sudo ip netns exec rift-cli ip addr add 10.253.0.2/30 dev veth-cli
sudo ip netns exec rift-srv ip link set lo up
sudo ip netns exec rift-srv ip link set veth-srv up
sudo ip netns exec rift-cli ip link set lo up
sudo ip netns exec rift-cli ip link set veth-cli up

# Generate a 256-bit key
KEY=$(./rift keygen)

# Terminal 1: run server inside rift-srv (--block-private=false only if testing localhost targets inside netns)
sudo ip netns exec rift-srv env RIFT_KEY="$KEY" ./rift server --bind 10.253.0.1 --proto 253

# Terminal 2: test encrypted Layer-3 PULSE ping across raw IP proto 253
sudo ip netns exec rift-cli env RIFT_KEY="$KEY" ./rift ping --server 10.253.0.1 --bind 10.253.0.2 --proto 253 -c 4

# Optional: inspect real IP protocol 253 packets on the wire!
sudo ip netns exec rift-srv tcpdump -ni veth-srv 'ip proto 253'

# Clean up when finished
sudo ip netns del rift-srv
sudo ip netns del rift-cli
```

---

## 4. Hardened VM Production Setup (systemd + nftables)

Ready-to-use hardening templates are provided in `deploy/`:
- `deploy/rift-server.service` — strict `systemd` sandbox unit
- `deploy/nftables-rift.conf` — default-drop host firewall allowing IP protocol 253 only from allowlisted peer IPs

### Step-by-step on a Dedicated Linux VM (Debian/Ubuntu/Fedora)

1. **Install the binary with restricted permissions** (never run as root — grant only `CAP_NET_RAW` via systemd ambient capabilities):

```bash
go build -trimpath -ldflags="-s -w" -o rift ./cmd/rift
sudo install -m 0755 -o root -g root ./rift /usr/local/bin/rift
```

2. **Store the PSK in a root-only environment file (`0600`)**:

```bash
sudo mkdir -p /etc/rift
sudo chmod 0700 /etc/rift
printf 'RIFT_KEY=%s\n' "$(/usr/local/bin/rift keygen)" | sudo tee /etc/rift/server.env >/dev/null
sudo chmod 0600 /etc/rift/server.env
```

3. **Install and enable the hardened systemd service**:

```bash
sudo install -m 0644 deploy/rift-server.service /etc/systemd/system/rift-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now rift-server
sudo journalctl -u rift-server -f
```

### Hardening Controls Applied by `deploy/rift-server.service`

- **Least Privilege**: `DynamicUser=yes` (ephemeral unprivileged UID), `CapabilityBoundingSet=CAP_NET_RAW`, `AmbientCapabilities=CAP_NET_RAW`, `NoNewPrivileges=yes`.
- **Filesystem Sandbox**: `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ReadOnlyPaths=/`.
- **Kernel & Syscall Sandbox**: `SystemCallFilter=@system-service`, `SystemCallArchitectures=native`, `RestrictAddressFamilies=AF_INET AF_INET6`, `RestrictNamespaces=yes`, `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`.
- **Resource Quotas**: `MemoryMax=256M`, `TasksMax=512`, `LimitNOFILE=4096`.
- **Application-Level SSRF Defense**: `--block-private=true` blocks outbound proxy connections to `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254` (cloud metadata), and IPv6 equivalents post-DNS resolution.

4. **Apply `nftables` host firewall**:

Edit `deploy/nftables-rift.conf` to replace `<ALLOWED_CLIENT_IP>` with your client's public IP, then load:

```bash
sudo nft -f deploy/nftables-rift.conf
```

5. **VM Hypervisor / Cloud Isolation Checklist**:
   - Place the VM in an isolated VPC/subnet with **no access to internal management networks** and IMDSv2 enforced (or metadata disabled if unused).
   - Allow only SSH (from your admin IP) and **IP protocol 253** (from your client IP) in the cloud Security Group / Firewall.
   - Note: Some cloud VPCs drop custom IP protocols other than TCP/UDP/ICMP/ESP/GRE; verify with `rift ping` first. If your cloud provider's SDN drops IP protocol `253`, use a dedicated bare-metal host or a VPC supporting custom IP protocols (e.g., AWS VPC with protocol-number security group rule `253`, GCP VPC firewall rule `253`, or Hetzner/Vultr/DigitalOcean direct NIC).
