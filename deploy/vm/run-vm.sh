#!/usr/bin/env bash
# Build and launch a hardened, ephemeral, RAM-only QEMU/KVM micro-VM running RIFT
# over real Linux kernel raw IP Protocol 253 sockets (no host root required).
#
# Usage:
#   ./deploy/vm/run-vm.sh             # build and run in foreground (Ctrl-A X to quit QEMU)
#   ./deploy/vm/run-vm.sh --daemon    # build and run in background (logs -> vm/console.log)
#   ./deploy/vm/run-vm.sh --status    # check VM status and proxy details
#   ./deploy/vm/run-vm.sh --stop      # stop background VM cleanly

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VM_DIR="${ROOT_DIR}/vm"
STAGE_DIR="${VM_DIR}/rootfs"
INITRAMFS="${VM_DIR}/initramfs.cpio.gz"
PID_FILE="${VM_DIR}/qemu.pid"
LOG_FILE="${VM_DIR}/console.log"
CREDS_FILE="${VM_DIR}/proxy-creds.env"

PROXY_HOST_PORT="${RIFT_VM_PORT:-1080}"
VM_MEM="${RIFT_VM_MEM:-256M}"
VM_CPUS="${RIFT_VM_CPUS:-2}"
RIFT_PROTO="${RIFT_PROTO:-253}"
BLOCK_PRIVATE="${RIFT_BLOCK_PRIVATE:-true}"
KERNEL_VER="${RIFT_KERNEL_VER:-$(uname -r)}"
KERNEL_IMG="${RIFT_KERNEL_IMG:-/boot/vmlinuz-${KERNEL_VER}}"
MOD_ROOT="/lib/modules/${KERNEL_VER}"

MODE="foreground"
case "${1:-}" in
  --daemon) MODE="daemon" ;;
  --stop)   MODE="stop" ;;
  --status) MODE="status" ;;
  ""|--fg)  MODE="foreground" ;;
  -h|--help)
    sed -n '2,10p' "$0"
    exit 0
    ;;
  *)
    echo "Unknown option: $1" >&2
    exit 1
    ;;
esac

if [[ "$MODE" == "stop" ]]; then
  if [[ -f "$PID_FILE" ]]; then
    PID="$(cat "$PID_FILE")"
    if kill -0 "$PID" 2>/dev/null; then
      kill "$PID"
      for _ in $(seq 1 20); do
        kill -0 "$PID" 2>/dev/null || break
        sleep 0.2
      done
      kill -9 "$PID" 2>/dev/null || true
      echo "Stopped RIFT VM (PID ${PID})."
    else
      echo "RIFT VM PID ${PID} is not running."
    fi
    rm -f "$PID_FILE"
  else
    echo "No RIFT VM PID file found."
  fi
  exit 0
fi

if [[ "$MODE" == "status" ]]; then
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "RIFT hardened VM is RUNNING (PID $(cat "$PID_FILE"))."
    echo "Local proxy: 127.0.0.1:${PROXY_HOST_PORT} (SOCKS5 + HTTP/HTTPS CONNECT)"
    echo "Credentials: ${CREDS_FILE}"
    echo "Console log: ${LOG_FILE}"
  else
    echo "RIFT hardened VM is STOPPED."
    exit 1
  fi
  exit 0
fi

for cmd in go qemu-system-x86_64 busybox setpriv cpio gzip xz; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required tool '$cmd' not found in PATH" >&2
    exit 1
  fi
done

if [[ ! -r "$KERNEL_IMG" ]]; then
  echo "error: host kernel image not readable at ${KERNEL_IMG} (set RIFT_KERNEL_IMG)" >&2
  exit 1
fi

mkdir -p "$VM_DIR"
chmod 0700 "$VM_DIR"

# Stop any previous daemon instance before rebuilding
if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "Stopping existing RIFT VM (PID $(cat "$PID_FILE"))..."
  "$0" --stop
fi

echo "[1/4] Building static Linux binary (CGO_ENABLED=0)..."
(cd "$ROOT_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${VM_DIR}/rift" ./cmd/rift)

# Generate ephemeral 256-bit RIFT PSK and proxy credentials (stored mode 0600 in vm/proxy-creds.env)
RIFT_KEY="${RIFT_KEY:-$("${VM_DIR}/rift" keygen)}"
PROXY_USER="${RIFT_PROXY_USER:-rift}"
PROXY_PASS="${RIFT_PROXY_PASS:-$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')}"

umask 077
cat > "$CREDS_FILE" <<EOF
RIFT_PROTO=${RIFT_PROTO}
PROXY_LISTEN=127.0.0.1:${PROXY_HOST_PORT}
PROXY_USER=${PROXY_USER}
PROXY_PASS=${PROXY_PASS}
EOF
chmod 0600 "$CREDS_FILE"

echo "[2/4] Assembling hardened minimal RAM-only initramfs..."
rm -rf "$STAGE_DIR"
mkdir -p \
  "${STAGE_DIR}/bin" \
  "${STAGE_DIR}/sbin" \
  "${STAGE_DIR}/etc/rift" \
  "${STAGE_DIR}/lib/modules" \
  "${STAGE_DIR}/lib64" \
  "${STAGE_DIR}/usr/lib/x86_64-linux-gnu" \
  "${STAGE_DIR}/proc" \
  "${STAGE_DIR}/sys" \
  "${STAGE_DIR}/dev" \
  "${STAGE_DIR}/tmp"

install -m 0755 "${VM_DIR}/rift" "${STAGE_DIR}/bin/rift"
install -m 0755 "$(command -v busybox)" "${STAGE_DIR}/bin/busybox"
install -m 0755 "$(command -v setpriv)" "${STAGE_DIR}/bin/setpriv"

# Copy minimal shared libraries needed ONLY by busybox & setpriv (rift itself is 100% static)
copy_deps() {
  local bin="$1"
  ldd "$bin" | awk '/=> \// {print $3} /^\t\// {print $1}' | while read -r lib; do
    [[ -f "$lib" ]] || continue
    local dst="${STAGE_DIR}${lib}"
    mkdir -p "$(dirname "$dst")"
    cp -L "$lib" "$dst"
  done
}
copy_deps "$(command -v busybox)"
copy_deps "$(command -v setpriv)"

# Busybox applets required for minimal hardened init
for applet in sh ash ip insmod mount mkdir chmod chown rm sleep kill poweroff cat grep head tail wc sysctl setsid env ps; do
  ln -sf /bin/busybox "${STAGE_DIR}/bin/${applet}"
done

# Decompress required kernel networking modules from host /lib/modules
copy_mod() {
  local rel="$1"
  local base
  base="$(basename "$rel" .xz)"
  local src="${MOD_ROOT}/${rel}"
  if [[ -f "$src" ]]; then
    xz -dc "$src" > "${STAGE_DIR}/lib/modules/${base}"
  elif [[ -f "${MOD_ROOT}/${rel%.xz}" ]]; then
    cp "${MOD_ROOT}/${rel%.xz}" "${STAGE_DIR}/lib/modules/${base}"
  fi
}
copy_mod "kernel/net/core/failover.ko.xz"
copy_mod "kernel/drivers/net/net_failover.ko.xz"
copy_mod "kernel/drivers/net/virtio_net.ko.xz"
copy_mod "kernel/drivers/net/ethernet/intel/e1000/e1000.ko.xz"
copy_mod "kernel/drivers/net/veth.ko.xz"

# Minimal user/group DB (UID 1000 unprivileged rift user) & QEMU SLIRP DNS
cat > "${STAGE_DIR}/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
rift:x:1000:1000:rift:/tmp:/bin/sh
EOF
cat > "${STAGE_DIR}/etc/group" <<'EOF'
root:x:0:
rift:x:1000:
EOF
cat > "${STAGE_DIR}/etc/resolv.conf" <<'EOF'
nameserver 10.0.2.3
EOF

# Write secrets inside initramfs owned by rift:rift (0600) — never placed on kernel cmdline!
cat > "${STAGE_DIR}/etc/rift/runtime.env" <<EOF
RIFT_KEY=${RIFT_KEY}
RIFT_PROTO=${RIFT_PROTO}
BLOCK_PRIVATE=${BLOCK_PRIVATE}
PROXY_USER=${PROXY_USER}
PROXY_PASS=${PROXY_PASS}
EOF
chmod 0600 "${STAGE_DIR}/etc/rift/runtime.env"

cat > "${STAGE_DIR}/init" <<'INITEOF'
#!/bin/sh
set -eu
export PATH=/bin:/sbin

mount -t proc -o nosuid,noexec,nodev proc /proc
mount -t sysfs -o nosuid,noexec,nodev sysfs /sys
mount -t devtmpfs -o nosuid,noexec devtmpfs /dev
chmod 1777 /tmp

echo "=== [RIFT-VM] Booting hardened ephemeral micro-VM ==="

# Kernel hardening sysctls
sysctl -w net.ipv4.conf.all.accept_redirects=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.send_redirects=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.rp_filter=1 >/dev/null 2>&1 || true
sysctl -w kernel.dmesg_restrict=1 >/dev/null 2>&1 || true
sysctl -w kernel.kptr_restrict=2 >/dev/null 2>&1 || true
sysctl -w kernel.unprivileged_bpf_disabled=1 >/dev/null 2>&1 || true

# Load virtual NIC drivers
for m in failover.ko net_failover.ko virtio_net.ko e1000.ko; do
  if [ -f "/lib/modules/${m}" ]; then
    insmod "/lib/modules/${m}" 2>/dev/null || true
  fi
done

# Configure loopback + QEMU user-mode NAT NIC (10.0.2.15/24 gw 10.0.2.2)
ip link set lo up
ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true
if ip link show eth0 >/dev/null 2>&1; then
  ip link set eth0 up
  ip addr add 10.0.2.15/24 dev eth0
  ip route add default via 10.0.2.2 dev eth0
  echo "[RIFT-VM] eth0 up: 10.0.2.15/24 via 10.0.2.2"
else
  echo "[RIFT-VM] WARNING: eth0 not detected"
fi

# Load secrets and restrict to UID 1000 before dropping root
chown 1000:1000 /etc/rift/runtime.env
chmod 0400 /etc/rift/runtime.env
. /etc/rift/runtime.env
export RIFT_KEY

DROP_PRIV="setpriv --reuid=1000 --regid=1000 --clear-groups --inh-caps=+net_raw --ambient-caps=+net_raw --bounding-set=-all,+net_raw --no-new-privs"

echo "[RIFT-VM] Starting rift server as UID 1000 (CAP_NET_RAW only, NoNewPrivileges, IP proto ${RIFT_PROTO}, block-private=${BLOCK_PRIVATE})..."
$DROP_PRIV /bin/rift server \
  --bind 127.0.0.1 \
  --proto "${RIFT_PROTO}" \
  --block-private="${BLOCK_PRIVATE}" \
  --max-sessions=64 \
  --max-streams=128 &
SRV_PID=$!

sleep 0.5

echo "[RIFT-VM] Self-testing real Linux kernel raw IP Protocol ${RIFT_PROTO} via rift ping..."
$DROP_PRIV /bin/rift ping --server 127.0.0.1 --proto "${RIFT_PROTO}" -c 3 -i 200ms || true

echo "[RIFT-VM] Starting authenticated rift client proxy on VM :1080 -> host 127.0.0.1 (CAP_NET_RAW only)..."
$DROP_PRIV /bin/rift client \
  --server 127.0.0.1 \
  --proto "${RIFT_PROTO}" \
  --listen 0.0.0.0:1080 \
  --proxy-user "${PROXY_USER}" \
  --proxy-pass "${PROXY_PASS}" \
  --max-conns=256 &
CLI_PID=$!

# Remove secret env file from RAM fs once both processes have inherited RIFT_KEY
sleep 0.3
rm -f /etc/rift/runtime.env

echo "=== [RIFT-VM] READY ==="

wait "$SRV_PID" "$CLI_PID" || true
echo "[RIFT-VM] Service exited; powering off VM."
poweroff -f
INITEOF
chmod 0755 "${STAGE_DIR}/init"

(cd "$STAGE_DIR" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "$INITRAMFS")
chmod 0600 "$INITRAMFS"
rm -rf "$STAGE_DIR"

KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  KVM_ARGS=(-enable-kvm -cpu host)
  echo "[3/4] Hardware KVM acceleration enabled (/dev/kvm)."
else
  echo "[3/4] /dev/kvm not accessible; using software TCG emulation."
fi

QEMU_CMD=(
  qemu-system-x86_64
  "${KVM_ARGS[@]}"
  -m "$VM_MEM"
  -smp "$VM_CPUS"
  -kernel "$KERNEL_IMG"
  -initrd "$INITRAMFS"
  -append "console=ttyS0 quiet panic=-1 init=/init"
  -nographic
  -nodefaults
  -serial stdio
  -monitor none
  -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${PROXY_HOST_PORT}-:1080"
  -device virtio-net-pci,netdev=net0
)

if [[ "$MODE" == "daemon" ]]; then
  echo "[4/4] Launching hardened QEMU VM in background (host proxy -> 127.0.0.1:${PROXY_HOST_PORT})..."
  rm -f "$LOG_FILE"
  nohup "${QEMU_CMD[@]}" >"$LOG_FILE" 2>&1 </dev/null &
  VM_PID=$!
  echo "$VM_PID" > "$PID_FILE"

  for _ in $(seq 1 60); do
    if ! kill -0 "$VM_PID" 2>/dev/null; then
      echo "error: QEMU VM exited early. Console log:" >&2
      cat "$LOG_FILE" >&2
      rm -f "$PID_FILE"
      exit 1
    fi
    if grep -q "=== \[RIFT-VM\] READY ===" "$LOG_FILE" 2>/dev/null; then
      echo "RIFT hardened VM is READY (PID ${VM_PID})."
      echo "Local proxy: 127.0.0.1:${PROXY_HOST_PORT} (authenticated SOCKS5 + HTTP/HTTPS CONNECT)"
      echo "Credentials saved to: ${CREDS_FILE}"
      echo "--- VM boot console ---"
      cat "$LOG_FILE"
      exit 0
    fi
    sleep 0.25
  done
  echo "error: timed out waiting for VM readiness. Partial console log:" >&2
  cat "$LOG_FILE" >&2
  exit 1
else
  echo "[4/4] Launching hardened QEMU VM in foreground (host proxy -> 127.0.0.1:${PROXY_HOST_PORT})..."
  exec "${QEMU_CMD[@]}"
fi
