#!/bin/sh
# Minimal PID 1 init for the DSH BotScreen macOS MicroVM (Track 1B).
# Boots directly into cgroup v2 + VirtioFS + vsock bridge + BotScreen FastAPI gateway (~1.5s).
set -u

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export HOME="/root"
export LANG="C.UTF-8"

# 0. Set deterministic guest hostname instead of kernel default "(none)"
hostname dsh-botvm 2>/dev/null || echo dsh-botvm > /proc/sys/kernel/hostname 2>/dev/null || true

# 1. Core virtual filesystems
mkdir -p /proc /sys /dev /dev/pts /dev/shm /run /tmp /opt/dsh-botscreen /data/botscreen
mountpoint -q /proc || mount -t proc proc /proc
mountpoint -q /sys || mount -t sysfs sysfs /sys
mountpoint -q /dev || mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /dev/shm
mountpoint -q /dev/pts || mount -t devpts devpts /dev/pts
mountpoint -q /dev/shm || mount -t tmpfs -o size=256M tmpfs /dev/shm
mountpoint -q /run || mount -t tmpfs tmpfs /run
mountpoint -q /tmp || mount -t tmpfs -o size=512M tmpfs /tmp
chmod 1777 /tmp /dev/shm

# 2. cgroup v2 (enables native botscreen freeze + memory accounting inside VM)
if ! mountpoint -q /sys/fs/cgroup; then
  mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
fi
mkdir -p /sys/fs/cgroup/botscreen 2>/dev/null || true

# 3. Optional zram swap (compresses idle anonymous pages before balloon reclaim)
if modprobe zram 2>/dev/null && [ -e /sys/block/zram0/disksize ]; then
  echo 512M > /sys/block/zram0/disksize 2>/dev/null || true
  mkswap /dev/zram0 >/dev/null 2>&1 && swapon -p 100 /dev/zram0 2>/dev/null || true
fi

# 4. Load virtio-net, virtio-vsock & virtiofs modules if built as modules
modprobe virtio_net 2>/dev/null || true
modprobe vmw_vsock_virtio_transport 2>/dev/null || true
modprobe virtiofs 2>/dev/null || true

# 5. Networking: loopback + NAT ethernet (outbound internet for browser/apps)
ip link set lo up 2>/dev/null || true
cat > /tmp/dsh-udhcpc.sh <<'EOF'
#!/bin/sh
case "$1" in
  deconfig)
    ip addr flush dev "$interface" 2>/dev/null || true
    ;;
  bound|renew)
    prefix="${mask:-24}"
    ip addr replace "$ip/$prefix" dev "$interface" 2>/dev/null || true
    if [ -n "$router" ]; then
      for r in $router; do
        ip route replace default via "$r" dev "$interface" 2>/dev/null && break
      done
    fi
    {
      for d in $dns; do
        [ -n "$d" ] && echo "nameserver $d"
      done
      echo "nameserver 223.5.5.5"
      echo "nameserver 8.8.8.8"
    } > /etc/resolv.conf
    ;;
esac
EOF
chmod +x /tmp/dsh-udhcpc.sh

NET_IF=""
for cand in /sys/class/net/*; do
  name="$(basename "$cand")"
  case "$name" in
    lo|sit*|ip6*|tun*|tap*) continue ;;
    *) NET_IF="$name"; break ;;
  esac
done
if [ -n "$NET_IF" ]; then
  ip link set "$NET_IF" up 2>/dev/null || true
  if command -v udhcpc >/dev/null 2>&1; then
    udhcpc -i "$NET_IF" -b -q -s /tmp/dsh-udhcpc.sh >/dev/null 2>&1 &
  elif command -v dhclient >/dev/null 2>&1; then
    dhclient -nw "$NET_IF" >/dev/null 2>&1 &
  fi
fi

# 6. Mount VirtioFS shares from macOS host
#    - `botscreen` (RO): bundled plugin botscreen/ Python code (zero-redownload plugin upgrades!)
#    - `data` (RW):      ~/.dsh/botmode/screens (profiles, downloads, audit, artifacts on macOS host)
mount -t virtiofs -o ro botscreen /opt/dsh-botscreen 2>/dev/null || echo "guest-init: virtiofs 'botscreen' mount skipped"
mount -t virtiofs data /data/botscreen 2>/dev/null || echo "guest-init: virtiofs 'data' mount skipped"

# Parse optional kernel cmdline parameter: dsh.gw_port=<port>
GW_PORT="6200"
for tok in $(cat /proc/cmdline 2>/dev/null); do
  case "$tok" in
    dsh.gw_port=*) GW_PORT="${tok#dsh.gw_port=}" ;;
  esac
done

# Prefer live VirtioFS-mounted plugin code, fallback to baked-in /opt/botscreen-fallback
BS_ROOT="/opt/dsh-botscreen"
if [ ! -f "$BS_ROOT/botscreen/__main__.py" ] && [ -f "/opt/botscreen-fallback/botscreen/__main__.py" ]; then
  BS_ROOT="/opt/botscreen-fallback"
fi

# 7. Graceful ACPI/signal shutdown handler
SHUTTING_DOWN=0
GW_PID=""
BRIDGE_PID=""

shutdown_vm() {
  [ "$SHUTTING_DOWN" = "1" ] && return
  SHUTTING_DOWN=1
  echo "guest-init: shutting down BotScreen MicroVM..."
  [ -n "$GW_PID" ] && kill -TERM "$GW_PID" 2>/dev/null || true
  [ -n "$BRIDGE_PID" ] && kill -TERM "$BRIDGE_PID" 2>/dev/null || true
  sleep 1
  sync
  umount /data/botscreen 2>/dev/null || true
  umount /opt/dsh-botscreen 2>/dev/null || true
  poweroff -f 2>/dev/null || halt -f 2>/dev/null || exit 0
}
trap shutdown_vm TERM INT PWR HUP

# 8. Start AF_VSOCK <-> 127.0.0.1 bridge
/opt/venv/bin/python /usr/local/bin/vsock-bridge.py "$GW_PORT" &
BRIDGE_PID=$!

# 9. Start BotScreen gateway (reuses existing Linux stack 100%, IDLE_MODE=stop by default)
export PYTHONPATH="$BS_ROOT"
export BOTSCREEN_HOST="127.0.0.1"
export BOTSCREEN_PORT="$GW_PORT"
export BOTSCREEN_DATA_ROOT="/data/botscreen"
export BOTSCREEN_BOTS=""
export BOTSCREEN_IDLE_MODE="${BOTSCREEN_IDLE_MODE:-stop}"
export BOTSCREEN_IDLE_STOP="${BOTSCREEN_IDLE_STOP:-120}"
export BOTSCREEN_MIN_FREE_MB="${BOTSCREEN_MIN_FREE_MB:-256}"
export PYTHONUNBUFFERED="1"

echo "guest-init: starting BotScreen gateway on 127.0.0.1:$GW_PORT (root=$BS_ROOT)"
while [ "$SHUTTING_DOWN" = "0" ]; do
  /opt/venv/bin/python -m botscreen &
  GW_PID=$!
  wait "$GW_PID"
  RC=$?
  [ "$SHUTTING_DOWN" = "1" ] && break
  echo "guest-init: gateway exited rc=$RC, restarting in 1s..."
  sleep 1
done

shutdown_vm
