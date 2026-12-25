#!/bin/sh
# Gateway launcher for DSH BotScreen running inside the private Windows WSL2 distro (`dsh-botscreen`).
# Runs on fast ext4 (/var/lib/dsh-botscreen) for Chromium profiles/Xauthority/locks while exposing
# user-visible downloads/artifacts/audit directly to Windows via BOTSCREEN_HOST_ASSETS_ROOT.
set -u

export PATH="/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export HOME="/root"
export LANG="C.UTF-8"

GW_PORT="${BOTSCREEN_PORT:-6200}"
export BOTSCREEN_HOST="${BOTSCREEN_HOST:-0.0.0.0}"
export BOTSCREEN_PORT="$GW_PORT"
export BOTSCREEN_DATA_ROOT="${BOTSCREEN_DATA_ROOT:-/var/lib/dsh-botscreen}"
export BOTSCREEN_AUTO_INSTALL_DEPS="0"

mkdir -p "$BOTSCREEN_DATA_ROOT" /opt/dsh-botscreen /tmp /dev/shm 2>/dev/null || true
chmod 1777 /tmp /dev/shm 2>/dev/null || true

if [ -n "${BOTSCREEN_HOST_ASSETS_ROOT:-}" ]; then
  mkdir -p "$BOTSCREEN_HOST_ASSETS_ROOT" 2>/dev/null || true
fi

# Best-effort cgroup v2 mount so botscreen freeze/thaw and memory accounting work natively inside WSL2
if ! mountpoint -q /sys/fs/cgroup 2>/dev/null; then
  mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
fi
mkdir -p /sys/fs/cgroup/botscreen 2>/dev/null || true

# Detect WSL1 (`4.4.0-*-Microsoft`, no `WSL2`) so botscreen can apply WSL1 compatibility modes
if [ -z "${BOTSCREEN_WSL_VERSION:-}" ]; then
  case "$(uname -r 2>/dev/null | tr '[:upper:]' '[:lower:]')" in
    *microsoft*)
      case "$(uname -r 2>/dev/null | tr '[:upper:]' '[:lower:]')" in
        *wsl2*) export BOTSCREEN_WSL_VERSION="2" ;;
        *) export BOTSCREEN_WSL_VERSION="1" ;;
      esac
      ;;
  esac
fi

# Self-heal DNS when /etc/resolv.conf is missing, empty, or only contains unreachable IPv6
# site-local resolvers (WSL1 commonly writes `nameserver fec0:0:0:ffff::1..3` without IPv4).
if [ ! -s /etc/resolv.conf ] || ! grep -Eq '^nameserver[[:space:]]+[0-9]+\.' /etc/resolv.conf 2>/dev/null; then
  {
    echo "nameserver 223.5.5.5"
    echo "nameserver 8.8.8.8"
  } > /etc/resolv.conf 2>/dev/null || true
  chmod 644 /etc/resolv.conf 2>/dev/null || true
fi

# On WSL1, modern Chromium crashes with SIGTRAP (`SO_PEERCRED`/`SCM_CREDENTIALS` missing in WSL1).
# If no WSL1-compatible browser (firefox-esr / firefox) is installed yet, install it once in background.
if [ "${BOTSCREEN_WSL_VERSION:-}" = "1" ] \
  && ! command -v firefox-esr >/dev/null 2>&1 \
  && ! command -v firefox >/dev/null 2>&1 \
  && [ "${BOTSCREEN_WSL1_AUTO_BROWSER:-1}" != "0" ]; then
  (
    STATUS_FILE="/tmp/dsh-wsl1-browser.status"
    LOCK_FILE="/tmp/dsh-wsl1-browser.lock"
    if mkdir "$LOCK_FILE" 2>/dev/null; then
      trap 'rmdir "$LOCK_FILE" 2>/dev/null || true' EXIT
      echo "installing" > "$STATUS_FILE"
      export DEBIAN_FRONTEND=noninteractive
      if [ -f /etc/apt/sources.list.d/debian.sources ]; then
        sed -i 's|deb\.debian\.org|mirrors.ustc.edu.cn|g' /etc/apt/sources.list.d/debian.sources 2>/dev/null || true
      fi
      if [ -f /etc/apt/sources.list ]; then
        sed -i 's|deb\.debian\.org|mirrors.ustc.edu.cn|g' /etc/apt/sources.list 2>/dev/null || true
      fi
      if apt-get -o Acquire::ForceIPv4=true -o APT::Sandbox::User=root update -qq >/tmp/dsh-wsl1-browser.log 2>&1 \
        && apt-get -o Acquire::ForceIPv4=true -o APT::Sandbox::User=root install -y --no-install-recommends firefox-esr >>/tmp/dsh-wsl1-browser.log 2>&1; then
        apt-get clean >/dev/null 2>&1 || true
        echo "ready" > "$STATUS_FILE"
      else
        echo "failed" > "$STATUS_FILE"
      fi
    fi
  ) >/dev/null 2>&1 &
fi

# Prefer synced live plugin code in /opt/dsh-botscreen, fallback to image-baked copy if present
BS_ROOT="/opt/dsh-botscreen"
if [ ! -f "$BS_ROOT/botscreen/__main__.py" ] && [ -f "/opt/botscreen-fallback/botscreen/__main__.py" ]; then
  BS_ROOT="/opt/botscreen-fallback"
fi

export PYTHONPATH="$BS_ROOT"
export BOTSCREEN_WEB_ROOT="$BS_ROOT/web"
cd "$BS_ROOT" 2>/dev/null || cd /

if [ ! -f "$BS_ROOT/botscreen/__main__.py" ]; then
  echo "dsh-wsl-init: ERROR botscreen package missing at $BS_ROOT" >&2
  exit 2
fi

exec /opt/venv/bin/python -m botscreen.gateway
