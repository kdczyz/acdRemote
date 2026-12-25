#!/usr/bin/env bash
# Build minimal Linux MicroVM bundle (vmlinuz + initrd.img + rootfs.img) for macOS Apple Virtualization.framework.
#
# Usage:
#   ARCH=arm64 ./build-vm-image.sh     # Apple Silicon (produces uncompressed arm64 Image as vmlinuz)
#   ARCH=amd64 ./build-vm-image.sh     # Intel Mac (produces bzImage as vmlinuz)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARCH="${ARCH:-$(dpkg --print-architecture 2>/dev/null || uname -m)}"
case "$ARCH" in
  aarch64|arm64) ARCH="arm64"; DOCKER_PLATFORM="linux/arm64" ;;
  x86_64|amd64)  ARCH="amd64"; DOCKER_PLATFORM="linux/amd64" ;;
  *) echo "Unsupported ARCH: $ARCH" >&2; exit 1 ;;
esac

OUT_DIR="${OUT_DIR:-$SCRIPT_DIR/dist}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
mkdir -p "$OUT_DIR"

IMAGE_TAG="dsh-botscreen-vm:${ARCH}"
echo "==> Building rootfs container ($DOCKER_PLATFORM)..."
docker build --platform "$DOCKER_PLATFORM" -t "$IMAGE_TAG" "$SCRIPT_DIR"

CID="$(docker create --platform "$DOCKER_PLATFORM" "$IMAGE_TAG" /sbin/dsh-init)"
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true; rm -rf "$WORK_DIR"' EXIT

ROOTFS_DIR="$WORK_DIR/rootfs"
mkdir -p "$ROOTFS_DIR"
echo "==> Exporting container filesystem..."
docker export "$CID" | tar -C "$ROOTFS_DIR" -xf -
docker rm -f "$CID" >/dev/null 2>&1 || true

# Extract kernel & initrd for VZLinuxBootLoader
VMLINUZ_SRC="$(ls "$ROOTFS_DIR"/boot/vmlinuz-* | sort | tail -n 1)"
INITRD_SRC="$(ls "$ROOTFS_DIR"/boot/initrd.img-* | sort | tail -n 1)"

BUNDLE_DIR="$WORK_DIR/bundle"
mkdir -p "$BUNDLE_DIR"

# CRITICAL: Apple Virtualization.framework on Apple Silicon (arm64) requires an UNCOMPRESSED
# Linux Image kernel (gzip-compressed vmlinuz fails to boot). Intel x86_64 uses bzImage directly.
if [[ "$ARCH" == "arm64" ]] && file "$VMLINUZ_SRC" | grep -qi gzip; then
  echo "==> Decompressing arm64 kernel Image for Apple VZLinuxBootLoader..."
  gzip -dc "$VMLINUZ_SRC" > "$BUNDLE_DIR/vmlinuz"
else
  cp "$VMLINUZ_SRC" "$BUNDLE_DIR/vmlinuz"
fi
cp "$INITRD_SRC" "$BUNDLE_DIR/initrd.img"

# Strip /boot from inside rootfs to save ~80MB inside rootfs.img
rm -rf "$ROOTFS_DIR/boot"/*

# Build sparse ext4 rootfs image sized tightly with +384MB writable headroom
USED_MB="$(du -sm "$ROOTFS_DIR" | awk '{print $1}')"
IMG_MB=$((USED_MB + 384))
echo "==> Creating ext4 rootfs (${IMG_MB} MiB sparse, used ~${USED_MB} MiB)..."
truncate -s "${IMG_MB}M" "$BUNDLE_DIR/rootfs.img"
mkfs.ext4 -q -F -d "$ROOTFS_DIR" -L "dsh-botvm" "$BUNDLE_DIR/rootfs.img"
e2fsck -f -y "$BUNDLE_DIR/rootfs.img" >/dev/null 2>&1 || true

TAR_NAME="botscreen-vm-linux-${ARCH}.tar.gz"
TAR_PATH="$OUT_DIR/$TAR_NAME"
echo "==> Compressing $TAR_NAME..."
tar -C "$BUNDLE_DIR" -czf "$TAR_PATH" vmlinuz initrd.img rootfs.img
sha256sum "$TAR_PATH"
ls -lh "$TAR_PATH"
