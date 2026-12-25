#!/usr/bin/env bash
# Build minimal Debian 12 WSL2 rootfs tarball for DSH BotScreen on Windows (Track W1).
#
# Usage:
#   ARCH=amd64 ./build-wsl-image.sh    # Windows x64 -> dist/botscreen-wsl-linux-amd64.tar.gz
#   ARCH=arm64 ./build-wsl-image.sh    # Windows ARM64 -> dist/botscreen-wsl-linux-arm64.tar.gz
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARCH="${ARCH:-$(dpkg --print-architecture 2>/dev/null || uname -m)}"
case "$ARCH" in
  aarch64|arm64) ARCH="arm64"; DOCKER_PLATFORM="linux/arm64" ;;
  x86_64|amd64)  ARCH="amd64"; DOCKER_PLATFORM="linux/amd64" ;;
  *) echo "Unsupported ARCH: $ARCH" >&2; exit 1 ;;
esac

OUT_DIR="${OUT_DIR:-$SCRIPT_DIR/dist}"
mkdir -p "$OUT_DIR"

IMAGE_TAG="dsh-botscreen-wsl:${ARCH}"
echo "==> Building WSL2 rootfs container ($DOCKER_PLATFORM)..."
docker build --platform "$DOCKER_PLATFORM" --build-arg TARGET_MODE=wsl -t "$IMAGE_TAG" "$SCRIPT_DIR"

CID="$(docker create --platform "$DOCKER_PLATFORM" "$IMAGE_TAG" /usr/local/bin/dsh-wsl-init)"
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT

TAR_NAME="botscreen-wsl-linux-${ARCH}.tar.gz"
TAR_PATH="$OUT_DIR/$TAR_NAME"
echo "==> Exporting & compressing $TAR_NAME..."
docker export "$CID" | gzip -6 > "$TAR_PATH"
docker rm -f "$CID" >/dev/null 2>&1 || true

sha256sum "$TAR_PATH"
ls -lh "$TAR_PATH"
