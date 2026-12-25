#!/usr/bin/env bash
# Build universal2 (arm64 + x86_64) dsh-botvm on macOS 13+ and sign with Virtualization entitlements.
#
# Usage:
#   ./build-universal.sh                       # ad-hoc sign (no Apple Developer cert needed)
#   SIGN_IDENTITY="Developer ID Application: ..." ./build-universal.sh
#   INSTALL_TO_PACKAGES=1 ./build-universal.sh # copy straight into packages/dsh-{botmode,quay-bot}/bin/
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
OUT_DIR="${OUT_DIR:-$SCRIPT_DIR/dist}"
mkdir -p "$OUT_DIR"

echo "==> Building dsh-botvm for arm64..."
swift build --package-path "$SCRIPT_DIR" -c release --arch arm64

echo "==> Building dsh-botvm for x86_64..."
swift build --package-path "$SCRIPT_DIR" -c release --arch x86_64

ARM_BIN="$SCRIPT_DIR/.build/arm64-apple-macosx/release/dsh-botvm"
X64_BIN="$SCRIPT_DIR/.build/x86_64-apple-macosx/release/dsh-botvm"
UNI_BIN="$OUT_DIR/dsh-botvm"

echo "==> Creating universal2 binary via lipo..."
lipo -create -output "$UNI_BIN" "$ARM_BIN" "$X64_BIN"
chmod +x "$UNI_BIN"

echo "==> Signing with entitlements ($SIGN_IDENTITY)..."
if [[ "$SIGN_IDENTITY" == "-" ]]; then
  codesign --force --sign - \
    --entitlements "$SCRIPT_DIR/entitlements.plist" \
    "$UNI_BIN"
else
  codesign --force --options runtime --sign "$SIGN_IDENTITY" \
    --entitlements "$SCRIPT_DIR/entitlements.plist" \
    "$UNI_BIN"
fi

echo "==> Verifying signature & entitlements..."
codesign -d --entitlements :- "$UNI_BIN"
lipo -info "$UNI_BIN"
"$UNI_BIN" --check

if [[ "${INSTALL_TO_PACKAGES:-0}" == "1" ]]; then
  DEST="$REPO_ROOT/modules/virtual-screen/bin/darwin-universal"
  mkdir -p "$DEST"
  cp -f "$UNI_BIN" "$DEST/dsh-botvm"
  cp -f "$SCRIPT_DIR/entitlements.plist" "$DEST/entitlements.plist"
  chmod +x "$DEST/dsh-botvm"
  echo "==> Installed into $DEST/dsh-botvm"
fi

echo "==> Packaging tar.gz archive..."
TAR_PATH="$OUT_DIR/dsh-botvm-darwin-universal.tar.gz"
tar -C "$OUT_DIR" -czf "$TAR_PATH" dsh-botvm
shasum -a 256 "$TAR_PATH"
echo "Done: $TAR_PATH"
