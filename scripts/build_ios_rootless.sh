#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
STAGE_DIR="$ROOT_DIR/build-stage"
PKG_NAME="com.netpulse.ios"
PKG_VER="1.0.0"

echo "==> NetPulse iOS Rootless (Dopamine arm64) Build Script"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ERROR: Building iOS arm64 binaries + SwiftUI app requires macOS with Xcode SDK."
    exit 1
fi

SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
CLANG_BIN="$(xcrun --sdk iphoneos --find clang)"
SWIFTC_BIN="$(xcrun --sdk iphoneos --find swiftc)"

echo "==> Using iOS SDK: $SDK_PATH"

rustup target add aarch64-apple-ios >/dev/null 2>&1 || true

export IPHONEOS_DEPLOYMENT_TARGET="15.0"
export CC_aarch64_apple_ios="$CLANG_BIN"
export CFLAGS_aarch64_apple_ios="-arch arm64 -isysroot $SDK_PATH -miphoneos-version-min=15.0"
export CARGO_TARGET_AARCH64_APPLE_IOS_LINKER="$CLANG_BIN"
export CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS="-C link-arg=-arch -C link-arg=arm64 -C link-arg=-isysroot -C link-arg=$SDK_PATH -C link-arg=-framework -C link-arg=CoreFoundation -C link-arg=-framework -C link-arg=Security"

echo "==> Building Rust workspace for aarch64-apple-ios..."
(
    cd "$ROOT_DIR/core"
    cargo build --release --target aarch64-apple-ios --workspace
)

# Resolve actual Cargo output directory (root target/, core/target/, or CARGO_TARGET_DIR)
BIN_DIR=""
if [[ -n "${CARGO_TARGET_DIR:-}" && -f "$CARGO_TARGET_DIR/aarch64-apple-ios/release/netpulse-daemon" ]]; then
    BIN_DIR="$CARGO_TARGET_DIR/aarch64-apple-ios/release"
elif [[ -f "$ROOT_DIR/core/target/aarch64-apple-ios/release/netpulse-daemon" ]]; then
    BIN_DIR="$ROOT_DIR/core/target/aarch64-apple-ios/release"
elif [[ -f "$ROOT_DIR/target/aarch64-apple-ios/release/netpulse-daemon" ]]; then
    BIN_DIR="$ROOT_DIR/target/aarch64-apple-ios/release"
else
    FOUND_DAEMON="$(find "$ROOT_DIR" -maxdepth 6 -type f -name "netpulse-daemon" -path "*/aarch64-apple-ios/release/*" | head -n 1 || true)"
    if [[ -n "$FOUND_DAEMON" ]]; then
        BIN_DIR="$(dirname "$FOUND_DAEMON")"
    fi
fi

if [[ -z "$BIN_DIR" || ! -f "$BIN_DIR/netpulse-daemon" ]]; then
    echo "ERROR: Could not locate compiled netpulse-daemon binary!" >&2
    find "$ROOT_DIR" -maxdepth 5 -name "netpulse-daemon" >&2 || true
    exit 1
fi
echo "==> Resolved Rust BIN_DIR: $BIN_DIR"

APP_OUT="$STAGE_DIR/app/NetPulse.app"
rm -rf "$STAGE_DIR" "$DIST_DIR"
mkdir -p "$APP_OUT" "$DIST_DIR"

echo "==> Building SwiftUI NetPulse.app for arm64-apple-ios15.0..."
"$SWIFTC_BIN" \
    -O \
    -sdk "$SDK_PATH" \
    -target arm64-apple-ios15.0 \
    -framework SwiftUI \
    -framework Combine \
    -framework Foundation \
    -framework UIKit \
    "$ROOT_DIR"/app/NetPulseApp/Sources/*.swift \
    -o "$APP_OUT/NetPulse"

cp "$ROOT_DIR/app/NetPulseApp/Info.plist" "$APP_OUT/Info.plist"

sign_bin() {
    local target="$1"
    local ent="$2"

    if [[ ! -f "$target" ]]; then
        echo "ERROR: Binary not found for signing: $target" >&2
        ls -la "$(dirname "$target")" >&2 2>/dev/null || true
        exit 1
    fi

    if [[ ! -f "$ent" ]]; then
        echo "ERROR: Entitlements plist not found: $ent" >&2
        find "$ROOT_DIR" -maxdepth 4 -name "*.plist" >&2 || true
        exit 1
    fi

    echo "  -> Signing: $target"
    if command -v ldid >/dev/null 2>&1; then
        ldid -S"$ent" "$target"
    else
        codesign --force --sign - --entitlements "$ent" "$target"
    fi
}

echo "==> Signing daemon, CLI tools, and SwiftUI app with Rootless entitlements..."
sign_bin "$BIN_DIR/netpulse-daemon" "$ROOT_DIR/packaging/entitlements/daemon.plist"
sign_bin "$BIN_DIR/netpulse-ctl" "$ROOT_DIR/packaging/entitlements/daemon.plist"
sign_bin "$BIN_DIR/netpulse-probe" "$ROOT_DIR/packaging/entitlements/daemon.plist"
sign_bin "$APP_OUT/NetPulse" "$ROOT_DIR/packaging/entitlements/app.plist"

echo "==> Staging Rootless /var/jb Debian layout..."
DEB_ROOT="$STAGE_DIR/deb"
mkdir -p \
    "$DEB_ROOT/DEBIAN" \
    "$DEB_ROOT/var/jb/usr/bin" \
    "$DEB_ROOT/var/jb/Applications" \
    "$DEB_ROOT/var/jb/Library/LaunchDaemons" \
    "$DEB_ROOT/var/jb/etc/netpulse"

cp "$ROOT_DIR/packaging/DEBIAN/control" "$DEB_ROOT/DEBIAN/control"
cp "$ROOT_DIR/packaging/DEBIAN/postinst" "$DEB_ROOT/DEBIAN/postinst"
cp "$ROOT_DIR/packaging/DEBIAN/prerm" "$DEB_ROOT/DEBIAN/prerm"
cp "$ROOT_DIR/packaging/DEBIAN/postrm" "$DEB_ROOT/DEBIAN/postrm"
chmod 0755 "$DEB_ROOT/DEBIAN/postinst" "$DEB_ROOT/DEBIAN/prerm" "$DEB_ROOT/DEBIAN/postrm"

cp "$BIN_DIR/netpulse-daemon" "$DEB_ROOT/var/jb/usr/bin/"
cp "$BIN_DIR/netpulse-ctl" "$DEB_ROOT/var/jb/usr/bin/"
cp "$BIN_DIR/netpulse-probe" "$DEB_ROOT/var/jb/usr/bin/"
chmod 0755 "$DEB_ROOT"/var/jb/usr/bin/netpulse-*

cp -R "$APP_OUT" "$DEB_ROOT/var/jb/Applications/NetPulse.app"
cp "$ROOT_DIR/packaging/launchd/com.netpulse.daemon.plist" "$DEB_ROOT/var/jb/Library/LaunchDaemons/"
chmod 0644 "$DEB_ROOT/var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist"

DEB_FILE="$DIST_DIR/${PKG_NAME}_${PKG_VER}_iphoneos-arm64.deb"
echo "==> Packaging Rootless .deb: $DEB_FILE"
if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -Zgzip --root-owner-group -b "$DEB_ROOT" "$DEB_FILE"
else
    echo "WARNING: dpkg-deb not installed; install via 'brew install dpkg' to emit .deb."
fi

echo "==> Exporting standalone Phase 0 netpulse-probe binary to $DIST_DIR/netpulse-probe"
cp "$BIN_DIR/netpulse-probe" "$DIST_DIR/netpulse-probe"
echo "==> Done!"
