#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
STAGE_DIR="$ROOT_DIR/build-stage"
PKG_ROOT_SRC="$ROOT_DIR/packaging/rootless"
PKG_NAME="com.netpulse.ios"
PKG_VER="1.0.0"

echo "==> NetPulse iOS Rootless (Dopamine arm64, iOS 16.6) Build Script"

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
cargo build --release --target aarch64-apple-ios --workspace --manifest-path "$ROOT_DIR/Cargo.toml"

BIN_DIR=""
for cand in \
    "${CARGO_TARGET_DIR:-}/aarch64-apple-ios/release" \
    "$ROOT_DIR/core/target/aarch64-apple-ios/release" \
    "$ROOT_DIR/target/aarch64-apple-ios/release"; do
    if [[ -n "$cand" && -f "$cand/netpulse-daemon" ]]; then
        BIN_DIR="$cand"
        break
    fi
done

if [[ -z "$BIN_DIR" ]]; then
    FOUND_DAEMON="$(find "$ROOT_DIR" -maxdepth 6 -type f -name "netpulse-daemon" -path "*/aarch64-apple-ios/release/*" | head -n 1 || true)"
    if [[ -n "$FOUND_DAEMON" ]]; then
        BIN_DIR="$(dirname "$FOUND_DAEMON")"
    fi
fi

if [[ -z "$BIN_DIR" || ! -f "$BIN_DIR/netpulse-daemon" ]]; then
    echo "ERROR: Could not locate compiled netpulse-daemon binary!" >&2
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

DAEMON_ENT="$PKG_ROOT_SRC/entitlements/daemon.entitlements"
APP_ENT="$PKG_ROOT_SRC/entitlements/app.entitlements"

for req in "$DAEMON_ENT" "$APP_ENT" "$PKG_ROOT_SRC/DEBIAN/control" "$PKG_ROOT_SRC/DEBIAN/postinst" "$PKG_ROOT_SRC/DEBIAN/prerm" "$PKG_ROOT_SRC/DEBIAN/postrm" "$PKG_ROOT_SRC/var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist"; do
    if [[ ! -f "$req" ]]; then
        echo "ERROR: Missing required packaging file: $req" >&2
        exit 1
    fi
done

sign_bin() {
    local target="$1"
    local ent="$2"
    echo "  -> Signing: $target (with $ent)"
    if command -v ldid >/dev/null 2>&1; then
        ldid -S"$ent" "$target"
    else
        codesign --force --sign - --entitlements "$ent" "$target"
    fi
}

echo "==> Staging Rootless /var/jb Debian layout..."
DEB_ROOT="$STAGE_DIR/deb"
mkdir -p \
    "$DEB_ROOT/DEBIAN" \
    "$DEB_ROOT/var/jb/usr/bin" \
    "$DEB_ROOT/var/jb/usr/libexec" \
    "$DEB_ROOT/var/jb/Applications" \
    "$DEB_ROOT/var/jb/Library/LaunchDaemons" \
    "$DEB_ROOT/var/jb/etc/netpulse" \
    "$DEB_ROOT/var/jb/var/log/netpulse"

for f in control postinst prerm postrm; do
    tr -d '\r' < "$PKG_ROOT_SRC/DEBIAN/$f" > "$DEB_ROOT/DEBIAN/$f"
done
chmod 0755 "$DEB_ROOT/DEBIAN"
chmod 0644 "$DEB_ROOT/DEBIAN/control"
chmod 0755 "$DEB_ROOT/DEBIAN/postinst" "$DEB_ROOT/DEBIAN/prerm" "$DEB_ROOT/DEBIAN/postrm"

cp "$BIN_DIR/netpulse-daemon" "$DEB_ROOT/var/jb/usr/libexec/netpulse-daemon"
cp "$BIN_DIR/netpulse-ctl" "$DEB_ROOT/var/jb/usr/bin/netpulse-ctl"
cp "$BIN_DIR/netpulse-probe" "$DEB_ROOT/var/jb/usr/bin/netpulse-probe"
chmod 0755 "$DEB_ROOT/var/jb/usr/libexec/netpulse-daemon" "$DEB_ROOT"/var/jb/usr/bin/netpulse-*

if [[ -f "$PKG_ROOT_SRC/var/jb/etc/netpulse/config.toml" ]]; then
    tr -d '\r' < "$PKG_ROOT_SRC/var/jb/etc/netpulse/config.toml" > "$DEB_ROOT/var/jb/etc/netpulse/config.toml"
    chmod 0644 "$DEB_ROOT/var/jb/etc/netpulse/config.toml"
fi

cp -R "$APP_OUT" "$DEB_ROOT/var/jb/Applications/NetPulse.app"
cp "$PKG_ROOT_SRC/var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist" "$DEB_ROOT/var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist"
chmod 0644 "$DEB_ROOT/var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist"

echo "==> Signing daemon, CLI tools, and SwiftUI app with Rootless entitlements..."
sign_bin "$DEB_ROOT/var/jb/usr/libexec/netpulse-daemon" "$DAEMON_ENT"
sign_bin "$DEB_ROOT/var/jb/usr/bin/netpulse-ctl" "$DAEMON_ENT"
sign_bin "$DEB_ROOT/var/jb/usr/bin/netpulse-probe" "$DAEMON_ENT"
sign_bin "$DEB_ROOT/var/jb/Applications/NetPulse.app/NetPulse" "$APP_ENT"

DEB_FILE="$DIST_DIR/${PKG_NAME}_${PKG_VER}_iphoneos-arm64.deb"
echo "==> Packaging Rootless .deb: $DEB_FILE"
if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -Zgzip --root-owner-group -b "$DEB_ROOT" "$DEB_FILE"
else
    echo "WARNING: dpkg-deb not installed; install via 'brew install dpkg' to emit .deb."
fi

cp "$BIN_DIR/netpulse-probe" "$DIST_DIR/netpulse-probe"
echo "==> Done!"
