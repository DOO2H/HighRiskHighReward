#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${NETPULSE_VERSION:-1.1.0}"
SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
CC_IOS="$(xcrun --sdk iphoneos --find clang)"
AR_IOS="$(xcrun --sdk iphoneos --find ar)"
SWIFTC_IOS="$(xcrun --sdk iphoneos --find swiftc)"

echo "==> [1/5] Cross-compiling Rust workspace for aarch64-apple-ios"
export CC_aarch64_apple_ios="$CC_IOS"
export AR_aarch64_apple_ios="$AR_IOS"
export CFLAGS_aarch64_apple_ios="-arch arm64 -isysroot $SDK_PATH -miphoneos-version-min=15.0"
export CARGO_TARGET_AARCH64_APPLE_IOS_LINKER="$CC_IOS"
export CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS="-C link-arg=-arch -C link-arg=arm64 -C link-arg=-isysroot -C link-arg=$SDK_PATH -C link-arg=-miphoneos-version-min=15.0"

rustup target add aarch64-apple-ios >/dev/null 2>&1 || true
cargo build --release --target aarch64-apple-ios --workspace

echo "==> [2/5] Compiling native SwiftUI app (NetPulse.app)"
APP_STAGE="$ROOT_DIR/build_stage/var/jb/Applications/NetPulse.app"
rm -rf "$ROOT_DIR/build_stage" "$ROOT_DIR/dist"
mkdir -p "$APP_STAGE" "$ROOT_DIR/dist"

"$SWIFTC_IOS" \
    -O \
    -sdk "$SDK_PATH" \
    -target arm64-apple-ios15.0 \
    -parse-as-library \
    -framework SwiftUI \
    -framework Foundation \
    "$ROOT_DIR/app/NetPulseApp/Sources/Models.swift" \
    "$ROOT_DIR/app/NetPulseApp/Sources/NetPulseClient.swift" \
    "$ROOT_DIR/app/NetPulseApp/Sources/ContentView.swift" \
    "$ROOT_DIR/app/NetPulseApp/Sources/NetPulseApp.swift" \
    -o "$APP_STAGE/NetPulse"

cp "$ROOT_DIR/app/NetPulseApp/Info.plist" "$APP_STAGE/Info.plist"

echo "==> [3/5] Staging Rootless filesystem (/var/jb/...)"
mkdir -p \
    "$ROOT_DIR/build_stage/DEBIAN" \
    "$ROOT_DIR/build_stage/var/jb/usr/libexec" \
    "$ROOT_DIR/build_stage/var/jb/usr/bin" \
    "$ROOT_DIR/build_stage/var/jb/Library/LaunchDaemons" \
    "$ROOT_DIR/build_stage/var/jb/etc/netpulse" \
    "$ROOT_DIR/build_stage/var/jb/var/log/netpulse"

cp "$ROOT_DIR/packaging/rootless/DEBIAN/"* "$ROOT_DIR/build_stage/DEBIAN/"
sed -i.bak "s/^Version:.*/Version: ${VERSION}/" "$ROOT_DIR/build_stage/DEBIAN/control"
rm -f "$ROOT_DIR/build_stage/DEBIAN/control.bak"
chmod 755 "$ROOT_DIR/build_stage/DEBIAN/postinst" "$ROOT_DIR/build_stage/DEBIAN/prerm" "$ROOT_DIR/build_stage/DEBIAN/postrm"

cp "$ROOT_DIR/target/aarch64-apple-ios/release/netpulse-daemon" "$ROOT_DIR/build_stage/var/jb/usr/libexec/netpulse-daemon"
cp "$ROOT_DIR/target/aarch64-apple-ios/release/netpulse-ctl" "$ROOT_DIR/build_stage/var/jb/usr/bin/netpulse-ctl"
cp "$ROOT_DIR/target/aarch64-apple-ios/release/netpulse-probe" "$ROOT_DIR/build_stage/var/jb/usr/bin/netpulse-probe"
cp "$ROOT_DIR/packaging/rootless/var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist" \
   "$ROOT_DIR/build_stage/var/jb/Library/LaunchDaemons/"
cp "$ROOT_DIR/packaging/rootless/var/jb/etc/netpulse/config.toml" \
   "$ROOT_DIR/build_stage/var/jb/etc/netpulse/config.toml"

chmod 755 \
    "$ROOT_DIR/build_stage/var/jb/usr/libexec/netpulse-daemon" \
    "$ROOT_DIR/build_stage/var/jb/usr/bin/netpulse-ctl" \
    "$ROOT_DIR/build_stage/var/jb/usr/bin/netpulse-probe" \
    "$APP_STAGE/NetPulse"

echo "==> [4/5] Signing Mach-O binaries with entitlements (ldid / codesign)"
DAEMON_ENT="$ROOT_DIR/packaging/rootless/entitlements/daemon.entitlements"
APP_ENT="$ROOT_DIR/packaging/rootless/entitlements/app.entitlements"

sign_bin() {
    local target_bin="$1"
    local ent="$2"
    if command -v ldid >/dev/null 2>&1; then
        ldid -S"$ent" "$target_bin"
    else
        codesign --force --sign - --entitlements "$ent" --timestamp=none "$target_bin"
    fi
}

sign_bin "$ROOT_DIR/build_stage/var/jb/usr/libexec/netpulse-daemon" "$DAEMON_ENT"
sign_bin "$ROOT_DIR/build_stage/var/jb/usr/bin/netpulse-ctl" "$DAEMON_ENT"
sign_bin "$ROOT_DIR/build_stage/var/jb/usr/bin/netpulse-probe" "$DAEMON_ENT"
sign_bin "$APP_STAGE/NetPulse" "$APP_ENT"

echo "==> [5/5] Building Rootless .deb package"
OUT_DEB="$ROOT_DIR/dist/com.netpulse.ios_${VERSION}_iphoneos-arm64.deb"
dpkg-deb -Zgzip -b "$ROOT_DIR/build_stage" "$OUT_DEB"
echo "==> Done! Package created: $OUT_DEB"
