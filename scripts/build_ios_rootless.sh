#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
STAGE_DIR="$ROOT_DIR/build-stage"
GEN_PKG_DIR="$STAGE_DIR/generated-packaging"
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

# Resolve actual Cargo output directory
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
mkdir -p "$APP_OUT" "$DIST_DIR" "$GEN_PKG_DIR/entitlements" "$GEN_PKG_DIR/DEBIAN" "$GEN_PKG_DIR/launchd"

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

# Locate packaging directory and print its real contents in CI logs
PKG_DIR="$ROOT_DIR/packaging"
if [[ ! -d "$PKG_DIR" ]]; then
    PKG_DIR="$(find "$ROOT_DIR" -maxdepth 2 -type d -iname "packaging" 2>/dev/null | head -n 1 || true)"
fi

echo "==> Inspecting packaging directory..."
if [[ -n "$PKG_DIR" && -d "$PKG_DIR" ]]; then
    find "$PKG_DIR" -maxdepth 6 | sort || true
else
    echo "WARNING: No 'packaging' directory found in checked-out branch ($ROOT_DIR)"
    ls -la "$ROOT_DIR" || true
fi

find_pkg_file() {
    local preferred="$1"
    shift
    if [[ -f "$preferred" ]]; then
        echo "$preferred"
        return 0
    fi
    if [[ -n "$PKG_DIR" && -d "$PKG_DIR" ]]; then
        local pat hit
        for pat in "$@"; do
            hit="$(find "$PKG_DIR" -type f -iname "$pat" 2>/dev/null | head -n 1 || true)"
            if [[ -n "$hit" ]]; then
                echo "$hit"
                return 0
            fi
        done
    fi
    echo ""
}

DAEMON_ENT="$(find_pkg_file "$PKG_DIR/entitlements/daemon.plist" "daemon.plist" "daemon.entitlements" "daemon.plist.txt" "*daemon*entitlement*")"
if [[ -z "$DAEMON_ENT" ]]; then
    echo "WARNING: daemon entitlements not found in packaging; using generated fallback."
    DAEMON_ENT="$GEN_PKG_DIR/entitlements/daemon.plist"
    cat > "$DAEMON_ENT" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>platform-application</key>
    <true/>
    <key>com.apple.private.security.no-container</key>
    <true/>
    <key>com.apple.private.security.no-sandbox</key>
    <true/>
    <key>com.apple.private.skip-library-validation</key>
    <true/>
</dict>
</plist>
EOF
fi

APP_ENT="$(find_pkg_file "$PKG_DIR/entitlements/app.plist" "app.plist" "app.entitlements" "app.plist.txt" "*app*entitlement*")"
if [[ -z "$APP_ENT" ]]; then
    echo "WARNING: app entitlements not found in packaging; using generated fallback."
    APP_ENT="$GEN_PKG_DIR/entitlements/app.plist"
    cat > "$APP_ENT" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>platform-application</key>
    <true/>
    <key>com.apple.private.security.container-required</key>
    <false/>
    <key>com.apple.private.security.no-sandbox</key>
    <true/>
    <key>com.apple.private.skip-library-validation</key>
    <true/>
</dict>
</plist>
EOF
fi

LAUNCHD_PLIST="$(find_pkg_file "$PKG_DIR/launchd/com.netpulse.daemon.plist" "com.netpulse.daemon.plist" "com.netpulse.daemon.plist.txt" "*launchd*.plist")"
if [[ -z "$LAUNCHD_PLIST" ]]; then
    echo "WARNING: launchd plist not found in packaging; using generated fallback."
    LAUNCHD_PLIST="$GEN_PKG_DIR/launchd/com.netpulse.daemon.plist"
    cat > "$LAUNCHD_PLIST" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.netpulse.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>/var/jb/usr/bin/netpulse-daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>UserName</key>
    <string>root</string>
    <key>StandardOutPath</key>
    <string>/var/jb/var/log/netpulse/daemon.out.log</string>
    <key>StandardErrorPath</key>
    <string>/var/jb/var/log/netpulse/daemon.err.log</string>
</dict>
</plist>
EOF
fi

CONTROL_FILE="$(find_pkg_file "$PKG_DIR/DEBIAN/control" "control" "control.txt")"
if [[ -z "$CONTROL_FILE" ]]; then
    echo "WARNING: DEBIAN/control not found in packaging; using generated fallback."
    CONTROL_FILE="$GEN_PKG_DIR/DEBIAN/control"
    cat > "$CONTROL_FILE" <<EOF
Package: ${PKG_NAME}
Name: NetPulse
Version: ${PKG_VER}
Architecture: iphoneos-arm64
Description: NetPulse iOS Rootless network engine and controller
Maintainer: NetPulse
Author: NetPulse
Section: Networking
EOF
fi

POSTINST_FILE="$(find_pkg_file "$PKG_DIR/DEBIAN/postinst" "postinst" "postinst.sh" "postinst.txt")"
if [[ -z "$POSTINST_FILE" ]]; then
    echo "WARNING: DEBIAN/postinst not found in packaging; using generated fallback."
    POSTINST_FILE="$GEN_PKG_DIR/DEBIAN/postinst"
    cat > "$POSTINST_FILE" <<'EOF'
#!/var/jb/bin/sh
set -e
mkdir -p /var/jb/etc/netpulse /var/jb/var/log/netpulse
if [ -x /var/jb/usr/bin/uicache ]; then
    /var/jb/usr/bin/uicache -p /var/jb/Applications/NetPulse.app || true
fi
launchctl bootout system /var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist 2>/dev/null || true
launchctl bootstrap system /var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist 2>/dev/null || \
    launchctl load -w /var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist 2>/dev/null || true
exit 0
EOF
fi

PRERM_FILE="$(find_pkg_file "$PKG_DIR/DEBIAN/prerm" "prerm" "prerm.sh" "prerm.txt")"
if [[ -z "$PRERM_FILE" ]]; then
    echo "WARNING: DEBIAN/prerm not found in packaging; using generated fallback."
    PRERM_FILE="$GEN_PKG_DIR/DEBIAN/prerm"
    cat > "$PRERM_FILE" <<'EOF'
#!/var/jb/bin/sh
set -e
launchctl bootout system /var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist 2>/dev/null || \
    launchctl unload /var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist 2>/dev/null || true
exit 0
EOF
fi

POSTRM_FILE="$(find_pkg_file "$PKG_DIR/DEBIAN/postrm" "postrm" "postrm.sh" "postrm.txt")"
if [[ -z "$POSTRM_FILE" ]]; then
    echo "WARNING: DEBIAN/postrm not found in packaging; using generated fallback."
    POSTRM_FILE="$GEN_PKG_DIR/DEBIAN/postrm"
    cat > "$POSTRM_FILE" <<'EOF'
#!/var/jb/bin/sh
set -e
if [ -x /var/jb/usr/bin/uicache ]; then
    /var/jb/usr/bin/uicache -u /var/jb/Applications/NetPulse.app || true
fi
exit 0
EOF
fi

echo "==> Resolved packaging files:"
echo "  DAEMON_ENT:    $DAEMON_ENT"
echo "  APP_ENT:       $APP_ENT"
echo "  LAUNCHD_PLIST: $LAUNCHD_PLIST"
echo "  CONTROL_FILE:  $CONTROL_FILE"
echo "  POSTINST_FILE: $POSTINST_FILE"
echo "  PRERM_FILE:    $PRERM_FILE"
echo "  POSTRM_FILE:   $POSTRM_FILE"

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

echo "==> Signing daemon, CLI tools, and SwiftUI app with Rootless entitlements..."
sign_bin "$BIN_DIR/netpulse-daemon" "$DAEMON_ENT"
sign_bin "$BIN_DIR/netpulse-ctl" "$DAEMON_ENT"
sign_bin "$BIN_DIR/netpulse-probe" "$DAEMON_ENT"
sign_bin "$APP_OUT/NetPulse" "$APP_ENT"

echo "==> Staging Rootless /var/jb Debian layout..."
DEB_ROOT="$STAGE_DIR/deb"
mkdir -p \
    "$DEB_ROOT/DEBIAN" \
    "$DEB_ROOT/var/jb/usr/bin" \
    "$DEB_ROOT/var/jb/Applications" \
    "$DEB_ROOT/var/jb/Library/LaunchDaemons" \
    "$DEB_ROOT/var/jb/etc/netpulse" \
    "$DEB_ROOT/var/jb/var/log/netpulse"

tr -d '\r' < "$CONTROL_FILE" > "$DEB_ROOT/DEBIAN/control"
tr -d '\r' < "$POSTINST_FILE" > "$DEB_ROOT/DEBIAN/postinst"
tr -d '\r' < "$PRERM_FILE" > "$DEB_ROOT/DEBIAN/prerm"
tr -d '\r' < "$POSTRM_FILE" > "$DEB_ROOT/DEBIAN/postrm"
chmod 0755 "$DEB_ROOT/DEBIAN"
chmod 0644 "$DEB_ROOT/DEBIAN/control"
chmod 0755 "$DEB_ROOT/DEBIAN/postinst" "$DEB_ROOT/DEBIAN/prerm" "$DEB_ROOT/DEBIAN/postrm"

cp "$BIN_DIR/netpulse-daemon" "$DEB_ROOT/var/jb/usr/bin/"
cp "$BIN_DIR/netpulse-ctl" "$DEB_ROOT/var/jb/usr/bin/"
cp "$BIN_DIR/netpulse-probe" "$DEB_ROOT/var/jb/usr/bin/"
chmod 0755 "$DEB_ROOT"/var/jb/usr/bin/netpulse-*

cp -R "$APP_OUT" "$DEB_ROOT/var/jb/Applications/NetPulse.app"
cp "$LAUNCHD_PLIST" "$DEB_ROOT/var/jb/Library/LaunchDaemons/com.netpulse.daemon.plist"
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
