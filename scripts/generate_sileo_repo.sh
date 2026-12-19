#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEB_DIR="${1:-$ROOT_DIR/dist}"
REPO_DIR="${2:-$ROOT_DIR/sileo-repo}"

rm -rf "$REPO_DIR"
mkdir -p "$REPO_DIR/debs"
cp "$DEB_DIR"/*.deb "$REPO_DIR/debs/"

cat > "$REPO_DIR/Release" <<'EOF'
Origin: NetPulse Official Repo
Label: NetPulse
Suite: stable
Version: 1.0
Codename: ios
Architectures: iphoneos-arm64
Components: main
Description: Official Rootless (Dopamine) APT/Sileo repository for NetPulse.
EOF

(
    cd "$REPO_DIR"
    dpkg-scanpackages -m debs > Packages
    gzip -k -f Packages
    bzip2 -k -f Packages
)

echo "==> Sileo/Zebra Rootless repo generated at: $REPO_DIR"
