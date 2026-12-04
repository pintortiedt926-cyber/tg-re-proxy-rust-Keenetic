#!/usr/bin/env bash
# Builds a standard Entware/opkg .ipk package (tar.gz format, compatible with opkg)
# from a compiled tg-re-proxy-rs binary without requiring external OpenWrt SDK.
#
# Usage: scripts/build-ipk.sh <binary> <opkg-arch> [version] [out-dir]
# Example opkg arches: aarch64-3.10, armv7-3.2, mipsel-3.4, mips-3.4, x64-3.2

set -euo pipefail

BIN="${1:?Usage: $0 <binary> <opkg-arch> [version] [out-dir]}"
OPKG_ARCH="${2:?Usage: $0 <binary> <opkg-arch> [version] [out-dir]}"
REPO_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
VERSION="${3:-$(awk -F'"' '/^version =/{print $2; exit}' "$REPO_DIR/Cargo.toml")}"
OUT_DIR="${4:-${REPO_DIR}/dist}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1764840000}"

[ -f "$BIN" ] || { echo "ERROR: binary not found: $BIN" >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

DATA="$WORK/data"
CTRL="$WORK/control"
mkdir -p \
    "$DATA/opt/bin" \
    "$DATA/opt/etc/tg-re-proxy-rs" \
    "$DATA/opt/etc/init.d" \
    "$DATA/opt/etc/ndm/netfilter.d" \
    "$DATA/opt/var/run" \
    "$CTRL"

cp "$BIN" "$DATA/opt/bin/tg-re-proxy-rs"
cp "$REPO_DIR/scripts/firewall.sh" "$DATA/opt/etc/tg-re-proxy-rs/firewall.sh"
cp "$REPO_DIR/scripts/doctor.sh" "$DATA/opt/etc/tg-re-proxy-rs/doctor.sh"
cp "$REPO_DIR/config/telegram-cidr-v4.txt" "$DATA/opt/etc/tg-re-proxy-rs/telegram-cidr-v4.txt"
cp "$REPO_DIR/config/telegram-cidr-v6.txt" "$DATA/opt/etc/tg-re-proxy-rs/telegram-cidr-v6.txt"
cp "$REPO_DIR/config/tg-re-proxy-rs.env.example" "$DATA/opt/etc/tg-re-proxy-rs/config.env.example"
cp "$REPO_DIR/config/tg-re-proxy-rs.env.example" "$DATA/opt/etc/tg-re-proxy-rs/config.env"
cp "$REPO_DIR/etc/init.d/S98tg-re-proxy-rs" "$DATA/opt/etc/init.d/S98tg-re-proxy-rs"
cp "$REPO_DIR/etc/ndm/netfilter.d/110-tg-re-proxy-rs.sh" "$DATA/opt/etc/ndm/netfilter.d/110-tg-re-proxy-rs.sh"

chmod 755 \
    "$DATA/opt/bin/tg-re-proxy-rs" \
    "$DATA/opt/etc/tg-re-proxy-rs/firewall.sh" \
    "$DATA/opt/etc/tg-re-proxy-rs/doctor.sh" \
    "$DATA/opt/etc/init.d/S98tg-re-proxy-rs" \
    "$DATA/opt/etc/ndm/netfilter.d/110-tg-re-proxy-rs.sh"
chmod 644 \
    "$DATA/opt/etc/tg-re-proxy-rs/telegram-cidr-v4.txt" \
    "$DATA/opt/etc/tg-re-proxy-rs/telegram-cidr-v6.txt" \
    "$DATA/opt/etc/tg-re-proxy-rs/config.env.example"
chmod 600 "$DATA/opt/etc/tg-re-proxy-rs/config.env"

INSTALLED_SIZE=$(du -sk "$DATA" | awk '{print $1}')

cat > "$CTRL/control" <<EOF
Package: tg-re-proxy-rs
Version: ${VERSION}-1
Architecture: ${OPKG_ARCH}
Maintainer: tg-re-proxy-rs contributors
Section: net
Priority: optional
License: MIT
Installed-Size: ${INSTALLED_SIZE}
Description: Transparent secretless MTProto-to-WebSocket/H2 proxy in Safe Rust for KeeneticOS + Entware.
EOF

cat > "$CTRL/conffiles" <<EOF
/opt/etc/tg-re-proxy-rs/config.env
EOF

cat > "$CTRL/prerm" <<'EOF'
#!/bin/sh
if [ -x /opt/etc/init.d/S98tg-re-proxy-rs ]; then
    /opt/etc/init.d/S98tg-re-proxy-rs stop || true
fi
exit 0
EOF

cat > "$CTRL/postinst" <<'EOF'
#!/bin/sh
echo "tg-re-proxy-rs installed. Edit /opt/etc/tg-re-proxy-rs/config.env (set LAN_IFACES / TEST_CLIENT_IPS), then run:"
echo "  /opt/etc/init.d/S98tg-re-proxy-rs check-config"
echo "  /opt/etc/init.d/S98tg-re-proxy-rs start"
exit 0
EOF

chmod 755 "$CTRL/prerm" "$CTRL/postinst"
chmod 644 "$CTRL/control" "$CTRL/conffiles"

printf '2.0\n' > "$WORK/debian-binary"
tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
    -C "$CTRL" -czf "$WORK/control.tar.gz" .
tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
    -C "$DATA" -czf "$WORK/data.tar.gz" .

mkdir -p "$OUT_DIR"
PKG="${OUT_DIR}/tg-re-proxy-rs_${VERSION}-1_${OPKG_ARCH}.ipk"
tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
    -C "$WORK" -czf "$PKG" ./debian-binary ./control.tar.gz ./data.tar.gz
(cd "$OUT_DIR" && sha256sum "$(basename "$PKG")" > "$(basename "$PKG").sha256")
echo "Built ${PKG} ($(wc -c < "$PKG") bytes)"
