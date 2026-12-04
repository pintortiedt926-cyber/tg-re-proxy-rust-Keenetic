#!/usr/bin/env bash
# Reproducible static musl release builder + ELF/ABI verifier + QEMU smoke tester.
# Strips local build paths via --remap-path-prefix so zero host paths leak into binaries.
#
# Usage: scripts/build-release.sh <x86_64|aarch64|armv7hf|armv7sf|armv5te|all>

set -euo pipefail

ARCH="${1:?Usage: $0 <x86_64|aarch64|armv7hf|armv7sf|armv5te|all>}"
REPO_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
OUT_DIR="${OUT_DIR:-${REPO_DIR}/dist}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/tg-re-proxy-target}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1764840000}"

build_one() {
    local name="$1"
    local target="" cc="" linker="" qemu="" qemu_cpu="" extra_flags=""
    case "$name" in
        x86_64)
            target="x86_64-unknown-linux-musl"
            cc="musl-gcc"
            linker="musl-gcc"
            ;;
        aarch64)
            target="aarch64-unknown-linux-musl"
            cc="aarch64-linux-gnu-gcc"
            linker="aarch64-linux-gnu-gcc"
            qemu="qemu-aarch64-static"
            extra_flags="--cfg aes_armv8"
            ;;
        armv7hf)
            target="armv7-unknown-linux-musleabihf"
            cc="arm-linux-gnueabihf-gcc"
            linker="arm-linux-gnueabihf-gcc"
            qemu="qemu-arm-static"
            ;;
        armv7sf)
            target="armv7-unknown-linux-musleabi"
            cc="arm-linux-gnueabi-gcc"
            linker="arm-linux-gnueabi-gcc"
            qemu="qemu-arm-static"
            ;;
        armv5te)
            target="armv5te-unknown-linux-musleabi"
            cc="arm-linux-gnueabi-gcc"
            linker="arm-linux-gnueabi-gcc"
            qemu="qemu-arm-static"
            qemu_cpu="arm926"
            ;;
        *)
            echo "Unsupported arch: $name" >&2
            echo "Note: mips/mipsel are Tier-3 targets requiring nightly + build-std + musl cross-gcc; see docs/COMPATIBILITY.md." >&2
            exit 1
            ;;
    esac

    local target_env
    target_env=$(echo "$target" | tr 'a-z-' 'A-Z_')
    local cc_env="CC_${target//-/_}"
    local cargo_home="${CARGO_HOME:-$HOME/.cargo}"
    local rustflags="-C target-feature=+crt-static --remap-path-prefix ${REPO_DIR}=. --remap-path-prefix ${cargo_home}=/cargo ${extra_flags}"

    echo "=== Building ${name} (${target}) ==="
    mkdir -p "$OUT_DIR"
    (
        cd "$REPO_DIR"
        env "${cc_env}=${cc}" \
            "CARGO_TARGET_${target_env}_LINKER=${linker}" \
            "RUSTFLAGS=${rustflags}" \
            cargo build --locked --release --bin tg-re-proxy-rs --target "$target"
    )

    local bin="${CARGO_TARGET_DIR}/${target}/release/tg-re-proxy-rs"
    local report="${OUT_DIR}/build-${name}.txt"
    {
        echo "arch=${name}"
        echo "target=${target}"
        echo "rustc=$(rustc --version)"
        echo "cc=$(${cc} --version | head -n 1)"
        echo "binary_bytes=$(wc -c < "$bin")"
        file "$bin" | sed "s|${bin}|tg-re-proxy-rs|"
        readelf -h "$bin" | grep -E 'Class:|Data:|Machine:|Flags:|OS/ABI:'
    } > "$report"

    # Reject accidental dynamic ELF dependencies or PT_INTERP.
    if readelf -l "$bin" | grep -q 'INTERP'; then
        echo "ERROR: ${name} binary has PT_INTERP (not statically linked!)" >&2
        exit 1
    fi
    if readelf -d "$bin" 2>/dev/null | grep -q 'NEEDED'; then
        echo "ERROR: ${name} binary has dynamic NEEDED libraries!" >&2
        exit 1
    fi

    # Verify zero local repo path leaked into binary strings.
    if strings "$bin" | grep -Fq "$REPO_DIR"; then
        echo "ERROR: local workspace path leaked into ${bin}" >&2
        exit 1
    fi

    # Smoke test: native or QEMU user-mode execution of --version & --check-config.
    local smoke_cmd=("$bin")
    if [ -n "$qemu" ] && command -v "$qemu" >/dev/null 2>&1; then
        if [ -n "$qemu_cpu" ]; then
            smoke_cmd=("$qemu" -cpu "$qemu_cpu" "$bin")
        else
            smoke_cmd=("$qemu" "$bin")
        fi
    fi
    local ver_out chk_out
    ver_out=$("${smoke_cmd[@]}" --version)
    chk_out=$("${smoke_cmd[@]}" --config "${REPO_DIR}/config/tg-re-proxy-rs.env.example" --check-config)
    echo "smoke_version=${ver_out}" >> "$report"
    echo "smoke_check=${chk_out}" >> "$report"

    # Stage reproducible tarball + sha256.
    local stage
    stage=$(mktemp -d)
    mkdir -p "$stage/scripts" "$stage/config" "$stage/etc/init.d" "$stage/etc/ndm/netfilter.d"
    cp "$bin" "$stage/tg-re-proxy-rs"
    cp "$REPO_DIR/scripts/install.sh" "$REPO_DIR/scripts/uninstall.sh" \
       "$REPO_DIR/scripts/firewall.sh" "$REPO_DIR/scripts/doctor.sh" \
       "$REPO_DIR/scripts/test-firewall-probe.sh" "$stage/scripts/"
    cp "$REPO_DIR/config/telegram-cidr-v4.txt" "$REPO_DIR/config/telegram-cidr-v6.txt" \
       "$REPO_DIR/config/tg-re-proxy-rs.env.example" "$stage/config/"
    cp "$REPO_DIR/etc/init.d/S98tg-re-proxy-rs" "$stage/etc/init.d/"
    cp "$REPO_DIR/etc/ndm/netfilter.d/110-tg-re-proxy-rs.sh" "$stage/etc/ndm/netfilter.d/"
    cp "$REPO_DIR/LICENSE" "$REPO_DIR/THIRD_PARTY_NOTICES.md" "$stage/"
    (cd "$stage" && sha256sum tg-re-proxy-rs > tg-re-proxy-rs.sha256)
    chmod 755 "$stage/tg-re-proxy-rs" "$stage/scripts/"*.sh "$stage/etc/init.d/"* "$stage/etc/ndm/netfilter.d/"*

    local archive="${OUT_DIR}/tg-re-proxy-rs-${name}.tar.gz"
    tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
        -C "$stage" -czf "$archive" .
    (cd "$OUT_DIR" && sha256sum "$(basename "$archive")" > "$(basename "$archive").sha256")
    echo "archive_bytes=$(wc -c < "$archive")" >> "$report"
    rm -rf "$stage"
    cat "$report"
}

if [ "$ARCH" = "all" ]; then
    for a in x86_64 aarch64 armv7hf armv7sf armv5te; do
        build_one "$a"
    done
else
    build_one "$ARCH"
fi
