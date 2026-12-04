#!/usr/bin/env bash
# Reproducible static musl release builder + ELF/ABI verifier + QEMU smoke tester.
# Strips local build paths via --remap-path-prefix so zero host paths leak into binaries.
#
# Usage: scripts/build-release.sh <x86_64|aarch64|armv7hf|armv7sf|armv5te|mipsel|mips|all>

set -euo pipefail

ARCH="${1:?Usage: $0 <x86_64|aarch64|armv7hf|armv7sf|armv5te|mipsel|mips|all>}"
REPO_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
OUT_DIR="${OUT_DIR:-${REPO_DIR}/dist}"
NIGHTLY_TOOLCHAIN="${NIGHTLY_TOOLCHAIN:-nightly-2026-09-28}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/tg-re-proxy-target}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1764840000}"

build_one() {
    local name="$1"
    local target="" cc="" ar="" ranlib="" linker="" qemu="" qemu_cpu="" extra_flags=""
    local is_mips=0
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
        mipsel)
            target="mipsel-unknown-linux-musl"
            if command -v mipsel-unknown-linux-muslsf-gcc >/dev/null 2>&1; then
                cc="mipsel-unknown-linux-muslsf-gcc"
                ar="mipsel-unknown-linux-muslsf-ar"
                ranlib="mipsel-unknown-linux-muslsf-ranlib"
            else
                cc="mipsel-linux-muslsf-gcc"
                ar="mipsel-linux-muslsf-ar"
                ranlib="mipsel-linux-muslsf-ranlib"
            fi
            linker="$cc"
            qemu="qemu-mipsel-static"
            qemu_cpu="24Kc"
            is_mips=1
            ;;
        mips)
            target="mips-unknown-linux-musl"
            if command -v mips-unknown-linux-muslsf-gcc >/dev/null 2>&1; then
                cc="mips-unknown-linux-muslsf-gcc"
                ar="mips-unknown-linux-muslsf-ar"
                ranlib="mips-unknown-linux-muslsf-ranlib"
            else
                cc="mips-linux-muslsf-gcc"
                ar="mips-linux-muslsf-ar"
                ranlib="mips-linux-muslsf-ranlib"
            fi
            linker="$cc"
            qemu="qemu-mips-static"
            qemu_cpu="24Kc"
            is_mips=1
            ;;
        *)
            echo "Unsupported arch: $name" >&2
            exit 1
            ;;
    esac

    if ! command -v "$cc" >/dev/null 2>&1; then
        echo "ERROR: cross-compiler not found in PATH: $cc" >&2
        exit 1
    fi

    local target_env
    target_env=$(echo "$target" | tr 'a-z-' 'A-Z_')
    local target_under="${target//-/_}"
    local cc_env="CC_${target_under}"
    local cargo_home="${CARGO_HOME:-$HOME/.cargo}"
    local rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
    local cargo_real rustup_real repo_real
    cargo_real=$(readlink -f "$cargo_home" 2>/dev/null || echo "$cargo_home")
    rustup_real=$(readlink -f "$rustup_home" 2>/dev/null || echo "$rustup_home")
    repo_real=$(readlink -f "$REPO_DIR" 2>/dev/null || echo "$REPO_DIR")
    local unwind_dir=""
    local rustflags="-C target-feature=+crt-static --remap-path-prefix ${REPO_DIR}=. --remap-path-prefix ${repo_real}=. --remap-path-prefix ${cargo_home}=/cargo --remap-path-prefix ${cargo_real}=/cargo --remap-path-prefix ${rustup_home}=/rustup --remap-path-prefix ${rustup_real}=/rustup ${extra_flags}"

    echo "=== Building ${name} (${target}) ==="
    mkdir -p "$OUT_DIR"
    if [ "$is_mips" -eq 1 ]; then
        unwind_dir=$(mktemp -d)
        local gcc_eh
        gcc_eh=$("$cc" -print-file-name=libgcc_eh.a)
        if [ ! -f "$gcc_eh" ]; then
            echo "ERROR: libgcc_eh.a not found for $cc" >&2
            rm -rf "$unwind_dir"
            exit 1
        fi
        ln -sf "$gcc_eh" "${unwind_dir}/libunwind.a"
        rustflags="${rustflags} -C link-self-contained=no -L native=${unwind_dir} -C link-arg=-lgcc"
        # Do NOT put host paths (e.g. -ffile-prefix-map=$REPO_DIR) in CFLAGS:
        # OpenSSL embeds the verbatim CFLAGS string into its cversion.c metadata.
        (
            cd "$REPO_DIR"
            env "${cc_env}=${cc}" \
                "AR_${target_under}=${ar}" \
                "RANLIB_${target_under}=${ranlib}" \
                "CFLAGS_${target_under}=-march=mips32r2 -msoft-float" \
                "CARGO_TARGET_${target_env}_LINKER=${linker}" \
                "RUSTFLAGS=${rustflags}" \
                rustup run "$NIGHTLY_TOOLCHAIN" cargo build \
                    --locked --release \
                    --no-default-features --features vendored-tls \
                    --bin tg-re-proxy-rs \
                    --target "$target" \
                    -Z build-std=std,panic_abort
        )
        rm -rf "$unwind_dir"
    else
        (
            cd "$REPO_DIR"
            env "${cc_env}=${cc}" \
                "CARGO_TARGET_${target_env}_LINKER=${linker}" \
                "RUSTFLAGS=${rustflags}" \
                cargo build --locked --release --bin tg-re-proxy-rs --target "$target"
        )
    fi

    local bin="${CARGO_TARGET_DIR}/${target}/release/tg-re-proxy-rs"
    local report="${OUT_DIR}/build-${name}.txt"
    local rustc_ver
    if [ "$is_mips" -eq 1 ]; then
        rustc_ver=$(rustup run "$NIGHTLY_TOOLCHAIN" rustc --version)
    else
        rustc_ver=$(rustc --version)
    fi
    {
        echo "arch=${name}"
        echo "target=${target}"
        echo "tls_backend=$([ "$is_mips" -eq 1 ] && echo 'vendored-openssl+webpki-root-certs' || echo 'rustls-ring+webpki-roots')"
        echo "rustc=${rustc_ver}"
        echo "cc=$(${cc} --version | head -n 1)"
        echo "binary_bytes=$(wc -c < "$bin")"
        file "$bin" | sed "s|${bin}|tg-re-proxy-rs|"
        readelf -h "$bin" | grep -E 'Class:|Data:|Machine:|Flags:|OS/ABI:'
    } > "$report"

    # Reject accidental dynamic ELF dependencies or PT_INTERP (avoid grep -q SIGPIPE).
    local phdrs dyn_sec
    phdrs=$(readelf -l "$bin" 2>/dev/null || true)
    if [[ "$phdrs" == *"INTERP"* ]]; then
        echo "ERROR: ${name} binary has PT_INTERP (not statically linked!)" >&2
        exit 1
    fi
    dyn_sec=$(readelf -d "$bin" 2>/dev/null || true)
    if [[ "$dyn_sec" == *"NEEDED"* ]]; then
        echo "ERROR: ${name} binary has dynamic NEEDED libraries!" >&2
        exit 1
    fi

    # Verify soft-float MIPS32r2 ABI (mandatory for FPU-less router CPUs like MT7621A).
    if [ "$is_mips" -eq 1 ]; then
        local mips_abi
        mips_abi=$(readelf -A "$bin" 2>/dev/null || true)
        if [[ "$mips_abi" != *"FP ABI: Soft float"* ]]; then
            echo "ERROR: ${name} binary is NOT soft-float!" >&2
            exit 1
        fi
        grep -E 'ISA:|FP ABI:|Tag_GNU_MIPS_ABI_FP:' <<< "$mips_abi" >> "$report"
    fi

    # Verify zero local workspace/cargo/rustup paths leaked into binary strings
    # (write to temp file so grep -Fq never triggers SIGPIPE under pipefail).
    local strings_file needle
    strings_file=$(mktemp)
    strings "$bin" > "$strings_file"
    for needle in "$REPO_DIR" "$repo_real" "$cargo_home" "$cargo_real" "$rustup_home" "$rustup_real"; do
        [ -n "$needle" ] || continue
        if grep -Fq "$needle" "$strings_file"; then
            echo "ERROR: local host path leaked into ${bin}: ${needle}" >&2
            grep -Fm 3 "$needle" "$strings_file" >&2 || true
            rm -f "$strings_file"
            exit 1
        fi
    done
    rm -f "$strings_file"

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

    # For MIPS32 (vendored OpenSSL + bundled Mozilla roots), also verify live listener bind,
    # bundled root-store initialization with no system CA dir, and clean SIGTERM exit under QEMU.
    if [ "$is_mips" -eq 1 ]; then
        local smoke_dir smoke_log ready_file
        smoke_dir=$(mktemp -d)
        smoke_log="${smoke_dir}/smoke.log"
        ready_file="${smoke_dir}/proxy.ready"
        env -u SSL_CERT_FILE SSL_CERT_DIR=/nonexistent \
            TG_RE_PROXY_HOST=127.0.0.1 TG_RE_PROXY_HOST_V6= \
            TG_RE_PROXY_PORT=18444 TG_RE_PROXY_POOL_SIZE=0 \
            TG_RE_PROXY_READY_FILE="$ready_file" \
            "${smoke_cmd[@]}" >"$smoke_log" 2>&1 &
        local spid=$!
        local i
        for i in $(seq 1 100); do
            [ -f "$ready_file" ] && break
            kill -0 "$spid" 2>/dev/null || break
            sleep 0.1
        done
        if [ ! -f "$ready_file" ] || ! kill -0 "$spid" 2>/dev/null; then
            echo "ERROR: ${name} smoke server failed to become ready:" >&2
            cat "$smoke_log" >&2 || true
            kill -TERM "$spid" 2>/dev/null || true
            rm -rf "$smoke_dir"
            exit 1
        fi
        # Allow spawned signal-listener task to register SIGTERM handler before signaling.
        sleep 0.2
        kill -TERM "$spid"
        wait "$spid"
        rm -rf "$smoke_dir"
        echo "smoke_tls_bind=ok (bundled roots, SIGTERM=0)" >> "$report"
    fi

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
