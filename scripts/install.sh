#!/bin/sh
# Safe offline/local installer & upgrader for tg-re-proxy-rs (KeeneticOS + Entware).
# Features: --dry-run, ELF arch/endian verification, SHA-256 verification,
# free-space check, dependency check, config preservation, and automatic rollback.

set -u

NAME="tg-re-proxy-rs"
PREFIX="/opt"
SRC_DIR=""
BINARY_PATH=""
EXPECTED_SHA256=""
DRY_RUN=0
SKIP_START=0
MIN_FREE_KB=8192

usage() {
    cat <<EOF
Usage: $0 --binary <path> [OPTIONS]

Options:
  --binary <PATH>       Path to compiled tg-re-proxy-rs ELF binary (required)
  --src-dir <DIR>       Source/release bundle directory (default: parent of script)
  --prefix <DIR>        Installation prefix (default: /opt)
  --checksum <SHA256>   Expected SHA-256 hex digest of --binary (or auto-reads <binary>.sha256)
  --min-free-kb <KB>    Minimum free space required on prefix filesystem (default: 8192)
  --dry-run             Validate everything and print planned actions without writing
  --skip-start          Install/upgrade files without starting the service
  -h, --help            Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --binary) BINARY_PATH="${2:-}"; shift 2 ;;
        --src-dir) SRC_DIR="${2:-}"; shift 2 ;;
        --prefix) PREFIX="${2:-}"; shift 2 ;;
        --checksum) EXPECTED_SHA256="${2:-}"; shift 2 ;;
        --min-free-kb) MIN_FREE_KB="${2:-}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --skip-start) SKIP_START=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ -z "$SRC_DIR" ]; then
    if [ -d "${SCRIPT_DIR}/etc" ] && [ -d "${SCRIPT_DIR}/config" ]; then
        SRC_DIR="$SCRIPT_DIR"
    else
        SRC_DIR=$(dirname "$SCRIPT_DIR")
    fi
fi

[ -n "$BINARY_PATH" ] || { echo "ERROR: --binary is required" >&2; exit 2; }
[ -f "$BINARY_PATH" ] || { echo "ERROR: binary not found: ${BINARY_PATH}" >&2; exit 1; }

# Verify SHA-256 if provided or sidecar exists.
if [ -z "$EXPECTED_SHA256" ] && [ -r "${BINARY_PATH}.sha256" ]; then
    EXPECTED_SHA256=$(awk '{print $1}' "${BINARY_PATH}.sha256" | head -n 1)
fi
if [ -n "$EXPECTED_SHA256" ]; then
    actual=""
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$BINARY_PATH" | awk '{print $1}')
    elif command -v openssl >/dev/null 2>&1; then
        actual=$(openssl dgst -sha256 "$BINARY_PATH" | awk '{print $NF}')
    else
        echo "ERROR: cannot verify SHA-256 (neither sha256sum nor openssl found)" >&2
        exit 1
    fi
    if [ "$actual" != "$EXPECTED_SHA256" ]; then
        echo "ERROR: SHA-256 mismatch (expected ${EXPECTED_SHA256}, got ${actual})" >&2
        exit 1
    fi
    echo "[ok] SHA-256 verified"
else
    echo "[warn] no SHA-256 checksum provided; skipping digest check"
fi

# Verify ELF machine/class/endian matches host userspace binary.
elf_sig() {
    f="$1"
    command -v od >/dev/null 2>&1 || { echo "skip"; return 0; }
    hdr=$(od -An -tx1 -N 20 "$f" 2>/dev/null | tr -s ' \t\n' ' ' | sed 's/^ //;s/ $//')
    set -- $hdr
    [ $# -ge 20 ] || { echo "invalid"; return 1; }
    [ "$1$2$3$4" = "7f454c46" ] || { echo "not-elf"; return 1; }
    echo "${5}:${6}:${19}:${20}"
}

host_probe=""
for cand in "${PREFIX}/bin/opkg" "${PREFIX}/bin/busybox" /bin/busybox /bin/sh; do
    [ -r "$cand" ] && { host_probe="$cand"; break; }
done
bin_sig=$(elf_sig "$BINARY_PATH") || { echo "ERROR: binary is not a valid ELF executable" >&2; exit 1; }
if [ -n "$host_probe" ] && [ "$bin_sig" != "skip" ]; then
    host_sig=$(elf_sig "$host_probe" || echo "skip")
    if [ "$host_sig" != "skip" ] && [ "$bin_sig" != "$host_sig" ]; then
        echo "ERROR: ELF ABI mismatch (binary=${bin_sig}, host=${host_sig} from ${host_probe})" >&2
        exit 1
    fi
    echo "[ok] ELF architecture/endian matches host (${bin_sig})"
fi

# Check firewall dependency.
if command -v iptables >/dev/null 2>&1 || command -v nft >/dev/null 2>&1; then
    echo "[ok] firewall backend tool present"
else
    echo "ERROR: neither iptables nor nft found in PATH" >&2
    exit 1
fi

# Check required bundle files.
for req in \
    "${SRC_DIR}/scripts/firewall.sh" \
    "${SRC_DIR}/scripts/doctor.sh" \
    "${SRC_DIR}/etc/init.d/S98${NAME}" \
    "${SRC_DIR}/etc/ndm/netfilter.d/110-${NAME}.sh" \
    "${SRC_DIR}/config/telegram-cidr-v4.txt" \
    "${SRC_DIR}/config/telegram-cidr-v6.txt" \
    "${SRC_DIR}/config/${NAME}.env.example"
do
    [ -r "$req" ] || { echo "ERROR: missing required file: ${req}" >&2; exit 1; }
done
echo "[ok] source files present"

# Check available disk space on target filesystem.
probe_dir="$PREFIX"
while [ ! -d "$probe_dir" ] && [ "$probe_dir" != "/" ]; do
    probe_dir=$(dirname "$probe_dir")
done
if command -v df >/dev/null 2>&1; then
    avail_kb=$(df -Pk "$probe_dir" 2>/dev/null | awk 'NR==2{print $4}')
    case "$avail_kb" in
        ''|*[!0-9]*) echo "[warn] unable to determine free space on ${probe_dir}" ;;
        *)
            if [ "$avail_kb" -lt "$MIN_FREE_KB" ]; then
                echo "ERROR: insufficient free space on ${probe_dir} (${avail_kb} KiB < ${MIN_FREE_KB} KiB)" >&2
                exit 1
            fi
            echo "[ok] free space: ${avail_kb} KiB >= ${MIN_FREE_KB} KiB"
            ;;
    esac
fi

BIN_DST="${PREFIX}/bin/${NAME}"
CONF_DIR="${PREFIX}/etc/${NAME}"
CONF_FILE="${CONF_DIR}/config.env"
INIT_DST="${PREFIX}/etc/init.d/S98${NAME}"
HOOK_DST="${PREFIX}/etc/ndm/netfilter.d/110-${NAME}.sh"
RUN_DIR="${PREFIX}/var/run"

if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] would install:"
    echo "  binary:   ${BIN_DST}"
    echo "  scripts:  ${CONF_DIR}/firewall.sh, ${CONF_DIR}/doctor.sh"
    echo "  cidrs:    ${CONF_DIR}/telegram-cidr-v4.txt, ${CONF_DIR}/telegram-cidr-v6.txt"
    if [ -f "$CONF_FILE" ]; then
        echo "  config:   PRESERVE existing ${CONF_FILE} (update ${CONF_FILE}.example)"
    else
        echo "  config:   CREATE ${CONF_FILE} from example"
    fi
    echo "  init:     ${INIT_DST}"
    echo "  ndm hook: ${HOOK_DST}"
    exit 0
fi

# Prepare backup directory for atomic rollback on failure.
BACKUP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/${NAME}-backup.XXXXXX")
WAS_RUNNING=0

rollback() {
    echo "WARN: installation failed; rolling back changes..." >&2
    if [ -f "${BACKUP_DIR}/had_bin" ]; then
        if cp -f "${BACKUP_DIR}/${NAME}" "$BIN_DST" 2>/dev/null; then
            chmod 755 "$BIN_DST" || true
        fi
    else
        rm -f "$BIN_DST"
    fi
    for rel in firewall.sh doctor.sh telegram-cidr-v4.txt telegram-cidr-v6.txt; do
        if [ -f "${BACKUP_DIR}/${rel}" ]; then
            cp -f "${BACKUP_DIR}/${rel}" "${CONF_DIR}/${rel}" 2>/dev/null || true
        fi
    done
    if [ -f "${BACKUP_DIR}/S98${NAME}" ]; then
        if cp -f "${BACKUP_DIR}/S98${NAME}" "$INIT_DST" 2>/dev/null; then
            chmod 755 "$INIT_DST" || true
        fi
    elif [ ! -f "${BACKUP_DIR}/had_init" ]; then
        rm -f "$INIT_DST"
    fi
    if [ -f "${BACKUP_DIR}/110-${NAME}.sh" ]; then
        if cp -f "${BACKUP_DIR}/110-${NAME}.sh" "$HOOK_DST" 2>/dev/null; then
            chmod 755 "$HOOK_DST" || true
        fi
    elif [ ! -f "${BACKUP_DIR}/had_hook" ]; then
        rm -f "$HOOK_DST"
    fi
    if [ "$WAS_RUNNING" = "1" ] && [ -x "$INIT_DST" ]; then
        PREFIX="$PREFIX" "$INIT_DST" start >/dev/null 2>&1 || true
    fi
    rm -rf "$BACKUP_DIR"
    exit 1
}

if [ -x "$INIT_DST" ] && PREFIX="$PREFIX" "$INIT_DST" status >/dev/null 2>&1; then
    WAS_RUNNING=1
    PREFIX="$PREFIX" "$INIT_DST" stop || true
fi

if [ -f "$BIN_DST" ]; then
    cp -f "$BIN_DST" "${BACKUP_DIR}/${NAME}" && : > "${BACKUP_DIR}/had_bin"
fi
for rel in firewall.sh doctor.sh telegram-cidr-v4.txt telegram-cidr-v6.txt; do
    [ -f "${CONF_DIR}/${rel}" ] && cp -f "${CONF_DIR}/${rel}" "${BACKUP_DIR}/${rel}"
done
if [ -f "$INIT_DST" ]; then
    cp -f "$INIT_DST" "${BACKUP_DIR}/S98${NAME}" && : > "${BACKUP_DIR}/had_init"
fi
if [ -f "$HOOK_DST" ]; then
    cp -f "$HOOK_DST" "${BACKUP_DIR}/110-${NAME}.sh" && : > "${BACKUP_DIR}/had_hook"
fi

mkdir -p "${PREFIX}/bin" "$CONF_DIR" "${PREFIX}/etc/init.d" "${PREFIX}/etc/ndm/netfilter.d" "$RUN_DIR" || rollback

# Stage binary and verify it executes on this target before moving into place.
cp -f "$BINARY_PATH" "${BIN_DST}.new" || rollback
chmod 755 "${BIN_DST}.new" || rollback
"${BIN_DST}.new" --version >/dev/null 2>&1 || { rm -f "${BIN_DST}.new"; echo "ERROR: binary failed --version smoke test on target" >&2; rollback; }
mv -f "${BIN_DST}.new" "$BIN_DST" || rollback

cp -f "${SRC_DIR}/scripts/firewall.sh" "${CONF_DIR}/firewall.sh" || rollback
cp -f "${SRC_DIR}/scripts/doctor.sh" "${CONF_DIR}/doctor.sh" || rollback
chmod 755 "${CONF_DIR}/firewall.sh" "${CONF_DIR}/doctor.sh" || rollback

cp -f "${SRC_DIR}/config/telegram-cidr-v4.txt" "${CONF_DIR}/telegram-cidr-v4.txt" || rollback
cp -f "${SRC_DIR}/config/telegram-cidr-v6.txt" "${CONF_DIR}/telegram-cidr-v6.txt" || rollback
cp -f "${SRC_DIR}/config/${NAME}.env.example" "${CONF_DIR}/config.env.example" || rollback
chmod 644 "${CONF_DIR}/telegram-cidr-v4.txt" "${CONF_DIR}/telegram-cidr-v6.txt" "${CONF_DIR}/config.env.example" || rollback

if [ ! -f "$CONF_FILE" ]; then
    cp -f "${SRC_DIR}/config/${NAME}.env.example" "$CONF_FILE" || rollback
    chmod 600 "$CONF_FILE" || rollback
    echo "[ok] created ${CONF_FILE} (edit LAN_IFACES / TEST_CLIENT_IPS before enabling globally)"
else
    echo "[ok] preserved existing ${CONF_FILE}"
fi

cp -f "${SRC_DIR}/etc/init.d/S98${NAME}" "$INIT_DST" || rollback
chmod 755 "$INIT_DST" || rollback

cp -f "${SRC_DIR}/etc/ndm/netfilter.d/110-${NAME}.sh" "$HOOK_DST" || rollback
chmod 755 "$HOOK_DST" || rollback

# Validate binary config (without requiring LAN_IFACES yet if --skip-start).
"$BIN_DST" --config "$CONF_FILE" --check-config || rollback

if [ "$SKIP_START" = "0" ]; then
    PREFIX="$PREFIX" "$INIT_DST" start || rollback
fi

rm -rf "$BACKUP_DIR"
echo "[done] ${NAME} installed into ${PREFIX}"
