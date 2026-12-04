#!/bin/sh
# Clean uninstaller for tg-re-proxy-rs (KeeneticOS + Entware).
# Removes ONLY tg-re-proxy-rs firewall rules, hooks, scripts, binary, and runtime files.
# Preserves config.env unless --purge-config is explicitly passed.

set -u

NAME="tg-re-proxy-rs"
PREFIX="/opt"
DRY_RUN=0
PURGE_CONFIG=0

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Options:
  --prefix <DIR>     Installation prefix (default: /opt)
  --purge-config     Also delete config.env and remove ${NAME} config directory
  --dry-run          Show what would be removed without modifying the system
  -h, --help         Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="${2:-}"; shift 2 ;;
        --purge-config) PURGE_CONFIG=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

BIN_DST="${PREFIX}/bin/${NAME}"
CONF_DIR="${PREFIX}/etc/${NAME}"
INIT_DST="${PREFIX}/etc/init.d/S98${NAME}"
HOOK_DST="${PREFIX}/etc/ndm/netfilter.d/110-${NAME}.sh"
RUN_DIR="${PREFIX}/var/run"
LOGFILE="${LOGFILE:-/tmp/${NAME}.log}"

if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] would stop service and remove ONLY own firewall chains"
    echo "[dry-run] would delete: ${HOOK_DST}, ${INIT_DST}, ${BIN_DST}"
    echo "[dry-run] would delete scripts/cidrs inside ${CONF_DIR}"
    if [ "$PURGE_CONFIG" = "1" ]; then
        echo "[dry-run] would purge ${CONF_DIR}"
    else
        echo "[dry-run] would keep ${CONF_DIR}/config.env"
    fi
    exit 0
fi

# 1. Stop service & remove our own redirect chains FIRST.
if [ -x "$INIT_DST" ]; then
    PREFIX="$PREFIX" "$INIT_DST" stop || true
elif [ -r "${CONF_DIR}/firewall.sh" ]; then
    fw="${CONF_DIR}/firewall.sh"
    PREFIX="$PREFIX" CONF_DIR="$CONF_DIR" sh "$fw" stop || true
fi

# 2. Remove hook, init script, binary, runtime files.
rm -f "$HOOK_DST" "$INIT_DST" "$BIN_DST" "${BIN_DST}.new"
rm -f "${RUN_DIR}/${NAME}.pid" "${RUN_DIR}/${NAME}-watchdog.pid" "${RUN_DIR}/${NAME}.ready" "$LOGFILE" "${LOGFILE}.tmp"

# 3. Remove managed scripts & CIDR lists; optionally purge user config.
rm -f \
    "${CONF_DIR}/firewall.sh" \
    "${CONF_DIR}/doctor.sh" \
    "${CONF_DIR}/telegram-cidr-v4.txt" \
    "${CONF_DIR}/telegram-cidr-v6.txt" \
    "${CONF_DIR}/config.env.example"

if [ "$PURGE_CONFIG" = "1" ]; then
    rm -f "${CONF_DIR}/config.env"
    rmdir "$CONF_DIR" 2>/dev/null || rm -rf "$CONF_DIR"
    echo "[done] ${NAME} completely removed (including config)"
else
    rmdir "$CONF_DIR" 2>/dev/null || true
    echo "[done] ${NAME} removed (config.env preserved if present; use --purge-config to delete)"
fi
