#!/usr/bin/env bash
# Isolated lifecycle test inside a dedicated Linux network namespace and temp $PREFIX.
# Tests: install --dry-run, bad checksum, wrong ELF arch, install, upgrade preserving config,
# rollback on broken binary, start/repeat-start/status/restart, netfilter.d hook replay,
# SIGKILL crash + watchdog restart + fail-open removal of redirect rules, stop, uninstall.

set -euo pipefail

BIN="${1:?Usage: $0 <path-to-native-x86_64-binary> [wrong-arch-elf]}"
WRONG_BIN="${2:-}"
REPO_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d /tmp/tg-re-proxy-life.XXXXXX)
PREFIX="$WORK/opt"
LOGFILE="$WORK/service.log"
NS="tgre_life_$$"

cleanup() {
    set +e
    ip netns exec "$NS" env PREFIX="$PREFIX" LOGFILE="$LOGFILE" "$PREFIX/etc/init.d/S98tg-re-proxy-rs" stop >/dev/null 2>&1 || true
    ip netns delete "$NS" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

ip netns add "$NS"
ip -n "$NS" link set lo up
ip -n "$NS" link add br0 type dummy
ip -n "$NS" link set br0 up

# Pre-existing foreign chain that MUST survive every operation.
ip netns exec "$NS" iptables -w -t nat -N FOREIGN_CHAIN
ip netns exec "$NS" iptables -w -t nat -A PREROUTING -j FOREIGN_CHAIN

SHA=$(sha256sum "$BIN" | awk '{print $1}')

# 1) --dry-run creates nothing
sh "$REPO_DIR/scripts/install.sh" --binary "$BIN" --src-dir "$REPO_DIR" --prefix "$PREFIX" --checksum "$SHA" --dry-run >/dev/null
test ! -e "$PREFIX/bin/tg-re-proxy-rs"
echo "[ok] install --dry-run made zero writes"

# 2) Bad checksum rejected
! sh "$REPO_DIR/scripts/install.sh" --binary "$BIN" --src-dir "$REPO_DIR" --prefix "$PREFIX" --checksum "0000000000000000000000000000000000000000000000000000000000000000" --skip-start >/dev/null 2>&1
echo "[ok] checksum mismatch rejected"

# 3) Wrong ELF arch rejected (if supplied)
if [ -n "$WRONG_BIN" ] && [ -f "$WRONG_BIN" ]; then
    ! sh "$REPO_DIR/scripts/install.sh" --binary "$WRONG_BIN" --src-dir "$REPO_DIR" --prefix "$PREFIX" --skip-start >/dev/null 2>&1
    echo "[ok] wrong ELF architecture rejected"
fi

# 4) Clean install (--skip-start), configure LAN_IFACES=br0 and fast watchdog
sh "$REPO_DIR/scripts/install.sh" --binary "$BIN" --src-dir "$REPO_DIR" --prefix "$PREFIX" --checksum "$SHA" --skip-start >/dev/null
cat > "$PREFIX/etc/tg-re-proxy-rs/config.env" <<EOF
TG_RE_PROXY_HOST=127.0.0.1
TG_RE_PROXY_PORT=15444
TG_RE_PROXY_POOL_SIZE=0
TG_RE_PROXY_NO_CFPROXY=1
TG_RE_PROXY_SO_MARK=0x10000000
LAN_IFACES=br0
TG_PORTS=80,443,5222
FW_BACKEND=iptables
IPV6_REDIRECT=0
WATCHDOG_ENABLED=1
WATCHDOG_INTERVAL_SECS=1
WATCHDOG_MAX_RESTARTS=1
WATCHDOG_WINDOW_SECS=60
# CUSTOM_USER_MARKER=keep-me
EOF

# 5) Upgrade preserves custom config.env
sh "$REPO_DIR/scripts/install.sh" --binary "$BIN" --src-dir "$REPO_DIR" --prefix "$PREFIX" --checksum "$SHA" --skip-start >/dev/null
grep -q "CUSTOM_USER_MARKER=keep-me" "$PREFIX/etc/tg-re-proxy-rs/config.env"
echo "[ok] upgrade preserved custom config.env"

# 6) Failed upgrade (valid ELF header matching host? use /bin/false!) triggers rollback
if [ -x /bin/false ]; then
    ! sh "$REPO_DIR/scripts/install.sh" --binary /bin/false --src-dir "$REPO_DIR" --prefix "$PREFIX" --skip-start >/dev/null 2>&1
    "$PREFIX/bin/tg-re-proxy-rs" --version | grep -q "^tg-re-proxy-rs "
    echo "[ok] failed upgrade rolled back to working binary"
fi

INIT="$PREFIX/etc/init.d/S98tg-re-proxy-rs"
HOOK="$PREFIX/etc/ndm/netfilter.d/110-tg-re-proxy-rs.sh"

# 7) check-config, doctor, start, idempotent repeat-start, status, restart, netfilter hook
ip netns exec "$NS" env PREFIX="$PREFIX" LOGFILE="$LOGFILE" "$INIT" check-config >/dev/null
DOC_OUT=$(ip netns exec "$NS" env PREFIX="$PREFIX" LOGFILE="$LOGFILE" "$INIT" doctor)
printf '%s\n' "$DOC_OUT" | grep -q "recommended_target:"
ip netns exec "$NS" env PREFIX="$PREFIX" LOGFILE="$LOGFILE" "$INIT" start
ip netns exec "$NS" env PREFIX="$PREFIX" LOGFILE="$LOGFILE" "$INIT" start
STAT_OUT=$(ip netns exec "$NS" env PREFIX="$PREFIX" LOGFILE="$LOGFILE" "$INIT" status)
printf '%s\n' "$STAT_OUT" | grep -q "running"
ip netns exec "$NS" env PREFIX="$PREFIX" LOGFILE="$LOGFILE" table=nat type=iptables "$HOOK"
JUMPS=$(ip netns exec "$NS" iptables -w -t nat -S PREROUTING | grep -c 'TG_RE_PROXY_PRE')
test "$JUMPS" -eq 1
ip netns exec "$NS" env PREFIX="$PREFIX" LOGFILE="$LOGFILE" "$INIT" restart
echo "[ok] init lifecycle + netfilter.d hook idempotency verified"

# 8) Simulate sudden SIGKILL crash -> watchdog restarts once -> 2nd SIGKILL exhausts budget -> FAIL-OPEN removes redirect rules!
PID1=$(cat "$PREFIX/var/run/tg-re-proxy-rs.pid")
kill -KILL "$PID1"
sleep 2.2
PID2=$(cat "$PREFIX/var/run/tg-re-proxy-rs.pid" 2>/dev/null || echo "")
test -n "$PID2" && test "$PID2" != "$PID1"
kill -0 "$PID2"
echo "[ok] watchdog automatically restarted crashed proxy ($PID1 -> $PID2)"

kill -KILL "$PID2"
sleep 2.2
! ip netns exec "$NS" iptables -w -t nat -L TG_RE_PROXY_PRE -n >/dev/null 2>&1
echo "[ok] watchdog fail-open removed own redirect rules after exhausting restart budget"

# 9) Uninstall preserving config, then reinstall and uninstall --purge-config
ip netns exec "$NS" env LOGFILE="$LOGFILE" sh "$REPO_DIR/scripts/uninstall.sh" --prefix "$PREFIX" >/dev/null
test ! -e "$PREFIX/bin/tg-re-proxy-rs"
test ! -e "$HOOK"
test -f "$PREFIX/etc/tg-re-proxy-rs/config.env"
echo "[ok] uninstall removed binary/hook while preserving config.env"

ip netns exec "$NS" env LOGFILE="$LOGFILE" sh "$REPO_DIR/scripts/uninstall.sh" --prefix "$PREFIX" --purge-config >/dev/null
test ! -d "$PREFIX/etc/tg-re-proxy-rs"
ip netns exec "$NS" iptables -w -t nat -L FOREIGN_CHAIN -n >/dev/null 2>&1
echo "[ok] uninstall --purge-config cleaned directory and preserved FOREIGN_CHAIN"
echo "=== ALL LIFECYCLE TESTS PASSED ==="
