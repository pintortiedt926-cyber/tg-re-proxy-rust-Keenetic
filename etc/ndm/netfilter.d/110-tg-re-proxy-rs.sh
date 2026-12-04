#!/bin/sh
# KeeneticOS NDM netfilter.d hook for tg-re-proxy-rs.
# Installed at /opt/etc/ndm/netfilter.d/110-tg-re-proxy-rs.sh (runs after 100-nfqws2.sh).
# Restores ONLY tg-re-proxy-rs chains idempotently after interface changes or firmware firewall reload.

PREFIX="${PREFIX:-/opt}"
INIT_SCRIPT="${PREFIX}/etc/init.d/S98tg-re-proxy-rs"
PIDFILE="${PREFIX}/var/run/tg-re-proxy-rs.pid"

[ -x "$INIT_SCRIPT" ] || exit 0
[ -f "$PIDFILE" ] || exit 0
pid=$(cat "$PIDFILE" 2>/dev/null || echo "")
case "$pid" in
    ''|*[!0-9]*) exit 0 ;;
esac
kill -0 "$pid" 2>/dev/null || exit 0

case "${table:-}" in
    nat|filter) ;;
    *) exit 0 ;;
esac

case "${type:-iptables}" in
    iptables|ip6tables) action="firewall-${type:-iptables}" ;;
    *) exit 0 ;;
esac

rc=1
for attempt in 1 2 3 4 5; do
    "$INIT_SCRIPT" "$action"
    rc=$?
    [ "$rc" -eq 0 ] && exit 0
    [ "$attempt" -eq 5 ] && break
    sleep 1
done
exit "$rc"
