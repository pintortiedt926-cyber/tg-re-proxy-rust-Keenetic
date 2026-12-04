#!/bin/sh
# Explicit, opt-in probe that creates and immediately deletes temporary
# unreferenced iptables/ip6tables test chains to verify REDIRECT and match
# module support on a Linux/KeeneticOS device.
#
# Does NOT alter traffic routing (chains are never attached to PREROUTING/INPUT).
# Requires passing --confirm explicitly.

set -u

if [ "${1:-}" != "--confirm" ]; then
    echo "Usage: $0 --confirm" >&2
    echo "Creates and immediately deletes an unattached temporary chain to probe REDIRECT support." >&2
    exit 2
fi

CHAIN="TG_RE_PROXY_PROBE_$$"

probe_cmd() {
    cmd="$1"
    test_cidr="$2"
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "${cmd}: not installed"
        return 0
    fi
    wflag="-w"
    "$cmd" -w -L -n >/dev/null 2>&1 || wflag=""

    echo "--- Probing ${cmd} (unattached chain ${CHAIN}) ---"
    if ! "$cmd" $wflag -t nat -N "$CHAIN" 2>/dev/null; then
        echo "  nat table: FAIL (cannot create temporary chain)"
        return 0
    fi
    echo "  nat table: OK"

    if "$cmd" $wflag -t nat -A "$CHAIN" -p tcp -d "$test_cidr" --dport 443 -j REDIRECT --to-ports 1444 2>/dev/null; then
        echo "  REDIRECT target: OK"
    else
        echo "  REDIRECT target: FAIL"
    fi

    if "$cmd" $wflag -t nat -A "$CHAIN" -p tcp -m multiport --dports 80,443,5222 -j RETURN 2>/dev/null; then
        echo "  multiport match: OK"
    else
        echo "  multiport match: FAIL (will use per-port rules fallback)"
    fi

    if "$cmd" $wflag -t nat -A "$CHAIN" -m mark --mark 0x10000000/0x10000000 -j RETURN 2>/dev/null; then
        echo "  mark match: OK"
    else
        echo "  mark match: FAIL"
    fi

    "$cmd" $wflag -t nat -F "$CHAIN" 2>/dev/null || true
    "$cmd" $wflag -t nat -X "$CHAIN" 2>/dev/null || true
    echo "  cleanup: OK"
}

probe_cmd iptables "192.0.2.0/24"
probe_cmd ip6tables "2001:db8::/32"
