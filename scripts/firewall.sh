#!/bin/sh
# Selective transparent TCP REDIRECT firewall manager for KeeneticOS + Entware.
# Compatible with BusyBox ash and POSIX sh.
#
# Safety guarantees:
# - Uses ONLY dedicated project chains (TG_RE_PROXY_*) or dedicated nft table (inet tg_re_proxy).
# - NEVER calls `iptables -F`, NEVER flushes foreign tables/chains, NEVER modifies NFQWS2 rules.
# - Intercepts ONLY incoming LAN TCP traffic to verified Telegram CIDRs on TG_PORTS (default 80,443,5222).
# - Excludes WAN, loopback, RFC1918, link-local, CGNAT, multicast, and SO_MARKed proxy sockets.
# - NEVER redirects OUTPUT chain -> no redirect loop for outbound proxy connections or TCP fallback.
# - All paths and binaries are overridable via environment variables for isolated testing.

set -u

PREFIX="${PREFIX:-/opt}"
CONF_DIR="${CONF_DIR:-${PREFIX}/etc/tg-re-proxy-rs}"
CONF_FILE="${CONF_FILE:-${CONF_DIR}/config.env}"
CIDR_V4="${CIDR_V4:-${CONF_DIR}/telegram-cidr-v4.txt}"
CIDR_V6="${CIDR_V6:-${CONF_DIR}/telegram-cidr-v6.txt}"
IPT_BIN="${IPT_BIN:-iptables}"
IP6T_BIN="${IP6T_BIN:-ip6tables}"
NFT_BIN="${NFT_BIN:-nft}"
PATH="${PREFIX}/sbin:${PREFIX}/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

CHAIN_NAT4="TG_RE_PROXY_PRE"
CHAIN_IN4="TG_RE_PROXY_IN"
CHAIN_NAT6="TG_RE_PROXY_PRE6"
CHAIN_IN6="TG_RE_PROXY_IN6"
NFT_TABLE="tg_re_proxy"

# Defaults (overridden by config.env)
TG_RE_PROXY_PORT=1444
TG_RE_PROXY_SO_MARK="0x10000000"
LAN_IFACES=""
TEST_CLIENT_IPS=""
EXCLUDE_DST_V4=""
TG_PORTS="80,443,5222"
FW_BACKEND="auto"
IPV6_REDIRECT=0

load_config() {
    if [ -r "$CONF_FILE" ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            case "$line" in
                ''|'#'*) continue ;;
            esac
            key=$(printf '%s' "$line" | sed 's/^[[:space:]]*export[[:space:]]\+//;s/=.*//;s/^[[:space:]]*//;s/[[:space:]]*$//')
            val=$(printf '%s' "$line" | sed 's/^[^=]*=//;s/^[[:space:]]*//;s/[[:space:]]*$//')
            # Strip matching surrounding single or double quotes.
            case "$val" in
                \"*\") val=${val#\"}; val=${val%\"} ;;
                \'*\') val=${val#\'}; val=${val%\'} ;;
            esac
            case "$key" in
                TG_RE_PROXY_PORT) TG_RE_PROXY_PORT="$val" ;;
                TG_RE_PROXY_SO_MARK) TG_RE_PROXY_SO_MARK="$val" ;;
                LAN_IFACES) LAN_IFACES="$val" ;;
                TEST_CLIENT_IPS) TEST_CLIENT_IPS="$val" ;;
                EXCLUDE_DST_V4) EXCLUDE_DST_V4="$val" ;;
                TG_PORTS) TG_PORTS="$val" ;;
                FW_BACKEND) FW_BACKEND="$val" ;;
                IPV6_REDIRECT) IPV6_REDIRECT="$val" ;;
            esac
        done < "$CONF_FILE"
    fi

    # Validate port and ports format strictly.
    case "$TG_RE_PROXY_PORT" in
        ''|*[!0-9]*)
            echo "ERROR: invalid TG_RE_PROXY_PORT" >&2
            return 1
            ;;
    esac
    if [ "$TG_RE_PROXY_PORT" -lt 1 ] || [ "$TG_RE_PROXY_PORT" -gt 65535 ]; then
        echo "ERROR: TG_RE_PROXY_PORT out of range" >&2
        return 1
    fi
    case "$TG_PORTS" in
        ''|*[!0-9,]*)
            echo "ERROR: invalid TG_PORTS (expected comma-separated numbers like 80,443,5222)" >&2
            return 1
            ;;
    esac
    return 0
}

has_cmd() {
    command -v "$1" >/dev/null 2>&1
}

detect_lan_ifaces() {
    if [ -n "$LAN_IFACES" ]; then
        printf '%s\n' "$LAN_IFACES"
        return 0
    fi
    found=""
    if [ -d /sys/class/net ]; then
        for p in /sys/class/net/br* /sys/class/net/lan*; do
            [ -e "$p" ] || continue
            name=$(basename "$p")
            # Default to primary bridge br0 when present unless user listed multiple bridges.
            if [ "$name" = "br0" ]; then
                printf 'br0\n'
                return 0
            fi
            found="${found:+${found} }${name}"
        done
    fi
    if [ -z "$found" ]; then
        echo "ERROR: LAN_IFACES is empty and no br*/lan* interface was auto-detected. Set LAN_IFACES explicitly in ${CONF_FILE}." >&2
        return 1
    fi
    printf '%s\n' "$found"
}

resolve_backend() {
    case "$FW_BACKEND" in
        iptables)
            has_cmd "$IPT_BIN" || { echo "ERROR: iptables binary '${IPT_BIN}' not found" >&2; return 1; }
            echo "iptables"
            ;;
        nftables)
            has_cmd "$NFT_BIN" || { echo "ERROR: nft binary '${NFT_BIN}' not found" >&2; return 1; }
            echo "nftables"
            ;;
        auto)
            if has_cmd "$IPT_BIN"; then
                echo "iptables"
            elif has_cmd "$NFT_BIN"; then
                echo "nftables"
            else
                echo "ERROR: neither iptables nor nft found" >&2
                return 1
            fi
            ;;
        *)
            echo "ERROR: unsupported FW_BACKEND '${FW_BACKEND}' (use auto|iptables|nftables)" >&2
            return 1
            ;;
    esac
}

read_cidrs() {
    file="$1"
    [ -r "$file" ] || { echo "ERROR: CIDR file not readable: ${file}" >&2; return 1; }
    sed 's/#.*$//;s/^[[:space:]]*//;s/[[:space:]]*$//' "$file" | grep -v '^$'
}

ipt_wait_flag() {
    cmd="$1"
    if "$cmd" -w -L -n >/dev/null 2>&1; then
        echo "-w"
    else
        echo ""
    fi
}

ipt_delete_jumps() {
    cmd="$1"
    wflag="$2"
    table="$3"
    parent="$4"
    target="$5"
    # List matching jump specs cleanly without touching any foreign rule.
    guard=0
    while [ "$guard" -lt 64 ]; do
        guard=$((guard + 1))
        rule=$("$cmd" $wflag -t "$table" -S "$parent" 2>/dev/null | grep -E " -j ${target}(\$|[[:space:]])" | head -n 1 || true)
        [ -n "$rule" ] || break
        del_args=$(printf '%s' "$rule" | sed "s/^-A ${parent} //")
        # shellcheck disable=SC2086
        "$cmd" $wflag -t "$table" -D "$parent" $del_args 2>/dev/null || break
    done
}

ipt_add_redirect_rules() {
    cmd="$1"
    wflag="$2"
    chain="$3"
    cidr="$4"
    src_ip="$5"
    use_multiport="$6"

    if [ "$use_multiport" = "1" ]; then
        if [ -n "$src_ip" ]; then
            "$cmd" $wflag -t nat -A "$chain" -s "$src_ip" -d "$cidr" -p tcp -m multiport --dports "$TG_PORTS" -j REDIRECT --to-ports "$TG_RE_PROXY_PORT"
        else
            "$cmd" $wflag -t nat -A "$chain" -d "$cidr" -p tcp -m multiport --dports "$TG_PORTS" -j REDIRECT --to-ports "$TG_RE_PROXY_PORT"
        fi
    else
        old_ifs="$IFS"
        IFS=","
        for p in $TG_PORTS; do
            IFS="$old_ifs"
            [ -n "$p" ] || continue
            if [ -n "$src_ip" ]; then
                "$cmd" $wflag -t nat -A "$chain" -s "$src_ip" -d "$cidr" -p tcp --dport "$p" -j REDIRECT --to-ports "$TG_RE_PROXY_PORT" || return 1
            else
                "$cmd" $wflag -t nat -A "$chain" -d "$cidr" -p tcp --dport "$p" -j REDIRECT --to-ports "$TG_RE_PROXY_PORT" || return 1
            fi
        done
        IFS="$old_ifs"
    fi
}

ipt_start_v4() {
    ifaces=$(detect_lan_ifaces) || return 1
    cidrs=$(read_cidrs "$CIDR_V4") || return 1
    wflag=$(ipt_wait_flag "$IPT_BIN")

    # Create or flush ONLY our own dedicated chains.
    "$IPT_BIN" $wflag -t nat -N "$CHAIN_NAT4" 2>/dev/null || true
    "$IPT_BIN" $wflag -t nat -F "$CHAIN_NAT4" || return 1

    # Exclude packets marked by proxy itself (if xt_mark is supported).
    if [ -n "$TG_RE_PROXY_SO_MARK" ]; then
        "$IPT_BIN" $wflag -t nat -A "$CHAIN_NAT4" -m mark --mark "${TG_RE_PROXY_SO_MARK}/${TG_RE_PROXY_SO_MARK}" -j RETURN 2>/dev/null || true
    fi

    # Exclude local, private, link-local, CGNAT, multicast, reserved destinations.
    for local_net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
        "$IPT_BIN" $wflag -t nat -A "$CHAIN_NAT4" -d "$local_net" -j RETURN || return 1
    done
    for ex in $EXCLUDE_DST_V4; do
        "$IPT_BIN" $wflag -t nat -A "$CHAIN_NAT4" -d "$ex" -j RETURN || return 1
    done

    # Probe xt_multiport on our own chain (fallback to per-port rules if absent).
    use_mp=0
    if "$IPT_BIN" $wflag -t nat -A "$CHAIN_NAT4" -d 192.0.2.1/32 -p tcp -m multiport --dports "$TG_PORTS" -j RETURN 2>/dev/null; then
        "$IPT_BIN" $wflag -t nat -D "$CHAIN_NAT4" -d 192.0.2.1/32 -p tcp -m multiport --dports "$TG_PORTS" -j RETURN 2>/dev/null || true
        use_mp=1
    fi

    for cidr in $cidrs; do
        if [ -n "$TEST_CLIENT_IPS" ]; then
            for src in $TEST_CLIENT_IPS; do
                ipt_add_redirect_rules "$IPT_BIN" "$wflag" "$CHAIN_NAT4" "$cidr" "$src" "$use_mp" || return 1
            done
        else
            ipt_add_redirect_rules "$IPT_BIN" "$wflag" "$CHAIN_NAT4" "$cidr" "" "$use_mp" || return 1
        fi
    done

    # Restrict INPUT access strictly to selected LAN interfaces and proxy port (never WAN).
    "$IPT_BIN" $wflag -t filter -N "$CHAIN_IN4" 2>/dev/null || true
    "$IPT_BIN" $wflag -t filter -F "$CHAIN_IN4" || return 1
    for iface in $ifaces; do
        if [ -n "$TEST_CLIENT_IPS" ]; then
            for src in $TEST_CLIENT_IPS; do
                "$IPT_BIN" $wflag -t filter -A "$CHAIN_IN4" -i "$iface" -s "$src" -p tcp --dport "$TG_RE_PROXY_PORT" -j ACCEPT || return 1
            done
        else
            "$IPT_BIN" $wflag -t filter -A "$CHAIN_IN4" -i "$iface" -p tcp --dport "$TG_RE_PROXY_PORT" -j ACCEPT || return 1
        fi
    done
    # Drop any non-LAN direct probes to listener port (keeps loopback allowed via -i lo).
    "$IPT_BIN" $wflag -t filter -A "$CHAIN_IN4" ! -i lo -p tcp --dport "$TG_RE_PROXY_PORT" -j DROP || return 1

    # Re-sync PREROUTING & INPUT jumps idempotently without duplicates.
    ipt_delete_jumps "$IPT_BIN" "$wflag" nat PREROUTING "$CHAIN_NAT4"
    for iface in $ifaces; do
        "$IPT_BIN" $wflag -t nat -I PREROUTING 1 -i "$iface" -p tcp -j "$CHAIN_NAT4" || return 1
    done

    ipt_delete_jumps "$IPT_BIN" "$wflag" filter INPUT "$CHAIN_IN4"
    "$IPT_BIN" $wflag -t filter -I INPUT 1 -p tcp --dport "$TG_RE_PROXY_PORT" -j "$CHAIN_IN4" || return 1
    return 0
}

ipt_stop_v4() {
    has_cmd "$IPT_BIN" || return 0
    wflag=$(ipt_wait_flag "$IPT_BIN")
    ipt_delete_jumps "$IPT_BIN" "$wflag" nat PREROUTING "$CHAIN_NAT4"
    ipt_delete_jumps "$IPT_BIN" "$wflag" filter INPUT "$CHAIN_IN4"
    "$IPT_BIN" $wflag -t nat -F "$CHAIN_NAT4" 2>/dev/null || true
    "$IPT_BIN" $wflag -t nat -X "$CHAIN_NAT4" 2>/dev/null || true
    "$IPT_BIN" $wflag -t filter -F "$CHAIN_IN4" 2>/dev/null || true
    "$IPT_BIN" $wflag -t filter -X "$CHAIN_IN4" 2>/dev/null || true
    return 0
}

ipt_start_v6() {
    [ "$IPV6_REDIRECT" = "1" ] || return 0
    if ! has_cmd "$IP6T_BIN"; then
        echo "WARN: IPV6_REDIRECT=1 requested, but ip6tables is absent; IPv6 traffic will bypass proxy (IPv6 is NOT disabled globally)." >&2
        return 0
    fi
    ifaces=$(detect_lan_ifaces) || return 1
    cidrs=$(read_cidrs "$CIDR_V6") || return 1
    wflag=$(ipt_wait_flag "$IP6T_BIN")

    if ! "$IP6T_BIN" $wflag -t nat -N "$CHAIN_NAT6" 2>/dev/null && ! "$IP6T_BIN" $wflag -t nat -L "$CHAIN_NAT6" -n >/dev/null 2>&1; then
        echo "WARN: kernel lacks ip6table_nat; IPv6 REDIRECT skipped (clients with IPv6 may bypass proxy)." >&2
        return 0
    fi
    "$IP6T_BIN" $wflag -t nat -F "$CHAIN_NAT6" || return 1

    if [ -n "$TG_RE_PROXY_SO_MARK" ]; then
        "$IP6T_BIN" $wflag -t nat -A "$CHAIN_NAT6" -m mark --mark "${TG_RE_PROXY_SO_MARK}/${TG_RE_PROXY_SO_MARK}" -j RETURN 2>/dev/null || true
    fi
    for local6 in ::1/128 fe80::/10 fc00::/7 ff00::/8; do
        "$IP6T_BIN" $wflag -t nat -A "$CHAIN_NAT6" -d "$local6" -j RETURN || return 1
    done

    use_mp=0
    if "$IP6T_BIN" $wflag -t nat -A "$CHAIN_NAT6" -d 2001:db8::1/128 -p tcp -m multiport --dports "$TG_PORTS" -j RETURN 2>/dev/null; then
        "$IP6T_BIN" $wflag -t nat -D "$CHAIN_NAT6" -d 2001:db8::1/128 -p tcp -m multiport --dports "$TG_PORTS" -j RETURN 2>/dev/null || true
        use_mp=1
    fi

    for cidr in $cidrs; do
        if ! ipt_add_redirect_rules "$IP6T_BIN" "$wflag" "$CHAIN_NAT6" "$cidr" "" "$use_mp" 2>/dev/null; then
            echo "WARN: ip6tables REDIRECT target unsupported; cleaning IPv6 chain." >&2
            ipt_stop_v6
            return 0
        fi
    done

    "$IP6T_BIN" $wflag -t filter -N "$CHAIN_IN6" 2>/dev/null || true
    "$IP6T_BIN" $wflag -t filter -F "$CHAIN_IN6" || return 1
    for iface in $ifaces; do
        "$IP6T_BIN" $wflag -t filter -A "$CHAIN_IN6" -i "$iface" -p tcp --dport "$TG_RE_PROXY_PORT" -j ACCEPT || return 1
    done
    "$IP6T_BIN" $wflag -t filter -A "$CHAIN_IN6" ! -i lo -p tcp --dport "$TG_RE_PROXY_PORT" -j DROP || return 1

    ipt_delete_jumps "$IP6T_BIN" "$wflag" nat PREROUTING "$CHAIN_NAT6"
    for iface in $ifaces; do
        "$IP6T_BIN" $wflag -t nat -I PREROUTING 1 -i "$iface" -p tcp -j "$CHAIN_NAT6" || return 1
    done
    ipt_delete_jumps "$IP6T_BIN" "$wflag" filter INPUT "$CHAIN_IN6"
    "$IP6T_BIN" $wflag -t filter -I INPUT 1 -p tcp --dport "$TG_RE_PROXY_PORT" -j "$CHAIN_IN6" || return 1
    return 0
}

ipt_stop_v6() {
    has_cmd "$IP6T_BIN" || return 0
    wflag=$(ipt_wait_flag "$IP6T_BIN")
    ipt_delete_jumps "$IP6T_BIN" "$wflag" nat PREROUTING "$CHAIN_NAT6"
    ipt_delete_jumps "$IP6T_BIN" "$wflag" filter INPUT "$CHAIN_IN6"
    "$IP6T_BIN" $wflag -t nat -F "$CHAIN_NAT6" 2>/dev/null || true
    "$IP6T_BIN" $wflag -t nat -X "$CHAIN_NAT6" 2>/dev/null || true
    "$IP6T_BIN" $wflag -t filter -F "$CHAIN_IN6" 2>/dev/null || true
    "$IP6T_BIN" $wflag -t filter -X "$CHAIN_IN6" 2>/dev/null || true
    return 0
}

nft_join_csv() {
    printf '%s\n' "$*" | tr ' \n' ',' | sed 's/,\+/,/g;s/^,//;s/,$//'
}

nft_start() {
    ifaces=$(detect_lan_ifaces) || return 1
    cidrs4=$(read_cidrs "$CIDR_V4") || return 1
    iface_set=$(for i in $ifaces; do printf '"%s",' "$i"; done | sed 's/,$//')
    cidr4_set=$(nft_join_csv $cidrs4)
    port_set="$TG_PORTS"

    nft_stop
    {
        echo "table inet ${NFT_TABLE} {"
        echo "  chain prerouting {"
        echo "    type nat hook prerouting priority dstnat - 5; policy accept;"
        echo "    iifname != { ${iface_set} } return"
        if [ -n "$TG_RE_PROXY_SO_MARK" ]; then
            echo "    meta mark & ${TG_RE_PROXY_SO_MARK} == ${TG_RE_PROXY_SO_MARK} return"
        fi
        echo "    ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return"
        if [ -n "$EXCLUDE_DST_V4" ]; then
            ex_set=$(nft_join_csv $EXCLUDE_DST_V4)
            echo "    ip daddr { ${ex_set} } return"
        fi
        if [ -n "$TEST_CLIENT_IPS" ]; then
            src_set=$(nft_join_csv $TEST_CLIENT_IPS)
            echo "    ip saddr { ${src_set} } ip daddr { ${cidr4_set} } tcp dport { ${port_set} } redirect to :${TG_RE_PROXY_PORT}"
        else
            echo "    ip daddr { ${cidr4_set} } tcp dport { ${port_set} } redirect to :${TG_RE_PROXY_PORT}"
        fi
        if [ "$IPV6_REDIRECT" = "1" ] && [ -r "$CIDR_V6" ]; then
            cidrs6=$(read_cidrs "$CIDR_V6")
            cidr6_set=$(nft_join_csv $cidrs6)
            echo "    ip6 daddr { ::1/128, fe80::/10, fc00::/7, ff00::/8 } return"
            echo "    ip6 daddr { ${cidr6_set} } tcp dport { ${port_set} } redirect to :${TG_RE_PROXY_PORT}"
        fi
        echo "  }"
        echo "  chain input {"
        echo "    type filter hook input priority filter - 5; policy accept;"
        echo "    iifname \"lo\" accept"
        echo "    tcp dport != ${TG_RE_PROXY_PORT} return"
        echo "    iifname { ${iface_set} } accept"
        echo "    drop"
        echo "  }"
        echo "}"
    } | "$NFT_BIN" -f -
}

nft_stop() {
    has_cmd "$NFT_BIN" || return 0
    "$NFT_BIN" delete table inet "$NFT_TABLE" 2>/dev/null || true
}

status_fw() {
    backend=$(resolve_backend) || return 1
    echo "backend: ${backend}"
    if [ "$backend" = "iptables" ]; then
        wflag=$(ipt_wait_flag "$IPT_BIN")
        if "$IPT_BIN" $wflag -t nat -L "$CHAIN_NAT4" -n >/dev/null 2>&1; then
            cnt=$("$IPT_BIN" $wflag -t nat -S "$CHAIN_NAT4" 2>/dev/null | grep -c ' -j REDIRECT ' || echo 0)
            echo "ipv4_chain: active (${cnt} redirect rules)"
        else
            echo "ipv4_chain: inactive"
            return 1
        fi
        if has_cmd "$IP6T_BIN" && "$IP6T_BIN" $wflag -t nat -L "$CHAIN_NAT6" -n >/dev/null 2>&1; then
            cnt6=$("$IP6T_BIN" $wflag -t nat -S "$CHAIN_NAT6" 2>/dev/null | grep -c ' -j REDIRECT ' || echo 0)
            echo "ipv6_chain: active (${cnt6} redirect rules)"
        else
            echo "ipv6_chain: inactive"
        fi
    else
        if "$NFT_BIN" list table inet "$NFT_TABLE" >/dev/null 2>&1; then
            echo "nft_table: active (inet ${NFT_TABLE})"
        else
            echo "nft_table: inactive"
            return 1
        fi
    fi
}

cmd="${1:-}"
case "$cmd" in
    start)
        load_config || exit 1
        backend=$(resolve_backend) || exit 1
        if [ "$backend" = "iptables" ]; then
            ipt_start_v4 || { ipt_stop_v4; exit 1; }
            ipt_start_v6 || true
        else
            nft_start || { nft_stop; exit 1; }
        fi
        ;;
    stop)
        load_config 2>/dev/null || true
        ipt_stop_v4
        ipt_stop_v6
        nft_stop
        ;;
    restart)
        "$0" stop
        "$0" start
        ;;
    reload-v4)
        load_config || exit 1
        backend=$(resolve_backend) || exit 1
        if [ "$backend" = "iptables" ]; then
            ipt_start_v4
        else
            nft_start
        fi
        ;;
    reload-v6)
        load_config || exit 1
        backend=$(resolve_backend) || exit 1
        if [ "$backend" = "iptables" ]; then
            ipt_start_v6
        else
            nft_start
        fi
        ;;
    status)
        load_config || exit 1
        status_fw
        ;;
    check)
        load_config || exit 1
        resolve_backend >/dev/null || exit 1
        read_cidrs "$CIDR_V4" >/dev/null || exit 1
        detect_lan_ifaces >/dev/null || exit 1
        echo "firewall config OK"
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|reload-v4|reload-v6|status|check}" >&2
        exit 2
        ;;
esac
