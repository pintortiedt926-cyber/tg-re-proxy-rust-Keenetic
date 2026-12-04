#!/bin/sh
# Read-only diagnostics for KeeneticOS + Entware (BusyBox ash / POSIX sh).
# Collects ONLY anonymized hardware/ABI/kernel/Netfilter facts needed to pick
# the right tg-re-proxy-rs binary and firewall backend.
# Does NOT touch firewall rules, running-config, MACs, serial numbers,
# public IPs, passwords, tokens, or raw ndmc dumps.

set -u

PREFIX="${PREFIX:-/opt}"
PATH="${PREFIX}/sbin:${PREFIX}/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

has_cmd() {
    command -v "$1" >/dev/null 2>&1
}

elf_inspect() {
    target="$1"
    [ -r "$target" ] || return 1
    if ! has_cmd od; then
        echo "unavailable (no od)"
        return 0
    fi
    hdr=$(od -An -tx1 -N 20 "$target" 2>/dev/null | tr -s ' \t\n' ' ' | sed 's/^ //;s/ $//')
    set -- $hdr
    [ $# -ge 20 ] || return 1
    [ "$1$2$3$4" = "7f454c46" ] || { echo "not-elf"; return 0; }

    case "$5" in
        01) bits="32-bit" ;;
        02) bits="64-bit" ;;
        *)  bits="unknown-bits($5)" ;;
    esac
    case "$6" in
        01) endian="little" ; e_mach="${20}${19}" ;;
        02) endian="big"    ; e_mach="${19}${20}" ;;
        *)  endian="unknown($6)"; e_mach="0000" ;;
    esac
    case "$e_mach" in
        00b7) mach="aarch64" ;;
        0028) mach="arm" ;;
        0008) mach="mips" ;;
        003e) mach="x86_64" ;;
        0003) mach="i386" ;;
        *)    mach="elf-0x${e_mach}" ;;
    esac

    flags_note=""
    if [ "$mach" = "arm" ] && [ "$bits" = "32-bit" ]; then
        fh=$(od -An -tx1 -j 36 -N 4 "$target" 2>/dev/null | tr -s ' \t\n' ' ' | sed 's/^ //;s/ $//')
        set -- $fh
        if [ $# -eq 4 ]; then
            if [ "$endian" = "little" ]; then
                fbyte="$1"
                hfbyte="$2"
            else
                fbyte="$4"
                hfbyte="$3"
            fi
            # EF_ARM_ABI_FLOAT_HARD = 0x00000400, EF_ARM_ABI_FLOAT_SOFT = 0x00000200
            case "$hfbyte" in
                04|05|06|07|0c|0d|0e|0f) flags_note=" hard-float" ;;
                02|03|0a|0b) flags_note=" soft-float" ;;
                *) flags_note=" flags=0x${hfbyte}${fbyte}" ;;
            esac
        fi
    elif [ "$mach" = "mips" ] && [ "$bits" = "32-bit" ]; then
        fh=$(od -An -tx1 -j 36 -N 4 "$target" 2>/dev/null | tr -s ' \t\n' ' ' | sed 's/^ //;s/ $//')
        set -- $fh
        if [ $# -eq 4 ]; then
            if [ "$endian" = "little" ]; then
                top="$4"
            else
                top="$1"
            fi
            # EF_MIPS_ARCH: 0x50=mips32, 0x70=mips32r2, 0x90=mips32r6
            case "$top" in
                7*) flags_note=" mips32r2" ;;
                5*) flags_note=" mips32r1" ;;
                9*) flags_note=" mips32r6" ;;
                *)  flags_note=" arch-top=0x${top}" ;;
            esac
        fi
    fi

    echo "${mach} ${bits} ${endian}-endian${flags_note}"
}

check_module() {
    mod="$1"
    if [ -r /proc/modules ] && grep -q "^${mod} " /proc/modules 2>/dev/null; then
        echo "loaded"
        return 0
    fi
    kver=$(uname -r 2>/dev/null || echo "")
    for d in "/lib/modules/${kver}" "/lib/system-modules/${kver}" /lib/system-modules; do
        [ -d "$d" ] || continue
        if find "$d" -name "${mod}.ko*" 2>/dev/null | grep -q .; then
            echo "available-file"
            return 0
        fi
    done
    # Check built-in modules list when present on Linux
    if [ -n "$kver" ] && [ -r "/lib/modules/${kver}/modules.builtin" ]; then
        if grep -q "/${mod}.ko" "/lib/modules/${kver}/modules.builtin" 2>/dev/null; then
            echo "builtin"
            return 0
        fi
    fi
    echo "unknown/absent"
}

sanitize_ndmc_version() {
    ndmc_bin=""
    if [ -x /bin/ndmc ]; then
        ndmc_bin=/bin/ndmc
    elif has_cmd ndmc; then
        ndmc_bin=$(command -v ndmc)
    fi
    if [ -z "$ndmc_bin" ]; then
        echo "ndmc: not available"
        return 0
    fi
    sys_ld="/lib:/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    out=$(LD_LIBRARY_PATH="$sys_ld" "$ndmc_bin" -c 'show version' 2>/dev/null || true)
    if [ -z "$out" ]; then
        echo "ndmc: empty output"
        return 0
    fi
    # Emit ONLY allowlisted hardware/firmware lines; never dump raw output, serials, or tags.
    echo "$out" | awk -F':' '
        BEGIN { IGNORECASE = 1 }
        /^[[:space:]]*(release|sandbox|title|model|hw_version|arch|manufacturer|device)[[:space:]]*:/ {
            k=$1; v=$2;
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", k);
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", v);
            gsub(/[[:cntrl:]]/, "", v);
            printf "  %s: %s\n", tolower(k), v;
        }
    '
}

recommend_target() {
    u_arch="$1"
    opkg_arches="$2"
    elf_info="$3"

    case "$opkg_arches" in
        *aarch64*) echo "aarch64-unknown-linux-musl" ; return 0 ;;
        *armv7-3.2*|*armv7sf*) echo "armv7-unknown-linux-musleabi (soft-float; verify ELF flags)" ; return 0 ;;
        *armv7hf*) echo "armv7-unknown-linux-musleabihf (hard-float)" ; return 0 ;;
        *armv5*)   echo "armv5te-unknown-linux-musleabi" ; return 0 ;;
        *mipsel*)  echo "mipsel-unknown-linux-musl (Tier-3 MIPS32r2 soft-float)" ; return 0 ;;
        *mips-*)   echo "mips-unknown-linux-musl (Tier-3 MIPS32r2 big-endian soft-float)" ; return 0 ;;
        *x64*|*x86_64*) echo "x86_64-unknown-linux-musl" ; return 0 ;;
    esac

    case "$elf_info" in
        "aarch64 64-bit little"*) echo "aarch64-unknown-linux-musl" ; return 0 ;;
        "arm 32-bit little"*"hard-float"*) echo "armv7-unknown-linux-musleabihf" ; return 0 ;;
        "arm 32-bit little"*) echo "armv7-unknown-linux-musleabi" ; return 0 ;;
        "mips 32-bit little"*"mips32r2"*) echo "mipsel-unknown-linux-musl (Tier-3)" ; return 0 ;;
        "mips 32-bit big"*"mips32r2"*) echo "mips-unknown-linux-musl (Tier-3)" ; return 0 ;;
        "x86_64 64-bit little"*) echo "x86_64-unknown-linux-musl" ; return 0 ;;
    esac

    case "$u_arch" in
        aarch64|arm64) echo "aarch64-unknown-linux-musl (verify userspace is 64-bit)" ;;
        armv7*) echo "armv7-unknown-linux-musleabi or musleabihf (check float ABI)" ;;
        mipsel) echo "mipsel-unknown-linux-musl (Tier-3)" ;;
        mips)   echo "mips-unknown-linux-musl or mipsel (check ELF endian!)" ;;
        x86_64) echo "x86_64-unknown-linux-musl" ;;
        *)      echo "unknown (manual review required)" ;;
    esac
}

echo "=== tg-re-proxy-rs doctor (read-only, anonymized) ==="

u_m=$(uname -m 2>/dev/null || echo "unknown")
u_r=$(uname -r 2>/dev/null || echo "unknown")
echo "kernel_arch: ${u_m}"
echo "kernel_release: ${u_r}"

if [ -r /proc/cpuinfo ]; then
    cpu_cores=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo "1")
    cpu_isa=$(grep -m1 -E '^(Features|flags|isa|cpu model|model name|Hardware)' /proc/cpuinfo 2>/dev/null | sed 's/[[:space:]]\+/ /g' || true)
    echo "cpu_cores: ${cpu_cores}"
    [ -n "$cpu_isa" ] && echo "cpu_hint: ${cpu_isa}"
fi

echo "--- Userspace ELF / ABI ---"
entware_probe=""
for cand in "${PREFIX}/bin/opkg" "${PREFIX}/bin/busybox" /bin/busybox /bin/sh; do
    if [ -r "$cand" ]; then
        entware_probe="$cand"
        break
    fi
done
elf_info="unknown"
if [ -n "$entware_probe" ]; then
    elf_info=$(elf_inspect "$entware_probe" || echo "unknown")
    echo "probe_binary: ${entware_probe}"
    echo "probe_elf: ${elf_info}"
fi

echo "--- Entware / opkg ---"
opkg_arches=""
if [ -d "${PREFIX}" ]; then
    echo "prefix_exists: yes (${PREFIX})"
else
    echo "prefix_exists: no (${PREFIX})"
fi
if has_cmd opkg; then
    opkg_arches=$(opkg print-architecture 2>/dev/null | tr '\n' ';' | sed 's/;$//' || true)
    echo "opkg_present: yes"
    echo "opkg_arches: ${opkg_arches}"
else
    echo "opkg_present: no"
fi
[ -d "${PREFIX}/etc/init.d" ] && echo "entware_init_dir: yes" || echo "entware_init_dir: no"
[ -d "${PREFIX}/etc/ndm/netfilter.d" ] && echo "keenetic_netfilter_hook_dir: yes" || echo "keenetic_netfilter_hook_dir: no"
[ -f "${PREFIX}/etc/ssl/certs/ca-certificates.crt" ] && echo "entware_ca_bundle: yes" || echo "entware_ca_bundle: no"

echo "--- Recommended Rust target ---"
rec=$(recommend_target "$u_m" "$opkg_arches" "$elf_info")
echo "recommended_target: ${rec}"
case "$u_m:$elf_info" in
    aarch64:*32-bit*)
        echo "WARNING: 64-bit kernel detected with 32-bit userspace! Use the Entware 32-bit ABI binary."
        ;;
    mips:*little-endian*)
        echo "NOTE: uname -m reports 'mips' with little-endian ELF userspace (mipsel)."
        ;;
esac

echo "--- KeeneticOS version (sanitized) ---"
sanitize_ndmc_version

echo "--- Memory & storage ---"
if has_cmd free; then
    free 2>/dev/null | head -n 3
elif [ -r /proc/meminfo ]; then
    grep -E '^(MemTotal|MemFree|MemAvailable|SwapTotal):' /proc/meminfo 2>/dev/null || true
else
    echo "memory: unavailable"
fi
if has_cmd df && [ -d "${PREFIX}" ]; then
    # Print header and size/avail columns without revealing USB volume labels/paths outside mount.
    df -h "${PREFIX}" 2>/dev/null | awk 'NR==1{print "df_opt_hdr:",$2,$3,$4,$5} NR==2{print "df_opt:",$2,$3,$4,$5}'
else
    echo "df_opt: unavailable"
fi

echo "--- Firewall backends ---"
if has_cmd iptables; then
    echo "iptables: $(iptables --version 2>/dev/null || echo 'error')"
    if iptables -w -t nat -L PREROUTING -n >/dev/null 2>&1 || iptables -t nat -L PREROUTING -n >/dev/null 2>&1; then
        echo "iptables_nat_readable: yes"
    else
        echo "iptables_nat_readable: no (needs root or missing iptable_nat)"
    fi
else
    echo "iptables: absent"
fi
if has_cmd ip6tables; then
    echo "ip6tables: $(ip6tables --version 2>/dev/null || echo 'error')"
    if ip6tables -w -t nat -L PREROUTING -n >/dev/null 2>&1 || ip6tables -t nat -L PREROUTING -n >/dev/null 2>&1; then
        echo "ip6tables_nat_readable: yes"
    else
        echo "ip6tables_nat_readable: no (IPv6 NAT REDIRECT may be unsupported)"
    fi
else
    echo "ip6tables: absent"
fi
if has_cmd nft; then
    echo "nft: $(nft --version 2>/dev/null || echo 'error')"
else
    echo "nft: absent"
fi

echo "--- Netfilter kernel modules ---"
for m in nf_conntrack nf_nat iptable_nat ip6table_nat xt_REDIRECT ipt_REDIRECT xt_multiport xt_mark xt_conntrack xt_NFQUEUE; do
    printf "  %-16s %s\n" "${m}:" "$(check_module "$m")"
done

echo "--- NFQWS2 coexistence check (read-only) ---"
if [ -x "${PREFIX}/etc/init.d/S51nfqws2" ] || [ -f "${PREFIX}/var/run/nfqws2.pid" ]; then
    echo "nfqws2_detected: yes"
    if [ -f "${PREFIX}/var/run/nfqws2.pid" ]; then
        npid=$(cat "${PREFIX}/var/run/nfqws2.pid" 2>/dev/null || echo "")
        case "$npid" in
            ''|*[!0-9]*) echo "nfqws2_running: unknown" ;;
            *) kill -0 "$npid" 2>/dev/null && echo "nfqws2_running: yes" || echo "nfqws2_running: no" ;;
        esac
    fi
else
    echo "nfqws2_detected: no"
fi

echo "--- Interface names (LAN candidates; no MAC/IP emitted) ---"
if [ -d /sys/class/net ]; then
    ifaces=""
    lan_cands=""
    for p in /sys/class/net/*; do
        name=$(basename "$p")
        [ "$name" = "lo" ] && continue
        state="unknown"
        [ -r "$p/operstate" ] && state=$(cat "$p/operstate" 2>/dev/null || echo "unknown")
        ifaces="${ifaces} ${name}(${state})"
        case "$name" in
            br*|lan*) lan_cands="${lan_cands} ${name}" ;;
        esac
    done
    echo "interfaces:${ifaces:- none}"
    echo "lan_candidates:${lan_cands:- none}"
else
    echo "interfaces: unavailable"
fi

echo "--- IPv6 stack status ---"
if [ -r /proc/sys/net/ipv6/conf/all/disable_ipv6 ]; then
    v6dis=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo "unknown")
    echo "ipv6_disable_all: ${v6dis}"
else
    echo "ipv6_disable_all: absent"
fi

echo "=== End of anonymized diagnostics ==="
