#!/usr/bin/env bash
# Isolated Linux network namespace (veth + iptables/ip6tables/nftables) integration test.
# Never modifies the host firewall or network configuration.
#
# Topology:
#   [ns_client] (10.200.1.2, 10.200.1.3 / fd00:200:1::2)
#        | veth_c <-> br0 (10.200.1.1 / fd00:200:1::1)
#   [ns_router]  runs tg-re-proxy-rs on :1444 + firewall.sh + dummy NFQWS2 chains
#        | wan0 (10.200.2.1 / fd00:200:2::1) <-> veth_w (10.200.2.2 / fd00:200:2::2)
#   [ns_wan]     loopback aliases for simulated Telegram IPs:
#                  149.154.167.51:443  (DC2)
#                  91.105.192.100:443  (DC203)
#                  198.51.100.10:443   (non-Telegram control host)
#                  2001:67c:4e8::51:443 (Telegram IPv6)

set -euo pipefail

BIN="${1:?Usage: $0 <path-to-tg-re-proxy-rs-binary>}"
REPO_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d /tmp/tg-re-proxy-netns.XXXXXX)

NS_C="tgre_c_$$"
NS_R="tgre_r_$$"
NS_W="tgre_w_$$"

cleanup() {
    set +e
    for pf in "$WORK"/*.pid; do
        [ -f "$pf" ] || continue
        kill -TERM "$(cat "$pf" 2>/dev/null)" 2>/dev/null || true
    done
    sleep 0.2
    ip netns delete "$NS_C" 2>/dev/null || true
    ip netns delete "$NS_R" 2>/dev/null || true
    ip netns delete "$NS_W" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

ip netns add "$NS_C"
ip netns add "$NS_R"
ip netns add "$NS_W"

ip link add veth_c type veth peer name br0
ip link set veth_c netns "$NS_C"
ip link set br0 netns "$NS_R"

ip link add wan0 type veth peer name veth_w
ip link set wan0 netns "$NS_R"
ip link set veth_w netns "$NS_W"

# Configure ns_client (2 LAN client IPs to test single-client pilot mode!)
ip -n "$NS_C" link set lo up
ip -n "$NS_C" link set veth_c up
ip -n "$NS_C" addr add 10.200.1.2/24 dev veth_c
ip -n "$NS_C" addr add 10.200.1.3/24 dev veth_c
ip -n "$NS_C" route add default via 10.200.1.1
ip -n "$NS_C" -6 addr add fd00:200:1::2/64 dev veth_c nodad
ip -n "$NS_C" -6 route add default via fd00:200:1::1

# Configure ns_router
ip -n "$NS_R" link set lo up
ip -n "$NS_R" link set br0 up
ip -n "$NS_R" link set wan0 up
ip -n "$NS_R" addr add 10.200.1.1/24 dev br0
ip -n "$NS_R" addr add 10.200.2.1/24 dev wan0
ip -n "$NS_R" route add default via 10.200.2.2
ip -n "$NS_R" -6 addr add fd00:200:1::1/64 dev br0 nodad
ip -n "$NS_R" -6 addr add fd00:200:2::1/64 dev wan0 nodad
ip -n "$NS_R" -6 route add default via fd00:200:2::2
ip netns exec "$NS_R" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$NS_R" sysctl -qw net.ipv6.conf.all.forwarding=1

# Configure ns_wan with simulated Telegram IPv4/IPv6 + non-Telegram IP
ip -n "$NS_W" link set lo up
ip -n "$NS_W" link set veth_w up
ip -n "$NS_W" addr add 10.200.2.2/24 dev veth_w
ip -n "$NS_W" addr add 149.154.167.51/32 dev lo
ip -n "$NS_W" addr add 91.105.192.100/32 dev lo
ip -n "$NS_W" addr add 198.51.100.10/32 dev lo
ip -n "$NS_W" route add 10.200.1.0/24 via 10.200.2.1
ip -n "$NS_W" -6 addr add fd00:200:2::2/64 dev veth_w nodad
ip -n "$NS_W" -6 addr add 2001:67c:4e8::51/128 dev lo nodad
ip -n "$NS_W" -6 route add fd00:200:1::/64 via fd00:200:2::1

# Add pre-existing dummy NFQWS2 chains & unrelated rule in ns_router to verify non-interference!
ip netns exec "$NS_R" iptables -w -t mangle -N nfqws_post
ip netns exec "$NS_R" iptables -w -t mangle -A nfqws_post -o wan0 -p tcp --dport 443 -j RETURN
ip netns exec "$NS_R" iptables -w -t mangle -A POSTROUTING -j nfqws_post
ip netns exec "$NS_R" iptables -w -t nat -N nfqws_nat
ip netns exec "$NS_R" iptables -w -t nat -A nfqws_nat -o wan0 -p udp -j RETURN
ip netns exec "$NS_R" iptables -w -t nat -A POSTROUTING -j nfqws_nat
ip netns exec "$NS_R" iptables -w -t nat -A POSTROUTING -o wan0 -j MASQUERADE
ip netns exec "$NS_R" iptables -w -t filter -N USER_CUSTOM
ip netns exec "$NS_R" iptables -w -t filter -A INPUT -j USER_CUSTOM

MANGLE_BEFORE=$(ip netns exec "$NS_R" iptables -w -t mangle -S)
NAT_POST_BEFORE=$(ip netns exec "$NS_R" iptables -w -t nat -S POSTROUTING)

# Start mock upstream Obfuscated2 MTProto + plain echo servers inside ns_wan
cat > "$WORK/mock_wan.py" <<'PY'
import asyncio, os, socket, struct, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

LOG = sys.argv[1]

def parse_obf2(hs: bytes):
    key, iv = hs[8:40], hs[40:56]
    dec = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    plain = dec.update(hs)
    tag = plain[56:60]
    if tag not in (b"\xef"*4, b"\xee"*4, b"\xdd"*4):
        return None
    dc_idx = struct.unpack("<h", plain[60:62])[0]
    rev = hs[8:56][::-1]
    enc = Cipher(algorithms.AES(rev[:32]), modes.CTR(rev[32:])).encryptor()
    return dc_idx, tag, dec, enc

async def handle_mtproto(reader, writer):
    sock_ip = writer.get_extra_info("sockname")[0]
    peer_ip = writer.get_extra_info("peername")[0]
    try:
        hs = await asyncio.wait_for(reader.readexactly(64), 3)
        parsed = parse_obf2(hs)
        if not parsed:
            return
        dc_idx, tag, dec, enc = parsed
        # Read 1 intermediate packet
        hdr = dec.update(await asyncio.wait_for(reader.readexactly(4), 3))
        (plen,) = struct.unpack("<I", hdr)
        body = dec.update(await asyncio.wait_for(reader.readexactly(plen), 3))
        with open(LOG, "a") as f:
            f.write(f"MTPROTO dst={sock_ip} peer={peer_ip} dc={dc_idx} init_hex={hs[:8].hex()} body={body.decode()}\n")
        reply = f"ECHO:{sock_ip}:{dc_idx}:{body.decode()}".encode()
        writer.write(enc.update(struct.pack("<I", len(reply)) + reply))
        await writer.drain()
    except Exception as e:
        with open(LOG, "a") as f:
            f.write(f"ERR dst={sock_ip} err={e!r}\n")
    finally:
        writer.close()

async def handle_plain(reader, writer):
    peer_ip = writer.get_extra_info("peername")[0]
    try:
        data = await asyncio.wait_for(reader.read(1024), 3)
        writer.write(b"PLAIN:" + peer_ip.encode() + b":" + data)
        await writer.drain()
    finally:
        writer.close()

async def main():
    s1 = await asyncio.start_server(handle_mtproto, "149.154.167.51", 443)
    s2 = await asyncio.start_server(handle_mtproto, "91.105.192.100", 443)
    s3 = await asyncio.start_server(handle_plain, "198.51.100.10", 443)
    s4 = await asyncio.start_server(handle_mtproto, "2001:67c:4e8::51", 443, family=socket.AF_INET6)
    await asyncio.gather(s1.serve_forever(), s2.serve_forever(), s3.serve_forever(), s4.serve_forever())

asyncio.run(main())
PY

ip netns exec "$NS_W" python3 "$WORK/mock_wan.py" "$WORK/wan.log" &
echo "$!" > "$WORK/wan.pid"
sleep 0.4

# Stage config directory
CONF_DIR="$WORK/etc"
mkdir -p "$CONF_DIR"
cp "$REPO_DIR/config/telegram-cidr-v4.txt" "$CONF_DIR/"
cp "$REPO_DIR/config/telegram-cidr-v6.txt" "$CONF_DIR/"

cat > "$CONF_DIR/config.env" <<EOF
TG_RE_PROXY_HOST=0.0.0.0
TG_RE_PROXY_HOST_V6=::
TG_RE_PROXY_PORT=1444
TG_RE_PROXY_REQUIRE_ORIG_DST=1
TG_RE_PROXY_DC_IPS=
TG_RE_PROXY_POOL_SIZE=0
TG_RE_PROXY_DIRECT_WS_ON_DEMAND=0
TG_RE_PROXY_NO_CFPROXY=1
TG_RE_PROXY_TCP_FALLBACK=1
TG_RE_PROXY_SO_MARK=0x10000000
TG_RE_PROXY_BUF_KB=64
TG_RE_PROXY_READY_FILE=$WORK/proxy.ready
LAN_IFACES=br0
TG_PORTS=80,443,5222
FW_BACKEND=iptables
IPV6_REDIRECT=1
EOF

# Start tg-re-proxy-rs in ns_router
ip netns exec "$NS_R" "$BIN" --config "$CONF_DIR/config.env" > "$WORK/proxy.log" 2>&1 &
echo "$!" > "$WORK/proxy.pid"
for _ in $(seq 1 50); do
    [ -f "$WORK/proxy.ready" ] && break
    sleep 0.1
done
test -f "$WORK/proxy.ready"
echo "[ok] proxy bound and ready in ns_router"

# Install iptables rules (twice to verify idempotency!)
ip netns exec "$NS_R" env CONF_DIR="$CONF_DIR" CONF_FILE="$CONF_DIR/config.env" sh "$REPO_DIR/scripts/firewall.sh" start
ip netns exec "$NS_R" env CONF_DIR="$CONF_DIR" CONF_FILE="$CONF_DIR/config.env" sh "$REPO_DIR/scripts/firewall.sh" start
JUMPS=$(ip netns exec "$NS_R" iptables -w -t nat -S PREROUTING | grep -c 'TG_RE_PROXY_PRE')
test "$JUMPS" -eq 1
echo "[ok] iptables idempotent install verified (jumps=$JUMPS)"

# Helper client script
cat > "$WORK/client_test.py" <<'PY'
import os, socket, struct, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def make_hs(dc_idx: int) -> bytes:
    while True:
        rnd = bytearray(os.urandom(64))
        if rnd[0] == 0xef or bytes(rnd[:4]) in (b"HEAD",b"POST",b"GET ",b"OPTI",b"\xee"*4,b"\xdd"*4,b"\x16\x03\x01\x02") or rnd[4:8] == b"\x00"*4:
            continue
        break
    enc = Cipher(algorithms.AES(bytes(rnd[8:40])), modes.CTR(bytes(rnd[40:56]))).encryptor()
    full = enc.update(bytes(rnd))
    ks = bytes(full[i] ^ rnd[i] for i in range(56, 64))
    tail = b"\xee"*4 + struct.pack("<h", dc_idx) + os.urandom(2)
    rnd[56:64] = bytes(tail[i] ^ ks[i] for i in range(8))
    return bytes(rnd)

mode = sys.argv[1]
if mode == "mtproto":
    dst, dc, src, msg = sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5].encode()
    fam = socket.AF_INET6 if ":" in dst else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(4)
    if src != "-":
        s.bind((src, 0))
    s.connect((dst, 443))
    hs = make_hs(dc)
    enc = Cipher(algorithms.AES(hs[8:40]), modes.CTR(hs[40:56])).encryptor()
    enc.update(b"\x00"*64)
    rev = hs[8:56][::-1]
    dec = Cipher(algorithms.AES(rev[:32]), modes.CTR(rev[32:])).encryptor()
    pkt = struct.pack("<I", len(msg)) + msg
    s.sendall(hs + enc.update(pkt))
    rhdr = dec.update(s.recv(4))
    (rlen,) = struct.unpack("<I", rhdr)
    rb = b""
    while len(rb) < rlen:
        chunk = s.recv(rlen - len(rb))
        assert chunk, "unexpected eof"
        rb += chunk
    reply = dec.update(rb).decode()
    print(f"REPLY={reply} INIT_HEX={hs[:8].hex()}")
    s.close()
elif mode == "plain":
    s = socket.create_connection((sys.argv[2], 443), timeout=3)
    s.sendall(b"hi-site")
    print(s.recv(1024).decode())
    s.close()
elif mode == "direct_probe":
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect((sys.argv[2], int(sys.argv[3])))
        s.sendall(b"\x16" * 64)
        data = s.recv(16)
        print(f"CONNECTED_EOF={len(data)==0}")
    except (socket.timeout, OSError) as e:
        print(f"BLOCKED={type(e).__name__}")
    finally:
        s.close()
PY

# 1) IPv4 DC2 transparent intercept + re-encryption (proxy generates a NEW init_hex, proving interception!)
OUT_DC2=$(ip netns exec "$NS_C" python3 "$WORK/client_test.py" mtproto 149.154.167.51 2 10.200.1.2 "hello-dc2")
echo "$OUT_DC2" | grep -q "REPLY=ECHO:149.154.167.51:2:hello-dc2"
CLT_HEX_DC2=$(echo "$OUT_DC2" | sed 's/.*INIT_HEX=//')
SRV_HEX_DC2=$(grep "body=hello-dc2" "$WORK/wan.log" | sed 's/.*init_hex=\([^ ]*\).*/\1/')
test -n "$SRV_HEX_DC2"
test "$CLT_HEX_DC2" != "$SRV_HEX_DC2"
echo "[ok] IPv4 DC2 transparently intercepted, SO_ORIGINAL_DST recovered, and re-encrypted (client=$CLT_HEX_DC2 != relay=$SRV_HEX_DC2)"

# 2) IPv4 DC203 media (-203) transparent intercept preserves original dst 91.105.192.100 and dc=-203!
OUT_203=$(ip netns exec "$NS_C" python3 "$WORK/client_test.py" mtproto 91.105.192.100 -203 10.200.1.2 "hello-203")
echo "$OUT_203" | grep -q "REPLY=ECHO:91.105.192.100:-203:hello-203"
CLT_HEX_203=$(echo "$OUT_203" | sed 's/.*INIT_HEX=//')
SRV_HEX_203=$(grep "body=hello-203" "$WORK/wan.log" | sed 's/.*init_hex=\([^ ]*\).*/\1/')
test "$CLT_HEX_203" != "$SRV_HEX_203"
echo "[ok] IPv4 DC203 media preserved (-203, orig_dst=91.105.192.100) without redirect loop"

# 3) IPv6 transparent intercept (IP6T_SO_ORIGINAL_DST)!
if ip netns exec "$NS_R" ip6tables -w -t nat -L TG_RE_PROXY_PRE6 -n >/dev/null 2>&1; then
    OUT_V6=$(ip netns exec "$NS_C" python3 "$WORK/client_test.py" mtproto 2001:67c:4e8::51 4 - "hello-ipv6")
    echo "$OUT_V6" | grep -q "REPLY=ECHO:2001:67c:4e8::51:4:hello-ipv6"
    CLT_HEX_V6=$(echo "$OUT_V6" | sed 's/.*INIT_HEX=//')
    SRV_HEX_V6=$(grep "body=hello-ipv6" "$WORK/wan.log" | sed 's/.*init_hex=\([^ ]*\).*/\1/')
    test "$CLT_HEX_V6" != "$SRV_HEX_V6"
    echo "[ok] IPv6 transparently intercepted via IP6T_SO_ORIGINAL_DST and re-encrypted"
else
    echo "[skip] IPv6 nat REDIRECT unsupported by kernel"
fi

# 4) Non-Telegram IP bypasses proxy completely
OUT_PLAIN=$(ip netns exec "$NS_C" python3 "$WORK/client_test.py" plain 198.51.100.10)
echo "$OUT_PLAIN" | grep -q "PLAIN:10.200.2.1:hi-site"
echo "[ok] non-Telegram IP bypassed proxy ($OUT_PLAIN)"

# 5) WAN client attempting to hit router listener port 1444 is DROPPED by firewall
OUT_WAN=$(ip netns exec "$NS_W" python3 "$WORK/client_test.py" direct_probe 10.200.2.1 1444)
echo "$OUT_WAN" | grep -q "BLOCKED="
echo "[ok] WAN direct probe to :1444 blocked ($OUT_WAN)"

# 6) Direct LAN probe to router_ip:1444 (not redirected) is closed cleanly (require_original_dst=1)
OUT_DIR=$(ip netns exec "$NS_C" python3 "$WORK/client_test.py" direct_probe 10.200.1.1 1444)
echo "$OUT_DIR" | grep -q "CONNECTED_EOF=True"
echo "[ok] direct non-redirected LAN probe to :1444 closed cleanly ($OUT_DIR)"

# 7) Single-client pilot mode (TEST_CLIENT_IPS=10.200.1.2): .2 intercepted, .3 bypasses!
echo "TEST_CLIENT_IPS=10.200.1.2" >> "$CONF_DIR/config.env"
ip netns exec "$NS_R" env CONF_DIR="$CONF_DIR" CONF_FILE="$CONF_DIR/config.env" sh "$REPO_DIR/scripts/firewall.sh" restart
OUT_P1=$(ip netns exec "$NS_C" python3 "$WORK/client_test.py" mtproto 149.154.167.51 2 10.200.1.2 "pilot-in")
CLT_P1=$(echo "$OUT_P1" | sed 's/.*INIT_HEX=//')
SRV_P1=$(grep "body=pilot-in" "$WORK/wan.log" | sed 's/.*init_hex=\([^ ]*\).*/\1/')
test "$CLT_P1" != "$SRV_P1"
OUT_P2=$(ip netns exec "$NS_C" python3 "$WORK/client_test.py" mtproto 149.154.167.51 2 10.200.1.3 "pilot-out")
CLT_P2=$(echo "$OUT_P2" | sed 's/.*INIT_HEX=//')
SRV_P2=$(grep "body=pilot-out" "$WORK/wan.log" | sed 's/.*init_hex=\([^ ]*\).*/\1/')
test "$CLT_P2" = "$SRV_P2"
echo "[ok] single-client pilot mode verified (.2 intercepted, .3 direct bypass)"

# 8) Stop removes ONLY own chains; NFQWS2 & USER_CUSTOM chains untouched!
ip netns exec "$NS_R" env CONF_DIR="$CONF_DIR" CONF_FILE="$CONF_DIR/config.env" sh "$REPO_DIR/scripts/firewall.sh" stop
! ip netns exec "$NS_R" iptables -w -t nat -L TG_RE_PROXY_PRE -n >/dev/null 2>&1
! ip netns exec "$NS_R" iptables -w -t filter -L TG_RE_PROXY_IN -n >/dev/null 2>&1
MANGLE_AFTER=$(ip netns exec "$NS_R" iptables -w -t mangle -S)
NAT_POST_AFTER=$(ip netns exec "$NS_R" iptables -w -t nat -S POSTROUTING)
test "$MANGLE_BEFORE" = "$MANGLE_AFTER"
test "$NAT_POST_BEFORE" = "$NAT_POST_AFTER"
ip netns exec "$NS_R" iptables -w -t filter -L USER_CUSTOM -n >/dev/null 2>&1
echo "[ok] NFQWS2 (mangle/nat) and USER_CUSTOM chains 100% preserved after stop"

# 9) Optional nftables backend test in isolated netns
if command -v nft >/dev/null 2>&1; then
    sed -i 's/^FW_BACKEND=iptables/FW_BACKEND=nftables/;s/^TEST_CLIENT_IPS=.*/TEST_CLIENT_IPS=/' "$CONF_DIR/config.env"
    ip netns exec "$NS_R" env CONF_DIR="$CONF_DIR" CONF_FILE="$CONF_DIR/config.env" sh "$REPO_DIR/scripts/firewall.sh" start
    ip netns exec "$NS_R" nft list table inet tg_re_proxy >/dev/null
    OUT_NFT=$(ip netns exec "$NS_C" python3 "$WORK/client_test.py" mtproto 149.154.167.51 2 10.200.1.2 "hello-nft")
    CLT_NFT=$(echo "$OUT_NFT" | sed 's/.*INIT_HEX=//')
    SRV_NFT=$(grep "body=hello-nft" "$WORK/wan.log" | sed 's/.*init_hex=\([^ ]*\).*/\1/')
    test "$CLT_NFT" != "$SRV_NFT"
    ip netns exec "$NS_R" env CONF_DIR="$CONF_DIR" CONF_FILE="$CONF_DIR/config.env" sh "$REPO_DIR/scripts/firewall.sh" stop
    ! ip netns exec "$NS_R" nft list table inet tg_re_proxy >/dev/null 2>&1
    echo "[ok] optional nftables backend verified (intercept + clean table delete)"
fi

# 10) Verify proxy emitted ZERO client IPs in log
! grep -q "10\.200\.1\." "$WORK/proxy.log"
echo "[ok] proxy log contains zero client IP addresses"
echo "=== ALL NETNS INTEGRATION TESTS PASSED ==="
