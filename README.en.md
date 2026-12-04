# tg-re-proxy-rs

[Русский](README.md) | **English**

Transparent MTProto transport proxy for Telegram written in **Rust** for **KeeneticOS + Entware** (and other Linux gateways).

Port of [`TuRaKeT/tg-re-proxy`](https://github.com/TuRaKeT/tg-re-proxy) (`e3ec333006d64be9bb0d018479b1f44439fcc6ac`, MIT), originally based on [`Flowseal/tg-ws-proxy`](https://github.com/Flowseal/tg-ws-proxy) (`3fc8b9ee984fc36f52d59b2323735dc8d681864d`, MIT).

> **Verification status:** automated tests, differential parity against Python (`100/100`), isolated network-namespace tests (`iptables`/`ip6tables`/`nftables`, `NFQWS2` preservation), lifecycle/watchdog tests, and 6 static `musl` cross-builds (`x86_64`, `aarch64`, `armv7hf`, `armv7sf`, `armv5te`, `mipsel`, verified under QEMU) passed on `x86_64` Linux. **Physical Keenetic router testing has not been performed yet (`NOT TESTED`) — do not treat as production-ready without hardware verification.**

## How It Works

```text
LAN client (Android / iOS / desktop — no proxy, VPN, secret, or extra app)
  │  TCP :80 / :443 / :5222 -> official Telegram CIDR ranges
  ▼
Keenetic (nat/PREROUTING -i <LAN>, TG_RE_PROXY_PRE chain -> REDIRECT :1444)
  ▼
tg-re-proxy-rs (SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST + Obfuscated2 parse)
  ├─► Direct Telegram WebSocket over strictly verified TLS (/apiws, /apiws_test)
  ├─► Explicitly configured Cloudflare HTTP/2 media multiplexer / CF WS / personal CF Worker
  └─► Direct TCP fallback (when WS/CF transports are unavailable)
```

- LAN/Wi-Fi clients require **no** proxy settings, VPN, MTProto secret, custom certificates, or third-party apps. An external VPS is not required.
- Only the outer **Obfuscated2 transport obfuscation (AES-256-CTR)** is removed and re-applied. Telegram message and file encryption is never decrypted; no TLS MITM is performed.
- All other traffic is routed untouched. Existing **NFQWS2** continues working without modifying its config or rules (see [docs/NFQWS2.md](docs/NFQWS2.md)).
- UDP voice/video calls are out of scope for the initial version. Reachability depends on the ISP and transport; bypassing every type of blocking is not guaranteed.

## Privacy and Security

- **No** web UI, analytics, runtime telemetry, session counters, or auto-updater.
- **No** client IP logging (client addresses are never read or stored), payloads, keys, secrets, URLs, or connection history.
- Written without `unsafe` Rust blocks in the crate itself.
- **Strict TLS verification:** certificate chain and hostname checks are always enforced. Upstream's unverified SNI fronting (`check_hostname=False`) has been removed.
- **Strict opt-in for third-party relays:**
  - built-in list of 20 public CF proxy domains is **disabled by default** (`TG_RE_PROXY_ALLOW_BUILTIN_CF=0`); supply your own domains (`TG_RE_PROXY_CFPROXY_DOMAINS`), personal CF Worker (`TG_RE_PROXY_CF_WORKER`), or opt in explicitly;
  - SOCKS5 relay for non-MTProto traffic (`TG_RE_PROXY_SOCKS`) is **disabled by default** — unrecognized streams are closed cleanly so the service never acts as an open proxy;
  - plaintext HTTP (port 80) for CF transport is **disabled by default** (`TG_RE_PROXY_NO_SECURE=0`);
  - WAN access to port `1444` is dropped by `TG_RE_PROXY_IN`, and `TG_RE_PROXY_REQUIRE_ORIG_DST=1` rejects direct non-redirected connections to the listener port.

## Highlights & Measured Baseline (`x86_64` Linux)

Compared against Python `tg-re-proxy` (`e3ec333`) on the same `x86_64` Linux host under an identical 8-client × 4 MiB (`64 MiB` duplex) local WebSocket relay workload inside an isolated `netns`:

| Metric | Python `tg-re-proxy` | Rust `tg-re-proxy-rs` (static `musl`) | Comparison |
|---|---:|---:|---|
| Idle RSS | `38.78 MiB` | **`1.69 MiB`** | **23×** smaller |
| Peak RSS (8 concurrent clients) | `46.65 MiB` | **`2.63 MiB`** | **18×** smaller |
| Post-burst RSS | `45.46 MiB` | **`1.98 MiB`** | **23×** smaller |
| Daemon CPU time | `100.0 ms` | **`30.0 ms`** | **3.3×** lower |
| Average RTT (handshake + 1st packet) | `22.16 ms` | **`6.09 ms`** | **3.6×** lower |
| Relay throughput | `396.02 MiB/s` | **`546.12 MiB/s`** | **1.38×** higher |
| File descriptors (before → after) | `7 → 7` | **`10 → 10`** | `0` leaks |
| Protocol kernel (`4000 × 16 KiB` duplex AES-256-CTR + `MsgSplitter`) | `69.98 ms` (`1786.6 MiB/s`) | **`36.03 ms` (`3470.6 MiB/s`)** | **1.94×** faster |

See [docs/MIGRATION_REPORT.md](docs/MIGRATION_REPORT.md) for the full table and methodology, and [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for target ABIs (`x86_64`, `aarch64`, `armv7hf`, `armv7sf`, `armv5te`, `mipsel`; big-endian `mips` is currently `NOT BUILT / NOT TESTED`).

## Step 1. Router Diagnostics (Read-Only)

Copy `scripts/doctor.sh` to your router and run it **inside the Entware shell** (not the KeeneticOS CLI):

```sh
sh doctor.sh
```

The script does **not** modify any settings or firewall rules and excludes MAC addresses, serial numbers, public IPs, passwords, tokens, `running-config`, and raw `ndmc` dumps. It checks:
- kernel architecture (`uname -m`) cross-checked against **Entware userspace ABI** (`opkg print-architecture` + ELF header of `/opt/bin/opkg`),
- kernel version, RAM, and free space on `/opt`,
- available `iptables`/`ip6tables`/`nft` binaries and Netfilter modules (`iptable_nat`, `ip6table_nat`, `xt_REDIRECT`, `xt_multiport`, `xt_mark`),
- `NFQWS2` presence and LAN interface names (`br0`, etc.),
- recommended Rust target triple.

Optional explicit probe for `REDIRECT` support (creates and immediately deletes an **unattached** temporary chain; does not affect traffic):

```sh
sh scripts/test-firewall-probe.sh --confirm
```

## Step 2. Installation on Keenetic (Entware)

Prebuilt bundles (`.tar.gz`, `.ipk`, `SHA256SUMS.txt`, and `doctor.sh`) are published on the [Releases](https://github.com/pintortiedt926-cyber/tg-re-proxy-rust-Keenetic/releases) page. Python, Node.js, Docker, systemd, and compilers are **not** required on the router. The release binary is statically linked against `musl` and bundles Mozilla root CAs (`webpki-roots`), while also loading `/opt/etc/ssl/certs/ca-certificates.crt` when `ca-bundle` is installed.

### Option A: `.tar.gz` bundle (recommended for initial testing)

```sh
mkdir -p /tmp/tg-re-proxy-pkg
tar -xzf tg-re-proxy-rs-<arch>.tar.gz -C /tmp/tg-re-proxy-pkg
cd /tmp/tg-re-proxy-pkg

# 1. Dry run (no writes): verifies SHA-256, ELF ABI, free space, and dependencies
sh scripts/install.sh --binary ./tg-re-proxy-rs --src-dir . --dry-run

# 2. Install without enabling redirect immediately (set LAN_IFACES and pilot client first)
sh scripts/install.sh --binary ./tg-re-proxy-rs --src-dir . --skip-start
```

### Option B: Entware `.ipk` package

```sh
opkg install ./tg-re-proxy-rs_0.1.0-1_<opkg-arch>.ipk
```

Installed layout (all paths overridable via `PREFIX` for local tests):
- binary: `/opt/bin/tg-re-proxy-rs`
- configuration: `/opt/etc/tg-re-proxy-rs/config.env` (`config.env.example` template)
- versioned Telegram CIDRs (`core.telegram.org/resources/cidr.txt`): `/opt/etc/tg-re-proxy-rs/telegram-cidr-v4.txt`, `telegram-cidr-v6.txt`
- scripts: `/opt/etc/tg-re-proxy-rs/firewall.sh`, `/opt/etc/tg-re-proxy-rs/doctor.sh`
- Entware init script: `/opt/etc/init.d/S98tg-re-proxy-rs`
- KeeneticOS firewall hook: `/opt/etc/ndm/netfilter.d/110-tg-re-proxy-rs.sh` (runs after `100-nfqws2.sh`)

## Step 3. Safe Single-Client Pilot Test

Edit `/opt/etc/tg-re-proxy-rs/config.env`:

```sh
LAN_IFACES="br0"
# Restrict REDIRECT to ONE test device IP in your LAN first:
TEST_CLIENT_IPS="192.0.2.50"
```

Validate configuration and start the service:

```sh
/opt/etc/init.d/S98tg-re-proxy-rs check-config
/opt/etc/init.d/S98tg-re-proxy-rs start
/opt/etc/init.d/S98tg-re-proxy-rs status
```

Disable proxy/VPN inside Telegram on the test device and verify:
1. Packet counters increment: `iptables -t nat -L TG_RE_PROXY_PRE -nv`.
2. Login, messaging, photos/videos, and file transfers work end-to-end.
3. Regular websites and NFQWS2 keep working normally.
4. Clear `TEST_CLIENT_IPS=""` and restart to expand to the selected LAN:
   ```sh
   /opt/etc/init.d/S98tg-re-proxy-rs restart
   ```
5. Verify rules are restored automatically after router reboot and interface changes.

## Service Management

```sh
/opt/etc/init.d/S98tg-re-proxy-rs start
/opt/etc/init.d/S98tg-re-proxy-rs stop
/opt/etc/init.d/S98tg-re-proxy-rs restart
/opt/etc/init.d/S98tg-re-proxy-rs status
/opt/etc/init.d/S98tg-re-proxy-rs check-config
/opt/etc/init.d/S98tg-re-proxy-rs doctor
```

- **Start order:** `check-config` → start listener → wait for readiness file → install `REDIRECT` → watchdog.
- **Stop order:** stop watchdog → **remove `REDIRECT` first** → `SIGTERM` listener → clean up PID/ready files.
- **Fail-open:** if the process crashes repeatedly (`WATCHDOG_MAX_RESTARTS=3` within `300s`), the watchdog removes **only** `tg-re-proxy-rs` redirect rules so traffic falls back to the router's original route.

## Upgrade, Rollback, and Uninstall

- **Upgrade:** re-run `scripts/install.sh --binary <new-binary>`. Existing `config.env` is preserved; if `--version`, `--check-config`, or `start` fails, the installer automatically restores the previous binary, scripts, and hooks from a temporary backup.
- **Uninstall (keep `config.env`):**
  ```sh
  sh scripts/uninstall.sh
  ```
- **Complete uninstall (including `config.env`):**
  ```sh
  sh scripts/uninstall.sh --purge-config
  ```
  Only `TG_RE_PROXY_*` chains (or `inet tg_re_proxy` table), hooks, scripts, and `/opt/bin/tg-re-proxy-rs` are removed. Foreign firewall rules and NFQWS2 are untouched.

## Configuration (`config.env` / Environment Variables)

| Variable | Default (code / `env.example`) | Purpose |
|---|---|---|
| `TG_RE_PROXY_HOST` | `0.0.0.0` | IPv4 listen address (restricted to LAN by `TG_RE_PROXY_IN`) |
| `TG_RE_PROXY_HOST_V6` | empty | Optional IPv6 listen address (e.g. `::` with `IPV6_REDIRECT=1`) |
| `TG_RE_PROXY_PORT` | `1444` | TCP port receiving `REDIRECT` traffic |
| `TG_RE_PROXY_REQUIRE_ORIG_DST` | `0` / `1` | Require `SO_ORIGINAL_DST`/`IP6T_SO_ORIGINAL_DST` (reject direct connects) |
| `TG_RE_PROXY_DC_IPS` | `2:149.154.167.220 4:149.154.167.220` | Direct public Telegram WS gateways (`DC:IPv4`) |
| `TG_RE_PROXY_POOL_SIZE` | `4` / `2` | Pre-warmed WS pool size (`0` on low-RAM routers) |
| `TG_RE_PROXY_DIRECT_WS_ON_DEMAND` | `1` | Dial direct WS on demand when pool is empty |
| `TG_RE_PROXY_BUF_KB` | `256` / `64` | Socket `SO_RCVBUF`/`SO_SNDBUF` in KiB (`4..=4096`) |
| `TG_RE_PROXY_MAX_CONNECTIONS` | `64` | Maximum concurrent client connections |
| `TG_RE_PROXY_HANDSHAKE_TIMEOUT_SECS` | `10` | Timeout for the 64-byte Obfuscated2 handshake |
| `TG_RE_PROXY_CONNECT_TIMEOUT_SECS` | `10` | Outbound TCP/TLS/WS connect timeout |
| `TG_RE_PROXY_IDLE_TIMEOUT_SECS` | `300` | Active relay idle timeout (`0` disables) |
| `TG_RE_PROXY_SO_MARK` | empty / `0x10000000` | Linux `SO_MARK` on outbound sockets (disjoint from NFQWS2 `0x20000000`/`0x40000000`) |
| `TG_RE_PROXY_NO_CFPROXY` | `0` | `1` disables all CF proxy fallbacks |
| `TG_RE_PROXY_ALLOW_BUILTIN_CF` | `0` | `1` explicitly enables upstream's built-in third-party CF domains |
| `TG_RE_PROXY_CFPROXY_DOMAINS` | empty | Custom base CF domains (space/comma separated) |
| `TG_RE_PROXY_CF_WORKER` | empty | Personal Cloudflare Worker domain (`worker.example.org`) |
| `TG_RE_PROXY_NO_H2` | `0` | `1` disables CF HTTP/2 media multiplexer |
| `TG_RE_PROXY_H2_MAX_CHANNEL_KB` | `8192` / `2048` | Per-channel H2 queue limit (KiB) |
| `TG_RE_PROXY_H2_MAX_LANE_KB` | `32768` / `8192` | Per-lane H2 upload queue limit (KiB) |
| `TG_RE_PROXY_H2_MAX_LANE_REPLY_KB` | `32768` / `8192` | Per-lane H2 reply buffer limit (KiB) |
| `TG_RE_PROXY_NO_SECURE` | `0` | `1` uses plaintext HTTP port 80 for CF (direct Telegram WS always uses TLS) |
| `TG_RE_PROXY_TCP_FALLBACK` | `1` | `1` allows direct TCP fallback with re-encryption |
| `TG_RE_PROXY_SOCKS` | empty | Optional SOCKS5 NO-AUTH relay (`HOST:PORT` or `[::1]:1080`) for non-MTProto traffic |
| `TG_RE_PROXY_FORCE_TEST_DC` | `0` | `1` routes to Telegram test DCs (`/apiws_test`) |
| `TG_RE_PROXY_CA_FILE` | empty | Custom PEM CA bundle path (also honors `SSL_CERT_FILE`) |

## Building and Testing on Linux

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --doc

# Static musl release bundles + ELF/ABI checks + QEMU smoke tests
bash scripts/build-release.sh all

# Optional Entware .ipk packaging
bash scripts/build-ipk.sh target/aarch64-unknown-linux-musl/release/tg-re-proxy-rs aarch64-3.10

# Isolated integration tests (require root / CAP_NET_ADMIN; host firewall untouched)
sudo bash scripts/test-netns.sh target/x86_64-unknown-linux-musl/release/tg-re-proxy-rs
sudo bash scripts/test-lifecycle.sh \
  target/x86_64-unknown-linux-musl/release/tg-re-proxy-rs \
  target/aarch64-unknown-linux-musl/release/tg-re-proxy-rs
```

## Documentation (Russian)

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — module graph and Python → Rust mapping table.
- [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) — ABI compatibility matrix, binary sizes, RAM budgets, and MIPS32 Tier-3 recipe.
- [docs/MIGRATION_REPORT.md](docs/MIGRATION_REPORT.md) — verification summary, Python vs Rust measurements, deviations, and `NOT TESTED` items.
- [docs/NFQWS2.md](docs/NFQWS2.md) — coexistence with NFQWS2, policy-based routing, fastpath, and IPv6.
- [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — MIT license and upstream attribution.
