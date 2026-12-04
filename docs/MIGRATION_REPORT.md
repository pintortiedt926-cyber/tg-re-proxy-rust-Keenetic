# Отчёт о миграции `tg-re-proxy` → `tg-re-proxy-rs`

Дата: `2026-12-04`  
Этапы: аудит исходников → baseline-тесты → архитектура → реализация → дифференциальные и интеграционные тесты → замеры производительности.

## 1. Зафиксированные upstream-источники и лицензии

| Репозиторий | Зафиксированный SHA | Лицензия | Роль |
|---|---|---|---|
| `TuRaKeT/tg-re-proxy` | `e3ec333006d64be9bb0d018479b1f44439fcc6ac` | MIT (`Flowseal`) | Эталон поведения (v3.1.0) |
| `Flowseal/tg-ws-proxy` | `3fc8b9ee984fc36f52d59b2323735dc8d681864d` | MIT (`Flowseal`) | Первоисточник |
| `Omn1z/tg-ws-keenetic` | `207c7eccab258d8f2b9317b50fe0379da530de70` | MIT | Сравнение крейтов и сборки Entware/MIPS (не прозрачный прокси) |
| `nfqws/nfqws2-keenetic` | `fb0f1a65a930d4d5e4873e2b2203826fa97d5e32` | MIT (`nfqws`) | Хуки `netfilter.d`, метки `0x20000000`/`0x40000000`, совместимость |
| `core.telegram.org/resources/cidr.txt` | снимок `2026-12-04` | публичный ресурс Telegram | 9 IPv4 + 5 IPv6 CIDR |

Необходимые MIT notices сохранены в [LICENSE](../LICENSE) и [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## 2. Таблица соответствия Python → Rust и статус тестов

| Python-модуль (`tg_re_proxy`) | Rust-компонент (`src/`) | Статус | Покрытие тестами |
|---|---|---|---|
| `transparent.py` | `src/main.rs` | Реализован | `tests/privacy.rs` (CLI `--version`, `--check-config`, санитизация ошибок) |
| `tg_re_proxy/_aes.py` | `src/protocol/crypto.rs` (`aes` + `ctr`) | Реализован | unit, `proptest`, 100-seed A/B parity |
| `tg_re_proxy/utils.py` | `src/protocol/mod.rs`, `src/transport/tls.rs` | Реализован | doc-tests, `protocol_and_props`, `wire_ws_and_socks`, 100-seed parity |
| `tg_re_proxy/config.py` | `src/config.rs` | Реализован | doc-tests, `protocol_and_props`, `privacy`, 100-seed parity |
| `tg_re_proxy/balancer.py` | `src/balancer.rs` | Реализован | unit (`empty_update_clears_without_panic`, `sticky_domain_comes_first`) |
| `tg_re_proxy/transparent.py` | `src/net/mod.rs`, `src/server.rs`, `src/protocol/crypto.rs` | Реализован | `net::tests`, `wire_ws_and_socks`, `scripts/test-netns.sh` (IPv4 + IPv6) |
| `tg_re_proxy/bridge.py` | `src/bridge.rs`, `src/protocol/splitter.rs` | Реализован | unit, `proptest`, `wire_ws_and_socks` (1 MiB DC203), 100-seed parity, `test-netns.sh` |
| `tg_re_proxy/raw_websocket.py` | `src/transport/ws.rs` | Реализован | `wire_ws_and_socks` (TLS cert/hostname, `Sec-WebSocket-Accept`, 302/429, PING/PONG, `OP_CONT`, CLOSE) |
| `tg_re_proxy/pool.py` | `src/transport/pool.rs` | Реализован | `wire_ws_and_socks` (429 cooldown, dedup), `privacy` (отсутствие unverified fronting) |
| `tg_re_proxy/h2_transport.py` | `src/transport/h2_client.rs` | Реализован | `wire_h2_and_replay` (ALPN `h2`, untrusted CA, 256 KiB flow-control, `RST_STREAM`, `GOAWAY`, timeout reconnect) |
| `tg_re_proxy/cf_h2.py` | `src/transport/cf_h2.rs`, `cf_h2_replay.rs`, `protocol/native_frame.rs` | Реализован | `protocol_and_props` (`NativeFraming`), `wire_h2_and_replay` (`HEAD 501`, `-404`, binary `-404`, reply bound, `ReplayTracker`), 100-seed parity |
| `tg_re_proxy/socks_relay.py` | `src/transport/socks.rs` | Реализован | `wire_ws_and_socks` (IPv4 `ATYP=1` + IPv6 `ATYP=4` + `first_data`) |
| `tg_re_proxy/event_loop.py` | *не требуется* | Пропущен осознанно | Workaround CPython Windows `ProactorEventLoop` (#156333), не применим к Tokio |

**Безопасность памяти:** весь крейт (`src/lib.rs` и `src/main.rs`) скомпилирован с **`#![forbid(unsafe_code)]`** (`0` блоков `unsafe`). Доступ к `SO_ORIGINAL_DST`, `IP6T_SO_ORIGINAL_DST`, `SO_MARK`, `SO_REUSEPORT`, `SO_RCVBUF`/`SO_SNDBUF` выполнен через безопасный API `socket2`.

## 3. Осознанные расхождения с upstream Python и исправленные дефекты

1. **Удалён автоматический SNI fronting с `check_hostname=False`** (`pool.py:180`, `raw_websocket.py:24`): в `tg-re-proxy-rs` проверка цепочки сертификатов и hostname строго обязательна для всех TLS-соединений.
2. **Сторонние CF-домены выключены по умолчанию** (`config.py:9-44`): встроенный список из 20 доменов не используется без явного `TG_RE_PROXY_ALLOW_BUILTIN_CF=1` (либо задания своих `TG_RE_PROXY_CFPROXY_DOMAINS` / `TG_RE_PROXY_CF_WORKER`).
3. **Строгий разбор булевых переменных** (`config.py:142-153`): в Python `bool("0")` давал `True`; в Rust принимаются `1/true/yes/on` и `0/false/no/off`, некорректное значение отклоняется с ошибкой.
4. **Защита от OOM в `MsgSplitter`:** в `MsgSplitter::new` добавлен лимит одного буферизованного пакета `16 MiB` (обнаружено A/B-тестом на `seed=55`, где после обрезки шёл повреждённый заголовок `>16 MiB`; при `with_max_packet(..., usize::MAX)` паритет с Python 100%, байтовый поток идентичен в обоих режимах).
5. **Проверка `Sec-WebSocket-Accept` (RFC 6455) и лимит HTTP-заголовков Upgrade** (`64` строки, `4096` байт/строка).
6. **Поддержка IPv6:** добавлены `IP6T_SO_ORIGINAL_DST`, демаппинг `::ffff:a.b.c.d`, детектор петли `orig_dst == local_addr`, `TG_RE_PROXY_REQUIRE_ORIG_DST=1` и IPv6 `ATYP=4` в SOCKS5-реле (с закрытием сокета при ошибке и таймаутами на всех этапах).
7. **Балансировщик доменов:** исправлена паника (`IndexError` в Python `balancer.py:18`) при переходе к пустому списку доменов.
8. **HTTP 429 cooldown в `CfWorkerPool`:** активирована недостижимая в Python (`pool.py:333`) логика блокировки исчерпанного worker-домена до конца UTC-суток.
9. **Сохранение порта `orig_dst` в прямом TCP fallback** (вместо жёстко зашитого порта `443` в `bridge.py:297`) и безопасный пропуск `DC203` в `CfH2Pool::open` (чтобы `DC203` шёл по WS/TCP с сохранением `dc_idx=±203` в Obfuscated2).
10. **Удалён `i16::MIN` overflow** (`resolve_dc` отклоняет `0`, `±10000` и `-32768`).
11. **Лимиты ресурсов:** семафор `max_connections` (64), idle-таймаут (`300s`), настраиваемые буферы H2, single-threaded Tokio (`current_thread`, `max_blocking_threads(2)`, стек `256 KiB`).
12. **Совместимость с 32-битными CPU без 64-битных атомиков:** в ходе сборки `armv5te` устранены `AtomicU64` в `src/transport/cf_h2.rs`.

## 4. Результаты проверок

- **Baseline Python (`TuRaKeT/tg-re-proxy` `e3ec333`):** `93/93` тестов `unittest` пройдены (`9.097 s`, `72,616 KiB` ≈ `70.9 MiB` peak RSS на Linux `x86_64`).
- **Rust tests:** **`39/39` пройдены** (`8` unit, `4` privacy, `7` protocol + `proptest`, `5` wire TLS/H2 + replay, `5` wire TLS/WS + SOCKS5 + server, `10` doc-тестов), `cargo fmt --all -- --check` — чисто, `cargo clippy --locked --all-targets -- -D warnings` — **`0` предупреждений**.
- **Опциональный TLS backend (`tls-native` / OpenSSL):** `cargo check --no-default-features --features tls-native --bin tg-re-proxy-rs` — **PASS**.
- **A/B дифференциальный паритет (Python vs Rust, 100 seeds, 674 проверки):**
  - В режиме `MsgSplitter::new` (с ограничением `16 MiB` на пакет) совпало `99/100` seed (`673/674`); единственное отличие на `seed=55` вызвано намеренным OOM-ограничением при повреждённом заголовке `>16 MiB` (итоговый байтовый поток совпал на 100%).
  - В режиме `with_max_packet(..., usize::MAX)`: **`100/100` seed (`674/674` точных совпадений, `0` байт расхождения)**.
- **Изолированный Linux `ip netns` + `veth` тест (`scripts/test-netns.sh`):** **PASS** — IPv4 `SO_ORIGINAL_DST` (DC2, DC203 media `-203`), IPv6 `IP6T_SO_ORIGINAL_DST`, обход не-Telegram IP (`198.51.100.10`), блокировка WAN `:1444`, отклонение прямого неперехваченного LAN-подключения к `:1444`, пилот на одном клиенте (`TEST_CLIENT_IPS`), отсутствие петли, идемпотентность (1 jump), полная сохранность цепочек `nfqws_post`/`nfqws_nat`/`USER_CUSTOM`, опциональный `nftables` backend (`inet tg_re_proxy`), 0 IP клиентов в логе.
- **Lifecycle-тест (`scripts/test-lifecycle.sh`):** **PASS** — `install.sh --dry-run`, отклонение неверного SHA-256, отклонение чужого `aarch64` ELF на `x86_64`, сохранение `config.env` при обновлении, автоматический откат при битом обновлении (`/bin/false`), `check-config`, `doctor`, повторный `start`, `status`, `restart`, хук `110-tg-re-proxy-rs.sh`, перезапуск watchdog после `SIGKILL` и **fail-open** снятие redirect-правил после исчерпания лимита перезапусков, `uninstall.sh` (с сохранением и с `--purge-config`) с сохранением `FOREIGN_CHAIN`.
- **Shell-скрипты:** `sh -n` и `shellcheck -s sh` — **PASS** (0 ошибок).
- **Аудит зависимостей и лицензий (`cargo metadata --locked`):** `120` сторонних крейтов, все под пермиссивными лицензиями (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Unicode-3.0`, `CDLA-Permissive-2.0`, `Unlicense`). Зафиксирован `Cargo.lock` и `rust-toolchain.toml` (`1.99.0`).

## 5. Измерения производительности (`x86_64` Linux, тестовый стенд)

### 5.1 Протокольное ядро (4000 × 16 KiB duplex AES-256-CTR + `MsgSplitter` = `125.03 MiB`)

| Реализация / профиль | Wall-clock (ms) | Throughput (MiB/s) | Peak RSS (KiB) | Относительно Python |
|---|---:|---:|---:|---|
| Python `tg-re-proxy` (`cryptography` / OpenSSL) | `69.984` | `1786.55` | `41,772` (`40.79 MiB`) | `1.00×` (baseline) |
| Rust `minsize` (`opt-level = "z"`) | `334.504` | `373.78` | `2,112` (`2.06 MiB`) | `0.21×` (медленнее: generic `apply_keystream` с `minsize`) |
| Rust `opt-level = "s"` | `288.404` | `433.53` | — | `0.24×` |
| Rust `opt-level = 2` | `94.600` | `1321.67` | — | `0.74×` |
| **Rust `release` (`opt-level = 3`, fat LTO)** | **`36.026`** | **`3470.56`** | **`2,112` (`2.06 MiB`)** | **`1.94×` быстрее, `19.78×` меньше RSS** |

> Именно этот замер стал причиной перевести `[profile.release]` с `opt-level = "z"` на `opt-level = 3` (прирост скорости в **9.3×** за счёт всего ~0.5 MiB размера бинарника). Профиль `minsize` сохранён опционально.

### 5.2 Живой демон под нагрузкой (8 параллельных клиентов × 4 MiB = `64.0 MiB` duplex WS relay, изолированный `netns`)

| Метрика | Python `tg-re-proxy` | Rust `tg-re-proxy-rs` (static musl, `opt-level=3`) | Разница |
|---|---:|---:|---|
| Idle RSS | `39,712 KiB` (`38.78 MiB`) | **`1,728 KiB` (`1.69 MiB`)** | **22.98× меньше** |
| Peak RSS (8 клиентов) | `47,772 KiB` (`46.65 MiB`) | **`2,688 KiB` (`2.63 MiB`)** | **17.77× меньше** |
| Post-burst RSS (через 0.35 с) | `46,552 KiB` (`45.46 MiB`) | **`2,028 KiB` (`1.98 MiB`)** | **22.95× меньше** |
| CPU-время демона | `100.0 ms` | **`30.0 ms`** | **3.33× меньше CPU** |
| Средний RTT handshake + 1-й пакет | `22.16 ms` | **`6.09 ms`** | **3.64× ниже** |
| Wall-clock / Throughput | `0.162 s` / `396.02 MiB/s` | **`0.117 s` / `546.12 MiB/s`** | **1.38× выше** *(ограничено Python mock WS-сервером)* |
| FD до / после | `7 → 7` | **`10 → 10`** | **0 утечек FD** |

PGO/дополнительный ручной SIMD **не** добавлялись в кросс-сборку, т.к. сетевой throughput на роутере ограничивается CPU/TLS/каналом провайдера, а `aes`/`ctr` уже используют runtime-detected hardware AES на `x86_64` и `aarch64` (`--cfg aes_armv8`).

## 6. Что НЕ проверено (`NOT TESTED`)

- **Физический роутер Keenetic (модель `KN-xxxx` и версия KeeneticOS неизвестны):** реальная установка в `/opt`, работа `S98tg-re-proxy-rs` после reboot, хук `110-tg-re-proxy-rs.sh` при реальной смене WAN/LAN, реальный FastPath/HWNAT, реальный `NFQWS2` на живом провайдере — **`NOT TESTED`**.
- **Реальные клиенты Telegram (Android / iOS / ПК):** вход, переписка, фото/видео, загрузка больших файлов через живые шлюзы Telegram (`149.154.167.220:443`) и/или личный CF Worker — **`NOT TESTED`**.
- **Кросс-сборка и запуск на MIPS32 (`mipsel-unknown-linux-musl`, `mips-unknown-linux-musl`):** **`NOT BUILT / NOT TESTED`** — требуется Docker + `cross` (`Cross.toml`) или кросс-тулчейн MIPS musl с `nightly`/`build-std` (код подготовлен: `0` `AtomicU64`, `tls-native` проверен).
- **Длительный soak-тест (часы/сутки) и тест под жёстким cgroup memory limit на ARM/MIPS-железе** — **`NOT TESTED`**.
- **`cargo audit` / `cargo deny` онлайн-сверка с RustSec DB** — **`NOT TESTED`** (подготовлен [deny.toml](../deny.toml), лицензии проверены через `cargo metadata --locked`).
- **Замер branch coverage (`cargo llvm-cov`)** — **`NOT MEASURED`**.
- **Сборка и запуск на реальном `armv7`/`aarch64`/`armv5te` ядре** — выполнены только QEMU user-mode smoke-тесты (`--version`, `--check-config`).
