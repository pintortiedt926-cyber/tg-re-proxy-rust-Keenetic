# Архитектура `tg-re-proxy-rs`

Эталон поведения: `TuRaKeT/tg-re-proxy` (`e3ec333006d64be9bb0d018479b1f44439fcc6ac`, MIT).  
Исходный проект: `Flowseal/tg-ws-proxy` (`3fc8b9ee984fc36f52d59b2323735dc8d681864d`, MIT).

## 1. Аудит исходной кодовой базы и найденные дефекты

### 1.1 Оценка существующих Rust-портов
- `Omn1z/tg-ws-keenetic` (`207c7eccab258d8f2b9317b50fe0379da530de70`, MIT) проверен по исходному коду: это классический локальный MTProto-прокси с секретом (`SHA256(prekey + secret)`), Fake TLS, веб-панелью, статистикой, фоновым обновлением списка доменов и автообновлением бинарника. В нём отсутствуют `SO_ORIGINAL_DST`/`IP6T_SO_ORIGINAL_DST`, прозрачный secretless-перехват и SOCKS5-реле для не-MTProto трафика. Подмена им прозрачного прокси противоречит задаче; из проекта учтены только проверенные крейты (`aes`, `ctr`, `h2`, `tokio`, `socket2`) и опыт сборки под Entware/musl/MIPS.

### 1.2 Метрики исходного Python-кода (`tg_re_proxy/`)
- Файлов: `13` (плюс точка входа `transparent.py` и 4 тестовых модуля — 93 теста `unittest`, все пройдены на baseline: `9.097 s`, `~70.9 MiB` peak RSS на Linux `x86_64`).
- Код (LOC): `2974`, комментарии: `34` (`1.1%`), doc-тесты: `0`.
- Максимальный размер файла: `743` LOC (`cf_h2.py`, 804 строки всего), средний: `231` LOC.
- Максимальная глубина вложенности: `10`, средняя длина функции: `34` LOC.

### 1.3 Обнаруженные скрытые баги, риски безопасности и архитектуры

| Категория | Файл и строка | Описание дефекта в `tg-re-proxy` | Решение в `tg-re-proxy-rs` |
|---|---|---|---|
| `latent_bug` | `tg_re_proxy/balancer.py:18` | `update_domains_list([])` после непустого списка вызывает `random.choice([])` → `IndexError`. | Пустой список очищает таблицу DC без паники. |
| `latent_bug` | `tg_re_proxy/socks_relay.py:21-47` | При ошибке SOCKS5-рукопожатия сокет `sw` не закрывается; `inet_aton` не поддерживает IPv6; `readexactly(6/18)` без таймаута. | RAII-закрытие сокета, поддержка IPv4 (`ATYP=1`) и IPv6 (`ATYP=4`), таймауты на каждом шаге. |
| `latent_bug` | `tg_re_proxy/config.py:142-153` | `bool(os.environ.get(...))` трактует `"0"` и `"false"` как `True`. | Явный разбор булевых значений (`1/true/yes/on` vs `0/false/no/off`), ошибка при мусоре. |
| `latent_bug` | `tg_re_proxy/transparent.py:63,80` | `abs(i16::MIN)` даёт `32768`; `get_original_dst` читает только IPv4 `SO_ORIGINAL_DST` и не защищает от петли на собственный адрес. | Безопасная арифметика `i32` + проверка диапазона; поддержка IPv4 `SO_ORIGINAL_DST`, IPv6 `IP6T_SO_ORIGINAL_DST` и IPv4-mapped IPv6; детектор петли `orig_dst == local_addr`. |
| `safety` | `tg_re_proxy/pool.py:180`, `raw_websocket.py:24` | Автоматический SNI fronting (`sni="sprinthost.ru"`) отключает `check_hostname=False`. | Отключено: строгая проверка сертификата и hostname обязательна для всех TLS-соединений. |
| `safety` | `tg_re_proxy/raw_websocket.py:144-161` | Неограниченное чтение заголовков HTTP Upgrade и отсутствие проверки `Sec-WebSocket-Accept` (RFC 6455). | Жёсткий лимит числа и длины строк заголовков; обязательная проверка `Sec-WebSocket-Accept`. |
| `safety` | `tg_re_proxy/config.py:9-44` | 20 сторонних CF-доменов включены по умолчанию без явного согласия. | Встроенный список выключен по умолчанию; включается только явно (`TG_RE_PROXY_ALLOW_BUILTIN_CF=1` или свои домены). |
| `performance` | `tg_re_proxy/transparent.py:219`, `cf_h2.py:25` | Неограниченное число одновременных задач, нет idle-таймаута, H2-буферы по 32 MiB. | Семафор `max_connections` (64), таймауты `handshake`/`connect`/`idle`, настраиваемые лимиты H2 (2/8 MiB в профиле роутера). |
| `latent_bug` | `tg_re_proxy/pool.py:333` | Недостижимый код cooldown для HTTP 429 после `return`. | Реализован рабочий cooldown HTTP 429 до конца UTC-суток. |
| `architecture` | `tg_re_proxy/bridge.py:297`, `cf_h2.py:711` | `_tcp_fallback` зашивает порт `443` вместо порта `orig_dst`; `cf_h2` строит `kws203.<domain>` без Obfuscated2. | TCP fallback сохраняет исходный порт (или `443`); `DC203` пропускает HTTP/2 и идёт по WS/TCP с сохранением `dc_idx=203` в `relay_init`. |

## 2. Целевая архитектура Safe Rust и граф модулей

Весь крейт `tg-re-proxy-rs` компилируется с `#![forbid(unsafe_code)]` (0 блоков `unsafe`): доступ к `SO_ORIGINAL_DST`, `IP6T_SO_ORIGINAL_DST`, `SO_MARK`, `TCP_NODELAY`, `SO_RCVBUF`/`SO_SNDBUF`, `SO_REUSEPORT` выполняется через безопасный API `socket2`. Целевой размер каждого файла — `<= 400` LOC.

```text
src/
├── lib.rs                    # #![forbid(unsafe_code)], публичный фасад
├── main.rs                   # #![forbid(unsafe_code)], CLI (--config, --check-config, --version), single-thread Tokio
├── config.rs                 # ProxyConfig, парсинг env/файла, валидация, безопасные умолчания
├── balancer.rs               # DomainBalancer (sticky DC -> domain, shuffle fallback)
├── protocol/
│   ├── mod.rs                # Константы MTProto/DC, Protocol, ws_domains, resolve_dc
│   ├── crypto.rs             # AES-256-CTR, try_handshake, generate_relay_init, CryptoCtx
│   ├── splitter.rs           # MsgSplitter (abridged/intermediate/padded-intermediate, partial reads)
│   └── native_frame.rs       # Framing пакетов MTProto для CF HTTP/2 (включая extended padding и -4xx)
├── net/
│   └── mod.rs                # Linux SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST / SO_MARK + cross-OS stub
├── transport/
│   ├── mod.rs                # Экспорт транспортов и общих ошибок
│   ├── tls.rs                # Pluggable TLS: rustls (ring, default) / native-tls (OpenSSL для MIPS32)
│   ├── ws.rs                 # RawWebSocket (RFC 6455, Sec-WebSocket-Accept, XOR-masking, cont/ping/pong)
│   ├── pool.rs               # WsPool (max age 120s, backoff 1..3600s) и CfWorkerPool (keyed by (dc, dst))
│   ├── h2_client.rs          # Single-origin TLS+ALPN h2 мультиплексор на базе `h2`
│   ├── cf_h2_replay.rs       # ReplayTracker (ограниченная история, запрет replay plaintext/handshake)
│   ├── cf_h2.rs              # CfH2Pool, HttpLane, HttpChannel, bridge_h2, ротация capacity
│   └── socks.rs              # Opt-in SOCKS5 NO-AUTH реле (IPv4 + IPv6)
├── bridge.rs                 # bridge_ws_reencrypt, bridge_tcp_reencrypt, bridge_tcp_plain, do_fallback, TcpBackoff
└── server.rs                 # Прозрачный listener (IPv4/IPv6), семафор соединений, readiness-файл, graceful shutdown
```

### Таблица соответствия Python → Rust

| Python-модуль (`tg_re_proxy`) | Rust-модуль (`tg-re-proxy-rs`) | Изменения / примечания |
|---|---|---|
| `transparent.py` (entrypoint) | `src/main.rs` | CLI `--config`, `--check-config`, `--version`, `current_thread` Tokio |
| `tg_re_proxy/_aes.py` | `src/protocol/crypto.rs` (`aes` + `ctr`) | Проверенный RustCrypto AES-256-CTR in-place; ARMv8 runtime AES на aarch64 |
| `tg_re_proxy/utils.py` | `src/protocol/mod.rs`, `src/transport/tls.rs` | Типизированный `Protocol`, `RouteTarget`, `resolve_dc`, TLS-контекст |
| `tg_re_proxy/config.py` | `src/config.rs` | Иммутабельный `Arc<ProxyConfig>` вместо глобального mutable singleton; строгий парсинг bool; opt-in для сторонних CF |
| `tg_re_proxy/balancer.rs` | `src/balancer.rs` | Защита от пустого списка, `RwLock`/`Mutex`, инъекция RNG для тестов |
| `tg_re_proxy/transparent.py` | `src/net/mod.rs`, `src/server.rs`, `src/protocol/crypto.rs` | IPv4+IPv6 `ORIGINAL_DST`, `SO_MARK`, детектор петли, семафор, readiness |
| `tg_re_proxy/bridge.py` | `src/bridge.rs`, `src/protocol/splitter.rs`, `src/protocol/crypto.rs` | Разделение на протокольное ядро и async-мосты; idle-таймаут; сохранение порта `orig_dst` |
| `tg_re_proxy/raw_websocket.py` | `src/transport/ws.rs` | Generic по `AsyncRead + AsyncWrite`, лимиты заголовков, проверка `Sec-WebSocket-Accept` |
| `tg_re_proxy/pool.rs` | `src/transport/pool.rs` | Без небезопасного SNI fronting; рабочий 429 cooldown; on-demand direct WS |
| `tg_re_proxy/h2_transport.rs` | `src/transport/h2_client.rs` | Крейт `h2` 0.4, ALPN `h2`, per-stream timeout, reset on cancel, GOAWAY |
| `tg_re_proxy/cf_h2.py` | `src/transport/cf_h2.rs`, `src/transport/cf_h2_replay.rs`, `src/protocol/native_frame.rs` | Разбит на 3 модуля (`<= 400` LOC), полная семантика bounded replay и `-4xx` |
| `tg_re_proxy/socks_relay.py` | `src/transport/socks.rs` | IPv4+IPv6, таймауты, отсутствие утечек FD, строго opt-in |
| `tg_re_proxy/event_loop.py` | *не требуется* | Обход бага CPython ProactorEventLoop под Windows (#156333); в Tokio отсутствует |

## 3. Модернизация API и эргономики

**До (Python):** глобальный изменяемый `proxy_config`, кортежи `(dc, is_media, proto_tag, bytes)`, неявное отключение проверки hostname при передаче `sni`.

```python
result = try_handshake(handshake)
dc, is_media, proto_tag, client_prekey_iv = result
if dc >= 10000:
    dc -= 10000
```

**После (Rust):** строгие типы без глобальных синглтонов и невалидных состояний:

```rust
let hs = try_handshake(&buf)?;
let route = resolve_dc(hs.raw_dc_idx, cfg.force_test_dc)?;
let relay_init = generate_relay_init(hs.protocol, route.relay_dc_idx());
let ctx = build_crypto_ctx(&hs.prekey_iv, &relay_init);
```

## 4. Стратегия тестирования, property-тестов и паритета
- **Unit + doc-тесты**: все публичные модули и функции (`crypto`, `splitter`, `native_frame`, `config`, `balancer`, `ws`, `cf_h2_replay`, `socks`, `bridge`).
- **Property-based (`proptest`)**: произвольное разбиение потоков `MsgSplitter`, roundtrip `try_handshake`/`build_crypto_ctx`, padding/alignment `native_frame`, случайный мусор не вызывает паник.
- **Дифференциальный A/B-паритет (Python vs Rust)**: фиксированный набор детерминированных seed-входов (handshake, keystream re-encryption, `MsgSplitter` на всех 3 протоколах, `native_frame` extended padding / ciphertext padding / transport errors, `ws_domains` для DC1..5 и DC203, `parse_dc_ip_list`, `coerce_domain_list`).
- **Интеграционные wire-тесты**: локальный TLS/WS mock-сервер, локальный TLS+ALPN `h2` mock-сервер (поток управления окнами, `RST_STREAM`, `GOAWAY`, `-404`, `HEAD 501`, отказ недоверенного сертификата), SOCKS5 mock-сервер, privacy-тест (отсутствие `peer_addr`, логов IP/URL/payload).
- **Изолированные Linux `ip netns` + `veth` тесты**: реальный `iptables -t nat ... REDIRECT` (IPv4) и `ip6tables` (IPv6, если поддерживается ядром WSL), проверка `SO_ORIGINAL_DST`, прохождение неперехваченного трафика мимо прокси, отсутствие петли, сохранность чужих правил (эмуляция цепочек `nfqws_post`/`nfqws_pre`).

## 5. План измерений производительности
- Сравнение Python (`tg-re-proxy`) и Rust (`tg-re-proxy-rs`) на одной и той же машине (`x86_64` Linux) на одинаковых синтетических нагрузках:
  1. Пакетная пропускная способность и CPU/wall-time: handshake + AES-256-CTR re-encryption + `MsgSplitter`.
  2. Сквозной локальный relay TCP → WS mock: throughput (MiB/s), задержка (ms), idle RSS, peak RSS, стабильность FD/задач при параллельных клиентах и больших передачах.
  3. Размер бинарников для каждого собранного ABI.
- PGO и ручной SIMD **не включаются** в релизные кросс-сборки без измеримой пользы. Вместо этого сравниваются профили `minsize` (`opt-level = "z"`) и `release` (`opt-level = 3`, fat LTO).

## 6. Дорожная карта выполнения
1. Реализация протокольного ядра (`protocol/*`, `config`, `balancer`).
2. Реализация сетевого адаптера Linux (`net`) и транспортов (`tls`, `ws`, `pool`, `h2_client`, `cf_h2_replay`, `cf_h2`, `socks`).
3. Реализация мостов (`bridge`), сервера (`server`) и CLI (`main`).
4. Unit-, property-, wire-интеграционные, privacy-, дифференциальные A/B- и `netns`-тесты + нагрузочная проверка.
5. Скрипты KeeneticOS/Entware (`doctor.sh`, `firewall.sh`, `S98tg-re-proxy-rs`, `netfilter.d/110-tg-re-proxy-rs.sh`, `install.sh`, `uninstall.sh`, `build-release.sh`, `test-lifecycle.sh`, `test-netns.sh`).
6. Кросс-сборка и QEMU/ELF/ABI-проверки целевых архитектур, аудит зависимостей и лицензий, замеры Python vs Rust, документация (`README.md`, `docs/MIGRATION_REPORT.md`, `docs/COMPATIBILITY.md`).
