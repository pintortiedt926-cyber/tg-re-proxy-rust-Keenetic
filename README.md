# tg-re-proxy-rs

**Русский** | [English](README.en.md)

Прозрачный транспортный MTProto-прокси Telegram на **Rust** для **KeeneticOS + Entware** (и других Linux-шлюзов).

Порт [`TuRaKeT/tg-re-proxy`](https://github.com/TuRaKeT/tg-re-proxy) (`e3ec333006d64be9bb0d018479b1f44439fcc6ac`, MIT), основанного на [`Flowseal/tg-ws-proxy`](https://github.com/Flowseal/tg-ws-proxy) (`3fc8b9ee984fc36f52d59b2323735dc8d681864d`, MIT).

> **Статус проверки:** автоматические тесты, проверка совместимости с Python (`100/100`), изолированные сетевые тесты (`iptables`/`ip6tables`/`nftables`, сохранность `NFQWS2`), проверка запуска/остановки/watchdog и 6 статических `musl`-сборок (`x86_64`, `aarch64`, `armv7hf`, `armv7sf`, `armv5te`, `mipsel` с проверкой под QEMU) пройдены на `x86_64` Linux. **Проверка на физическом роутере Keenetic ещё не выполнялась (`NOT TESTED`) — не считать готовым к production без аппаратного теста.**

## Как это работает

```text
Клиент LAN (Android / iOS / ПК, без настроек прокси/VPN/секретов)
  │  TCP :80 / :443 / :5222 -> официальные подсети Telegram
  ▼
Keenetic (nat/PREROUTING -i <LAN>, цепочка TG_RE_PROXY_PRE -> REDIRECT :1444)
  ▼
tg-re-proxy-rs (SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST + разбор Obfuscated2)
  ├─► Прямой Telegram WebSocket поверх строго проверенного TLS (/apiws, /apiws_test)
  ├─► Явно настроенный Cloudflare HTTP/2 media-мультиплексор / CF WS / личный CF Worker
  └─► Прямой TCP fallback (при недоступности WS/CF)
```

- На клиентах в домашней Wi-Fi/LAN-сети **не нужно** включать прокси, VPN, secret, сертификаты или ставить отдельные приложения. Внешний VPS не обязателен.
- Прокси снимает и заново накладывает **только транспортную обфускацию Obfuscated2 (AES-256-CTR)**. Содержимое сообщений и файлов Telegram не расшифровывается; MITM TLS не выполняется.
- Весь остальной трафик идёт мимо прокси как раньше. Существующий **NFQWS2** продолжает работать без изменения его конфигов и правил (подробнее — [docs/NFQWS2.md](docs/NFQWS2.md)).
- Голосовые/видеозвонки по UDP не входят в объём первой версии. Доступность Telegram зависит от провайдера и выбранного транспорта; обход всех видов блокировок не гарантируется.

## Приватность и безопасность

- **Нет** веб-панели, аналитики, runtime-телеметрии, счётчиков сессий и автообновления.
- **Нет** логов IP-адресов клиентов (адреса клиентов не запрашиваются и не сохраняются), payload, ключей, секретов, URL и истории подключений.
- Собственный код сервиса написан без `unsafe`-блоков Rust.
- **Строгая проверка TLS:** проверка цепочки сертификатов и hostname всегда включена. Небезопасный SNI fronting из upstream (`check_hostname=False`) удалён.
- **Строгий opt-in для сторонних узлов:**
  - встроенный список из 20 публичных CF-доменов **выключен по умолчанию** (`TG_RE_PROXY_ALLOW_BUILTIN_CF=0`); используйте свои домены (`TG_RE_PROXY_CFPROXY_DOMAINS`), личный CF Worker (`TG_RE_PROXY_CF_WORKER`) либо включайте встроенный список осознанно;
  - SOCKS5-реле для не-MTProto трафика (`TG_RE_PROXY_SOCKS`) **выключено по умолчанию** — нераспознанные соединения закрываются, сервис не становится открытым прокси;
  - незашифрованный HTTP (порт 80) для CF-транспорта **выключен по умолчанию** (`TG_RE_PROXY_NO_SECURE=0`);
  - прямой доступ к порту `1444` с WAN блокируется цепочкой `TG_RE_PROXY_IN`, а `TG_RE_PROXY_REQUIRE_ORIG_DST=1` отклоняет прямые (не перенаправленные через NAT) подключения к порту прокси.

## Ключевые показатели (`x86_64` Linux)

Сравнение с Python `tg-re-proxy` (`e3ec333`) на одном стенде `x86_64` Linux при одинаковой нагрузке `8 клиентов × 4 MiB` (`64 MiB` duplex) через локальный WebSocket relay в изолированном `netns`:

| Показатель | Python `tg-re-proxy` | Rust `tg-re-proxy-rs` (static `musl`) | Разница |
|---|---:|---:|---|
| Idle RSS | `38.78 MiB` | **`1.69 MiB`** | в **23×** меньше |
| Peak RSS (8 параллельных клиентов) | `46.65 MiB` | **`2.63 MiB`** | в **18×** меньше |
| RSS после спада нагрузки | `45.46 MiB` | **`1.98 MiB`** | в **23×** меньше |
| CPU-время демона | `100.0 ms` | **`30.0 ms`** | в **3.3×** меньше |
| Средний RTT (handshake + 1-й пакет) | `22.16 ms` | **`6.09 ms`** | в **3.6×** ниже |
| Пропускная способность (relay) | `396.02 MiB/s` | **`546.12 MiB/s`** | в **1.38×** выше |
| Файловые дескрипторы (до → после) | `7 → 7` | **`10 → 10`** | `0` утечек |
| Ядро протокола (`4000 × 16 KiB` duplex AES-256-CTR + `MsgSplitter`) | `69.98 ms` (`1786.6 MiB/s`) | **`36.03 ms` (`3470.6 MiB/s`)** | в **1.94×** быстрее |

Подробные таблицы — в [docs/MIGRATION_REPORT.md](docs/MIGRATION_REPORT.md), матрица архитектур (`x86_64`, `aarch64`, `armv7hf`, `armv7sf`, `armv5te`, `mipsel`; `mips` big-endian — `NOT BUILT / NOT TESTED`) — в [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## Шаг 1. Диагностика роутера (read-only)

Скопируйте `scripts/doctor.sh` на роутер и запустите **в shell Entware** (не в CLI KeeneticOS):

```sh
sh doctor.sh
```

Скрипт **не меняет** настройки и firewall, не выводит MAC-адреса, серийные номера, публичные IP, пароли, токены, `running-config` и сырой вывод `ndmc`. Он определит:
- архитектуру ядра (`uname -m`) и **фактический ABI userspace Entware** (`opkg print-architecture` + ELF-заголовок `/opt/bin/opkg`),
- версию ядра, объём RAM и свободное место на `/opt`,
- наличие `iptables`/`ip6tables`/`nft` и модулей `iptable_nat`, `ip6table_nat`, `xt_REDIRECT`, `xt_multiport`, `xt_mark`,
- наличие `NFQWS2` и имена LAN-интерфейсов (`br0` и др.),
- рекомендуемый целевой бинарник (см. [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md)).

Для дополнительной проверки поддержки `REDIRECT` (создаёт и сразу удаляет временную **неподключённую** цепочку, трафик не затрагивает):

```sh
sh scripts/test-firewall-probe.sh --confirm
```

## Шаг 2. Установка на Keenetic (Entware)

Готовые сборки (`.tar.gz`, `.ipk`, `SHA256SUMS.txt` и `doctor.sh`) публикуются на странице [Releases](https://github.com/pintortiedt926-cyber/tg-re-proxy-rust-Keenetic/releases). Python, Node.js, Docker, systemd и компилятор на роутере **не нужны**. Бинарник статически слинкован с `musl` и содержит встроенные корневые сертификаты Mozilla (`webpki-roots`), а также подхватывает `/opt/etc/ssl/certs/ca-certificates.crt` (если установлен `ca-bundle`).

### Вариант A: из архива `.tar.gz` (рекомендуется для первичной проверки)

```sh
mkdir -p /tmp/tg-re-proxy-pkg
tar -xzf tg-re-proxy-rs-<arch>.tar.gz -C /tmp/tg-re-proxy-pkg
cd /tmp/tg-re-proxy-pkg

# 1. Пробный прогон (без записи на диск): проверяет SHA-256, ELF ABI, место и зависимости
sh scripts/install.sh --binary ./tg-re-proxy-rs --src-dir . --dry-run

# 2. Установка без немедленного включения redirect (чтобы задать LAN_IFACES и тестового клиента)
sh scripts/install.sh --binary ./tg-re-proxy-rs --src-dir . --skip-start
```

### Вариант B: пакет `.ipk`

```sh
opkg install ./tg-re-proxy-rs_0.1.0-1_<opkg-arch>.ipk
```

Установленные пути (все переопределяются через `PREFIX` для локальных тестов):
- бинарник: `/opt/bin/tg-re-proxy-rs`
- конфигурация: `/opt/etc/tg-re-proxy-rs/config.env` (шаблон `config.env.example`)
- версионированные списки подсетей Telegram (`core.telegram.org/resources/cidr.txt`): `/opt/etc/tg-re-proxy-rs/telegram-cidr-v4.txt`, `telegram-cidr-v6.txt`
- скрипты: `/opt/etc/tg-re-proxy-rs/firewall.sh`, `/opt/etc/tg-re-proxy-rs/doctor.sh`
- init-скрипт Entware: `/opt/etc/init.d/S98tg-re-proxy-rs`
- хук восстановления правил KeeneticOS: `/opt/etc/ndm/netfilter.d/110-tg-re-proxy-rs.sh` (выполняется после `100-nfqws2.sh`)

## Шаг 3. Безопасная пилотная проверка на одном клиенте

Отредактируйте `/opt/etc/tg-re-proxy-rs/config.env`:

```sh
LAN_IFACES="br0"
# Укажите IP ОДНОГО тестового устройства (телефона или ПК) в вашей LAN:
TEST_CLIENT_IPS="192.0.2.50"
```

Проверьте конфигурацию и запустите сервис:

```sh
/opt/etc/init.d/S98tg-re-proxy-rs check-config
/opt/etc/init.d/S98tg-re-proxy-rs start
/opt/etc/init.d/S98tg-re-proxy-rs status
```

На тестовом устройстве **выключите** прокси/VPN в Telegram и проверьте:
1. Счётчики перехвата растут: `iptables -t nat -L TG_RE_PROXY_PRE -nv`.
2. Работают вход, переписка, фото/видео, скачивание/отправка файлов (не ограничивайтесь проверкой TCP handshake).
3. Обычные сайты и NFQWS2 работают без деградации.
4. После успешной проверки очистите `TEST_CLIENT_IPS=""` и выполните:
   ```sh
   /opt/etc/init.d/S98tg-re-proxy-rs restart
   ```
5. Проверьте восстановление правил после перезагрузки роутера и смены интерфейса.

## Управление сервисом

```sh
/opt/etc/init.d/S98tg-re-proxy-rs start
/opt/etc/init.d/S98tg-re-proxy-rs stop
/opt/etc/init.d/S98tg-re-proxy-rs restart
/opt/etc/init.d/S98tg-re-proxy-rs status
/opt/etc/init.d/S98tg-re-proxy-rs check-config
/opt/etc/init.d/S98tg-re-proxy-rs doctor
```

Порядок запуска: `check-config` → запуск listener → ожидание readiness-файла → установка `REDIRECT` → watchdog.  
Порядок остановки: остановка watchdog → **сначала снятие `REDIRECT`** → `SIGTERM` listener → очистка PID/ready.  
**Fail-open:** при многократном аварийном завершении (`WATCHDOG_MAX_RESTARTS=3` за `300s`) watchdog снимает **только** правила `tg-re-proxy-rs`, возвращая трафик на исходный маршрут роутера.

## Обновление, откат и полное удаление

- **Обновление:** повторно запустите `scripts/install.sh --binary <новый-файл>`. Существующий `config.env` сохраняется; при ошибке проверки `--version` / `--check-config` / `start` установщик автоматически **откатывает** бинарник, скрипты и хуки из временного бэкапа.
- **Удаление с сохранением `config.env`:**
  ```sh
  sh scripts/uninstall.sh
  ```
- **Полное удаление (включая `config.env`):**
  ```sh
  sh scripts/uninstall.sh --purge-config
  ```
  Удаляются только собственные цепочки `TG_RE_PROXY_*` (или таблица `inet tg_re_proxy`), хук, init-скрипт, файлы в `/opt/etc/tg-re-proxy-rs/` и `/opt/bin/tg-re-proxy-rs`. Чужие правила и NFQWS2 не затрагиваются.

## Основные параметры (`config.env` / переменные окружения)

| Переменная | По умолчанию (код / `env.example`) | Назначение |
|---|---|---|
| `TG_RE_PROXY_HOST` | `0.0.0.0` | IPv4-адрес listener (доступ ограничен LAN через `TG_RE_PROXY_IN`) |
| `TG_RE_PROXY_HOST_V6` | пусто | Опциональный IPv6 listener (например, `::` при `IPV6_REDIRECT=1`) |
| `TG_RE_PROXY_PORT` | `1444` | TCP-порт для `REDIRECT` |
| `TG_RE_PROXY_REQUIRE_ORIG_DST` | `0` / `1` | Требовать `SO_ORIGINAL_DST`/`IP6T_SO_ORIGINAL_DST` (отклонять прямые подключения к порту) |
| `TG_RE_PROXY_DC_IPS` | `2:149.154.167.220 4:149.154.167.220` | Прямые публичные WS-шлюзы Telegram (`DC:IPv4`) |
| `TG_RE_PROXY_POOL_SIZE` | `4` / `2` | Размер прогретого WS-пула (`0` на роутерах с малым объёмом RAM) |
| `TG_RE_PROXY_DIRECT_WS_ON_DEMAND` | `1` | Открывать прямой WS по требованию при пустом пуле |
| `TG_RE_PROXY_BUF_KB` | `256` / `64` | Буфер `SO_RCVBUF`/`SO_SNDBUF` в КиБ (`4..=4096`) |
| `TG_RE_PROXY_MAX_CONNECTIONS` | `64` | Лимит одновременных клиентских соединений |
| `TG_RE_PROXY_HANDSHAKE_TIMEOUT_SECS` | `10` | Таймаут 64-байтного Obfuscated2 handshake |
| `TG_RE_PROXY_CONNECT_TIMEOUT_SECS` | `10` | Таймаут исходящего TCP/TLS/WS подключения |
| `TG_RE_PROXY_IDLE_TIMEOUT_SECS` | `300` | Таймаут простоя активного соединения (`0` — отключить) |
| `TG_RE_PROXY_SO_MARK` | пусто / `0x10000000` | Linux `SO_MARK` на исходящих сокетах (не пересекается с NFQWS2 `0x20000000`/`0x40000000`) |
| `TG_RE_PROXY_NO_CFPROXY` | `0` | `1` — полностью отключить CF fallback |
| `TG_RE_PROXY_ALLOW_BUILTIN_CF` | `0` | `1` — явно разрешить встроенный список сторонних CF-доменов upstream |
| `TG_RE_PROXY_CFPROXY_DOMAINS` | пусто | Свои базовые CF-домены (через пробел/запятую) |
| `TG_RE_PROXY_CF_WORKER` | пусто | Свой личный Cloudflare Worker (`worker.example.org`) |
| `TG_RE_PROXY_NO_H2` | `0` | `1` — отключить HTTP/2-мультиплексор медиа через CF |
| `TG_RE_PROXY_H2_MAX_CHANNEL_KB` | `8192` / `2048` | Лимит очереди одного H2-канала (КиБ) |
| `TG_RE_PROXY_H2_MAX_LANE_KB` | `32768` / `8192` | Лимит очередей H2 lane (КиБ) |
| `TG_RE_PROXY_H2_MAX_LANE_REPLY_KB` | `32768` / `8192` | Лимит буферов ответов H2 lane (КиБ) |
| `TG_RE_PROXY_NO_SECURE` | `0` | `1` — незашифрованный HTTP (порт 80) для CF (прямой Telegram WS всегда на TLS) |
| `TG_RE_PROXY_TCP_FALLBACK` | `1` | `1` — разрешить прямой TCP fallback с решифрованием |
| `TG_RE_PROXY_SOCKS` | пусто | Опциональное SOCKS5 NO-AUTH реле (`HOST:PORT` или `[::1]:1080`) для не-MTProto трафика |
| `TG_RE_PROXY_FORCE_TEST_DC` | `0` | `1` — тестовые DC Telegram (`/apiws_test`) |
| `TG_RE_PROXY_CA_FILE` | пусто | Путь к пользовательскому PEM CA bundle (также учитывается `SSL_CERT_FILE`) |

## Сборка и проверки на Linux

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --doc

# Статические musl-артефакты + проверка ELF/ABI + QEMU smoke test
bash scripts/build-release.sh all

# Изолированные интеграционные тесты (требуют root / CAP_NET_ADMIN, хост не меняют)
sudo bash scripts/test-netns.sh target/x86_64-unknown-linux-musl/release/tg-re-proxy-rs
sudo bash scripts/test-lifecycle.sh \
  target/x86_64-unknown-linux-musl/release/tg-re-proxy-rs \
  target/aarch64-unknown-linux-musl/release/tg-re-proxy-rs
```

## Документация

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — архитектура и таблица соответствия Python → Rust.
- [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) — матрица платформ, ABI, размеры бинарников и инструкция для Tier-3 MIPS32.
- [docs/MIGRATION_REPORT.md](docs/MIGRATION_REPORT.md) — отчёт миграции, результаты тестов, сравнительные замеры Python vs Rust, расхождения и список `NOT TESTED`.
- [docs/NFQWS2.md](docs/NFQWS2.md) — совместная работа с NFQWS2, PBR, fastpath и IPv6.
- [LICENSE](LICENSE) и [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — лицензия MIT и атрибуция upstream.
