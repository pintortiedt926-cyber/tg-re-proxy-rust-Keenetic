# Матрица совместимости архитектур и ABI (`tg-re-proxy-rs`)

Сборка выполнена на `rustc 1.99.0 (b940084d7 2026-09-28)`, профиль `release` (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`, статическая линковка `musl` `+crt-static`). В скобках указан размер альтернативного профиля `minsize` (`opt-level = "z"`).

## 1. Статус целевых платформ

| Семейство | Rust target | Entware `opkg` arch | Endian / Float ABI | TLS backend | Бинарник `release` (`minsize`) | `.tar.gz` | `.ipk` | ELF / QEMU-проверка | Аппаратный тест Keenetic |
|---|---|---|---|---|---:|---:|---:|---|---|
| **x86_64** | `x86_64-unknown-linux-musl` | `x64-3.2` | LE / hard | `rustls` (`ring`) | `2,745,248 B` / `2.62 MiB` (`2.03 MiB`) | `1.32 MiB` | `1.31 MiB` | **PASS** (static-pie, 0 `NEEDED`, native + `netns` + `lifecycle`) | N/A (dev host) |
| **ARM64** | `aarch64-unknown-linux-musl` | `aarch64-3.10` | LE / hard (`--cfg aes_armv8` runtime) | `rustls` (`ring`) | `2,298,256 B` / `2.19 MiB` (`1.69 MiB`) | `1.24 MiB` | `1.23 MiB` | **PASS** (static, 0 `NEEDED`, `qemu-aarch64-static`) | **NOT TESTED** |
| **ARMv7 HF** | `armv7-unknown-linux-musleabihf` | `armv7hf` (редко на Entware) | LE / hard (`0x5000400`) | `rustls` (`ring`) | `2,100,116 B` / `2.00 MiB` (`1.42 MiB`) | `1.09 MiB` | по запросу | **PASS** (static, 0 `NEEDED`, `qemu-arm-static`) | **NOT TESTED** |
| **ARMv7 SF** | `armv7-unknown-linux-musleabi` | `armv7-3.2` / `armv7sf` | LE / soft (`0x5000200`) | `rustls` (`ring`) | `2,169,740 B` / `2.07 MiB` (`1.46 MiB`) | `1.10 MiB` | `1.09 MiB` | **PASS** (static, 0 `NEEDED`, `qemu-arm-static`) | **NOT TESTED** |
| **ARMv5TE SF** | `armv5te-unknown-linux-musleabi` | `armv5-3.2` | LE / soft (`0x5000200`) | `rustls` (`ring`) | `2,210,716 B` / `2.11 MiB` (`1.49 MiB`) | `1.12 MiB` | `1.12 MiB` | **PASS** (static, 0 `NEEDED`, `qemu-arm-static -cpu arm926`) | **NOT TESTED** |
| **MIPS32r2 LE** | `mipsel-unknown-linux-musl` | `mipsel-3.4` | LE / soft (`mips32r2`, `o32`) | `vendored-tls` (OpenSSL + `webpki-root-certs`) | `5,609,736 B` / `5.35 MiB` | `2.33 MiB` | `2.32 MiB` | **PASS** (static, 0 `NEEDED`, `FP ABI: Soft float`, `qemu-mipsel-static -cpu 24Kc` + live TLS bind) | **NOT TESTED** |
| **MIPS32r2 BE** | `mips-unknown-linux-musl` | `mips-3.4` | BE / soft | `tls-native` / `vendored-tls` (OpenSSL + `webpki-root-certs`) | — | — | — | **NOT BUILT / NOT TESTED** (Tier-3, см. раздел 3) | **NOT TESTED** |

> **Важно:** QEMU user-mode (`--version` и `--check-config`) проверяет старт ELF, отсутствие нелегальных инструкций и парсер конфигурации, но **не** заменяет проверку `SO_ORIGINAL_DST`, Netfilter и реального трафика на физическом Keenetic.

## 2. Проверка ABI и минимальные требования к ядру

- **Не определяйте ABI только по `uname -m`:** на некоторых роутерах 64-битное ядро (`aarch64`) работает с 32-битным userspace Entware (`armv7-3.2`), а на MIPS `uname -m` часто выводит `mips` для little-endian `mipsel`. Всегда используйте `scripts/doctor.sh`, который сопоставляет `uname -m`, `opkg print-architecture` и ELF-заголовок `/opt/bin/opkg`.
- **Float ABI (ARM):** стандартный репозиторий Entware для Keenetic `armv7-3.2` использует **soft-float** (`armv7-unknown-linux-musleabi`). Статический бинарник `musleabi` также работает на ARMv7 с FPU (в то время как `musleabihf` упадёт с `SIGILL` без VFP).
- **Минимальная версия ядра Linux:** `musl` 1.2.x + Tokio `epoll` + `getrandom`/`/dev/urandom` fallback ориентированы на Linux `>= 3.2` (Entware `armv7-3.2`, `mipsel-3.4`, `aarch64-3.10`). На ядрах `< 3.17` проверьте работу при запуске (отсутствие `getrandom` syscall обрабатывается fallback'ом `getrandom`/`ring` в `/dev/urandom`, но требует реального теста на старом ядре).
- **Компоненты Netfilter:**
  - IPv4: `nf_conntrack`, `nf_nat`, `iptable_nat`, `xt_REDIRECT` (или `ipt_REDIRECT`). `xt_multiport` и `xt_mark` желательны (при отсутствии `xt_multiport` `firewall.sh` автоматически переключается на правила по одному порту).
  - IPv6 (опционально, `IPV6_REDIRECT=1`): `ip6table_nat` + `xt_REDIRECT` для IPv6. При отсутствии IPv6-перехват пропускается с предупреждением, сам IPv6 глобально **не** отключается.

## 3. Отдельная заметка по MIPS32 (`mipsel` / `mips`, Rust Tier 3)

В стабильном `rustc 1.99.0` цели `mipsel-unknown-linux-musl` и `mips-unknown-linux-musl` относятся к **Tier 3**:
1. **`rust-std` не поставляется через `rustup target add`** — требуется `nightly` + компонент `rust-src` и сборка std (`-Z build-std=std,panic_abort`).
2. **Атомарные 64-битные операции (`AtomicU64`):** MIPS32 (как и ARMv5TE) не имеет аппаратных 64-битных атомиков. В ходе проверки сборки `armv5te-unknown-linux-musleabi` все использования `AtomicU64` в `src/` были **удалены** (заменены на `u64` под уже удерживаемым `Mutex`). Подтверждено отсутствием `Atomic(U|I)64` в `src/` и успешной сборкой `armv5te`.
3. **TLS/crypto backend:** крейт `ring` не поддерживает 32-битный MIPS. Для этого в `tg-re-proxy-rs` используется альтернативный backend `vendored-tls` (`native-tls` + статический OpenSSL 3.x + встроенные корневые сертификаты Mozilla из `webpki-root-certs` + подхват `/opt/etc/ssl/certs/ca-certificates.crt`, с ALPN `h2`). Системные пути OpenSSL отключены (`disable_built_in_roots(true)`), чтобы бинарник не падал при отсутствии `/etc/ssl/certs` на роутере.
4. **MIPS32r1 не поддерживается** — минимальная ISA для сборки `MIPS32r2` soft-float (`24Kc`, `MT7621A` и новее).
5. **Воспроизводимая сборка (без Docker):**
   `scripts/build-release.sh mipsel` (используется и в `.github/workflows/release.yml`) собирает статический `mipsel-unknown-linux-musl` с закреплённым `nightly-2026-09-28` (`rust-src`), soft-float тулчейном `cross-tools/musl-cross` `20261001` (`mipsel-unknown-linux-muslsf-gcc`, проверка SHA-256; также поддерживается `mipsel-linux-muslsf-gcc`), автоматической проверкой `FP ABI: Soft float`, отсутствия `PT_INTERP`/`NEEDED` и запуском под `qemu-mipsel-static -cpu 24Kc` (включая старт listener и инициализацию встроенного CA-хранилища).
   - **`mipsel` (`mipsel-3.4`, например Keenetic Hero 4G KN-2310 / Hero 4G+ KN-2311 и другие MT7621):** собран и проверен под QEMU (`NOT TESTED` на физическом роутере).
   - **`mips` (big-endian, `mips-3.4`):** пока **`NOT BUILT / NOT TESTED`**; поддерживается в `scripts/build-release.sh mips` при наличии `mips-linux-muslsf-gcc` и `qemu-mips-static`.

## 4. Реалистичный бюджет RAM по объёму памяти роутера

Замер на `x86_64` Linux (статический `musl` бинарник): idle RSS `1.69 MiB` (`1.50 MiB` в `minsize`), peak RSS под 8 параллельными клиентами (64 MiB duplex WS) `2.63 MiB`, возврат к `1.98 MiB` после спада нагрузки.

| RAM роутера | `POOL_SIZE` | `BUF_KB` | `MAX_CONNECTIONS` | `H2_MAX_CHANNEL_KB` / `LANE_KB` | Ориентировочный профиль |
|---|---:|---:|---:|---:|---|
| 64–128 MiB | `0` (on-demand) | `16`–`32` | `16`–`24` | `1024` / `4096` | Экономный (при активном NFQWS2) |
| 256 MiB | `2` | `64` | `64` | `2048` / `8192` | Значения из `config.env.example` |
| 512+ MiB | `4` | `128`–`256` | `128` | `4096` / `16384` | Высокий параллелизм |

*(Цифры RSS на `x86_64` нельзя механически переносить на ARM/MIPS без реального замера на устройстве; при использовании OpenSSL/H2 под нагрузкой потребление выше idle-значения.)*
