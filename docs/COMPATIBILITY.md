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
| **MIPS32r2 LE** | `mipsel-unknown-linux-musl` | `mipsel-3.4` | LE / soft | `tls-native` / `vendored-tls` (OpenSSL) | — | — | — | **NOT BUILT / NOT TESTED** (Tier-3, см. раздел 3) | **NOT TESTED** |
| **MIPS32r2 BE** | `mips-unknown-linux-musl` | `mips-3.4` | BE / soft | `tls-native` / `vendored-tls` (OpenSSL) | — | — | — | **NOT BUILT / NOT TESTED** (Tier-3, см. раздел 3) | **NOT TESTED** |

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
3. **TLS/crypto backend:** крейт `ring` не поддерживает 32-битный MIPS. Для этого в `tg-re-proxy-rs` реализован и проверен (`cargo check --no-default-features --features tls-native`) альтернативный backend `tls-native` / `vendored-tls` (OpenSSL через `native-tls` + `tokio-native-tls` с ALPN `h2`).
4. **MIPS32r1 не поддерживается** — минимальная ISA для musl toolchain обычно `MIPS32r2` soft-float (`24Kc` и новее).
5. **Воспроизводимая команда сборки (при наличии Docker + `cross` + `Cross.toml`):**
   ```sh
   RUSTFLAGS='-C target-feature=+crt-static -C link-self-contained=no -C link-arg=-lgcc' \
   QEMU_CPU=24Kc \
   cross +nightly build --locked --release \
     --no-default-features --features vendored-tls \
     --target mipsel-unknown-linux-musl
   ```
   На данный момент артефакты `mipsel`/`mips` **отмечены как `NOT BUILT / NOT TESTED`**. Если вывод `scripts/doctor.sh` покажет MIPS-модель Keenetic, сборку необходимо выполнить через Docker/`cross` или `mipsel-linux-muslsf-gcc` и проверить ELF + QEMU (`-cpu 24Kc`) перед установкой на роутер.

## 4. Реалистичный бюджет RAM по объёму памяти роутера

Замер на `x86_64` Linux (статический `musl` бинарник): idle RSS `1.69 MiB` (`1.50 MiB` в `minsize`), peak RSS под 8 параллельными клиентами (64 MiB duplex WS) `2.63 MiB`, возврат к `1.98 MiB` после спада нагрузки.

| RAM роутера | `POOL_SIZE` | `BUF_KB` | `MAX_CONNECTIONS` | `H2_MAX_CHANNEL_KB` / `LANE_KB` | Ориентировочный профиль |
|---|---:|---:|---:|---:|---|
| 64–128 MiB | `0` (on-demand) | `16`–`32` | `16`–`24` | `1024` / `4096` | Экономный (при активном NFQWS2) |
| 256 MiB | `2` | `64` | `64` | `2048` / `8192` | Значения из `config.env.example` |
| 512+ MiB | `4` | `128`–`256` | `128` | `4096` / `16384` | Высокий параллелизм |

*(Цифры RSS на `x86_64` нельзя механически переносить на ARM/MIPS без реального замера на устройстве; при использовании OpenSSL/H2 под нагрузкой потребление выше idle-значения.)*
