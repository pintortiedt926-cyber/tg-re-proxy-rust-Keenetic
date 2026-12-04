# Third-Party Notices and Attribution

`tg-re-proxy-rs` is a Rust port of `TuRaKeT/tg-re-proxy` adapted for
KeeneticOS + Entware. All upstream repositories referenced during porting
are licensed under the MIT License:

1. **TuRaKeT/tg-re-proxy** (behavioral reference)
   - Repository: https://github.com/TuRaKeT/tg-re-proxy
   - Pinned commit: `e3ec333006d64be9bb0d018479b1f44439fcc6ac`
   - License: MIT (`Copyright (c) 2026 Flowseal`)

2. **Flowseal/tg-ws-proxy** (original Python project)
   - Repository: https://github.com/Flowseal/tg-ws-proxy
   - Pinned commit: `3fc8b9ee984fc36f52d59b2323735dc8d681864d`
   - License: MIT (`Copyright (c) 2026 Flowseal`)

3. **Omn1z/tg-ws-keenetic** (referenced for Rust crate selection and MIPS/Entware build patterns)
   - Repository: https://github.com/Omn1z/tg-ws-keenetic
   - Pinned commit: `207c7eccab258d8f2b9317b50fe0379da530de70`
   - License: MIT (`Copyright (c) 2026 tgwsproxy for Keenetic Entware contributors`; originally based on Flowseal/tg-ws-proxy)

4. **nfqws/nfqws2-keenetic** (referenced for KeeneticOS `/opt/etc/ndm/netfilter.d/` hook conventions and packet-mark coexistence)
   - Repository: https://github.com/nfqws/nfqws2-keenetic
   - Pinned commit: `fb0f1a65a930d4d5e4873e2b2203826fa97d5e32`
   - License: MIT (`Copyright (c) 2026 nfqws`)

Rust crate dependencies and their exact locked versions are recorded in `Cargo.lock`.
Static `mipsel` binaries built with `--no-default-features --features vendored-tls`
additionally bundle:
- **OpenSSL** (via `openssl-src`, Apache-2.0 License)
- **Mozilla Root Certificates** (via `webpki-root-certs`, CDLA-Permissive-2.0 License)
- **musl libc** (MIT License) and **GCC target runtime (`libgcc` / `libgcc_eh`)**
  (GPL-3.0-or-later WITH GCC-exception-3.1)

When distributing release binaries, include this notice alongside `LICENSE` and
dependency license texts extracted from `cargo metadata --locked`.
