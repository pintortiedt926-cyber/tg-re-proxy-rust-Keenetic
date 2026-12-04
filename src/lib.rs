//! `tg-re-proxy-rs` — transparent secretless MTProto-to-WebSocket/HTTP2 proxy
//! written in 100% Safe Rust for Linux gateways and KeeneticOS + Entware.
//!
//! # Security & Privacy Guarantees
//! - Compiled with `#![forbid(unsafe_code)]`.
//! - Never inspects or decrypts Telegram message payloads; only removes and
//!   re-applies transport-layer Obfuscated2 AES-256-CTR obfuscation.
//! - Never logs client IP addresses, peer names, keys, secrets, URLs, or payloads.
//! - Enforces strict TLS certificate and hostname verification by default.
//! - Third-party Cloudflare proxy domains and non-MTProto SOCKS5 relays are
//!   disabled by default and require explicit opt-in configuration.

#![forbid(unsafe_code)]
#![deny(clippy::all)]

pub mod balancer;
pub mod bridge;
pub mod config;
pub mod net;
pub mod protocol;
pub mod server;
pub mod transport;

/// Application version synchronized with `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Behavioral reference upstream version (`TuRaKeT/tg-re-proxy`).
pub const UPSTREAM_REF_VERSION: &str = "3.1.0";
