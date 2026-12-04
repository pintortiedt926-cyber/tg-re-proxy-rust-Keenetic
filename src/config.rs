//! Safe configuration parsing and validation for `tg-re-proxy-rs`.
//!
//! Supports both `TG_RE_PROXY_*` environment variables and optional `KEY=VALUE`
//! files (e.g. `/opt/etc/tg-re-proxy-rs/config.env`). Unlike upstream Python,
//! third-party built-in CF proxy domains are **disabled by default** and require
//! explicit opt-in via `TG_RE_PROXY_ALLOW_BUILTIN_CF=1` or user-supplied domains.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Upstream public CF fallback domain list inherited from `tg-ws-proxy` / `tg-re-proxy`.
/// Never contacted unless `allow_builtin_cf = true` (`TG_RE_PROXY_ALLOW_BUILTIN_CF=1`).
pub const CFPROXY_DEFAULT_DOMAINS: &[&str] = &[
    "pclead.co.uk",
    "offshor.co.uk",
    "cakeisalie.co.uk",
    "noskomnadzor.co.uk",
    "lovetrue.co.uk",
    "sorokdva.co.uk",
    "pyatdesyatdva.co.uk",
    "kartoshka.co.uk",
    "sorokodin.co.uk",
    "pyatdesyatodin.co.uk",
    "notelega.co.uk",
    "ebally.co.uk",
    "nebally.co.uk",
    "havegreatday.co.uk",
    "pomogite.co.uk",
    "fixtelega.co.uk",
    "sadnews.co.uk",
    "onedaychamp.co.uk",
    "stopblocking.co.uk",
    "nothingthere.co.uk",
];

/// Default public Telegram WS gateway mapping (`DC 2` and `DC 4`).
pub const DEFAULT_DC_IPS: &str = "2:149.154.167.220 4:149.154.167.220";

/// Configuration validation/parsing error (sanitized: omits secrets/user data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Optional SOCKS5 relay destination (`HOST:PORT`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocksEndpoint {
    /// Hostname or IP literal (without IPv6 brackets).
    pub host: String,
    /// TCP port (`1..=65535`).
    pub port: u16,
}

/// Immutable runtime configuration for `tg-re-proxy-rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Primary listen IP address (default `0.0.0.0`).
    pub host: IpAddr,
    /// Optional secondary IPv6 listen address (disabled when `None`).
    pub host_v6: Option<Ipv6Addr>,
    /// Transparent TCP listen port (default `1444`).
    pub port: u16,
    /// Require kernel `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` (reject direct connects).
    pub require_original_dst: bool,
    /// Public Telegram direct WebSocket gateway IPv4 per DC.
    pub dc_redirects: BTreeMap<u16, Ipv4Addr>,
    /// Socket `SO_RCVBUF` / `SO_SNDBUF` size in bytes (default `256 KiB`, clamped `>= 4 KiB`).
    pub buffer_size: usize,
    /// Pre-warmed direct WS connections per `(dc, is_media)` bucket (`0` disables pre-warming).
    pub pool_size: usize,
    /// Dial direct Telegram WS on demand when the pool has no idle connection.
    pub direct_ws_on_demand: bool,
    /// Maximum simultaneous accepted client connections.
    pub max_connections: usize,
    /// Timeout waiting for the initial 64-byte Obfuscated2 handshake.
    pub handshake_timeout: Duration,
    /// Timeout establishing upstream TCP/TLS/WS connections.
    pub connect_timeout: Duration,
    /// Idle timeout in active WS/TCP relay bridges (`Duration::ZERO` disables).
    pub idle_timeout: Duration,
    /// Optional Linux `SO_MARK` set on all outbound proxy sockets prior to `connect()`.
    pub so_mark: Option<u32>,
    /// Allow Cloudflare proxy fallbacks when domains are configured (`!TG_RE_PROXY_NO_CFPROXY`).
    pub fallback_cfproxy: bool,
    /// Explicit opt-in to enable [`CFPROXY_DEFAULT_DOMAINS`] when no user domains are set.
    pub allow_builtin_cf: bool,
    /// User-supplied Cloudflare proxy base domains.
    pub cfproxy_user_domains: Vec<String>,
    /// User-supplied personal Cloudflare Worker domains.
    pub cfproxy_worker_domains: Vec<String>,
    /// Allow HTTP/2 media multiplexer over CF proxy domains.
    pub cfproxy_h2_media: bool,
    /// Max pending upload/reply bytes per H2 channel.
    pub h2_max_channel_bytes: usize,
    /// Max pending upload bytes across an H2 lane.
    pub h2_max_lane_bytes: usize,
    /// Max buffered reply bytes across an H2 lane.
    pub h2_max_lane_reply_bytes: usize,
    /// Use plaintext HTTP port 80 for CF transport (default `false`; never affects direct Telegram WS).
    pub disable_secure: bool,
    /// Allow direct TCP fallback when WS/CF routes fail (default `true`).
    pub tcp_fallback: bool,
    /// Route all connections to Telegram test DCs (`/apiws_test`).
    pub force_test_dc: bool,
    /// Optional explicit SOCKS5 relay for non-MTProto traffic (`None` = close unrecognized streams).
    pub socks_relay: Option<SocksEndpoint>,
    /// Optional PEM CA certificate bundle path.
    pub ca_file: Option<PathBuf>,
    /// Optional readiness file created after listener socket binds successfully.
    pub ready_file: Option<PathBuf>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        let mut dc_redirects = BTreeMap::new();
        dc_redirects.insert(2, Ipv4Addr::new(149, 154, 167, 220));
        dc_redirects.insert(4, Ipv4Addr::new(149, 154, 167, 220));
        Self {
            host: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            host_v6: None,
            port: 1444,
            require_original_dst: false,
            dc_redirects,
            buffer_size: 256 * 1024,
            pool_size: 4,
            direct_ws_on_demand: true,
            max_connections: 64,
            handshake_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(300),
            so_mark: None,
            fallback_cfproxy: true,
            allow_builtin_cf: false,
            cfproxy_user_domains: Vec::new(),
            cfproxy_worker_domains: Vec::new(),
            cfproxy_h2_media: true,
            h2_max_channel_bytes: 8 * 1024 * 1024,
            h2_max_lane_bytes: 32 * 1024 * 1024,
            h2_max_lane_reply_bytes: 32 * 1024 * 1024,
            disable_secure: false,
            tcp_fallback: true,
            force_test_dc: false,
            socks_relay: None,
            ca_file: None,
            ready_file: None,
        }
    }
}

impl ProxyConfig {
    /// Returns the effective CF proxy domain list honoring explicit opt-in semantics.
    #[must_use]
    pub fn effective_cf_domains(&self) -> Vec<String> {
        if !self.fallback_cfproxy {
            return Vec::new();
        }
        if !self.cfproxy_user_domains.is_empty() {
            return self.cfproxy_user_domains.clone();
        }
        if self.allow_builtin_cf {
            return CFPROXY_DEFAULT_DOMAINS
                .iter()
                .map(|&d| d.to_owned())
                .collect();
        }
        Vec::new()
    }

    /// Returns `true` when the CF HTTP/2 media multiplexer should be active.
    #[must_use]
    pub fn h2_enabled(&self) -> bool {
        self.cfproxy_h2_media
            && self.fallback_cfproxy
            && !self.disable_secure
            && !self.force_test_dc
            && !self.effective_cf_domains().is_empty()
    }

    /// Loads configuration from process environment variables, optionally overlaying
    /// defaults from a `KEY=VALUE` file (`env` overrides `file`).
    pub fn load(config_file: Option<&Path>) -> Result<Self, ConfigError> {
        let mut vars = BTreeMap::new();
        if let Some(path) = config_file {
            let content = fs::read_to_string(path)
                .map_err(|_| ConfigError("unable to read configuration file".into()))?;
            parse_env_file(&content, &mut vars)?;
        }
        for (k, v) in std::env::vars() {
            if k.starts_with("TG_RE_PROXY_") || k == "SSL_CERT_FILE" {
                vars.insert(k, v);
            }
        }
        Self::from_map(&vars)
    }

    /// Parses configuration strictly from an explicit key-value map.
    pub fn from_map(vars: &BTreeMap<String, String>) -> Result<Self, ConfigError> {
        let mut cfg = Self::default();

        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_HOST") {
            cfg.host = raw
                .parse::<IpAddr>()
                .map_err(|_| ConfigError("invalid TG_RE_PROXY_HOST".into()))?;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_HOST_V6") {
            let trimmed = raw.trim_start_matches('[').trim_end_matches(']');
            cfg.host_v6 = Some(
                trimmed
                    .parse::<Ipv6Addr>()
                    .map_err(|_| ConfigError("invalid TG_RE_PROXY_HOST_V6".into()))?,
            );
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_PORT") {
            cfg.port = raw
                .parse::<u16>()
                .map_err(|_| ConfigError("invalid TG_RE_PROXY_PORT".into()))?;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_REQUIRE_ORIG_DST") {
            cfg.require_original_dst = parse_bool(raw, "TG_RE_PROXY_REQUIRE_ORIG_DST")?;
        }
        if let Some(raw) = vars.get("TG_RE_PROXY_DC_IPS") {
            let tokens: Vec<String> = raw
                .replace(',', " ")
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            cfg.dc_redirects = parse_dc_ip_list(&tokens)?;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_POOL_SIZE") {
            cfg.pool_size = raw
                .parse::<usize>()
                .map_err(|_| ConfigError("invalid TG_RE_PROXY_POOL_SIZE".into()))?;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_DIRECT_WS_ON_DEMAND") {
            cfg.direct_ws_on_demand = parse_bool(raw, "TG_RE_PROXY_DIRECT_WS_ON_DEMAND")?;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_BUF_KB") {
            let kb = raw
                .parse::<usize>()
                .map_err(|_| ConfigError("invalid TG_RE_PROXY_BUF_KB".into()))?;
            cfg.buffer_size = kb.clamp(4, 4096) * 1024;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_MAX_CONNECTIONS") {
            cfg.max_connections = raw
                .parse::<usize>()
                .map_err(|_| ConfigError("invalid TG_RE_PROXY_MAX_CONNECTIONS".into()))?;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_HANDSHAKE_TIMEOUT_SECS") {
            cfg.handshake_timeout =
                Duration::from_secs(parse_u64(raw, "TG_RE_PROXY_HANDSHAKE_TIMEOUT_SECS")?);
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_CONNECT_TIMEOUT_SECS") {
            cfg.connect_timeout =
                Duration::from_secs(parse_u64(raw, "TG_RE_PROXY_CONNECT_TIMEOUT_SECS")?);
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_IDLE_TIMEOUT_SECS") {
            cfg.idle_timeout =
                Duration::from_secs(parse_u64(raw, "TG_RE_PROXY_IDLE_TIMEOUT_SECS")?);
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_SO_MARK") {
            cfg.so_mark = Some(parse_u32_radix(raw, "TG_RE_PROXY_SO_MARK")?);
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_NO_CFPROXY") {
            cfg.fallback_cfproxy = !parse_bool(raw, "TG_RE_PROXY_NO_CFPROXY")?;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_ALLOW_BUILTIN_CF") {
            cfg.allow_builtin_cf = parse_bool(raw, "TG_RE_PROXY_ALLOW_BUILTIN_CF")?;
        }
        if let Some(raw) = vars.get("TG_RE_PROXY_CFPROXY_DOMAINS") {
            cfg.cfproxy_user_domains = coerce_domain_list(raw);
        }
        if let Some(raw) = vars.get("TG_RE_PROXY_CF_WORKER") {
            cfg.cfproxy_worker_domains = coerce_domain_list(raw);
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_NO_H2") {
            cfg.cfproxy_h2_media = !parse_bool(raw, "TG_RE_PROXY_NO_H2")?;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_H2_MAX_CHANNEL_KB") {
            cfg.h2_max_channel_bytes =
                parse_usize(raw, "TG_RE_PROXY_H2_MAX_CHANNEL_KB")?.max(64) * 1024;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_H2_MAX_LANE_KB") {
            cfg.h2_max_lane_bytes = parse_usize(raw, "TG_RE_PROXY_H2_MAX_LANE_KB")?.max(128) * 1024;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_H2_MAX_LANE_REPLY_KB") {
            cfg.h2_max_lane_reply_bytes =
                parse_usize(raw, "TG_RE_PROXY_H2_MAX_LANE_REPLY_KB")?.max(128) * 1024;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_NO_SECURE") {
            cfg.disable_secure = parse_bool(raw, "TG_RE_PROXY_NO_SECURE")?;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_TCP_FALLBACK") {
            cfg.tcp_fallback = parse_bool(raw, "TG_RE_PROXY_TCP_FALLBACK")?;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_FORCE_TEST_DC") {
            cfg.force_test_dc = parse_bool(raw, "TG_RE_PROXY_FORCE_TEST_DC")?;
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_SOCKS") {
            let lower = raw.to_ascii_lowercase();
            if !matches!(lower.as_str(), "0" | "off" | "disabled" | "false") {
                cfg.socks_relay = Some(parse_socks_endpoint(raw)?);
            }
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_CA_FILE") {
            cfg.ca_file = Some(PathBuf::from(raw));
        } else if let Some(raw) = non_empty(vars, "SSL_CERT_FILE") {
            cfg.ca_file = Some(PathBuf::from(raw));
        }
        if let Some(raw) = non_empty(vars, "TG_RE_PROXY_READY_FILE") {
            cfg.ready_file = Some(PathBuf::from(raw));
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates semantic constraints across all configuration fields.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.port == 0 {
            return Err(ConfigError("TG_RE_PROXY_PORT must be in 1..=65535".into()));
        }
        if self.max_connections == 0 || self.max_connections > 4096 {
            return Err(ConfigError(
                "TG_RE_PROXY_MAX_CONNECTIONS must be in 1..=4096".into(),
            ));
        }
        if self.pool_size > 64 {
            return Err(ConfigError("TG_RE_PROXY_POOL_SIZE must be <= 64".into()));
        }
        if self.handshake_timeout.is_zero() || self.connect_timeout.is_zero() {
            return Err(ConfigError(
                "handshake and connect timeouts must be >= 1s".into(),
            ));
        }
        if self.h2_max_channel_bytes > self.h2_max_lane_bytes {
            return Err(ConfigError(
                "TG_RE_PROXY_H2_MAX_CHANNEL_KB must be <= TG_RE_PROXY_H2_MAX_LANE_KB".into(),
            ));
        }
        for d in self
            .cfproxy_user_domains
            .iter()
            .chain(self.cfproxy_worker_domains.iter())
        {
            if !is_valid_domain_label(d) {
                return Err(ConfigError("invalid CF domain name".into()));
            }
        }
        if let Some(ref ca) = self.ca_file {
            if !ca.is_file() {
                return Err(ConfigError("configured CA file does not exist".into()));
            }
        }
        Ok(())
    }
}

/// Normalizes a whitespace/comma/semicolon separated list of domains while
/// preserving first-seen casing and deduplicating case-insensitively.
///
/// # Examples
/// ```
/// use tg_re_proxy_rs::config::coerce_domain_list;
/// assert_eq!(
///     coerce_domain_list("Example.ORG, test.net; example.org"),
///     vec!["Example.ORG", "test.net"]
/// );
/// ```
#[must_use]
pub fn coerce_domain_list(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for token in raw.replace([',', ';'], " ").split_whitespace() {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Parses a slice of `DC:IPV4` entries (e.g. `["2:149.154.167.220"]`).
///
/// # Examples
/// ```
/// use std::net::Ipv4Addr;
/// use tg_re_proxy_rs::config::parse_dc_ip_list;
/// let map = parse_dc_ip_list(&["2:149.154.167.220".into()]).unwrap();
/// assert_eq!(map[&2], Ipv4Addr::new(149, 154, 167, 220));
/// ```
pub fn parse_dc_ip_list(entries: &[String]) -> Result<BTreeMap<u16, Ipv4Addr>, ConfigError> {
    let mut map = BTreeMap::new();
    for entry in entries {
        let Some((dc_s, ip_s)) = entry.split_once(':') else {
            return Err(ConfigError("invalid DC:IP format, expected DC:IP".into()));
        };
        let dc: u16 = dc_s
            .parse()
            .map_err(|_| ConfigError("invalid DC number in DC:IP entry".into()))?;
        if dc == 0 {
            return Err(ConfigError("DC number must be positive".into()));
        }
        let ip: Ipv4Addr = ip_s
            .parse()
            .map_err(|_| ConfigError("invalid IPv4 address in DC:IP entry".into()))?;
        map.insert(dc, ip);
    }
    Ok(map)
}

fn parse_env_file(content: &str, out: &mut BTreeMap<String, String>) -> Result<(), ConfigError> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            return Err(ConfigError("malformed line in configuration file".into()));
        };
        let key = key
            .trim()
            .strip_prefix("export ")
            .unwrap_or(key.trim())
            .trim();
        if key.is_empty() {
            return Err(ConfigError("empty key in configuration file".into()));
        }
        let val = unquote(val.trim());
        out.insert(key.to_owned(), val.to_owned());
    }
    Ok(())
}

fn unquote(val: &str) -> &str {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        &val[1..val.len() - 1]
    } else {
        val
    }
}

fn non_empty<'a>(vars: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    vars.get(key).map(|s| s.trim()).filter(|s| !s.is_empty())
}

fn parse_bool(raw: &str, name: &str) -> Result<bool, ConfigError> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(ConfigError(format!("invalid boolean for {name}"))),
    }
}

fn parse_u64(raw: &str, name: &str) -> Result<u64, ConfigError> {
    raw.parse()
        .map_err(|_| ConfigError(format!("invalid integer for {name}")))
}

fn parse_usize(raw: &str, name: &str) -> Result<usize, ConfigError> {
    raw.parse()
        .map_err(|_| ConfigError(format!("invalid integer for {name}")))
}

fn parse_u32_radix(raw: &str, name: &str) -> Result<u32, ConfigError> {
    let res = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else {
        raw.parse::<u32>()
    };
    res.map_err(|_| ConfigError(format!("invalid mark for {name}")))
}

fn parse_socks_endpoint(raw: &str) -> Result<SocksEndpoint, ConfigError> {
    let (host, port_s) = if let Some(rest) = raw.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once(']') else {
            return Err(ConfigError("invalid bracketed TG_RE_PROXY_SOCKS".into()));
        };
        let Some(p) = tail.strip_prefix(':') else {
            return Err(ConfigError("missing port in TG_RE_PROXY_SOCKS".into()));
        };
        (h, p)
    } else {
        let Some((h, p)) = raw.rsplit_once(':') else {
            return Err(ConfigError(
                "invalid TG_RE_PROXY_SOCKS, expected HOST:PORT".into(),
            ));
        };
        (h, p)
    };
    let host = host.trim();
    if host.is_empty() {
        return Err(ConfigError("empty host in TG_RE_PROXY_SOCKS".into()));
    }
    let port: u16 = port_s
        .trim()
        .parse()
        .map_err(|_| ConfigError("invalid port in TG_RE_PROXY_SOCKS".into()))?;
    if port == 0 {
        return Err(ConfigError("SOCKS port must be non-zero".into()));
    }
    Ok(SocksEndpoint {
        host: host.to_owned(),
        port,
    })
}

fn is_valid_domain_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.contains("://")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}
