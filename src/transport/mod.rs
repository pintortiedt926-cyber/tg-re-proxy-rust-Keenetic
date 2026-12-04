//! Upstream transport layer: TLS, RFC 6455 WebSocket, connection pools,
//! Cloudflare HTTP/2 media multiplexer with bounded replay, and opt-in SOCKS5 relay.

pub mod cf_h2;
pub mod cf_h2_replay;
pub mod h2_client;
pub mod pool;
pub mod socks;
pub mod tls;
pub mod ws;

use std::time::Duration;

/// Shared outbound socket options derived from [`crate::config::ProxyConfig`].
#[derive(Clone, Copy, Debug)]
pub struct DialOptions {
    /// Connect and handshake timeout.
    pub connect_timeout: Duration,
    /// Socket `SO_RCVBUF`/`SO_SNDBUF` size in bytes.
    pub buffer_size: usize,
    /// Optional Linux `SO_MARK` for firewall loop prevention.
    pub so_mark: Option<u32>,
}

/// Splits an `authority` string (`host` or `host:port` or `[::1]:port`) into
/// `(host_without_brackets, port)` using `default_port` when omitted.
#[must_use]
pub fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            if let Some(p_str) = tail.strip_prefix(':') {
                if let Ok(port) = p_str.parse::<u16>() {
                    return (h.to_owned(), port);
                }
            }
            return (h.to_owned(), default_port);
        }
    }
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p_str.parse::<u16>() {
                return (h.to_owned(), port);
            }
        }
    }
    (authority.to_owned(), default_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_port_variants() {
        assert_eq!(
            split_host_port("kws2.example.org", 443),
            ("kws2.example.org".into(), 443)
        );
        assert_eq!(
            split_host_port("127.0.0.1:8443", 443),
            ("127.0.0.1".into(), 8443)
        );
        assert_eq!(split_host_port("[::1]:9443", 443), ("::1".into(), 9443));
    }
}
