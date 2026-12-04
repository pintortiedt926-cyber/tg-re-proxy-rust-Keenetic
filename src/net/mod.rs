//! Low-level socket options and Linux transparent REDIRECT destination recovery.
//!
//! Uses `socket2`'s safe wrappers so the entire crate compiles under
//! `#![forbid(unsafe_code)]`. On Linux, queries `SO_ORIGINAL_DST` for IPv4
//! sockets and `IP6T_SO_ORIGINAL_DST` for IPv6 sockets (with fallback to
//! `SO_ORIGINAL_DST` for IPv4-mapped IPv6 addresses).

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use tokio::net::{lookup_host, TcpListener, TcpStream};
use tokio::time::timeout;

/// Result of attempting to recover the original destination address of an
/// intercepted TCP connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginalDst {
    /// Original destination successfully recovered and distinct from the listener address.
    Redirected(SocketAddr),
    /// Original destination matches the local listener address (direct connect or redirect loop).
    SelfLoop(SocketAddr),
    /// Socket was not NAT-redirected (`ENOPROTOOPT` / unsupported OS).
    Unavailable,
}

impl OriginalDst {
    /// Returns the redirected destination address when distinct from the local socket.
    #[must_use]
    pub const fn addr(self) -> Option<SocketAddr> {
        match self {
            Self::Redirected(addr) => Some(addr),
            Self::SelfLoop(_) | Self::Unavailable => None,
        }
    }
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into plain IPv4.
///
/// # Examples
/// ```
/// use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
/// use tg_re_proxy_rs::net::normalize_addr;
///
/// let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::new(149, 154, 167, 51).to_ipv6_mapped()), 443);
/// assert_eq!(normalize_addr(mapped), SocketAddr::from(([149, 154, 167, 51], 443)));
/// ```
#[must_use]
pub fn normalize_addr(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), addr.port()),
            None => addr,
        },
        IpAddr::V4(_) => addr,
    }
}

/// Classifies a recovered `orig_dst` against the accepted socket's `local_addr`.
#[must_use]
pub fn classify_original_dst(
    raw_orig: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> OriginalDst {
    let Some(orig) = raw_orig.map(normalize_addr) else {
        return OriginalDst::Unavailable;
    };
    if let Some(loc) = local.map(normalize_addr) {
        if orig == loc {
            return OriginalDst::SelfLoop(orig);
        }
    }
    OriginalDst::Redirected(orig)
}

/// Recovers the pre-REDIRECT original destination of `stream` via kernel Netfilter.
///
/// Never calls `peer_addr()` so client IP addresses are never accessed.
#[must_use]
pub fn get_original_dst(stream: &TcpStream) -> OriginalDst {
    let local = stream.local_addr().ok();
    let raw = query_original_dst_os(stream, local);
    classify_original_dst(raw, local)
}

#[cfg(target_os = "linux")]
fn query_original_dst_os(stream: &TcpStream, local: Option<SocketAddr>) -> Option<SocketAddr> {
    let sock = SockRef::from(stream);
    let is_v6 = matches!(local, Some(SocketAddr::V6(_)));
    if is_v6 {
        // Dual-stack IPv6 sockets accepting IPv4-mapped peers store the conntrack
        // entry in IPv4 NAT (`SO_ORIGINAL_DST`), while native IPv6 uses `IP6T_SO_ORIGINAL_DST`.
        if matches!(local, Some(SocketAddr::V6(v6)) if v6.ip().to_ipv4_mapped().is_some()) {
            if let Ok(addr) = sock.original_dst_v4() {
                if let Some(std_addr) = addr.as_socket() {
                    return Some(std_addr);
                }
            }
        }
        if let Ok(addr) = sock.original_dst_v6() {
            if let Some(std_addr) = addr.as_socket() {
                return Some(std_addr);
            }
        }
        sock.original_dst_v4().ok().and_then(|a| a.as_socket())
    } else {
        sock.original_dst_v4().ok().and_then(|a| a.as_socket())
    }
}

#[cfg(not(target_os = "linux"))]
fn query_original_dst_os(_stream: &TcpStream, _local: Option<SocketAddr>) -> Option<SocketAddr> {
    None
}

/// Applies `TCP_NODELAY` and socket buffer sizes (best-effort, matching upstream).
pub fn configure_accepted_socket(stream: &TcpStream, buffer_size: usize) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let _ = sock.set_recv_buffer_size(buffer_size);
    let _ = sock.set_send_buffer_size(buffer_size);
}

/// Binds a non-blocking TCP listener suitable for Tokio with `SO_REUSEADDR`,
/// optional `SO_REUSEPORT` (on Unix), and `IPV6_V6ONLY` when `v6_only` is set.
pub fn bind_listener(addr: SocketAddr, v6_only: bool) -> io::Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = socket.set_reuse_port(true);
    }
    if addr.is_ipv6() {
        socket.set_only_v6(v6_only)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(addr))?;
    socket.listen(128)?;
    let _ = socket.set_tcp_nodelay(true);
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

/// Connects an outbound TCP stream to `addr`, setting `SO_MARK` *before* `connect()`
/// so the very first SYN packet carries the loop-avoidance firewall mark on Linux.
pub async fn connect_tcp_addr(
    addr: SocketAddr,
    connect_timeout: Duration,
    buffer_size: usize,
    so_mark: Option<u32>,
) -> io::Result<TcpStream> {
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    #[cfg(target_os = "linux")]
    if let Some(mark) = so_mark {
        let sock_ref = SockRef::from(&socket);
        sock_ref.set_mark(mark)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = so_mark;

    let _ = socket.set_recv_buffer_size(buffer_size.min(u32::MAX as usize) as u32);
    let _ = socket.set_send_buffer_size(buffer_size.min(u32::MAX as usize) as u32);

    let stream = timeout(connect_timeout, socket.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Resolves `host:port` (or parses an IP literal directly) and establishes an
/// outbound TCP stream within `connect_timeout`.
pub async fn connect_tcp_host(
    host: &str,
    port: u16,
    connect_timeout: Duration,
    buffer_size: usize,
    so_mark: Option<u32>,
) -> io::Result<TcpStream> {
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        return connect_tcp_addr(
            SocketAddr::new(ip, port),
            connect_timeout,
            buffer_size,
            so_mark,
        )
        .await;
    }
    let addrs: Vec<SocketAddr> = timeout(connect_timeout, lookup_host((clean_host, port)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))??
        .collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "DNS lookup returned no addresses",
        ));
    }
    let mut last_err = io::Error::new(io::ErrorKind::NotConnected, "unable to connect");
    let per_addr = connect_timeout
        .checked_div(addrs.len().min(3) as u32)
        .unwrap_or(connect_timeout)
        .max(Duration::from_secs(2));
    for addr in addrs {
        match connect_tcp_addr(addr, per_addr.min(connect_timeout), buffer_size, so_mark).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Checks whether an IPv6 address is non-unspecified helper (used by server binding).
#[must_use]
pub const fn is_ipv6_unspecified(ip: Ipv6Addr) -> bool {
    ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn detects_self_loop_and_mapped_ipv4() {
        let local = SocketAddr::from(([127, 0, 0, 1], 1444));
        let mapped_local = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 1444);
        assert_eq!(
            classify_original_dst(Some(mapped_local), Some(local)),
            OriginalDst::SelfLoop(local)
        );
        let remote = SocketAddr::from(([149, 154, 167, 51], 443));
        assert_eq!(
            classify_original_dst(Some(remote), Some(local)),
            OriginalDst::Redirected(remote)
        );
        assert_eq!(
            classify_original_dst(None, Some(local)),
            OriginalDst::Unavailable
        );
    }
}
