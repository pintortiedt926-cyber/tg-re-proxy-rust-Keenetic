//! Optional SOCKS5 (NO-AUTH) relay for unrecognized non-MTProto TCP streams.
//!
//! Disabled by default unless `TG_RE_PROXY_SOCKS=HOST:PORT` is explicitly set.
//! Unlike upstream Python `socks_relay.py`, this implementation:
//! - supports both IPv4 (`ATYP=1`) and IPv6 (`ATYP=4`) original destinations;
//! - enforces timeouts on every handshake read/write;
//! - closes the upstream SOCKS socket via RAII on any error path.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::bridge::bridge_tcp_plain;
use crate::config::SocksEndpoint;
use crate::net::connect_tcp_host;
use crate::transport::DialOptions;

const SOCKS_METHOD_TIMEOUT: Duration = Duration::from_secs(5);
const SOCKS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Connects to the configured SOCKS5 endpoint, issues a `CONNECT` request for
/// `dst`, forwards `first_data`, and relays traffic bidirectionally.
///
/// Returns `true` if the SOCKS5 handshake succeeded and the relay ran, or `false`
/// if the handshake failed before forwarding.
pub async fn relay_via_socks<C>(
    client: C,
    endpoint: &SocksEndpoint,
    dst: SocketAddr,
    first_data: &[u8],
    dial: DialOptions,
    idle_timeout: Duration,
) -> bool
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let connect_limit = dial.connect_timeout.min(SOCKS_METHOD_TIMEOUT);
    let Ok(mut upstream) = connect_tcp_host(
        &endpoint.host,
        endpoint.port,
        connect_limit,
        dial.buffer_size,
        dial.so_mark,
    )
    .await
    else {
        return false;
    };

    if socks5_connect_handshake(&mut upstream, dst).await.is_err() {
        let _ = upstream.shutdown().await;
        return false;
    }

    if !first_data.is_empty() {
        let send_res = timeout(SOCKS_METHOD_TIMEOUT, async {
            upstream.write_all(first_data).await?;
            upstream.flush().await
        })
        .await;
        if !matches!(send_res, Ok(Ok(()))) {
            let _ = upstream.shutdown().await;
            return false;
        }
    }

    bridge_tcp_plain(client, upstream, idle_timeout).await;
    true
}

/// Performs RFC 1928 NO-AUTH method negotiation and `CMD=CONNECT` over `stream`.
pub async fn socks5_connect_handshake<S>(stream: &mut S, dst: SocketAddr) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout(SOCKS_METHOD_TIMEOUT, async {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        stream.flush().await?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp != [0x05, 0x00] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 method negotiation failed",
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 method timeout"))??;

    let mut req = Vec::with_capacity(22);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match dst.ip() {
        IpAddr::V4(v4) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
    }
    req.extend_from_slice(&dst.port().to_be_bytes());

    timeout(SOCKS_CONNECT_TIMEOUT, async {
        stream.write_all(&req).await?;
        stream.flush().await?;
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "SOCKS5 CONNECT rejected",
            ));
        }
        match head[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                stream.read_exact(&mut rest).await?;
            }
            0x03 => {
                let len = usize::from(stream.read_u8().await?);
                let mut rest = vec![0u8; len + 2];
                stream.read_exact(&mut rest).await?;
            }
            0x04 => {
                let mut rest = [0u8; 18];
                stream.read_exact(&mut rest).await?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SOCKS5 ATYP",
                ));
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 CONNECT timeout"))?
}
