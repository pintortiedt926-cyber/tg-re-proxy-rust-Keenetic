//! Bidirectional re-encrypting & plain stream bridges and fallback routing chain.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;

use crate::balancer::DomainBalancer;
use crate::config::ProxyConfig;
use crate::net::connect_tcp_host;
use crate::protocol::crypto::CryptoCtx;
use crate::protocol::splitter::MsgSplitter;
use crate::protocol::{cf_ws_domains, Protocol, RouteTarget, HANDSHAKE_LEN, WS_PATH};
use crate::transport::cf_h2::{bridge_h2, CfH2Pool};
use crate::transport::pool::CfWorkerPool;
use crate::transport::tls::TlsContext;
use crate::transport::ws::{RawWebSocket, WsEvent};
use crate::transport::DialOptions;

const RELAY_BUF_LEN: usize = 16 * 1024;
const TCP_BACKOFF_INITIAL_SECS: u64 = 30;
const TCP_BACKOFF_MAX_SECS: u64 = 3600;

/// Exponential backoff tracker for direct TCP fallback endpoints.
#[derive(Debug, Default)]
pub struct TcpBackoff {
    inner: Mutex<BackoffState>,
}

#[derive(Debug, Default)]
struct BackoffState {
    failures: HashMap<(String, u16), u32>,
    retry_after: HashMap<(String, u16), Instant>,
    connecting: HashSet<(String, u16)>,
}

impl TcpBackoff {
    /// Creates an empty backoff table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Tries to reserve a single concurrent connect attempt for `(dst, port)`.
    #[must_use]
    pub fn begin_connect(&self, dst: &str, port: u16) -> bool {
        let key = (dst.to_owned(), port);
        let now = Instant::now();
        let mut st = self.inner.lock().expect("backoff mutex");
        if st.connecting.contains(&key) || st.retry_after.get(&key).is_some_and(|&t| now < t) {
            return false;
        }
        st.connecting.insert(key);
        true
    }

    /// Records a successful connection, resetting failure counters for `(dst, port)`.
    pub fn finish_ok(&self, dst: &str, port: u16) {
        let key = (dst.to_owned(), port);
        let mut st = self.inner.lock().expect("backoff mutex");
        st.connecting.remove(&key);
        st.failures.remove(&key);
        st.retry_after.remove(&key);
    }

    /// Records a failed connection and computes exponential backoff (`30s..=3600s`).
    pub fn finish_err(&self, dst: &str, port: u16) {
        let key = (dst.to_owned(), port);
        let mut st = self.inner.lock().expect("backoff mutex");
        st.connecting.remove(&key);
        let failures = st.failures.get(&key).copied().unwrap_or(0) + 1;
        st.failures.insert(key.clone(), failures);
        let shift = (failures - 1).min(7);
        let delay = (TCP_BACKOFF_INITIAL_SECS << shift).min(TCP_BACKOFF_MAX_SECS);
        st.retry_after
            .insert(key, Instant::now() + Duration::from_secs(delay));
    }
}

/// Ordered fallback method choices produced by [`fallback_order`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackMethod {
    /// Cloudflare proxy (H2 media multiplexer first if eligible, else CF WebSocket).
    Cf,
    /// Personal Cloudflare Worker WebSocket (`/apiws?dst=...&dc=...`).
    CfWorker,
    /// Direct TCP fallback with re-encryption to original destination / DC default IP.
    Tcp,
}

/// Computes the exact fallback order matching upstream `tg_re_proxy/bridge.py`:
/// - Media: `Cf` -> `CfWorker` -> `Tcp`
/// - Non-media: `CfWorker` -> `Cf` -> `Tcp`
#[must_use]
pub fn fallback_order(
    is_media: bool,
    has_cf: bool,
    has_worker: bool,
    has_dst: bool,
    allow_tcp: bool,
) -> Vec<FallbackMethod> {
    let mut out = Vec::with_capacity(3);
    if is_media {
        if has_cf {
            out.push(FallbackMethod::Cf);
        }
        if has_worker && has_dst {
            out.push(FallbackMethod::CfWorker);
        }
    } else {
        if has_worker && has_dst {
            out.push(FallbackMethod::CfWorker);
        }
        if has_cf {
            out.push(FallbackMethod::Cf);
        }
    }
    if allow_tcp && has_dst {
        out.push(FallbackMethod::Tcp);
    }
    out
}

/// Shared dependencies used during fallback transport selection.
pub struct FallbackDeps<'a> {
    /// Active proxy configuration.
    pub cfg: &'a ProxyConfig,
    /// Shared verified TLS connector bundle.
    pub tls: &'a TlsContext,
    /// Per-DC CF domain balancer.
    pub balancer: &'a DomainBalancer,
    /// Optional CF Worker connection pool.
    pub worker_pool: &'a Arc<CfWorkerPool>,
    /// Optional CF HTTP/2 media multiplexer pool.
    pub h2_pool: Option<&'a Arc<CfH2Pool>>,
    /// Direct TCP fallback backoff tracker.
    pub tcp_backoff: &'a TcpBackoff,
}

/// Attempts configured fallback transports in deterministic order.
/// Returns `true` when one transport handled the connection to completion.
pub async fn do_fallback<C>(
    client: C,
    relay_init: &[u8; HANDSHAKE_LEN],
    route: RouteTarget,
    proto: Protocol,
    ctx: CryptoCtx,
    orig_dst: Option<SocketAddr>,
    deps: &FallbackDeps<'_>,
) -> bool
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let fallback_dst = orig_dst
        .map(|a| (a.ip().to_string(), a.port()))
        .or_else(|| route.default_ip().map(|ip| (ip.to_string(), 443)));

    let has_cf = deps.cfg.fallback_cfproxy && !route.is_test_dc && !deps.balancer.is_empty();
    let has_worker = !deps.cfg.cfproxy_worker_domains.is_empty();
    let order = fallback_order(
        route.is_media,
        has_cf,
        has_worker,
        fallback_dst.is_some(),
        deps.cfg.tcp_fallback,
    );

    let dial = DialOptions {
        connect_timeout: deps.cfg.connect_timeout,
        buffer_size: deps.cfg.buffer_size,
        so_mark: deps.cfg.so_mark,
    };

    for method in order {
        match method {
            FallbackMethod::CfWorker => {
                let Some((ref dst_ip, _)) = fallback_dst else {
                    continue;
                };
                if let Some(mut ws) = connect_cf_worker(route, dst_ip, deps, dial).await {
                    if ws.send(relay_init).await.is_ok() {
                        bridge_ws_reencrypt(client, ws, ctx, None, deps.cfg.idle_timeout).await;
                        return true;
                    }
                    ws.close().await;
                }
            }
            FallbackMethod::Cf => {
                if route.is_media {
                    if let Some(h2_pool) = deps.h2_pool {
                        if let Ok(Some(channel)) = h2_pool.open(route.dc).await {
                            let (cr, cw) = tokio::io::split(client);
                            bridge_h2(cr, cw, channel, ctx.clt_dec, ctx.clt_enc, proto).await;
                            return true;
                        }
                    }
                }
                if let Some((mut ws, chosen)) = connect_cf_ws(route, deps, dial).await {
                    deps.balancer.update_domain_for_dc(route.dc, &chosen);
                    if ws.send(relay_init).await.is_ok() {
                        let splitter = Some(MsgSplitter::new(proto));
                        bridge_ws_reencrypt(client, ws, ctx, splitter, deps.cfg.idle_timeout).await;
                        return true;
                    }
                    ws.close().await;
                }
            }
            FallbackMethod::Tcp => {
                let Some((ref dst_ip, dst_port)) = fallback_dst else {
                    continue;
                };
                if let Some(remote) =
                    connect_tcp_fallback(dst_ip, dst_port, relay_init, deps.tcp_backoff, dial).await
                {
                    bridge_tcp_reencrypt(client, remote, ctx, deps.cfg.idle_timeout).await;
                    return true;
                }
            }
        }
    }
    false
}

async fn connect_cf_worker(
    route: RouteTarget,
    dst_ip: &str,
    deps: &FallbackDeps<'_>,
    dial: DialOptions,
) -> Option<RawWebSocket> {
    if !route.is_test_dc {
        if let Some((ws, _)) = deps.worker_pool.take_pooled(route.dc, dst_ip) {
            return Some(ws);
        }
    }
    let path = CfWorkerPool::worker_path(dst_ip, route.dc);
    for domain in deps
        .worker_pool
        .available_domains(&deps.cfg.cfproxy_worker_domains)
    {
        match RawWebSocket::connect(
            &domain,
            &domain,
            &path,
            !deps.cfg.disable_secure,
            deps.tls,
            dial,
        )
        .await
        {
            Ok(ws) => return Some(ws),
            Err(err) => deps.worker_pool.report_failure(&domain, &err),
        }
    }
    None
}

async fn connect_cf_ws(
    route: RouteTarget,
    deps: &FallbackDeps<'_>,
    dial: DialOptions,
) -> Option<(RawWebSocket, String)> {
    for base in deps.balancer.get_domains_for_dc(route.dc) {
        for host in cf_ws_domains(route.dc, route.is_media, &base) {
            if let Ok(ws) = RawWebSocket::connect(
                &host,
                &host,
                WS_PATH,
                !deps.cfg.disable_secure,
                deps.tls,
                dial,
            )
            .await
            {
                return Some((ws, base));
            }
        }
    }
    None
}

async fn connect_tcp_fallback(
    dst: &str,
    port: u16,
    relay_init: &[u8; HANDSHAKE_LEN],
    backoff: &TcpBackoff,
    dial: DialOptions,
) -> Option<tokio::net::TcpStream> {
    if !backoff.begin_connect(dst, port) {
        return None;
    }
    let res = async {
        let mut s = connect_tcp_host(
            dst,
            port,
            dial.connect_timeout,
            dial.buffer_size,
            dial.so_mark,
        )
        .await?;
        timeout(dial.connect_timeout, async {
            s.write_all(relay_init).await?;
            s.flush().await
        })
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "relay init timeout"))??;
        Ok::<_, std::io::Error>(s)
    }
    .await;
    match res {
        Ok(stream) => {
            backoff.finish_ok(dst, port);
            Some(stream)
        }
        Err(_) => {
            backoff.finish_err(dst, port);
            None
        }
    }
}

/// Relays bidirectional traffic between a local TCP client and an upgraded [`RawWebSocket`]
/// with AES-256-CTR transport re-encryption, optional [`MsgSplitter`], and idle timeout.
pub async fn bridge_ws_reencrypt<C, S>(
    client: C,
    ws: RawWebSocket<S>,
    ctx: CryptoCtx,
    mut splitter: Option<MsgSplitter>,
    idle_timeout: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut uplink, mut downlink) = ctx.into_halves();
    let (mut clt_r, mut clt_w) = tokio::io::split(client);
    let (mut ws_r, ws_w) = ws.into_split();
    let ws_w = AsyncMutex::new(ws_w);

    let tcp_to_ws = async {
        let mut buf = vec![0u8; RELAY_BUF_LEN];
        let mut reenc = Vec::with_capacity(RELAY_BUF_LEN);
        loop {
            let n = match read_with_idle(&mut clt_r, &mut buf, idle_timeout).await {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                if let Some(ref mut sp) = splitter {
                    if let Some(tail) = sp.flush() {
                        let _ = ws_w.lock().await.send_binary(&tail).await;
                    }
                }
                break;
            }
            if let Some(ref mut sp) = splitter {
                uplink.decrypt_and_reencrypt(&mut buf[..n], &mut reenc);
                let parts = sp.split(&reenc, &buf[..n]);
                if parts.is_empty() {
                    continue;
                }
                let mut w = ws_w.lock().await;
                let res = if parts.len() > 1 {
                    w.send_batch(&parts).await
                } else {
                    w.send_binary(&parts[0]).await
                };
                if res.is_err() {
                    break;
                }
            } else {
                uplink.reencrypt_in_place(&mut buf[..n]);
                if ws_w.lock().await.send_binary(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    };

    let ws_to_tcp = async {
        loop {
            let evt = if idle_timeout.is_zero() {
                ws_r.next_event().await
            } else {
                match timeout(idle_timeout, ws_r.next_event()).await {
                    Ok(res) => res,
                    Err(_) => break,
                }
            };
            match evt {
                Ok(WsEvent::Data(mut data)) => {
                    downlink.reencrypt_in_place(&mut data);
                    if clt_w.write_all(&data).await.is_err() || clt_w.flush().await.is_err() {
                        break;
                    }
                }
                Ok(WsEvent::Ping(payload)) => {
                    if ws_w.lock().await.send_pong(&payload).await.is_err() {
                        break;
                    }
                }
                Ok(WsEvent::Close(code)) => {
                    ws_w.lock().await.close(&code).await;
                    break;
                }
                Ok(WsEvent::Eof) | Err(_) => break,
            }
        }
    };

    tokio::select! {
        _ = tcp_to_ws => {}
        _ = ws_to_tcp => {}
    }

    ws_w.lock().await.close(&[]).await;
    let _ = clt_w.shutdown().await;
}

/// Relays bidirectional traffic between two TCP streams with in-place AES-256-CTR re-encryption.
pub async fn bridge_tcp_reencrypt<C, R>(
    client: C,
    remote: R,
    ctx: CryptoCtx,
    idle_timeout: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let (mut uplink, mut downlink) = ctx.into_halves();
    let (mut clt_r, mut clt_w) = tokio::io::split(client);
    let (mut rem_r, mut rem_w) = tokio::io::split(remote);

    let up = async {
        let mut buf = vec![0u8; RELAY_BUF_LEN];
        while let Ok(n) = read_with_idle(&mut clt_r, &mut buf, idle_timeout).await {
            if n == 0 {
                break;
            }
            uplink.reencrypt_in_place(&mut buf[..n]);
            if rem_w.write_all(&buf[..n]).await.is_err() || rem_w.flush().await.is_err() {
                break;
            }
        }
    };

    let down = async {
        let mut buf = vec![0u8; RELAY_BUF_LEN];
        while let Ok(n) = read_with_idle(&mut rem_r, &mut buf, idle_timeout).await {
            if n == 0 {
                break;
            }
            downlink.reencrypt_in_place(&mut buf[..n]);
            if clt_w.write_all(&buf[..n]).await.is_err() || clt_w.flush().await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = up => {}
        _ = down => {}
    }

    let _ = rem_w.shutdown().await;
    let _ = clt_w.shutdown().await;
}

/// Relays raw bytes bidirectionally between two streams without re-encryption
/// (used exclusively by the opt-in SOCKS5 relay for non-MTProto traffic).
pub async fn bridge_tcp_plain<C, R>(client: C, remote: R, idle_timeout: Duration)
where
    C: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let (mut clt_r, mut clt_w) = tokio::io::split(client);
    let (mut rem_r, mut rem_w) = tokio::io::split(remote);

    let copy_one = async |src: &mut tokio::io::ReadHalf<C>, dst: &mut tokio::io::WriteHalf<R>| {
        let mut buf = vec![0u8; RELAY_BUF_LEN];
        while let Ok(n) = read_with_idle(src, &mut buf, idle_timeout).await {
            if n == 0 || dst.write_all(&buf[..n]).await.is_err() || dst.flush().await.is_err() {
                break;
            }
        }
    };
    let copy_two = async |src: &mut tokio::io::ReadHalf<R>, dst: &mut tokio::io::WriteHalf<C>| {
        let mut buf = vec![0u8; RELAY_BUF_LEN];
        while let Ok(n) = read_with_idle(src, &mut buf, idle_timeout).await {
            if n == 0 || dst.write_all(&buf[..n]).await.is_err() || dst.flush().await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = copy_one(&mut clt_r, &mut rem_w) => {}
        _ = copy_two(&mut rem_r, &mut clt_w) => {}
    }

    let _ = rem_w.shutdown().await;
    let _ = clt_w.shutdown().await;
}

async fn read_with_idle<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    idle_timeout: Duration,
) -> std::io::Result<usize> {
    if idle_timeout.is_zero() {
        reader.read(buf).await
    } else {
        timeout(idle_timeout, reader.read(buf))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "idle timeout"))?
    }
}
