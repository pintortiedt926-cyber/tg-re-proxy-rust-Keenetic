//! Transparent TCP listener lifecycle, connection admission control, and graceful shutdown.
//!
//! Privacy invariant: this module never calls `peer_addr()` and never emits client
//! addresses, payloads, keys, secrets, URLs, or session histories.

use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::balancer::DomainBalancer;
use crate::bridge::{bridge_ws_reencrypt, do_fallback, FallbackDeps, TcpBackoff};
use crate::config::ProxyConfig;
use crate::net::{bind_listener, configure_accepted_socket, get_original_dst, OriginalDst};
use crate::protocol::crypto::{build_crypto_ctx, generate_relay_init, try_handshake};
use crate::protocol::splitter::MsgSplitter;
use crate::protocol::{resolve_dc, HANDSHAKE_LEN};
use crate::transport::cf_h2::{CfH2Pool, H2Limits};
use crate::transport::pool::{CfWorkerPool, WsPool};
use crate::transport::socks::relay_via_socks;
use crate::transport::tls::TlsContext;
use crate::transport::DialOptions;

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Shared runtime state held across accepted client tasks.
pub struct RuntimeState {
    /// Immutable validated proxy configuration.
    pub cfg: Arc<ProxyConfig>,
    /// Verified TLS connector bundle.
    pub tls: TlsContext,
    /// Per-DC CF proxy domain balancer.
    pub balancer: Arc<DomainBalancer>,
    /// Direct Telegram WebSocket connection pool.
    pub ws_pool: Arc<WsPool>,
    /// Personal Cloudflare Worker WebSocket pool.
    pub worker_pool: Arc<CfWorkerPool>,
    /// Optional Cloudflare HTTP/2 media multiplexer pool.
    pub h2_pool: Option<Arc<CfH2Pool>>,
    /// Direct TCP fallback backoff table.
    pub tcp_backoff: TcpBackoff,
    /// Bounded connection admission semaphore.
    pub conn_limit: Arc<Semaphore>,
}

impl RuntimeState {
    /// Initializes pools, TLS context, and balancer from `cfg`.
    pub fn build(cfg: Arc<ProxyConfig>) -> io::Result<Arc<Self>> {
        let tls = TlsContext::new(cfg.ca_file.as_deref())?;
        let balancer = Arc::new(DomainBalancer::with_domains(cfg.effective_cf_domains()));
        let ws_pool = WsPool::new(Arc::clone(&cfg), tls.clone());
        let worker_pool = CfWorkerPool::new(Arc::clone(&cfg), tls.clone());
        let h2_pool = if cfg.h2_enabled() {
            let dial = DialOptions {
                connect_timeout: cfg.connect_timeout,
                buffer_size: cfg.buffer_size,
                so_mark: cfg.so_mark,
            };
            let limits = H2Limits {
                max_channel_bytes: cfg.h2_max_channel_bytes,
                max_lane_bytes: cfg.h2_max_lane_bytes,
                max_lane_reply_bytes: cfg.h2_max_lane_reply_bytes,
                ..H2Limits::default()
            };
            Some(CfH2Pool::new(
                Arc::clone(&balancer),
                tls.clone(),
                dial,
                limits,
            ))
        } else {
            None
        };
        let conn_limit = Arc::new(Semaphore::new(cfg.max_connections));
        Ok(Arc::new(Self {
            cfg,
            tls,
            balancer,
            ws_pool,
            worker_pool,
            h2_pool,
            tcp_backoff: TcpBackoff::new(),
            conn_limit,
        }))
    }

    /// Gracefully closes all upstream pools.
    pub async fn close(&self) {
        self.ws_pool.close().await;
        self.worker_pool.close().await;
        if let Some(ref h2) = self.h2_pool {
            h2.close().await;
        }
    }
}

struct ReadyFileGuard {
    path: Option<PathBuf>,
}

impl ReadyFileGuard {
    fn create(path: Option<PathBuf>) -> io::Result<Self> {
        if let Some(ref p) = path {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let tmp = p.with_extension("tmp");
            fs::write(&tmp, b"ready\n")?;
            fs::rename(&tmp, p)?;
        }
        Ok(Self { path })
    }
}

impl Drop for ReadyFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Bound transparent TCP server ready to accept redirected client streams.
pub struct BoundServer {
    listeners: Vec<TcpListener>,
    state: Arc<RuntimeState>,
    local_addrs: Vec<SocketAddr>,
}

impl BoundServer {
    /// Binds primary (and optional IPv6) listeners without starting the accept loop yet.
    pub fn bind(cfg: Arc<ProxyConfig>) -> io::Result<Self> {
        let state = RuntimeState::build(Arc::clone(&cfg))?;
        let mut listeners = Vec::with_capacity(2);
        let mut local_addrs = Vec::with_capacity(2);

        let primary_addr = SocketAddr::new(cfg.host, cfg.port);
        let v6_only = primary_addr.is_ipv6() && cfg.host_v6.is_some();
        let primary = bind_listener(primary_addr, v6_only)?;
        local_addrs.push(primary.local_addr()?);
        listeners.push(primary);

        if let Some(v6) = cfg.host_v6 {
            let secondary_addr = SocketAddr::new(IpAddr::V6(v6), cfg.port);
            if secondary_addr != primary_addr {
                let sec = bind_listener(secondary_addr, true)?;
                local_addrs.push(sec.local_addr()?);
                listeners.push(sec);
            }
        }

        Ok(Self {
            listeners,
            state,
            local_addrs,
        })
    }

    /// Returns bound local socket addresses (useful for ephemeral port `0` tests).
    #[must_use]
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Runs pool warmup, writes the optional readiness file, and accepts connections
    /// until `shutdown_rx` yields `true` or is closed.
    pub async fn serve(self, mut shutdown_rx: watch::Receiver<bool>) -> io::Result<()> {
        let _ready = ReadyFileGuard::create(self.state.cfg.ready_file.clone())?;
        self.state.ws_pool.warmup();
        self.state.worker_pool.warmup();

        let (tx, mut rx) = tokio::sync::mpsc::channel::<TcpStream>(128);
        let mut accept_tasks = JoinSet::new();
        for listener in self.listeners {
            let tx_clone = tx.clone();
            let mut stop = shutdown_rx.clone();
            accept_tasks.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        changed = stop.changed() => {
                            if changed.is_err() || *stop.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((stream, _peer_unused)) => {
                                    if tx_clone.try_send(stream).is_err() {
                                        drop(tx_clone.clone());
                                    }
                                }
                                Err(_) => {
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            }
                        }
                    }
                }
            });
        }
        drop(tx);

        let mut client_tasks = JoinSet::new();
        loop {
            while client_tasks.try_join_next().is_some() {}
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_stream = rx.recv() => {
                    let Some(stream) = maybe_stream else {
                        break;
                    };
                    let Ok(permit) = Arc::clone(&self.state.conn_limit).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = Arc::clone(&self.state);
                    client_tasks.spawn(async move {
                        let _permit = permit;
                        handle_client(stream, st).await;
                    });
                }
            }
        }

        accept_tasks.abort_all();
        while accept_tasks.join_next().await.is_some() {}

        let _ = timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
            while client_tasks.join_next().await.is_some() {}
        })
        .await;
        client_tasks.abort_all();
        while client_tasks.join_next().await.is_some() {}

        self.state.close().await;
        Ok(())
    }
}

/// Handles a single accepted TCP connection end-to-end without recording any client identity.
pub async fn handle_client(mut stream: TcpStream, state: Arc<RuntimeState>) {
    configure_accepted_socket(&stream, state.cfg.buffer_size);

    let mut handshake = [0u8; HANDSHAKE_LEN];
    let read_res = timeout(
        state.cfg.handshake_timeout,
        stream.read_exact(&mut handshake),
    )
    .await;
    if !matches!(read_res, Ok(Ok(_))) {
        let _ = stream.shutdown().await;
        return;
    }

    let orig = get_original_dst(&stream);
    match orig {
        OriginalDst::SelfLoop(_) => {
            let _ = stream.shutdown().await;
            return;
        }
        OriginalDst::Unavailable if state.cfg.require_original_dst => {
            let _ = stream.shutdown().await;
            return;
        }
        _ => {}
    }
    let orig_dst = orig.addr();

    let Some(parsed) = try_handshake(&handshake) else {
        if let (Some(dst), Some(socks)) = (orig_dst, state.cfg.socks_relay.as_ref()) {
            let dial = DialOptions {
                connect_timeout: state.cfg.connect_timeout,
                buffer_size: state.cfg.buffer_size,
                so_mark: state.cfg.so_mark,
            };
            let _ =
                relay_via_socks(stream, socks, dst, &handshake, dial, state.cfg.idle_timeout).await;
            return;
        }
        let _ = stream.shutdown().await;
        return;
    };

    let Some(route) = resolve_dc(parsed.raw_dc_idx, state.cfg.force_test_dc) else {
        let _ = stream.shutdown().await;
        return;
    };

    let relay_init = generate_relay_init(parsed.protocol, route.relay_dc_idx());
    let ctx = build_crypto_ctx(&parsed.prekey_iv, &relay_init);

    // DC203 uses DC2's WebSocket hostname while preserving dc_idx=±203 in relay_init.
    if let Some(mut ws) = state
        .ws_pool
        .get(route.ws_dc(), route.is_media, route.is_test_dc)
        .await
    {
        if ws.send(&relay_init).await.is_ok() {
            let splitter = Some(MsgSplitter::new(parsed.protocol));
            bridge_ws_reencrypt(stream, ws, ctx, splitter, state.cfg.idle_timeout).await;
            return;
        }
        ws.close().await;
    }

    let deps = FallbackDeps {
        cfg: &state.cfg,
        tls: &state.tls,
        balancer: &state.balancer,
        worker_pool: &state.worker_pool,
        h2_pool: state.h2_pool.as_ref(),
        tcp_backoff: &state.tcp_backoff,
    };
    let _ = do_fallback(
        stream,
        &relay_init,
        route,
        parsed.protocol,
        ctx,
        orig_dst,
        &deps,
    )
    .await;
}
