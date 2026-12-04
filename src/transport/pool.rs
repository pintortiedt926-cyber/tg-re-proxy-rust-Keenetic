//! Pre-warmed WebSocket connection pools for direct Telegram gateways and
//! user-configured Cloudflare Workers.
//!
//! Security note: unlike upstream `tg_re_proxy/pool.py`, automatic SNI fronting
//! with disabled hostname verification is intentionally omitted so every direct
//! Telegram TLS connection strictly verifies both the certificate chain and
//! expected `kws*.web.telegram.org` hostname.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::seq::SliceRandom;
use tokio::task::JoinHandle;

use crate::config::ProxyConfig;
use crate::protocol::{ws_domains, DC_DEFAULT_IPS, WS_PATH, WS_PATH_TEST};
use crate::transport::tls::{MaybeTlsStream, TlsContext};
use crate::transport::ws::{RawWebSocket, WsError};
use crate::transport::DialOptions;

/// Maximum lifetime of an idle direct Telegram WS connection in [`WsPool`].
pub const WS_POOL_MAX_AGE: Duration = Duration::from_secs(120);
/// Interval for checking and evicting stale idle WS connections.
pub const WS_POOL_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const REFILL_BACKOFF_INITIAL_SECS: u64 = 1;
const REFILL_BACKOFF_MAX_SECS: u64 = 3600;

/// Maximum lifetime of an idle CF Worker WS connection.
pub const WORKER_POOL_MAX_AGE: Duration = Duration::from_secs(100);
const WORKER_PER_DC_LIMIT: usize = 1;

type WsKey = (u16, bool, bool); // (ws_dc, is_media, is_test_dc)

struct IdleWs {
    ws: RawWebSocket<MaybeTlsStream>,
    created: Instant,
}

#[derive(Default)]
struct WsPoolInner {
    idle: HashMap<WsKey, VecDeque<IdleWs>>,
    refilling: HashMap<WsKey, u64>,
    refill_failures: HashMap<WsKey, u32>,
    refill_after: HashMap<WsKey, Instant>,
    tasks: Vec<JoinHandle<()>>,
    generation: u64,
    closed: bool,
}

/// Pool of pre-warmed direct Telegram WebSocket connections.
pub struct WsPool {
    cfg: Arc<ProxyConfig>,
    tls: TlsContext,
    inner: Mutex<WsPoolInner>,
}

impl WsPool {
    /// Creates a new empty direct WebSocket pool.
    #[must_use]
    pub fn new(cfg: Arc<ProxyConfig>, tls: TlsContext) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            tls,
            inner: Mutex::new(WsPoolInner::default()),
        })
    }

    /// Starts background warmup tasks for all configured `dc_redirects` when `pool_size > 0`.
    pub fn warmup(self: &Arc<Self>) {
        if self.cfg.pool_size == 0 {
            return;
        }
        for (&dc, &ip) in &self.cfg.dc_redirects {
            for is_media in [false, true] {
                let key = (dc, is_media, self.cfg.force_test_dc);
                self.schedule_refill(key, ip);
            }
        }
        let weak = Arc::downgrade(self);
        let handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(WS_POOL_CHECK_INTERVAL).await;
                let Some(pool) = weak.upgrade() else {
                    break;
                };
                if pool.evict_stale_and_refill() {
                    break;
                }
            }
        });
        let mut guard = self.inner.lock().expect("ws pool mutex poisoned");
        if guard.closed {
            handle.abort();
        } else {
            guard.tasks.push(handle);
        }
    }

    /// Retrieves a fresh direct Telegram WS connection for `(ws_dc, is_media, is_test_dc)`.
    ///
    /// - If `pool_size > 0` and an idle non-stale socket is available, returns it
    ///   immediately and triggers background refill.
    /// - On pool miss (or when `pool_size == 0`), connects directly on demand if
    ///   `direct_ws_on_demand` is enabled; otherwise returns `None` immediately so
    ///   the caller falls through to `do_fallback` (matching upstream pool-miss behavior).
    pub async fn get(
        self: &Arc<Self>,
        ws_dc: u16,
        is_media: bool,
        is_test_dc: bool,
    ) -> Option<RawWebSocket<MaybeTlsStream>> {
        let target_ip = *self.cfg.dc_redirects.get(&ws_dc)?;
        let key = (ws_dc, is_media, is_test_dc);
        let now = Instant::now();

        let mut stale = Vec::new();
        let mut found = None;
        if self.cfg.pool_size > 0 {
            let mut guard = self.inner.lock().expect("ws pool mutex poisoned");
            if guard.closed {
                return None;
            }
            if let Some(bucket) = guard.idle.get_mut(&key) {
                while let Some(entry) = bucket.pop_front() {
                    if now.duration_since(entry.created) >= WS_POOL_MAX_AGE || entry.ws.is_closed()
                    {
                        stale.push(entry.ws);
                    } else {
                        found = Some(entry.ws);
                        break;
                    }
                }
            }
        }
        for mut ws in stale {
            tokio::spawn(async move { ws.close().await });
        }
        if self.cfg.pool_size > 0 {
            self.schedule_refill(key, target_ip);
        }
        if found.is_some() {
            return found;
        }
        if self.cfg.direct_ws_on_demand {
            let path = if is_test_dc { WS_PATH_TEST } else { WS_PATH };
            return self.connect_one(target_ip, ws_dc, is_media, path).await;
        }
        None
    }

    /// Aborts background refill/rotation tasks and closes all idle sockets.
    pub async fn close(&self) {
        let (tasks, sockets) = {
            let mut guard = self.inner.lock().expect("ws pool mutex poisoned");
            guard.closed = true;
            guard.generation = guard.generation.wrapping_add(1);
            guard.refilling.clear();
            let tasks = std::mem::take(&mut guard.tasks);
            let mut sockets = Vec::new();
            for (_, mut q) in guard.idle.drain() {
                while let Some(entry) = q.pop_front() {
                    sockets.push(entry.ws);
                }
            }
            (tasks, sockets)
        };
        for task in tasks {
            task.abort();
        }
        for mut ws in sockets {
            ws.close().await;
        }
    }

    fn evict_stale_and_refill(self: &Arc<Self>) -> bool {
        let now = Instant::now();
        let mut stale = Vec::new();
        let mut to_refill = Vec::new();
        {
            let mut guard = self.inner.lock().expect("ws pool mutex poisoned");
            if guard.closed {
                return true;
            }
            guard.tasks.retain(|t| !t.is_finished());
            for (&key, bucket) in &mut guard.idle {
                let mut kept = VecDeque::new();
                while let Some(entry) = bucket.pop_front() {
                    if now.duration_since(entry.created) >= WS_POOL_MAX_AGE || entry.ws.is_closed()
                    {
                        stale.push(entry.ws);
                    } else {
                        kept.push_back(entry);
                    }
                }
                *bucket = kept;
                if bucket.len() < self.cfg.pool_size {
                    if let Some(&ip) = self.cfg.dc_redirects.get(&key.0) {
                        to_refill.push((key, ip));
                    }
                }
            }
        }
        for mut ws in stale {
            tokio::spawn(async move { ws.close().await });
        }
        for (key, ip) in to_refill {
            self.schedule_refill(key, ip);
        }
        false
    }

    fn schedule_refill(self: &Arc<Self>, key: WsKey, target_ip: Ipv4Addr) {
        if self.cfg.pool_size == 0 {
            return;
        }
        let now = Instant::now();
        let gen = {
            let mut guard = self.inner.lock().expect("ws pool mutex poisoned");
            if guard.closed || guard.refilling.contains_key(&key) {
                return;
            }
            if guard.refill_after.get(&key).is_some_and(|&t| now < t) {
                return;
            }
            let cur_len = guard.idle.get(&key).map_or(0, VecDeque::len);
            if cur_len >= self.cfg.pool_size {
                return;
            }
            guard.generation = guard.generation.wrapping_add(1);
            let g = guard.generation;
            guard.refilling.insert(key, g);
            g
        };

        let pool = Arc::clone(self);
        let handle = tokio::spawn(async move {
            pool.run_refill(key, target_ip, gen).await;
        });
        let mut guard = self.inner.lock().expect("ws pool mutex poisoned");
        if guard.closed {
            handle.abort();
        } else {
            guard.tasks.push(handle);
        }
    }

    async fn run_refill(&self, key: WsKey, target_ip: Ipv4Addr, gen: u64) {
        let needed = {
            let guard = self.inner.lock().expect("ws pool mutex poisoned");
            if guard.closed {
                return;
            }
            self.cfg
                .pool_size
                .saturating_sub(guard.idle.get(&key).map_or(0, VecDeque::len))
        };
        let path = if key.2 { WS_PATH_TEST } else { WS_PATH };
        let mut connected = 0usize;
        for _ in 0..needed {
            if let Some(mut ws) = self.connect_one(target_ip, key.0, key.1, path).await {
                let accepted = {
                    let mut guard = self.inner.lock().expect("ws pool mutex poisoned");
                    if !guard.closed && guard.refilling.get(&key) == Some(&gen) {
                        guard.idle.entry(key).or_default().push_back(IdleWs {
                            ws,
                            created: Instant::now(),
                        });
                        connected += 1;
                        continue;
                    }
                    false
                };
                if !accepted {
                    ws.close().await;
                    return;
                }
            }
        }

        let mut guard = self.inner.lock().expect("ws pool mutex poisoned");
        if connected > 0 {
            guard.refill_failures.remove(&key);
            guard.refill_after.remove(&key);
        } else if !guard.closed {
            let failures = guard.refill_failures.get(&key).copied().unwrap_or(0) + 1;
            guard.refill_failures.insert(key, failures);
            let shift = (failures - 1).min(12);
            let delay = (REFILL_BACKOFF_INITIAL_SECS << shift).min(REFILL_BACKOFF_MAX_SECS);
            guard
                .refill_after
                .insert(key, Instant::now() + Duration::from_secs(delay));
        }
        if guard.refilling.get(&key) == Some(&gen) {
            guard.refilling.remove(&key);
        }
    }

    async fn connect_one(
        &self,
        target_ip: Ipv4Addr,
        ws_dc: u16,
        is_media: bool,
        path: &str,
    ) -> Option<RawWebSocket<MaybeTlsStream>> {
        let target = target_ip.to_string();
        let dial = DialOptions {
            connect_timeout: self.cfg.connect_timeout.min(Duration::from_secs(8)),
            buffer_size: self.cfg.buffer_size,
            so_mark: self.cfg.so_mark,
        };
        for domain in ws_domains(ws_dc, is_media) {
            if let Ok(ws) =
                RawWebSocket::connect(&target, &domain, path, true, &self.tls, dial).await
            {
                return Some(ws);
            }
        }
        None
    }
}

type WorkerKey = (u16, String); // (dc, fallback_dst)

struct IdleWorker {
    ws: RawWebSocket<MaybeTlsStream>,
    created: Instant,
    domain: String,
}

#[derive(Default)]
struct WorkerPoolInner {
    idle: HashMap<WorkerKey, VecDeque<IdleWorker>>,
    refilling: HashSet<WorkerKey>,
    exhausted_until: HashMap<String, u64>,
    tasks: Vec<JoinHandle<()>>,
    closed: bool,
}

/// Pool of personal Cloudflare Worker WebSocket connections keyed strictly by `(dc, dst)`.
pub struct CfWorkerPool {
    cfg: Arc<ProxyConfig>,
    tls: TlsContext,
    inner: Mutex<WorkerPoolInner>,
}

impl CfWorkerPool {
    /// Creates a new empty CF Worker pool.
    #[must_use]
    pub fn new(cfg: Arc<ProxyConfig>, tls: TlsContext) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            tls,
            inner: Mutex::new(WorkerPoolInner::default()),
        })
    }

    /// Pre-warms worker sockets for production DCs absent from `dc_redirects`.
    pub fn warmup(self: &Arc<Self>) {
        if self.cfg.pool_size == 0 || self.cfg.cfproxy_worker_domains.is_empty() {
            return;
        }
        for &(dc, ip) in DC_DEFAULT_IPS {
            if !self.cfg.dc_redirects.contains_key(&dc) {
                self.schedule_refill(dc, ip.to_string());
            }
        }
    }

    /// Returns a pooled worker socket matching exact `(dc, fallback_dst)`, if available.
    pub fn take_pooled(
        self: &Arc<Self>,
        dc: u16,
        fallback_dst: &str,
    ) -> Option<(RawWebSocket<MaybeTlsStream>, String)> {
        let key = (dc, fallback_dst.to_owned());
        let now = Instant::now();
        let mut stale = Vec::new();
        let mut hit = None;
        {
            let mut guard = self.inner.lock().expect("worker pool mutex poisoned");
            if guard.closed {
                return None;
            }
            if let Some(bucket) = guard.idle.get_mut(&key) {
                while let Some(entry) = bucket.pop_front() {
                    if now.duration_since(entry.created) > WORKER_POOL_MAX_AGE
                        || entry.ws.is_closed()
                    {
                        stale.push(entry.ws);
                    } else {
                        hit = Some((entry.ws, entry.domain));
                        break;
                    }
                }
            }
        }
        for mut ws in stale {
            tokio::spawn(async move { ws.close().await });
        }
        if hit.is_some() {
            self.schedule_refill(dc, fallback_dst.to_owned());
        }
        hit
    }

    /// Returns deduplicated, shuffled worker domains not currently under HTTP 429 cooldown.
    #[must_use]
    pub fn available_domains(&self, worker_domains: &[String]) -> Vec<String> {
        let now_epoch = unix_now_secs();
        let mut guard = self.inner.lock().expect("worker pool mutex poisoned");
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for d in worker_domains {
            if !seen.insert(d.clone()) {
                continue;
            }
            if let Some(&until) = guard.exhausted_until.get(d) {
                if until > now_epoch {
                    continue;
                }
                guard.exhausted_until.remove(d);
            }
            out.push(d.clone());
        }
        drop(guard);
        out.shuffle(&mut rand::thread_rng());
        out
    }

    /// Marks `worker_domain` as exhausted until the next UTC midnight on HTTP 429.
    pub fn report_failure(&self, worker_domain: &str, err: &WsError) {
        if err.status_code() != Some(429) {
            return;
        }
        let now = unix_now_secs();
        let until = now + (86_400 - (now % 86_400));
        let mut guard = self.inner.lock().expect("worker pool mutex poisoned");
        if guard
            .exhausted_until
            .get(worker_domain)
            .copied()
            .unwrap_or(0)
            <= now
        {
            guard
                .exhausted_until
                .insert(worker_domain.to_owned(), until);
        }
    }

    /// Builds the `/apiws?dst=...&dc=...` worker query path with percent-encoding for IPv6 colons.
    #[must_use]
    pub fn worker_path(fallback_dst: &str, dc: u16) -> String {
        let encoded_dst = fallback_dst.replace(':', "%3A");
        format!("{WS_PATH}?dst={encoded_dst}&dc={dc}")
    }

    /// Closes all idle worker connections and aborts background refill tasks.
    pub async fn close(&self) {
        let (tasks, sockets) = {
            let mut guard = self.inner.lock().expect("worker pool mutex poisoned");
            guard.closed = true;
            guard.refilling.clear();
            let tasks = std::mem::take(&mut guard.tasks);
            let mut sockets = Vec::new();
            for (_, mut q) in guard.idle.drain() {
                while let Some(entry) = q.pop_front() {
                    sockets.push(entry.ws);
                }
            }
            (tasks, sockets)
        };
        for task in tasks {
            task.abort();
        }
        for mut ws in sockets {
            ws.close().await;
        }
    }

    fn schedule_refill(self: &Arc<Self>, dc: u16, fallback_dst: String) {
        if self.cfg.pool_size == 0 || self.cfg.cfproxy_worker_domains.is_empty() {
            return;
        }
        let key = (dc, fallback_dst.clone());
        {
            let mut guard = self.inner.lock().expect("worker pool mutex poisoned");
            if guard.closed || !guard.refilling.insert(key.clone()) {
                return;
            }
        }
        let pool = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let target = pool.cfg.pool_size.min(WORKER_PER_DC_LIMIT);
            let needed = {
                let guard = pool.inner.lock().expect("worker pool mutex poisoned");
                target.saturating_sub(guard.idle.get(&key).map_or(0, VecDeque::len))
            };
            let path = Self::worker_path(&fallback_dst, dc);
            let dial = DialOptions {
                connect_timeout: pool.cfg.connect_timeout.min(Duration::from_secs(8)),
                buffer_size: pool.cfg.buffer_size,
                so_mark: pool.cfg.so_mark,
            };
            for _ in 0..needed {
                let domains = pool.available_domains(&pool.cfg.cfproxy_worker_domains);
                for domain in domains {
                    match RawWebSocket::connect(
                        &domain,
                        &domain,
                        &path,
                        !pool.cfg.disable_secure,
                        &pool.tls,
                        dial,
                    )
                    .await
                    {
                        Ok(mut ws) => {
                            let stored = {
                                let mut guard =
                                    pool.inner.lock().expect("worker pool mutex poisoned");
                                if guard.closed {
                                    false
                                } else {
                                    guard.idle.entry(key.clone()).or_default().push_back(
                                        IdleWorker {
                                            ws,
                                            created: Instant::now(),
                                            domain,
                                        },
                                    );
                                    break;
                                }
                            };
                            if !stored {
                                ws.close().await;
                                break;
                            }
                        }
                        Err(err) => pool.report_failure(&domain, &err),
                    }
                }
            }
            let mut guard = pool.inner.lock().expect("worker pool mutex poisoned");
            guard.refilling.remove(&key);
        });
        let mut guard = self.inner.lock().expect("worker pool mutex poisoned");
        if guard.closed {
            handle.abort();
        } else {
            guard.tasks.push(handle);
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
