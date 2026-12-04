//! Cloudflare HTTP/2 media multiplexer (`CfH2Pool`, `HttpLane`, `HttpChannel`, `bridge_h2`).
//!
//! Preserves exact upstream `tg_re_proxy/cf_h2.py` semantics with configurable
//! router-friendly RAM bounds and RAII buffer accounting.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ctr::cipher::StreamCipher;
use http::Method;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::balancer::DomainBalancer;
use crate::protocol::native_frame::{
    decode_transport_error, encode_native_reply, read_native_packet, MAX_PACKET,
};
use crate::protocol::{dc_default_ip, Protocol, DC_SPECIAL_203};
use crate::transport::cf_h2_replay::{ReplayTiming, ReplayTracker, ReqId};
use crate::transport::h2_client::{H2ClientError, H2OriginClient, H2Timeouts};
use crate::transport::tls::TlsContext;
use crate::transport::DialOptions;

/// Maximum concurrent in-flight HTTP/2 requests per native client channel.
pub const MAX_CHANNEL_REQUESTS: usize = 8;
/// Maximum concurrent in-flight HTTP/2 requests across a shared lane.
pub const MAX_LANE_REQUESTS: usize = 64;
/// Cooldown applied to a failing CF origin before retrying.
pub const DOMAIN_COOLDOWN: Duration = Duration::from_secs(30);
/// Default end-to-end request timeout.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(65);
/// Maximum setup time for opening a lane & completing `HEAD /api` preflight.
pub const SETUP_TIMEOUT: Duration = Duration::from_secs(8);
const REPLY_QUEUE_CAP: usize = 16;

/// Memory and timing bounds for [`CfH2Pool`] / [`HttpLane`].
#[derive(Clone, Copy, Debug)]
pub struct H2Limits {
    /// Max pending upload/reply bytes per channel.
    pub max_channel_bytes: usize,
    /// Max concurrent in-flight requests per channel.
    pub max_channel_requests: usize,
    /// Max queued upload bytes per lane.
    pub max_lane_bytes: usize,
    /// Max concurrent in-flight requests per lane.
    pub max_lane_requests: usize,
    /// Max buffered reply bytes across all streams in a lane.
    pub max_lane_reply_bytes: usize,
    /// Cooldown duration on non-MTProto lane errors.
    pub domain_cooldown: Duration,
    /// Preflight/setup timeout per `open()` call.
    pub setup_timeout: Duration,
    /// Per-request H2 timeouts.
    pub timeouts: H2Timeouts,
    /// Bounded replay timings.
    pub replay: ReplayTiming,
}

impl Default for H2Limits {
    fn default() -> Self {
        Self {
            max_channel_bytes: 8 * 1024 * 1024,
            max_channel_requests: MAX_CHANNEL_REQUESTS,
            max_lane_bytes: 32 * 1024 * 1024,
            max_lane_requests: MAX_LANE_REQUESTS,
            max_lane_reply_bytes: 32 * 1024 * 1024,
            domain_cooldown: DOMAIN_COOLDOWN,
            setup_timeout: SETUP_TIMEOUT,
            timeouts: H2Timeouts::default(),
            replay: ReplayTiming::default(),
        }
    }
}

/// Errors propagated from an HTTP/2 `/api` POST or channel.
#[derive(Debug, Clone)]
pub enum CfH2Error {
    /// Terminal MTProto transport error (e.g. `-403`, `-404`, `-429`, `-444`) that
    /// MUST be forwarded to the native client without cooling down the lane.
    TransportCode(i32),
    /// Local lane or channel reply memory bound exceeded (no domain cooldown).
    ReplyBufferFull(&'static str),
    /// Upstream HTTP/2, TLS, alignment, HTML, or framing error (triggers lane cooldown).
    Upstream(String),
    /// Channel or lane was closed locally.
    Closed,
}

impl fmt::Display for CfH2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TransportCode(code) => write!(f, "MTProto transport error {code}"),
            Self::ReplyBufferFull(m) => f.write_str(m),
            Self::Upstream(m) => f.write_str(m),
            Self::Closed => f.write_str("H2 channel closed"),
        }
    }
}

impl std::error::Error for CfH2Error {}

struct LaneState {
    inflight: usize,
    queued_bytes: usize,
    reply_buffer_bytes: usize,
    failed_until: Option<Instant>,
    closed: bool,
    channels: HashMap<u64, Arc<HttpChannel>>,
}

/// Shared single-origin HTTP/2 lane multiplexed across multiple [`HttpChannel`]s.
pub struct HttpLane {
    host: String,
    limits: H2Limits,
    client: H2OriginClient,
    state: StdMutex<LaneState>,
    capacity_notify: Notify,
}

impl HttpLane {
    /// Creates a new HTTP/2 lane targeting `host` (`domain` or `127.0.0.1:port`).
    #[must_use]
    pub fn new(host: String, tls: TlsContext, dial: DialOptions, limits: H2Limits) -> Arc<Self> {
        let client = H2OriginClient::new(host.clone(), tls, dial, limits.max_lane_requests);
        Arc::new(Self {
            host,
            limits,
            client,
            state: StdMutex::new(LaneState {
                inflight: 0,
                queued_bytes: 0,
                reply_buffer_bytes: 0,
                failed_until: None,
                closed: false,
                channels: HashMap::new(),
            }),
            capacity_notify: Notify::new(),
        })
    }

    /// Returns the currently buffered response bytes across all active streams.
    #[must_use]
    pub fn reply_buffer_bytes(&self) -> usize {
        self.state.lock().expect("lane mutex").reply_buffer_bytes
    }

    /// Returns `true` if the lane is currently in cooldown.
    #[must_use]
    pub fn is_cooled_down(&self, now: Instant) -> bool {
        self.state
            .lock()
            .expect("lane mutex")
            .failed_until
            .is_some_and(|t| now < t)
    }

    /// Performs the `HEAD /api` HTTP/2 preflight check (accepts `2xx`, `405`, `501`).
    pub async fn preflight(&self) -> Result<(), CfH2Error> {
        let resp = self
            .client
            .send_request(
                Method::HEAD,
                "/api",
                None,
                self.limits.timeouts,
                || {},
                || {},
            )
            .await
            .map_err(|e| CfH2Error::Upstream(e.to_string()))?;
        let code = resp.status.as_u16();
        if (200..300).contains(&code) || matches!(code, 405 | 501) {
            Ok(())
        } else {
            Err(CfH2Error::Upstream(format!(
                "CF /api preflight HTTP {code}"
            )))
        }
    }

    /// Executes a single `POST /api` request enforcing strict response validation and
    /// RAII reply-buffer accounting.
    pub async fn post(
        self: &Arc<Self>,
        body: Bytes,
        req_id: ReqId,
        channel: Option<&Arc<HttpChannel>>,
    ) -> Result<Bytes, CfH2Error> {
        let ch_up = channel.cloned();
        let ch_rsp = channel.cloned();
        let res = self.post_inner(body, req_id, ch_up, ch_rsp, channel).await;
        if matches!(res, Err(CfH2Error::Upstream(_))) {
            let mut st = self.state.lock().expect("lane mutex");
            st.failed_until = Some(Instant::now() + self.limits.domain_cooldown);
        }
        res
    }

    async fn post_inner(
        self: &Arc<Self>,
        body: Bytes,
        req_id: ReqId,
        ch_up: Option<Arc<HttpChannel>>,
        ch_rsp: Option<Arc<HttpChannel>>,
        channel: Option<&Arc<HttpChannel>>,
    ) -> Result<Bytes, CfH2Error> {
        let mut resp = self
            .client
            .send_request(
                Method::POST,
                "/api",
                Some(body),
                self.limits.timeouts,
                move || {
                    if let Some(ch) = ch_up {
                        ch.on_upload_complete(req_id);
                    }
                },
                move || {
                    if let Some(ch) = ch_rsp {
                        ch.on_response_started(req_id);
                    }
                },
            )
            .await
            .map_err(|e| match e {
                H2ClientError::Closed => CfH2Error::Closed,
                other => CfH2Error::Upstream(other.to_string()),
            })?;

        let status = resp.status.as_u16();
        if matches!(status, 403 | 404 | 429 | 444) {
            resp.cancel();
            return Err(CfH2Error::TransportCode(-i32::from(status)));
        }
        if status != 200 {
            resp.cancel();
            return Err(CfH2Error::Upstream(format!("CF HTTP status {status}")));
        }
        if resp
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"))
        {
            resp.cancel();
            return Err(CfH2Error::Upstream("CF /api returned HTML".into()));
        }

        let declared_len = match resp.headers.get("content-length") {
            Some(val) => {
                let n = val
                    .to_str()
                    .ok()
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .ok_or_else(|| CfH2Error::Upstream("invalid Content-Length".into()))?;
                if n > MAX_PACKET {
                    resp.cancel();
                    return Err(CfH2Error::Upstream(
                        "Content-Length exceeds MAX_PACKET".into(),
                    ));
                }
                Some(n)
            }
            None => None,
        };
        let is_identity = resp
            .headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .is_none_or(|enc| enc.trim().eq_ignore_ascii_case("identity"));

        let mut buf_guard = ReplyBufGuard {
            lane: Arc::clone(self),
            held: 0,
        };
        let mut content = Vec::with_capacity(declared_len.unwrap_or(0).min(64 * 1024));
        while let Some(chunk) = resp
            .next_chunk()
            .await
            .map_err(|e| CfH2Error::Upstream(e.to_string()))?
        {
            if content.len().saturating_add(chunk.len()) > MAX_PACKET {
                return Err(CfH2Error::Upstream("H2 response exceeds MAX_PACKET".into()));
            }
            buf_guard.reserve(chunk.len())?;
            content.extend_from_slice(&chunk);
            if let Some(ch) = channel {
                ch.on_progress();
            }
        }
        if let Some(expected) = declared_len {
            if is_identity && content.len() != expected {
                return Err(CfH2Error::Upstream("incomplete H2 response body".into()));
            }
        }
        if !content.is_empty() && content.len() % 4 != 0 {
            return Err(CfH2Error::Upstream(
                "unaligned MTProto HTTP response".into(),
            ));
        }
        if let Some(code) = decode_transport_error(&content) {
            return Err(CfH2Error::TransportCode(code));
        }
        Ok(Bytes::from(content))
    }

    fn has_capacity_locked(&self, st: &LaneState, len: usize) -> bool {
        st.inflight < self.limits.max_lane_requests
            && st.queued_bytes.saturating_add(len) <= self.limits.max_lane_bytes
    }

    async fn reserve(&self, len: usize, wait: bool) -> Result<bool, CfH2Error> {
        let deadline = Instant::now() + self.limits.timeouts.pool;
        loop {
            let notified = self.capacity_notify.notified();
            {
                let mut st = self.state.lock().expect("lane mutex");
                if st.closed {
                    return Err(CfH2Error::Closed);
                }
                if self.has_capacity_locked(&st, len) {
                    st.inflight += 1;
                    st.queued_bytes += len;
                    return Ok(true);
                }
                if !wait {
                    return Ok(false);
                }
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() || timeout(rem, notified).await.is_err() {
                return Err(CfH2Error::Upstream(
                    "H2 lane capacity wait timed out".into(),
                ));
            }
        }
    }

    fn release(&self, len: usize) {
        let mut st = self.state.lock().expect("lane mutex");
        st.inflight = st.inflight.saturating_sub(1);
        st.queued_bytes = st.queued_bytes.saturating_sub(len);
        drop(st);
        self.capacity_notify.notify_waiters();
    }

    /// Returns the authority string of this lane.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Closes all attached channels and the underlying HTTP/2 connection.
    pub async fn close(&self) {
        let channels: Vec<Arc<HttpChannel>> = {
            let mut st = self.state.lock().expect("lane mutex");
            st.closed = true;
            st.channels.values().cloned().collect()
        };
        self.capacity_notify.notify_waiters();
        for ch in channels {
            ch.close().await;
        }
        self.client.close().await;
    }
}

struct ReplyBufGuard {
    lane: Arc<HttpLane>,
    held: usize,
}

impl ReplyBufGuard {
    fn reserve(&mut self, add: usize) -> Result<(), CfH2Error> {
        let mut st = self.lane.state.lock().expect("lane mutex");
        if st.reply_buffer_bytes.saturating_add(add) > self.lane.limits.max_lane_reply_bytes {
            return Err(CfH2Error::ReplyBufferFull(
                "H2 lane response buffers exceeded bound",
            ));
        }
        st.reply_buffer_bytes += add;
        self.held += add;
        Ok(())
    }
}

impl Drop for ReplyBufGuard {
    fn drop(&mut self) {
        if self.held > 0 {
            let mut st = self.lane.state.lock().expect("lane mutex");
            st.reply_buffer_bytes = st.reply_buffer_bytes.saturating_sub(self.held);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitPhase {
    None,
    Channel,
    Lane,
}

struct ChannelState {
    closed: bool,
    transport_error: Option<i32>,
    pending_bytes: usize,
    reply_bytes: usize,
    delivering: bool,
    next_req: u64,
    pending_tasks: HashMap<ReqId, (usize, JoinHandle<()>)>,
    tracker: ReplayTracker,
    wait_phase: WaitPhase,
    wait_bytes: usize,
}

/// Logical MTProto client channel multiplexed onto a shared [`HttpLane`].
pub struct HttpChannel {
    id: u64,
    lane: Arc<HttpLane>,
    state: StdMutex<ChannelState>,
    send_lock: AsyncMutex<()>,
    capacity_notify: Notify,
    recovery_wakeup: Notify,
    reply_tx: mpsc::Sender<Result<Bytes, CfH2Error>>,
    reply_rx: AsyncMutex<mpsc::Receiver<Result<Bytes, CfH2Error>>>,
    close_done: AtomicBool,
}

impl HttpChannel {
    /// Creates and registers a new logical channel on `lane`.
    #[must_use]
    pub fn new(lane: Arc<HttpLane>, id: u64) -> Arc<Self> {
        let (reply_tx, reply_rx) = mpsc::channel(REPLY_QUEUE_CAP);
        let ch = Arc::new(Self {
            id,
            lane: Arc::clone(&lane),
            state: StdMutex::new(ChannelState {
                closed: false,
                transport_error: None,
                pending_bytes: 0,
                reply_bytes: 0,
                delivering: false,
                next_req: 1,
                pending_tasks: HashMap::new(),
                tracker: ReplayTracker::new(lane.limits.replay, Instant::now()),
                wait_phase: WaitPhase::None,
                wait_bytes: 0,
            }),
            send_lock: AsyncMutex::new(()),
            capacity_notify: Notify::new(),
            recovery_wakeup: Notify::new(),
            reply_tx,
            reply_rx: AsyncMutex::new(reply_rx),
            close_done: AtomicBool::new(false),
        });
        lane.state
            .lock()
            .expect("lane mutex")
            .channels
            .insert(id, Arc::clone(&ch));
        ch
    }

    /// Returns the terminal MTProto transport error code (e.g. `-404`), if received.
    #[must_use]
    pub fn transport_error(&self) -> Option<i32> {
        self.state.lock().expect("ch mutex").transport_error
    }

    /// Returns `true` if `close()` has completed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.lock().expect("ch mutex").closed
    }

    /// Returns the number of requests currently receiving response bodies.
    #[must_use]
    pub fn receiving_count(&self) -> usize {
        self.state
            .lock()
            .expect("ch mutex")
            .tracker
            .receiving_count()
    }

    /// Enqueues a native MTProto packet (`replay = false`) or a bounded recovery replay.
    pub async fn send(self: &Arc<Self>, body: Bytes, replay: bool) -> Result<bool, CfH2Error> {
        let _lock = if replay {
            match self.send_lock.try_lock() {
                Ok(g) => g,
                Err(_) => return Ok(false),
            }
        } else {
            self.send_lock.lock().await
        };

        let len = body.len();
        let res = self.send_locked(body, len, replay).await;
        if !replay {
            let mut st = self.state.lock().expect("ch mutex");
            st.wait_phase = WaitPhase::None;
            st.wait_bytes = 0;
        }
        res
    }

    async fn send_locked(
        self: &Arc<Self>,
        body: Bytes,
        len: usize,
        replay: bool,
    ) -> Result<bool, CfH2Error> {
        let deadline = Instant::now() + self.lane.limits.timeouts.pool;
        loop {
            let notified = self.capacity_notify.notified();
            {
                let mut st = self.state.lock().expect("ch mutex");
                if st.closed {
                    return Err(CfH2Error::Closed);
                }
                let has_cap = st.pending_tasks.len() < self.lane.limits.max_channel_requests
                    && st.pending_bytes.saturating_add(len) <= self.lane.limits.max_channel_bytes;
                if has_cap {
                    if !replay {
                        st.wait_phase = WaitPhase::Lane;
                        st.wait_bytes = len;
                    }
                    break;
                }
                if replay {
                    return Ok(false);
                }
                st.wait_phase = WaitPhase::Channel;
                st.wait_bytes = len;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() || timeout(rem, notified).await.is_err() {
                return Err(CfH2Error::Upstream(
                    "H2 channel capacity wait timed out".into(),
                ));
            }
        }

        if !self.lane.reserve(len, !replay).await? {
            return Ok(false);
        }

        let now = Instant::now();
        {
            let mut st = self.state.lock().expect("ch mutex");
            if st.closed {
                drop(st);
                self.lane.release(len);
                return Err(CfH2Error::Closed);
            }
            let req_id = st.next_req;
            st.next_req = st.next_req.wrapping_add(1);
            if replay {
                let bp = st.reply_bytes > 0 || st.delivering;
                if !st.tracker.start_replay(req_id, &body, now, bp) {
                    drop(st);
                    self.lane.release(len);
                    return Ok(false);
                }
            } else {
                st.tracker.start_original(req_id, &body, now);
            }
            st.pending_bytes += len;
            let ch = Arc::clone(self);
            let body_clone = body.clone();
            let handle = tokio::spawn(async move {
                ch.run_request(req_id, body_clone, len).await;
            });
            st.pending_tasks.insert(req_id, (len, handle));
        }
        Ok(true)
    }

    async fn run_request(self: Arc<Self>, req_id: ReqId, body: Bytes, len: usize) {
        struct FinishGuard {
            ch: Arc<HttpChannel>,
            req_id: ReqId,
            len: usize,
        }
        impl Drop for FinishGuard {
            fn drop(&mut self) {
                self.ch.finish_request(self.req_id, self.len);
            }
        }
        let _guard = FinishGuard {
            ch: Arc::clone(&self),
            req_id,
            len,
        };

        match self.lane.post(body, req_id, Some(&self)).await {
            Ok(reply) => {
                let now = Instant::now();
                let mut fail_err = None;
                {
                    let mut st = self.state.lock().expect("ch mutex");
                    if !st.closed && !reply.is_empty() {
                        st.tracker.record_reply(req_id, &reply, now);
                        if st.reply_bytes.saturating_add(reply.len())
                            > self.lane.limits.max_channel_bytes
                        {
                            fail_err = Some(CfH2Error::ReplyBufferFull(
                                "H2 client response queue exceeded bound",
                            ));
                        } else if self.reply_tx.try_send(Ok(reply.clone())).is_err() {
                            fail_err =
                                Some(CfH2Error::ReplyBufferFull("H2 client response queue full"));
                        } else {
                            st.reply_bytes += reply.len();
                        }
                    } else {
                        st.tracker.mark_progress(now);
                    }
                }
                if let Some(err) = fail_err {
                    self.fail(err);
                }
            }
            Err(err) => self.fail(err),
        }
    }

    fn finish_request(&self, req_id: ReqId, fallback_len: usize) {
        let removed_len = {
            let mut st = self.state.lock().expect("ch mutex");
            let entry = st.pending_tasks.remove(&req_id);
            st.tracker.finish_request(req_id);
            let Some((len, _)) = entry else {
                return;
            };
            st.pending_bytes = st.pending_bytes.saturating_sub(len);
            let wake =
                !st.closed && st.pending_tasks.is_empty() && st.reply_bytes == 0 && !st.delivering;
            if wake {
                self.recovery_wakeup.notify_one();
            }
            len
        };
        let _ = fallback_len;
        self.lane.release(removed_len);
        self.capacity_notify.notify_waiters();
    }

    fn on_upload_complete(&self, req_id: ReqId) {
        self.state
            .lock()
            .expect("ch mutex")
            .tracker
            .mark_upload_complete(req_id, Instant::now());
    }

    fn on_response_started(&self, req_id: ReqId) {
        self.state
            .lock()
            .expect("ch mutex")
            .tracker
            .mark_response_started(req_id, Instant::now());
    }

    fn on_progress(&self) {
        self.state
            .lock()
            .expect("ch mutex")
            .tracker
            .mark_progress(Instant::now());
    }

    fn fail(&self, err: CfH2Error) {
        let mut st = self.state.lock().expect("ch mutex");
        if st.closed {
            return;
        }
        if let CfH2Error::TransportCode(code) = err {
            st.transport_error = Some(code);
        }
        st.closed = true;
        st.reply_bytes = 0;
        drop(st);
        self.recovery_wakeup.notify_waiters();
        self.capacity_notify.notify_waiters();
        let _ = self.reply_tx.try_send(Err(err));
    }

    /// Waits for the next complete MTProto reply payload on this channel.
    pub async fn receive(&self) -> Result<Bytes, CfH2Error> {
        let mut rx = self.reply_rx.lock().await;
        match rx.recv().await {
            Some(Ok(body)) => {
                let mut st = self.state.lock().expect("ch mutex");
                if st.closed {
                    return Err(st
                        .transport_error
                        .map_or(CfH2Error::Closed, CfH2Error::TransportCode));
                }
                st.reply_bytes = st.reply_bytes.saturating_sub(body.len());
                if st.pending_tasks.is_empty() && st.reply_bytes == 0 && !st.delivering {
                    self.recovery_wakeup.notify_one();
                }
                Ok(body)
            }
            Some(Err(err)) => Err(err),
            None => Err(CfH2Error::Closed),
        }
    }

    /// Runs the bounded replay & overdue capacity-rotation background loop.
    pub async fn run_recovery(self: &Arc<Self>) {
        let check = self.lane.limits.replay.check;
        while !self.is_closed() {
            let _ = timeout(check, self.recovery_wakeup.notified()).await;
            let now = Instant::now();
            self.make_upload_room(now).await;
            let action = {
                let st = self.state.lock().expect("ch mutex");
                if st.closed {
                    break;
                }
                let bp = st.reply_bytes > 0 || st.delivering;
                st.tracker.next_recovery_action(now, bp)
            };
            if let Some(act) = action {
                if let Some(cancel_id) = act.cancel_first {
                    self.cancel_request(cancel_id).await;
                }
                let _ = self.send(act.body, true).await;
            }
        }
    }

    async fn make_upload_room(self: &Arc<Self>, now: Instant) {
        let (phase, need) = {
            let st = self.state.lock().expect("ch mutex");
            if st.closed {
                return;
            }
            (st.wait_phase, st.wait_bytes)
        };
        let candidates: Vec<Arc<HttpChannel>> = match phase {
            WaitPhase::None => return,
            WaitPhase::Channel => vec![Arc::clone(self)],
            WaitPhase::Lane => {
                let st = self.lane.state.lock().expect("lane mutex");
                if self.lane.has_capacity_locked(&st, need) {
                    return;
                }
                let mut list: Vec<(Instant, Arc<HttpChannel>)> = st
                    .channels
                    .values()
                    .map(|ch| {
                        let oldest = ch
                            .state
                            .lock()
                            .expect("ch mutex")
                            .tracker
                            .oldest_sent()
                            .unwrap_or(now);
                        (oldest, Arc::clone(ch))
                    })
                    .collect();
                list.sort_by_key(|(t, _)| *t);
                list.into_iter().map(|(_, ch)| ch).collect()
            }
        };
        for ch in candidates {
            let victim = ch
                .state
                .lock()
                .expect("ch mutex")
                .tracker
                .pick_capacity_victim(now);
            if let Some(req_id) = victim {
                ch.cancel_request(req_id).await;
                return;
            }
        }
    }

    async fn cancel_request(&self, req_id: ReqId) {
        let removed = {
            let mut st = self.state.lock().expect("ch mutex");
            let entry = st.pending_tasks.remove(&req_id);
            st.tracker.finish_request(req_id);
            if let Some((len, handle)) = entry {
                st.pending_bytes = st.pending_bytes.saturating_sub(len);
                Some((len, handle))
            } else {
                None
            }
        };
        if let Some((len, handle)) = removed {
            handle.abort();
            let _ = handle.await;
            self.lane.release(len);
            self.capacity_notify.notify_waiters();
        }
    }

    /// Cancels all pending requests, releases lane capacity once, and detaches from lane.
    pub async fn close(&self) {
        if self.close_done.swap(true, Ordering::AcqRel) {
            return;
        }
        self.fail(CfH2Error::Closed);
        let drained: Vec<(usize, JoinHandle<()>)> = {
            let mut st = self.state.lock().expect("ch mutex");
            st.pending_bytes = 0;
            st.tracker.clear();
            st.pending_tasks.drain().map(|(_, v)| v).collect()
        };
        for (len, handle) in drained {
            handle.abort();
            let _ = handle.await;
            self.lane.release(len);
        }
        self.lane
            .state
            .lock()
            .expect("lane mutex")
            .channels
            .remove(&self.id);
    }
}

/// Pool managing one shared HTTP/2 lane per Cloudflare `kws<dc>.<domain>` origin.
pub struct CfH2Pool {
    balancer: Arc<DomainBalancer>,
    tls: TlsContext,
    dial: DialOptions,
    limits: H2Limits,
    inner: StdMutex<PoolInner>,
    host_locks: AsyncMutex<HashMap<String, Arc<AsyncMutex<()>>>>,
}

#[derive(Default)]
struct PoolInner {
    lanes: HashMap<String, Arc<HttpLane>>,
    failed_until: HashMap<String, Instant>,
    setup_retry_after: HashMap<u16, Instant>,
    next_channel: u64,
    closed: bool,
}

impl CfH2Pool {
    /// Creates a new Cloudflare HTTP/2 media pool.
    #[must_use]
    pub fn new(
        balancer: Arc<DomainBalancer>,
        tls: TlsContext,
        dial: DialOptions,
        limits: H2Limits,
    ) -> Arc<Self> {
        Arc::new(Self {
            balancer,
            tls,
            dial,
            limits,
            inner: StdMutex::new(PoolInner::default()),
            host_locks: AsyncMutex::new(HashMap::new()),
        })
    }

    /// Opens an [`HttpChannel`] for production `dc` (`1..=5`), performing a
    /// deduplicated `HEAD /api` preflight on first use.
    ///
    /// Returns `None` for `DC203` (which requires Obfuscated2 `dc_idx=203` over WS/TCP)
    /// or unknown DCs, or when preflight fails/times out.
    pub async fn open(&self, dc: u16) -> Result<Option<Arc<HttpChannel>>, CfH2Error> {
        let now = Instant::now();
        {
            let st = self.inner.lock().expect("h2 pool mutex");
            if st.closed {
                return Err(CfH2Error::Closed);
            }
            if st.setup_retry_after.get(&dc).is_some_and(|&t| now < t) {
                return Ok(None);
            }
        }
        if dc == DC_SPECIAL_203 || dc_default_ip(dc).is_none() {
            return Ok(None);
        }
        match timeout(self.limits.setup_timeout, self.open_inner(dc)).await {
            Ok(res) => res,
            Err(_) => {
                self.inner
                    .lock()
                    .expect("h2 pool mutex")
                    .setup_retry_after
                    .insert(dc, Instant::now() + self.limits.domain_cooldown);
                Ok(None)
            }
        }
    }

    async fn open_inner(&self, dc: u16) -> Result<Option<Arc<HttpChannel>>, CfH2Error> {
        let mut seen = HashSet::new();
        for base in self.balancer.get_domains_for_dc(dc) {
            if !seen.insert(base.clone()) {
                continue;
            }
            let host = format!("kws{dc}.{base}");
            let lock = {
                let mut locks = self.host_locks.lock().await;
                Arc::clone(locks.entry(host.clone()).or_default())
            };
            let _guard = lock.lock().await;
            let now = Instant::now();
            let existing = {
                let st = self.inner.lock().expect("h2 pool mutex");
                if st.closed {
                    return Err(CfH2Error::Closed);
                }
                if st.failed_until.get(&host).is_some_and(|&t| now < t) {
                    continue;
                }
                st.lanes.get(&host).cloned()
            };
            let lane = match existing {
                Some(l) if !l.is_cooled_down(now) => l,
                Some(_) => continue,
                None => {
                    let candidate =
                        HttpLane::new(host.clone(), self.tls.clone(), self.dial, self.limits);
                    if candidate.preflight().await.is_err() {
                        self.inner
                            .lock()
                            .expect("h2 pool mutex")
                            .failed_until
                            .insert(host, Instant::now() + self.limits.domain_cooldown);
                        candidate.close().await;
                        continue;
                    }
                    let inserted = {
                        let mut st = self.inner.lock().expect("h2 pool mutex");
                        if st.closed {
                            false
                        } else {
                            st.lanes.insert(host, Arc::clone(&candidate));
                            true
                        }
                    };
                    if !inserted {
                        candidate.close().await;
                        return Err(CfH2Error::Closed);
                    }
                    candidate
                }
            };
            let ch_id = {
                let mut st = self.inner.lock().expect("h2 pool mutex");
                st.next_channel = st.next_channel.wrapping_add(1);
                st.next_channel
            };
            let channel = HttpChannel::new(lane, ch_id);
            self.balancer.update_domain_for_dc(dc, &base);
            return Ok(Some(channel));
        }
        Ok(None)
    }

    /// Closes all active lanes and rejects subsequent `open()` calls.
    pub async fn close(&self) {
        let lanes: Vec<Arc<HttpLane>> = {
            let mut st = self.inner.lock().expect("h2 pool mutex");
            st.closed = true;
            st.lanes.drain().map(|(_, l)| l).collect()
        };
        for lane in lanes {
            lane.close().await;
        }
    }
}

/// Bridges a native MTProto TCP stream over an [`HttpChannel`] using `clt_dec`/`clt_enc`.
///
/// If the channel terminates with an MTProto transport error (e.g. `-404`), encodes
/// and writes that 4-byte negative code to the client before closing the channel.
pub async fn bridge_h2<R, W, CD, CE>(
    mut reader: R,
    mut writer: W,
    channel: Arc<HttpChannel>,
    mut clt_dec: CD,
    mut clt_enc: CE,
    proto: Protocol,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    CD: StreamCipher,
    CE: StreamCipher,
{
    let ch_up = Arc::clone(&channel);
    let upload = async {
        loop {
            let pkt = read_native_packet(&mut reader, &mut clt_dec, proto).await;
            let Ok(pkt) = pkt else {
                break;
            };
            if ch_up.send(Bytes::from(pkt.body), false).await.is_err() {
                break;
            }
        }
    };

    let ch_dn = Arc::clone(&channel);
    let download = async {
        loop {
            let Ok(body) = ch_dn.receive().await else {
                break;
            };
            if ch_dn.is_closed() {
                break;
            }
            ch_dn.state.lock().expect("ch mutex").delivering = true;
            let write_ok = match encode_native_reply(&body, proto) {
                Ok(mut framed) => {
                    clt_enc.apply_keystream(&mut framed);
                    writer.write_all(&framed).await.is_ok() && writer.flush().await.is_ok()
                }
                Err(_) => false,
            };
            {
                let mut st = ch_dn.state.lock().expect("ch mutex");
                st.delivering = false;
                st.tracker.mark_progress(Instant::now());
                if !st.closed && st.pending_tasks.is_empty() && st.reply_bytes == 0 {
                    ch_dn.recovery_wakeup.notify_one();
                }
            }
            if !write_ok {
                break;
            }
        }
    };

    let ch_rec = Arc::clone(&channel);
    tokio::select! {
        _ = upload => {}
        _ = download => {}
        _ = ch_rec.run_recovery() => {}
    }

    if let Some(code) = channel.transport_error() {
        if let Ok(mut framed) = encode_native_reply(&code.to_le_bytes(), proto) {
            clt_enc.apply_keystream(&mut framed);
            let _ = writer.write_all(&framed).await;
            let _ = writer.flush().await;
        }
    }
    let _ = writer.shutdown().await;
    channel.close().await;
}
