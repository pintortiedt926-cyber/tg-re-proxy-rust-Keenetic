//! Single-origin multiplexed HTTP/2 client over strictly verified TLS + ALPN `h2`.
//!
//! Mirrors upstream `tg_re_proxy/h2_transport.py`:
//! - Enforces `ENABLE_PUSH = 0`, `STREAM_RECEIVE_WINDOW = 256 KiB`,
//!   `CONNECTION_RECEIVE_WINDOW = 4 MiB`.
//! - Respects remote `MAX_CONCURRENT_STREAMS` alongside local `max_streams`.
//! - Fires optional `upload_complete` and `response_started` callbacks at exact
//!   protocol transitions.
//! - Resets only the timed-out stream (`Reason::CANCEL`) when other streams remain
//!   active, and drops/reconnects the connection when the *last* active stream times out.
//! - Sends `RST_STREAM(CANCEL)` immediately on drop/cancellation without leaking slots.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use h2::client::{self, SendRequest};
use h2::{Reason, RecvStream};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Version};
use tokio::sync::{Mutex, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::net::connect_tcp_host;
use crate::transport::tls::TlsContext;
use crate::transport::{split_host_port, DialOptions};

/// Per-stream initial HTTP/2 flow-control receive window (`256 KiB`).
pub const STREAM_RECEIVE_WINDOW: u32 = 256 * 1024;
/// Connection-level HTTP/2 flow-control receive window (`4 MiB`).
pub const CONNECTION_RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;
/// Maximum HTTP/2 upload chunk size passed to `SendStream::send_data`.
pub const IO_BATCH_SIZE: usize = 64 * 1024;

/// Errors produced by [`H2OriginClient`].
#[derive(Debug)]
pub enum H2ClientError {
    /// Failed to connect TCP or negotiate verified TLS with ALPN `h2`.
    Connect(String),
    /// Timed out waiting for a stream slot, upload window, or response.
    Timeout(&'static str),
    /// Peer reset the stream, sent `GOAWAY`, or violated HTTP/2 framing.
    Protocol(String),
    /// Underlying read/write failure or connection shutdown.
    Io(String),
    /// Transport has been explicitly closed.
    Closed,
}

impl fmt::Display for H2ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(m) => write!(f, "H2 connect error: {m}"),
            Self::Timeout(m) => write!(f, "H2 timeout: {m}"),
            Self::Protocol(m) => write!(f, "H2 protocol error: {m}"),
            Self::Io(m) => write!(f, "H2 I/O error: {m}"),
            Self::Closed => f.write_str("H2 transport closed"),
        }
    }
}

impl std::error::Error for H2ClientError {}

/// Per-request timeouts for [`H2OriginClient`].
#[derive(Clone, Copy, Debug)]
pub struct H2Timeouts {
    /// TLS + TCP connect timeout.
    pub connect: Duration,
    /// Pool/stream-slot wait timeout.
    pub pool: Duration,
    /// Flow-control upload write timeout.
    pub write: Duration,
    /// Response headers and per-chunk read timeout.
    pub read: Duration,
}

impl Default for H2Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(8),
            pool: Duration::from_secs(65),
            write: Duration::from_secs(65),
            read: Duration::from_secs(65),
        }
    }
}

/// Streaming HTTP/2 response with automatic stream-slot release and `RST_STREAM(CANCEL)` on drop.
pub struct H2Response {
    /// HTTP status code.
    pub status: StatusCode,
    /// HTTP protocol version (always `Version::HTTP_2`).
    pub version: Version,
    /// Response headers.
    pub headers: HeaderMap,
    recv: RecvStream,
    send_stream: h2::SendStream<Bytes>,
    conn: Arc<LiveConn>,
    read_timeout: Duration,
    ended: bool,
    _guard: ActiveStreamGuard,
}

impl H2Response {
    /// Reads the next data chunk, updating HTTP/2 stream/connection flow-control windows.
    ///
    /// On read timeout, tears down the entire connection if this was the last active stream.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, H2ClientError> {
        if self.ended {
            return Ok(None);
        }
        let next = match timeout(self.read_timeout, self.recv.data()).await {
            Ok(item) => item,
            Err(_) => {
                self.send_stream.send_reset(Reason::CANCEL);
                self.ended = true;
                self.conn.handle_stream_timeout();
                return Err(H2ClientError::Timeout("H2 stream read timed out"));
            }
        };
        match next {
            None => {
                self.ended = true;
                Ok(None)
            }
            Some(Ok(chunk)) => {
                let len = chunk.len();
                if len > 0 {
                    let _ = self.recv.flow_control().release_capacity(len);
                }
                Ok(Some(chunk))
            }
            Some(Err(err)) => {
                self.ended = true;
                Err(map_h2_err(&err))
            }
        }
    }

    /// Explicitly closes/cancels this stream before EOF with `RST_STREAM(CANCEL)`.
    pub fn cancel(mut self) {
        if !self.ended {
            self.send_stream.send_reset(Reason::CANCEL);
            self.ended = true;
        }
    }
}

impl Drop for H2Response {
    fn drop(&mut self) {
        if !self.ended {
            self.send_stream.send_reset(Reason::CANCEL);
            self.ended = true;
        }
    }
}

struct LiveConn {
    sender: SendRequest<Bytes>,
    failed: AtomicBool,
    active_streams: AtomicUsize,
    local_slots: Arc<Semaphore>,
    shutdown: Notify,
    driver: Mutex<Option<JoinHandle<()>>>,
}

impl LiveConn {
    fn is_healthy(&self) -> bool {
        !self.failed.load(Ordering::Acquire)
    }

    fn mark_failed(&self) {
        if !self.failed.swap(true, Ordering::AcqRel) {
            self.shutdown.notify_waiters();
        }
    }

    fn handle_stream_timeout(&self) {
        // Reconnect once the *last* active stream on an established socket times out.
        if self.active_streams.load(Ordering::Acquire) <= 1 {
            self.mark_failed();
        }
    }

    async fn close(&self) {
        self.mark_failed();
        let handle = self.driver.lock().await.take();
        if let Some(h) = handle {
            h.abort();
            let _ = h.await;
        }
    }
}

struct ActiveStreamGuard {
    conn: Arc<LiveConn>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.conn.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Reusable single-origin HTTPS/HTTP2 client with automatic reconnect on connection failure.
pub struct H2OriginClient {
    authority: String,
    tls: TlsContext,
    dial: DialOptions,
    max_streams: usize,
    state: Mutex<ClientState>,
}

struct ClientState {
    conn: Option<Arc<LiveConn>>,
    closed: bool,
}

impl H2OriginClient {
    /// Creates a new single-origin HTTP/2 client targeting `authority` (`host` or `host:port`).
    #[must_use]
    pub fn new(authority: String, tls: TlsContext, dial: DialOptions, max_streams: usize) -> Self {
        Self {
            authority,
            tls,
            dial,
            max_streams: max_streams.max(1),
            state: Mutex::new(ClientState {
                conn: None,
                closed: false,
            }),
        }
    }

    /// Sends a `HEAD` or `POST` request to `path` with optional body and lifecycle callbacks.
    pub async fn send_request<FUp, FRsp>(
        &self,
        method: Method,
        path: &str,
        body: Option<Bytes>,
        timeouts: H2Timeouts,
        on_upload_complete: FUp,
        on_response_started: FRsp,
    ) -> Result<H2Response, H2ClientError>
    where
        FUp: FnOnce(),
        FRsp: FnOnce(),
    {
        let conn = self.get_or_connect(timeouts.connect).await?;
        let permit = timeout(timeouts.pool, Arc::clone(&conn.local_slots).acquire_owned())
            .await
            .map_err(|_| H2ClientError::Timeout("H2 stream capacity exhausted"))?
            .map_err(|_| H2ClientError::Closed)?;

        conn.active_streams.fetch_add(1, Ordering::AcqRel);
        let guard = ActiveStreamGuard {
            conn: Arc::clone(&conn),
            _permit: permit,
        };

        let mut ready_sender = timeout(timeouts.pool, conn.sender.clone().ready())
            .await
            .map_err(|_| H2ClientError::Timeout("H2 remote stream capacity exhausted"))?
            .map_err(|e| {
                if e.is_io() || e.is_go_away() {
                    conn.mark_failed();
                }
                map_h2_err(&e)
            })?;

        let uri = format!("https://{}{}", self.authority, path);
        let mut req_builder = Request::builder()
            .method(method)
            .uri(uri)
            .version(Version::HTTP_2);
        if body.is_some() {
            req_builder = req_builder
                .header(
                    "content-type",
                    HeaderValue::from_static("application/octet-stream"),
                )
                .header("accept-encoding", HeaderValue::from_static("identity"));
        }
        let req = req_builder
            .body(())
            .map_err(|e| H2ClientError::Protocol(e.to_string()))?;

        let has_body = body.as_ref().is_some_and(|b| !b.is_empty());
        let (resp_future, mut send_stream) =
            ready_sender.send_request(req, !has_body).map_err(|e| {
                if e.is_io() || e.is_go_away() {
                    conn.mark_failed();
                }
                map_h2_err(&e)
            })?;

        if let Some(mut payload) = body {
            if !payload.is_empty() {
                if let Err(err) =
                    send_body_flow_controlled(&mut send_stream, &mut payload, timeouts.write).await
                {
                    send_stream.send_reset(Reason::CANCEL);
                    return Err(err);
                }
            }
        }
        on_upload_complete();

        let response = match timeout(timeouts.read, resp_future).await {
            Ok(Ok(rsp)) => rsp,
            Ok(Err(err)) => {
                if err.is_io() || err.is_go_away() {
                    conn.mark_failed();
                }
                return Err(map_h2_err(&err));
            }
            Err(_) => {
                send_stream.send_reset(Reason::CANCEL);
                conn.handle_stream_timeout();
                return Err(H2ClientError::Timeout("H2 response headers timed out"));
            }
        };
        on_response_started();

        let (parts, recv) = response.into_parts();
        Ok(H2Response {
            status: parts.status,
            version: parts.version,
            headers: parts.headers,
            recv,
            send_stream,
            conn,
            read_timeout: timeouts.read,
            ended: false,
            _guard: guard,
        })
    }

    /// Closes any active HTTP/2 connection and rejects future requests.
    pub async fn close(&self) {
        let prev = {
            let mut st = self.state.lock().await;
            st.closed = true;
            st.conn.take()
        };
        if let Some(conn) = prev {
            conn.close().await;
        }
    }

    async fn get_or_connect(
        &self,
        connect_timeout: Duration,
    ) -> Result<Arc<LiveConn>, H2ClientError> {
        let mut st = self.state.lock().await;
        if st.closed {
            return Err(H2ClientError::Closed);
        }
        if let Some(ref existing) = st.conn {
            if existing.is_healthy() {
                return Ok(Arc::clone(existing));
            }
        }
        if let Some(stale) = st.conn.take() {
            stale.close().await;
        }

        let (host, port) = split_host_port(&self.authority, 443);
        let tcp = connect_tcp_host(
            &host,
            port,
            connect_timeout,
            self.dial.buffer_size,
            self.dial.so_mark,
        )
        .await
        .map_err(|e| H2ClientError::Connect(e.to_string()))?;

        let tls_stream = self
            .tls
            .connect_h2(tcp, &host, connect_timeout)
            .await
            .map_err(|e| H2ClientError::Connect(e.to_string()))?;

        let mut builder = client::Builder::new();
        builder
            .enable_push(false)
            .initial_window_size(STREAM_RECEIVE_WINDOW)
            .initial_connection_window_size(CONNECTION_RECEIVE_WINDOW)
            .max_concurrent_streams(self.max_streams as u32);

        let (sender, connection) = timeout(connect_timeout, builder.handshake(tls_stream))
            .await
            .map_err(|_| H2ClientError::Timeout("H2 handshake timed out"))?
            .map_err(|e| H2ClientError::Connect(e.to_string()))?;

        let live = Arc::new(LiveConn {
            sender,
            failed: AtomicBool::new(false),
            active_streams: AtomicUsize::new(0),
            local_slots: Arc::new(Semaphore::new(self.max_streams)),
            shutdown: Notify::new(),
            driver: Mutex::new(None),
        });

        let live_bg = Arc::clone(&live);
        let driver = tokio::spawn(async move {
            tokio::select! {
                _ = connection => {}
                _ = live_bg.shutdown.notified() => {}
            }
            live_bg.mark_failed();
        });
        *live.driver.lock().await = Some(driver);
        st.conn = Some(Arc::clone(&live));
        Ok(live)
    }
}

async fn send_body_flow_controlled(
    stream: &mut h2::SendStream<Bytes>,
    payload: &mut Bytes,
    write_timeout: Duration,
) -> Result<(), H2ClientError> {
    while payload.has_remaining() {
        let want = payload.remaining().min(IO_BATCH_SIZE);
        stream.reserve_capacity(want);
        let cap = timeout(
            write_timeout,
            std::future::poll_fn(|cx| stream.poll_capacity(cx)),
        )
        .await
        .map_err(|_| H2ClientError::Timeout("H2 upload flow control timed out"))?;
        let granted = match cap {
            Some(Ok(n)) if n > 0 => n,
            Some(Ok(_)) => continue,
            Some(Err(err)) => return Err(map_h2_err(&err)),
            None => return Err(H2ClientError::Io("H2 send stream closed".into())),
        };
        let take = granted.min(payload.remaining()).min(IO_BATCH_SIZE);
        let chunk = payload.split_to(take);
        let eos = !payload.has_remaining();
        stream.send_data(chunk, eos).map_err(|e| map_h2_err(&e))?;
    }
    Ok(())
}

fn map_h2_err(err: &h2::Error) -> H2ClientError {
    if err.is_go_away() {
        H2ClientError::Protocol(format!("H2 GOAWAY: {err}"))
    } else if err.is_reset() {
        H2ClientError::Protocol(format!("H2 stream reset: {err}"))
    } else if err.is_io() {
        H2ClientError::Io(err.to_string())
    } else {
        H2ClientError::Protocol(err.to_string())
    }
}
