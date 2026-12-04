//! Minimal RFC 6455 binary WebSocket client tailored for Telegram MTProto gateways.
//!
//! Improvements over upstream `tg_re_proxy/raw_websocket.py`:
//! - Strict bounds on HTTP/1.1 Upgrade header lines (`MAX_HEADER_LINES`, `MAX_HEADER_LINE_LEN`).
//! - Mandatory RFC 6455 `Sec-WebSocket-Accept` verification.
//! - Zero-table chunked in-place 4-byte XOR masking.
//! - Generic over `AsyncRead + AsyncWrite + Unpin` for clean in-memory testing.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::{rngs::OsRng, RngCore};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;

use crate::net::connect_tcp_host;
use crate::transport::tls::{MaybeTlsStream, TlsContext};
use crate::transport::{split_host_port, DialOptions};

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HEADER_LINES: usize = 64;
const MAX_HEADER_LINE_LEN: usize = 4096;

/// Maximum assembled WebSocket message or single frame payload length (`16 MiB`).
pub const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;

/// WebSocket frame opcodes.
pub const OP_CONT: u8 = 0x0;
/// Text opcode (treated identically to continuation/binary as in upstream).
pub const OP_TEXT: u8 = 0x1;
/// Binary payload opcode.
pub const OP_BINARY: u8 = 0x2;
/// Close control frame opcode.
pub const OP_CLOSE: u8 = 0x8;
/// Ping control frame opcode.
pub const OP_PING: u8 = 0x9;
/// Pong control frame opcode.
pub const OP_PONG: u8 = 0xA;

/// Error returned when a WebSocket HTTP/1.1 Upgrade handshake fails.
#[derive(Debug)]
pub enum WsError {
    /// Underlying TCP, TLS, timeout, or framing I/O failure.
    Io(io::Error),
    /// Remote server rejected the upgrade or violated RFC 6455.
    Handshake {
        /// Parsed HTTP status code (`0` if malformed/empty).
        status_code: u16,
        /// Optional `Location` header for redirect detection.
        location: Option<String>,
        /// Sanitized reason string (contains no user data).
        reason: &'static str,
    },
}

impl WsError {
    /// Returns the HTTP status code when the server replied with a non-101 response.
    #[must_use]
    pub const fn status_code(&self) -> Option<u16> {
        match self {
            Self::Handshake { status_code, .. } => Some(*status_code),
            Self::Io(_) => None,
        }
    }

    /// Returns `true` for HTTP 301/302/303/307/308 redirect responses.
    #[must_use]
    pub const fn is_redirect(&self) -> bool {
        matches!(self.status_code(), Some(301 | 302 | 303 | 307 | 308))
    }
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "websocket I/O error: {e}"),
            Self::Handshake {
                status_code,
                reason,
                ..
            } => write!(
                f,
                "websocket handshake failed (HTTP {status_code}): {reason}"
            ),
        }
    }
}

impl std::error::Error for WsError {}

impl From<io::Error> for WsError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Applies RFC 6455 4-byte repeating XOR mask to `data` in place.
///
/// # Examples
/// ```
/// use tg_re_proxy_rs::transport::ws::xor_mask_in_place;
/// let mut data = b"hello websocket world!".to_vec();
/// let orig = data.clone();
/// let mask = [0x12, 0x34, 0x56, 0x78];
/// xor_mask_in_place(&mut data, mask);
/// assert_ne!(data, orig);
/// xor_mask_in_place(&mut data, mask);
/// assert_eq!(data, orig);
/// ```
pub fn xor_mask_in_place(data: &mut [u8], mask: [u8; 4]) {
    let mask_u32 = u32::from_ne_bytes(mask);
    let mut chunks = data.chunks_exact_mut(4);
    for chunk in &mut chunks {
        let mut word = [chunk[0], chunk[1], chunk[2], chunk[3]];
        word = (u32::from_ne_bytes(word) ^ mask_u32).to_ne_bytes();
        chunk.copy_from_slice(&word);
    }
    for (idx, byte) in chunks.into_remainder().iter_mut().enumerate() {
        *byte ^= mask[idx];
    }
}

/// Computes the expected RFC 6455 `Sec-WebSocket-Accept` header value for `ws_key`.
#[must_use]
pub fn compute_accept_key(ws_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(ws_key.trim().as_bytes());
    hasher.update(WS_GUID);
    B64.encode(hasher.finalize())
}

/// Encodes a single final WebSocket frame (`FIN=1`) into `out`.
pub fn encode_frame_into(out: &mut Vec<u8>, opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) {
    let len = payload.len();
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask.is_some() { 0x80u8 } else { 0u8 };
    if len < 126 {
        out.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let start = out.len();
    if let Some(key) = mask {
        out.extend_from_slice(&key);
        let payload_start = start + 4;
        out.extend_from_slice(payload);
        xor_mask_in_place(&mut out[payload_start..], key);
    } else {
        out.extend_from_slice(payload);
    }
}

/// Active RFC 6455 binary WebSocket connection.
pub struct RawWebSocket<S = MaybeTlsStream> {
    stream: BufReader<S>,
    closed: bool,
    frag: Vec<u8>,
    write_buf: Vec<u8>,
}

impl RawWebSocket<MaybeTlsStream> {
    /// Connects to `connect_target` (IP, host, or `host:port`), performs optional
    /// verified TLS using `domain` (without port) as SNI & expected hostname,
    /// and completes the HTTP/1.1 WebSocket Upgrade for `path`.
    pub async fn connect(
        connect_target: &str,
        domain: &str,
        path: &str,
        secure: bool,
        tls: &TlsContext,
        dial: DialOptions,
    ) -> Result<Self, WsError> {
        let default_port = if secure { 443 } else { 80 };
        let (target_host, target_port) = split_host_port(connect_target, default_port);
        let (sni_host, _) = split_host_port(domain, default_port);

        let tcp = connect_tcp_host(
            &target_host,
            target_port,
            dial.connect_timeout,
            dial.buffer_size,
            dial.so_mark,
        )
        .await?;

        let transport = if secure {
            tls.connect_ws(tcp, &sni_host, dial.connect_timeout).await?
        } else {
            MaybeTlsStream::Plain(tcp)
        };

        Self::handshake(transport, domain, path, dial.connect_timeout).await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> RawWebSocket<S> {
    /// Executes the client-side HTTP/1.1 Upgrade handshake over an existing stream.
    pub async fn handshake(
        stream: S,
        host_header: &str,
        path: &str,
        handshake_timeout: Duration,
    ) -> Result<Self, WsError> {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let ws_key = B64.encode(nonce);
        let expected_accept = compute_accept_key(&ws_key);

        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: binary\r\n\
             \r\n"
        );

        let mut reader = BufReader::new(stream);
        timeout(handshake_timeout, async {
            reader.get_mut().write_all(req.as_bytes()).await?;
            reader.get_mut().flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WS upgrade write timed out"))??;

        let mut lines = Vec::new();
        for _ in 0..=MAX_HEADER_LINES {
            let line = read_bounded_line(&mut reader, handshake_timeout).await?;
            if line.is_empty() {
                break;
            }
            lines.push(line);
        }
        if lines.len() > MAX_HEADER_LINES {
            return Err(WsError::Handshake {
                status_code: 0,
                location: None,
                reason: "too many upgrade headers",
            });
        }
        let Some(status_line) = lines.first() else {
            return Err(WsError::Handshake {
                status_code: 0,
                location: None,
                reason: "empty upgrade response",
            });
        };

        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        let mut headers = BTreeMap::new();
        for hl in &lines[1..] {
            if let Some((k, v)) = hl.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }

        if status_code != 101 {
            return Err(WsError::Handshake {
                status_code,
                location: headers.remove("location"),
                reason: "unexpected HTTP status",
            });
        }

        if headers.get("sec-websocket-accept").map(String::as_str) != Some(expected_accept.as_str())
        {
            return Err(WsError::Handshake {
                status_code,
                location: None,
                reason: "invalid Sec-WebSocket-Accept header",
            });
        }

        Ok(Self {
            stream: reader,
            closed: false,
            frag: Vec::new(),
            write_buf: Vec::with_capacity(4096),
        })
    }

    /// Wraps an already upgraded stream (primarily for framing unit tests).
    #[must_use]
    pub fn from_upgraded(stream: S) -> Self {
        Self {
            stream: BufReader::new(stream),
            closed: false,
            frag: Vec::new(),
            write_buf: Vec::with_capacity(4096),
        }
    }

    /// Returns `true` if a close frame has already been sent or received.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Sends a single masked binary WebSocket frame.
    pub async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket closed",
            ));
        }
        let mut mask = [0u8; 4];
        OsRng.fill_bytes(&mut mask);
        self.write_buf.clear();
        encode_frame_into(&mut self.write_buf, OP_BINARY, data, Some(mask));
        self.stream.get_mut().write_all(&self.write_buf).await?;
        self.stream.get_mut().flush().await
    }

    /// Sends multiple masked binary frames in a single coalesced write/flush.
    pub async fn send_batch<T: AsRef<[u8]>>(&mut self, parts: &[T]) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket closed",
            ));
        }
        self.write_buf.clear();
        for part in parts {
            let mut mask = [0u8; 4];
            OsRng.fill_bytes(&mut mask);
            encode_frame_into(&mut self.write_buf, OP_BINARY, part.as_ref(), Some(mask));
        }
        self.stream.get_mut().write_all(&self.write_buf).await?;
        self.stream.get_mut().flush().await
    }

    /// Reads the next assembled binary/text message, responding automatically to
    /// `PING` and echoing `CLOSE` before returning `Ok(None)`.
    pub async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        while !self.closed {
            let (opcode, payload, fin) = match self.read_frame().await {
                Ok(frame) => frame,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    self.closed = true;
                    return Ok(None);
                }
                Err(e) => return Err(e),
            };

            match opcode {
                OP_CLOSE => {
                    self.closed = true;
                    let code = if payload.len() >= 2 {
                        &payload[..2]
                    } else {
                        &[]
                    };
                    let _ = self.send_control(OP_CLOSE, code).await;
                    return Ok(None);
                }
                OP_PING => {
                    let _ = self.send_control(OP_PONG, &payload).await;
                }
                OP_PONG => {}
                OP_CONT | OP_TEXT | OP_BINARY => {
                    if fin && self.frag.is_empty() {
                        return Ok(Some(payload));
                    }
                    if self.frag.len().saturating_add(payload.len()) > MAX_MESSAGE_LEN {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "WS message exceeds maximum length",
                        ));
                    }
                    self.frag.extend_from_slice(&payload);
                    if fin {
                        return Ok(Some(std::mem::take(&mut self.frag)));
                    }
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// Sends a close frame (if not already closed) and shuts down the underlying stream.
    pub async fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.send_control(OP_CLOSE, &[]).await;
        }
        let _ = self.stream.get_mut().shutdown().await;
    }

    /// Splits this WebSocket into read/write halves is avoided in favor of a
    /// `tokio::select!` single-task bridge or separate half wrapper; see [`Self::into_split`].
    pub fn into_split(
        self,
    ) -> (
        WsReader<tokio::io::ReadHalf<S>>,
        WsWriter<tokio::io::WriteHalf<S>>,
    ) {
        let buffered = self.stream.buffer().to_vec();
        let inner = self.stream.into_inner();
        let (r, w) = tokio::io::split(inner);
        (
            WsReader {
                reader: r,
                prebuf: buffered,
                prebuf_pos: 0,
                frag: self.frag,
                closed: self.closed,
            },
            WsWriter {
                writer: w,
                write_buf: self.write_buf,
                closed: self.closed,
            },
        )
    }

    async fn send_control(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        OsRng.fill_bytes(&mut mask);
        let mut frame = Vec::with_capacity(14 + payload.len());
        encode_frame_into(&mut frame, opcode, payload, Some(mask));
        self.stream.get_mut().write_all(&frame).await?;
        self.stream.get_mut().flush().await
    }

    async fn read_frame(&mut self) -> io::Result<(u8, Vec<u8>, bool)> {
        let mut hdr = [0u8; 2];
        self.stream.read_exact(&mut hdr).await?;
        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0f;
        let masked = (hdr[1] & 0x80) != 0;
        let length = read_payload_len(&mut self.stream, hdr[1] & 0x7f).await?;
        let mut mask_key = [0u8; 4];
        if masked {
            self.stream.read_exact(&mut mask_key).await?;
        }
        let mut payload = vec![0u8; length];
        self.stream.read_exact(&mut payload).await?;
        if masked {
            xor_mask_in_place(&mut payload, mask_key);
        }
        Ok((opcode, payload, fin))
    }
}

/// Independent read half returned by [`RawWebSocket::into_split`].
pub struct WsReader<R> {
    reader: R,
    prebuf: Vec<u8>,
    prebuf_pos: usize,
    frag: Vec<u8>,
    closed: bool,
}

/// Incoming event emitted by [`WsReader::next_event`] so bidirectional bridges can
/// send `PONG`/`CLOSE` replies through [`WsWriter`] without locking the reader.
#[derive(Debug, PartialEq, Eq)]
pub enum WsEvent {
    /// Complete binary/text message payload.
    Data(Vec<u8>),
    /// Incoming `PING` requiring a `PONG` with identical payload.
    Ping(Vec<u8>),
    /// Incoming `CLOSE` frame with optional 2-byte status code.
    Close(Vec<u8>),
    /// Clean EOF without close frame.
    Eof,
}

impl<R: AsyncRead + Unpin> WsReader<R> {
    /// Reads the next assembled message or control event.
    pub async fn next_event(&mut self) -> io::Result<WsEvent> {
        while !self.closed {
            let mut hdr = [0u8; 2];
            match self.read_exact_buf(&mut hdr).await {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    self.closed = true;
                    return Ok(WsEvent::Eof);
                }
                Err(e) => return Err(e),
            }
            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0f;
            let masked = (hdr[1] & 0x80) != 0;
            let length = self.read_len(hdr[1] & 0x7f).await?;
            let mut mask_key = [0u8; 4];
            if masked {
                self.read_exact_buf(&mut mask_key).await?;
            }
            let mut payload = vec![0u8; length];
            self.read_exact_buf(&mut payload).await?;
            if masked {
                xor_mask_in_place(&mut payload, mask_key);
            }
            match opcode {
                OP_CLOSE => {
                    self.closed = true;
                    let code = if payload.len() >= 2 {
                        payload[..2].to_vec()
                    } else {
                        Vec::new()
                    };
                    return Ok(WsEvent::Close(code));
                }
                OP_PING => return Ok(WsEvent::Ping(payload)),
                OP_PONG => {}
                OP_CONT | OP_TEXT | OP_BINARY => {
                    if fin && self.frag.is_empty() {
                        return Ok(WsEvent::Data(payload));
                    }
                    if self.frag.len().saturating_add(payload.len()) > MAX_MESSAGE_LEN {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "WS message exceeds maximum length",
                        ));
                    }
                    self.frag.extend_from_slice(&payload);
                    if fin {
                        return Ok(WsEvent::Data(std::mem::take(&mut self.frag)));
                    }
                }
                _ => {}
            }
        }
        Ok(WsEvent::Eof)
    }

    async fn read_len(&mut self, short: u8) -> io::Result<usize> {
        let len: u64 = match short {
            0..=125 => u64::from(short),
            126 => {
                let mut b = [0u8; 2];
                self.read_exact_buf(&mut b).await?;
                u64::from(u16::from_be_bytes(b))
            }
            _ => {
                let mut b = [0u8; 8];
                self.read_exact_buf(&mut b).await?;
                u64::from_be_bytes(b)
            }
        };
        if len > MAX_MESSAGE_LEN as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WS frame exceeds maximum length",
            ));
        }
        Ok(len as usize)
    }

    async fn read_exact_buf(&mut self, dst: &mut [u8]) -> io::Result<()> {
        let mut offset = 0;
        if self.prebuf_pos < self.prebuf.len() {
            let take = (self.prebuf.len() - self.prebuf_pos).min(dst.len());
            dst[..take].copy_from_slice(&self.prebuf[self.prebuf_pos..self.prebuf_pos + take]);
            self.prebuf_pos += take;
            offset += take;
            if self.prebuf_pos == self.prebuf.len() {
                self.prebuf.clear();
                self.prebuf_pos = 0;
            }
        }
        if offset < dst.len() {
            self.reader.read_exact(&mut dst[offset..]).await?;
        }
        Ok(())
    }
}

/// Independent write half returned by [`RawWebSocket::into_split`].
pub struct WsWriter<W> {
    writer: W,
    write_buf: Vec<u8>,
    closed: bool,
}

impl<W: AsyncWrite + Unpin> WsWriter<W> {
    /// Writes a masked binary frame.
    pub async fn send_binary(&mut self, data: &[u8]) -> io::Result<()> {
        self.send_opcode(OP_BINARY, data).await
    }

    /// Writes multiple masked binary frames in one flush.
    pub async fn send_batch<T: AsRef<[u8]>>(&mut self, parts: &[T]) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket closed",
            ));
        }
        self.write_buf.clear();
        for part in parts {
            let mut mask = [0u8; 4];
            OsRng.fill_bytes(&mut mask);
            encode_frame_into(&mut self.write_buf, OP_BINARY, part.as_ref(), Some(mask));
        }
        self.writer.write_all(&self.write_buf).await?;
        self.writer.flush().await
    }

    /// Writes a masked `PONG` frame.
    pub async fn send_pong(&mut self, payload: &[u8]) -> io::Result<()> {
        self.send_opcode(OP_PONG, payload).await
    }

    /// Sends a masked `CLOSE` frame and shuts down the write half.
    pub async fn close(&mut self, code: &[u8]) {
        if !self.closed {
            let _ = self.send_opcode(OP_CLOSE, code).await;
            self.closed = true;
        }
        let _ = self.writer.shutdown().await;
    }

    async fn send_opcode(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket closed",
            ));
        }
        let mut mask = [0u8; 4];
        OsRng.fill_bytes(&mut mask);
        self.write_buf.clear();
        encode_frame_into(&mut self.write_buf, opcode, payload, Some(mask));
        self.writer.write_all(&self.write_buf).await?;
        self.writer.flush().await
    }
}

async fn read_payload_len<R: AsyncRead + Unpin>(reader: &mut R, short: u8) -> io::Result<usize> {
    let len: u64 = match short {
        0..=125 => u64::from(short),
        126 => u64::from(reader.read_u16().await?),
        _ => reader.read_u64().await?,
    };
    if len > MAX_MESSAGE_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WS frame exceeds maximum length",
        ));
    }
    Ok(len as usize)
}

async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    line_timeout: Duration,
) -> Result<String, WsError> {
    let mut raw = Vec::new();
    let n = timeout(line_timeout, async {
        let mut total = 0usize;
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                return Ok::<usize, io::Error>(total);
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if total + take > MAX_HEADER_LINE_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WS upgrade header line too long",
                    ));
                }
                raw.extend_from_slice(&available[..take]);
                reader.consume(take);
                return Ok(total + take);
            }
            let len = available.len();
            if total + len > MAX_HEADER_LINE_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WS upgrade header line too long",
                ));
            }
            raw.extend_from_slice(available);
            reader.consume(len);
            total += len;
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WS upgrade header timed out"))??;

    if n == 0 {
        return Ok(String::new());
    }
    while matches!(raw.last(), Some(b'\r' | b'\n')) {
        raw.pop();
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}
