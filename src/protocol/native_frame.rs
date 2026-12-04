//! Native MTProto packet framing used by the Cloudflare HTTP/2 media multiplexer.
//!
//! Matches upstream `tg_re_proxy/cf_h2.py` (`_read_packet` and `_encode_reply`),
//! including Apple/Android extended plaintext padding (up to 256 bytes),
//! 16-byte-aligned ciphertext padding (up to 15 bytes), quick-ack flags, and
//! 4-byte negative little-endian transport error codes (`-403`, `-404`, `-429`, `-444`).

use ctr::cipher::StreamCipher;
use rand::{rngs::OsRng, RngCore};
use std::fmt;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

use super::Protocol;

/// Maximum unpadded MTProto packet size over HTTP/2 (`4 MiB`).
pub const MAX_PACKET: usize = 4 * 1024 * 1024;
/// Minimum valid incoming MTProto packet body length in bytes.
pub const MIN_PACKET: usize = 24;
/// Maximum trailing padding allowed on unencrypted (`auth_key_id == 0`) padded packets.
pub const MAX_PLAIN_PADDING: usize = 256;
/// Maximum trailing padding allowed on encrypted padded packets (`0..=15`).
pub const MAX_CIPHER_PADDING: usize = 15;

/// Errors raised while decoding or encoding native MTProto HTTP/2 frames.
#[derive(Debug)]
pub enum FrameError {
    /// Underlying async stream I/O error or unexpected EOF.
    Io(io::Error),
    /// Invalid frame header length, padding bounds, or 4-byte alignment.
    Protocol(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "native frame I/O error: {err}"),
            Self::Protocol(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Decoded native MTProto packet ready for `POST /api`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePacket {
    /// Unpadded, 4-byte aligned MTProto payload (`24..=MAX_PACKET` bytes).
    pub body: Vec<u8>,
    /// Whether the quick-ack flag bit was set in the transport header.
    pub quick: bool,
}

/// Reads and decrypts a single native MTProto frame from `reader` using `decryptor`.
///
/// Validates the header length *before* reading the body so oversized frames are
/// rejected immediately without allocating memory.
pub async fn read_native_packet<R, C>(
    reader: &mut R,
    decryptor: &mut C,
    proto: Protocol,
) -> Result<NativePacket, FrameError>
where
    R: AsyncRead + Unpin,
    C: StreamCipher,
{
    let (quick, length) = match proto {
        Protocol::Abridged => {
            let mut first = [0u8; 1];
            reader.read_exact(&mut first).await?;
            decryptor.apply_keystream(&mut first);
            let quick = (first[0] & 0x80) != 0;
            let mut words = u32::from(first[0] & 0x7f);
            if words == 0x7f {
                let mut ext = [0u8; 3];
                reader.read_exact(&mut ext).await?;
                decryptor.apply_keystream(&mut ext);
                words = u32::from_le_bytes([ext[0], ext[1], ext[2], 0]);
            }
            let len = (words as usize)
                .checked_mul(4)
                .ok_or_else(|| FrameError::Protocol("abridged packet length overflow".into()))?;
            (quick, len)
        }
        Protocol::Intermediate | Protocol::PaddedIntermediate => {
            let mut hdr = [0u8; 4];
            reader.read_exact(&mut hdr).await?;
            decryptor.apply_keystream(&mut hdr);
            let value = u32::from_le_bytes(hdr);
            let quick = (value & 0x8000_0000) != 0;
            let len = (value & 0x7fff_ffff) as usize;
            (quick, len)
        }
    };

    let max_frame = max_frame_len(proto);
    if !(MIN_PACKET..=max_frame).contains(&length) {
        return Err(FrameError::Protocol(format!(
            "native packet length outside supported range: {length}"
        )));
    }

    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).await?;
    decryptor.apply_keystream(&mut body);

    let stripped = strip_and_validate_body(body, proto)?;
    Ok(NativePacket {
        body: stripped,
        quick,
    })
}

/// Validates and strips padding from an already-decrypted native packet body.
pub fn strip_and_validate_body(mut body: Vec<u8>, proto: Protocol) -> Result<Vec<u8>, FrameError> {
    let length = body.len();
    let max_frame = max_frame_len(proto);
    if !(MIN_PACKET..=max_frame).contains(&length) {
        return Err(FrameError::Protocol(format!(
            "native packet length outside supported range: {length}"
        )));
    }

    if proto == Protocol::PaddedIntermediate {
        let (packet_length, max_padding) = if body[..8] == [0u8; 8] {
            let msg_len = u32::from_le_bytes([body[16], body[17], body[18], body[19]]) as usize;
            let total = 20usize
                .checked_add(msg_len)
                .ok_or_else(|| FrameError::Protocol("plaintext message length overflow".into()))?;
            (total, MAX_PLAIN_PADDING)
        } else {
            let aligned = MIN_PACKET + ((length - MIN_PACKET) / 16) * 16;
            (aligned, MAX_CIPHER_PADDING)
        };

        if !(MIN_PACKET..=length).contains(&packet_length) {
            return Err(FrameError::Protocol(format!(
                "invalid padded native packet: frame={length} packet={packet_length}"
            )));
        }
        let padding = length - packet_length;
        if padding > max_padding {
            return Err(FrameError::Protocol(format!(
                "invalid padded native packet: padding={padding} limit={max_padding}"
            )));
        }
        body.truncate(packet_length);
    }

    if body.len() % 4 != 0 || body.len() > MAX_PACKET {
        return Err(FrameError::Protocol(
            "invalid native packet alignment or size".into(),
        ));
    }
    Ok(body)
}

/// Returns the maximum accepted wire frame payload length for `proto`.
#[must_use]
pub const fn max_frame_len(proto: Protocol) -> usize {
    match proto {
        Protocol::PaddedIntermediate => MAX_PACKET + MAX_PLAIN_PADDING,
        Protocol::Abridged | Protocol::Intermediate => MAX_PACKET,
    }
}

/// Encodes an HTTP `/api` MTProto reply (including 4-byte negative transport
/// error codes) back into the client's native transport framing.
///
/// # Errors
/// Returns [`FrameError::Protocol`] if `body` is empty, not 4-byte aligned, or
/// exceeds [`MAX_PACKET`].
pub fn encode_native_reply(body: &[u8], proto: Protocol) -> Result<Vec<u8>, FrameError> {
    let mut rng = OsRng;
    encode_native_reply_with_rng(body, proto, &mut rng)
}

/// Deterministic variant of [`encode_native_reply`] using a caller-supplied RNG
/// for the `0..=3` random padding bytes appended in `PaddedIntermediate` mode.
///
/// # Examples
/// ```
/// use tg_re_proxy_rs::protocol::native_frame::encode_native_reply_with_rng;
/// use tg_re_proxy_rs::protocol::Protocol;
/// use rand::rngs::StdRng;
/// use rand::SeedableRng;
///
/// let mut rng = StdRng::seed_from_u64(1);
/// let err = (-404i32).to_le_bytes();
/// let framed = encode_native_reply_with_rng(&err, Protocol::Intermediate, &mut rng).unwrap();
/// assert_eq!(&framed[..4], &4u32.to_le_bytes());
/// assert_eq!(&framed[4..8], &err);
/// ```
pub fn encode_native_reply_with_rng<R: RngCore>(
    body: &[u8],
    proto: Protocol,
    rng: &mut R,
) -> Result<Vec<u8>, FrameError> {
    if body.is_empty() || body.len() % 4 != 0 || body.len() > MAX_PACKET {
        return Err(FrameError::Protocol(format!(
            "invalid HTTP MTProto response length: {}",
            body.len()
        )));
    }
    match proto {
        Protocol::Abridged => {
            let words = body.len() / 4;
            let mut out = Vec::with_capacity(4 + body.len());
            if words < 0x7f {
                out.push(words as u8);
            } else {
                out.push(0x7f);
                out.extend_from_slice(&(words as u32).to_le_bytes()[..3]);
            }
            out.extend_from_slice(body);
            Ok(out)
        }
        Protocol::Intermediate => {
            let mut out = Vec::with_capacity(4 + body.len());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(body);
            Ok(out)
        }
        Protocol::PaddedIntermediate => {
            let mut sel = [0u8; 1];
            rng.fill_bytes(&mut sel);
            let pad_len = usize::from(sel[0] % 4);
            let mut pad = [0u8; 3];
            if pad_len > 0 {
                rng.fill_bytes(&mut pad[..pad_len]);
            }
            let mut out = Vec::with_capacity(4 + body.len() + pad_len);
            out.extend_from_slice(&((body.len() + pad_len) as u32).to_le_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(&pad[..pad_len]);
            Ok(out)
        }
    }
}

/// Returns `Some(code)` if `body` is a 4-byte negative little-endian MTProto
/// transport error code (e.g. `-404`).
#[must_use]
pub fn decode_transport_error(body: &[u8]) -> Option<i32> {
    if body.len() == 4 {
        let code = i32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        if code < 0 {
            return Some(code);
        }
    }
    None
}

/// Returns `true` when `body` begins with an all-zero 8-byte `auth_key_id`
/// (unencrypted MTProto handshake / key exchange packet that MUST never be replayed).
#[must_use]
pub fn is_plaintext_mtproto(body: &[u8]) -> bool {
    body.len() >= 8 && body[..8] == [0u8; 8]
}
