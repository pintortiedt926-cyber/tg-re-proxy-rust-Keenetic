//! MTProto transport stream splitter for aligning WebSocket binary frames
//! onto individual MTProto packet boundaries across arbitrary partial TCP reads.

use super::Protocol;

/// Maximum buffered packet size accepted by [`MsgSplitter`] before gracefully
/// falling back to raw pass-through mode (protects low-RAM routers against OOM
/// on malformed length prefixes).
pub const DEFAULT_MAX_PACKET_BYTES: usize = 16 * 1024 * 1024;

/// Stateful splitter mirroring upstream `tg_re_proxy.bridge.MsgSplitter`.
///
/// The splitter inspects decrypted transport length headers in `plain` while
/// slicing and emitting the corresponding re-encrypted upstream bytes from `chunk`.
#[derive(Debug, Clone)]
pub struct MsgSplitter {
    proto: Protocol,
    cipher_buf: Vec<u8>,
    plain_buf: Vec<u8>,
    disabled: bool,
    max_packet_bytes: usize,
}

impl MsgSplitter {
    /// Creates a new splitter for the given MTProto transport [`Protocol`].
    #[must_use]
    pub fn new(proto: Protocol) -> Self {
        Self::with_max_packet(proto, DEFAULT_MAX_PACKET_BYTES)
    }

    /// Creates a splitter with a custom upper bound on a single buffered packet.
    #[must_use]
    pub fn with_max_packet(proto: Protocol, max_packet_bytes: usize) -> Self {
        Self {
            proto,
            cipher_buf: Vec::new(),
            plain_buf: Vec::new(),
            disabled: false,
            max_packet_bytes,
        }
    }

    /// Returns `true` if splitting was disabled after encountering an invalid
    /// (zero or oversized) packet header.
    #[must_use]
    pub fn is_disabled(&self) -> bool {
        self.disabled
    }

    /// Feeds equally sized `chunk` (re-encrypted upstream bytes) and `plain`
    /// (decrypted transport bytes) slices, returning zero or more complete packet slices.
    ///
    /// # Panics
    /// Debug-asserts that `chunk.len() == plain.len()`. In release builds, if
    /// lengths ever diverge, disables splitting and passes `chunk` through untouched.
    ///
    /// # Examples
    /// ```
    /// use tg_re_proxy_rs::protocol::splitter::MsgSplitter;
    /// use tg_re_proxy_rs::protocol::Protocol;
    ///
    /// let mut s = MsgSplitter::new(Protocol::Abridged);
    /// let plain = [0x01, b'a', b'b', b'c', b'd'];
    /// let cipher = [0x10, 0x20, 0x30, 0x40, 0x50];
    /// assert!(s.split(&cipher[..2], &plain[..2]).is_empty());
    /// assert_eq!(s.split(&cipher[2..], &plain[2..]), vec![cipher.to_vec()]);
    /// ```
    pub fn split(&mut self, chunk: &[u8], plain: &[u8]) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        debug_assert_eq!(chunk.len(), plain.len());
        if self.disabled || chunk.len() != plain.len() {
            self.disabled = true;
            return self.passthrough_with(chunk);
        }

        self.cipher_buf.extend_from_slice(chunk);
        self.plain_buf.extend_from_slice(plain);

        let mut parts = Vec::new();
        let mut offset = 0usize;
        let buf_len = self.cipher_buf.len();

        while offset < buf_len {
            let avail = buf_len - offset;
            match self.next_packet_len(offset, avail) {
                PacketLen::Incomplete => break,
                PacketLen::Invalid => {
                    parts.push(self.cipher_buf[offset..].to_vec());
                    offset = buf_len;
                    self.disabled = true;
                    break;
                }
                PacketLen::Complete(packet_len) => {
                    parts.push(self.cipher_buf[offset..offset + packet_len].to_vec());
                    offset += packet_len;
                }
            }
        }

        if offset == buf_len {
            self.cipher_buf.clear();
            self.plain_buf.clear();
        } else if offset > 0 {
            self.cipher_buf.drain(..offset);
            self.plain_buf.drain(..offset);
        }

        parts
    }

    /// Flushes any remaining buffered partial bytes once (typically on client EOF).
    pub fn flush(&mut self) -> Option<Vec<u8>> {
        if self.cipher_buf.is_empty() {
            return None;
        }
        self.plain_buf.clear();
        Some(std::mem::take(&mut self.cipher_buf))
    }

    fn passthrough_with(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        if self.cipher_buf.is_empty() {
            return vec![chunk.to_vec()];
        }
        self.plain_buf.clear();
        let mut out = std::mem::take(&mut self.cipher_buf);
        out.extend_from_slice(chunk);
        vec![out]
    }

    fn next_packet_len(&self, offset: usize, avail: usize) -> PacketLen {
        if avail == 0 {
            return PacketLen::Incomplete;
        }
        match self.proto {
            Protocol::Abridged => self.next_abridged_len(offset, avail),
            Protocol::Intermediate | Protocol::PaddedIntermediate => {
                self.next_intermediate_len(offset, avail)
            }
        }
    }

    fn next_abridged_len(&self, offset: usize, avail: usize) -> PacketLen {
        let first = self.plain_buf[offset];
        let (header_len, payload_len) = if first == 0x7f || first == 0xff {
            if avail < 4 {
                return PacketLen::Incomplete;
            }
            let words = u32::from_le_bytes([
                self.plain_buf[offset + 1],
                self.plain_buf[offset + 2],
                self.plain_buf[offset + 3],
                0,
            ]) as usize;
            match words.checked_mul(4) {
                Some(len) => (4usize, len),
                None => return PacketLen::Invalid,
            }
        } else {
            (1usize, usize::from(first & 0x7f) * 4)
        };

        self.check_packet_len(header_len, payload_len, avail)
    }

    fn next_intermediate_len(&self, offset: usize, avail: usize) -> PacketLen {
        if avail < 4 {
            return PacketLen::Incomplete;
        }
        let raw = u32::from_le_bytes([
            self.plain_buf[offset],
            self.plain_buf[offset + 1],
            self.plain_buf[offset + 2],
            self.plain_buf[offset + 3],
        ]);
        let payload_len = (raw & 0x7fff_ffff) as usize;
        self.check_packet_len(4, payload_len, avail)
    }

    fn check_packet_len(&self, header_len: usize, payload_len: usize, avail: usize) -> PacketLen {
        if payload_len == 0 {
            return PacketLen::Invalid;
        }
        let Some(packet_len) = header_len.checked_add(payload_len) else {
            return PacketLen::Invalid;
        };
        if packet_len > self.max_packet_bytes {
            return PacketLen::Invalid;
        }
        if avail < packet_len {
            PacketLen::Incomplete
        } else {
            PacketLen::Complete(packet_len)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PacketLen {
    Incomplete,
    Invalid,
    Complete(usize),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abridged(payload: &[u8]) -> Vec<u8> {
        let words = payload.len() / 4;
        let mut out = Vec::new();
        if words < 0x7f {
            out.push(words as u8);
        } else {
            out.push(0x7f);
            out.extend_from_slice(&(words as u32).to_le_bytes()[..3]);
        }
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn abridged_extended_and_quick_ack_split() {
        let mut p1 = abridged(&vec![0xaa; 4 * 0x80]);
        p1[0] |= 0x80; // quick-ack bit -> 0xff
        let p2 = abridged(b"1234");
        let mut plain = p1.clone();
        plain.extend_from_slice(&p2);
        let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();

        let mut s = MsgSplitter::new(Protocol::Abridged);
        let mut out = Vec::new();
        for i in 0..plain.len() {
            out.extend(s.split(&cipher[i..i + 1], &plain[i..i + 1]));
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].len(), p1.len());
        assert_eq!(out[1].len(), p2.len());
        assert_eq!(out.concat(), cipher);
    }

    #[test]
    fn oversize_header_disables_splitting() {
        let mut s = MsgSplitter::with_max_packet(Protocol::Intermediate, 64);
        let mut plain = (128u32).to_le_bytes().to_vec();
        plain.extend_from_slice(b"rest");
        let parts = s.split(&plain, &plain);
        assert_eq!(parts, vec![plain]);
        assert!(s.is_disabled());
    }
}
