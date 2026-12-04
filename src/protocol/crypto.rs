//! Secretless Obfuscated2 handshake parsing, relay init generation, and
//! in-place AES-256-CTR transport re-encryption.
//!
//! Only the outer transport obfuscation is removed and re-applied; inner
//! MTProto end-to-end / server encryption is never touched.

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use rand::{rngs::OsRng, RngCore};

use super::{
    is_reserved_handshake, Protocol, DC_IDX_POS, HANDSHAKE_LEN, IV_LEN, KEY_LEN, PREKEY_IV_LEN,
    PROTO_TAG_POS, SKIP_LEN,
};

/// AES-256 in big-endian 128-bit counter mode (matching OpenSSL `EVP_aes_256_ctr`).
pub type AesCtr = ctr::Ctr128BE<Aes256>;

/// Parsed transparent (secretless) Obfuscated2 client handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHandshake {
    /// Raw signed 16-bit little-endian DC index (negative = media, `|dc| >= 10000` = test).
    pub raw_dc_idx: i16,
    /// Absolute value of `raw_dc_idx`.
    pub dc_id: u16,
    /// `true` when `raw_dc_idx < 0`.
    pub is_media: bool,
    /// Negotiated MTProto framing protocol.
    pub protocol: Protocol,
    /// Raw 48-byte `[prekey (32) || iv (16)]` slice extracted from handshake bytes `8..56`.
    pub prekey_iv: [u8; PREKEY_IV_LEN],
}

/// Four independent AES-256-CTR stream cipher states for bidirectional re-encryption.
pub struct CryptoCtx {
    /// Decrypts bytes arriving from the local LAN Telegram client.
    pub clt_dec: AesCtr,
    /// Encrypts bytes sent back to the local LAN Telegram client.
    pub clt_enc: AesCtr,
    /// Encrypts bytes forwarded upstream to the Telegram gateway.
    pub tg_enc: AesCtr,
    /// Decrypts bytes received upstream from the Telegram gateway.
    pub tg_dec: AesCtr,
}

impl CryptoCtx {
    /// Splits the context into independent uplink (`client -> tg`) and downlink
    /// (`tg -> client`) cipher pairs for concurrent bidirectional tasks.
    #[must_use]
    pub fn into_halves(self) -> (UplinkCipher, DownlinkCipher) {
        (
            UplinkCipher {
                clt_dec: self.clt_dec,
                tg_enc: self.tg_enc,
            },
            DownlinkCipher {
                tg_dec: self.tg_dec,
                clt_enc: self.clt_enc,
            },
        )
    }
}

/// Uplink (`client -> telegram`) stream cipher pair.
pub struct UplinkCipher {
    /// Client-to-proxy decryptor.
    pub clt_dec: AesCtr,
    /// Proxy-to-Telegram encryptor.
    pub tg_enc: AesCtr,
}

impl UplinkCipher {
    /// Decrypts `buf` in place from the client stream and writes the re-encrypted
    /// upstream bytes into `reencrypted` (resizing it to `buf.len()`).
    ///
    /// After returning, `buf` holds the decrypted transport-layer stream (needed
    /// by [`crate::protocol::splitter::MsgSplitter`] to inspect packet length
    /// headers) while `reencrypted` holds the upstream ciphertext.
    pub fn decrypt_and_reencrypt(&mut self, buf: &mut [u8], reencrypted: &mut Vec<u8>) {
        self.clt_dec.apply_keystream(buf);
        reencrypted.clear();
        reencrypted.extend_from_slice(buf);
        self.tg_enc.apply_keystream(reencrypted);
    }

    /// Re-encrypts `buf` completely in place when plaintext packet headers are not needed.
    pub fn reencrypt_in_place(&mut self, buf: &mut [u8]) {
        self.clt_dec.apply_keystream(buf);
        self.tg_enc.apply_keystream(buf);
    }
}

/// Downlink (`telegram -> client`) stream cipher pair.
pub struct DownlinkCipher {
    /// Telegram-to-proxy decryptor.
    pub tg_dec: AesCtr,
    /// Proxy-to-client encryptor.
    pub clt_enc: AesCtr,
}

impl DownlinkCipher {
    /// Re-encrypts `buf` in place from the upstream stream to the client stream.
    pub fn reencrypt_in_place(&mut self, buf: &mut [u8]) {
        self.tg_dec.apply_keystream(buf);
        self.clt_enc.apply_keystream(buf);
    }
}

fn new_aes_ctr(key: &[u8], iv: &[u8]) -> AesCtr {
    debug_assert_eq!(key.len(), KEY_LEN);
    debug_assert_eq!(iv.len(), IV_LEN);
    let key_arr: &[u8; KEY_LEN] = key.try_into().expect("AES-256 key length is 32");
    let iv_arr: &[u8; IV_LEN] = iv.try_into().expect("AES-CTR IV length is 16");
    AesCtr::new(key_arr.into(), iv_arr.into())
}

/// Attempts to parse a transparent (secretless) 64-byte Obfuscated2 handshake.
///
/// Returns `None` when `handshake` is shorter than 64 bytes or does not decrypt
/// to one of the three supported MTProto protocol tags (`0xef`, `0xee`, `0xdd`).
///
/// # Examples
/// ```
/// use tg_re_proxy_rs::protocol::crypto::{generate_relay_init, try_handshake};
/// use tg_re_proxy_rs::protocol::Protocol;
///
/// let hs = generate_relay_init(Protocol::Intermediate, -4);
/// let parsed = try_handshake(&hs).expect("valid handshake");
/// assert_eq!(parsed.dc_id, 4);
/// assert!(parsed.is_media);
/// assert_eq!(parsed.protocol, Protocol::Intermediate);
/// assert_eq!(&parsed.prekey_iv[..], &hs[8..56]);
/// ```
#[must_use]
pub fn try_handshake(handshake: &[u8]) -> Option<ClientHandshake> {
    if handshake.len() < HANDSHAKE_LEN {
        return None;
    }

    let mut prekey_iv = [0u8; PREKEY_IV_LEN];
    prekey_iv.copy_from_slice(&handshake[SKIP_LEN..SKIP_LEN + PREKEY_IV_LEN]);

    let mut decrypted = [0u8; HANDSHAKE_LEN];
    decrypted.copy_from_slice(&handshake[..HANDSHAKE_LEN]);
    let mut dec = new_aes_ctr(&prekey_iv[..KEY_LEN], &prekey_iv[KEY_LEN..]);
    dec.apply_keystream(&mut decrypted);

    let tag = [
        decrypted[PROTO_TAG_POS],
        decrypted[PROTO_TAG_POS + 1],
        decrypted[PROTO_TAG_POS + 2],
        decrypted[PROTO_TAG_POS + 3],
    ];
    let protocol = Protocol::from_tag(tag)?;

    let raw_dc_idx = i16::from_le_bytes([decrypted[DC_IDX_POS], decrypted[DC_IDX_POS + 1]]);
    let dc_id = raw_dc_idx.unsigned_abs();
    let is_media = raw_dc_idx < 0;

    Some(ClientHandshake {
        raw_dc_idx,
        dc_id,
        is_media,
        protocol,
        prekey_iv,
    })
}

/// Generates a fresh, cryptographically random secretless Obfuscated2 handshake
/// for the upstream Telegram gateway.
#[must_use]
pub fn generate_relay_init(protocol: Protocol, dc_idx: i16) -> [u8; HANDSHAKE_LEN] {
    let mut rng = OsRng;
    generate_relay_init_with_rng(protocol, dc_idx, &mut rng)
}

/// Deterministic variant of [`generate_relay_init`] using a caller-supplied RNG
/// (for unit, property, and A/B differential parity tests).
#[must_use]
pub fn generate_relay_init_with_rng<R: RngCore>(
    protocol: Protocol,
    dc_idx: i16,
    rng: &mut R,
) -> [u8; HANDSHAKE_LEN] {
    let mut rnd = [0u8; HANDSHAKE_LEN];
    loop {
        rng.fill_bytes(&mut rnd);
        if !is_reserved_handshake(&rnd) {
            break;
        }
    }

    let mut tail_plain = [0u8; 8];
    tail_plain[0..4].copy_from_slice(&protocol.tag());
    tail_plain[4..6].copy_from_slice(&dc_idx.to_le_bytes());
    rng.fill_bytes(&mut tail_plain[6..8]);

    let mut keystream = [0u8; HANDSHAKE_LEN];
    let mut enc = new_aes_ctr(
        &rnd[SKIP_LEN..SKIP_LEN + KEY_LEN],
        &rnd[SKIP_LEN + KEY_LEN..SKIP_LEN + PREKEY_IV_LEN],
    );
    enc.apply_keystream(&mut keystream);

    let mut result = rnd;
    for i in 0..8 {
        result[PROTO_TAG_POS + i] = tail_plain[i] ^ keystream[PROTO_TAG_POS + i];
    }
    result
}

/// Builds the 4-cipher re-encryption context for a secretless transparent client
/// paired with a freshly generated upstream `relay_init`.
///
/// Advances `clt_dec` and `tg_enc` past the 64-byte handshake prefix to match
/// Obfuscated2 keystream positioning.
#[must_use]
pub fn build_crypto_ctx(
    client_prekey_iv: &[u8; PREKEY_IV_LEN],
    relay_init: &[u8; HANDSHAKE_LEN],
) -> CryptoCtx {
    let mut skip = [0u8; HANDSHAKE_LEN];

    let mut clt_dec = new_aes_ctr(&client_prekey_iv[..KEY_LEN], &client_prekey_iv[KEY_LEN..]);
    clt_dec.apply_keystream(&mut skip);

    let mut clt_enc_rev = *client_prekey_iv;
    clt_enc_rev.reverse();
    let clt_enc = new_aes_ctr(&clt_enc_rev[..KEY_LEN], &clt_enc_rev[KEY_LEN..]);

    let mut relay_prekey_iv = [0u8; PREKEY_IV_LEN];
    relay_prekey_iv.copy_from_slice(&relay_init[SKIP_LEN..SKIP_LEN + PREKEY_IV_LEN]);

    let mut tg_enc = new_aes_ctr(&relay_prekey_iv[..KEY_LEN], &relay_prekey_iv[KEY_LEN..]);
    skip.fill(0);
    tg_enc.apply_keystream(&mut skip);

    relay_prekey_iv.reverse();
    let tg_dec = new_aes_ctr(&relay_prekey_iv[..KEY_LEN], &relay_prekey_iv[KEY_LEN..]);

    CryptoCtx {
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preserves_plaintext_both_directions() {
        let client_hs = generate_relay_init(Protocol::Abridged, 2);
        let parsed = try_handshake(&client_hs).expect("client handshake");
        assert_eq!(parsed.dc_id, 2);
        assert!(!parsed.is_media);

        let relay_init = generate_relay_init(parsed.protocol, parsed.raw_dc_idx);
        let mut ctx = build_crypto_ctx(&parsed.prekey_iv, &relay_init);

        let mut client_up = new_aes_ctr(&client_hs[8..40], &client_hs[40..56]);
        client_up.apply_keystream(&mut [0u8; 64]);

        let payload = b"\x05hello-telegram-world";
        let mut wire_up = payload.to_vec();
        client_up.apply_keystream(&mut wire_up);

        ctx.clt_dec.apply_keystream(&mut wire_up);
        assert_eq!(&wire_up, payload);
        ctx.tg_enc.apply_keystream(&mut wire_up);

        let mut gw_dec = new_aes_ctr(&relay_init[8..40], &relay_init[40..56]);
        gw_dec.apply_keystream(&mut [0u8; 64]);
        gw_dec.apply_keystream(&mut wire_up);
        assert_eq!(&wire_up, payload);

        let mut gw_rev = [0u8; 48];
        gw_rev.copy_from_slice(&relay_init[8..56]);
        gw_rev.reverse();
        let mut gw_enc = new_aes_ctr(&gw_rev[..32], &gw_rev[32..]);

        let reply = b"\x04reply-from-tg!!";
        let mut wire_down = reply.to_vec();
        gw_enc.apply_keystream(&mut wire_down);

        ctx.tg_dec.apply_keystream(&mut wire_down);
        ctx.clt_enc.apply_keystream(&mut wire_down);

        let mut clt_rev = parsed.prekey_iv;
        clt_rev.reverse();
        let mut clt_dec_down = new_aes_ctr(&clt_rev[..32], &clt_rev[32..]);
        clt_dec_down.apply_keystream(&mut wire_down);
        assert_eq!(&wire_down, reply);
    }

    #[test]
    fn rejects_short_and_random_garbage() {
        assert!(try_handshake(&[0u8; 20]).is_none());
        assert!(try_handshake(&[0x42u8; 64]).is_none());
    }
}
