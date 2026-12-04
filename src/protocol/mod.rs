//! Core MTProto transport constants, protocol tags, and DC routing helpers.

pub mod crypto;
pub mod native_frame;
pub mod splitter;

use std::net::Ipv4Addr;

/// Length of an Obfuscated2 transport handshake in bytes.
pub const HANDSHAKE_LEN: usize = 64;
/// Leading random prefix skipped before the AES-256 prekey inside the handshake.
pub const SKIP_LEN: usize = 8;
/// Length of the AES-256 key / prekey in bytes.
pub const KEY_LEN: usize = 32;
/// Length of the AES-CTR initial counter (IV) in bytes.
pub const IV_LEN: usize = 16;
/// Combined length of prekey + IV inside the Obfuscated2 handshake (`32 + 16 = 48`).
pub const PREKEY_IV_LEN: usize = KEY_LEN + IV_LEN;
/// Offset of the 4-byte decrypted transport protocol tag inside the handshake.
pub const PROTO_TAG_POS: usize = 56;
/// Offset of the signed 16-bit little-endian DC index inside the handshake.
pub const DC_IDX_POS: usize = 60;

/// Abridged transport protocol tag (`0xefefefef`).
pub const PROTO_TAG_ABRIDGED: [u8; 4] = [0xef; 4];
/// Intermediate transport protocol tag (`0xeeeeeeee`).
pub const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xee; 4];
/// Padded intermediate ("secure") transport protocol tag (`0xdddddddd`).
pub const PROTO_TAG_SECURE: [u8; 4] = [0xdd; 4];

/// WebSocket endpoint path for production Telegram datacenters.
pub const WS_PATH: &str = "/apiws";
/// WebSocket endpoint path for test Telegram datacenters.
pub const WS_PATH_TEST: &str = "/apiws_test";

/// Special Telegram CDN/shard datacenter that shares DC2's WebSocket hostname
/// while preserving `dc_idx = ±203` in the MTProto Obfuscated2 handshake.
pub const DC_SPECIAL_203: u16 = 203;

/// Offset used by Telegram clients to denote test datacenters (`abs(dc_idx) >= 10000`).
pub const TEST_DC_OFFSET: u16 = 10_000;

/// Production datacenter fallback IPv4 addresses (from upstream `tg_re_proxy/utils.py`).
pub const DC_DEFAULT_IPS: &[(u16, Ipv4Addr)] = &[
    (1, Ipv4Addr::new(149, 154, 175, 50)),
    (2, Ipv4Addr::new(149, 154, 167, 51)),
    (3, Ipv4Addr::new(149, 154, 175, 100)),
    (4, Ipv4Addr::new(149, 154, 167, 91)),
    (5, Ipv4Addr::new(149, 154, 171, 5)),
    (203, Ipv4Addr::new(91, 105, 192, 100)),
];

/// Test datacenter fallback IPv4 addresses.
pub const DC_TEST_IPS: &[(u16, Ipv4Addr)] = &[
    (1, Ipv4Addr::new(149, 154, 175, 10)),
    (2, Ipv4Addr::new(149, 154, 167, 40)),
    (3, Ipv4Addr::new(149, 154, 175, 117)),
];

/// Known production datacenter identifiers initialized in [`crate::balancer::DomainBalancer`].
pub const KNOWN_DCS: &[u16] = &[1, 2, 3, 4, 5, 203];

/// Supported MTProto TCP transport framing modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// Abridged (`0xefefefef`): 1-byte or 4-byte (`0x7f` prefix) length in 4-byte words.
    Abridged,
    /// Intermediate (`0xeeeeeeee`): 4-byte little-endian length in bytes.
    Intermediate,
    /// Padded intermediate (`0xdddddddd`): 4-byte LE length plus random trailing padding.
    PaddedIntermediate,
}

impl Protocol {
    /// Returns the 4-byte wire tag written at offset 56 of the Obfuscated2 handshake.
    #[must_use]
    pub const fn tag(self) -> [u8; 4] {
        match self {
            Self::Abridged => PROTO_TAG_ABRIDGED,
            Self::Intermediate => PROTO_TAG_INTERMEDIATE,
            Self::PaddedIntermediate => PROTO_TAG_SECURE,
        }
    }

    /// Recognizes a supported MTProto transport tag from 4 decrypted handshake bytes.
    ///
    /// # Examples
    /// ```
    /// use tg_re_proxy_rs::protocol::Protocol;
    /// assert_eq!(Protocol::from_tag([0xef; 4]), Some(Protocol::Abridged));
    /// assert_eq!(Protocol::from_tag([0xee; 4]), Some(Protocol::Intermediate));
    /// assert_eq!(Protocol::from_tag([0xdd; 4]), Some(Protocol::PaddedIntermediate));
    /// assert_eq!(Protocol::from_tag([0x00; 4]), None);
    /// ```
    #[must_use]
    pub const fn from_tag(tag: [u8; 4]) -> Option<Self> {
        match tag {
            PROTO_TAG_ABRIDGED => Some(Self::Abridged),
            PROTO_TAG_INTERMEDIATE => Some(Self::Intermediate),
            PROTO_TAG_SECURE => Some(Self::PaddedIntermediate),
            _ => None,
        }
    }
}

/// Checks whether a 64-byte candidate handshake begins with any reserved byte
/// pattern prohibited by Telegram's Obfuscated2 specification.
#[must_use]
pub fn is_reserved_handshake(handshake: &[u8; HANDSHAKE_LEN]) -> bool {
    handshake[0] == 0xef
        || matches!(
            &handshake[..4],
            b"HEAD"
                | b"POST"
                | b"GET "
                | b"OPTI"
                | [0xee, 0xee, 0xee, 0xee]
                | [0xdd, 0xdd, 0xdd, 0xdd]
                | [0x16, 0x03, 0x01, 0x02]
        )
        || handshake[4..8] == [0u8; 4]
}

/// Resolved datacenter routing attributes extracted from an Obfuscated2 handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RouteTarget {
    /// Positive datacenter identifier with the `10000` test offset stripped (e.g. `2`, `4`, `203`).
    pub dc: u16,
    /// `true` when the client requested a media download/upload connection (`dc_idx < 0`).
    pub is_media: bool,
    /// `true` when either `abs(raw_dc_idx) >= 10000` or `force_test_dc` is set.
    pub is_test_dc: bool,
}

impl RouteTarget {
    /// Returns the signed 16-bit DC index to embed into the fresh upstream `relay_init`.
    #[must_use]
    pub fn relay_dc_idx(self) -> i16 {
        let dc_i16 = self.dc as i16;
        if self.is_media {
            -dc_i16
        } else {
            dc_i16
        }
    }

    /// Returns the WebSocket hostname DC number (`DC203` maps to `2` for WS hostnames).
    #[must_use]
    pub const fn ws_dc(self) -> u16 {
        ws_dc_for(self.dc)
    }

    /// Returns `/apiws_test` for test DCs and `/apiws` for production DCs.
    #[must_use]
    pub const fn ws_path(self) -> &'static str {
        if self.is_test_dc {
            WS_PATH_TEST
        } else {
            WS_PATH
        }
    }

    /// Returns the default direct TCP fallback IPv4 address for this DC, if known.
    #[must_use]
    pub fn default_ip(self) -> Option<Ipv4Addr> {
        if self.is_test_dc {
            dc_test_ip(self.dc)
        } else {
            dc_default_ip(self.dc)
        }
    }
}

/// Normalizes a raw signed 16-bit DC index from an Obfuscated2 handshake.
///
/// Rejects `0` and `i16::MIN` (`-32768`, which would overflow signed 16-bit
/// negation) as well as test-offset zero (`±10000`).
///
/// # Examples
/// ```
/// use tg_re_proxy_rs::protocol::{resolve_dc, RouteTarget};
/// assert_eq!(
///     resolve_dc(-10004, false),
///     Some(RouteTarget { dc: 4, is_media: true, is_test_dc: true })
/// );
/// assert_eq!(
///     resolve_dc(203, false).map(|r| (r.ws_dc(), r.relay_dc_idx())),
///     Some((2, 203))
/// );
/// assert_eq!(resolve_dc(0, false), None);
/// assert_eq!(resolve_dc(i16::MIN, false), None);
/// ```
#[must_use]
pub fn resolve_dc(raw_dc_idx: i16, force_test_dc: bool) -> Option<RouteTarget> {
    if raw_dc_idx == 0 || raw_dc_idx == i16::MIN {
        return None;
    }
    let is_media = raw_dc_idx < 0;
    let abs_dc = raw_dc_idx.unsigned_abs();
    let (dc, had_test_offset) = if abs_dc >= TEST_DC_OFFSET {
        (abs_dc - TEST_DC_OFFSET, true)
    } else {
        (abs_dc, false)
    };
    if dc == 0 || dc > i16::MAX as u16 {
        return None;
    }
    Some(RouteTarget {
        dc,
        is_media,
        is_test_dc: force_test_dc || had_test_offset,
    })
}

/// Maps `dc == 203` to `2` for WebSocket hostname construction; leaves other DCs intact.
#[must_use]
pub const fn ws_dc_for(dc: u16) -> u16 {
    if dc == DC_SPECIAL_203 {
        2
    } else {
        dc
    }
}

/// Returns Telegram official WebSocket hostnames in preference order for `(dc, is_media)`.
///
/// # Examples
/// ```
/// use tg_re_proxy_rs::protocol::ws_domains;
/// assert_eq!(ws_domains(203, false), vec!["kws2.web.telegram.org"]);
/// assert_eq!(
///     ws_domains(4, true),
///     vec!["kws4-1.web.telegram.org", "kws4.web.telegram.org"]
/// );
/// ```
#[must_use]
pub fn ws_domains(dc: u16, is_media: bool) -> Vec<String> {
    let d = ws_dc_for(dc);
    if is_media {
        vec![
            format!("kws{d}-1.web.telegram.org"),
            format!("kws{d}.web.telegram.org"),
        ]
    } else {
        vec![format!("kws{d}.web.telegram.org")]
    }
}

/// Returns Cloudflare proxy WebSocket candidate hostnames for `(dc, is_media, base_domain)`.
#[must_use]
pub fn cf_ws_domains(dc: u16, is_media: bool, base_domain: &str) -> Vec<String> {
    let d = ws_dc_for(dc);
    if is_media {
        vec![
            format!("kws{d}-1.{base_domain}"),
            format!("kws{d}.{base_domain}"),
        ]
    } else {
        vec![format!("kws{d}.{base_domain}")]
    }
}

/// Looks up the default production IPv4 address for a DC.
#[must_use]
pub fn dc_default_ip(dc: u16) -> Option<Ipv4Addr> {
    DC_DEFAULT_IPS
        .iter()
        .find_map(|&(id, ip)| (id == dc).then_some(ip))
}

/// Looks up the default test IPv4 address for a DC.
#[must_use]
pub fn dc_test_ip(dc: u16) -> Option<Ipv4Addr> {
    DC_TEST_IPS
        .iter()
        .find_map(|&(id, ip)| (id == dc).then_some(ip))
}
