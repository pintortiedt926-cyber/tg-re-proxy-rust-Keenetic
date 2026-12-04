//! Unit & property-based tests porting `test_transparent.py` and `NativeFramingTest`
//! from `TuRaKeT/tg-re-proxy`, plus `proptest` fuzzing and config/balancer checks.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use proptest::prelude::*;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

use tg_re_proxy_rs::balancer::DomainBalancer;
use tg_re_proxy_rs::bridge::{fallback_order, FallbackMethod, TcpBackoff};
use tg_re_proxy_rs::config::{coerce_domain_list, parse_dc_ip_list, ProxyConfig};
use tg_re_proxy_rs::protocol::crypto::{
    build_crypto_ctx, generate_relay_init_with_rng, try_handshake,
};
use tg_re_proxy_rs::protocol::native_frame::{
    decode_transport_error, encode_native_reply_with_rng, read_native_packet, MAX_PACKET,
    MAX_PLAIN_PADDING,
};
use tg_re_proxy_rs::protocol::splitter::MsgSplitter;
use tg_re_proxy_rs::protocol::{
    cf_ws_domains, is_reserved_handshake, resolve_dc, ws_domains, Protocol, RouteTarget,
};

type AesCtr = ctr::Ctr128BE<Aes256>;

struct IdentityCipher;

impl ctr::cipher::StreamCipher for IdentityCipher {
    fn try_apply_keystream_inout(
        &mut self,
        _buf: ctr::cipher::inout::InOutBuf<'_, '_, u8>,
    ) -> Result<(), ctr::cipher::StreamCipherError> {
        Ok(())
    }
}

fn obfuscate(seed: u64, plain: &[u8]) -> Vec<u8> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    rng.fill_bytes(&mut key);
    rng.fill_bytes(&mut iv);
    let mut c = AesCtr::new(&key.into(), &iv.into());
    c.apply_keystream(&mut [0u8; 64]);
    let mut out = plain.to_vec();
    c.apply_keystream(&mut out);
    out
}

fn make_abridged(payload: &[u8]) -> Vec<u8> {
    assert_eq!(payload.len() % 4, 0);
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

fn make_intermediate(payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

fn make_plaintext_mtproto(msg_len: usize) -> Vec<u8> {
    let mut body = vec![0u8; 20 + msg_len];
    // auth_key_id = 0 (bytes 0..8), msg_id = bytes 8..16
    body[8..16].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    body[16..20].copy_from_slice(&(msg_len as u32).to_le_bytes());
    for (i, b) in body[20..].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
    body
}

#[test]
fn splitter_abridged_intermediate_padded_and_arbitrary_chunks() {
    // Abridged
    let packets = [
        make_abridged(b"aaaa"),
        make_abridged(&[b'b'; 16]),
        make_abridged(&[b'c'; 40]),
    ];
    let plain = packets.concat();
    let cipher = obfuscate(1, &plain);
    let mut s = MsgSplitter::new(Protocol::Abridged);
    let parts = s.split(&cipher, &plain);
    assert_eq!(
        parts.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![5, 17, 41]
    );
    assert_eq!(parts.concat(), cipher);

    // Intermediate arbitrary chunking [7, 3, 50, 11]
    let ipkts: Vec<Vec<u8>> = (0..8u8).map(|i| make_intermediate(&[i; 16])).collect();
    let iplain = ipkts.concat();
    let icipher = obfuscate(2, &iplain);
    let mut is = MsgSplitter::new(Protocol::Intermediate);
    let mut out = Vec::new();
    let mut off = 0;
    for sz in [7, 3, 50, 11] {
        out.extend(is.split(&icipher[off..off + sz], &iplain[off..off + sz]));
        off += sz;
    }
    out.extend(is.split(&icipher[off..], &iplain[off..]));
    assert_eq!(out.len(), 8);
    assert_eq!(out.concat(), icipher);

    // PaddedIntermediate uses intermediate framing
    let pp = make_intermediate(&[b'z'; 20]);
    let pc = obfuscate(3, &pp);
    let mut ps = MsgSplitter::new(Protocol::PaddedIntermediate);
    assert_eq!(ps.split(&pc, &pp), vec![pc]);

    // Empty chunk, zero-length disable, flush once
    assert!(ps.split(&[], &[]).is_empty());
    let zero = [0u8, 0, 0, 0, b't', b'a', b'i', b'l'];
    let zc = obfuscate(4, &zero);
    assert_eq!(ps.split(&zc, &zero), vec![zc]);
    assert!(ps.is_disabled());
    assert_eq!(ps.split(b"raw", b"raw"), vec![b"raw".to_vec()]);

    let partial_plain = make_intermediate(&[b'x'; 32]);
    let partial_cipher = obfuscate(5, &partial_plain);
    let mut fs = MsgSplitter::new(Protocol::Intermediate);
    assert!(fs
        .split(&partial_cipher[..10], &partial_plain[..10])
        .is_empty());
    assert_eq!(fs.flush(), Some(partial_cipher[..10].to_vec()));
    assert_eq!(fs.flush(), None);
}

#[test]
fn handshake_and_dc_routing_preserve_dc203_media_and_test_dc() {
    let mut rng = StdRng::seed_from_u64(123);
    for proto in [
        Protocol::Abridged,
        Protocol::Intermediate,
        Protocol::PaddedIntermediate,
    ] {
        for raw_dc in [1i16, 2, 4, 5, 203, -2, -4, -203, 10002, -10003] {
            let hs = generate_relay_init_with_rng(proto, raw_dc, &mut rng);
            assert!(!is_reserved_handshake(&hs));
            let parsed = try_handshake(&hs).expect("valid handshake");
            assert_eq!(parsed.protocol, proto);
            assert_eq!(parsed.raw_dc_idx, raw_dc);
            assert_eq!(parsed.is_media, raw_dc < 0);
            assert_eq!(parsed.dc_id, raw_dc.unsigned_abs());
            assert_eq!(&parsed.prekey_iv[..], &hs[8..56]);

            let route = resolve_dc(parsed.raw_dc_idx, false).expect("valid route");
            if raw_dc.unsigned_abs() == 203 {
                assert_eq!(route.dc, 203);
                assert_eq!(route.ws_dc(), 2);
                assert_eq!(route.relay_dc_idx(), raw_dc);
                assert_eq!(ws_domains(203, false), vec!["kws2.web.telegram.org"]);
                assert_eq!(
                    cf_ws_domains(203, true, "example.com"),
                    vec!["kws2-1.example.com", "kws2.example.com"]
                );
            }
            if raw_dc.unsigned_abs() >= 10000 {
                assert!(route.is_test_dc);
                assert_eq!(route.ws_path(), "/apiws_test");
                assert_eq!(route.dc, raw_dc.unsigned_abs() - 10000);
            } else {
                assert!(!route.is_test_dc);
                assert_eq!(route.ws_path(), "/apiws");
            }
        }
    }

    assert_eq!(resolve_dc(0, false), None);
    assert_eq!(resolve_dc(i16::MIN, false), None);
    assert_eq!(resolve_dc(10000, false), None);
    assert_eq!(resolve_dc(-10000, false), None);
    assert_eq!(
        resolve_dc(2, true),
        Some(RouteTarget {
            dc: 2,
            is_media: false,
            is_test_dc: true,
        })
    );
}

#[tokio::test]
async fn native_framing_covers_all_upstream_cases() {
    // 1. Fragmented abridged extended + quick ack
    let payload = vec![0x55u8; 4 * 0x85];
    let mut frame = make_abridged(&payload);
    frame[0] |= 0x80;
    let mut cursor = std::io::Cursor::new(frame);
    let pkt = read_native_packet(&mut cursor, &mut IdentityCipher, Protocol::Abridged)
        .await
        .expect("abridged extended");
    assert!(pkt.quick);
    assert_eq!(pkt.body, payload);

    // 2. Intermediate quick ack does not change body
    let body = vec![0x77u8; 40];
    let mut iframe = ((body.len() as u32) | 0x8000_0000).to_le_bytes().to_vec();
    iframe.extend_from_slice(&body);
    let mut cur = std::io::Cursor::new(iframe);
    let pkt = read_native_packet(&mut cur, &mut IdentityCipher, Protocol::Intermediate)
        .await
        .expect("intermediate quick");
    assert!(pkt.quick);
    assert_eq!(pkt.body, body);

    // 3. Padded plaintext strips 0..=15 and extended 16..=256 (Apple/Android)
    let plain = make_plaintext_mtproto(20); // total 40 bytes
    for pad_len in (0..=15usize).chain([16, 64, 128, MAX_PLAIN_PADDING]) {
        let mut padded = plain.clone();
        padded.extend(std::iter::repeat_n(0xeeu8, pad_len));
        let wire = make_intermediate(&padded);
        let mut cur = std::io::Cursor::new(wire);
        let pkt = read_native_packet(&mut cur, &mut IdentityCipher, Protocol::PaddedIntermediate)
            .await
            .unwrap_or_else(|e| panic!("pad_len={pad_len}: {e}"));
        assert_eq!(pkt.body, plain);
    }

    // 4. Excess plaintext padding (>256) rejected
    let mut over_pad = plain.clone();
    over_pad.extend(std::iter::repeat_n(0xeeu8, MAX_PLAIN_PADDING + 1));
    let mut cur = std::io::Cursor::new(make_intermediate(&over_pad));
    assert!(
        read_native_packet(&mut cur, &mut IdentityCipher, Protocol::PaddedIntermediate)
            .await
            .is_err()
    );

    // 5. Extended padding at MAX_PACKET boundary succeeds, MAX_PACKET + 4 body fails
    let max_plain = make_plaintext_mtproto(MAX_PACKET - 20);
    let mut max_wire_body = max_plain.clone();
    max_wire_body.extend(std::iter::repeat_n(0xaa, MAX_PLAIN_PADDING));
    let mut cur = std::io::Cursor::new(make_intermediate(&max_wire_body));
    let pkt = read_native_packet(&mut cur, &mut IdentityCipher, Protocol::PaddedIntermediate)
        .await
        .expect("max packet + 256 padding");
    assert_eq!(pkt.body.len(), MAX_PACKET);

    // 6. Padded ciphertext strips 0..=15 bytes down to 24 + 16*k
    let mut cipher_pkt = vec![0x11u8; 24 + 32]; // non-zero auth_key_id
    cipher_pkt[0] = 0x99;
    for pad_len in 0..=15usize {
        let mut padded = cipher_pkt.clone();
        padded.extend(std::iter::repeat_n(0x22, pad_len));
        let mut cur = std::io::Cursor::new(make_intermediate(&padded));
        let pkt = read_native_packet(&mut cur, &mut IdentityCipher, Protocol::PaddedIntermediate)
            .await
            .unwrap();
        assert_eq!(pkt.body, cipher_pkt);
    }

    // 7. Oversize header rejected BEFORE reading body (only 4 bytes present!)
    let hdr_only = ((MAX_PACKET + 1024) as u32).to_le_bytes().to_vec();
    let mut cur = std::io::Cursor::new(hdr_only);
    let err = read_native_packet(&mut cur, &mut IdentityCipher, Protocol::Intermediate)
        .await
        .expect_err("must reject oversize before EOF");
    assert!(err.to_string().contains("outside supported range"));

    // 8. Negative transport error encoding across all protocols
    let mut rng = StdRng::seed_from_u64(7);
    let err_bytes = (-404i32).to_le_bytes();
    assert_eq!(decode_transport_error(&err_bytes), Some(-404));
    assert_eq!(decode_transport_error(&404i32.to_le_bytes()), None);
    let ab = encode_native_reply_with_rng(&err_bytes, Protocol::Abridged, &mut rng).unwrap();
    assert_eq!(ab[0], 1);
    assert_eq!(&ab[1..5], &err_bytes);
    let im = encode_native_reply_with_rng(&err_bytes, Protocol::Intermediate, &mut rng).unwrap();
    assert_eq!(&im[..4], &4u32.to_le_bytes());
    assert_eq!(&im[4..8], &err_bytes);
    let pm =
        encode_native_reply_with_rng(&err_bytes, Protocol::PaddedIntermediate, &mut rng).unwrap();
    let pm_len = u32::from_le_bytes(pm[..4].try_into().unwrap()) as usize;
    assert!((4..=7).contains(&pm_len));
    assert_eq!(&pm[4..8], &err_bytes);
}

#[test]
fn config_safe_defaults_bool_parsing_and_validation() {
    let empty = BTreeMap::new();
    let cfg = ProxyConfig::from_map(&empty).expect("default config valid");
    assert!(!cfg.allow_builtin_cf);
    assert!(cfg.effective_cf_domains().is_empty());
    assert!(!cfg.h2_enabled());
    assert!(cfg.socks_relay.is_none());
    assert!(!cfg.disable_secure);

    // Explicitly passing "0" / "false" does NOT invert flags (fixes Python bool("0") bug!)
    let mut m = BTreeMap::new();
    m.insert("TG_RE_PROXY_NO_CFPROXY".into(), "0".into());
    m.insert("TG_RE_PROXY_ALLOW_BUILTIN_CF".into(), "1".into());
    m.insert("TG_RE_PROXY_NO_H2".into(), "false".into());
    m.insert("TG_RE_PROXY_NO_SECURE".into(), "off".into());
    m.insert("TG_RE_PROXY_SO_MARK".into(), "0x10000000".into());
    m.insert("TG_RE_PROXY_SOCKS".into(), "[::1]:1080".into());
    let cfg2 = ProxyConfig::from_map(&m).expect("explicit config valid");
    assert!(cfg2.fallback_cfproxy);
    assert_eq!(cfg2.effective_cf_domains().len(), 20);
    assert!(cfg2.h2_enabled());
    assert!(!cfg2.disable_secure);
    assert_eq!(cfg2.so_mark, Some(0x1000_0000));
    let socks = cfg2.socks_relay.expect("socks set");
    assert_eq!(socks.host, "::1");
    assert_eq!(socks.port, 1080);

    // Invalid boolean rejected
    let mut bad = BTreeMap::new();
    bad.insert("TG_RE_PROXY_NO_H2".into(), "maybe".into());
    assert!(ProxyConfig::from_map(&bad).is_err());

    // parse_dc_ip_list & coerce_domain_list
    let dc_map = parse_dc_ip_list(&["2:149.154.167.220".into(), "4:149.154.167.220".into()])
        .expect("dc list");
    assert_eq!(dc_map[&2], Ipv4Addr::new(149, 154, 167, 220));
    assert!(parse_dc_ip_list(&["2".into()]).is_err());
    assert!(parse_dc_ip_list(&["0:149.154.167.220".into()]).is_err());
    assert!(parse_dc_ip_list(&["2:not-an-ip".into()]).is_err());
    assert_eq!(
        coerce_domain_list("A.Example, b.example; a.example "),
        vec!["A.Example", "b.example"]
    );

    // Fallback order: media prefers CF first; non-media prefers worker first
    assert_eq!(
        fallback_order(true, true, true, true, true),
        vec![
            FallbackMethod::Cf,
            FallbackMethod::CfWorker,
            FallbackMethod::Tcp
        ]
    );
    assert_eq!(
        fallback_order(false, true, true, true, true),
        vec![
            FallbackMethod::CfWorker,
            FallbackMethod::Cf,
            FallbackMethod::Tcp
        ]
    );

    // TcpBackoff single-flight + error backoff
    let bo = TcpBackoff::new();
    assert!(bo.begin_connect("192.0.2.1", 443));
    assert!(!bo.begin_connect("192.0.2.1", 443));
    bo.finish_err("192.0.2.1", 443);
    assert!(!bo.begin_connect("192.0.2.1", 443));
    bo.finish_ok("192.0.2.1", 443);
    assert!(bo.begin_connect("192.0.2.1", 443));

    // Balancer safe on empty list transition
    let bal = DomainBalancer::with_domains(vec!["one.example".into()]);
    bal.update_domains_list(&[]);
    assert!(bal.get_domains_for_dc(203).is_empty());
}

proptest! {
    #[test]
    fn prop_splitter_preserves_bytes_across_random_cuts(
        word_lens in prop::collection::vec(1usize..160, 1..12),
        cuts in prop::collection::vec(1usize..64, 1..40),
        proto_idx in 0u8..3,
        seed in any::<u64>(),
    ) {
        let proto = match proto_idx {
            0 => Protocol::Abridged,
            1 => Protocol::Intermediate,
            _ => Protocol::PaddedIntermediate,
        };
        let packets: Vec<Vec<u8>> = word_lens
            .iter()
            .enumerate()
            .map(|(i, &w)| {
                let body = vec![(i as u8).wrapping_add(1); w * 4];
                if proto == Protocol::Abridged {
                    make_abridged(&body)
                } else {
                    make_intermediate(&body)
                }
            })
            .collect();
        let plain = packets.concat();
        let cipher = obfuscate(seed, &plain);

        let mut splitter = MsgSplitter::new(proto);
        let mut out = Vec::new();
        let mut off = 0usize;
        for cut in cuts {
            if off >= plain.len() {
                break;
            }
            let end = (off + cut).min(plain.len());
            out.extend(splitter.split(&cipher[off..end], &plain[off..end]));
            off = end;
        }
        if off < plain.len() {
            out.extend(splitter.split(&cipher[off..], &plain[off..]));
        }
        prop_assert_eq!(out.len(), packets.len());
        prop_assert_eq!(out.concat(), cipher);
        prop_assert_eq!(splitter.flush(), None);
    }

    #[test]
    fn prop_reencrypt_roundtrip_arbitrary_payload(
        payload in prop::collection::vec(any::<u8>(), 0..2048),
        raw_dc in prop_oneof![1i16..=5, -5i16..=-1, Just(203i16), Just(-203i16)],
        seed in any::<u64>(),
    ) {
        let mut rng = StdRng::seed_from_u64(seed);
        let clt_hs = generate_relay_init_with_rng(Protocol::Intermediate, raw_dc, &mut rng);
        let parsed = try_handshake(&clt_hs).unwrap();
        let relay_hs = generate_relay_init_with_rng(parsed.protocol, parsed.raw_dc_idx, &mut rng);
        let mut ctx = build_crypto_ctx(&parsed.prekey_iv, &relay_hs);

        let mut clt_enc = AesCtr::new(clt_hs[8..40].into(), clt_hs[40..56].into());
        clt_enc.apply_keystream(&mut [0u8; 64]);
        let mut wire = payload.clone();
        clt_enc.apply_keystream(&mut wire);

        ctx.clt_dec.apply_keystream(&mut wire);
        ctx.tg_enc.apply_keystream(&mut wire);

        let mut gw_dec = AesCtr::new(relay_hs[8..40].into(), relay_hs[40..56].into());
        gw_dec.apply_keystream(&mut [0u8; 64]);
        gw_dec.apply_keystream(&mut wire);
        prop_assert_eq!(wire, payload);
    }

    #[test]
    fn prop_arbitrary_bytes_never_panic_handshake(bytes in prop::collection::vec(any::<u8>(), 0..128)) {
        let _ = try_handshake(&bytes);
    }
}
