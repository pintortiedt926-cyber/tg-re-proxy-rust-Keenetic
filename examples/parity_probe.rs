//! Deterministic A/B differential parity & microbenchmark probe.
//!
//! Reads JSON-free line-oriented hex commands from stdin or runs the synthetic
//! throughput benchmark (`--bench <iters> <payload_bytes>`). Compiled only when
//! explicitly invoked via `cargo run --example parity_probe` — never included
//! in the router release binary.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::time::Instant;

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

use tg_re_proxy_rs::config::{coerce_domain_list, parse_dc_ip_list};
use tg_re_proxy_rs::protocol::crypto::{
    build_crypto_ctx, generate_relay_init_with_rng, try_handshake,
};
use tg_re_proxy_rs::protocol::native_frame::{
    encode_native_reply_with_rng, strip_and_validate_body,
};
use tg_re_proxy_rs::protocol::splitter::MsgSplitter;
use tg_re_proxy_rs::protocol::{resolve_dc, ws_domains, Protocol};

type AesCtr = ctr::Ctr128BE<Aes256>;

fn hex_decode(s: &str) -> Vec<u8> {
    let bytes = s.trim().as_bytes();
    assert_eq!(bytes.len() % 2, 0, "odd hex length");
    (0..bytes.len())
        .step_by(2)
        .map(|i| {
            let hi = (bytes[i] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
            (hi << 4) | lo
        })
        .collect()
}

fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn parse_proto(s: &str) -> Protocol {
    match s {
        "abridged" => Protocol::Abridged,
        "intermediate" => Protocol::Intermediate,
        "secure" => Protocol::PaddedIntermediate,
        other => panic!("unknown proto: {other}"),
    }
}

fn run_bench(iters: usize, payload_bytes: usize) {
    let mut rng = StdRng::seed_from_u64(0x5eed_c0de);
    let mut plain_pkt = Vec::with_capacity(4 + payload_bytes);
    plain_pkt.extend_from_slice(&(payload_bytes as u32).to_le_bytes());
    let mut body = vec![0u8; payload_bytes];
    rng.fill_bytes(&mut body);
    plain_pkt.extend_from_slice(&body);

    let clt_hs = generate_relay_init_with_rng(Protocol::Intermediate, 2, &mut rng);
    let relay_hs = generate_relay_init_with_rng(Protocol::Intermediate, 2, &mut rng);
    let parsed = try_handshake(&clt_hs).unwrap();
    let mut ctx = build_crypto_ctx(&parsed.prekey_iv, &relay_hs);
    let mut clt_enc = AesCtr::new(clt_hs[8..40].into(), clt_hs[40..56].into());
    clt_enc.apply_keystream(&mut [0u8; 64]);

    let mut splitter = MsgSplitter::new(Protocol::Intermediate);
    let mut wire = vec![0u8; plain_pkt.len()];
    let mut reenc = Vec::with_capacity(plain_pkt.len());

    let t0 = Instant::now();
    let mut total_bytes: u64 = 0;
    let mut total_parts: u64 = 0;
    let mut checksum: u64 = 0;
    for _ in 0..iters {
        wire.copy_from_slice(&plain_pkt);
        clt_enc.apply_keystream(&mut wire);
        // Proxy uplink: decrypt -> reencrypt -> split across 2 asymmetric cuts
        ctx.clt_dec.apply_keystream(&mut wire);
        reenc.clear();
        reenc.extend_from_slice(&wire);
        ctx.tg_enc.apply_keystream(&mut reenc);
        let cut = (wire.len() / 3).max(1);
        let p1 = splitter.split(&reenc[..cut], &wire[..cut]);
        let p2 = splitter.split(&reenc[cut..], &wire[cut..]);
        for p in p1.into_iter().chain(p2) {
            total_parts += 1;
            total_bytes += p.len() as u64;
            checksum = checksum.wrapping_add(u64::from(p[0]));
        }
        // Proxy downlink: in-place reencrypt
        ctx.tg_dec.apply_keystream(&mut reenc);
        ctx.clt_enc.apply_keystream(&mut reenc);
        checksum = checksum.wrapping_add(u64::from(reenc[reenc.len() - 1]));
    }
    let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let mib = (total_bytes as f64 * 2.0) / (1024.0 * 1024.0);
    let mib_s = mib / (dt_ms / 1000.0);
    println!(
        "BENCH wall_ms={dt_ms:.3} parts={total_parts} total_mib={mib:.2} throughput_mib_s={mib_s:.2} chk={checksum}"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--bench") {
        let iters: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(4000);
        let payload: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(16384);
        run_bench(iters, payload);
        return;
    }

    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('\t').collect();
        match parts[0] {
            "HS" => {
                let raw = hex_decode(parts[1]);
                let force_test = parts[2] == "1";
                match try_handshake(&raw) {
                    None => writeln!(stdout, "NONE").unwrap(),
                    Some(hs) => {
                        let tag = hex_encode(&hs.protocol.tag());
                        let pk = hex_encode(&hs.prekey_iv);
                        let route = resolve_dc(hs.raw_dc_idx, force_test);
                        let r_str = match route {
                            Some(r) => format!(
                                "{}:{}:{}:{}",
                                r.dc,
                                u8::from(r.is_media),
                                u8::from(r.is_test_dc),
                                r.ws_dc()
                            ),
                            None => "INVALID".into(),
                        };
                        writeln!(
                            stdout,
                            "OK\t{}\t{}\t{}\t{}\t{}",
                            hs.dc_id,
                            u8::from(hs.is_media),
                            tag,
                            pk,
                            r_str
                        )
                        .unwrap();
                    }
                }
            }
            "REENC" => {
                let pk: [u8; 48] = hex_decode(parts[1]).try_into().unwrap();
                let relay: [u8; 64] = hex_decode(parts[2]).try_into().unwrap();
                let mut up = hex_decode(parts[3]);
                let mut dn = hex_decode(parts[4]);
                let mut ctx = build_crypto_ctx(&pk, &relay);
                ctx.clt_dec.apply_keystream(&mut up);
                let plain_up = hex_encode(&up);
                ctx.tg_enc.apply_keystream(&mut up);
                ctx.tg_dec.apply_keystream(&mut dn);
                ctx.clt_enc.apply_keystream(&mut dn);
                writeln!(
                    stdout,
                    "{}\t{}\t{}",
                    plain_up,
                    hex_encode(&up),
                    hex_encode(&dn)
                )
                .unwrap();
            }
            "SPLIT" => {
                let proto = parse_proto(parts[1]);
                let plain = hex_decode(parts[2]);
                let cipher = hex_decode(parts[3]);
                let cuts: Vec<usize> = parts[4]
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.parse().unwrap())
                    .collect();
                // Use unbounded max_packet when comparing exact split boundaries against
                // upstream Python MsgSplitter (production MsgSplitter::new caps at 16 MiB
                // to protect low-RAM routers against corrupt length prefixes).
                let mut sp = MsgSplitter::with_max_packet(proto, usize::MAX);
                let mut out = Vec::new();
                let mut off = 0usize;
                for c in cuts {
                    if off >= plain.len() {
                        break;
                    }
                    let end = (off + c).min(plain.len());
                    out.extend(sp.split(&cipher[off..end], &plain[off..end]));
                    off = end;
                }
                if off < plain.len() {
                    out.extend(sp.split(&cipher[off..], &plain[off..]));
                }
                let tail = sp.flush().map(|t| hex_encode(&t)).unwrap_or_default();
                let joined: Vec<String> = out.iter().map(|p| hex_encode(p)).collect();
                writeln!(stdout, "{}\t{}", joined.join(","), tail).unwrap();
            }
            "STRIP" => {
                let proto = parse_proto(parts[1]);
                let body = hex_decode(parts[2]);
                match strip_and_validate_body(body, proto) {
                    Ok(v) => writeln!(stdout, "OK\t{}", hex_encode(&v)).unwrap(),
                    Err(_) => writeln!(stdout, "ERR").unwrap(),
                }
            }
            "ENCREPLY" => {
                let proto = parse_proto(parts[1]);
                let body = hex_decode(parts[2]);
                let mut rng = StdRng::seed_from_u64(1);
                match encode_native_reply_with_rng(&body, proto, &mut rng) {
                    Ok(v) => writeln!(stdout, "OK\t{}", hex_encode(&v)).unwrap(),
                    Err(_) => writeln!(stdout, "ERR").unwrap(),
                }
            }
            "WSDOM" => {
                let dc: u16 = parts[1].parse().unwrap();
                let is_media = parts[2] == "1";
                writeln!(stdout, "{}", ws_domains(dc, is_media).join(",")).unwrap();
            }
            "COERCE" => {
                writeln!(stdout, "{}", coerce_domain_list(parts[1]).join(",")).unwrap();
            }
            "DCIPS" => {
                let items: Vec<String> = parts[1].split_whitespace().map(str::to_owned).collect();
                match parse_dc_ip_list(&items) {
                    Ok(m) => {
                        let s: Vec<String> =
                            m.into_iter().map(|(k, v)| format!("{k}:{v}")).collect();
                        writeln!(stdout, "OK\t{}", s.join(",")).unwrap();
                    }
                    Err(_) => writeln!(stdout, "ERR").unwrap(),
                }
            }
            other => panic!("unknown op: {other}"),
        }
    }
    stdout.flush().unwrap();
}
