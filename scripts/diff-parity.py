#!/usr/bin/env python3
"""Deterministic A/B differential parity harness: Python tg-re-proxy vs Rust tg-re-proxy-rs.

Compares exact semantic outputs (NOT random handshake bytes) across N deterministic seeds:
- Obfuscated2 secretless handshake parsing (abridged, intermediate, secure, media, DC203, test DC, garbage)
- Bidirectional AES-256-CTR re-encryption keystream equivalence (uplink plain/cipher & downlink cipher)
- MsgSplitter packet boundary slicing & flush across arbitrary partial TCP reads
- Native HTTP/2 frame padding stripping (plaintext extended <=256B, ciphertext <=15B, invalid rejections)
- Native HTTP/2 reply encoding (abridged short/extended, intermediate, negative -4xx transport errors)
- ws_domains (DC 1..5 and DC203), coerce_domain_list, and parse_dc_ip_list
"""

from __future__ import annotations

import argparse
import asyncio
import random
import struct
import subprocess
import sys
from pathlib import Path


def make_hs(rng: random.Random, proto_tag: bytes, dc_idx: int, cipher_mod) -> bytes:
    Cipher, algorithms, modes = cipher_mod
    reserved = {b"HEAD", b"POST", b"GET ", b"OPTI", b"\xee" * 4, b"\xdd" * 4, b"\x16\x03\x01\x02"}
    while True:
        rnd = bytearray(rng.randbytes(64))
        if rnd[0] == 0xEF or bytes(rnd[:4]) in reserved or bytes(rnd[4:8]) == b"\x00" * 4:
            continue
        break
    enc = Cipher(algorithms.AES(bytes(rnd[8:40])), modes.CTR(bytes(rnd[40:56]))).encryptor()
    full = enc.update(bytes(rnd))
    tail = proto_tag + struct.pack("<h", dc_idx) + rng.randbytes(2)
    ks = bytes(full[i] ^ rnd[i] for i in range(56, 64))
    rnd[56:64] = bytes(tail[i] ^ ks[i] for i in range(8))
    return bytes(rnd)


def make_abridged(payload: bytes) -> bytes:
    words = len(payload) // 4
    if words < 0x7F:
        return bytes([words]) + payload
    return b"\x7f" + words.to_bytes(3, "little") + payload


def make_intermediate(payload: bytes) -> bytes:
    return len(payload).to_bytes(4, "little") + payload


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True, help="Path to TuRaKeT/tg-re-proxy checkout")
    ap.add_argument("--rust-probe", required=True, help="Path to compiled Rust parity_probe binary")
    ap.add_argument("--seeds", type=int, default=100)
    args = ap.parse_args()

    sys.path.insert(0, str(Path(args.upstream).resolve()))
    from tg_re_proxy._aes import Cipher, algorithms, modes
    from tg_re_proxy.bridge import MsgSplitter, build_crypto_ctx
    from tg_re_proxy.cf_h2 import _encode_reply, _read_packet
    from tg_re_proxy.config import coerce_domain_list, parse_dc_ip_list
    from tg_re_proxy.transparent import try_handshake
    from tg_re_proxy.utils import (
        PROTO_ABRIDGED_INT,
        PROTO_INTERMEDIATE_INT,
        PROTO_PADDED_INTERMEDIATE_INT,
        PROTO_TAG_ABRIDGED,
        PROTO_TAG_INTERMEDIATE,
        PROTO_TAG_SECURE,
        ws_domains,
    )

    class _IdCipher:
        def update(self, data: bytes) -> bytes:
            return data

    async def py_strip(tag: bytes, body: bytes) -> str:
        r = asyncio.StreamReader()
        if tag == PROTO_TAG_ABRIDGED:
            if len(body) % 4 != 0:
                return "ERR"
            r.feed_data(make_abridged(body))
        else:
            r.feed_data(make_intermediate(body))
        r.feed_eof()
        try:
            out, _ = await _read_packet(r, _IdCipher(), tag)
            return f"OK\t{out.hex()}"
        except Exception:
            return "ERR"

    protos = [
        ("abridged", PROTO_TAG_ABRIDGED, PROTO_ABRIDGED_INT),
        ("intermediate", PROTO_TAG_INTERMEDIATE, PROTO_INTERMEDIATE_INT),
        ("secure", PROTO_TAG_SECURE, PROTO_PADDED_INTERMEDIATE_INT),
    ]
    dcs = [1, 2, 3, 4, 5, 203, -1, -2, -4, -5, -203, 10001, 10002, -10003]

    commands: list[tuple[int, str, str, str]] = []  # (seed, case, cmd_line, expected_py)

    for seed in range(args.seeds):
        rng = random.Random(seed * 9973 + 17)
        pname, ptag, pint = protos[seed % 3]
        dc_idx = dcs[seed % len(dcs)]
        force_test = (seed % 7) == 0

        # 1. Valid handshake + route normalization
        hs = make_hs(rng, ptag, dc_idx, (Cipher, algorithms, modes))
        res = try_handshake(hs)
        assert res is not None
        py_dc, py_media, py_tag, py_pk = res
        is_test = force_test or py_dc >= 10000
        norm_dc = py_dc - 10000 if py_dc >= 10000 else py_dc
        ws_dc = 2 if norm_dc == 203 else norm_dc
        exp_hs = f"OK\t{py_dc}\t{int(py_media)}\t{py_tag.hex()}\t{py_pk.hex()}\t{norm_dc}:{int(py_media)}:{int(is_test)}:{ws_dc}"
        commands.append((seed, "HS_VALID", f"HS\t{hs.hex()}\t{int(force_test)}", exp_hs))

        # 2. Invalid/short handshake
        bad = rng.randbytes(rng.choice([0, 12, 63, 64]))
        py_bad = try_handshake(bad)
        if py_bad is None:
            commands.append((seed, "HS_BAD", f"HS\t{bad.hex()}\t0", "NONE"))

        # 3. Bidirectional AES-256-CTR re-encryption exact bytes
        relay = make_hs(rng, ptag, -norm_dc if py_media else norm_dc, (Cipher, algorithms, modes))
        up_raw = rng.randbytes(rng.randint(1, 512))
        dn_raw = rng.randbytes(rng.randint(1, 512))
        ctx = build_crypto_ctx(py_pk, relay)
        plain_up = ctx.clt_dec.update(up_raw)
        enc_up = ctx.tg_enc.update(plain_up)
        enc_dn = ctx.clt_enc.update(ctx.tg_dec.update(dn_raw))
        commands.append((
            seed,
            "REENC",
            f"REENC\t{py_pk.hex()}\t{relay.hex()}\t{up_raw.hex()}\t{dn_raw.hex()}",
            f"{plain_up.hex()}\t{enc_up.hex()}\t{enc_dn.hex()}",
        ))

        # 4. MsgSplitter arbitrary partial cuts + trailing partial flush
        pkts = []
        for _ in range(rng.randint(1, 6)):
            words = rng.choice([1, 2, 4, 16, 126, 127, 130])
            payload = rng.randbytes(words * 4)
            pkts.append(make_abridged(payload) if pname == "abridged" else make_intermediate(payload))
        plain_stream = b"".join(pkts)
        if seed % 5 == 0 and len(plain_stream) > 10:
            plain_stream = plain_stream[:-rng.randint(1, 7)]  # force buffered flush tail
        if seed % 11 == 0 and pname != "abridged":
            plain_stream += b"\x00\x00\x00\x00tail"  # zero-length disable
        cipher_stream = bytes(b ^ ((seed + i) & 0xFF) for i, b in enumerate(plain_stream))
        cuts = [rng.randint(1, 37) for _ in range(rng.randint(1, 15))]
        sp = MsgSplitter(pint)
        out_parts = []
        off = 0
        for c in cuts:
            if off >= len(plain_stream):
                break
            end = min(off + c, len(plain_stream))
            out_parts.extend(sp.split(cipher_stream[off:end], plain_stream[off:end]))
            off = end
        if off < len(plain_stream):
            out_parts.extend(sp.split(cipher_stream[off:], plain_stream[off:]))
        flushed = sp.flush()
        tail_hex = flushed[0].hex() if flushed else ""
        exp_sp = f"{','.join(p.hex() for p in out_parts)}\t{tail_hex}"
        commands.append((
            seed,
            "SPLIT",
            f"SPLIT\t{pname}\t{plain_stream.hex()}\t{cipher_stream.hex()}\t{','.join(map(str, cuts))}",
            exp_sp,
        ))

        # 5. Native HTTP/2 frame padding strip (plaintext extended up to 256 & ciphertext 0..15 & invalid)
        if seed % 4 == 0:
            mlen = rng.randint(1, 32) * 4
            pad = rng.choice([0, 1, 15, 16, 128, 256, 257])
            body = b"\x00" * 8 + rng.randbytes(8) + struct.pack("<I", mlen) + rng.randbytes(mlen + pad)
        elif seed % 4 == 1:
            pad = rng.randint(0, 15)
            body = bytes([rng.randint(1, 255)]) + rng.randbytes(23 + 16 * rng.randint(0, 4) + pad)
        else:
            body = bytes([1]) + rng.randbytes(rng.choice([12, 23, 24, 39, 40, 64]) - 1)
        exp_strip = asyncio.run(py_strip(ptag, body))
        commands.append((seed, "STRIP", f"STRIP\t{pname}\t{body.hex()}", exp_strip))

        # 6. Native HTTP/2 reply encoding (deterministic for abridged & intermediate)
        if pname in ("abridged", "intermediate"):
            rbody = struct.pack("<i", -404) if seed % 6 == 0 else rng.randbytes(rng.choice([0, 3, 4, 40, 520]))
            try:
                exp_enc = f"OK\t{_encode_reply(rbody, ptag).hex()}"
            except Exception:
                exp_enc = "ERR"
            commands.append((seed, "ENCREPLY", f"ENCREPLY\t{pname}\t{rbody.hex()}", exp_enc))

        # 7. ws_domains, coerce_domain_list, parse_dc_ip_list
        d_id = rng.choice([1, 2, 3, 4, 5, 203])
        is_m = rng.choice([False, True])
        commands.append((seed, "WSDOM", f"WSDOM\t{d_id}\t{int(is_m)}", ",".join(ws_domains(d_id, is_m))))

    # Extra config helper checks
    for raw in [
        "Example.ORG, test.net; example.org  UPPER.io",
        " , ; ",
        "a.co,b.co,A.CO,c.co",
    ]:
        commands.append((0, "COERCE", f"COERCE\t{raw}", ",".join(coerce_domain_list(raw))))
    for raw in [
        "2:149.154.167.220 4:149.154.167.220",
        "1:149.154.175.50 203:91.105.192.100",
        "bad-entry",
        "2:999.1.1.1",
    ]:
        try:
            parsed = parse_dc_ip_list(raw.split())
            exp = "OK\t" + ",".join(f"{k}:{v}" for k, v in sorted(parsed.items()))
        except ValueError:
            exp = "ERR"
        commands.append((0, "DCIPS", f"DCIPS\t{raw}", exp))

    stdin_blob = "\n".join(c[2] for c in commands) + "\n"
    proc = subprocess.run(
        [args.rust_probe],
        input=stdin_blob,
        capture_output=True,
        text=True,
        check=True,
    )
    rust_lines = proc.stdout.splitlines()
    assert len(rust_lines) == len(commands), f"line count mismatch: {len(rust_lines)} vs {len(commands)}"

    failed_seeds = set()
    failures = []
    for (seed, kind, _cmd, expected), actual in zip(commands, rust_lines, strict=True):
        if actual != expected:
            failed_seeds.add(seed)
            if len(failures) < 10:
                failures.append((seed, kind, expected[:120], actual[:120]))

    seeds_passed = args.seeds - len(failed_seeds)
    print(f"PARITY checks={len(commands)} seeds_tested={args.seeds} seeds_passed={seeds_passed} mismatches={len(failures)}")
    for f in failures:
        print(f"  MISMATCH seed={f[0]} case={f[1]} py={f[2]!r} rs={f[3]!r}")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
