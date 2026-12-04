#!/usr/bin/env python3
"""Apples-to-apples synthetic performance benchmark: Python tg-re-proxy vs Rust tg-re-proxy-rs.

Runs identical workloads on the same host:
1. Protocol hot-path (AES-256-CTR bidirectional re-encryption + MsgSplitter asymmetric chunking):
   wall-clock ms, peak RSS (KiB), throughput (MiB/s).
2. Live process idle RSS & end-to-end TCP->direct-fallback relay throughput, latency, peak RSS,
   and post-burst FD/RSS stability.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import random
import resource
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def read_proc_rss_kb(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except OSError:
        pass
    return 0


def read_proc_fd_count(pid: int) -> int:
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return 0


def bench_python_kernel(upstream: str, iters: int, payload: int) -> dict:
    code = f"""
import random, struct, sys, time, resource
sys.path.insert(0, {upstream!r})
from tg_re_proxy._aes import Cipher, algorithms, modes
from tg_re_proxy.bridge import MsgSplitter, build_crypto_ctx
from tg_re_proxy.transparent import try_handshake
from tg_re_proxy.utils import PROTO_INTERMEDIATE_INT, PROTO_TAG_INTERMEDIATE

rng = random.Random(0x5eedc0de)
body = rng.randbytes({payload})
plain_pkt = struct.pack('<I', {payload}) + body

def mk_hs():
    while True:
        r = bytearray(rng.randbytes(64))
        if r[0] != 0xef and bytes(r[4:8]) != b'\\x00'*4:
            break
    e = Cipher(algorithms.AES(bytes(r[8:40])), modes.CTR(bytes(r[40:56]))).encryptor()
    full = e.update(bytes(r))
    tail = PROTO_TAG_INTERMEDIATE + struct.pack('<h', 2) + rng.randbytes(2)
    r[56:64] = bytes(tail[i] ^ full[56+i] ^ r[56+i] for i in range(8))
    return bytes(r)

clt_hs = mk_hs()
relay_hs = mk_hs()
pk = try_handshake(clt_hs)[3]
ctx = build_crypto_ctx(pk, relay_hs)
clt_enc = Cipher(algorithms.AES(clt_hs[8:40]), modes.CTR(clt_hs[40:56])).encryptor()
clt_enc.update(b'\\x00'*64)
sp = MsgSplitter(PROTO_INTERMEDIATE_INT)
cut = max(1, len(plain_pkt) // 3)
t0 = time.perf_counter()
total_bytes = 0
total_parts = 0
chk = 0
for _ in range({iters}):
    wire = clt_enc.update(plain_pkt)
    plain = ctx.clt_dec.update(wire)
    reenc = ctx.tg_enc.update(plain)
    parts = sp.split(reenc[:cut], plain[:cut]) + sp.split(reenc[cut:], plain[cut:])
    for p in parts:
        total_parts += 1
        total_bytes += len(p)
        chk = (chk + p[0]) & 0xFFFFFFFFFFFFFFFF
    dn = ctx.clt_enc.update(ctx.tg_dec.update(reenc))
    chk = (chk + dn[-1]) & 0xFFFFFFFFFFFFFFFF
dt_ms = (time.perf_counter() - t0) * 1000.0
mib = (total_bytes * 2.0) / (1024.0 * 1024.0)
rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
print(f"wall_ms={{dt_ms:.3f}} parts={{total_parts}} total_mib={{mib:.2f}} throughput_mib_s={{mib/(dt_ms/1000.0):.2f}} peak_rss_kb={{rss}} chk={{chk}}")
"""
    p = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, check=True)
    return dict(kv.split("=") for kv in p.stdout.strip().split())


def bench_rust_kernel(probe_bin: str, iters: int, payload: int) -> dict:
    proc = subprocess.run(
        ["/usr/bin/time", "-f", "peak_rss_kb=%M", probe_bin, "--bench", str(iters), str(payload)],
        capture_output=True,
        text=True,
        check=True,
    )
    out = {}
    for tok in proc.stdout.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    for tok in proc.stderr.strip().splitlines():
        if tok.startswith("peak_rss_kb="):
            out["peak_rss_kb"] = tok.split("=", 1)[1]
    return out


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def measure_idle_rss(cmd: list[str], env: dict[str, str], port: int) -> tuple[int, int]:
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(80):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    pass
                break
            except OSError:
                time.sleep(0.05)
        time.sleep(0.3)
        rss = read_proc_rss_kb(proc.pid)
        fds = read_proc_fd_count(proc.pid)
        return rss, fds
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


async def measure_rust_relay_load(rust_bin: str, clients: int, mib_per_client: int) -> dict:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    echo_port = free_port()

    async def echo_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            hs = await reader.readexactly(64)
            dec = Cipher(algorithms.AES(hs[8:40]), modes.CTR(hs[40:56])).encryptor()
            dec.update(hs)
            rev = hs[8:56][::-1]
            enc = Cipher(algorithms.AES(rev[:32]), modes.CTR(rev[32:])).encryptor()
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(enc.update(dec.update(data)))
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    # Use mock WebSocket plain HTTP server via personal worker path so zero iptables needed!
    import base64, hashlib
    ws_port = free_port()
    WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    def xor_mask(data: bytes, mask: bytes) -> bytes:
        out = bytearray(data)
        for i in range(4):
            m = mask[i]
            out[i::4] = bytes(b ^ m for b in out[i::4])
        return bytes(out)

    async def read_frame(r: asyncio.StreamReader):
        h = await r.readexactly(2)
        op = h[0] & 0x0F
        masked = bool(h[1] & 0x80)
        ln = h[1] & 0x7F
        if ln == 126:
            ln = struct.unpack(">H", await r.readexactly(2))[0]
        elif ln == 127:
            ln = struct.unpack(">Q", await r.readexactly(8))[0]
        mk = await r.readexactly(4) if masked else b""
        body = await r.readexactly(ln)
        return op, (xor_mask(body, mk) if masked else body)

    def build_frame(op: int, data: bytes) -> bytes:
        ln = len(data)
        if ln < 126:
            return bytes([0x80 | op, ln]) + data
        if ln < 65536:
            return struct.pack(">BBH", 0x80 | op, 126, ln) + data
        return struct.pack(">BBQ", 0x80 | op, 127, ln) + data

    async def ws_echo(r: asyncio.StreamReader, w: asyncio.StreamWriter):
        try:
            key = ""
            while True:
                line = await r.readline()
                if line in (b"\r\n", b"\n", b""):
                    break
                if line.lower().startswith(b"sec-websocket-key:"):
                    key = line.split(b":", 1)[1].strip().decode()
            acc = base64.b64encode(hashlib.sha1(key.encode() + WS_GUID).digest()).decode()
            w.write(
                f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode()
            )
            await w.drain()
            _, hs = await read_frame(r)
            dec = Cipher(algorithms.AES(hs[8:40]), modes.CTR(hs[40:56])).encryptor()
            dec.update(hs)
            rev = hs[8:56][::-1]
            enc = Cipher(algorithms.AES(rev[:32]), modes.CTR(rev[32:])).encryptor()
            while True:
                op, data = await read_frame(r)
                if op == 8:
                    w.write(build_frame(8, b""))
                    await w.drain()
                    break
                if op == 2:
                    w.write(build_frame(2, enc.update(dec.update(data))))
                    await w.drain()
        except Exception:
            pass
        finally:
            w.close()

    srv = await asyncio.start_server(ws_echo, "127.0.0.1", ws_port)
    proxy_port = free_port()
    ready_file = tempfile.mktemp(prefix="tgre-bench-ready-")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "TG_RE_PROXY_HOST": "127.0.0.1",
        "TG_RE_PROXY_PORT": str(proxy_port),
        "TG_RE_PROXY_DC_IPS": "",
        "TG_RE_PROXY_POOL_SIZE": "0",
        "TG_RE_PROXY_DIRECT_WS_ON_DEMAND": "0",
        "TG_RE_PROXY_NO_CFPROXY": "1",
        "TG_RE_PROXY_CF_WORKER": f"127.0.0.1:{ws_port}",
        "TG_RE_PROXY_NO_SECURE": "1",
        "TG_RE_PROXY_TCP_FALLBACK": "0",
        "TG_RE_PROXY_BUF_KB": "64",
        "TG_RE_PROXY_MAX_CONNECTIONS": "64",
        "TG_RE_PROXY_READY_FILE": ready_file,
    }
    proc = subprocess.Popen([rust_bin], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            if os.path.exists(ready_file):
                break
            await asyncio.sleep(0.05)
        rss_before = read_proc_rss_kb(proc.pid)
        fd_before = read_proc_fd_count(proc.pid)
        peak_rss = rss_before

        async def run_client(idx: int) -> float:
            nonlocal peak_rss
            rng = random.Random(1000 + idx)
            r = bytearray(rng.randbytes(64))
            r[0] = 0x11
            r[4:8] = b"\x01\x02\x03\x04"
            enc = Cipher(algorithms.AES(bytes(r[8:40])), modes.CTR(bytes(r[40:56]))).encryptor()
            full = enc.update(bytes(r))
            tail = b"\xee" * 4 + struct.pack("<h", 2) + b"\x00\x00"
            r[56:64] = bytes(tail[i] ^ full[56 + i] ^ r[56 + i] for i in range(8))
            hs = bytes(r)
            rev = hs[8:56][::-1]
            dec = Cipher(algorithms.AES(rev[:32]), modes.CTR(rev[32:])).encryptor()

            t_lat0 = time.perf_counter()
            cr, cw = await asyncio.open_connection("127.0.0.1", proxy_port)
            chunk = b"A" * 16384
            total = mib_per_client * 1024 * 1024
            cw.write(hs)
            cw.write(enc.update(b"PING"))
            await cw.drain()
            pong = dec.update(await cr.readexactly(4))
            assert pong == b"PING"
            first_rtt_ms = (time.perf_counter() - t_lat0) * 1000.0

            async def sender():
                sent = 0
                while sent < total:
                    cw.write(enc.update(chunk))
                    await cw.drain()
                    sent += len(chunk)

            async def recver():
                nonlocal peak_rss
                got = 0
                while got < total:
                    d = await cr.read(65536)
                    assert d, "unexpected eof"
                    _ = dec.update(d)
                    got += len(d)
                    cur = read_proc_rss_kb(proc.pid)
                    if cur > peak_rss:
                        peak_rss = cur

            await asyncio.gather(sender(), recver())
            cw.close()
            try:
                await cw.wait_closed()
            except Exception:
                pass
            return first_rtt_ms

        t0 = time.perf_counter()
        rtts = await asyncio.gather(*(run_client(i) for i in range(clients)))
        dt = time.perf_counter() - t0
        await asyncio.sleep(0.4)
        rss_after = read_proc_rss_kb(proc.pid)
        fd_after = read_proc_fd_count(proc.pid)
        total_mib = clients * mib_per_client * 2.0  # duplex
        return {
            "clients": clients,
            "total_duplex_mib": round(total_mib, 2),
            "wall_s": round(dt, 3),
            "throughput_mib_s": round(total_mib / dt, 2),
            "avg_handshake_rtt_ms": round(sum(rtts) / len(rtts), 2),
            "rss_idle_kb": rss_before,
            "rss_peak_kb": peak_rss,
            "rss_after_kb": rss_after,
            "fd_before": fd_before,
            "fd_after": fd_after,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        srv.close()
        await srv.wait_closed()
        if os.path.exists(ready_file):
            os.remove(ready_file)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--rust-bin", required=True)
    ap.add_argument("--rust-probe-z", required=True)
    ap.add_argument("--rust-probe-speed", required=True)
    ap.add_argument("--iters", type=int, default=4000)
    ap.add_argument("--payload", type=int, default=16384)
    args = ap.parse_args()

    print("=== 1. Protocol hot-path kernel (AES-256-CTR duplex + MsgSplitter) ===")
    py_k = bench_python_kernel(args.upstream, args.iters, args.payload)
    print("PYTHON_KERNEL:", py_k)
    rs_z = bench_rust_kernel(args.rust_probe_z, args.iters, args.payload)
    print("RUST_RELEASE_Z_KERNEL:", rs_z)
    rs_s = bench_rust_kernel(args.rust_probe_speed, args.iters, args.payload)
    print("RUST_SPEED_O3_KERNEL:", rs_s)
    speedup_z = float(py_k["wall_ms"]) / float(rs_z["wall_ms"])
    speedup_s = float(py_k["wall_ms"]) / float(rs_s["wall_ms"])
    print(f"SPEEDUP_Z={speedup_z:.2f}x SPEEDUP_SPEED={speedup_s:.2f}x")

    print("=== 2. Live idle daemon RSS & FD count ===")
    p_py = free_port()
    proc_py = subprocess.Popen(
        [sys.executable, "-B", "transparent.py"],
        cwd=args.upstream,
        env={
            "PATH": os.environ.get("PATH", ""),
            "TG_RE_PROXY_HOST": "127.0.0.1",
            "TG_RE_PROXY_PORT": str(p_py),
            "TG_RE_PROXY_POOL_SIZE": "0",
            "TG_RE_PROXY_NO_CFPROXY": "1",
        },
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(80):
            try:
                with socket.create_connection(("127.0.0.1", p_py), timeout=0.1):
                    pass
                break
            except OSError:
                time.sleep(0.05)
        time.sleep(0.3)
        py_rss = read_proc_rss_kb(proc_py.pid)
        py_fds = read_proc_fd_count(proc_py.pid)
    finally:
        proc_py.terminate()
        proc_py.wait(timeout=3)

    p_rs = free_port()
    rs_rss, rs_fds = measure_idle_rss(
        [args.rust_bin],
        {
            "PATH": os.environ.get("PATH", ""),
            "TG_RE_PROXY_HOST": "127.0.0.1",
            "TG_RE_PROXY_PORT": str(p_rs),
            "TG_RE_PROXY_POOL_SIZE": "0",
            "TG_RE_PROXY_NO_CFPROXY": "1",
        },
        p_rs,
    )
    print(f"IDLE_PYTHON rss_kb={py_rss} fds={py_fds}")
    print(f"IDLE_RUST   rss_kb={rs_rss} fds={rs_fds}")
    if rs_rss > 0:
        print(f"IDLE_RSS_RATIO={py_rss / rs_rss:.2f}x smaller")

    print("=== 3. Multi-client end-to-end WS relay load & FD leak check (8 clients x 4 MiB = 64 MiB duplex) ===")
    load = asyncio.run(measure_rust_relay_load(args.rust_bin, clients=8, mib_per_client=4))
    print("RUST_LOAD:", load)


if __name__ == "__main__":
    main()
