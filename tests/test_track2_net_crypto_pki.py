#!/usr/bin/env python3
"""Spar Track 2 Verification & Adversarial Regression Suite:
  1. Compiler Builtins (tcp_read_into, udp_exchange_ipv4, clock_unix_sec, E0407 Secret, x86_64 W^X ELF64)
  2. New std/crypto Primitives (SHA-384, X25519MLKEM768 raw KEM, ECDSA P-384, RSA-2048/4096 PKCS#1 v1.5 & PSS)
  3. Pure-Spar RFC 1035 DNS Resolver (std/dns: IPv4/host validation, adversarial parser, live loopback UDP+TCP)
  4. Pure-Spar RFC 5280 / 6125 X.509 PKI Verifier (std/x509: system CA bundle, 5x 3-level CA chains, adversarial attacks)
  5. Pure-Spar TLS 1.3 + Hybrid PQC + HTTP Timeout + std/https + std/llm Offline/Loopback Suite

Runs completely locally (offline-safe + loopback-only) against bin/spar.
Never modifies compiler or standard library sources; leaves zero /tmp/ files behind.

CLI:
  python3 tests/test_track2_net_crypto_pki.py [--json-out=<path>]
"""

import argparse
import hashlib
import hmac
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

# secp384r1 group order n
P384_N = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffff"
    "c7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    16,
)

# DER DigestInfo prefix for SHA-256 (RFC 8017 Section 9.2)
RSA_DIGEST_INFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")


def _find_openssl_bin():
    if sys.platform == "darwin":
        for cand in (
            "/opt/homebrew/opt/openssl@4/bin/openssl",
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/opt/homebrew/opt/openssl/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
        ):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    return "openssl"


OPENSSL_BIN = _find_openssl_bin()


class SuiteRunner:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.cases = []

    def run_test(self, name, category, fn):
        t0 = time.perf_counter()
        try:
            detail = fn() or "verified"
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.passed += 1
            self.cases.append({
                "name": name,
                "category": category,
                "status": "PASS",
                "ms": ms,
                "detail": str(detail),
            })
            print(f"  [PASS] {name} ({ms:.1f}ms) — {detail}")
        except Exception as e:
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.failed += 1
            self.cases.append({
                "name": name,
                "category": category,
                "status": "FAIL",
                "ms": ms,
                "detail": f"{type(e).__name__}: {e}",
            })
            print(f"  [FAIL] {name} ({ms:.1f}ms) — {type(e).__name__}: {e}")


def run_cmd(args, env=None, timeout=25, cwd=ROOT):
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        cwd=cwd,
    )


def write_src(td, filename, code):
    path = os.path.join(td, filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(code)
    return path


def build_spar(td, src_path, bin_name=None, sandbox=False, target=None, timeout=25):
    if bin_name is None:
        suffix = "_sb" if sandbox else ""
        if target:
            suffix += f"_{target}"
        bin_name = os.path.splitext(os.path.basename(src_path))[0] + suffix + ".bin"
    out_bin = os.path.join(td, bin_name)
    cmd = [SPAR_BIN, "build"]
    if target:
        cmd.append(f"--target={target}")
    if sandbox:
        cmd.append("--sandbox")
    cmd.extend([src_path, "-o", out_bin])
    rb = run_cmd(cmd, timeout=timeout)
    assert rb.returncode == 0, f"build failed ({cmd}):\n{rb.stdout}\n{rb.stderr}"
    return out_bin


def build_and_run(td, src_path, bin_name=None, sandbox=False, env=None, timeout=25):
    out_bin = build_spar(td, src_path, bin_name=bin_name, sandbox=sandbox, timeout=timeout)
    return run_cmd([out_bin], env=env, timeout=timeout)


def expect_diag(td, filename, code, expected_code, extra_flags=None):
    src_path = write_src(td, filename, code)
    cmd = [SPAR_BIN, "check", "--diag=json"]
    if extra_flags:
        cmd.extend(extra_flags)
    cmd.append(src_path)
    r = run_cmd(cmd)
    assert r.returncode != 0, f"expected compile error {expected_code}, but check succeeded:\n{r.stdout}"
    codes = []
    for ln in r.stdout.strip().splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            codes.append(json.loads(ln)["code"])
        except Exception:
            if expected_code in ln:
                codes.append(expected_code)
    if expected_code not in codes:
        combined = r.stdout + "\n" + r.stderr
        assert expected_code in combined, f"expected {expected_code}, got codes={codes}, output={combined!r}"


def expect_build_diag(td, filename, code, expected_code, target=None):
    src_path = write_src(td, filename, code)
    out_bin = os.path.join(td, os.path.splitext(filename)[0] + (f"_{target}" if target else "") + ".bin")
    cmd = [SPAR_BIN, "build"]
    if target:
        cmd.append(f"--target={target}")
    cmd.extend([src_path, "-o", out_bin])
    r = run_cmd(cmd)
    assert r.returncode != 0, f"expected build error {expected_code} ({cmd}), but build succeeded:\n{r.stdout}"
    combined = r.stdout + "\n" + r.stderr
    assert expected_code in combined, f"expected {expected_code} ({cmd}), got output={combined!r}"


def parse_elf64_info(path):
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 64 and data[:4] == b"\x7fELF", f"{path}: not an ELF file"
    ei_class = data[4]
    ei_data = data[5]
    assert ei_class == 2, f"{path}: expected ELF64 (class=2), got {ei_class}"
    endian = "<" if ei_data == 1 else ">"
    e_type, e_machine = struct.unpack_from(f"{endian}HH", data, 16)
    e_phoff = struct.unpack_from(f"{endian}Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", data, 54)
    assert e_phnum > 0, f"{path}: no program headers"
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from(f"{endian}II", data, off)
        segs.append((p_type, p_flags))
    return {
        "ei_class": ei_class,
        "ei_data": ei_data,
        "e_type": e_type,
        "e_machine": e_machine,
        "segments": segs,
    }


def ipv4_to_nbo_int(ip_str):
    a, b, c, d = [int(x) for x in ip_str.split(".")]
    return a | (b << 8) | (c << 16) | (d << 24)


def icbrt_ceil(n):
    lo, hi = 0, 1 << ((n.bit_length() + 2) // 3 + 1)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid * mid * mid < n:
            lo = mid + 1
        else:
            hi = mid
    return lo


# =============================================================================
# SECTION 1 — COMPILER BUILTINS (tcp_read_into, udp_exchange_ipv4, clock_unix_sec)
# =============================================================================

def test_builtin_tcp_read_into():
    td = tempfile.mkdtemp(prefix="spar_t2_tcpri_")
    stop_ev = threading.Event()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]

    # Server alternates: odd connections send HELLO + WORLD then EOF; even connections stay silent for timeout.
    conn_counter = [0]

    def handle_client(conn, mode):
        try:
            if mode == "data_eof":
                conn.sendall(b"HELLO")
                time.sleep(0.02)
                conn.sendall(b"WORLD")
                conn.shutdown(socket.SHUT_WR)
                time.sleep(0.05)
            else:
                # Hold open past client's 120ms SO_RCVTIMEO
                stop_ev.wait(0.8)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    threads = []

    def accept_loop():
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            idx = conn_counter[0]
            conn_counter[0] += 1
            mode = "data_eof" if (idx % 2 == 0) else "timeout"
            t = threading.Thread(target=handle_client, args=(conn, mode), daemon=True)
            t.start()
            threads.append(t)

    at = threading.Thread(target=accept_loop, daemon=True)
    at.start()

    try:
        ip_nbo = ipv4_to_nbo_int("127.0.0.1")
        src = write_src(td, "tcp_read_into_test.spar", f"""allow stdout
allow alloc
allow net.connect

run {{
    # 1. Normal read + append + clean EOF
    fd1 = tcp_connect_ipv4({ip_nbo}, {port})
    if fd1 < 0 {{
        print("FAIL_CONN1={{fd1}}")
    }}
    _t1 = tcp_set_timeout(fd1, 2000)

    # Invalid arg checks on valid fd1 before reading
    rc_neg = tcp_read_into(fd1, bytes_new(16), -1)
    rc_zero = tcp_read_into(fd1, bytes_new(16), 0)

    small = bytes_new(8)
    for _i in 0..6 {{ bytes_push(small, 65) }}
    rc_cap = tcp_read_into(fd1, small, 4)

    full = bytes_new(4)
    for _i in 0..4 {{ bytes_push(full, 66) }}
    rc_full = tcp_read_into(fd1, full, 1)

    # Pre-seed buffer with "PRE:" to verify append semantics
    buf = bytes_new(64)
    bytes_push(buf, 80)
    bytes_push(buf, 82)
    bytes_push(buf, 69)
    bytes_push(buf, 58)

    got = 0
    for got < 10 {{
        r = tcp_read_into(fd1, buf, 10 - got)
        if r <= 0 {{
            break
        }}
        got += r
    }}
    rc_eof = tcp_read_into(fd1, buf, 16)
    _c1 = tcp_close(fd1)

    # 2. SO_RCVTIMEO timeout -> rc == -11 (-EAGAIN)
    fd2 = tcp_connect_ipv4({ip_nbo}, {port})
    _t2 = tcp_set_timeout(fd2, 120)
    tbuf = bytes_new(32)
    rc_to = tcp_read_into(fd2, tbuf, 16)
    _c2 = tcp_close(fd2)

    s = str_slice(buf, 0, len(buf))
    print("data={{s}} got={{got}} eof={{rc_eof}} to={{rc_to}} neg={{rc_neg}} zero={{rc_zero}} cap={{rc_cap}} full={{rc_full}}")
}}
""")
        expected = "data=PRE:HELLOWORLD got=10 eof=0 to=-11 neg=-22 zero=0 cap=-22 full=-22"
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src, sandbox=sb)
            assert rr.returncode == 0, f"{mode_name} failed (rc={rr.returncode}): {rr.stdout}{rr.stderr}"
            out = rr.stdout.strip()
            assert out == expected, f"{mode_name}: expected {expected!r}, got {out!r}"
        return "normal + --sandbox verified (append, EOF=0, timeout=-11, bad args=-22)"
    finally:
        stop_ev.set()
        try:
            srv.close()
        except Exception:
            pass
        at.join(timeout=1.0)
        for t in threads:
            t.join(timeout=1.0)
        shutil.rmtree(td, ignore_errors=True)


def test_builtin_udp_exchange_ipv4():
    td = tempfile.mkdtemp(prefix="spar_t2_udp_")
    stop_ev = threading.Event()

    echo_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo_sock.bind(("127.0.0.1", 0))
    echo_sock.settimeout(0.15)
    echo_port = echo_sock.getsockname()[1]

    silent_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent_sock.bind(("127.0.0.1", 0))
    silent_sock.settimeout(0.15)
    silent_port = silent_sock.getsockname()[1]

    def echo_loop():
        while not stop_ev.is_set():
            try:
                data, addr = echo_sock.recvfrom(4096)
                if data == b"OVERSIZE":
                    echo_sock.sendto(b"Z" * 200, addr)
                else:
                    echo_sock.sendto(b"ECHO:" + data, addr)
            except socket.timeout:
                continue
            except OSError:
                break

    def silent_loop():
        while not stop_ev.is_set():
            try:
                silent_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

    t1 = threading.Thread(target=echo_loop, daemon=True)
    t2 = threading.Thread(target=silent_loop, daemon=True)
    t1.start()
    t2.start()

    try:
        ip_nbo = ipv4_to_nbo_int("127.0.0.1")
        src = write_src(td, "udp_test.spar", f"""allow stdout
allow alloc
allow net.connect

fn s2b(s: str) bytes {{
    n = len(s)
    b = bytes_new(n + 8)
    for i in 0..n {{ bytes_push(b, str_byte(s, i)) }}
    return b
}}

run {{
    req = s2b("ping-spar")
    resp = bytes_new(128)
    rc_ok = udp_exchange_ipv4({ip_nbo}, {echo_port}, req, resp, 1500)
    s_ok = str_slice(resp, 0, len(resp))

    # Append behavior into non-empty resp buffer
    resp2 = bytes_new(128)
    bytes_push(resp2, 72)
    bytes_push(resp2, 58)
    rc_app = udp_exchange_ipv4({ip_nbo}, {echo_port}, s2b("ok"), resp2, 1500)
    s_app = str_slice(resp2, 0, len(resp2))

    # Timeout (-11)
    resp_to = bytes_new(128)
    rc_to = udp_exchange_ipv4({ip_nbo}, {silent_port}, req, resp_to, 120)

    # Oversized reply (-90 == -EMSGSIZE, resp len unchanged)
    resp_ov = bytes_new(32)
    bytes_push(resp_ov, 80)
    bytes_push(resp_ov, 58)
    rc_ov = udp_exchange_ipv4({ip_nbo}, {echo_port}, s2b("OVERSIZE"), resp_ov, 1500)
    ov_len = len(resp_ov)
    ov_str = str_slice(resp_ov, 0, ov_len)

    # Bad args (all must return -22)
    rc_to0 = udp_exchange_ipv4({ip_nbo}, {echo_port}, req, bytes_new(64), 0)
    rc_toneg = udp_exchange_ipv4({ip_nbo}, {echo_port}, req, bytes_new(64), -10)
    rc_p0 = udp_exchange_ipv4({ip_nbo}, 0, req, bytes_new(64), 500)
    rc_p65536 = udp_exchange_ipv4({ip_nbo}, 65536, req, bytes_new(64), 500)
    rc_empty = udp_exchange_ipv4({ip_nbo}, {echo_port}, bytes_new(8), bytes_new(64), 500)
    full = bytes_new(4)
    for _i in 0..4 {{ bytes_push(full, 88) }}
    rc_full = udp_exchange_ipv4({ip_nbo}, {echo_port}, req, full, 500)

    print("ok={{rc_ok}}:{{s_ok}} app={{rc_app}}:{{s_app}} to={{rc_to}} ov={{rc_ov}}:{{ov_len}}:{{ov_str}} bad={{rc_to0}},{{rc_toneg}},{{rc_p0}},{{rc_p65536}},{{rc_empty}},{{rc_full}}")
}}
""")
        expected = "ok=14:ECHO:ping-spar app=7:H:ECHO:ok to=-11 ov=-90:2:P: bad=-22,-22,-22,-22,-22,-22"
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src, sandbox=sb)
            assert rr.returncode == 0, f"{mode_name} failed: {rr.stdout}{rr.stderr}"
            out = rr.stdout.strip()
            assert out == expected, f"{mode_name}: expected {expected!r}, got {out!r}"

        # Capability gate: E0401 when allow net.connect is omitted
        expect_diag(td, "udp_no_cap.spar", f"""allow stdout
allow alloc
run {{
    req = bytes_new(4)
    bytes_push(req, 120)
    _rc = udp_exchange_ipv4({ip_nbo}, {echo_port}, req, bytes_new(32), 500)
}}
""", "E0401")
        expect_diag(td, "tcp_ri_no_cap.spar", """allow stdout
allow alloc
run {
    _rc = tcp_read_into(3, bytes_new(32), 16)
}
""", "E0401")

        # E0407 Secret-buffer compile rejection on BOTH AArch64 and --target=x86_64
        tcp_secret_code = """allow stdout
allow alloc
allow net.connect
run {
    s = secret_new(32)
    _rc = tcp_read_into(3, s, 16)
}
"""
        udp_secret_code = f"""allow stdout
allow alloc
allow net.connect
run {{
    req = bytes_new(8)
    bytes_push(req, 65)
    s = secret_new(32)
    _rc = udp_exchange_ipv4({ip_nbo}, {echo_port}, req, s, 500)
}}
"""
        expect_diag(td, "tcp_ri_secret.spar", tcp_secret_code, "E0407")
        expect_diag(td, "udp_secret.spar", udp_secret_code, "E0407")
        for tgt in (None, "x86_64"):
            expect_build_diag(td, "tcp_ri_secret_b.spar", tcp_secret_code, "E0407", target=tgt)
            expect_build_diag(td, "udp_secret_b.spar", udp_secret_code, "E0407", target=tgt)

        return "normal + --sandbox echo/timeout(-11)/oversize(-90)/6x bad-args(-22) + E0401 + E0407 (AArch64 & x86_64)"
    finally:
        stop_ev.set()
        for s in (echo_sock, silent_sock):
            try:
                s.close()
            except Exception:
                pass
        t1.join(timeout=1.0)
        t2.join(timeout=1.0)
        shutil.rmtree(td, ignore_errors=True)


def test_builtin_clock_unix_sec():
    td = tempfile.mkdtemp(prefix="spar_t2_clk_")
    try:
        # 1. Real UTC epoch (normal & --sandbox) within +/- 5s
        src_real = write_src(td, "clk_real.spar", """allow stdout
allow clock
run {
    t = clock_unix_sec()
    print("{t}")
}
""")
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            host_now = int(time.time())
            rr = build_and_run(td, src_real, sandbox=sb)
            assert rr.returncode == 0, f"{mode_name} failed: {rr.stdout}{rr.stderr}"
            spar_t = int(rr.stdout.strip())
            delta = abs(spar_t - host_now)
            assert delta <= 5, f"{mode_name}: clock_unix_sec={spar_t} vs host={host_now} (delta={delta}s)"

        # 2. Deterministic under spar sim --seed=42 (+ --sandbox) and sim_advance_ms
        src_sim = write_src(td, "clk_sim.spar", """allow stdout
allow clock
run {
    t0 = clock_unix_sec()
    _a = sim_advance_ms(4999)
    t1 = clock_unix_sec()
    _b = sim_advance_ms(1)
    t2 = clock_unix_sec()
    _c = sim_advance_ms(86400000)
    t3 = clock_unix_sec()
    print("{t0},{t1},{t2},{t3}")
}
""")
        expected_sim = "1767225600,1767225604,1767225605,1767312005"
        for extra in ([], ["--sandbox"]):
            r1 = run_cmd([SPAR_BIN, "sim", "--seed=42"] + extra + [src_sim])
            r2 = run_cmd([SPAR_BIN, "sim", "--seed=42"] + extra + [src_sim])
            assert r1.returncode == 0, f"sim {extra} failed: {r1.stdout}{r1.stderr}"
            assert r1.stdout.strip() == expected_sim, f"sim {extra}: got {r1.stdout.strip()!r}"
            assert r1.stdout == r2.stdout, f"sim {extra} non-deterministic"

        # 3. E0401 capability rejection without allow clock
        expect_diag(td, "clk_no_cap.spar", """allow stdout
run {
    t = clock_unix_sec()
    print("{t}")
}
""", "E0401")
        return "real UTC (+/-5s normal & --sandbox), deterministic sim (1767225600 + sim_advance_ms), E0401"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_builtins_x86_64_elf_wx():
    td = tempfile.mkdtemp(prefix="spar_t2_x64_")
    try:
        src = write_src(td, "all_builtins_x64.spar", """allow stdout
allow alloc
allow clock
allow net.connect

run {
    now = clock_unix_sec()
    req = bytes_new(8)
    bytes_push(req, 104)
    bytes_push(req, 105)
    resp = bytes_new(64)
    u = udp_exchange_ipv4(16777343, 5353, req, resp, 100)
    fd = tcp_connect_ipv4(16777343, 80)
    rb = bytes_new(32)
    tr = 0
    if fd >= 0 {
        tr = tcp_read_into(fd, rb, 16)
        _c = tcp_close(fd)
    }
    print("{now},{u},{tr}")
}
""")
        PT_LOAD = 1
        PT_DYNAMIC = 2
        PT_INTERP = 3
        PT_GNU_STACK = 0x6474E551

        details = []
        for label, sb in [("x86_64", False), ("x86_64+--sandbox", True)]:
            out_bin = build_spar(td, src, sandbox=sb, target="x86_64")
            info = parse_elf64_info(out_bin)
            assert info["ei_class"] == 2 and info["ei_data"] == 1, f"{label}: bad ELF class/endian"
            assert info["e_machine"] == 62, f"{label}: expected EM_X86_64 (62), got {info['e_machine']}"
            segs = info["segments"]
            has_gnu_stack = False
            has_rx = False
            load_count = 0
            for p_type, p_flags in segs:
                assert p_type not in (PT_INTERP, PT_DYNAMIC), f"{label}: not static (found p_type={p_type})"
                if p_type == PT_LOAD:
                    load_count += 1
                    assert not ((p_flags & 2) and (p_flags & 1)), (
                        f"{label}: W^X violated on PT_LOAD (flags={p_flags:#x})"
                    )
                    if (p_flags & 1) and not (p_flags & 2):
                        has_rx = True
                if p_type == PT_GNU_STACK:
                    has_gnu_stack = True
                    assert (p_flags & 1) == 0, f"{label}: PT_GNU_STACK is executable (flags={p_flags:#x})"
            assert load_count >= 1 and has_rx, f"{label}: missing R+X PT_LOAD"
            if sb:
                assert has_gnu_stack, f"{label}: missing PT_GNU_STACK under --sandbox"
            stack_note = "PT_GNU_STACK NX" if has_gnu_stack else "default NX"
            details.append(f"{label}({os.path.getsize(out_bin)}B, {load_count} PT_LOAD, {stack_note})")
        return "static W^X EM_X86_64 ELF64 verified: " + ", ".join(details)
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# SECTION 2 — NEW std/crypto.spar PRIMITIVES
# =============================================================================

def test_crypto_sha384_kats():
    td = tempfile.mkdtemp(prefix="spar_t2_sha384_")
    try:
        vectors = [
            ("empty", b""),
            ("abc", b"abc"),
            ("len111", b"A" * 111),
            ("len112", b"B" * 112),
            ("len4096", bytes(range(256)) * 16),
        ]
        # Write 4096B vector to a file so Spar reads it cleanly without huge string literal
        f4096 = os.path.join(td, "v4096.bin")
        with open(f4096, "wb") as f:
            f.write(vectors[4][1])

        expected = {name: hashlib.sha384(data).hexdigest() for name, data in vectors}

        src = write_src(td, "sha384_kats.spar", f"""allow stdout
allow alloc
allow fs.read
use std/crypto allow alloc

run {{
    h_empty = bytes_to_hex(sha384_bytes(bytes_new(1)))
    h_abc = bytes_to_hex(sha384_bytes(str_to_bytes("abc")))
    b111 = bytes_new(128)
    for _i in 0..111 {{ bytes_push(b111, 65) }}
    h_111 = bytes_to_hex(sha384_bytes(b111))
    b112 = bytes_new(128)
    for _i in 0..112 {{ bytes_push(b112, 66) }}
    h_112 = bytes_to_hex(sha384_bytes(b112))
    b4096 = fs_read("{f4096}")
    h_4096 = bytes_to_hex(sha384_bytes(b4096))
    print("empty={{h_empty}}")
    print("abc={{h_abc}}")
    print("len111={{h_111}}")
    print("len112={{h_112}}")
    print("len4096={{h_4096}}")
}}
""")
        rr = build_and_run(td, src)
        assert rr.returncode == 0, rr.stdout + rr.stderr
        got = dict(ln.split("=", 1) for ln in rr.stdout.strip().splitlines())
        for name, exp_hex in expected.items():
            assert got.get(name) == exp_hex, f"{name}: expected {exp_hex}, got {got.get(name)}"
        return f"all {len(vectors)} SHA-384 KATs (0B, 3B, 111B, 112B, 4096B) exact match vs hashlib.sha384"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_crypto_hybrid_kem_raw():
    td = tempfile.mkdtemp(prefix="spar_t2_hkem_")
    try:
        src = write_src(td, "hybrid_kem_raw_test.spar", """allow stdout
allow alloc
use std/crypto allow alloc

run {
    d32 = hex_to_bytes("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
    z32 = hex_to_bytes("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40")
    x_priv = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    m32 = hex_to_bytes("a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0")
    x_eph = hex_to_bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")

    pk = bytes_new(1248)
    sk = bytes_new(2464)
    _kr = hybrid_kem_keygen(d32, z32, x_priv, pk, sk)

    ct_raw = bytes_new(1152)
    ss_enc_raw = hybrid_kem_encaps_raw(pk, m32, x_eph, ct_raw) catch e {
        print("ENC_RAW_FAIL={e}")
        bytes_new(1)
    }
    ss_dec_raw = hybrid_kem_decaps_raw(sk, ct_raw) catch e {
        print("DEC_RAW_FAIL={e}")
        bytes_new(1)
    }

    ct_hash = bytes_new(1152)
    ss_enc_hash = hybrid_kem_encaps(pk, m32, x_eph, ct_hash) catch e { bytes_new(1) }
    ss_dec_hash = hybrid_kem_decaps(sk, ct_raw) catch e { bytes_new(1) }
    # F3-07 IND-CCA2: flipping bit 7 of ct[1119] MUST NOT decapsulate to the same shared secret!
    ct_bit7 = bytes_new(1152)
    for i in 0..1120 { bytes_push(ct_bit7, bytes_get(ct_raw, i)) }
    bytes_set(ct_bit7, 1119, bytes_get(ct_bit7, 1119) ^ 0x80)
    ss_dec_bit7 = hybrid_kem_decaps(sk, ct_bit7) catch e { bytes_new(1) }

    ok_lens = (len(ss_enc_raw) == 64) and ((len(ss_dec_raw) == 64) and (len(ct_raw) == 1120))
    ok_rt = ct_eq_bytes(ss_enc_raw, ss_dec_raw)
    ok_ct_eq = ct_eq_bytes(ct_raw, ct_hash)
    ok_sha3_rel = ((len(ss_enc_hash) == 32) and ct_eq_bytes(ss_enc_hash, ss_dec_hash)) and (not ct_eq_bytes(ss_enc_hash, ss_dec_bit7))

    # Low-order X25519 point rejection in encaps_raw (all-zero & canonical order-8 point)
    pk_zero = bytes_new(1248)
    for i in 0..1184 { bytes_push(pk_zero, bytes_get(pk, i)) }
    for _i in 0..32 { bytes_push(pk_zero, 0) }
    err_enc_zero = ""
    _e1 = hybrid_kem_encaps_raw(pk_zero, m32, x_eph, bytes_new(1152)) catch e {
        err_enc_zero = e
        bytes_new(1)
    }

    low_ord = hex_to_bytes("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
    pk_low = bytes_new(1248)
    for i in 0..1184 { bytes_push(pk_low, bytes_get(pk, i)) }
    for i in 0..32 { bytes_push(pk_low, bytes_get(low_ord, i)) }
    err_enc_low = ""
    _e2 = hybrid_kem_encaps_raw(pk_low, m32, x_eph, bytes_new(1152)) catch e {
        err_enc_low = e
        bytes_new(1)
    }

    # Low-order X25519 point rejection in decaps_raw
    ct_zero = bytes_new(1152)
    for i in 0..1088 { bytes_push(ct_zero, bytes_get(ct_raw, i)) }
    for _i in 0..32 { bytes_push(ct_zero, 0) }
    err_dec_zero = ""
    _d1 = hybrid_kem_decaps_raw(sk, ct_zero) catch e {
        err_dec_zero = e
        bytes_new(1)
    }

    ct_low = bytes_new(1152)
    for i in 0..1088 { bytes_push(ct_low, bytes_get(ct_raw, i)) }
    for i in 0..32 { bytes_push(ct_low, bytes_get(low_ord, i)) }
    err_dec_low = ""
    _d2 = hybrid_kem_decaps_raw(sk, ct_low) catch e {
        err_dec_low = e
        bytes_new(1)
    }

    rej_low = (str_index_of(err_enc_zero, "low-order") >= 0) and (
        (str_index_of(err_enc_low, "low-order") >= 0) and (
            (str_index_of(err_dec_zero, "low-order") >= 0) and
            (str_index_of(err_dec_low, "low-order") >= 0)
        )
    )

    # Non-empty out_pk / out_sk / out_ct rejection in hybrid_kem_*
    ne_pk = bytes_new(1248)
    bytes_push(ne_pk, 1)
    rc_ne_pk = hybrid_kem_keygen(d32, z32, x_priv, ne_pk, bytes_new(2464))
    ne_sk = bytes_new(2464)
    bytes_push(ne_sk, 2)
    rc_ne_sk = hybrid_kem_keygen(d32, z32, x_priv, bytes_new(1248), ne_sk)

    ne_ct1 = bytes_new(1152)
    bytes_push(ne_ct1, 3)
    err_ne_ct1 = ""
    _nc1 = hybrid_kem_encaps(pk, m32, x_eph, ne_ct1) catch e {
        err_ne_ct1 = e
        bytes_new(1)
    }

    ne_ct2 = bytes_new(1152)
    bytes_push(ne_ct2, 4)
    err_ne_ct2 = ""
    _nc2 = hybrid_kem_encaps_raw(pk, m32, x_eph, ne_ct2) catch e {
        err_ne_ct2 = e
        bytes_new(1)
    }

    rej_ne = ((rc_ne_pk == -1) and (rc_ne_sk == -1)) and (
        (str_index_of(err_ne_ct1, "must be empty") >= 0) and
        (str_index_of(err_ne_ct2, "must be empty") >= 0)
    )

    print("lens={ok_lens} rt={ok_rt} ct_eq={ok_ct_eq} sha3_rel={ok_sha3_rel} rej_low={rej_low} rej_ne={rej_ne}")
}
""")
        rr = build_and_run(td, src)
        assert rr.returncode == 0, rr.stdout + rr.stderr
        out = rr.stdout.strip()
        assert out == "lens=true rt=true ct_eq=true sha3_rel=true rej_low=true rej_ne=true", f"unexpected: {out!r}"
        return "64B ss_mlkem||ss_x25519 round-trip, SHA3-256==hybrid_kem_decaps, 4x low-order & 4x non-empty out_pk/sk/ct rejections"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_crypto_ecdsa_p384():
    td = tempfile.mkdtemp(prefix="spar_t2_p384_")
    try:
        key_pem = os.path.join(td, "p384.key")
        msg_path = os.path.join(td, "msg.bin")
        sig384_path = os.path.join(td, "sig384.der")
        sig256_path = os.path.join(td, "sig256.der")
        msg = b"Spar Track 2 ECDSA P-384 OpenSSL Interop Test Message!"
        with open(msg_path, "wb") as f:
            f.write(msg)

        subprocess.run(
            [OPENSSL_BIN, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-out", key_pem],
            check=True, capture_output=True,
        )
        subprocess.run(
            [OPENSSL_BIN, "dgst", "-sha384", "-sign", key_pem, "-out", sig384_path, msg_path],
            check=True, capture_output=True,
        )
        subprocess.run(
            [OPENSSL_BIN, "dgst", "-sha256", "-sign", key_pem, "-out", sig256_path, msg_path],
            check=True, capture_output=True,
        )

        with open(key_pem, "rb") as f:
            priv = serialization.load_pem_private_key(f.read(), password=None)
        pub_uncomp = priv.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        assert len(pub_uncomp) == 97 and pub_uncomp[0] == 4

        with open(sig384_path, "rb") as f:
            r384, s384 = decode_dss_signature(f.read())
        with open(sig256_path, "rb") as f:
            r256, s256 = decode_dss_signature(f.read())

        h384 = hashlib.sha384(msg).digest()
        h256 = hashlib.sha256(msg).digest()
        r384_b = r384.to_bytes(48, "big")
        s384_b = s384.to_bytes(48, "big")
        r256_b = r256.to_bytes(48, "big")
        s256_b = s256.to_bytes(48, "big")

        # Tampered vectors
        h384_bad = bytearray(h384); h384_bad[0] ^= 1
        r384_bad = bytearray(r384_b); r384_bad[47] ^= 1
        s384_bad = bytearray(s384_b); s384_bad[47] ^= 1
        pub_offcurve = bytearray(pub_uncomp); pub_offcurve[96] ^= 1
        zero48 = bytes(48)
        n_b = P384_N.to_bytes(48, "big")
        n_plus1_b = (P384_N + 1).to_bytes(48, "big")
        h_wrong_len = hashlib.sha512(msg).digest()  # 64 bytes (invalid for P-384)

        src = write_src(td, "p384_test.spar", f"""allow stdout
allow alloc
use std/crypto allow alloc

run {{
    pub = hex_to_bytes("{pub_uncomp.hex()}")
    h384 = hex_to_bytes("{h384.hex()}")
    r384 = hex_to_bytes("{r384_b.hex()}")
    s384 = hex_to_bytes("{s384_b.hex()}")
    h256 = hex_to_bytes("{h256.hex()}")
    r256 = hex_to_bytes("{r256_b.hex()}")
    s256 = hex_to_bytes("{s256_b.hex()}")

    ok384 = ecdsa_p384_verify(pub, h384, r384, s384)
    ok256 = ecdsa_p384_verify(pub, h256, r256, s256)

    b_msg = ecdsa_p384_verify(pub, hex_to_bytes("{bytes(h384_bad).hex()}"), r384, s384)
    b_r = ecdsa_p384_verify(pub, h384, hex_to_bytes("{bytes(r384_bad).hex()}"), s384)
    b_s = ecdsa_p384_verify(pub, h384, r384, hex_to_bytes("{bytes(s384_bad).hex()}"))
    b_q = ecdsa_p384_verify(hex_to_bytes("{bytes(pub_offcurve).hex()}"), h384, r384, s384)
    b_r0 = ecdsa_p384_verify(pub, h384, hex_to_bytes("{zero48.hex()}"), s384)
    b_s0 = ecdsa_p384_verify(pub, h384, r384, hex_to_bytes("{zero48.hex()}"))
    b_rn = ecdsa_p384_verify(pub, h384, hex_to_bytes("{n_b.hex()}"), s384)
    b_rn1 = ecdsa_p384_verify(pub, h384, hex_to_bytes("{n_plus1_b.hex()}"), s384)
    b_sn = ecdsa_p384_verify(pub, h384, r384, hex_to_bytes("{n_b.hex()}"))
    b_hlen = ecdsa_p384_verify(pub, hex_to_bytes("{h_wrong_len.hex()}"), r384, s384)

    all_bad = b_msg or (b_r or (b_s or (b_q or (b_r0 or (b_s0 or (b_rn or (b_rn1 or (b_sn or b_hlen))))))))
    print("ok384={{ok384}} ok256={{ok256}} all_bad={{all_bad}}")
}}
""")
        rr = build_and_run(td, src)
        assert rr.returncode == 0, rr.stdout + rr.stderr
        assert rr.stdout.strip() == "ok384=true ok256=true all_bad=false", f"unexpected: {rr.stdout!r}"
        return "OpenSSL secp384r1 SHA-384 & SHA-256 verified + 10 adversarial mutations rejected"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_crypto_rsa_pkcs1_pss_modpow():
    td = tempfile.mkdtemp(prefix="spar_t2_rsa_")
    try:
        msg = b"Spar Track 2 RSA-2048 & RSA-4096 PKCS#1 v1.5 + RSASSA-PSS Interop Vector"
        msg_path = os.path.join(td, "msg.bin")
        with open(msg_path, "wb") as f:
            f.write(msg)

        h256 = hashlib.sha256(msg).digest()
        h384 = hashlib.sha384(msg).digest()
        h512 = hashlib.sha512(msg).digest()

        def gen_key_and_sigs(bits, hashes_v15, hashes_pss):
            kp = os.path.join(td, f"rsa{bits}.key")
            subprocess.run(
                [OPENSSL_BIN, "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}", "-out", kp],
                check=True, capture_output=True,
            )
            with open(kp, "rb") as f:
                priv = serialization.load_pem_private_key(f.read(), password=None)
            pn = priv.public_key().public_numbers()
            klen = bits // 8
            n_b = pn.n.to_bytes(klen, "big")
            e_len = (pn.e.bit_length() + 7) // 8
            e_b = pn.e.to_bytes(e_len, "big")
            sigs_v15 = {}
            for h in hashes_v15:
                sp = os.path.join(td, f"sig{bits}_v15_{h}.bin")
                subprocess.run(
                    [OPENSSL_BIN, "dgst", f"-sha{h}", "-sign", kp, "-out", sp, msg_path],
                    check=True, capture_output=True,
                )
                with open(sp, "rb") as f:
                    sigs_v15[h] = f.read()
            sigs_pss = {}
            for h in hashes_pss:
                sp = os.path.join(td, f"sig{bits}_pss_{h}.bin")
                subprocess.run(
                    [
                        OPENSSL_BIN, "dgst", f"-sha{h}",
                        "-sigopt", "rsa_padding_mode:pss",
                        "-sigopt", "rsa_pss_saltlen:digest",
                        "-sigopt", f"rsa_mgf1_md:sha{h}",
                        "-sign", kp, "-out", sp, msg_path,
                    ],
                    check=True, capture_output=True,
                )
                with open(sp, "rb") as f:
                    sigs_pss[h] = f.read()
            return n_b, e_b, sigs_v15, sigs_pss

        n2048, e2048, v15_2048, pss_2048 = gen_key_and_sigs(2048, [256, 384, 512], [256, 384, 512])
        n4096, e4096, v15_4096, pss_4096 = gen_key_and_sigs(4096, [256, 384, 512], [256, 384, 512])
        n1024, e1024, v15_1024, pss_1024 = gen_key_and_sigs(1024, [256], [256])

        # Reference rsa_modpow value computed in Python
        ref_modpow = pow(
            int.from_bytes(v15_2048[256], "big"),
            int.from_bytes(e2048, "big"),
            int.from_bytes(n2048, "big"),
        ).to_bytes(256, "big")

        # Bleichenbacher e=3 cube-root forgery against a genuine 2048-bit RSA key with e=3
        key_e3 = rsa.generate_private_key(public_exponent=3, key_size=2048)
        n_e3_int = key_e3.public_key().public_numbers().n
        n_e3 = n_e3_int.to_bytes(256, "big")
        prefix_block = b"\x00\x01" + (b"\xff" * 8) + b"\x00" + RSA_DIGEST_INFO_SHA256 + h256
        target_int = int.from_bytes(prefix_block + bytes(256 - len(prefix_block)), "big")
        s_forge_int = icbrt_ceil(target_int)
        assert s_forge_int < n_e3_int
        forged_em = pow(s_forge_int, 3, n_e3_int).to_bytes(256, "big")
        assert forged_em.startswith(prefix_block), "Bleichenbacher e=3 cube-root construction failed"
        s_forge = s_forge_int.to_bytes(256, "big")

        # Tampered sigs & digest + 2047-bit RSA modulus (256B starting with 0x7F, odd)
        sig_v15_tampered = bytearray(v15_2048[256]); sig_v15_tampered[255] ^= 1
        sig_pss_tampered = bytearray(pss_2048[256]); sig_pss_tampered[255] ^= 1
        h256_tampered = bytearray(h256); h256_tampered[0] ^= 1
        n2047 = bytearray(n2048)
        n2047[0] = 0x7F
        n2047[255] |= 0x01
        sig2047 = bytearray(v15_2048[256])
        sig2047[0] = 0x01

        # Write binary blobs to td and load via fs_read in Spar (keeps Spar source concise & fast to compile)
        blobs = {
            "n2048": n2048, "e2048": e2048,
            "v15_2048_256": v15_2048[256], "v15_2048_384": v15_2048[384], "v15_2048_512": v15_2048[512],
            "pss_2048_256": pss_2048[256], "pss_2048_384": pss_2048[384], "pss_2048_512": pss_2048[512],
            "n4096": n4096, "e4096": e4096,
            "v15_4096_256": v15_4096[256], "v15_4096_384": v15_4096[384], "v15_4096_512": v15_4096[512],
            "pss_4096_256": pss_4096[256], "pss_4096_384": pss_4096[384], "pss_4096_512": pss_4096[512],
            "n1024": n1024, "e1024": e1024,
            "v15_1024_256": v15_1024[256], "pss_1024_256": pss_1024[256],
            "n2047": bytes(n2047), "sig2047": bytes(sig2047),
            "ref_modpow": ref_modpow,
            "n_e3": n_e3, "s_forge": s_forge,
            "sig_v15_tampered": bytes(sig_v15_tampered),
            "sig_pss_tampered": bytes(sig_pss_tampered),
        }
        for k, v in blobs.items():
            with open(os.path.join(td, f"{k}.bin"), "wb") as f:
                f.write(v)

        src = write_src(td, "rsa_test.spar", f"""allow stdout
allow alloc
allow fs.read
use std/crypto allow alloc

run {{
    h256 = hex_to_bytes("{h256.hex()}")
    h384 = hex_to_bytes("{h384.hex()}")
    h512 = hex_to_bytes("{h512.hex()}")
    h256_bad = hex_to_bytes("{bytes(h256_tampered).hex()}")

    n2 = fs_read("{td}/n2048.bin")
    e2 = fs_read("{td}/e2048.bin")
    n4 = fs_read("{td}/n4096.bin")
    e4 = fs_read("{td}/e4096.bin")
    n1 = fs_read("{td}/n1024.bin")
    e1 = fs_read("{td}/e1024.bin")

    v2_256 = fs_read("{td}/v15_2048_256.bin")
    v2_384 = fs_read("{td}/v15_2048_384.bin")
    v2_512 = fs_read("{td}/v15_2048_512.bin")
    p2_256 = fs_read("{td}/pss_2048_256.bin")
    p2_384 = fs_read("{td}/pss_2048_384.bin")
    p2_512 = fs_read("{td}/pss_2048_512.bin")

    v4_256 = fs_read("{td}/v15_4096_256.bin")
    v4_384 = fs_read("{td}/v15_4096_384.bin")
    v4_512 = fs_read("{td}/v15_4096_512.bin")
    p4_256 = fs_read("{td}/pss_4096_256.bin")
    p4_384 = fs_read("{td}/pss_4096_384.bin")
    p4_512 = fs_read("{td}/pss_4096_512.bin")

    # 1. Valid RSA-2048 (PKCS#1 v1.5 + PSS, SHA-256/384/512)
    ok_2048 = rsa_pkcs1v15_verify(n2, e2, 256, h256, v2_256) and (
        rsa_pkcs1v15_verify(n2, e2, 384, h384, v2_384) and (
            rsa_pkcs1v15_verify(n2, e2, 512, h512, v2_512) and (
                rsa_pss_verify(n2, e2, 256, h256, p2_256) and (
                    rsa_pss_verify(n2, e2, 384, h384, p2_384) and
                    rsa_pss_verify(n2, e2, 512, h512, p2_512)
                )
            )
        )
    )

    # 2. Valid RSA-4096 (PKCS#1 v1.5 + PSS, SHA-256/384/512)
    ok_4096 = rsa_pkcs1v15_verify(n4, e4, 256, h256, v4_256) and (
        rsa_pkcs1v15_verify(n4, e4, 384, h384, v4_384) and (
            rsa_pkcs1v15_verify(n4, e4, 512, h512, v4_512) and (
                rsa_pss_verify(n4, e4, 256, h256, p4_256) and (
                    rsa_pss_verify(n4, e4, 384, h384, p4_384) and
                    rsa_pss_verify(n4, e4, 512, h512, p4_512)
                )
            )
        )
    )

    # 3. F3-14: rsa_modpow is now privatized (_rsa_modpow_public); invalid-modulus & e=1 gates checked via verify
    n2047 = fs_read("{td}/n2047.bin")
    sig2047 = fs_read("{td}/sig2047.bin")
    ok_mp_all = (not rsa_pkcs1v15_verify(n2, hex_to_bytes("01"), 256, h256, v2_256)) and (
        (not rsa_pkcs1v15_verify(n2, e2, 256, h256, n2)) and
        (not rsa_pss_verify(n2, hex_to_bytes("01"), 256, h256, p2_256))
    )

    # 4. Adversarial rejections
    b_tamp_v15 = rsa_pkcs1v15_verify(n2, e2, 256, h256, fs_read("{td}/sig_v15_tampered.bin"))
    b_tamp_pss = rsa_pss_verify(n2, e2, 256, h256, fs_read("{td}/sig_pss_tampered.bin"))
    b_msg_v15 = rsa_pkcs1v15_verify(n2, e2, 256, h256_bad, v2_256)
    b_msg_pss = rsa_pss_verify(n2, e2, 256, h256_bad, p2_256)
    b_bleich = rsa_pkcs1v15_verify(fs_read("{td}/n_e3.bin"), hex_to_bytes("03"), 256, h256, fs_read("{td}/s_forge.bin"))
    b_xpad1 = rsa_pss_verify(n2, e2, 256, h256, v2_256)
    b_xpad2 = rsa_pkcs1v15_verify(n2, e2, 256, h256, p2_256)
    b_rsa1024_v15 = rsa_pkcs1v15_verify(n1, e1, 256, h256, fs_read("{td}/v15_1024_256.bin"))
    b_rsa1024_pss = rsa_pss_verify(n1, e1, 256, h256, fs_read("{td}/pss_1024_256.bin"))
    b_rsa2047_v15 = rsa_pkcs1v15_verify(n2047, e2, 256, h256, sig2047)
    b_rsa2047_pss = rsa_pss_verify(n2047, e2, 256, h256, sig2047)

    any_bad = b_tamp_v15 or (b_tamp_pss or (b_msg_v15 or (b_msg_pss or (
        b_bleich or (b_xpad1 or (b_xpad2 or (b_rsa1024_v15 or (b_rsa1024_pss or (b_rsa2047_v15 or b_rsa2047_pss)))))
    ))))
    print("ok2048={{ok_2048}} ok4096={{ok_4096}} okmp={{ok_mp_all}} any_bad={{any_bad}}")
}}
""")
        rr = build_and_run(td, src)
        assert rr.returncode == 0, rr.stdout + rr.stderr
        assert rr.stdout.strip() == "ok2048=true ok4096=true okmp=true any_bad=false", f"unexpected: {rr.stdout!r}"
        return "RSA-2048 & RSA-4096 (SHA-256/384/512, v1.5 & PSS) + modpow + Bleichenbacher e=3, RSA-1024 & 2047-bit rejected"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# SECTION 3 — PURE-SPAR DNS RESOLVER (std/dns.spar)
# =============================================================================

def dns_encode_name(name):
    out = bytearray()
    for lbl in name.rstrip(".").split("."):
        b = lbl.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def dns_header(txid, flags, qd=1, an=0, ns=0, ar=0):
    return struct.pack("!HHHHHH", txid & 0xFFFF, flags & 0xFFFF, qd, an, ns, ar)


def dns_question(name, qtype=1, qclass=1):
    return dns_encode_name(name) + struct.pack("!HH", qtype, qclass)


def dns_rr(owner_wire, rtype, rdata, rclass=1, ttl=60):
    return owner_wire + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def test_dns_validation_unit():
    td = tempfile.mkdtemp(prefix="spar_t2_dnsval_")
    try:
        l63 = "a" * 63
        l64 = "a" * 64
        # 253 bytes valid: 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253
        h253 = f"{l63}.{l63}.{l63}." + ("b" * 61)
        assert len(h253) == 253
        # 254 bytes invalid: 63 + 1 + 63 + 1 + 63 + 1 + 62 = 254
        h254 = f"{l63}.{l63}.{l63}." + ("b" * 62)
        assert len(h254) == 254

        src = write_src(td, "dns_val.spar", f"""allow stdout
allow alloc
allow net.connect
allow fs.read
use std/dns allow net.connect, fs.read, alloc

fn must_fail_ipv4(s: str) bool {{
    if dns_is_ipv4(s) {{ return false }}
    failed = false
    _v = dns_ipv4_parse(s) catch _e {{ failed = true; 0 }}
    return failed
}}

fn must_fail_host(h: str) bool {{
    failed = false
    _q = dns_build_query(1, h) catch _e {{ failed = true; bytes_new(1) }}
    return failed
}}

fn make_ctrl_host(ctrl_byte: int) str {{
    b = bytes_new(16)
    bytes_push(b, 97)
    bytes_push(b, ctrl_byte)
    bytes_push(b, 98)
    bytes_push(b, 46)
    bytes_push(b, 99)
    bytes_push(b, 111)
    bytes_push(b, 109)
    return str_slice(b, 0, len(b))
}}

run {{
    # Valid IPv4
    v1 = dns_ipv4_parse("127.0.0.1") catch _e {{ -1 }}
    v2 = dns_ipv4_parse("0.0.0.0") catch _e {{ -1 }}
    v3 = dns_ipv4_parse("255.255.255.255") catch _e {{ -1 }}
    ok_ipv4_valid = (v1 == 16777343) and ((v2 == 0) and (v3 == 4294967295))

    # Strict IPv4 rejections
    ok_ipv4_bad = must_fail_ipv4("01.2.3.4") and (
        must_fail_ipv4("00.0.0.0") and (
            must_fail_ipv4("1.02.3.4") and (
                must_fail_ipv4("256.0.0.1") and (
                    must_fail_ipv4("1.2.3.999") and (
                        must_fail_ipv4("1.2.3") and (
                            must_fail_ipv4("1.2.3.4.5") and (
                                must_fail_ipv4(".1.2.3.4") and (
                                    must_fail_ipv4("1.2.3.4.") and (
                                        must_fail_ipv4("1..2.3") and (
                                            must_fail_ipv4("") and
                                            must_fail_ipv4("1.2.3.a")
                                        )
                                    )
                                )
                            )
                        )
                    )
                )
            )
        )
    )

    # Valid hostnames (including trailing dot, 63B label, 253B host)
    q1 = dns_build_query(42, "example.com") catch _e {{ bytes_new(1) }}
    q2 = dns_build_query(42, "sub-1.example.com.") catch _e {{ bytes_new(1) }}
    q3 = dns_build_query(42, "{l63}.com") catch _e {{ bytes_new(1) }}
    q4 = dns_build_query(42, "{h253}") catch _e {{ bytes_new(1) }}
    ok_host_valid = (len(q1) > 12) and ((len(q2) > 12) and ((len(q3) > 64) and (len(q4) > 250)))

    # Rejected hostnames (NUL, CR, LF, space, '|', 64B label, 254B host, leading/trailing '-', empty)
    ok_host_bad = must_fail_host("") and (
        must_fail_host(".") and (
            must_fail_host(make_ctrl_host(0)) and (
                must_fail_host(make_ctrl_host(13)) and (
                    must_fail_host(make_ctrl_host(10)) and (
                        must_fail_host(make_ctrl_host(32)) and (
                            must_fail_host("a|b.com") and (
                                must_fail_host("{l64}.com") and (
                                    must_fail_host("{h254}") and (
                                        must_fail_host("-bad.com") and (
                                            must_fail_host("bad-.com") and (
                                                must_fail_host("ok.-bad.com") and
                                                must_fail_host("a..b.com")
                                            )
                                        )
                                    )
                                )
                            )
                        )
                    )
                )
            )
        )
    )

    # resolv.conf parser check (including duplicate IP deduplication)
    rc_txt = "# comment\\n; semicolon\\nnameserver ::1\\nnameserver 01.2.3.4\\nnameserver 1.1.1.1\\nnameserver 8.8.8.8 # inline\\nnameserver 1.1.1.1\\nnameserver 8.8.8.8\\nnameserver 9.9.9.9\\n"
    ns = dns_parse_resolv_conf(rc_txt)
    ok_resolv = ns == "1.1.1.1,8.8.8.8,9.9.9.9"

    print("ip_v={{ok_ipv4_valid}} ip_b={{ok_ipv4_bad}} h_v={{ok_host_valid}} h_b={{ok_host_bad}} rc={{ok_resolv}}")
}}
""")
        rr = build_and_run(td, src)
        assert rr.returncode == 0, rr.stdout + rr.stderr
        assert rr.stdout.strip() == "ip_v=true ip_b=true h_v=true h_b=true rc=true", f"unexpected: {rr.stdout!r}"
        return "strict IPv4 (12 bad forms rejected), hostname (NUL/CR/LF/space/'|'/64B/254B/hyphen), resolv.conf dedup"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_dns_adversarial_parser():
    td = tempfile.mkdtemp(prefix="spar_t2_dnsparse_")
    try:
        TX = 0x4242
        RESP_OK = 0x8180  # QR=1, RD=1, RA=1, RCODE=0

        # Valid direct A record using compression pointer 0xC00C
        q_ok = dns_question("good.test")
        pkt_valid_a = dns_header(TX, RESP_OK, 1, 1) + q_ok + dns_rr(b"\xc0\x0c", 1, bytes([203, 0, 113, 7]))

        # Valid 2-hop CNAME chain
        pkt_valid_cname = (
            dns_header(TX, RESP_OK, 1, 3)
            + q_ok
            + dns_rr(b"\xc0\x0c", 5, dns_encode_name("c1.test"))
            + dns_rr(dns_encode_name("c1.test"), 5, dns_encode_name("c2.test"))
            + dns_rr(dns_encode_name("c2.test"), 1, bytes([198, 51, 100, 99]))
        )

        # Valid A record with ARCOUNT=1 (trailing EDNS0 OPT additional record MUST pass)
        edns0_opt = b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"
        pkt_valid_ar1 = (
            dns_header(TX, RESP_OK, 1, 1, ns=0, ar=1)
            + q_ok
            + dns_rr(b"\xc0\x0c", 1, bytes([203, 0, 113, 8]))
            + edns0_opt
        )

        # Valid 128-RR response with 8-hop CNAME chain (119 TXT RRs + 8 CNAMEs + 1 A = 128 RRs)
        rrs_128 = bytearray()
        for i in range(119):
            rrs_128.extend(dns_rr(b"\xc0\x0c", 16, b"\x02ok"))
        prev128 = "good.test"
        for i in range(1, 9):
            nxt128 = f"hop{i}.test"
            rrs_128.extend(dns_rr(dns_encode_name(prev128), 5, dns_encode_name(nxt128)))
            prev128 = nxt128
        rrs_128.extend(dns_rr(dns_encode_name(prev128), 1, bytes([198, 51, 100, 128])))
        pkt_valid_128rr = dns_header(TX, RESP_OK, 1, 128) + q_ok + bytes(rrs_128)

        # 1. Wrong TXID
        p_txid = dns_header(TX ^ 1, RESP_OK, 1, 1) + q_ok + dns_rr(b"\xc0\x0c", 1, bytes([1, 2, 3, 4]))
        # 2. QR=0
        p_qr0 = dns_header(TX, 0x0100, 1, 1) + q_ok + dns_rr(b"\xc0\x0c", 1, bytes([1, 2, 3, 4]))
        # 3. NXDOMAIN (RCODE=3)
        p_nxdom = dns_header(TX, 0x8183, 1, 0) + q_ok
        # 4. SERVFAIL (RCODE=2)
        p_servfail = dns_header(TX, 0x8182, 1, 0) + q_ok
        # 5. TC=1 (truncated)
        p_tc1 = dns_header(TX, 0x8380, 1, 0) + q_ok
        # 6. Compression pointer self-loop (ptr == off = 12 -> forward compression pointer)
        p_selfloop = dns_header(TX, RESP_OK, 1, 1) + b"\xc0\x0c\x00\x01\x00\x01"
        # 7. Forward compression pointer (off 12 -> off 14 > 12 -> forward compression pointer)
        p_fwd = dns_header(TX, RESP_OK, 1, 1) + b"\xc0\x0e\xc0\x0c\x00\x01\x00\x01"
        # 8. Compression pointer OOB (0xC0FF)
        p_oob = dns_header(TX, RESP_OK, 1, 1) + b"\xc0\xff\x00\x01\x00\x01"
        # 9. Compression pointer into 12-byte header (0xC004)
        p_hdrptr = dns_header(TX, RESP_OK, 1, 1) + b"\xc0\x04\x00\x01\x00\x01"

        # 10. Strictly backward 33-hop compression pointer chain (exceeds 32-hop cap, every ptr < off)
        # RR #1 (TXT) holds 32 chained backward pointers inside its RDATA; RR #2 owner points backward into RR #1 RDATA.
        base_q2 = dns_header(TX, RESP_OK, 1, 2) + q_ok
        txt_rdata_off = len(base_q2) + 2 + 10  # 2B owner ptr + 10B RR header
        bchain = bytearray()
        bchain.extend(struct.pack("!H", 0xC000 | 12))  # hop 33: points back to QNAME at offset 12
        for i in range(1, 32):
            prev_off = txt_rdata_off + (i - 1) * 2
            bchain.extend(struct.pack("!H", 0xC000 | prev_off))  # strictly < current offset
        last_hop_off = txt_rdata_off + 31 * 2
        p_33hop = (
            base_q2
            + dns_rr(b"\xc0\x0c", 16, bytes(bchain))
            + dns_rr(struct.pack("!H", 0xC000 | last_hop_off), 1, bytes([1, 2, 3, 4]))
        )

        # 11. Strictly backward decompression bomb (>254 wire bytes via 5 chained 60B labels, every ptr < off, only 5 jumps)
        bomb_base = dns_header(TX, RESP_OK, 1, 2) + q_ok
        bomb_rdata_off = len(bomb_base) + 2 + 10
        chunks = bytearray()
        chunk_offs = []
        for i in range(5):
            chunk_offs.append(bomb_rdata_off + len(chunks))
            lbl = bytes([60]) + (b"a" * 60)
            if i == 0:
                chunks.extend(lbl + b"\x00")
            else:
                chunks.extend(lbl + struct.pack("!H", 0xC000 | chunk_offs[i - 1]))
        p_bomb = (
            bomb_base
            + dns_rr(b"\xc0\x0c", 16, bytes(chunks))
            + dns_rr(struct.pack("!H", 0xC000 | chunk_offs[4]), 1, bytes([1, 2, 3, 4]))
        )

        # 12. CNAME cycle (good.test -> loop.test -> good.test)
        p_cname_cycle = (
            dns_header(TX, RESP_OK, 1, 2)
            + q_ok
            + dns_rr(b"\xc0\x0c", 5, dns_encode_name("loop.test"))
            + dns_rr(dns_encode_name("loop.test"), 5, b"\xc0\x0c")
        )

        # 13. 9-hop CNAME chain (exceeds max depth 8)
        rrs_9 = bytearray()
        prev = "good.test"
        for i in range(1, 10):
            nxt = f"h{i}.test"
            rrs_9.extend(dns_rr(dns_encode_name(prev), 5, dns_encode_name(nxt)))
            prev = nxt
        rrs_9.extend(dns_rr(dns_encode_name(prev), 1, bytes([1, 2, 3, 4])))
        p_cname_9 = dns_header(TX, RESP_OK, 1, 10) + q_ok + bytes(rrs_9)

        # 14. Spoofed unrelated A record (question=good.test, answer=evil.test)
        p_spoof = dns_header(TX, RESP_OK, 1, 1) + q_ok + dns_rr(dns_encode_name("evil.test"), 1, bytes([6, 6, 6, 6]))

        # 15. QDCOUNT=2
        p_qd2 = dns_header(TX, RESP_OK, 2, 1) + q_ok + q_ok + dns_rr(b"\xc0\x0c", 1, bytes([1, 2, 3, 4]))

        # 16. ANCOUNT=129 (> 128)
        p_an129 = dns_header(TX, RESP_OK, 1, 129) + q_ok + dns_rr(b"\xc0\x0c", 1, bytes([1, 2, 3, 4]))

        # 17. Invalid '|' character in DNS response label
        p_pipe_lbl = (
            dns_header(TX, RESP_OK, 1, 1)
            + q_ok
            + dns_rr(b"\xc0\x0c", 5, b"\x03a|b\x04test\x00")
        )

        # 18. Trailing garbage bytes when NSCOUNT==0 and ARCOUNT==0
        p_trailing = pkt_valid_a + b"\xde\xad"

        bad_cases = [
            ("wrong_txid", p_txid, "transaction ID mismatch"),
            ("qr0", p_qr0, "QR=0"),
            ("nxdomain", p_nxdom, "NXDOMAIN"),
            ("servfail", p_servfail, "SERVFAIL"),
            ("tc1", p_tc1, "TC=1"),
            ("ptr_selfloop", p_selfloop, "forward compression pointer"),
            ("ptr_fwd", p_fwd, "forward compression pointer"),
            ("ptr_oob", p_oob, "out of bounds"),
            ("ptr_header", p_hdrptr, "header"),
            ("ptr_33hop", p_33hop, "hop limit"),
            ("decomp_bomb", p_bomb, "exceeds 255"),
            ("cname_cycle", p_cname_cycle, "CNAME cycle"),
            ("cname_9hop", p_cname_9, "maximum depth"),
            ("spoof_a", p_spoof, "no A record"),
            ("qdcount2", p_qd2, "QDCOUNT"),
            ("ancount129", p_an129, "ANCOUNT"),
            ("pipe_label", p_pipe_lbl, "invalid character in response label"),
            ("trailing_garbage", p_trailing, "unexpected trailing bytes"),
        ]

        # Write large 128-RR packet to a file for clean loading via fs_read
        p128_path = os.path.join(td, "pkt_128rr.bin")
        with open(p128_path, "wb") as f:
            f.write(pkt_valid_128rr)

        checks_spar = []
        for name, pkt, expect_sub in bad_cases:
            checks_spar.append(
                f'    check_reject("{name}", hex_to_bytes("{pkt.hex()}"), "{expect_sub}")'
            )

        src = write_src(td, "dns_adv.spar", f"""allow stdout
allow alloc
allow net.connect
allow fs.read
use std/dns allow net.connect, fs.read, alloc

pure fn _hn(c: int) int {{
    if (c >= 48) and (c <= 57) {{ return c - 48 }}
    if (c >= 97) and (c <= 102) {{ return (c - 97) + 10 }}
    return (c - 65) + 10
}}

fn hex_to_bytes(s: str) bytes {{
    n = len(s) / 2
    out = bytes_new(n + 8)
    for i in 0..n {{
        hi = _hn(str_byte(s, i * 2))
        lo = _hn(str_byte(s, (i * 2) + 1))
        bytes_push(out, (hi << 4) | lo)
    }}
    return out
}}

fn check_reject(label: str, pkt: bytes, expect_sub: str) {{
    err = ""
    ip = dns_parse_response(pkt, {TX}, "good.test") catch e {{
        err = e
        ""
    }}
    if (len(err) == 0) or (str_index_of(err, expect_sub) < 0) {{
        print("FAIL:{{label}}:ip={{ip}}:err={{err}}")
    }} else {{
        print("OK:{{label}}")
    }}
}}

run {{
    ip1 = dns_parse_response(hex_to_bytes("{pkt_valid_a.hex()}"), {TX}, "good.test") catch e {{ "ERR:" + e }}
    ip2 = dns_parse_response(hex_to_bytes("{pkt_valid_cname.hex()}"), {TX}, "good.test") catch e {{ "ERR:" + e }}
    ip3 = dns_parse_response(hex_to_bytes("{pkt_valid_ar1.hex()}"), {TX}, "good.test") catch e {{ "ERR:" + e }}
    ip4 = dns_parse_response(fs_read("{p128_path}"), {TX}, "good.test") catch e {{ "ERR:" + e }}
    print("VALID1={{ip1}}")
    print("VALID2={{ip2}}")
    print("VALID3={{ip3}}")
    print("VALID4={{ip4}}")
{chr(10).join(checks_spar)}
}}
""")
        rr = build_and_run(td, src)
        assert rr.returncode == 0, rr.stdout + rr.stderr
        lines = rr.stdout.strip().splitlines()
        assert lines[0] == "VALID1=203.0.113.7", f"valid A failed: {lines[0]}"
        assert lines[1] == "VALID2=198.51.100.99", f"valid CNAME failed: {lines[1]}"
        assert lines[2] == "VALID3=203.0.113.8", f"valid ARCOUNT=1 failed: {lines[2]}"
        assert lines[3] == "VALID4=198.51.100.128", f"valid 128-RR + 8-hop CNAME failed: {lines[3]}"
        failures = [ln for ln in lines[4:] if not ln.startswith("OK:")]
        assert not failures, f"adversarial DNS cases failed: {failures}"
        assert len(lines) == 4 + len(bad_cases)
        return f"4 valid (incl. ARCOUNT=1 & 128-RR+8-hop CNAME) + all {len(bad_cases)} adversarial DNS packets properly rejected"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _decode_qname_from_query(pkt):
    off = 12
    labels = []
    while off < len(pkt):
        llen = pkt[off]
        off += 1
        if llen == 0:
            break
        labels.append(pkt[off : off + llen].decode("ascii", errors="replace").lower())
        off += llen
    return ".".join(labels)


def test_dns_live_loopback_udp_tcp_and_hosts():
    td = tempfile.mkdtemp(prefix="spar_t2_dnslive_")
    stop_ev = threading.Event()

    # Bind BOTH TCP and UDP to the same loopback port
    tcp_srv = None
    udp_srv = None
    port = 0
    for _ in range(16):
        ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ts.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ts.bind(("127.0.0.1", 0))
        cand_port = ts.getsockname()[1]
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            us.bind(("127.0.0.1", cand_port))
            tcp_srv, udp_srv, port = ts, us, cand_port
            break
        except OSError:
            ts.close()
            us.close()
    assert tcp_srv is not None and udp_srv is not None, "could not bind paired loopback UDP+TCP port"
    tcp_srv.listen(16)
    tcp_srv.settimeout(0.15)
    udp_srv.settimeout(0.15)

    def build_resp(txid, qname, truncated=False):
        q = dns_question(qname)
        if truncated:
            return dns_header(txid, 0x8380, 1, 0) + q
        if qname == "direct.test":
            return dns_header(txid, 0x8180, 1, 1) + q + dns_rr(b"\xc0\x0c", 1, bytes([203, 0, 113, 10]))
        if qname == "trunc.test":
            return (
                dns_header(txid, 0x8180, 1, 3)
                + q
                + dns_rr(b"\xc0\x0c", 5, dns_encode_name("alias1.test"))
                + dns_rr(dns_encode_name("alias1.test"), 5, dns_encode_name("alias2.test"))
                + dns_rr(dns_encode_name("alias2.test"), 1, bytes([198, 51, 100, 42]))
            )
        return dns_header(txid, 0x8183, 1, 0) + q

    def udp_loop():
        while not stop_ev.is_set():
            try:
                data, addr = udp_srv.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            txid = struct.unpack("!H", data[:2])[0]
            qname = _decode_qname_from_query(data)
            if qname == "udp-timeout.test":
                continue  # drop packet -> client timeout (-11)
            if qname in ("trunc.test", "tcp-timeout.test", "tcp-eof.test"):
                udp_srv.sendto(build_resp(txid, qname, truncated=True), addr)
            else:
                udp_srv.sendto(build_resp(txid, qname, truncated=False), addr)

    tcp_workers = []

    def handle_tcp(conn):
        try:
            conn.settimeout(1.0)
            hdr = conn.recv(2)
            if len(hdr) < 2:
                return
            qlen = struct.unpack("!H", hdr)[0]
            qdata = b""
            while len(qdata) < qlen:
                chunk = conn.recv(qlen - len(qdata))
                if not chunk:
                    return
                qdata += chunk
            txid = struct.unpack("!H", qdata[:2])[0]
            qname = _decode_qname_from_query(qdata)
            if qname == "tcp-timeout.test":
                stop_ev.wait(0.8)
                return
            if qname == "tcp-eof.test":
                # Send 1 byte of length prefix and close -> unexpected EOF
                conn.sendall(b"\x00")
                return
            resp = build_resp(txid, qname, truncated=False)
            conn.sendall(struct.pack("!H", len(resp)) + resp)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def tcp_loop():
        while not stop_ev.is_set():
            try:
                conn, _ = tcp_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=handle_tcp, args=(conn,), daemon=True)
            t.start()
            tcp_workers.append(t)

    ut = threading.Thread(target=udp_loop, daemon=True)
    tt = threading.Thread(target=tcp_loop, daemon=True)
    ut.start()
    tt.start()

    try:
        src = write_src(td, "dns_live.spar", f"""allow stdout
allow alloc
allow net.connect
allow fs.read
use std/dns allow net.connect, fs.read, alloc

run {{
    ip_dir = dns_resolve_via_port("direct.test", "127.0.0.1", {port}, 1500) catch e {{ "ERR:" + e }}
    ip_tc = dns_resolve_via_port("trunc.test", "127.0.0.1", {port}, 1500) catch e {{ "ERR:" + e }}
    ip_lit = dns_resolve_via_port("192.0.2.55", "127.0.0.1", {port}, 1500) catch e {{ "ERR:" + e }}

    err_uto = ""
    _u = dns_resolve_via_port("udp-timeout.test", "127.0.0.1", {port}, 120) catch e {{ err_uto = e; "" }}
    ok_uto = str_index_of(err_uto, "UDP query timed out") >= 0

    err_tto = ""
    _t = dns_resolve_via_port("tcp-timeout.test", "127.0.0.1", {port}, 150) catch e {{ err_tto = e; "" }}
    ok_tto = str_index_of(err_tto, "TCP fallback read timed out") >= 0

    err_teof = ""
    _e = dns_resolve_via_port("tcp-eof.test", "127.0.0.1", {port}, 1500) catch e {{ err_teof = e; "" }}
    ok_teof = str_index_of(err_teof, "TCP fallback unexpected EOF") >= 0

    ip_lh = dns_resolve_timeout("localhost", 1000) catch e {{ "ERR:" + e }}

    print("dir={{ip_dir}} tc={{ip_tc}} lit={{ip_lit}} uto={{ok_uto}} tto={{ok_tto}} teof={{ok_teof}} lh={{ip_lh}}")
}}
""")
        expected = "dir=203.0.113.10 tc=198.51.100.42 lit=192.0.2.55 uto=true tto=true teof=true lh=127.0.0.1"
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src, sandbox=sb)
            assert rr.returncode == 0, f"{mode_name} failed: {rr.stdout}{rr.stderr}"
            out = rr.stdout.strip()
            assert out == expected, f"{mode_name}: expected {expected!r}, got {out!r}"
        return "normal + --sandbox: UDP direct, TC=1->TCP fallback+2-hop CNAME, UDP/TCP timeout vs EOF, /etc/hosts localhost"
    finally:
        stop_ev.set()
        for s in (tcp_srv, udp_srv):
            try:
                s.close()
            except Exception:
                pass
        ut.join(timeout=1.0)
        tt.join(timeout=1.0)
        for t in tcp_workers:
            t.join(timeout=1.0)
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# SECTION 4 — PURE-SPAR X.509 PKI VERIFIER (std/x509.spar)
# =============================================================================

def test_x509_system_ca_bundle():
    td = tempfile.mkdtemp(prefix="spar_t2_sysbundle_")
    ca_path = "/etc/ssl/cert.pem" if sys.platform == "darwin" else "/etc/ssl/certs/ca-certificates.crt"
    with open(ca_path, "r", encoding="utf-8") as f:
        expected_count = f.read().count("-----BEGIN CERTIFICATE-----")
    assert expected_count >= 100, f"unexpected system CA count: {expected_count}"

    try:
        src = write_src(td, "sys_ca.spar", f"""allow stdout
allow alloc
allow fs.read
use std/x509 allow alloc

run {{
    raw = fs_read("{ca_path}")
    pem = str_slice(raw, 0, len(raw))
    packed = x509_pem_to_der_list(pem) catch e {{
        print("PEM_FAIL={{e}}")
        bytes_new(1)
    }}
    cnt = x509_pack_count(packed) catch _e {{ -1 }}
    ok = 0
    bad = 0
    for i in 0..cnt {{
        der = x509_pack_get(packed, i) catch _e {{ bytes_new(1) }}
        err = ""
        _c = x509_parse_cert(der) catch e {{
            err = e
            _x509_empty_cert()
        }}
        if len(err) == 0 {{
            ok += 1
        }} else {{
            bad += 1
            print("BAD[{{i}}]={{err}}")
        }}
    }}
    print("cnt={{cnt}} ok={{ok}} bad={{bad}}")
}}
""")
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src, sandbox=sb)
            assert rr.returncode == 0, f"{mode_name} failed: {rr.stdout}{rr.stderr}"
            out = rr.stdout.strip()
            assert out == f"cnt={expected_count} ok={expected_count} bad=0", f"{mode_name}: got {out!r}"
        return f"parsed all {expected_count}/{expected_count} system root CAs in {ca_path} (normal & --sandbox)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


class OpenSSLCAHelper:
    """Fast OpenSSL 3 CLI helper for generating deterministic-date CA hierarchies & adversarial certs."""

    def __init__(self, td):
        self.td = td
        self.counter = 0
        self.idx_path = os.path.join(td, "index.txt")
        self.ser_path = os.path.join(td, "serial")
        open(self.idx_path, "w").close()
        with open(self.ser_path, "w") as f:
            f.write("1000\n")

    def _next_id(self, prefix):
        self.counter += 1
        return f"{prefix}_{self.counter}"

    def gen_key(self, kind):
        name = self._next_id(f"k_{kind}")
        kp = os.path.join(self.td, f"{name}.key")
        if kind == "rsa2048":
            args = [OPENSSL_BIN, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", kp]
        elif kind == "rsa1024":
            args = [OPENSSL_BIN, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", kp]
        elif kind == "p256":
            args = [OPENSSL_BIN, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", kp]
        elif kind == "p384":
            args = [OPENSSL_BIN, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-out", kp]
        elif kind == "ed25519":
            args = [OPENSSL_BIN, "genpkey", "-algorithm", "ED25519", "-out", kp]
        else:
            raise ValueError(f"unknown key kind: {kind}")
        subprocess.run(args, check=True, capture_output=True)
        return kp

    def issue_cert(
        self,
        subj_key,
        subj_cn,
        ext_body,
        issuer_cert=None,
        issuer_key=None,
        sig_mode="sha256",
        startdate="20250101000000Z",
        enddate="20300101000000Z",
    ):
        cid = self._next_id("cert")
        csr = os.path.join(self.td, f"{cid}.csr")
        crt_pem = os.path.join(self.td, f"{cid}.pem")
        crt_der = os.path.join(self.td, f"{cid}.der")
        cnf = os.path.join(self.td, f"{cid}.cnf")

        ext_section = ""
        ext_args = []
        if ext_body is not None:
            ext_section = f"\n[v3_ext]\n{ext_body}\n"
            ext_args = ["-extensions", "v3_ext"]

        with open(cnf, "w") as f:
            f.write(
                f"[ca]\ndefault_ca = CA_default\n"
                f"[CA_default]\ndir = {self.td}\ndatabase = {self.idx_path}\n"
                f"new_certs_dir = {self.td}\nserial = {self.ser_path}\n"
                f"default_md = default\npolicy = policy_any\nunique_subject = no\n"
                f"[policy_any]\ncommonName = supplied\n"
                f"{ext_section}"
            )

        subprocess.run(
            [OPENSSL_BIN, "req", "-new", "-key", subj_key, "-subj", f"/CN={subj_cn}", "-out", csr],
            check=True, capture_output=True,
        )

        cmd = [
            OPENSSL_BIN, "ca", "-batch", "-notext", "-config", cnf,
            "-in", csr, "-out", crt_pem,
            "-startdate", startdate, "-enddate", enddate,
        ] + ext_args

        if issuer_cert is None:
            cmd.extend(["-selfsign", "-keyfile", subj_key])
        else:
            cmd.extend(["-cert", issuer_cert, "-keyfile", issuer_key])

        if sig_mode == "ed25519":
            pass
        elif sig_mode == "pss_sha256":
            cmd.extend([
                "-md", "sha256",
                "-sigopt", "rsa_padding_mode:pss",
                "-sigopt", "rsa_pss_saltlen:digest",
                "-sigopt", "rsa_mgf1_md:sha256",
            ])
        else:
            cmd.extend(["-md", sig_mode])

        subprocess.run(cmd, check=True, capture_output=True)
        subprocess.run([OPENSSL_BIN, "x509", "-in", crt_pem, "-outform", "DER", "-out", crt_der], check=True, capture_output=True)
        return crt_pem, crt_der


def test_x509_3level_chains_all_5_suites():
    td = tempfile.mkdtemp(prefix="spar_t2_x509_chains_")
    try:
        ca = OpenSSLCAHelper(td)
        suites = [
            ("rsa_v15", "rsa2048", "sha256"),
            ("rsa_pss", "rsa2048", "pss_sha256"),
            ("p256", "p256", "sha256"),
            ("p384", "p384", "sha384"),
            ("ed25519", "ed25519", "ed25519"),
        ]
        ca_ext = "basicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign"
        leaf_ext = (
            "basicConstraints = critical, CA:FALSE\n"
            "keyUsage = critical, digitalSignature\n"
            "extendedKeyUsage = serverAuth\n"
            "subjectAltName = DNS:app.spar.local, DNS:*.wild.spar.local, IP:127.0.0.1"
        )

        chain_stmts = []
        for sname, kkind, smode in suites:
            rk = ca.gen_key(kkind)
            ik = ca.gen_key(kkind)
            lk = ca.gen_key(kkind)
            r_pem, _ = ca.issue_cert(rk, f"Spar Root {sname}", ca_ext, sig_mode=smode)
            i_pem, i_der = ca.issue_cert(ik, f"Spar Inter {sname}", ca_ext, issuer_cert=r_pem, issuer_key=rk, sig_mode=smode)
            _, l_der = ca.issue_cert(lk, f"Spar Leaf {sname}", leaf_ext, issuer_cert=i_pem, issuer_key=ik, sig_mode=smode)

            chain_stmts.append(f"""
    c_{sname} = x509_pack_der_chain(fs_read("{l_der}"), fs_read("{i_der}"))
    r_{sname}_raw = fs_read("{r_pem}")
    r_{sname}_pem = str_slice(r_{sname}_raw, 0, len(r_{sname}_raw))
    d_{sname} = x509_verify_chain(c_{sname}, r_{sname}_pem, "app.spar.local", now) catch e {{
        print("FAIL_{sname}={{e}}")
        -1
    }}
    if d_{sname} != 2 {{ ok_all = false }}""")

        # Also check wildcard & IPv4 SAN on ed25519 chain
        src = write_src(td, "x509_chains.spar", f"""allow stdout
allow alloc
allow clock
allow fs.read
use std/x509 allow alloc

run {{
    now = clock_unix_sec()
    ok_all = true
{"".join(chain_stmts)}
    dw = x509_verify_chain(c_ed25519, r_ed25519_pem, "api.wild.spar.local", now) catch _e {{ -1 }}
    dip = x509_verify_chain(c_ed25519, r_ed25519_pem, "127.0.0.1", now) catch _e {{ -1 }}
    if (dw != 2) or (dip != 2) {{ ok_all = false }}
    print("ok={{ok_all}} now={{now}} depths={{d_rsa_v15}},{{d_rsa_pss}},{{d_p256}},{{d_p384}},{{d_ed25519}},{{dw}},{{dip}}")
}}
""")
        # 1. Normal
        rr_norm = build_and_run(td, src, sandbox=False)
        assert rr_norm.returncode == 0, rr_norm.stdout + rr_norm.stderr
        assert rr_norm.stdout.strip().startswith("ok=true "), f"normal failed: {rr_norm.stdout!r}"
        assert "depths=2,2,2,2,2,2,2" in rr_norm.stdout, f"normal depths: {rr_norm.stdout!r}"

        # 2. --sandbox
        rr_sb = build_and_run(td, src, sandbox=True)
        assert rr_sb.returncode == 0, rr_sb.stdout + rr_sb.stderr
        assert rr_sb.stdout.strip().startswith("ok=true ") and "depths=2,2,2,2,2,2,2" in rr_sb.stdout, (
            f"sandbox failed: {rr_sb.stdout!r}"
        )

        # 3. spar sim --seed=42 --sandbox (deterministic 1767225600 == 2026-01-01T00:00:00Z)
        rr_sim = run_cmd([SPAR_BIN, "sim", "--seed=42", "--sandbox", src])
        assert rr_sim.returncode == 0, rr_sim.stdout + rr_sim.stderr
        assert rr_sim.stdout.strip() == "ok=true now=1767225600 depths=2,2,2,2,2,2,2", (
            f"sim --seed=42 --sandbox failed: {rr_sim.stdout!r}"
        )
        return "5x 3-level OpenSSL chains (RSA v1.5, RSA-PSS, P-256, P-384, Ed25519) + wildcard/IP SAN verified in normal, --sandbox & sim --seed=42 --sandbox"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _der_read_tlv(buf, pos):
    tag = buf[pos]
    l0 = buf[pos + 1]
    if (l0 & 0x80) == 0:
        return tag, pos + 2, pos + 2 + l0
    nb = l0 & 0x7F
    vlen = int.from_bytes(buf[pos + 2 : pos + 2 + nb], "big")
    vs = pos + 2 + nb
    return tag, vs, vs + vlen


def _swap_pss_params_01(buf, alg_start, alg_end):
    """Given an AlgorithmIdentifier SEQUENCE for RSASSA-PSS, swaps [0] and [1] in RSASSA-PSS-params (same byte length)."""
    tag, s, e = _der_read_tlv(buf, alg_start)
    assert tag == 0x30 and e == alg_end
    oid_tag, _, oid_e = _der_read_tlv(buf, s)
    assert oid_tag == 0x06
    p_tag, p_s, p_e = _der_read_tlv(buf, oid_e)
    assert p_tag == 0x30 and p_e == e
    t0, _, e0 = _der_read_tlv(buf, p_s)
    t1, _, e1 = _der_read_tlv(buf, e0)
    assert t0 == 0xA0 and t1 == 0xA1, f"expected [0],[1] in RSASSA-PSS-params, got {t0:#x},{t1:#x}"
    chunk0 = bytes(buf[p_s:e0])
    chunk1 = bytes(buf[e0:e1])
    buf[p_s:e1] = chunk1 + chunk0


def _make_out_of_order_pss_cert(pss_der_bytes, issuer_rsa_key_pem):
    """Mutates both tbs.signature and outer.signatureAlgorithm to place [1] before [0] and re-signs cleanly."""
    buf = bytearray(pss_der_bytes)
    _, cert_s, cert_e = _der_read_tlv(buf, 0)
    assert cert_e == len(buf)
    _, tbs_s, tbs_e = _der_read_tlv(buf, cert_s)
    _, osa_s, osa_e = _der_read_tlv(buf, tbs_e)
    _, sv_s, sv_e = _der_read_tlv(buf, osa_e)

    # Locate tbs.signature (3rd element of v3 TBSCertificate: [0] version, serialNumber, signature)
    _, _, v_e = _der_read_tlv(buf, tbs_s)
    _, _, ser_e = _der_read_tlv(buf, v_e)
    _, _, tsa_e = _der_read_tlv(buf, ser_e)

    _swap_pss_params_01(buf, ser_e, tsa_e)
    _swap_pss_params_01(buf, tbs_e, osa_e)

    # Re-sign modified TBS with issuer RSA key using PSS-SHA256 so signature itself is valid
    with open(issuer_rsa_key_pem, "rb") as f:
        priv = serialization.load_pem_private_key(f.read(), password=None)
    new_sig = priv.sign(
        bytes(buf[cert_s:tbs_e]),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )
    assert buf[sv_s] == 0 and (sv_e - (sv_s + 1)) == len(new_sig)
    buf[sv_s + 1 : sv_e] = new_sig
    return bytes(buf)


def test_x509_adversarial_attacks():
    td = tempfile.mkdtemp(prefix="spar_t2_x509_adv_")
    try:
        ca = OpenSSLCAHelper(td)
        ca_ext = "basicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign"
        leaf_ext = (
            "basicConstraints = critical, CA:FALSE\n"
            "keyUsage = critical, digitalSignature\n"
            "extendedKeyUsage = serverAuth\n"
            "subjectAltName = DNS:app.spar.local"
        )

        # Base valid P-256 3-level PKI
        rk = ca.gen_key("p256")
        ik = ca.gen_key("p256")
        lk = ca.gen_key("p256")
        root_pem, _ = ca.issue_cert(rk, "Adv Root CA", ca_ext, sig_mode="sha256")
        inter_pem, inter_der = ca.issue_cert(ik, "Adv Inter CA", ca_ext, issuer_cert=root_pem, issuer_key=rk, sig_mode="sha256")
        _, good_leaf_der = ca.issue_cert(lk, "app.spar.local", leaf_ext, issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256")

        # Attack certs generated cleanly via OpenSSL
        # 1. Wrong SAN
        _, c_wrong_san = ca.issue_cert(
            lk, "other.spar.local",
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nsubjectAltName = DNS:other.spar.local",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )
        # 2-6. Wildcard abuse certs: *.com, *.example.com, f*.bar.com, *.0.0.1, plus no-SAN CN=127.0.0.1
        _, c_wild_tld = ca.issue_cert(
            lk, "wild-tld",
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nsubjectAltName = DNS:*.com",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )
        _, c_wild_ex = ca.issue_cert(
            lk, "wild-ex",
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nsubjectAltName = DNS:*.example.com",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )
        _, c_wild_partial = ca.issue_cert(
            lk, "wild-part",
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nsubjectAltName = DNS:f*.bar.com",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )
        _, c_wild_ip = ca.issue_cert(
            lk, "wild-ip",
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nsubjectAltName = DNS:*.0.0.1",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )
        _, c_cn_ip = ca.issue_cert(
            lk, "127.0.0.1",
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )
        # 7. CN-vs-SAN bypass (CN matches app.spar.local, SAN only has evil.spar.local)
        _, c_cn_san = ca.issue_cert(
            lk, "app.spar.local",
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nsubjectAltName = DNS:evil.spar.local",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )
        # 8. Expired leaf (2020..2021)
        _, c_expired = ca.issue_cert(
            lk, "app.spar.local", leaf_ext,
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
            startdate="20200101000000Z", enddate="20210101000000Z",
        )
        # 9. Not-yet-valid leaf (2028..2029)
        _, c_future = ca.issue_cert(
            lk, "app.spar.local", leaf_ext,
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
            startdate="20280101000000Z", enddate="20290101000000Z",
        )
        # 10. Untrusted self-signed leaf
        _, c_selfsigned = ca.issue_cert(lk, "app.spar.local", leaf_ext, sig_mode="sha256")

        # 11. CA:FALSE intermediate
        ik_cafalse = ca.gen_key("p256")
        i_cafalse_pem, i_cafalse_der = ca.issue_cert(
            ik_cafalse, "Inter CA FALSE",
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, keyCertSign",
            issuer_cert=root_pem, issuer_key=rk, sig_mode="sha256",
        )
        _, c_via_cafalse = ca.issue_cert(lk, "app.spar.local", leaf_ext, issuer_cert=i_cafalse_pem, issuer_key=ik_cafalse, sig_mode="sha256")

        # 12. Missing basicConstraints intermediate (v3 with keyUsage only)
        ik_nobc = ca.gen_key("p256")
        i_nobc_pem, i_nobc_der = ca.issue_cert(
            ik_nobc, "Inter No BC",
            "keyUsage = critical, keyCertSign",
            issuer_cert=root_pem, issuer_key=rk, sig_mode="sha256",
        )
        _, c_via_nobc = ca.issue_cert(lk, "app.spar.local", leaf_ext, issuer_cert=i_nobc_pem, issuer_key=ik_nobc, sig_mode="sha256")

        # 13. Missing keyCertSign on intermediate (keyUsage present without keyCertSign)
        ik_nokcs = ca.gen_key("p256")
        i_nokcs_pem, i_nokcs_der = ca.issue_cert(
            ik_nokcs, "Inter No KeyCertSign",
            "basicConstraints = critical, CA:TRUE\nkeyUsage = critical, digitalSignature",
            issuer_cert=root_pem, issuer_key=rk, sig_mode="sha256",
        )
        _, c_via_nokcs = ca.issue_cert(lk, "app.spar.local", leaf_ext, issuer_cert=i_nokcs_pem, issuer_key=ik_nokcs, sig_mode="sha256")

        # 14. pathlen:0 violation (Root pathlen:0 -> Inter CA:TRUE -> Leaf)
        rk_pl0 = ca.gen_key("p256")
        ik_pl0 = ca.gen_key("p256")
        root_pl0_pem, _ = ca.issue_cert(
            rk_pl0, "Root Pathlen0",
            "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign",
            sig_mode="sha256",
        )
        i_pl0_pem, i_pl0_der = ca.issue_cert(ik_pl0, "Inter Under PL0", ca_ext, issuer_cert=root_pl0_pem, issuer_key=rk_pl0, sig_mode="sha256")
        _, c_via_pl0 = ca.issue_cert(lk, "app.spar.local", leaf_ext, issuer_cert=i_pl0_pem, issuer_key=ik_pl0, sig_mode="sha256")

        # 15. Unknown critical extension
        _, c_unk_crit = ca.issue_cert(
            lk, "app.spar.local",
            leaf_ext + "\n1.2.3.4.5.6.7.8.9 = critical, ASN1:UTF8String:unknown-critical-ext",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )

        # 16, 17, 18. Raw DER mutations on valid leaf
        with open(good_leaf_der, "rb") as f:
            good_bytes = f.read()
        _, cert_s, cert_e = _der_read_tlv(good_bytes, 0)
        _, tbs_s, tbs_e = _der_read_tlv(good_bytes, cert_s)
        _, osa_s, osa_e = _der_read_tlv(good_bytes, tbs_e)
        _, sv_s, sv_e = _der_read_tlv(good_bytes, osa_e)

        # 16. Tampered 1-bit signature
        tamp_sig = bytearray(good_bytes)
        tamp_sig[sv_e - 1] ^= 0x01
        c_tamp_sig = os.path.join(td, "tamp_sig.der")
        with open(c_tamp_sig, "wb") as f:
            f.write(tamp_sig)

        # 17. Tampered 1-bit TBS (flip 1 bit in serialNumber inside TBS -> breaks sig)
        tamp_tbs = bytearray(good_bytes)
        _, v_s, v_e = _der_read_tlv(good_bytes, tbs_s)
        _, ser_s, ser_e = _der_read_tlv(good_bytes, v_e)
        tamp_tbs[ser_e - 1] ^= 0x01
        c_tamp_tbs = os.path.join(td, "tamp_tbs.der")
        with open(c_tamp_tbs, "wb") as f:
            f.write(tamp_tbs)

        # 18. tbs.signature != outer.signatureAlgorithm mismatch
        mismatch_sa = bytearray(good_bytes)
        assert mismatch_sa[osa_e - 1] == 0x02, f"unexpected outer SA tail byte: {mismatch_sa[osa_e - 1]:#x}"
        mismatch_sa[osa_e - 1] = 0x03
        c_sa_mismatch = os.path.join(td, "sa_mismatch.der")
        with open(c_sa_mismatch, "wb") as f:
            f.write(mismatch_sa)

        # 19. Weak SHA-1 signed leaf
        _, c_sha1 = ca.issue_cert(lk, "app.spar.local", leaf_ext, issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha1")

        # 20. RSA-1024 weak key (leaf SPKI extraction rejected + RSA-1024 CA-signed chain rejected)
        k1024_ca = ca.gen_key("rsa1024")
        k1024_leaf = ca.gen_key("rsa1024")
        r1024_pem, _ = ca.issue_cert(k1024_ca, "Weak RSA1024 Root", ca_ext, sig_mode="sha256")
        _, c_rsa1024_leaf = ca.issue_cert(k1024_leaf, "app.spar.local", leaf_ext, issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256")
        _, c_rsa1024_signed = ca.issue_cert(k1024_leaf, "app.spar.local", leaf_ext, issuer_cert=r1024_pem, issuer_key=k1024_ca, sig_mode="sha256")

        # 21. Cross-signed intermediate backtracking ([leaf, dead_inter_1, good_inter_2] -> PASS, [leaf, dead_inter_1] -> REJECT)
        rk_dead = ca.gen_key("p256")
        ik_cross = ca.gen_key("p256")
        dead_root_pem, _ = ca.issue_cert(rk_dead, "Untrusted Dead Root", ca_ext, sig_mode="sha256")
        _, dead_inter_der = ca.issue_cert(ik_cross, "Cross Inter CA", ca_ext, issuer_cert=dead_root_pem, issuer_key=rk_dead, sig_mode="sha256")
        good_inter_pem, good_inter_der = ca.issue_cert(ik_cross, "Cross Inter CA", ca_ext, issuer_cert=root_pem, issuer_key=rk, sig_mode="sha256")
        _, c_cross_leaf = ca.issue_cert(lk, "app.spar.local", leaf_ext, issuer_cert=good_inter_pem, issuer_key=ik_cross, sig_mode="sha256")

        # 22. Root trust anchor with emailProtection-only EKU -> REJECT
        rk_email = ca.gen_key("p256")
        root_email_pem, _ = ca.issue_cert(
            rk_email, "Email-Only Root CA",
            ca_ext + "\nextendedKeyUsage = emailProtection",
            sig_mode="sha256",
        )
        _, c_under_email_root = ca.issue_cert(lk, "app.spar.local", leaf_ext, issuer_cert=root_email_pem, issuer_key=rk_email, sig_mode="sha256")

        # 23. Critical certificatePolicies -> REJECT
        _, c_crit_policies = ca.issue_cert(
            lk, "app.spar.local",
            leaf_ext + "\ncertificatePolicies = critical, 1.2.3.4.5",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )

        # 24. Out-of-order RSASSA-PSS-params ([1] maskGenAlgorithm before [0] hashAlgorithm) -> REJECT
        rk_pss = ca.gen_key("rsa2048")
        root_pss_pem, root_pss_der = ca.issue_cert(rk_pss, "PSS Root CA", ca_ext, sig_mode="pss_sha256")
        _, c_pss_valid_der = ca.issue_cert(lk, "app.spar.local", leaf_ext, issuer_cert=root_pss_pem, issuer_key=rk_pss, sig_mode="pss_sha256")
        with open(c_pss_valid_der, "rb") as f:
            pss_bad_bytes = _make_out_of_order_pss_cert(f.read(), rk_pss)
        c_pss_ooo = os.path.join(td, "pss_out_of_order.der")
        with open(c_pss_ooo, "wb") as f:
            f.write(pss_bad_bytes)

        # 25. IPv4 SAN ("1.2.3.4" -> PASS, "1.2.3.4." -> REJECT)
        _, c_ipv4_1234 = ca.issue_cert(
            lk, "1.2.3.4",
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = IP:1.2.3.4",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )

        # 26. IPv6 SAN ("2001:db8::1" against 16B iPAddress -> PASS; against dNSName -> REJECT)
        _, c_ipv6_san = ca.issue_cert(
            lk, "ipv6-leaf",
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = IP:2001:db8::1",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )
        _, c_ipv6_dns = ca.issue_cert(
            lk, "ipv6-dns-leaf",
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:2001:db8::1",
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
        )

        # 27. GeneralizedTime 99991231235959Z -> PASS
        _, c_gen9999 = ca.issue_cert(
            lk, "app.spar.local", leaf_ext,
            issuer_cert=inter_pem, issuer_key=ik, sig_mode="sha256",
            startdate="20250101000000Z", enddate="99991231235959Z",
        )
        with open(c_gen9999, "rb") as f:
            assert b"\x18\x0f99991231235959Z" in f.read(), "expected GeneralizedTime 99991231235959Z in DER"

        # Table of chain-verification attack cases: (label, leaf_der, inter_der_or_none, root_pem, target_host)
        chain_attacks = [
            ("wrong_san", c_wrong_san, inter_der, root_pem, "app.spar.local"),
            ("wild_tld", c_wild_tld, inter_der, root_pem, "foo.com"),
            ("wild_multilabel", c_wild_ex, inter_der, root_pem, "a.b.example.com"),
            ("wild_apex", c_wild_ex, inter_der, root_pem, "example.com"),
            ("wild_literal_target", c_wild_ex, inter_der, root_pem, "*.example.com"),
            ("wild_partial", c_wild_partial, inter_der, root_pem, "foo.bar.com"),
            ("wild_ip", c_wild_ip, inter_der, root_pem, "127.0.0.1"),
            ("cn_ip_rejected", c_cn_ip, inter_der, root_pem, "127.0.0.1"),
            ("cn_vs_san_bypass", c_cn_san, inter_der, root_pem, "app.spar.local"),
            ("ipv4_trailing_dot", c_ipv4_1234, inter_der, root_pem, "1.2.3.4."),
            ("ipv6_against_dns_san", c_ipv6_dns, inter_der, root_pem, "2001:db8::1"),
            ("expired_leaf", c_expired, inter_der, root_pem, "app.spar.local"),
            ("not_yet_valid", c_future, inter_der, root_pem, "app.spar.local"),
            ("untrusted_selfsigned", c_selfsigned, None, root_pem, "app.spar.local"),
            ("dead_inter_only", c_cross_leaf, dead_inter_der, root_pem, "app.spar.local"),
            ("ca_false_inter", c_via_cafalse, i_cafalse_der, root_pem, "app.spar.local"),
            ("missing_bc_inter", c_via_nobc, i_nobc_der, root_pem, "app.spar.local"),
            ("missing_keycertsign", c_via_nokcs, i_nokcs_der, root_pem, "app.spar.local"),
            ("pathlen0_violation", c_via_pl0, i_pl0_der, root_pl0_pem, "app.spar.local"),
            ("root_email_only_eku", c_under_email_root, None, root_email_pem, "app.spar.local"),
            ("unknown_crit_ext", c_unk_crit, inter_der, root_pem, "app.spar.local"),
            ("crit_cert_policies", c_crit_policies, inter_der, root_pem, "app.spar.local"),
            ("pss_params_out_of_order", c_pss_ooo, None, root_pss_pem, "app.spar.local"),
            ("tampered_sig_1bit", c_tamp_sig, inter_der, root_pem, "app.spar.local"),
            ("tampered_tbs_1bit", c_tamp_tbs, inter_der, root_pem, "app.spar.local"),
            ("tbs_outer_sa_mismatch", c_sa_mismatch, inter_der, root_pem, "app.spar.local"),
            ("weak_sha1_leaf", c_sha1, inter_der, root_pem, "app.spar.local"),
            ("rsa1024_issuer_chain", c_rsa1024_signed, None, r1024_pem, "app.spar.local"),
        ]

        stmts = []
        for label, lder, ider, rpem, host in chain_attacks:
            if ider is not None:
                pack_expr = f'x509_pack_der_chain(fs_read("{lder}"), fs_read("{ider}"))'
            else:
                pack_expr = f'x509_pack_der_chain(fs_read("{lder}"), bytes_new(1))'
            stmts.append(f'    must_reject_chain("{label}", {pack_expr}, read_str("{rpem}"), "{host}", now)')

        src = write_src(td, "x509_adv.spar", f"""allow stdout
allow alloc
allow fs.read
use std/x509 allow alloc

fn read_str(p: str) str {{
    b = fs_read(p)
    return str_slice(b, 0, len(b))
}}

fn must_reject_chain(label: str, chain: bytes, ca_pem: str, host: str, now: int) {{
    err = ""
    d = x509_verify_chain(chain, ca_pem, host, now) catch e {{
        err = e
        -1
    }}
    if (d >= 0) or (len(err) == 0) {{
        print("FAIL:{{label}}:accepted_depth={{d}}")
    }} else {{
        print("OK:{{label}}")
    }}
}}

run {{
    # Fixed timestamp inside 2026 (matches 2025..2030 validity window)
    now = 1767225600
    root_s = read_str("{root_pem}")
    base_chain = x509_pack_der_chain(fs_read("{good_leaf_der}"), fs_read("{inter_der}"))

    # Baseline sanity: valid chain MUST pass
    base_d = x509_verify_chain(base_chain, root_s, "app.spar.local", now) catch e {{
        print("FAIL:baseline:{{e}}")
        -1
    }}

    # Positive hardening checks:
    # A. Cross-signed intermediate backtracking [leaf, dead_inter_1, good_inter_2] -> PASS (depth 2)
    cross_chain = x509_pack_append_der(
        x509_pack_der_chain(fs_read("{c_cross_leaf}"), fs_read("{dead_inter_der}")),
        fs_read("{good_inter_der}")
    )
    cross_d = x509_verify_chain(cross_chain, root_s, "app.spar.local", now) catch e {{
        print("FAIL:cross_backtrack:{{e}}")
        -1
    }}

    # B. IPv4 SAN exact match ("1.2.3.4") -> PASS (depth 2)
    ipv4_d = x509_verify_chain(
        x509_pack_der_chain(fs_read("{c_ipv4_1234}"), fs_read("{inter_der}")),
        root_s, "1.2.3.4", now
    ) catch e {{
        print("FAIL:ipv4_1234:{{e}}")
        -1
    }}

    # C. IPv6 SAN ("2001:db8::1" against 16-byte iPAddress) -> PASS (depth 2)
    ipv6_d = x509_verify_chain(
        x509_pack_der_chain(fs_read("{c_ipv6_san}"), fs_read("{inter_der}")),
        root_s, "2001:db8::1", now
    ) catch e {{
        print("FAIL:ipv6_san:{{e}}")
        -1
    }}

    # D. GeneralizedTime 99991231235959Z -> PASS (depth 2)
    gen9999_d = x509_verify_chain(
        x509_pack_der_chain(fs_read("{c_gen9999}"), fs_read("{inter_der}")),
        root_s, "app.spar.local", now
    ) catch e {{
        print("FAIL:gen9999:{{e}}")
        -1
    }}

    # E. Valid PSS cert passes before mutation
    pss_ok_d = x509_verify_chain(
        x509_pack_der_chain(fs_read("{c_pss_valid_der}"), bytes_new(1)),
        read_str("{root_pss_pem}"), "app.spar.local", now
    ) catch e {{
        print("FAIL:pss_valid:{{e}}")
        -1
    }}

    print("POS={{base_d}},{{cross_d}},{{ipv4_d}},{{ipv6_d}},{{gen9999_d}},{{pss_ok_d}}")

    # All adversarial chains MUST fail
{chr(10).join(stmts)}

    # now_unix_s <= 0 MUST fail (0 and -100)
    must_reject_chain("now_zero", base_chain, root_s, "app.spar.local", 0)
    must_reject_chain("now_negative", base_chain, root_s, "app.spar.local", -100)

    # Out-of-order RSASSA-PSS-params direct signature verification error message check
    pss_sig_err = ""
    _ps = x509_verify_cert_sig(fs_read("{c_pss_ooo}"), fs_read("{root_pss_der}")) catch e {{
        pss_sig_err = e
        false
    }}
    if str_index_of(pss_sig_err, "out-of-order") >= 0 {{
        print("OK:pss_ooo_sig_err")
    }} else {{
        print("FAIL:pss_ooo_sig_err:{{pss_sig_err}}")
    }}

    # RSA-1024 leaf SPKI extraction MUST also fail (modulus < 2048 bits)
    spki_err = ""
    _pub = x509_extract_spki(fs_read("{c_rsa1024_leaf}"), ints_new(2), bytes_new(16)) catch e {{
        spki_err = e
        bytes_new(1)
    }}
    if str_index_of(spki_err, "2048..4096") >= 0 {{
        print("OK:rsa1024_leaf_spki")
    }} else {{
        print("FAIL:rsa1024_leaf_spki:{{spki_err}}")
    }}
}}
""")
        rr = build_and_run(td, src)
        assert rr.returncode == 0, rr.stdout + rr.stderr
        lines = rr.stdout.strip().splitlines()
        assert lines[0] == "POS=2,2,2,2,2,1", f"positive X.509 checks failed: {lines[0]}"
        failures = [ln for ln in lines[1:] if not ln.startswith("OK:")]
        assert not failures, f"adversarial X.509 attacks NOT rejected: {failures}"
        total_attacks = len(chain_attacks) + 4
        assert len(lines) == 1 + total_attacks
        return f"6 positive checks (cross-signed backtracking, IPv6 SAN, GeneralizedTime 9999) + all {total_attacks} adversarial X.509 attacks rejected"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# SECTION 5 — TLS 1.3 + HYBRID PQC + HTTP TIMEOUT + std/https + std/llm SUITE
# =============================================================================

HRR_MAGIC_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def _tls13_hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _tls13_hkdf_expand(prk, info, length):
    out = bytearray()
    t = b""
    ctr = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([ctr]), hashlib.sha256).digest()
        out.extend(t)
        ctr += 1
    return bytes(out[:length])


def _tls13_hkdf_expand_label(secret, label, ctx, length):
    full_label = b"tls13 " + label.encode("ascii")
    info = struct.pack("!HB", length, len(full_label)) + full_label + bytes([len(ctx)]) + ctx
    return _tls13_hkdf_expand(secret, info, length)


def _tls13_derive_secret(secret, label, transcript):
    return _tls13_hkdf_expand_label(secret, label, hashlib.sha256(transcript).digest(), 32)


def _tls13_make_nonce(iv12, seq):
    seq_b = seq.to_bytes(8, "big")
    out = bytearray(iv12)
    for i in range(8):
        out[4 + i] ^= seq_b[i]
    return bytes(out)


def _tls13_encrypt_record(key, iv12, seq, inner_type, inner_payload, ver_lo=0x03):
    pt = inner_payload + bytes([inner_type])
    ct_len = len(pt) + 16
    aad = bytes([23, 0x03, 0x03]) + struct.pack("!H", ct_len)
    ct = ChaCha20Poly1305(key).encrypt(_tls13_make_nonce(iv12, seq), pt, aad)
    return bytes([23, 0x03, ver_lo]) + struct.pack("!H", len(ct)) + ct


def _tls13_decrypt_record(key, iv12, seq, raw_body):
    aad = bytes([23, 0x03, 0x03]) + struct.pack("!H", len(raw_body))
    pt = ChaCha20Poly1305(key).decrypt(_tls13_make_nonce(iv12, seq), raw_body, aad)
    end = len(pt) - 1
    while end >= 0 and pt[end] == 0:
        end -= 1
    assert end >= 0
    return pt[end], pt[:end]


def _recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def _read_tls_record(conn):
    hdr = _recv_exact(conn, 5)
    rtype = hdr[0]
    ver = (hdr[1] << 8) | hdr[2]
    rlen = struct.unpack("!H", hdr[3:5])[0]
    body = _recv_exact(conn, rlen)
    return rtype, ver, body


def _parse_client_hello_hs(hs):
    assert len(hs) >= 4 and hs[0] == 1, f"not ClientHello: {hs[:4]!r}"
    hlen = (hs[1] << 16) | (hs[2] << 8) | hs[3]
    assert len(hs) == 4 + hlen
    pos = 4
    legacy_ver = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2
    cli_rand = hs[pos : pos + 32]
    pos += 32
    sid_len = hs[pos]
    pos += 1
    sid = hs[pos : pos + sid_len]
    pos += sid_len
    cs_len = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2 + cs_len
    cm_len = hs[pos]
    pos += 1 + cm_len
    ext_total = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2
    ext_end = pos + ext_total
    exts = {}
    while pos + 4 <= ext_end:
        et, el = struct.unpack("!HH", hs[pos : pos + 4])
        pos += 4
        exts[et] = hs[pos : pos + el]
        pos += el

    sni = None
    if 0x0000 in exts:
        sp = exts[0x0000]
        if len(sp) >= 5 and sp[2] == 0:
            slen = struct.unpack("!H", sp[3:5])[0]
            sni = sp[5 : 5 + slen].decode("ascii", errors="replace")

    key_shares = {}
    if 0x0033 in exts:
        kp = exts[0x0033]
        kpos = 2
        while kpos + 4 <= len(kp):
            grp, klen = struct.unpack("!HH", kp[kpos : kpos + 4])
            kpos += 4
            key_shares[grp] = kp[kpos : kpos + klen]
            kpos += klen

    cookie = None
    if 0x002C in exts:
        cp = exts[0x002C]
        clen = struct.unpack("!H", cp[:2])[0]
        cookie = cp[2 : 2 + clen]

    return {
        "legacy_ver": legacy_ver,
        "random": cli_rand,
        "sid": sid,
        "exts": exts,
        "sni": sni,
        "key_shares": key_shares,
        "cookie": cookie,
        "hs": hs,
    }


def _peek_client_hello(conn):
    """Peeks a complete ClientHello TLS record on the raw socket without consuming it."""
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        data = conn.recv(4096, socket.MSG_PEEK)
        if len(data) >= 5:
            rlen = struct.unpack("!H", data[3:5])[0]
            if len(data) >= 5 + rlen:
                return _parse_client_hello_hs(data[5 : 5 + rlen])
        time.sleep(0.005)
    raise TimeoutError("timed out peeking ClientHello")


def _build_server_hello(srv_random, sid, exts_list):
    ext_bytes = bytearray()
    for et, ep in exts_list:
        ext_bytes.extend(struct.pack("!HH", et, len(ep)) + ep)
    body = (
        b"\x03\x03"
        + srv_random
        + bytes([len(sid)]) + sid
        + struct.pack("!H", 0x1303)
        + b"\x00"
        + struct.pack("!H", len(ext_bytes)) + bytes(ext_bytes)
    )
    return bytes([2]) + len(body).to_bytes(3, "big") + body


def test_tls13_openssl_multialgo_ipv4_pin_sandbox():
    td = tempfile.mkdtemp(prefix="spar_t2_tls_ossl_")
    stop_ev = threading.Event()
    servers = []
    threads = []
    procs = []
    observed = []
    obs_lock = threading.Lock()

    try:
        ca = OpenSSLCAHelper(td)
        ca_ext = "basicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign"
        leaf_ext = (
            "basicConstraints = critical, CA:FALSE\n"
            "keyUsage = critical, digitalSignature\n"
            "extendedKeyUsage = serverAuth\n"
            "subjectAltName = DNS:app.spar.local, IP:127.0.0.1"
        )

        algos = [
            ("rsa2048", "rsa2048", "sha256"),
            ("p384", "p384", "sha384"),
            ("p256", "p256", "sha256"),
            ("ed25519", "ed25519", "ed25519"),
        ]
        info = {}

        def start_ossl_server(tag, fullchain_pem, leaf_key):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(certfile=fullchain_pem, keyfile=leaf_key)

            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(16)
            srv.settimeout(0.15)
            port = srv.getsockname()[1]
            servers.append(srv)

            def handle(conn):
                tls_conn = None
                try:
                    conn.settimeout(2.0)
                    ch = _peek_client_hello(conn)
                    try:
                        tls_conn = ctx.wrap_socket(conn, server_side=True)
                    except ssl.SSLError:
                        # Expected for require_pqc=true rejection (OpenSSL 3.0.13 lacks 0x11EC)
                        with obs_lock:
                            observed.append((tag, "HS_ERR", ch["sni"], ch["sid"]))
                        return
                    req = b""
                    while b"\r\n\r\n" not in req and len(req) < 8192:
                        chunk = tls_conn.recv(4096)
                        if not chunk:
                            break
                        req += chunk
                    first_line = req.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
                    parts = first_line.split(" ")
                    req_path = parts[1] if len(parts) >= 2 else ""
                    with obs_lock:
                        observed.append((tag, req_path, ch["sni"], ch["sid"]))
                    body = f"OK:{tag}".encode("ascii")
                    resp = (
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                        + body
                    )
                    tls_conn.sendall(resp)
                    try:
                        tls_conn.unwrap()
                    except Exception:
                        pass
                except Exception:
                    pass
                finally:
                    for c in (tls_conn, conn):
                        if c is not None:
                            try:
                                c.close()
                            except Exception:
                                pass

            def accept_loop():
                while not stop_ev.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    wt = threading.Thread(target=handle, args=(conn,), daemon=True)
                    wt.start()
                    threads.append(wt)

            at = threading.Thread(target=accept_loop, daemon=True)
            at.start()
            threads.append(at)
            return port

        for tag, kkind, smode in algos:
            rk = ca.gen_key(kkind)
            ik = ca.gen_key(kkind)
            lk = ca.gen_key(kkind)
            r_pem, _ = ca.issue_cert(rk, f"OSSL Root {tag}", ca_ext, sig_mode=smode)
            i_pem, _ = ca.issue_cert(ik, f"OSSL Inter {tag}", ca_ext, issuer_cert=r_pem, issuer_key=rk, sig_mode=smode)
            l_pem, l_der = ca.issue_cert(lk, "app.spar.local", leaf_ext, issuer_cert=i_pem, issuer_key=ik, sig_mode=smode)
            fc_pem = os.path.join(td, f"fullchain_{tag}.pem")
            with open(l_pem, "r") as fl, open(i_pem, "r") as fi, open(fc_pem, "w") as fout:
                fout.write(fl.read() + fi.read())
            with open(l_der, "rb") as fd_b:
                pin_upper = hashlib.sha256(fd_b.read()).hexdigest().upper()
            port = start_ossl_server(tag, fc_pem, lk)
            info[tag] = {"port": port, "root_pem": r_pem, "pin_upper": pin_upper, "fullchain_pem": fc_pem, "leaf_key": lk}

        # Classical-only OpenSSL s_server (-groups X25519) so require_pqc=true is deterministically
        # rejected on BOTH OpenSSL 3.0 AND OpenSSL 3.5+ (which enables X25519MLKEM768 by default).
        pqc_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        pqc_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        pqc_sock.bind(("127.0.0.1", 0))
        classic_pqc_port = pqc_sock.getsockname()[1]
        pqc_sock.close()

        s_srv_proc = subprocess.Popen(
            [
                OPENSSL_BIN,
                "s_server",
                "-accept",
                f"127.0.0.1:{classic_pqc_port}",
                "-cert",
                info["ed25519"]["fullchain_pem"],
                "-key",
                info["ed25519"]["leaf_key"],
                "-tls1_3",
                "-groups",
                "X25519",
                "-www",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(s_srv_proc)
        ready = False
        t_wait = time.monotonic()
        while time.monotonic() - t_wait < 5.0:
            if s_srv_proc.poll() is not None:
                break
            line = s_srv_proc.stdout.readline()
            if "ACCEPT" in line:
                ready = True
                break
        assert ready, f"classical-only openssl s_server failed to start (rc={s_srv_proc.poll()})"

        wrong_pin = "F" * 64
        if wrong_pin == info["ed25519"]["pin_upper"]:
            wrong_pin = "0" * 64

        src = write_src(td, "tls_ossl_multi.spar", f"""allow stdout
allow alloc
allow net.connect
allow fs.read
allow clock
use std/https allow net.connect, fs.read, clock, alloc

fn read_str(p: str) str {{
    b = fs_read(p)
    return str_slice(b, 0, len(b))
}}

run {{
    now = clock_unix_sec()

    # 1-4. Verified TLS 1.3 against OpenSSL 3.0.13 (RSA-2048, P-384, P-256, Ed25519)
    c_rsa = TlsConfig(port: {info['rsa2048']['port']}, sni: "app.spar.local", ca_pem: read_str("{info['rsa2048']['root_pem']}"), now_unix_s: now, timeout_ms: 5000)
    b_rsa = https_get_config("127.0.0.1", c_rsa, "/ok", "") catch e {{ "ERR:" + e }}

    c_p384 = TlsConfig(port: {info['p384']['port']}, sni: "app.spar.local", ca_pem: read_str("{info['p384']['root_pem']}"), now_unix_s: now, timeout_ms: 5000)
    b_p384 = https_get_config("127.0.0.1", c_p384, "/ok", "") catch e {{ "ERR:" + e }}

    c_p256 = TlsConfig(port: {info['p256']['port']}, sni: "app.spar.local", ca_pem: read_str("{info['p256']['root_pem']}"), now_unix_s: now, timeout_ms: 5000)
    b_p256 = https_get_config("127.0.0.1", c_p256, "/ok", "") catch e {{ "ERR:" + e }}

    c_ed = TlsConfig(port: {info['ed25519']['port']}, sni: "app.spar.local", ca_pem: read_str("{info['ed25519']['root_pem']}"), now_unix_s: now, timeout_ms: 5000)
    b_ed = https_get_config("127.0.0.1", c_ed, "/ok", "") catch e {{ "ERR:" + e }}

    # 5. IPv4 SAN https://127.0.0.1:<port>/ip via https_fetch_with_ca (must omit wire SNI)
    b_ip = https_fetch_with_ca("https://127.0.0.1:{info['ed25519']['port']}/ip", read_str("{info['ed25519']['root_pem']}"), "", 5000, false) catch e {{ "ERR:" + e }}

    # 6. Uppercase 64-hex cert_pin_sha256 works (and mismatched pin rejected)
    c_pin = TlsConfig(port: {info['ed25519']['port']}, sni: "app.spar.local", cert_pin_sha256: "{info['ed25519']['pin_upper']}", timeout_ms: 5000)
    b_pin = https_get_config("127.0.0.1", c_pin, "/pin", "") catch e {{ "ERR:" + e }}

    c_badpin = TlsConfig(port: {info['ed25519']['port']}, sni: "app.spar.local", cert_pin_sha256: "{wrong_pin}", timeout_ms: 5000)
    pin_rej = false
    _bp = https_get_config("127.0.0.1", c_badpin, "/badpin", "") catch _e {{ pin_rej = true; "" }}

    # 7. require_pqc: true against classical-only OpenSSL (-groups X25519) MUST fail on all OpenSSL versions
    pqc_rej = false
    _pq = https_fetch_with_ca("https://127.0.0.1:{classic_pqc_port}/pqc", read_str("{info['ed25519']['root_pem']}"), "", 5000, true) catch _e {{ pqc_rej = true; "" }}

    print("rsa={{b_rsa}} p384={{b_p384}} p256={{b_p256}} ed={{b_ed}} ip={{b_ip}} pin={{b_pin}} pin_rej={{pin_rej}} pqc_rej={{pqc_rej}}")
}}
""")
        expected = "rsa=OK:rsa2048 p384=OK:p384 p256=OK:p256 ed=OK:ed25519 ip=OK:ed25519 pin=OK:ed25519 pin_rej=true pqc_rej=true"
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src, sandbox=sb)
            assert rr.returncode == 0, f"{mode_name} failed: {rr.stdout}{rr.stderr}"
            out = rr.stdout.strip()
            assert out == expected, f"{mode_name}: expected {expected!r}, got {out!r}"

        # Wire ClientHello assertions across all normal + --sandbox connections
        with obs_lock:
            snap = list(observed)
        ip_hellos = [x for x in snap if x[1] == "/ip"]
        ok_hellos = [x for x in snap if x[1] == "/ok"]
        assert len(ip_hellos) == 2, f"expected 2 IPv4 /ip connections, saw {len(ip_hellos)}"
        for _, _, sni_val, _ in ip_hellos:
            assert sni_val is None, f"RFC 6066 violation: ClientHello sent wire SNI={sni_val!r} for IPv4 literal!"
        assert len(ok_hellos) == 8, f"expected 8 domain /ok connections, saw {len(ok_hellos)}"
        for _, _, sni_val, _ in ok_hellos:
            assert sni_val == "app.spar.local", f"expected wire SNI app.spar.local, got {sni_val!r}"

        all_sids = [x[3] for x in snap]
        assert len(all_sids) >= 12
        for sid in all_sids:
            assert len(sid) == 32 and sid != bytes(32), f"legacy_session_id must be random 32B non-zero, got len={len(sid)}"
        assert len(set(all_sids)) == len(all_sids), "ClientHello legacy_session_id was reused across connections!"

        return f"normal + --sandbox {ssl.OPENSSL_VERSION} (RSA-2048/P-384/P-256/Ed25519 + IPv4 SAN no-wire-SNI + random 32B SIDs ({len(all_sids)} unique) + uppercase pin + classical-only require_pqc rejected)"
    finally:
        stop_ev.set()
        for p in procs:
            try:
                p.terminate()
                p.wait(timeout=2.0)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        for s in servers:
            try:
                s.close()
            except Exception:
                pass
        for t in threads:
            t.join(timeout=1.0)
        shutil.rmtree(td, ignore_errors=True)


def test_tls13_adversarial_protocol_hardening():
    td = tempfile.mkdtemp(prefix="spar_t2_tls_adv_")
    stop_ev = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    srv.settimeout(0.15)
    port = srv.getsockname()[1]
    workers = []
    hrr_cookie_verified = [False]

    try:
        ca = OpenSSLCAHelper(td)
        ca_ext = "basicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign"
        leaf_ext = (
            "basicConstraints = critical, CA:FALSE\n"
            "keyUsage = critical, digitalSignature\n"
            "extendedKeyUsage = serverAuth\n"
            "subjectAltName = DNS:*.mock.spar.local"
        )
        rk = ca.gen_key("ed25519")
        lk = ca.gen_key("ed25519")
        root_pem, _ = ca.issue_cert(rk, "Mock TLS Root CA", ca_ext, sig_mode="ed25519")
        _, leaf_der_path = ca.issue_cert(lk, "*.mock.spar.local", leaf_ext, issuer_cert=root_pem, issuer_key=rk, sig_mode="ed25519")
        with open(leaf_der_path, "rb") as f:
            leaf_der = f.read()
        with open(lk, "rb") as f:
            leaf_priv = serialization.load_pem_private_key(f.read(), password=None)

        def send_encrypted_flight_and_get_app_keys(conn, transcript, shared, bad_enc_ver=False, ee_exts=b"", expect_reject=False):
            zeros32 = bytes(32)
            early_sec = _tls13_hkdf_extract(zeros32, zeros32)
            derived1 = _tls13_derive_secret(early_sec, "derived", b"")
            hs_sec = _tls13_hkdf_extract(derived1, shared)
            c_hs_tr = _tls13_derive_secret(hs_sec, "c hs traffic", transcript)
            s_hs_tr = _tls13_derive_secret(hs_sec, "s hs traffic", transcript)
            c_hs_key = _tls13_hkdf_expand_label(c_hs_tr, "key", b"", 32)
            c_hs_iv = _tls13_hkdf_expand_label(c_hs_tr, "iv", b"", 12)
            s_hs_key = _tls13_hkdf_expand_label(s_hs_tr, "key", b"", 32)
            s_hs_iv = _tls13_hkdf_expand_label(s_hs_tr, "iv", b"", 12)

            # EncryptedExtensions (optional RFC 8446 extensions payload)
            ee_body = struct.pack("!H", len(ee_exts)) + ee_exts
            ee = bytes([8]) + len(ee_body).to_bytes(3, "big") + ee_body
            transcript += ee

            # Certificate (TLS 1.3 format: ctx_len=0, list_len, cert_len, cert_der, ext_len=0)
            entry = len(leaf_der).to_bytes(3, "big") + leaf_der + b"\x00\x00"
            cert_body = b"\x00" + len(entry).to_bytes(3, "big") + entry
            cert_msg = bytes([11]) + len(cert_body).to_bytes(3, "big") + cert_body
            transcript += cert_msg

            # CertificateVerify (Ed25519, 0x0807)
            cv_content = (b"\x20" * 64) + b"TLS 1.3, server CertificateVerify\x00" + hashlib.sha256(transcript).digest()
            sig = leaf_priv.sign(cv_content)
            cv_body = struct.pack("!HH", 0x0807, len(sig)) + sig
            cv_msg = bytes([15]) + len(cv_body).to_bytes(3, "big") + cv_body
            transcript += cv_msg

            # Server Finished
            s_fin_key = _tls13_hkdf_expand_label(s_hs_tr, "finished", b"", 32)
            sf_mac = hmac.new(s_fin_key, hashlib.sha256(transcript).digest(), hashlib.sha256).digest()
            sf_msg = b"\x14\x00\x00\x20" + sf_mac
            transcript += sf_msg

            ver_lo = 0x01 if bad_enc_ver else 0x03
            flight = ee + cert_msg + cv_msg + sf_msg
            conn.sendall(_tls13_encrypt_record(s_hs_key, s_hs_iv, 0, 22, flight, ver_lo=ver_lo))

            if bad_enc_ver or expect_reject:
                return None

            derived2 = _tls13_derive_secret(hs_sec, "derived", b"")
            master_sec = _tls13_hkdf_extract(derived2, zeros32)
            c_ap_tr = _tls13_derive_secret(master_sec, "c ap traffic", transcript)
            s_ap_tr = _tls13_derive_secret(master_sec, "s ap traffic", transcript)
            c_ap_key = _tls13_hkdf_expand_label(c_ap_tr, "key", b"", 32)
            c_ap_iv = _tls13_hkdf_expand_label(c_ap_tr, "iv", b"", 12)
            s_ap_key = _tls13_hkdf_expand_label(s_ap_tr, "key", b"", 32)
            s_ap_iv = _tls13_hkdf_expand_label(s_ap_tr, "iv", b"", 12)

            # Read Client Finished + Client App Data
            rt1, _, rb1 = _read_tls_record(conn)
            assert rt1 == 23
            _ity1, _ = _tls13_decrypt_record(c_hs_key, c_hs_iv, 0, rb1)
            rt2, _, rb2 = _read_tls_record(conn)
            assert rt2 == 23
            _ity2, _ = _tls13_decrypt_record(c_ap_key, c_ap_iv, 0, rb2)
            return s_ap_key, s_ap_iv

        def handle_mock(conn):
            try:
                conn.settimeout(2.0)
                rt, _, body = _read_tls_record(conn)
                if rt != 22:
                    return
                ch1 = _parse_client_hello_hs(body)
                sni = ch1["sni"] or ""
                sid = ch1["sid"]

                if sni == "unk-ext.mock.spar.local":
                    srv_x = x25519.X25519PrivateKey.generate()
                    srv_pub = srv_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                    sh = _build_server_hello(os.urandom(32), sid, [
                        (0x002B, b"\x03\x04"),
                        (0x0033, struct.pack("!HH", 0x001D, 32) + srv_pub),
                        (0xBEEF, b"\xaa\xbb"),  # Unoffered extension
                    ])
                    conn.sendall(bytes([22, 0x03, 0x03]) + struct.pack("!H", len(sh)) + sh)
                    return

                if sni == "hrr-nochg.mock.spar.local":
                    # HRR selecting 0x001D (already in CH1) with NO cookie -> no change!
                    hrr = _build_server_hello(HRR_MAGIC_RANDOM, sid, [
                        (0x002B, b"\x03\x04"),
                        (0x0033, struct.pack("!H", 0x001D)),
                    ])
                    conn.sendall(bytes([22, 0x03, 0x03]) + struct.pack("!H", len(hrr)) + hrr)
                    return

                if sni == "hrr-pqc-downgrade.mock.spar.local":
                    cookie_val = b"downgrade-cookie"
                    hrr = _build_server_hello(HRR_MAGIC_RANDOM, sid, [
                        (0x002B, b"\x03\x04"),
                        (0x0033, struct.pack("!H", 0x001D)),
                        (0x002C, struct.pack("!H", len(cookie_val)) + cookie_val),
                    ])
                    conn.sendall(bytes([22, 0x03, 0x03]) + struct.pack("!H", len(hrr)) + hrr)
                    return

                if sni in ("hrr-ok.mock.spar.local", "hrr-double.mock.spar.local"):
                    cookie_val = b"spar-hrr-cookie-v1"
                    hrr = _build_server_hello(HRR_MAGIC_RANDOM, sid, [
                        (0x002B, b"\x03\x04"),
                        (0x0033, struct.pack("!H", 0x001D)),
                        (0x002C, struct.pack("!H", len(cookie_val)) + cookie_val),
                    ])
                    conn.sendall(bytes([22, 0x03, 0x03]) + struct.pack("!H", len(hrr)) + hrr)
                    rt2, _, body2 = _read_tls_record(conn)
                    if rt2 != 22:
                        return
                    ch2 = _parse_client_hello_hs(body2)
                    if sni == "hrr-double.mock.spar.local":
                        # Send second HRR -> MUST be rejected
                        conn.sendall(bytes([22, 0x03, 0x03]) + struct.pack("!H", len(hrr)) + hrr)
                        return
                    # Verify CH2 echoed exact cookie
                    if ch2["cookie"] != cookie_val:
                        return
                    hrr_cookie_verified[0] = True
                    # Send middlebox ChangeCipherSpec + SH2
                    conn.sendall(bytes.fromhex("140303000101"))
                    srv_x = x25519.X25519PrivateKey.generate()
                    srv_pub = srv_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                    sh2 = _build_server_hello(os.urandom(32), sid, [
                        (0x002B, b"\x03\x04"),
                        (0x0033, struct.pack("!HH", 0x001D, 32) + srv_pub),
                    ])
                    conn.sendall(bytes([22, 0x03, 0x03]) + struct.pack("!H", len(sh2)) + sh2)
                    shared = srv_x.exchange(x25519.X25519PublicKey.from_public_bytes(ch2["key_shares"][0x001D]))
                    msg_hash = b"\xfe\x00\x00\x20" + hashlib.sha256(ch1["hs"]).digest()
                    transcript = msg_hash + hrr + ch2["hs"] + sh2
                    keys = send_encrypted_flight_and_get_app_keys(conn, transcript, shared)
                    if keys is None:
                        return
                    s_ap_key, s_ap_iv = keys
                    http_ok = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nHRR_HAPPY_OK"
                    conn.sendall(_tls13_encrypt_record(s_ap_key, s_ap_iv, 0, 23, http_ok))
                    conn.sendall(_tls13_encrypt_record(s_ap_key, s_ap_iv, 1, 21, b"\x01\x00"))
                    return

                # Standard X25519 ServerHello for remaining scenarios
                srv_x = x25519.X25519PrivateKey.generate()
                srv_pub = srv_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                sh = _build_server_hello(os.urandom(32), sid, [
                    (0x002B, b"\x03\x04"),
                    (0x0033, struct.pack("!HH", 0x001D, 32) + srv_pub),
                ])
                conn.sendall(bytes([22, 0x03, 0x03]) + struct.pack("!H", len(sh)) + sh)
                shared = srv_x.exchange(x25519.X25519PublicKey.from_public_bytes(ch1["key_shares"][0x001D]))
                transcript = ch1["hs"] + sh

                if sni == "bad-ver.mock.spar.local":
                    send_encrypted_flight_and_get_app_keys(conn, transcript, shared, bad_enc_ver=True)
                    return

                if sni == "ee-groups-ok.mock.spar.local":
                    # RFC 8446 §4.2.7 valid supported_groups (0x000A): list_len=4, [0x11EC, 0x001D]
                    sg_ext = struct.pack("!HHHHH", 0x000A, 6, 4, 0x11EC, 0x001D)
                    keys = send_encrypted_flight_and_get_app_keys(conn, transcript, shared, ee_exts=sg_ext)
                    if keys is None:
                        return
                    s_ap_key, s_ap_iv = keys
                    http_ok = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nEE_GROUPS_OK"
                    conn.sendall(_tls13_encrypt_record(s_ap_key, s_ap_iv, 0, 23, http_ok))
                    conn.sendall(_tls13_encrypt_record(s_ap_key, s_ap_iv, 1, 21, b"\x01\x00"))
                    return

                if sni == "ee-groups-dup.mock.spar.local":
                    sg_ext = struct.pack("!HHHH", 0x000A, 4, 2, 0x001D)
                    send_encrypted_flight_and_get_app_keys(conn, transcript, shared, ee_exts=sg_ext + sg_ext, expect_reject=True)
                    return

                if sni == "ee-groups-short.mock.spar.local":
                    # Empty NamedGroupList (ee_elen=2 < 4)
                    sg_ext = struct.pack("!HHH", 0x000A, 2, 0)
                    send_encrypted_flight_and_get_app_keys(conn, transcript, shared, ee_exts=sg_ext, expect_reject=True)
                    return

                if sni == "ee-groups-odd.mock.spar.local":
                    # Odd extension length (ee_elen=5)
                    sg_ext = struct.pack("!HH", 0x000A, 5) + b"\x00\x03\x00\x1d\x00"
                    send_encrypted_flight_and_get_app_keys(conn, transcript, shared, ee_exts=sg_ext, expect_reject=True)
                    return

                if sni == "ee-groups-mismatch.mock.spar.local":
                    # Length prefix mismatch: ee_elen=4 but inner named_group_list_len=4 != 2
                    sg_ext = struct.pack("!HHHH", 0x000A, 4, 4, 0x001D)
                    send_encrypted_flight_and_get_app_keys(conn, transcript, shared, ee_exts=sg_ext, expect_reject=True)
                    return

                keys = send_encrypted_flight_and_get_app_keys(conn, transcript, shared)
                if keys is None:
                    return
                s_ap_key, s_ap_iv = keys

                if sni == "plain-cn.mock.spar.local":
                    # Inject plaintext close_notify record (15 03 03 00 02 01 00) after handshake
                    conn.sendall(bytes.fromhex("15030300020100"))
                elif sni == "to-posths.mock.spar.local":
                    # Stall after handshake past client's 150ms timeout
                    stop_ev.wait(0.8)
                elif sni == "to-partial.mock.spar.local":
                    # Send partial app data then stall past client's 150ms timeout (must NOT return clean EOF!)
                    partial = b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nPARTIAL"
                    conn.sendall(_tls13_encrypt_record(s_ap_key, s_ap_iv, 0, 23, partial))
                    stop_ev.wait(0.8)
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

        def accept_loop():
            while not stop_ev.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                t = threading.Thread(target=handle_mock, args=(conn,), daemon=True)
                t.start()
                workers.append(t)

        at = threading.Thread(target=accept_loop, daemon=True)
        at.start()
        workers.append(at)

        src = write_src(td, "tls_adv.spar", f"""allow stdout
allow alloc
allow net.connect
allow fs.read
use std/http allow net.connect, alloc

fn read_str(p: str) str {{
    b = fs_read(p)
    return str_slice(b, 0, len(b))
}}

fn check_tls_reject(label: str, port: int, sni: str, ca: str, timeout_ms: int, req_pqc: bool, expect_sub: str) {{
    cfg = TlsConfig(
        port: port,
        sni: sni,
        ca_pem: ca,
        now_unix_s: 1767225600,
        timeout_ms: timeout_ms,
        hybrid_pqc: true,
        require_pqc: req_pqc,
        insecure_skip_verify: false
    )
    err = ""
    _b = https_get_config("127.0.0.1", cfg, "/", "") catch e {{
        err = e
        ""
    }}
    if (len(err) == 0) or (str_index_of(err, expect_sub) < 0) {{
        print("FAIL:{{label}}:err={{err}}")
    }} else {{
        print("OK:{{label}}")
    }}
}}

run {{
    ca = read_str("{root_pem}")

    # 1. Plaintext post-handshake close_notify rejected
    check_tls_reject("plain_close_notify", {port}, "plain-cn.mock.spar.local", ca, 2000, false, "unexpected plaintext record type")

    # 2. Unknown/unoffered extension in ServerHello rejected
    check_tls_reject("sh_unk_ext", {port}, "unk-ext.mock.spar.local", ca, 2000, false, "unexpected or unoffered extension in ServerHello")

    # 3. Tampered legacy_record_version (0x03 0x01 on encrypted rty==23) rejected
    check_tls_reject("bad_enc_ver", {port}, "bad-ver.mock.spar.local", ca, 2000, false, "invalid TLS record version")

    # 4. Fail-closed TlsConfig (empty ca_pem & cert_pin_sha256, insecure_skip_verify: false) rejected BEFORE TCP
    check_tls_reject("fail_closed_cfg", 1, "example.com", "", 2000, false, "authentication required")

    # 5a. TLS socket read timeout after handshake (NOT clean EOF)
    check_tls_reject("timeout_post_hs", {port}, "to-posths.mock.spar.local", ca, 150, false, "tls: socket read timed out")

    # 5b. TLS socket read timeout after partial app data (NOT clean EOF)
    check_tls_reject("timeout_partial_app", {port}, "to-partial.mock.spar.local", ca, 150, false, "tls: socket read timed out")

    # 6a. RFC 8446 HRR happy path (cookie + middlebox CCS) -> PASS
    cfg_hrr = TlsConfig(port: {port}, sni: "hrr-ok.mock.spar.local", ca_pem: ca, now_unix_s: 1767225600, timeout_ms: 2000, hybrid_pqc: true)
    hrr_body = https_get_config("127.0.0.1", cfg_hrr, "/", "") catch e {{ "ERR:" + e }}
    if hrr_body == "HRR_HAPPY_OK" {{
        print("OK:hrr_happy")
    }} else {{
        print("FAIL:hrr_happy:{{hrr_body}}")
    }}

    # 6b. No-change HRR rejected
    check_tls_reject("hrr_no_change", {port}, "hrr-nochg.mock.spar.local", ca, 2000, false, "requested no change")

    # 6c. Double HRR rejected
    check_tls_reject("hrr_double", {port}, "hrr-double.mock.spar.local", ca, 2000, false, "second HelloRetryRequest")

    # 6d. HRR-to-0x001D under require_pqc: true rejected
    check_tls_reject("hrr_pqc_downgrade", {port}, "hrr-pqc-downgrade.mock.spar.local", ca, 2000, true, "require_pqc is true")

    # 7a. RFC 8446 §4.2.7 valid supported_groups (0x000A) in EncryptedExtensions -> PASS
    cfg_eeg = TlsConfig(port: {port}, sni: "ee-groups-ok.mock.spar.local", ca_pem: ca, now_unix_s: 1767225600, timeout_ms: 2000, hybrid_pqc: true)
    eeg_body = https_get_config("127.0.0.1", cfg_eeg, "/", "") catch e {{ "ERR:" + e }}
    if eeg_body == "EE_GROUPS_OK" {{
        print("OK:ee_groups_ok")
    }} else {{
        print("FAIL:ee_groups_ok:{{eeg_body}}")
    }}

    # 7b-7e. Duplicate / malformed supported_groups (0x000A) in EncryptedExtensions -> REJECT
    check_tls_reject("ee_groups_dup", {port}, "ee-groups-dup.mock.spar.local", ca, 2000, false, "duplicate extension in EncryptedExtensions")
    check_tls_reject("ee_groups_short", {port}, "ee-groups-short.mock.spar.local", ca, 2000, false, "malformed supported_groups")
    check_tls_reject("ee_groups_odd", {port}, "ee-groups-odd.mock.spar.local", ca, 2000, false, "malformed supported_groups")
    check_tls_reject("ee_groups_mismatch", {port}, "ee-groups-mismatch.mock.spar.local", ca, 2000, false, "malformed supported_groups")
}}
""")
        rr = build_and_run(td, src)
        assert rr.returncode == 0, rr.stdout + rr.stderr
        lines = rr.stdout.strip().splitlines()
        failures = [ln for ln in lines if not ln.startswith("OK:")]
        assert not failures, f"adversarial TLS 1.3 cases failed: {failures}"
        assert len(lines) == 15, f"expected 15 TLS 1.3 test outcomes, got {len(lines)}: {lines}"
        assert hrr_cookie_verified[0], "HRR server did not observe expected echoed cookie in CH2"
        return "all 15 TLS 1.3 hardening tests passed (plaintext CN, SH unk ext, bad enc ver, fail-closed, 2x timeout, HRR happy + 3x HRR attacks, EE supported_groups valid + 4x malformed/dup)"
    finally:
        stop_ev.set()
        try:
            srv.close()
        except Exception:
            pass
        for t in workers:
            t.join(timeout=1.0)
        shutil.rmtree(td, ignore_errors=True)


def test_http_timeout_https_url_and_llm_verified():
    td = tempfile.mkdtemp(prefix="spar_t2_http_llm_")
    stop_ev = threading.Event()
    servers = []
    threads = []

    try:
        # 1. Plain HTTP loopback server for close-delimited stall vs clean EOF
        http_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        http_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        http_srv.bind(("127.0.0.1", 0))
        http_srv.listen(16)
        http_srv.settimeout(0.15)
        http_port = http_srv.getsockname()[1]
        servers.append(http_srv)

        def handle_http(conn):
            try:
                conn.settimeout(1.5)
                req = b""
                while b"\r\n\r\n" not in req and len(req) < 8192:
                    c = conn.recv(4096)
                    if not c:
                        break
                    req += c
                first = req.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
                if " /stall " in first:
                    conn.sendall(b"HTTP/1.1 200 OK\r\n\r\nPARTIAL")
                    stop_ev.wait(0.8)
                else:
                    conn.sendall(b"HTTP/1.1 200 OK\r\n\r\nCLEAN_EOF")
                    try:
                        conn.shutdown(socket.SHUT_WR)
                    except Exception:
                        pass
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

        def http_accept():
            while not stop_ev.is_set():
                try:
                    conn, _ = http_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                t = threading.Thread(target=handle_http, args=(conn,), daemon=True)
                t.start()
                threads.append(t)

        t_ha = threading.Thread(target=http_accept, daemon=True)
        t_ha.start()
        threads.append(t_ha)

        # 2. Local OpenSSL 3.0.13 HTTPS server (custom CA) for 404 redaction + chunked LLM JSON
        ca = OpenSSLCAHelper(td)
        ca_ext = "basicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign"
        leaf_ext = (
            "basicConstraints = critical, CA:FALSE\n"
            "keyUsage = critical, digitalSignature\n"
            "extendedKeyUsage = serverAuth\n"
            "subjectAltName = DNS:llm.spar.local, IP:127.0.0.1"
        )
        rk = ca.gen_key("ed25519")
        lk = ca.gen_key("ed25519")
        root_pem, _ = ca.issue_cert(rk, "LLM Test Root CA", ca_ext, sig_mode="ed25519")
        leaf_pem, _ = ca.issue_cert(lk, "llm.spar.local", leaf_ext, issuer_cert=root_pem, issuer_key=rk, sig_mode="ed25519")

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=leaf_pem, keyfile=lk)

        tls_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tls_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tls_srv.bind(("127.0.0.1", 0))
        tls_srv.listen(16)
        tls_srv.settimeout(0.15)
        tls_port = tls_srv.getsockname()[1]
        servers.append(tls_srv)

        def handle_https(conn):
            tc = None
            try:
                conn.settimeout(2.0)
                tc = ctx.wrap_socket(conn, server_side=True)
                req = b""
                while b"\r\n\r\n" not in req and len(req) < 16384:
                    c = tc.recv(4096)
                    if not c:
                        break
                    req += c
                hdr_part, _, rest = req.partition(b"\r\n\r\n")
                hdr_str = hdr_part.decode("ascii", errors="replace")
                cl = 0
                for ln in hdr_str.splitlines()[1:]:
                    if ln.lower().startswith("content-length:"):
                        cl = int(ln.split(":", 1)[1].strip())
                while len(rest) < cl:
                    c = tc.recv(4096)
                    if not c:
                        break
                    rest += c

                first = hdr_str.splitlines()[0] if hdr_str else ""
                if first.startswith("GET /secret-path"):
                    resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found"
                    tc.sendall(resp)
                elif first.startswith("POST /v1/chat/completions"):
                    assert "Authorization: Bearer spar-test-key" in hdr_str
                    assert b'"model":"spar-local"' in rest
                    c1 = b'{"choices":[{"message":'
                    c2 = b'{"content":"SPAR_LLM_VERIFIED_OK"}}]}'
                    chunked = (
                        f"{len(c1):x}\r\n".encode("ascii") + c1 + b"\r\n"
                        + f"{len(c2):x}\r\n".encode("ascii") + c2 + b"\r\n"
                        + b"0\r\n\r\n"
                    )
                    resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + chunked
                    tc.sendall(resp)
                try:
                    tc.unwrap()
                except Exception:
                    pass
            except Exception:
                pass
            finally:
                for c in (tc, conn):
                    if c is not None:
                        try:
                            c.close()
                        except Exception:
                            pass

        def tls_accept():
            while not stop_ev.is_set():
                try:
                    conn, _ = tls_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                t = threading.Thread(target=handle_https, args=(conn,), daemon=True)
                t.start()
                threads.append(t)

        t_ta = threading.Thread(target=tls_accept, daemon=True)
        t_ta.start()
        threads.append(t_ta)

        bad_port = 9999 if tls_port != 9999 else 9998

        src = write_src(td, "http_https_llm.spar", f"""allow stdout
allow alloc
allow net.connect
allow fs.read
allow clock
use std/https allow net.connect, fs.read, clock, alloc
use std/llm allow net.connect, alloc

fn read_str(p: str) str {{
    b = fs_read(p)
    return str_slice(b, 0, len(b))
}}

fn must_fail_url(u: str) bool {{
    bad = false
    _p = https_parse_url(u) catch _e {{
        bad = true
        ParsedUrl(host: "", port: 443, path: "/")
    }}
    return bad
}}

fn make_ctrl_url(cbyte: int) str {{
    b = str_to_bytes("https://example.com/a")
    bytes_push(b, cbyte)
    bytes_push(b, 98)
    return str_slice(b, 0, len(b))
}}

run {{
    # 1. Close-delimited HTTP partial-body stall -> fails loudly with timeout; clean EOF -> CLEAN_EOF
    stall_err = ""
    _st = http_get_local_timeout("127.0.0.1", {http_port}, "/stall", 150) catch e {{
        stall_err = e
        ""
    }}
    ok_stall = str_index_of(stall_err, "http: socket read timed out") >= 0
    eof_body = http_get_local_timeout("127.0.0.1", {http_port}, "/eof", 1500) catch e {{ "ERR:" + e }}
    ok_eof = eof_body == "CLEAN_EOF"

    # 2. https_parse_url hardening
    pu = https_parse_url("HTTPS://EXAMPLE.COM./?token=secret") catch _e {{ ParsedUrl(host: "", port: 0, path: "") }}
    ok_url_good = (pu.host == "example.com") and ((pu.port == 443) and (pu.path == "/?token=secret"))

    ok_url_bad = must_fail_url("http://example.com/") and (
        must_fail_url("https://user@example.com/") and (
            must_fail_url("https://example.com:99999/") and (
                must_fail_url("https://example.com:0443/") and (
                    must_fail_url("https://127.0.0.1./") and (
                        must_fail_url("https://example.com/a\\\\b") and (
                            must_fail_url("https://example.com/a#frag") and (
                                must_fail_url(make_ctrl_url(13)) and (
                                    must_fail_url(make_ctrl_url(10)) and (
                                        must_fail_url(make_ctrl_url(0)) and
                                        must_fail_url(make_ctrl_url(32))
                                    )
                                )
                            )
                        )
                    )
                )
            )
        )
    )

    # 3. 404 error redacts ?token=...
    ca = read_str("{root_pem}")
    err_404 = ""
    _r404 = https_fetch_with_ca("https://127.0.0.1:{tls_port}/secret-path?token=supersecret123", ca, "", 3000, false) catch e {{
        err_404 = e
        ""
    }}
    ok_redact = ((str_index_of(err_404, "404") >= 0) and (str_index_of(err_404, "/secret-path") >= 0)) and (
        (str_index_of(err_404, "supersecret123") < 0) and (str_index_of(err_404, "token=") < 0)
    )

    # 4. llm_infer_https_verified: success (custom CA + chunked JSON) + fail-closed + port conflict
    now = clock_unix_sec()
    ep = LlmEndpoint(port: {tls_port}, path: "/v1/chat/completions", model: "spar-local", api_key: "spar-test-key")
    cfg = TlsConfig(port: {tls_port}, sni: "llm.spar.local", ca_pem: ca, now_unix_s: now, timeout_ms: 5000)
    llm_ok = llm_infer_https_verified(ep, "127.0.0.1", cfg, "You are Spar.", "ping", "") catch e {{ "ERR:" + e }}

    cfg_empty = TlsConfig(port: {tls_port}, sni: "llm.spar.local", ca_pem: "", cert_pin_sha256: "", insecure_skip_verify: true, now_unix_s: now, timeout_ms: 5000)
    err_empty = ""
    _le = llm_infer_https_verified(ep, "127.0.0.1", cfg_empty, "sys", "usr", "") catch e {{ err_empty = e; "" }}
    ok_llm_fc = str_index_of(err_empty, "requires non-empty ca_pem or cert_pin") >= 0

    ep_badp = LlmEndpoint(port: {bad_port}, path: "/v1/chat/completions", model: "spar-local")
    err_badp = ""
    _lp = llm_infer_https_verified(ep_badp, "127.0.0.1", cfg, "sys", "usr", "") catch e {{ err_badp = e; "" }}
    ok_llm_port = str_index_of(err_badp, "conflicting ports") >= 0

    print("stall={{ok_stall}} eof={{ok_eof}} url_g={{ok_url_good}} url_b={{ok_url_bad}} red={{ok_redact}} llm={{llm_ok}} fc={{ok_llm_fc}} pc={{ok_llm_port}}")
}}
""")
        expected = "stall=true eof=true url_g=true url_b=true red=true llm=SPAR_LLM_VERIFIED_OK fc=true pc=true"
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src, sandbox=sb)
            assert rr.returncode == 0, f"{mode_name} failed: {rr.stdout}{rr.stderr}"
            out = rr.stdout.strip()
            assert out == expected, f"{mode_name}: expected {expected!r}, got {out!r}"

        # 5. Capability gate: importing std/https without clock or fs.read fails with E0406
        expect_diag(td, "https_no_clock.spar", """allow stdout
allow alloc
allow net.connect
allow fs.read
use std/https allow net.connect, fs.read, alloc
run {
    print("nope")
}
""", "E0406")
        expect_diag(td, "https_no_fsread.spar", """allow stdout
allow alloc
allow net.connect
allow clock
use std/https allow net.connect, clock, alloc
run {
    print("nope")
}
""", "E0406")

        return "normal + --sandbox HTTP stall timeout vs EOF, https_parse_url (11x rej + 404 redaction), llm_infer_https_verified (chunked + fail-closed + port conflict), std/https E0406"
    finally:
        stop_ev.set()
        for s in servers:
            try:
                s.close()
            except Exception:
                pass
        for t in threads:
            t.join(timeout=1.0)
        shutil.rmtree(td, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description="Spar Track 2 Verification & Adversarial Regression Suite")
    parser.add_argument("--json-out", dest="json_out", default=None, help="Path to write JSON results")
    args = parser.parse_args()

    t_start = time.perf_counter()
    runner = SuiteRunner()

    print("=" * 78)
    print("SECTION 1 — Compiler Builtins (tcp_read_into, udp_exchange_ipv4, clock_unix_sec)")
    print("=" * 78)
    runner.run_test("1.1: tcp_read_into (append, EOF=0, SO_RCVTIMEO=-11, bad args=-22, --sandbox)", "builtins", test_builtin_tcp_read_into)
    runner.run_test("1.2: udp_exchange_ipv4 (echo, timeout=-11, oversize=-90, bad args=-22, --sandbox, E0401, E0407)", "builtins", test_builtin_udp_exchange_ipv4)
    runner.run_test("1.3: clock_unix_sec (UTC +/-5s, --sandbox, sim --seed=42, E0401)", "builtins", test_builtin_clock_unix_sec)
    runner.run_test("1.4: --target=x86_64 & --sandbox W^X static EM_X86_64 ELF64 (all 3 builtins)", "builtins", test_builtins_x86_64_elf_wx)

    print("\n" + "=" * 78)
    print("SECTION 2 — New std/crypto.spar Primitives")
    print("=" * 78)
    runner.run_test("2.1: sha384_bytes exact KATs vs Python hashlib.sha384", "crypto", test_crypto_sha384_kats)
    runner.run_test("2.2: hybrid_kem_encaps_raw / decaps_raw (64B raw, SHA3-256 rel, low-order & non-empty buf rej)", "crypto", test_crypto_hybrid_kem_raw)
    runner.run_test("2.3: ecdsa_p384_verify (OpenSSL secp384r1 SHA-384/256 + 10 adversarial rejections)", "crypto", test_crypto_ecdsa_p384)
    runner.run_test("2.4: rsa_pkcs1v15_verify, rsa_pss_verify & rsa_modpow (2048/4096 + Bleichenbacher e=3 + RSA-1024/2047)", "crypto", test_crypto_rsa_pkcs1_pss_modpow)

    print("\n" + "=" * 78)
    print("SECTION 3 — Pure-Spar RFC 1035 DNS Resolver (std/dns.spar)")
    print("=" * 78)
    runner.run_test("3.1: strict IPv4 parsing, hostname validation (incl. '|') & resolv.conf dedup", "dns", test_dns_validation_unit)
    runner.run_test("3.2: adversarial DNS response parser (18 attack vectors + ARCOUNT=1 + 128-RR/8-hop CNAME)", "dns", test_dns_adversarial_parser)
    runner.run_test("3.3: live loopback UDP+TCP DNS server (TC=1->TCP+CNAME, timeouts, EOF, /etc/hosts, --sandbox)", "dns", test_dns_live_loopback_udp_tcp_and_hosts)

    print("\n" + "=" * 78)
    print("SECTION 4 — Pure-Spar RFC 5280 / 6125 X.509 PKI Verifier (std/x509.spar)")
    print("=" * 78)
    runner.run_test("4.1: parse all 112 system root CAs (/etc/ssl/certs/ca-certificates.crt)", "x509", test_x509_system_ca_bundle)
    runner.run_test("4.2: 5x OpenSSL 3-level CA chains (RSA v1.5/PSS, P-256/384, Ed25519; normal, --sandbox, sim)", "x509", test_x509_3level_chains_all_5_suites)
    runner.run_test("4.3: X.509 hardening (cross-signed backtracking, IPv6 SAN, GenTime 9999 + 32 adversarial attacks)", "x509", test_x509_adversarial_attacks)

    print("\n" + "=" * 78)
    print("SECTION 5 — TLS 1.3 + Hybrid PQC + HTTP Timeout + std/https + std/llm Suite")
    print("=" * 78)
    runner.run_test("5.1: OpenSSL 3.0.13 multi-algo TLS 1.3 + IPv4 SAN + random 32B SID + uppercase pin + --sandbox", "tls_https", test_tls13_openssl_multialgo_ipv4_pin_sandbox)
    runner.run_test("5.2: Adversarial TLS 1.3 protocol hardening (plaintext CN, SH ext, bad ver, timeout, HRR)", "tls_https", test_tls13_adversarial_protocol_hardening)
    runner.run_test("5.3: HTTP timeout vs EOF, https_parse_url hardening, llm_infer_https_verified & E0406", "tls_https", test_http_timeout_https_url_and_llm_verified)

    elapsed = round(time.perf_counter() - t_start, 2)
    print("\n" + "=" * 78)
    print(
        f"SUMMARY: passed={runner.passed}  failed={runner.failed}  "
        f"total={len(runner.cases)}  elapsed={elapsed:.2f}s"
    )
    print("=" * 78)

    if args.json_out:
        payload = {
            "suite": "track2_net_crypto_pki",
            "passed": runner.passed,
            "failed": runner.failed,
            "elapsed_s": elapsed,
            "cases": runner.cases,
        }
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")

    sys.exit(0 if runner.failed == 0 else 1)


if __name__ == "__main__":
    main()
