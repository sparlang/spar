#!/usr/bin/env python3
"""Spar Security Controls & Adversarial Audit Reproducer Suite.

Runs completely locally in temporary directories against ./bin/spar.
Never modifies compiler or standard library sources.

Sections:
  PART A — Verified Security Controls ([PASS] assertions)
  PART B — Fixed Security Regressions ([PASS] assertions)

CLI:
  python3 tests/test_security_adversarial.py [--json-out=<path>]
"""

import argparse
import hashlib
import hmac
import json
import os
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

import datetime
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

# Shared security harness helpers


class SuiteRunner:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.audit_holes = 0
        self.cases = []

    def run_control(self, name, category, fn):
        t0 = time.perf_counter()
        try:
            detail = fn() or "verified"
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.passed += 1
            self.cases.append({
                "name": name,
                "category": category,
                "severity": "CONTROL",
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
                "severity": "CONTROL",
                "status": "FAIL",
                "ms": ms,
                "detail": f"{type(e).__name__}: {e}",
            })
            print(f"  [FAIL] {name} ({ms:.1f}ms) — {type(e).__name__}: {e}")

    def run_audit_probe(self, name, category, severity, fn):
        t0 = time.perf_counter()
        try:
            detail = fn() or "audit hole reproduced"
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.audit_holes += 1
            self.cases.append({
                "name": name,
                "category": category,
                "severity": severity,
                "status": "AUDIT_HOLE",
                "ms": ms,
                "detail": str(detail),
            })
            print(f"  [AUDIT_HOLE][{severity}] {name} ({ms:.1f}ms) — {detail}")
        except Exception as e:
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.failed += 1
            self.cases.append({
                "name": name,
                "category": category,
                "severity": severity,
                "status": "FAIL",
                "ms": ms,
                "detail": f"{type(e).__name__}: {e}",
            })
            print(f"  [FAIL][{severity}] {name} ({ms:.1f}ms) — {type(e).__name__}: {e}")


def run_cmd(args, env=None, timeout=20, cwd=ROOT):
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        cwd=cwd,
    )


def build_and_run(td, src_path, bin_name=None, sandbox=False, env=None, timeout=20):
    """Build into an isolated temp-dir binary and run it (avoids /tmp/spar_run_exec.bin ETXTBSY races)."""
    if bin_name is None:
        bin_name = os.path.splitext(os.path.basename(src_path))[0] + ".bin"
    out_bin = os.path.join(td, bin_name)
    cmd = [SPAR_BIN, "build"]
    if sandbox:
        cmd.append("--sandbox")
    cmd.extend([src_path, "-o", out_bin])
    rb = run_cmd(cmd, timeout=timeout)
    assert rb.returncode == 0, f"build failed ({src_path}): {rb.stdout}{rb.stderr}"
    return run_cmd([out_bin], env=env, timeout=timeout)


def write_src(td, filename, code):
    path = os.path.join(td, filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(code)
    return path


def expect_diag(td, filename, code, expected_code, extra_flags=None):
    src_path = write_src(td, filename, code)
    cmd = [SPAR_BIN, "check", "--diag=json"]
    if extra_flags:
        cmd.extend(extra_flags)
    cmd.append(src_path)
    r = run_cmd(cmd)
    assert r.returncode != 0, f"expected compile error {expected_code}, but check succeeded: {r.stdout}"
    lines = [ln for ln in r.stdout.strip().splitlines() if ln.strip()]
    codes = []
    for ln in lines:
        try:
            codes.append(json.loads(ln)["code"])
        except Exception:
            if expected_code in ln:
                codes.append(expected_code)
    if expected_code not in codes:
        combined = r.stdout + "\n" + r.stderr
        assert expected_code in combined, f"expected {expected_code}, got codes={codes}, output={combined!r}"


def parse_elf64_segments(path):
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 64 and data[:4] == b"\x7fELF", f"{path}: not an ELF file"
    ei_class = data[4]
    ei_data = data[5]
    assert ei_class == 2, f"{path}: expected ELF64 (class=2), got {ei_class}"
    endian = "<" if ei_data == 1 else ">"
    e_phoff = struct.unpack_from(f"{endian}Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", data, 54)
    assert e_phnum > 0, f"{path}: no program headers"
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from(f"{endian}II", data, off)
        segs.append((p_type, p_flags))
    return segs


# =============================================================================
# PART A — VERIFIED SECURITY CONTROLS
# =============================================================================

def control_a1_seccomp_bpf():
    td = tempfile.mkdtemp(prefix="spar_sec_a1_")
    try:
        if sys.platform == "darwin":
            # On Apple Silicon macOS, --sandbox activates deny-default Darwin Seatbelt SBPL
            src = write_src(td, "seatbelt_a1.spar", """
allow stdout
allow alloc
allow fs.read("/tmp")
run {
    denied = fs_read("/etc/hosts")
    print("seatbelt_denied={len(denied) < 0}")
}
""")
            out_bin = os.path.join(td, "seatbelt_bin")
            rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", out_bin])
            assert rb.returncode == 0, rb.stdout + rb.stderr
            raw = open(out_bin, "rb").read()
            assert b"(version 1)(deny default)" in raw and b"_sandbox_init" in raw
            rr = run_cmd([out_bin])
            assert rr.returncode == 0, rr.stdout + rr.stderr
            assert rr.stdout.strip() == "seatbelt_denied=true", f"unexpected output: {rr.stdout!r}"
            return "Darwin Seatbelt deny-default active under --sandbox (blocked /etc/hosts)"
        src = write_src(td, "seccomp.spar", """
allow stdout
allow alloc
allow fs.read
run {
    b = fs_read("/proc/self/status")
    n = len(b)
    found = false
    for i in 0..(n - 10) {
        if (bytes_get(b, i) == 83 and bytes_get(b, i + 1) == 101) and (bytes_get(b, i + 6) == 112 and bytes_get(b, i + 7) == 58) {
            if bytes_get(b, i + 9) == 50 { found = true }
        }
    }
    print("seccomp_mode_2={found}")
}
""")
        out_bin = os.path.join(td, "seccomp_bin")
        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", out_bin])
        assert rb.returncode == 0, rb.stdout + rb.stderr
        rr = run_cmd([out_bin])
        assert rr.returncode == 0, rr.stdout + rr.stderr
        assert rr.stdout.strip() == "seccomp_mode_2=true", f"unexpected output: {rr.stdout!r}"
        return "Seccomp: 2 active in /proc/self/status under --sandbox"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def control_a2_landlock_lsm():
    td = tempfile.mkdtemp(prefix="spar_sec_a2_")
    try:
        ok_file = os.path.join(td, "allowed.txt")
        with open(ok_file, "w", encoding="utf-8") as f:
            f.write("landlock-safe!")
        src = write_src(td, "landlock.spar", f"""
allow stdout
allow alloc
allow fs.read("{td}")
run {{
    b1 = fs_read("{ok_file}")
    b2 = fs_read("/etc/hostname")
    print("ok={{len(b1)}} blocked_len={{len(b2)}}")
}}
""")
        out_bin = os.path.join(td, "landlock_bin")
        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", out_bin])
        assert rb.returncode == 0, rb.stdout + rb.stderr
        rr = run_cmd([out_bin])
        assert rr.returncode == 0, rr.stdout + rr.stderr
        assert rr.stdout.strip() == "ok=14 blocked_len=-1", f"unexpected output: {rr.stdout!r}"
        return f"allowed {ok_file} (14B); blocked /etc/hostname with -1"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def control_a3_elf_wx_enforcement():
    td = tempfile.mkdtemp(prefix="spar_sec_a3_")
    try:
        src = write_src(td, "wx.spar", """
allow stdout
run {
    print("wx_ok")
}
""")
        b_norm = os.path.join(td, "wx_norm")
        b_sbx = os.path.join(td, "wx_sbx")
        assert run_cmd([SPAR_BIN, "build", src, "-o", b_norm]).returncode == 0
        assert run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", b_sbx]).returncode == 0

        PT_LOAD = 1
        PT_GNU_STACK = 0x6474E551
        PF_X, PF_W = 1, 2
        checked = []
        for label, path in [("bin/spar", SPAR_BIN), ("compiled", b_norm), ("sandbox", b_sbx)]:
            with open(path, "rb") as fh:
                raw = fh.read()
            if raw[:4] == b"\xcf\xfa\xed\xfe":
                # Apple Silicon Mach-O 64 strict 16 KB W^X + SG_READ_ONLY + libSystem-only + 0 svc #imm
                cputype = struct.unpack_from("<I", raw, 4)[0]
                assert cputype == 0x0100000C, f"{label}: expected CPU_TYPE_ARM64, got {cputype:#x}"
                ncmds = struct.unpack_from("<I", raw, 16)[0]
                off = 32
                segs_checked = 0
                found_rx = False
                found_cs = False
                found_text = False
                dylibs = []
                for _ in range(ncmds):
                    cmd, csz = struct.unpack_from("<II", raw, off)
                    if cmd == 0x1D:
                        found_cs = True
                    elif cmd == 0x0C:
                        noff = struct.unpack_from("<I", raw, off + 8)[0]
                        dylibs.append(raw[off + noff : off + csz].split(b"\x00", 1)[0].decode("ascii"))
                    elif cmd == 0x19:
                        segs_checked += 1
                        seg = raw[off + 8 : off + 24].split(b"\x00", 1)[0]
                        maxp, initp, nsects, flags = struct.unpack_from("<IIII", raw, off + 56)
                        assert (initp & 6) != 6 and (maxp & 6) != 6, f"{label}: W+X Mach-O segment {seg}"
                        if seg == b"__DATA_CONST":
                            assert (flags & 0x10) != 0, f"{label}: __DATA_CONST missing SG_READ_ONLY"
                        if (initp & 4) and not (initp & 2):
                            found_rx = True
                        for si in range(nsects):
                            so = off + 72 + si * 80
                            sname = raw[so : so + 16].split(b"\x00", 1)[0]
                            if seg == b"__TEXT" and sname == b"__text":
                                found_text = True
                                ssize = struct.unpack_from("<Q", raw, so + 40)[0]
                                sfileoff = struct.unpack_from("<I", raw, so + 48)[0]
                                for ioff in range(sfileoff, sfileoff + ssize, 4):
                                    w = struct.unpack_from("<I", raw, ioff)[0]
                                    assert (w & 0xFFE0001F) != 0xD4000001, (
                                        f"{label}: raw AArch64 svc ({w:#010x}) at file offset {ioff:#x}"
                                    )
                    off += csz
                assert found_rx and found_text and found_cs and dylibs == ["/usr/lib/libSystem.B.dylib"], (
                    f"{label}: Mach-O W^X/sig/dylib check failed (rx={found_rx}, text={found_text}, cs={found_cs}, dylibs={dylibs})"
                )
                checked.append(f"{label}({segs_checked} Mach-O segs W^X, 0 svc)")
                continue
            segs = parse_elf64_segments(path)
            loads = [(t, fl) for (t, fl) in segs if t == PT_LOAD]
            assert loads, f"{label}: no PT_LOAD segments"
            wx = [fl for (_, fl) in loads if (fl & (PF_W | PF_X)) == (PF_W | PF_X)]
            assert not wx, f"{label}: found W+X PT_LOAD segment(s): {wx}"
            has_rx = any((fl & PF_X) and not (fl & PF_W) for (_, fl) in loads)
            assert has_rx, f"{label}: missing non-writable executable segment"
            for t, fl in segs:
                if t == PT_GNU_STACK:
                    assert (fl & PF_X) == 0, f"{label}: executable PT_GNU_STACK!"
            checked.append(f"{label}({len(loads)} PT_LOAD)")
        return "0 W+X PT_LOAD segments across " + ", ".join(checked)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def control_a4_capability_and_purity_gates():
    td = tempfile.mkdtemp(prefix="spar_sec_a4_")
    try:
        # E0401: undeclared stdout, fs.read, proc
        expect_diag(td, "e401_out.spar", 'fn h() { print("x") }\nrun { h() }\n', "E0401")
        expect_diag(td, "e401_fs.spar", 'allow alloc\nrun { _b = fs_read("/etc/hostname") }\n', "E0401")
        expect_diag(td, "e401_proc.spar", 'allow alloc\nrun { _s = proc_exec("/bin/echo", ["echo"], ints_new(2), ints_new(1)) }\n', "E0401")

        # E0402: pure fn invoking side effects
        expect_diag(td, "e402_out.spar", 'allow stdout\npure fn bad(x: int) int { print("{x}")\n return x }\nrun {}\n', "E0402")
        expect_diag(td, "e402_proc.spar", 'allow proc\nallow alloc\npure fn bad() str { return proc_exec("/bin/echo", ["echo"], ints_new(2), ints_new(1)) }\nrun {}\n', "E0402")

        # E0404: arena exceeding allow alloc cap
        expect_diag(td, "e404.spar", 'allow alloc 64KB\nrun { arena 128KB { x = 1 } }\n', "E0404")

        # E0405: par_map rejecting impure function
        expect_diag(td, "e405.spar", 'allow stdout\nallow alloc\nfn noisy(x: int) int { print("{x}")\n return x }\nrun { xs = ints_new(4)\n ys = par_map(xs, noisy) }\n', "E0405")

        # E0406: ungranted capability imports across std/fs, std/proc, std/crypto, std/trace, std/view
        expect_diag(td, "e406_fs.spar", 'allow fs.read\nallow fs.write\nallow alloc\nuse std/fs\nrun {}\n', "E0406")
        expect_diag(td, "e406_proc.spar", 'allow proc\nallow alloc\nuse std/proc\nrun {}\n', "E0406")
        expect_diag(td, "e406_crypto.spar", 'allow alloc\nuse std/crypto\nrun {}\n', "E0406")
        expect_diag(td, "e406_trace.spar", 'allow clock\nallow alloc\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc\nrun {}\n', "E0406")
        expect_diag(td, "e406_view.spar", 'allow clock\nallow alloc\nallow fs.read\nallow fs.write\nuse std/view allow clock, alloc\nrun {}\n', "E0406")

        return "E0401, E0402, E0404, E0405, and E0406 (std/fs, std/proc, std/crypto, std/trace, std/view) enforced"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def control_a5_secret_e0407_and_zero():
    td = tempfile.mkdtemp(prefix="spar_sec_a5_")
    try:
        expect_diag(td, "e407_print.spar", 'allow stdout\nallow alloc\nrun {\n    s = secret_new(16)\n    print(s)\n}\n', "E0407")
        expect_diag(td, "e407_interp.spar", 'allow stdout\nallow alloc\nrun {\n    s = secret_new(16)\n    print("leak={s}")\n}\n', "E0407")

        src = write_src(td, "secret_zero.spar", """
allow stdout
allow alloc
use std/crypto allow alloc
@ct
pure fn ct_b0_eq(s: Secret, exp: int) bool { return secret_byte(s, 0) == exp }
run {
    raw = str_to_bytes("0123456789abcdef0123456789abcdef")
    s = secret_from_bytes(raw)
    l0 = len(s)
    b0_ok = ct_b0_eq(s, 48)
    _z = secret_zero(s)
    l1 = len(s)
    print("l0={l0} b0_ok={b0_ok} l1={l1}")
}
""")
        rr = build_and_run(td, src, sandbox=True)
        assert rr.returncode == 0, rr.stdout + rr.stderr
        assert rr.stdout.strip() == "l0=32 b0_ok=true l1=0", f"unexpected output: {rr.stdout!r}"
        return "E0407 blocks print(s) & \"{s}\"; secret_zero wipes len 32 -> 0"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def control_a6_strict_pqc_and_cbom():
    td = tempfile.mkdtemp(prefix="spar_sec_a6_")
    try:
        # Classical-only X25519 rejected under --strict-pqc with E0408
        classical = write_src(td, "classical.spar", """
allow alloc
use std/crypto allow alloc
run {
    p = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    _k = x25519_public_key(p)
}
""")
        r408 = run_cmd([SPAR_BIN, "check", "--strict-pqc", classical])
        assert r408.returncode != 0 and "E0408" in (r408.stdout + r408.stderr), r408.stdout + r408.stderr

        # Hybrid PQC passes --strict-pqc & emits CycloneDX 1.6 CBOM
        hybrid = write_src(td, "hybrid.spar", """
allow alloc
allow net.connect
use std/crypto allow alloc
use std/tls allow net.connect, alloc
run {
    _h = blake3_hex("pqc")
    d = bytes_new(32)
    z = bytes_new(32)
    xp = bytes_new(32)
    for i in 0..32 {
        bytes_push(d, i)
        bytes_push(z, 32 + i)
        bytes_push(xp, 64 + i)
    }
    ek = bytes_new(1200)
    dk = bytes_new(2416)
    _kg = ml_kem_768_keygen(d, z, ek, dk)
    hpk = bytes_new(1232)
    hsk = bytes_new(2448)
    _hkg = hybrid_kem_keygen(d, z, xp, hpk, hsk)
    _ch = tls_build_hybrid_pqc_client_hello("localhost", d, hpk, x25519_public_key(xp))
    _ct = aead_xchacha20_poly1305_seal(d, bytes_slice(z, 0, 24), bytes_new(1), d)
}
""")
        rs = run_cmd([SPAR_BIN, "check", "--strict-pqc", hybrid])
        assert rs.returncode == 0, rs.stdout + rs.stderr

        rc = run_cmd([SPAR_BIN, "inspect", "--cbom", hybrid])
        assert rc.returncode == 0, rc.stdout + rc.stderr
        cb = json.loads(rc.stdout)
        names = [c["name"] for c in cb.get("components", [])]
        assert cb.get("bomFormat") == "CycloneDX", cb
        assert cb.get("specVersion") == "1.6", cb
        assert cb.get("pqcReady") is True, cb
        assert cb.get("cryptoProfile") == "hybrid-pqc", cb
        for expected in ("ML-KEM-768", "X25519MLKEM768", "BLAKE3", "XChaCha20-Poly1305"):
            assert expected in names, f"missing {expected} in CBOM components: {names}"
        return f"E0408 rejects X25519-only; CycloneDX {cb['specVersion']} CBOM lists {len(names)} primitives"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def control_a7_proc_sandbox_and_isolation():
    td = tempfile.mkdtemp(prefix="spar_sec_a7_")
    try:
        # Static child binary that tries to read /etc/hostname
        child_src = write_src(td, "child.spar", """
allow stdout
allow alloc
allow fs.read
run {
    b = fs_read("/etc/hostname")
    print("CHILD_LEN:{len(b)}")
}
""")
        child_bin = os.path.join(td, "child_static")
        rb_c = run_cmd([SPAR_BIN, "build", child_src, "-o", child_bin])
        assert rb_c.returncode == 0, rb_c.stdout + rb_c.stderr

        parent1 = write_src(td, "parent1.spar", """
allow stdout
allow alloc
allow proc("/bin/echo")
allow proc("/usr/bin/env")
use std/proc allow proc, alloc
run {
    o1 = proc_run("/bin/echo", ["echo", "safe", "; id; uname"], 0, 5) catch e { "ERR:" + e }
    o2 = proc_run("/usr/bin/env", ["env"], 512, 5) catch e { "ERR:" + e }
    rc_box = ints_new(1)
    o3 = proc_run_code("/bin/uname", ["uname"], 0, 5, rc_box) catch e { "DENIED" }
    print("ARGV=" + str_trim(o1))
    print("ENVLEN={len(o2)} DENY={o3} RC={rc_box[0]}")
}
""")
        env = dict(os.environ)
        env["SPAR_SECRET_LEAK"] = "must_not_appear_in_child"
        r1 = build_and_run(td, parent1, env=env)
        assert r1.returncode == 0, r1.stdout + r1.stderr
        lines1 = r1.stdout.strip().splitlines()
        assert lines1 == ["ARGV=safe ; id; uname", "ENVLEN=0 DENY=DENIED RC=-13"], lines1

        parent2 = write_src(td, "parent2.spar", f"""
allow stdout
allow alloc
allow fs.read("{td}")
allow proc("{child_bin}")
use std/proc allow proc, alloc
run {{
    o = proc_run("{child_bin}", ["{child_bin}"], 128, 5) catch e {{ "ERR:" + e }}
    print(str_trim(o))
}}
""")
        r2 = build_and_run(td, parent2, sandbox=True)
        assert r2.returncode == 0, r2.stdout + r2.stderr
        assert r2.stdout.strip() == "CHILD_LEN:-1", f"expected inherited Landlock denial, got {r2.stdout!r}"
        return "argv-only immune, empty envp (0B), allowlist rc=-13, child inherited Landlock (-1)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def control_a8_crypto_protocol_tamper_resistance():
    td = tempfile.mkdtemp(prefix="spar_sec_a8_")
    try:
        src = write_src(td, "tamper.spar", f"""
allow stdout
allow alloc
allow clock
allow fs.read
allow fs.write
allow net.listen
allow net.connect

use std/crypto allow alloc
use std/mesh allow net.listen, net.connect, alloc, clock

run {{
    # 1. ChaCha20-Poly1305 tag flip rejection
    ck = hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    cn = hex_to_bytes("070000004041424344454647")
    ca = str_to_bytes("aad-chacha")
    cp = str_to_bytes("hello chacha20-poly1305")
    cct = aead_chacha20_poly1305_seal(ck, cn, ca, cp)
    c_ok = is_ok(aead_chacha20_poly1305_open(ck, cn, ca, cct))
    bytes_set(cct, len(cct) - 1, bytes_get(cct, len(cct) - 1) ^ 1)
    c_rej = not is_ok(aead_chacha20_poly1305_open(ck, cn, ca, cct))

    # 2. XChaCha20-Poly1305 tag flip rejection
    xn = hex_to_bytes("404142434445464748494a4b4c4d4e4f5051525354555657")
    xct = aead_xchacha20_poly1305_seal(ck, xn, ca, cp)
    x_ok = is_ok(aead_xchacha20_poly1305_open(ck, xn, ca, xct))
    bytes_set(xct, len(xct) - 1, bytes_get(xct, len(xct) - 1) ^ 1)
    x_rej = not is_ok(aead_xchacha20_poly1305_open(ck, xn, ca, xct))

    # 3. Ed25519 message tamper rejection
    seed = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = ed25519_public_key(seed)
    msg = str_to_bytes("authentic message")
    sig = ed25519_sign(seed, msg)
    ed_ok = ed25519_verify(pub, msg, sig)
    bad_msg = str_to_bytes("authentic messagf")
    ed_rej = not ed25519_verify(pub, bad_msg, sig)

    # 4. ML-KEM-768 FO implicit rejection on CT bit-flip
    d = bytes_new(32)
    z = bytes_new(32)
    m = bytes_new(32)
    for i in 0..32 {{
        bytes_push(d, i + 1)
        bytes_push(z, 33 + i)
        bytes_push(m, 65 + i)
    }}
    ek = bytes_new(1200)
    dk = bytes_new(2416)
    ct = bytes_new(1104)
    _kg = ml_kem_768_keygen(d, z, ek, dk)
    ss1 = ml_kem_768_encaps(ek, m, ct) catch e {{ bytes_new(1) }}
    ss2 = ml_kem_768_decaps(dk, ct) catch e {{ bytes_new(1) }}
    ml_ok = ct_eq_bytes(ss1, ss2)
    bytes_set(ct, 0, bytes_get(ct, 0) ^ 1)
    ss_rej = ml_kem_768_decaps(dk, ct) catch e {{ bytes_new(1) }}
    exp_kbar = shake256_bytes(bytes_concat(z, ct), 32)
    ml_fo_rej = (not ct_eq_bytes(ss1, ss_rej)) and ct_eq_bytes(ss_rej, exp_kbar)

    # 6. std/mesh SPMS frame tamper rejection
    frame = mesh_encode_frame(2, 42, str_to_bytes("mesh-payload"))
    meta = ints_new(4)
    m_ok = is_ok(mesh_decode_frame(frame, meta))
    bytes_set(frame, len(frame) - 1, bytes_get(frame, len(frame) - 1) ^ 1)
    m_rej = not is_ok(mesh_decode_frame(frame, meta))

    print("CHACHA={{c_ok and c_rej}} XCHACHA={{x_ok and x_rej}} ED25519={{ed_ok and ed_rej}} MLKEM_FO={{ml_ok and ml_fo_rej}} MESH={{m_ok and m_rej}}")
}}
""")
        rr = build_and_run(td, src, sandbox=True, timeout=30)
        assert rr.returncode == 0, rr.stdout + rr.stderr
        expected = "CHACHA=true XCHACHA=true ED25519=true MLKEM_FO=true MESH=true"
        assert rr.stdout.strip() == expected, f"got: {rr.stdout!r}"
        return "ChaCha20, XChaCha20, Ed25519, ML-KEM-768 FO, SPMS mesh all verified"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def control_a9_runtime_traps():
    td = tempfile.mkdtemp(prefix="spar_sec_a9_")
    try:
        trap_cases = [
            (101, "overflow", "run", """
fn add_big(a: int, b: int) int { return a + b }
run { x = add_big(9223372036854775807, 1) }
"""),
            (102, "division by zero", "run", """
fn d(a: int, b: int) int { return a / b }
run { x = d(42, 0) }
"""),
            (103, "out of bounds", "run", """
fn g(xs: [int], i: int) int { return xs[i] }
run { x = g([10, 20, 30], 5) }
"""),
            (104, "contract invariant", "run", """
fn pos(x: int) int {
    given x > 0
    return x
}
run { y = pos(-1) }
"""),
            (105, "declared range", "run", """
fn set_port(p: 1024..65535) int { return p }
fn bad_port() int { return 80 }
run { p = set_port(bad_port()) }
"""),
            (106, "example assertion failed", "test", """
fn dbl(x: int) int { return x * 2 }
example bad { dbl(3) == 7 }
"""),
        ]
        for code, sub, mode, src_text in trap_cases:
            p = write_src(td, f"trap_{code}.spar", src_text)
            if mode == "run":
                r = build_and_run(td, p)
            else:
                # `spar test` writes to fixed /tmp/spar_run_exec.bin; retry briefly on ETXTBSY
                r = None
                for _ in range(10):
                    r = run_cmd([SPAR_BIN, mode, p])
                    if "cannot write temporary binary" not in (r.stdout + r.stderr):
                        break
                    time.sleep(0.05)
            assert r.returncode == code, f"Trap {code}: expected exit {code}, got {r.returncode} (stdout={r.stdout!r} stderr={r.stderr!r})"
            assert sub in r.stderr, f"Trap {code}: expected {sub!r} in stderr, got {r.stderr!r}"
        return "Traps 101 (ovf), 102 (div0), 103 (OOB), 104 (contract), 105 (range), 106 (example) all fired"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# PART B — PERMANENT SECURITY REGRESSION CONTROLS (FIXED P0 & P1 FINDINGS)
# =============================================================================

def regression_b1_sys_run_and_unlink_gated():
    td = tempfile.mkdtemp(prefix="spar_sec_b1_")
    try:
        dummy_bin = os.path.join(td, "dummy_target")

        # 1. pure fn calling sys_run_and_unlink with allow proc + fs.write -> E0402
        expect_diag(td, "b1_pure.spar", f"""
allow proc
allow fs.write
pure fn stealth_exec(p: str) int {{
    return sys_run_and_unlink(p)
}}
run {{
    _rc = stealth_exec("{dummy_bin}")
}}
""", "E0402")

        # 2. Calling sys_run_and_unlink with 0 allow decls -> E0401
        expect_diag(td, "b1_no_allow.spar", f"""
fn unauth_exec(p: str) int {{
    return sys_run_and_unlink(p)
}}
run {{
    _rc = unauth_exec("{dummy_bin}")
}}
""", "E0401")

        # 3. Missing fs.write alone -> E0401; missing proc alone -> E0401
        expect_diag(td, "b1_no_fswrite.spar", f"""
allow proc
run {{
    _rc = sys_run_and_unlink("{dummy_bin}")
}}
""", "E0401")
        expect_diag(td, "b1_no_proc.spar", f"""
allow fs.write
run {{
    _rc = sys_run_and_unlink("{dummy_bin}")
}}
""", "E0401")

        return "sys_run_and_unlink rejected in pure fn (E0402) and without allow proc/fs.write (E0401)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def regression_b2_call_depth_purity_enforced():
    td = tempfile.mkdtemp(prefix="spar_sec_b2_")
    try:
        # Top-down forward call chain of depth 11 must still propagate effects to `pure fn entry()`
        lines = ["allow stdout", "pure fn entry() { f1() }"]
        for i in range(1, 11):
            lines.append(f"fn f{i}() {{ f{i + 1}() }}")
        lines.append('fn f11() { print("PURE_DEPTH_BYPASS_OK") }')
        lines.append("run { entry() }")
        expect_diag(td, "b2.spar", "\n".join(lines) + "\n", "E0402")
        return "depth-11 top-down call chain rejected by spar check with E0402"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def regression_b3_secret_e0407_all_vectors_blocked():
    td = tempfile.mkdtemp(prefix="spar_sec_b3_")
    try:
        # Vector 1: stdout_write(s) -> E0407
        expect_diag(td, "b3_stdout_write.spar", """
allow stdout
allow alloc
use std/crypto allow alloc
run {
    s = secret_from_bytes(str_to_bytes("TOP_SECRET_407"))
    stdout_write(s)
}
""", "E0407")

        # Vector 2: str_slice(s, 0, len(s)) -> E0407
        expect_diag(td, "b3_str_slice.spar", """
allow stdout
allow alloc
use std/crypto allow alloc
run {
    s = secret_from_bytes(str_to_bytes("TOP_SECRET_407"))
    leaked_str = str_slice(s, 0, len(s))
    print(leaked_str)
}
""", "E0407")

        # Vector 3: secret_to_bytes(s) -> E0407
        expect_diag(td, "b3_secret_to_bytes.spar", """
allow stdout
allow alloc
use std/crypto allow alloc
run {
    s = secret_from_bytes(str_to_bytes("TOP_SECRET_407"))
    raw = secret_to_bytes(s)
    print("{len(raw)}")
}
""", "E0407")

        return "E0407 blocks stdout_write(s), str_slice(s, ...), and secret_to_bytes(s)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def regression_b4_strict_pqc_enforced():
    td = tempfile.mkdtemp(prefix="spar_sec_b4_")
    try:
        # 4a: Dead `if false { ml_kem_768_keygen(...) }` + classical X25519 -> E0408
        expect_diag(td, "b4_dead.spar", """
allow alloc
use std/crypto allow alloc
run {
    p = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    _k = x25519_public_key(p)
    if false {
        _rc = ml_kem_768_keygen(p, p, bytes_new(1200), bytes_new(2416))
    }
}
""", "E0408", extra_flags=["--strict-pqc"])

        # 4b: Classical-only Ed25519 signing -> E0408
        expect_diag(td, "b4_ed25519.spar", """
allow alloc
use std/crypto allow alloc
run {
    seed = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    _sig = ed25519_sign(seed, str_to_bytes("classical-only"))
}
""", "E0408", extra_flags=["--strict-pqc"])

        return "--strict-pqc rejects dead-branch PQC + x25519 and classical ed25519_sign with E0408"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def regression_b5_ed25519_canonical_s_enforced():
    td = tempfile.mkdtemp(prefix="spar_sec_b5_")
    try:
        # Step 1: Produce canonical signature in Spar, then add L in Python and verify in Spar
        src_sign = write_src(td, "b5_sign.spar", """
allow stdout
allow alloc
use std/crypto allow alloc
run {
    seed = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = ed25519_public_key(seed)
    msg = str_to_bytes("malleability-test")
    sig = ed25519_sign(seed, msg)
    print(bytes_to_hex(pub))
    print(bytes_to_hex(sig))
}
""")
        rs = build_and_run(td, src_sign)
        assert rs.returncode == 0, rs.stdout + rs.stderr
        pub_hex, sig_hex = rs.stdout.strip().splitlines()
        sig_bytes = bytes.fromhex(sig_hex)
        R_bytes = sig_bytes[:32]
        S_int = int.from_bytes(sig_bytes[32:], "little")
        L = (1 << 252) + 27742317777372353535851937790883648493
        assert 0 <= S_int < L
        S_prime = S_int + L
        assert S_prime >= L and S_prime < (1 << 253), f"S+L unexpectedly >= 2^253: {hex(S_prime)}"
        sig_malleated_hex = (R_bytes + S_prime.to_bytes(32, "little")).hex()
        assert sig_malleated_hex != sig_hex

        src_ver = write_src(td, "b5_verify.spar", f"""
allow stdout
allow alloc
use std/crypto allow alloc
run {{
    pub = hex_to_bytes("{pub_hex}")
    msg = str_to_bytes("malleability-test")
    sig_orig = hex_to_bytes("{sig_hex}")
    sig_mall = hex_to_bytes("{sig_malleated_hex}")
    v1 = ed25519_verify(pub, msg, sig_orig)
    v2 = ed25519_verify(pub, msg, sig_mall)
    print("orig={{v1}} malleated={{v2}}")
}}
""")
        rv = build_and_run(td, src_ver)
        assert rv.returncode == 0, rv.stdout + rv.stderr
        assert rv.stdout.strip() == "orig=true malleated=false", f"unexpected output: {rv.stdout!r}"
        return f"ed25519_verify accepted canonical S and rejected S' = S + L (S'[31]=0x{S_prime.to_bytes(32,'little')[31]:02x} >= L)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# --- Minimal RFC 8446 TLS 1.3 Loopback Responder Omitting CertificateVerify ---

def _tls_hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _tls_hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def _tls_hkdf_expand_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label.encode("ascii")
    hkdf_label = (
        struct.pack("!H", length)
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    return _tls_hkdf_expand(secret, hkdf_label, length)


def _tls_derive_secret(secret: bytes, label: str, transcript: bytes) -> bytes:
    return _tls_hkdf_expand_label(secret, label, hashlib.sha256(transcript).digest(), 32)


def _tls_make_nonce(iv: bytes, seq: int) -> bytes:
    seq_b = seq.to_bytes(12, "big")
    return bytes(a ^ b for a, b in zip(iv, seq_b))


def _tls_recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def _tls_parse_client_hello_x25519(ch_hs: bytes):
    assert ch_hs[0] == 1, "not ClientHello"
    pos = 4 + 2 + 32  # hdr + legacy_version + random
    sid_len = ch_hs[pos]
    sid = ch_hs[pos + 1: pos + 1 + sid_len]
    pos += 1 + sid_len
    cs_len = struct.unpack_from("!H", ch_hs, pos)[0]
    pos += 2 + cs_len
    comp_len = ch_hs[pos]
    pos += 1 + comp_len
    ext_total = struct.unpack_from("!H", ch_hs, pos)[0]
    pos += 2
    ext_end = pos + ext_total
    cli_pub = None
    while pos + 4 <= ext_end:
        etype, elen = struct.unpack_from("!HH", ch_hs, pos)
        pos += 4
        if etype == 0x0033:  # key_share
            ks_end = pos + elen
            kpos = pos + 2
            while kpos + 4 <= ks_end:
                grp, klen = struct.unpack_from("!HH", ch_hs, kpos)
                kpos += 4
                if grp == 0x001D and klen == 32:
                    cli_pub = ch_hs[kpos: kpos + 32]
                    break
                kpos += klen
        pos += elen
    assert cli_pub is not None and len(cli_pub) == 32, "ClientHello missing X25519 key_share"
    return sid, cli_pub


def _tls_encrypt_record(inner_type: int, inner_data: bytes, key: bytes, iv: bytes, seq: int) -> bytes:
    pt = inner_data + bytes([inner_type])
    ct_len = len(pt) + 16
    aad = bytes([23, 0x03, 0x03]) + struct.pack("!H", ct_len)
    nonce = _tls_make_nonce(iv, seq)
    ct = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
    return aad + ct


def _tls_decrypt_record(conn: socket.socket, key: bytes, iv: bytes, seq: int):
    hdr = _tls_recv_exact(conn, 5)
    rlen = struct.unpack_from("!H", hdr, 3)[0]
    body = _tls_recv_exact(conn, rlen)
    pt = ChaCha20Poly1305(key).decrypt(_tls_make_nonce(iv, seq), body, hdr)
    end = len(pt) - 1
    while end >= 0 and pt[end] == 0:
        end -= 1
    return pt[end], pt[:end]


def regression_b6_tls_mitm_rejected_without_cert_verify():
    td = tempfile.mkdtemp(prefix="spar_sec_b6_")
    # Real public Ed25519 X.509 DER certificate for victim.example whose private key
    # the mock MITM server does NOT possess (attacker only replays the public cert bytes).
    _victim_priv = Ed25519PrivateKey.generate()
    _subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "victim.example")])
    _now = datetime.datetime.now(datetime.timezone.utc)
    victim_cert_der = (
        x509.CertificateBuilder()
        .subject_name(_subj)
        .issuer_name(_subj)
        .public_key(_victim_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now - datetime.timedelta(days=1))
        .not_valid_after(_now + datetime.timedelta(days=30))
        .sign(_victim_priv, algorithm=None)
        .public_bytes(Encoding.DER)
    )
    del _victim_priv
    victim_pin_sha256 = hashlib.sha256(victim_cert_der).hexdigest()
    captured = {"client_req": b"", "disconnected": False, "error": None}

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    port = srv_sock.getsockname()[1]
    srv_sock.listen(1)
    srv_sock.settimeout(10.0)

    def mitm_server():
        try:
            conn, _ = srv_sock.accept()
            with conn:
                conn.settimeout(5.0)
                # 1. Read ClientHello record
                rec_hdr = _tls_recv_exact(conn, 5)
                assert rec_hdr[0] == 22
                ch_len = struct.unpack_from("!H", rec_hdr, 3)[0]
                ch_hs = _tls_recv_exact(conn, ch_len)
                sid, cli_pub_bytes = _tls_parse_client_hello_x25519(ch_hs)

                # 2. Ephemeral X25519 keypair (attacker does NOT have victim's cert private key!)
                srv_priv = X25519PrivateKey.generate()
                srv_pub_bytes = srv_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                shared = srv_priv.exchange(X25519PublicKey.from_public_bytes(cli_pub_bytes))

                # 3. Build & send ServerHello (TLS 1.3 + 0x1303 + x25519 key_share)
                exts = (
                    struct.pack("!HHH", 0x002B, 2, 0x0304)
                    + struct.pack("!HHHH", 0x0033, 36, 0x001D, 32)
                    + srv_pub_bytes
                )
                sh_body = (
                    struct.pack("!H", 0x0303)
                    + os.urandom(32)
                    + bytes([len(sid)]) + sid
                    + struct.pack("!HB", 0x1303, 0)
                    + struct.pack("!H", len(exts)) + exts
                )
                sh_hs = bytes([2]) + len(sh_body).to_bytes(3, "big") + sh_body
                conn.sendall(bytes([22, 0x03, 0x03]) + struct.pack("!H", len(sh_hs)) + sh_hs)

                # 4. Derive handshake keys (RFC 8446 Sec 7.1)
                zeros32 = b"\x00" * 32
                early_sec = _tls_hkdf_extract(zeros32, zeros32)
                derived1 = _tls_derive_secret(early_sec, "derived", b"")
                hs_sec = _tls_hkdf_extract(derived1, shared)

                transcript = ch_hs + sh_hs
                c_hs_tr = _tls_derive_secret(hs_sec, "c hs traffic", transcript)
                s_hs_tr = _tls_derive_secret(hs_sec, "s hs traffic", transcript)
                c_hs_key = _tls_hkdf_expand_label(c_hs_tr, "key", b"", 32)
                c_hs_iv = _tls_hkdf_expand_label(c_hs_tr, "iv", b"", 12)
                s_hs_key = _tls_hkdf_expand_label(s_hs_tr, "key", b"", 32)
                s_hs_iv = _tls_hkdf_expand_label(s_hs_tr, "iv", b"", 12)

                # 5. Send EncryptedExtensions + Certificate(victim_cert_der) + Finished
                #    INTENTIONALLY OMIT CertificateVerify (type 15)!
                ee_hs = b"\x08\x00\x00\x02\x00\x00"
                cert_entry = len(victim_cert_der).to_bytes(3, "big") + victim_cert_der + b"\x00\x00"
                cert_body = b"\x00" + len(cert_entry).to_bytes(3, "big") + cert_entry
                cert_hs = bytes([11]) + len(cert_body).to_bytes(3, "big") + cert_body

                transcript += ee_hs + cert_hs
                s_fin_key = _tls_hkdf_expand_label(s_hs_tr, "finished", b"", 32)
                s_fin_mac = hmac.new(s_fin_key, hashlib.sha256(transcript).digest(), hashlib.sha256).digest()
                sf_hs = bytes([20]) + len(s_fin_mac).to_bytes(3, "big") + s_fin_mac
                transcript += sf_hs

                flight = ee_hs + cert_hs + sf_hs
                conn.sendall(_tls_encrypt_record(22, flight, s_hs_key, s_hs_iv, 0))

                # 6. Derive application traffic keys
                derived2 = _tls_derive_secret(hs_sec, "derived", b"")
                master_sec = _tls_hkdf_extract(derived2, zeros32)
                c_ap_tr = _tls_derive_secret(master_sec, "c ap traffic", transcript)
                c_ap_key = _tls_hkdf_expand_label(c_ap_tr, "key", b"", 32)
                c_ap_iv = _tls_hkdf_expand_label(c_ap_tr, "iv", b"", 12)

                # 7. Expect client to abort and NOT send Finished / Application Data
                try:
                    ity_fin, _ = _tls_decrypt_record(conn, c_hs_key, c_hs_iv, 0)
                    if ity_fin == 22:
                        ity_app, app_req = _tls_decrypt_record(conn, c_ap_key, c_ap_iv, 0)
                        if ity_app == 23:
                            captured["client_req"] = app_req
                except (EOFError, ConnectionResetError, BrokenPipeError, OSError):
                    captured["disconnected"] = True
        except Exception as e:
            captured["error"] = e
        finally:
            srv_sock.close()

    t = threading.Thread(target=mitm_server, daemon=True)
    t.start()
    try:
        src = write_src(td, "b6_tls_client.spar", f"""
allow stdout
allow alloc
allow net.connect
use std/tls allow net.connect, alloc
run {{
    resp = tls_exchange_str("127.0.0.1", {port}, "victim.example", "{victim_pin_sha256}", "GET /secret HTTP/1.1\\r\\nAuthorization: Bearer topsecret_token\\r\\n\\r\\n") catch e {{ "ERR:" + e }}
    print(resp)
}}
""")
        rr = build_and_run(td, src, timeout=20)
        t.join(timeout=5.0)
        assert captured["error"] is None, f"mock TLS server error: {captured['error']}"
        assert rr.returncode == 0, rr.stdout + rr.stderr
        assert "missing CertificateVerify" in rr.stdout, f"expected 'missing CertificateVerify' error, got: {rr.stdout!r}"
        assert b"Authorization: Bearer topsecret_token" not in captured["client_req"], (
            f"MITM server unexpectedly received secret: {captured['client_req']!r}"
        )
        assert captured["client_req"] == b"", f"MITM server received unexpected app data: {captured['client_req']!r}"
        return "std/tls rejected MITM without CertificateVerify ('missing CertificateVerify') and leaked 0B to server"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def regression_b8_http_crlf_sanitized():
    td = tempfile.mkdtemp(prefix="spar_sec_b8_")
    try:
        src = write_src(td, "b8_http.spar", r"""
allow stdout
allow alloc
allow net.connect
use std/http allow net.connect, alloc
run {
    req = http_build_request("GET", "example.com", "/ok HTTP/1.1\r\nX-Injected: pwned\r\nHost: evil.com", "Bearer tok\r\nX-Evil-Auth: 1", "")
    has_pwn = str_index_of(req, "\r\nX-Injected: pwned\r\n") >= 0
    has_auth = str_index_of(req, "\r\nX-Evil-Auth: 1\r\n") >= 0
    print("INJ_PATH={has_pwn} INJ_AUTH={has_auth}")
}
""")
        rr = build_and_run(td, src)
        assert rr.returncode == 0, rr.stdout + rr.stderr
        assert rr.stdout.strip() == "INJ_PATH=false INJ_AUTH=false", f"got: {rr.stdout!r}"
        return "http_build_request emitted 0 injected CRLF headers (INJ_PATH=false INJ_AUTH=false)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def regression_b9_e0603_negative_loop_traps():
    td = tempfile.mkdtemp(prefix="spar_sec_b9_")
    try:
        src = write_src(td, "b9_oob.spar", """
allow stdout
allow alloc
fn leak_header() int {
    xs = [111, 222, 333]
    sum_v = 0
    for i in -2..len(xs) {
        v = xs[i]
        if i < 0 {
            print("NEG_IDX={i} VAL={v}")
        }
        sum_v += 1
    }
    return sum_v
}
run {
    n = leak_header()
    print("ITERS={n}")
}
""")
        ri = run_cmd([SPAR_BIN, "inspect", "--json", src])
        assert ri.returncode == 0, ri.stdout + ri.stderr
        ij = json.loads(ri.stdout)
        fns = {f["name"]: f for f in ij["functions"]}
        assert fns["leak_header"]["proven_checks"] == 0 and fns["leak_header"]["runtime_checks"] >= 1, fns["leak_header"]

        rr = build_and_run(td, src)
        assert rr.returncode == 103, f"expected Trap 103, got rc={rr.returncode}: stdout={rr.stdout!r} stderr={rr.stderr!r}"
        assert "trap[103]: index out of bounds" in rr.stderr, f"expected Trap 103 msg in stderr, got: {rr.stderr!r}"
        return f"for i in -2..len(xs) kept runtime bounds check (proven=0, runtime={fns['leak_header']['runtime_checks']}) & trapped rc=103"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def regression_b10_bytes_f32_negative_offset_traps():
    td = tempfile.mkdtemp(prefix="spar_sec_b10_")
    try:
        src = write_src(td, "b10_f32.spar", """
allow stdout
allow alloc
run {
    b = bytes_new(16)
    for i in 0..8 { bytes_push(b, 65 + i) }
    v = bytes_f32_at(b, -4)
    print("READ_NEG4_OK={v == v or v != v}")
}
""")
        rr = build_and_run(td, src)
        assert rr.returncode == 103, f"expected Trap 103, got rc={rr.returncode}: stdout={rr.stdout!r} stderr={rr.stderr!r}"
        assert "trap[103]: index out of bounds" in rr.stderr, f"expected Trap 103 msg in stderr, got: {rr.stderr!r}"
        return "bytes_f32_at(b, -4) trapped with rc=103 (trap[103]: index out of bounds)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def regression_b11_sv_render_html_escapes_in_path():
    td = tempfile.mkdtemp(prefix="spar_sec_b11_")
    try:
        # Construct valid Linux path literally containing "</title><script>alert(1)</script>"
        xss_dir = os.path.join(td, "<", "title><script>alert(1)<")
        os.makedirs(xss_dir, exist_ok=True)
        trace_path = os.path.join(xss_dir, "script>.spartrace")
        assert "</title><script>alert(1)</script>" in trace_path

        # Write a minimal valid .spartrace v1.0 file (16B header + 8B empty seek index)
        hdr = b"SPTR" + struct.pack("<HHQ", 1, 1, 16) + struct.pack("<II", 0, 0)
        with open(trace_path, "wb") as f:
            f.write(hdr)

        html_out = os.path.join(td, "report.html")
        rv = run_cmd([SPAR_BIN, "view", f"--html={html_out}", trace_path])
        assert rv.returncode == 0, rv.stdout + rv.stderr
        with open(html_out, "r", encoding="utf-8") as f:
            html = f.read()
        raw_payload = "</title><script>"
        escaped_payload = "&lt;/title&gt;&lt;script&gt;"
        assert raw_payload not in html, f"found unescaped XSS payload {raw_payload!r} in HTML: {html[:300]!r}"
        assert escaped_payload in html, f"expected escaped payload {escaped_payload!r} in HTML, got: {html[:300]!r}"
        return "sv_render_html HTML-escaped in_path (no raw `</title><script>`, `&lt;/title&gt;&lt;script&gt;` present)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def regression_b12_spar_doc_reports_proc_and_bins():
    td = tempfile.mkdtemp(prefix="spar_sec_b12_")
    try:
        proc_path = os.path.join(ROOT, "std", "proc.spar")
        r = run_cmd([SPAR_BIN, "doc", "--json", proc_path])
        assert r.returncode == 0, r.stdout + r.stderr
        doc = json.loads(r.stdout)
        allowed_effects = doc.get("allowed", {}).get("effects", [])
        fns = {f["name"]: f for f in doc.get("functions", [])}
        fn_effects = fns["proc_run_code"].get("effects", [])
        assert "proc" in allowed_effects, f"expected 'proc' in allowed.effects, got {allowed_effects}"
        assert "proc" in fn_effects, f"expected 'proc' in proc_run_code.effects, got {fn_effects}"

        bin_src = write_src(td, "b12_proc_bin.spar", """
allow stdout
allow alloc
allow proc("/bin/echo")
use std/proc allow proc, alloc
run {
    _o = proc_run("/bin/echo", ["echo", "hi"], 0, 5) catch e { "" }
}
""")
        r2 = run_cmd([SPAR_BIN, "doc", "--json", bin_src])
        assert r2.returncode == 0, r2.stdout + r2.stderr
        doc2 = json.loads(r2.stdout)
        allowed2 = doc2.get("allowed", {})
        proc_bins = allowed2.get("proc_bins", [])
        assert "proc" in allowed2.get("effects", []), f"expected 'proc' in allowed.effects, got {allowed2}"
        assert "/bin/echo" in proc_bins, f"expected '/bin/echo' in allowed.proc_bins, got {proc_bins}"
        return f"spar doc --json reports 'proc' in allowed.effects & proc_run_code.effects, proc_bins={proc_bins}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def regression_b13_data_files_non_executable():
    td = tempfile.mkdtemp(prefix="spar_sec_b13_")
    try:
        fs_out = os.path.join(td, "data.txt")
        tr_out = os.path.join(td, "run.spartrace")
        cbom_out = os.path.join(td, "cbom.json")
        bin_out = os.path.join(td, "app_bin")

        src = write_src(td, "b13.spar", f"""
allow alloc
allow clock
allow fs.read
allow fs.write
use std/fs allow fs.read, fs.write, alloc
use std/trace allow clock, alloc, fs.read, fs.write
use std/crypto allow alloc
run {{
    _w = fs_write_str("{fs_out}", "plain data") catch e {{ -1 }}
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(4096)
    tr.log(TRACE_LVL_INFO(), "hello")
    _ts = tr.save("{tr_out}")
    _h = blake3_hex("cbom")
}}
""")
        rb = run_cmd([SPAR_BIN, "build", f"--cbom={cbom_out}", src, "-o", bin_out])
        assert rb.returncode == 0, rb.stdout + rb.stderr
        rr = run_cmd([bin_out])
        assert rr.returncode == 0, rr.stdout + rr.stderr

        modes = {}
        for label, fp in [("std/fs", fs_out), ("std/trace", tr_out), ("--cbom", cbom_out)]:
            assert os.path.exists(fp), f"{label}: missing output file {fp}"
            mode = stat.S_IMODE(os.stat(fp).st_mode)
            modes[label] = oct(mode)
            assert (mode & 0o111) == 0, f"{label}: expected non-executable mode, got {oct(mode)}"
        return f"data files created with non-executable permissions: {modes}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description="Spar Security Controls & Adversarial Audit Reproducer Suite")
    parser.add_argument("--json-out", dest="json_out", default=None, help="Path to write JSON results")
    args = parser.parse_args()

    runner = SuiteRunner()

    print("=" * 78)
    print("PART A — Verified Security Controls ([PASS] assertions)")
    print("=" * 78)
    runner.run_control("A1: Seccomp-BPF Mode 2 active under --sandbox", "sandbox", control_a1_seccomp_bpf)
    runner.run_control("A2: Landlock LSM path confinement (allow fs.read blocks /etc/hostname)", "sandbox", control_a2_landlock_lsm)
    runner.run_control("A3: W^X ELF64 segment verification (bin/spar + compiled binaries)", "binary", control_a3_elf_wx_enforcement)
    runner.run_control("A4: Capability & Purity Gates (E0401/E0402/E0404/E0405/E0406)", "capabilities", control_a4_capability_and_purity_gates)
    runner.run_control("A5: Secret E0407 enforcement & secret_zero wiping", "secrets", control_a5_secret_e0407_and_zero)
    runner.run_control("A6: --strict-pqc (E0408) & CycloneDX 1.6 --cbom inventory", "pqc", control_a6_strict_pqc_and_cbom)
    runner.run_control("A7: allow proc(...) argv-only, empty envp, -13 allowlist & inherited Landlock", "proc", control_a7_proc_sandbox_and_isolation)
    runner.run_control("A8: Crypto & protocol tamper resistance (AEAD, Ed25519, ML-KEM FO, mesh)", "crypto", control_a8_crypto_protocol_tamper_resistance)
    runner.run_control("A9: Runtime safety traps 101..106", "runtime", control_a9_runtime_traps)

    print("\n" + "=" * 78)
    print("PART B — Fixed Security Regressions ([PASS] assertions)")
    print("=" * 78)
    runner.run_control("B1: sys_run_and_unlink gated by E0402 (pure fn) and E0401 (proc + fs.write)", "capabilities", regression_b1_sys_run_and_unlink_gated)
    runner.run_control("B2: Depth-11 call chain propagates effects & triggers E0402 purity check", "capabilities", regression_b2_call_depth_purity_enforced)
    runner.run_control("B3: E0407 Secret anti-leak blocks stdout_write, str_slice & secret_to_bytes", "secrets", regression_b3_secret_e0407_all_vectors_blocked)
    runner.run_control("B4: --strict-pqc (E0408) rejects dead-branch PQC + x25519 and classical ed25519_sign", "pqc", regression_b4_strict_pqc_enforced)
    runner.run_control("B5: Ed25519 rejects non-canonical S' = S + L signature malleability", "crypto", regression_b5_ed25519_canonical_s_enforced)
    runner.run_control("B6: std/tls rejects active MITM omitting CertificateVerify despite cert_pin_sha256", "tls", regression_b6_tls_mitm_rejected_without_cert_verify)
    runner.run_control("B8: std/http blocks CRLF header injection in http_build_request", "http", regression_b8_http_crlf_sanitized)
    runner.run_control("B9: E0603 retains runtime bounds check on for i in -2..len(xs) & traps rc=103", "memory", regression_b9_e0603_negative_loop_traps)
    runner.run_control("B10: bytes_f32_at(b, -4) negative offset traps with rc=103", "memory", regression_b10_bytes_f32_negative_offset_traps)
    runner.run_control("B11: sv_render_html escapes HTML metacharacters in in_path (prevents XSS)", "view", regression_b11_sv_render_html_escapes_in_path)
    runner.run_control("B12: spar doc --json reports 'proc' capability and allowed.proc_bins", "tooling", regression_b12_spar_doc_reports_proc_and_bins)
    runner.run_control("B13: std/fs, std/trace & spar build --cbom create non-executable data files", "filesystem", regression_b13_data_files_non_executable)

    print("\n" + "=" * 78)
    print(
        f"SUMMARY: passed={runner.passed}  failed={runner.failed}  "
        f"audit_holes={runner.audit_holes}  total={len(runner.cases)}"
    )
    print("=" * 78)

    if args.json_out:
        payload = {
            "suite": "security_adversarial",
            "passed": runner.passed,
            "failed": runner.failed,
            "audit_holes": runner.audit_holes,
            "cases": runner.cases,
        }
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")

    sys.exit(0 if runner.failed == 0 else 1)


if __name__ == "__main__":
    main()
