#!/usr/bin/env python3
"""Suite #47: SparLang v0.6.15 — Nested Record push (ISSUE-079), W1005 (ISSUE-080),
fs_write_nofollow (ISSUE-078), fs_read_range_nofollow, bytes_dot_i8 (NEON/SSE2),
std/infer_kernels.spar, and Perf Wave 10 bounds-elision & arr[idx]=v parity."""

import hashlib
import json
import math
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
HOST_ARCH = platform.machine().lower()
HOST_TARGET = "x86_64" if HOST_ARCH in ("x86_64", "amd64") else "aarch64"

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}: {detail}")


def build_and_run(td, name, src, extra_build=None, args=None, target=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as fp:
        fp.write(src)
    cmd = [SPAR, "build", sp, "-o", bp]
    if target:
        cmd.append(f"--target={target}")
    if extra_build:
        cmd.extend(extra_build)
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        return r.returncode, r.stdout, r.stderr, None
    rr = subprocess.run([bp] + (args or []), cwd=td, capture_output=True, text=True, timeout=30)
    return 0, rr.stdout, rr.stderr, rr.returncode


def build_only(td, name, src, target, extra_build=None):
    sp = os.path.join(td, f"{name}_{target}.spar")
    bp = os.path.join(td, f"{name}_{target}.out")
    with open(sp, "w", encoding="utf-8") as fp:
        fp.write(src)
    cmd = [SPAR, "build", sp, f"--target={target}", "-o", bp]
    if extra_build:
        cmd.extend(extra_build)
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout, r.stderr, bp


def main():
    td = tempfile.mkdtemp(prefix="spar_v0615_")
    try:
        print("=== Suite #47: SparLang v0.6.15 ===")

        # -----------------------------------------------------------------
        # 1. ISSUE-079: Multi-level nested record push(a.b.c.xs, v) writeback
        # -----------------------------------------------------------------
        src_079 = """
allow stdout
allow alloc

record Leaf {
    xs: [int]
    names: [str]
}
record Mid {
    leaf: Leaf
}
record Outer {
    mid: Mid
    fn add_many(n: int) {
        for i in 0..n {
            push(mid.leaf.xs, i * 3)
        }
    }
}

run {
    xs0: [int] = seq_new(2)
    ns0: [str] = seq_new(2)
    lf = Leaf(xs: xs0, names: ns0)
    md = Mid(leaf: lf)
    o = Outer(mid: md)
    for i in 0..40 {
        push(o.mid.leaf.xs, i)
        push(o.mid.leaf.names, "v" + int_to_str(i))
    }
    o.add_many(20)
    print(len(o.mid.leaf.xs))
    print(o.mid.leaf.xs[0])
    print(o.mid.leaf.xs[39])
    print(o.mid.leaf.xs[59])
    print(len(o.mid.leaf.names))
    print(o.mid.leaf.names[39])
}
"""
        brc, out, err, rrc = build_and_run(td, "issue079", src_079)
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        check(
            "ISSUE-079 3-level & implicit-self nested record push past cap",
            brc == 0 and rrc == 0 and lines == ["60", "0", "39", "57", "40", "v39"],
            f"brc={brc} rrc={rrc} lines={lines} err={err}",
        )
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            rc, bout, berr, bp = build_only(td, "issue079_x", src_079, tgt)
            check(f"ISSUE-079 5-target cross-build ({tgt})", rc == 0 and os.path.getsize(bp) > 0, bout + berr)

        # -----------------------------------------------------------------
        # 2. ISSUE-080: W1005 strict warning on bare push(param_seq, v)
        # -----------------------------------------------------------------
        src_080_warn = """
allow stdout
allow alloc

fn bad_push(xs: [int]) {
    push(xs, 1)
}

run {
    a = seq_new(4)
    bad_push(a)
    print(len(a))
}
"""
        sp_w = os.path.join(td, "w1005_warn.spar")
        with open(sp_w, "w", encoding="utf-8") as fp:
            fp.write(src_080_warn)
        rw = subprocess.run([SPAR, "check", "--strict", sp_w], cwd=ROOT, capture_output=True, text=True)
        check(
            "ISSUE-080 W1005 emitted under spar check --strict on void push(param_seq, v)",
            rw.returncode != 0 and "W1005" in (rw.stdout + rw.stderr),
            f"rc={rw.returncode} out={rw.stdout} err={rw.stderr}",
        )
        src_080_ok = """
allow stdout
allow alloc

record Box {
    xs: [int]
}

fn ok_ret(xs: [int]) [int] {
    push(xs, 7)
    return xs
}

fn ok_rec(b: Box) {
    push(b.xs, 9)
}

run {
    a = ok_ret(seq_new(2))
    b = Box(xs: seq_new(2))
    ok_rec(b)
    print(len(a) + len(b.xs))
}
"""
        sp_ok = os.path.join(td, "w1005_ok.spar")
        with open(sp_ok, "w", encoding="utf-8") as fp:
            fp.write(src_080_ok)
        rok = subprocess.run([SPAR, "check", "--strict", sp_ok], cwd=ROOT, capture_output=True, text=True)
        check(
            "ISSUE-080 0 W1005 on returning [T] or record-wrapped push(b.xs, v)",
            rok.returncode == 0 and "W1005" not in (rok.stdout + rok.stderr),
            f"rc={rok.returncode} out={rok.stdout} err={rok.stderr}",
        )

        # -----------------------------------------------------------------
        # 3. ISSUE-078: fs_write_nofollow & std/fs::fs_write_nofollow_checked
        # -----------------------------------------------------------------
        reg_f = os.path.join(td, "wnf_reg.txt")
        sym_f = os.path.join(td, "wnf_sym.txt")
        sub_d = os.path.join(td, "wnf_dir")
        fifo_f = os.path.join(td, "wnf_fifo")
        os.makedirs(sub_d, exist_ok=True)
        with open(reg_f, "wb") as fp:
            fp.write(b"ORIGINAL_LONG_CONTENT_1234567890")
        os.symlink(reg_f, sym_f)
        os.mkfifo(fifo_f)

        src_wnf = f"""
allow stdout
allow fs.read
allow fs.write
allow alloc

use std/fs allow fs.read, fs.write, alloc

run {{
    # 1. Symlink rejected (-2) and target untouched!
    b1 = bytes_new(16)
    bytes_push_str(b1, "PWNED")
    r_sym = fs_write_nofollow("{sym_f}", b1)
    print(r_sym)
    # 2. Directory rejected (-3)
    r_dir = fs_write_nofollow("{sub_d}", b1)
    print(r_dir)
    # 3. FIFO rejected (-3) without blocking!
    r_fifo = fs_write_nofollow("{fifo_f}", b1)
    print(r_fifo)
    # 4. Overwrite & truncate shorter regular file cleanly
    b2 = bytes_new(16)
    bytes_push_str(b2, "SHORT")
    r_reg = fs_write_nofollow("{reg_f}", b2)
    print(r_reg)
    # 5. Create new file + empty 0-byte write + checked wrapper
    b3 = bytes_new(4)
    r_emp = fs_write_nofollow("{os.path.join(td, 'wnf_new.bin')}", b3)
    print(r_emp)
    c1 = fs_write_nofollow_checked("{sym_f}", b1) catch e {{
        print(e)
        -99
    }}
    print(c1)
    c2 = fs_write_nofollow_checked("{os.path.join(td, 'wnf_chk.bin')}", b2) catch e {{
        print(e)
        -99
    }}
    print(c2)
}}
"""
        brc, out, err, rrc = build_and_run(td, "wnf_test", src_wnf, extra_build=["--sandbox"])
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        with open(reg_f, "rb") as fp:
            reg_after = fp.read()
        check(
            "ISSUE-078 fs_write_nofollow --sandbox (symlink=-2, dir=-3, fifo=-3, trunc=5, empty=0, checked)",
            brc == 0
            and rrc == 0
            and len(lines) == 8
            and lines[0:5] == ["-2", "-3", "-3", "5", "0"]
            and "symlink" in lines[5]
            and lines[6] == "-99"
            and lines[7] == "5"
            and reg_after == b"SHORT",
            f"brc={brc} rrc={rrc} lines={lines} reg_after={reg_after!r} err={err}",
        )
        # Capability gate: fs_write_nofollow without allow fs.write MUST fail E0401/E0402
        src_wnf_deny = """
allow alloc
run {
    b = bytes_new(4)
    _ = fs_write_nofollow("/tmp/x", b)
}
"""
        rc_d, dout, derr, _ = build_only(td, "wnf_deny", src_wnf_deny, HOST_TARGET)
        check(
            "ISSUE-078 fs_write_nofollow fails closed without allow fs.write",
            rc_d != 0 and ("E0401" in (dout + derr) or "E0402" in (dout + derr)),
            f"rc={rc_d} out={dout} err={derr}",
        )

        # -----------------------------------------------------------------
        # 4. fs_read_range_nofollow & std/fs::fs_read_range_nofollow_checked
        # -----------------------------------------------------------------
        big_f = os.path.join(td, "range_2mb.bin")
        payload = bytes((i * 131 + 17) & 0xFF for i in range(2 * 1024 * 1024))
        with open(big_f, "wb") as fp:
            fp.write(payload)
        big_sym = os.path.join(td, "range_sym.bin")
        os.symlink(big_f, big_sym)

        off_mid = 1048576 + 123
        want_mid = 4096
        expected_mid = payload[off_mid : off_mid + want_mid]
        exp_mid_crc = zlib.crc32(expected_mid) & 0xFFFFFFFF
        exp_tail = payload[len(payload) - 100 :]
        exp_tail_crc = zlib.crc32(exp_tail) & 0xFFFFFFFF

        src_rr = f"""
allow stdout
allow fs.read
allow fs.write
allow alloc

use std/fs allow fs.read, fs.write, alloc

run {{
    # Middle slice of 2 MiB file (MUST succeed even though file_size > max_bytes!)
    b1 = fs_read_range_nofollow("{big_f}", {off_mid}, {want_mid})
    print(len(b1))
    print(bytes_crc32_update(0, b1, 0, len(b1)))
    # Near EOF partial read
    b2 = fs_read_range_nofollow("{big_f}", {len(payload) - 100}, 4096)
    print(len(b2))
    print(bytes_crc32_update(0, b2, 0, len(b2)))
    # Offset >= file_size -> empty (0), max_bytes == 0 -> empty (0)
    b3 = fs_read_range_nofollow("{big_f}", {len(payload) + 50}, 1024)
    print(len(b3))
    b4 = fs_read_range_nofollow("{big_f}", 0, 0)
    print(len(b4))
    # Invalid negative offset/max -> -1, symlink -> -2, dir -> -3
    print(len(fs_read_range_nofollow("{big_f}", -1, 16)))
    print(len(fs_read_range_nofollow("{big_f}", 0, -5)))
    print(len(fs_read_range_nofollow("{big_sym}", 0, 16)))
    print(len(fs_read_range_nofollow("{sub_d}", 0, 16)))
    # Checked wrapper
    c = fs_read_range_nofollow_checked("{big_f}", {off_mid}, 64) catch e {{
        bytes_new(0)
    }}
    print(len(c))
}}
"""
        brc, out, err, rrc = build_and_run(td, "rr_test", src_rr, extra_build=["--sandbox"])
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        check(
            "fs_read_range_nofollow --sandbox (2MiB middle slice, EOF tail, past-EOF, 0, -1/-2/-3, checked)",
            brc == 0
            and rrc == 0
            and lines
            == [
                str(want_mid),
                str(exp_mid_crc),
                "100",
                str(exp_tail_crc),
                "0",
                "0",
                "-1",
                "-1",
                "-2",
                "-3",
                "64",
            ],
            f"brc={brc} rrc={rrc} lines={lines} err={err}",
        )

        # 5-target cross-build + PE32+ / Mach-O binary checks for both new FS primitives
        src_fs_x = """
allow fs.read
allow fs.write
allow alloc
run {
    b = bytes_new(16)
    bytes_push_str(b, "hello")
    _ = fs_write_nofollow("a.bin", b)
    _ = fs_read_range_nofollow("a.bin", 0, 16)
}
"""
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            rc, bout, berr, bp = build_only(td, "fs_both", src_fs_x, tgt, extra_build=["--sandbox"])
            check(f"fs_write_nofollow + fs_read_range_nofollow --sandbox cross-build ({tgt})", rc == 0 and os.path.getsize(bp) > 0, bout + berr)
            if rc == 0 and tgt == "macos-arm64":
                raw_m = open(bp, "rb").read()
                check("Mach-O imports _ftruncate & _pread", b"_ftruncate" in raw_m and b"_pread" in raw_m)
            if rc == 0 and tgt in ("windows-x86_64", "windows-arm64"):
                raw_pe = open(bp, "rb").read()
                check(
                    f"PE32+ ({tgt}) imports CreateFileW, SetFilePointerEx, SetEndOfFile, GetFileInformationByHandle",
                    all(s in raw_pe for s in (b"CreateFileW", b"SetFilePointerEx", b"SetEndOfFile", b"GetFileInformationByHandle")),
                )

        # -----------------------------------------------------------------
        # 5. bytes_dot_i8: NEON/SSE2 bit-exact + -128*-128 overflow + Trap 103
        # -----------------------------------------------------------------
        lengths = [0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 63, 64, 127, 1024, 65536]
        expected_dots = []
        for n in lengths:
            acc = 0
            for i in range(n):
                va = ((i * 73 + 19) & 0xFF) - 128
                vb = ((i * 41 + 97) & 0xFF) - 128
                acc += va * vb
            expected_dots.append(acc)
        # Adversarial all (-128 * -128 = +16384) over 300,000 bytes (crosses 16,384*16 = 262,144 chunk boundary!)
        adv_n = 300000
        adv_expected = adv_n * 16384

        src_dot = f"""
allow stdout
allow alloc

pure fn make_dot(a: bytes, b: bytes, n: int) int {{
    return bytes_dot_i8(a, 0, b, 0, n)
}}

run {{
    # 1. Multi-length exact parity (0..65536)
    a = bytes_new(65600)
    b = bytes_new(65600)
    for i in 0..65536 {{
        bytes_push(a, ((((i * 73) + 19) & 0xFF) - 128) & 0xFF)
        bytes_push(b, ((((i * 41) + 97) & 0xFF) - 128) & 0xFF)
    }}
    lens = [{", ".join(str(x) for x in lengths)}]
    for k in 0..len(lens) {{
        print(make_dot(a, b, lens[k]))
    }}
    # 2. Non-zero offsets (a_off=5, b_off=9, n=37)
    s_ref = 0
    for i in 0..37 {{
        xa = bytes_get(a, 5 + i)
        if xa >= 128 {{ xa -= 256 }}
        xb = bytes_get(b, 9 + i)
        if xb >= 128 {{ xb -= 256 }}
        s_ref += xa * xb
    }}
    d_off = bytes_dot_i8(a, 5, b, 9, 37)
    print(d_off - s_ref)
    # 3. n <= 0 returns 0
    print(bytes_dot_i8(a, 0, b, 0, -7))
    # 4. Adversarial -128 * -128 over {adv_n} bytes (no i16/i32 overflow!)
    ma = bytes_new({adv_n})
    mb = bytes_new({adv_n})
    for i in 0..{adv_n} {{
        bytes_push(ma, 0x80)
        bytes_push(mb, 0x80)
    }}
    print(bytes_dot_i8(ma, 0, mb, 0, {adv_n}))
    # 5. Works inside parallel {{}} with 0 allow pure kernel
    parallel {{
        p1 = make_dot(a, b, 1024)
        p2 = make_dot(a, b, 65536)
    }}
    print(p1)
    print(p2)
}}
"""
        brc, out, err, rrc = build_and_run(td, "dot_i8", src_dot, extra_build=["--sandbox"])
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        exp_lines = [str(x) for x in expected_dots] + ["0", "0", str(adv_expected), str(expected_dots[-2]), str(expected_dots[-1])]
        check(
            "bytes_dot_i8 NEON/SSE2 exact across 0..65536, non-zero offsets, -128*-128 x 300k & parallel --sandbox",
            brc == 0 and rrc == 0 and lines == exp_lines,
            f"brc={brc} rrc={rrc} got={lines} exp={exp_lines} err={err}",
        )

        # Trap 103 OOB / negative offset / INT64_MAX overflow checks
        for tname, call_expr in [
            ("oob_end", "bytes_dot_i8(a, 10, b, 0, 10)"),
            ("neg_aoff", "bytes_dot_i8(a, -1, b, 0, 4)"),
            ("neg_boff", "bytes_dot_i8(a, 0, b, -2, 4)"),
            ("int64_max_ovf", "bytes_dot_i8(a, 9223372036854775800, b, 0, 16)"),
        ]:
            src_tr = f"""
allow alloc
run {{
    a = bytes_zeroed(16)
    b = bytes_zeroed(16)
    _ = {call_expr}
}}
"""
            brc, bout, err, rrc = build_and_run(td, f"dot_trap_{tname}", src_tr)
            check(f"bytes_dot_i8 trap 103 on {tname}", brc == 0 and rrc == 103, f"brc={brc} rrc={rrc} bout={bout} err={err}")

        # 5-target cross-build
        src_dot_x = """
allow alloc
run {
    a = bytes_zeroed(64)
    b = bytes_zeroed(64)
    _ = bytes_dot_i8(a, 0, b, 0, 64)
}
"""
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            rc, bout, berr, bp = build_only(td, "dot_x", src_dot_x, tgt)
            check(f"bytes_dot_i8 5-target cross-build ({tgt})", rc == 0 and os.path.getsize(bp) > 0, bout + berr)

        # 5b. Wave 19A: ARMv8.2 SDOT multi-chunk (> 512 KiB = 8192*64B) signed overflow stress + n=0..135 sweep + --shared
        sdot_big = 1100037  # > 2 x 524,288 B chunks + 32B + 16B + scalar tail
        src_sdot_stress = f"""
allow stdout
allow alloc

pure fn ref_dot(a: bytes, a_off: int, b: bytes, b_off: int, n: int) int {{
    acc = 0
    for i in 0..n {{
        xa = bytes_get(a, a_off + i)
        if xa >= 128 {{ xa -= 256 }}
        xb = bytes_get(b, b_off + i)
        if xb >= 128 {{ xb -= 256 }}
        acc += xa * xb
    }}
    return acc
}}

run {{
    # Exhaustive lengths 0..135 across non-zero offsets (covers n=0..15, 16, 32 direct, 33..63, 64, 65..135)
    a = bytes_new(200)
    b = bytes_new(200)
    for i in 0..200 {{
        bytes_push(a, ((i * 53 + 17) & 0xFF))
        bytes_push(b, ((i * 97 + 203) & 0xFF))
    }}
    bad = 0
    for n in 0..136 {{
        if bytes_dot_i8(a, 0, b, 0, n) != ref_dot(a, 0, b, 0, n) {{ bad += 1 }}
        if bytes_dot_i8(a, 7, b, 13, n) != ref_dot(a, 7, b, 13, n) {{ bad += 1 }}
    }}
    print(bad)
    # Multi-chunk > 1 MiB (-128 * -128 = +16384 -> 18,023,006,208 > INT32_MAX, tests 512 KiB SDOT chunk flush!)
    ma = bytes_new({sdot_big})
    mb = bytes_new({sdot_big})
    mc = bytes_new({sdot_big})
    for i in 0..{sdot_big} {{
        bytes_push(ma, 0x80)
        bytes_push(mb, 0x80)
        bytes_push(mc, 0x7F)
    }}
    print(bytes_dot_i8(ma, 0, mb, 0, 524288))
    print(bytes_dot_i8(ma, 0, mb, 0, {sdot_big}))
    print(bytes_dot_i8(ma, 0, mc, 0, {sdot_big}))
    # Exact n == 32 worst-case positive & negative
    print(bytes_dot_i8(ma, 0, mb, 0, 32))
    print(bytes_dot_i8(ma, 0, mc, 0, 32))
}}
"""
        brc, out, err, rrc = build_and_run(td, "sdot_stress", src_sdot_stress, extra_build=["--sandbox"])
        slines = [l.strip() for l in out.splitlines() if l.strip()]
        sexp = [
            "0",
            str(524288 * 16384),
            str(sdot_big * 16384),
            str(sdot_big * (-128 * 127)),
            str(32 * 16384),
            str(32 * (-128 * 127)),
        ]
        check(
            "Wave 19A SDOT stress: n=0..135 sweep + 512KiB/1.1MiB multi-chunk -128*-128 & -128*127 + n=32 direct (--sandbox)",
            brc == 0 and rrc == 0 and slines == sexp,
            f"brc={brc} rrc={rrc} got={slines} exp={sexp} err={err}",
        )
        # Verify Linux --shared (.so) builds & runs cleanly via ctypes without x28 auxv dereference
        src_so = """
allow alloc
@export fn dot_so(n: int) int {
    a = bytes_new(n)
    b = bytes_new(n)
    for i in 0..n {
        bytes_push(a, 0x80)
        bytes_push(b, 0x80)
    }
    return bytes_dot_i8(a, 0, b, 0, n)
}
"""
        so_sp = os.path.join(td, "dot_so.spar")
        so_out = os.path.join(td, "libdot_so.so")
        with open(so_sp, "w") as f:
            f.write(src_so)
        rso = subprocess.run([SPAR, "build", "--shared", so_sp, "-o", so_out], capture_output=True, text=True)
        so_val = -1
        if rso.returncode == 0 and os.path.exists(so_out):
            import ctypes
            lib = ctypes.CDLL(so_out)
            lib.dot_so.argtypes = [ctypes.c_int64]
            lib.dot_so.restype = ctypes.c_int64
            so_val = lib.dot_so(128)
        check("Wave 19A bytes_dot_i8 --shared (.so) builds & live-runs via ctypes (0 x28 crash)", rso.returncode == 0 and so_val == 128 * 16384, f"rc={rso.returncode} val={so_val} {rso.stdout}{rso.stderr}")

        # Red-Team C1 regression: 0-alloc (allow stdout only, no loop) pure str bytes_dot_i8 MUST emit .bss PT_LOAD (no SIGSEGV)
        src_noalloc_dot = """
allow stdout
run {
    a = "0123456789abcdef0123456789abcdef"
    b = "0123456789abcdef0123456789abcdef"
    print(bytes_dot_i8(a, 0, b, 0, 32))
}
"""
        exp_noalloc = str(sum(c * c for c in b"0123456789abcdef0123456789abcdef"))
        for mode_lbl, extra_f in [("normal", []), ("sandbox", ["--sandbox"])]:
            brc_n, out_n, err_n, rrc_n = build_and_run(td, f"dot_noalloc_{mode_lbl}", src_noalloc_dot, extra_build=extra_f)
            check(
                f"Wave 19A Red-Team C1: 0-alloc pure str bytes_dot_i8 ({mode_lbl}) maps .bss cleanly (0 SIGSEGV)",
                brc_n == 0 and rrc_n == 0 and out_n.strip() == exp_noalloc,
                f"brc={brc_n} rrc={rrc_n} out={out_n!r} exp={exp_noalloc!r} err={err_n}",
            )

        # -----------------------------------------------------------------
        # 6. std/infer_kernels.spar numerical parity vs Python reference
        # -----------------------------------------------------------------
        def f32_to_f16_bits(val):
            return struct.unpack("<H", struct.pack("<e", val))[0]

        w_q8 = bytearray()
        x_f = [((i % 7) - 3) * 0.25 for i in range(32)]
        q8_rows = [
            (0.5, [((i * 5 + 1) % 21) - 10 for i in range(32)]),
            (0.25, [((i * 3 + 7) % 19) - 9 for i in range(32)]),
        ]
        for sc, qs in q8_rows:
            w_q8.extend(struct.pack("<H", f32_to_f16_bits(sc)))
            for q in qs:
                w_q8.append(q & 0xFF)
        amax = max(abs(v) for v in x_f)
        x_sc = amax / 127.0
        x_q = [max(-127, min(127, int(round(v * (127.0 / amax))))) for v in x_f]
        exp_q8 = [sc * x_sc * sum(q * xq for q, xq in zip(qs, x_q)) for sc, qs in q8_rows]

        # Q4_K single block (1 row x 256 cols)
        w_q4k = bytearray(144)
        struct.pack_into("<HH", w_q4k, 0, f32_to_f16_bits(0.5), f32_to_f16_bits(0.25))
        sc_arr = [1, 2, 3, 4, 5, 6, 7, 8]
        mn_arr = [0, 1, 2, 1, 0, 2, 1, 3]
        for j in range(4):
            w_q4k[4 + j] = (sc_arr[j] & 63) | ((sc_arr[j + 4] >> 4) << 6)
            w_q4k[8 + j] = (mn_arr[j] & 63) | ((mn_arr[j + 4] >> 4) << 6)
            w_q4k[12 + j] = (sc_arr[j + 4] & 15) | ((mn_arr[j + 4] & 15) << 4)
        for g in range(4):
            for l in range(32):
                qlo = (l + g) & 15
                qhi = (l + g + 3) & 15
                w_q4k[16 + g * 32 + l] = qlo | (qhi << 4)
        x256 = [((i % 11) - 5) * 0.1 for i in range(256)]
        exp_q4k = 0.0
        for g in range(4):
            s0 = 0.5 * sc_arr[2 * g]
            m0 = 0.25 * mn_arr[2 * g]
            s1 = 0.5 * sc_arr[2 * g + 1]
            m1 = 0.25 * mn_arr[2 * g + 1]
            for l in range(32):
                qb = w_q4k[16 + g * 32 + l]
                exp_q4k += (s0 * (qb & 15) - m0) * x256[g * 64 + l]
                exp_q4k += (s1 * ((qb >> 4) & 15) - m1) * x256[g * 64 + 32 + l]

        mh = bytes([0x11] * 32)
        lh = bytes([0x22] * 32)
        prompt = b"hello"
        rcpt_in = b"SPAR-INFER-V1\x00" + mh + lh + struct.pack("<Q", len(prompt)) + prompt + struct.pack("<QQQ", 2, 42, 99)
        exp_rcpt_hex = hashlib.sha256(rcpt_in).hexdigest()

        q8_path = os.path.join(td, "w_q8.bin")
        q4k_path = os.path.join(td, "w_q4k.bin")
        open(q8_path, "wb").write(w_q8)
        open(q4k_path, "wb").write(w_q4k)

        src_inf = f"""
allow stdout
allow fs.read
allow alloc

use std/math
use std/crypto allow alloc
use std/infer_kernels allow alloc

run {{
    # 1. f16 special values: 1.5 (0x3E00), -2.0 (0xC000), NaN (0x7E00)
    print(infer_f16_to_f64(0x3E00))
    print(infer_f16_to_f64(0xC000))
    print(math_is_nan(infer_f16_to_f64(0x7E00)))
    # 2. Q8_0 matvec
    wq8 = fs_read("{q8_path}")
    xf = infer_zeros_f64(32)
    for i in 0..32 {{ xf[i] = (((i % 7) - 3) as float) * 0.25 }}
    yq8 = infer_matvec_q8_0(wq8, xf, 2, 32) catch e {{ infer_zeros_f64(0) }}
    print(yq8[0])
    print(yq8[1])
    # 3. Q4_K matvec
    wq4 = fs_read("{q4k_path}")
    x256 = infer_zeros_f64(256)
    for i in 0..256 {{ x256[i] = (((i % 11) - 5) as float) * 0.1 }}
    yq4 = infer_matvec_q4_k(wq4, x256, 1, 256) catch e {{ infer_zeros_f64(0) }}
    print(yq4[0])
    # 4. RMSNorm, SwiGLU, RoPE, Softmax, Argmax, Top-K
    rn_x = [3.0, 4.0]
    rn_w = [1.0, 2.0]
    rn_o = infer_zeros_f64(2)
    _ = infer_rmsnorm_into(rn_x, rn_w, 2, 0.000001, rn_o)
    print(rn_o[0])
    print(rn_o[1])
    sw_o = infer_zeros_f64(2)
    _ = infer_swiglu_into([0.0, 2.0], [3.0, 5.0], 2, sw_o)
    print(sw_o[0])
    print(sw_o[1])
    rp = [1.0, 0.0, 0.0, 1.0]
    _ = infer_rope_apply_into(rp, 0, 4, 1, 10000.0)
    print(rp[0])
    print(rp[1])
    sm_o = infer_zeros_f64(3)
    _ = infer_softmax_into([1.0, 2.0, 3.0], 3, sm_o)
    print(sm_o[0] + sm_o[1] + sm_o[2])
    print(infer_argmax([0.1, 2.5, 2.5, -1.0], 4))
    si = ints_new(3)
    sp = infer_zeros_f64(3)
    tk = infer_sample_top_k([0.1, 5.0, 4.9, -2.0], 4, 2, 0.7, 12345, si, sp)
    tk2 = infer_sample_top_k([0.1, 5.0, 4.9, -2.0], 4, 2, 0.7, 12345, si, sp)
    print(tk == tk2)
    # 5. NaN fail-closed check
    print(infer_argmax([1.0, math_nan()], 2))
    # 6. Receipt SHA-256 commitment
    mh = bytes_new(32)
    lh = bytes_new(32)
    for _ in 0..32 {{
        bytes_push(mh, 0x11)
        bytes_push(lh, 0x22)
    }}
    pb = bytes_new(8)
    bytes_push_str(pb, "hello")
    rcpt = infer_commit_receipt(mh, lh, pb, [42, 99]) catch e {{ bytes_new(0) }}
    print(bytes_to_hex(rcpt))
}}
"""
        brc, out, err, rrc = build_and_run(td, "infer_k", src_inf, extra_build=["--sandbox"])
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        ok_inf = brc == 0 and rrc == 0 and len(lines) == 17
        if ok_inf:
            ok_inf = (
                abs(float(lines[0]) - 1.5) < 1e-4
                and abs(float(lines[1]) - (-2.0)) < 1e-4
                and lines[2] == "true"
                and abs(float(lines[3]) - exp_q8[0]) < 1e-3
                and abs(float(lines[4]) - exp_q8[1]) < 1e-3
                and abs(float(lines[5]) - exp_q4k) < 1e-3
                and abs(float(lines[6]) - (3.0 / math.sqrt(12.5 + 1e-6))) < 1e-3
                and abs(float(lines[7]) - (8.0 / math.sqrt(12.5 + 1e-6))) < 1e-3
                and abs(float(lines[8]) - 0.0) < 1e-4
                and abs(float(lines[9]) - ((2.0 / (1.0 + math.exp(-2.0))) * 5.0)) < 1e-3
                and abs(float(lines[10]) - math.cos(1.0)) < 1e-3
                and abs(float(lines[11]) - math.sin(1.0)) < 1e-3
                and abs(float(lines[12]) - 1.0) < 1e-4
                and lines[13] == "1"
                and lines[14] == "true"
                and lines[15] == "-1"
                and lines[16] == exp_rcpt_hex
            )
        check(
            "std/infer_kernels.spar full numerical parity & SHA-256 receipt under --sandbox",
            ok_inf,
            f"brc={brc} rrc={rrc} lines={lines} exp_q8={exp_q8} exp_q4k={exp_q4k} err={err}",
        )

        # -----------------------------------------------------------------
        # 7. Perf Wave 10: clamped for i in lo..hi bounds elision + arr[idx]=v
        # -----------------------------------------------------------------
        src_p10 = """
allow stdout
allow alloc

fn sum_clamped(b: bytes, lo: int, hi_in: int) int {
    lo2 = lo
    if lo2 < 0 { lo2 = 0 }
    hi = hi_in
    if hi > len(b) { hi = len(b) }
    acc = 0
    for i in lo2..hi {
        acc += bytes_get(b, i)
    }
    return acc
}

fn fill_arr(a: [int], out: bytes, n: int) int {
    if n > len(a) { return 0 }
    if n > len(out) { return 0 }
    hi = n
    for i in 0..hi {
        a[i] = i * 2
        out[i] = i & 0xFF
    }
    a[0] = 77
    return a[0] + a[n - 1] + bytes_get(out, n - 1)
}

run {
    b = bytes_zeroed(32)
    for i in 0..32 { b[i] = i + 1 }
    print(sum_clamped(b, 2, 10))
    a = ints_new(16)
    o = bytes_zeroed(16)
    print(fill_arr(a, o, 16))
}
"""
        brc, out, err, rrc = build_and_run(td, "perf10", src_p10)
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        check(
            "Perf Wave 10 clamped lo..hi + hi=n copy-prop + arr[idx]=v runtime correctness",
            brc == 0 and rrc == 0 and lines == ["52", "122"],
            f"brc={brc} rrc={rrc} lines={lines} err={err}",
        )
        sp_p10 = os.path.join(td, "perf10.spar")
        ri = subprocess.run([SPAR, "inspect", "--json", sp_p10], cwd=ROOT, capture_output=True, text=True)
        j_ok = False
        rt_chk = -1
        pr_chk = -1
        if ri.returncode == 0:
            try:
                jd = json.loads(ri.stdout)
                rt_chk = int(jd.get("runtime_bounds_checks", jd.get("runtime_checks", -1)))
                pr_chk = int(jd.get("proven_bounds_checks", jd.get("proven_checks", -1)))
                j_ok = pr_chk >= 4
            except Exception:
                pass
        check(
            "Perf Wave 10 spar inspect --json proves bounds checks in clamped lo..hi & hi=n loops",
            j_ok,
            f"rc={ri.returncode} proven={pr_chk} runtime={rt_chk} out={ri.stdout[:300]}",
        )

        # -----------------------------------------------------------------
        # 8. Red-Team Regressions (HIGH #1-#3, MEDIUM #4-#6, LOW #7 + LoRA)
        # -----------------------------------------------------------------
        # 8a. Arena-escape promotion on nested push(o.mid.leaf.xs, arena_str)
        #     where `mid` lives outside arena and `o` is an arena-local wrapper.
        src_arena_esc = """
allow stdout
allow alloc

record Leaf { xs: [str] }
record Mid { leaf: Leaf }
record Outer { mid: Mid }

run {
    mid = Mid(leaf: Leaf(xs: []))
    arena {
        o = Outer(mid: mid)
        s = str_concat("promoted_", "payload_079")
        push(o.mid.leaf.xs, s)
    }
    arena {
        # Overwrite arena slab memory aggressively to expose any dangling ptr
        junk = bytes_zeroed(4096)
        for i in 0..4096 { junk[i] = 0x5A }
        print(len(junk))
    }
    print(len(mid.leaf.xs))
    print(mid.leaf.xs[0])
}
"""
        brc, out, err, rrc = build_and_run(td, "rt_arena_esc", src_arena_esc)
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        check(
            "Red-Team HIGH #3: nested push(o.mid.leaf.xs, arena_str) promotes out of arena (0 UAF)",
            brc == 0 and rrc == 0 and lines == ["4096", "1", "promoted_payload_079"],
            f"brc={brc} rrc={rrc} lines={lines} err={err}",
        )

        # 8b. bytes_dot_i8 invalid offsets trap[103] even when n <= 0
        for label, expr in [
            ("neg a_off with n=0", "bytes_dot_i8(a, -1, b, 0, 0)"),
            ("oob a_off with n=0", "bytes_dot_i8(a, 99, b, 0, 0)"),
            ("neg b_off with n=-5", "bytes_dot_i8(a, 0, b, -2, -5)"),
            ("oob b_off with n=0", "bytes_dot_i8(a, 0, b, 99, 0)"),
        ]:
            src_bt = f"""
allow stdout
allow alloc
run {{
    a = bytes_zeroed(16)
    b = bytes_zeroed(16)
    print({expr})
}}
"""
            brc, out, err, rrc = build_and_run(td, "rt_bdot_" + label.replace(" ", "_").replace("=", ""), src_bt)
            check(
                f"Red-Team MEDIUM #6: bytes_dot_i8 traps 103 on {label}",
                brc == 0 and rrc == 103,
                f"brc={brc} rrc={rrc} err={err}",
            )

        # 8c. std/infer_kernels overflow-safe guards, subnormal amax, large RMSNorm,
        #     aliasing no-clobber, top-k k<=0, pre-validation before OOM, and LoRA parity!
        src_rt_inf = """
allow stdout
allow alloc

use std/math
use std/infer_kernels allow alloc

run {
    # 1. Overflow-safe bounds (no trap[101] on INT64_MAX - 10)
    x32 = infer_zeros_f64(32)
    q32 = bytes_zeroed(32)
    sc1 = infer_zeros_f64(1)
    big_off = 9223372036854775797
    print(infer_quantize_q8_0_into(x32, big_off, 32, q32, sc1))
    w34 = bytes_zeroed(34)
    out1 = infer_zeros_f64(1)
    print(infer_matvec_q8_0_into(w34, big_off, q32, sc1, 1, 32, out1))
    print(infer_matvec_q8_0_into(w34, 0, q32, sc1, 1000000000, 32, out1))
    w144 = bytes_zeroed(144)
    x256 = infer_zeros_f64(256)
    print(infer_matvec_q4_k_into(w144, big_off, x256, 1, 256, out1))
    rp4 = [1.0, 2.0, 3.0, 4.0]
    print(infer_rope_apply_into(rp4, big_off, 2, 1, 10000.0))

    # 2. Pre-validation before OOM allocation in convenience wrappers
    e1 = "ok"
    _ = infer_matvec_q8_0(w34, x32, 1000000000, 32) catch err {
        e1 = err
        infer_zeros_f64(0)
    }
    print(str_contains(e1, "mismatch"))
    e2 = "ok"
    _ = infer_matvec_q4_k(w144, x256, 1000000000, 256) catch err {
        e2 = err
        infer_zeros_f64(0)
    }
    print(str_contains(e2, "mismatch"))

    # 3. Subnormal amax in infer_quantize_q8_0_into -> zeroed block (cross-ISA deterministic)
    xsub = infer_zeros_f64(32)
    xsub[0] = 1e-315
    qsub = bytes_zeroed(32)
    qsub[0] = 99
    scsub = [1.0]
    rc_sub = infer_quantize_q8_0_into(xsub, 0, 32, qsub, scsub)
    print(rc_sub)
    print(scsub[0] == 0.0)
    print(bytes_get(qsub, 0))

    # 4. RMSNorm large finite 1e200 -> exact [1.0, 1.0], NOT zeros!
    big_x = [1e200, 1e200]
    big_w = [1.0, 1.0]
    big_o = infer_zeros_f64(2)
    rc_big = infer_rmsnorm_into(big_x, big_w, 2, 1e-6, big_o)
    print(rc_big)
    print(big_o[0])
    # Aliasing RMSNorm with NaN weight at index 1 must NOT clobber alias[0]
    al = [3.0, 4.0]
    bad_w = [1.0, math_nan()]
    rc_al = infer_rmsnorm_into(al, bad_w, 2, 1e-6, al)
    print(rc_al)
    print(al[0])

    # 5. infer_sample_top_k rejects k <= 0
    si = ints_new(2)
    sp = infer_zeros_f64(2)
    print(infer_sample_top_k([1.0, 2.0], 2, 0, 0.5, 7, si, sp))
    print(infer_sample_top_k([1.0, 2.0], 2, -3, 0.5, 7, si, sp))

    # 6. infer_lora_apply_q8_into numerical parity + no scratch clobber on invalid b_q8
    # hidden=32, rank=32, alpha=16.0 -> scale = 16/32 = 0.5
    # x = [1.0; 32] -> quantized x_q8=[127;32], x_sc=[1/127]
    # A_q8: 32 rows x 34 B (f16=1.0=0x3C00, all 32 weights = +1) -> h[r] = 1.0*(1/127)*(32*127) = 32.0
    # h quantized: tmp_q8=[127;32], tmp_sc=[32/127]
    # B_q8: 32 rows x 34 B (f16=0.5=0x3800, all 32 weights = +1) -> Bh[r] = 0.5*(32/127)*(32*127) = 512.0
    # delta = 0.5 * 512.0 = 256.0 -> out[r] += 256.0
    a_q8 = bytes_zeroed(32 * 34)
    b_q8 = bytes_zeroed(32 * 34)
    for r in 0..32 {
        off = r * 34
        bytes_set(a_q8, off, 0x00)
        bytes_set(a_q8, off + 1, 0x3C)
        bytes_set(b_q8, off, 0x00)
        bytes_set(b_q8, off + 1, 0x38)
        for j in 0..32 {
            bytes_set(a_q8, off + 2 + j, 1)
            bytes_set(b_q8, off + 2 + j, 1)
        }
    }
    xl = infer_zeros_f64(32)
    for i in 0..32 { xl[i] = 1.0 }
    xl_q = bytes_zeroed(32)
    xl_sc = infer_zeros_f64(1)
    _ = infer_quantize_q8_0_into(xl, 0, 32, xl_q, xl_sc)
    th = infer_zeros_f64(32)
    th[0] = 7.5
    tq = bytes_zeroed(32)
    ts = infer_zeros_f64(1)
    lout = infer_zeros_f64(32)
    lout[0] = 10.0
    # Invalid tiny b_q8 must return -1 WITHOUT clobbering th[0]
    rc_bad_b = infer_lora_apply_q8_into(a_q8, w34, xl_q, xl_sc, 32, 32, 16.0, th, tq, ts, lout)
    print(rc_bad_b)
    print(th[0])
    # Valid LoRA apply -> lout[0] == 10.0 + 256.0 == 266.0, lout[1] == 256.0
    rc_lora = infer_lora_apply_q8_into(a_q8, b_q8, xl_q, xl_sc, 32, 32, 16.0, th, tq, ts, lout)
    print(rc_lora)
    print(lout[0])
    print(lout[1])
}
"""
        brc, out, err, rrc = build_and_run(td, "rt_infer_hardening", src_rt_inf)
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        ok_rt = brc == 0 and rrc == 0 and len(lines) == 21
        if ok_rt:
            ok_rt = (
                lines[0:5] == ["-1", "-1", "-1", "-1", "-1"]
                and lines[5:7] == ["true", "true"]
                and lines[7:10] == ["1", "true", "0"]
                and lines[10] == "0"
                and abs(float(lines[11]) - 1.0) < 1e-3
                and lines[12] == "-1"
                and abs(float(lines[13]) - 3.0) < 1e-4
                and lines[14:16] == ["-1", "-1"]
                and lines[16] == "-1"
                and abs(float(lines[17]) - 7.5) < 1e-4
                and lines[18] == "0"
                and abs(float(lines[19]) - 266.0) < 1e-2
                and abs(float(lines[20]) - 256.0) < 1e-2
            )
        check(
            "Red-Team HIGH #1-#2 / MEDIUM #4 / LOW #7 + LoRA parity & no-clobber hardening",
            ok_rt,
            f"brc={brc} rrc={rrc} lines={lines} err={err}",
        )

        # 8d. v0.9.1 openat2(RESOLVE_NO_SYMLINKS) intermediate directory symlink TOCTOU hardening (--sandbox)
        o2_real = os.path.join(td, "o2_real")
        os.makedirs(o2_real, exist_ok=True)
        o2_file = os.path.join(o2_real, "target.txt")
        with open(o2_file, "w", encoding="utf-8") as fp:
            fp.write("openat2_ok")
        o2_dirlink = os.path.join(td, "o2_linkdir")
        os.symlink(o2_real, o2_dirlink)
        o2_via_read = os.path.join(o2_dirlink, "target.txt")
        o2_via_new = os.path.join(o2_dirlink, "created.txt")
        src_o2 = f"""
allow fs.read
allow fs.write
allow alloc
allow stdout

run {{
    # Direct path succeeds
    b_ok = fs_read_nofollow("{o2_file}", 64)
    if len(b_ok) != 10 {{ exit(1) }}
    r_ok = fs_read_range_nofollow("{o2_file}", 0, 7)
    if len(r_ok) != 7 {{ exit(2) }}
    # Intermediate directory symlink MUST fail with -2 (-ELOOP via openat2 RESOLVE_NO_SYMLINKS)!
    b_lnk = fs_read_nofollow("{o2_via_read}", 64)
    if len(b_lnk) != -2 {{ exit(3) }}
    r_lnk = fs_read_range_nofollow("{o2_via_read}", 0, 7)
    if len(r_lnk) != -2 {{ exit(4) }}
    pay = bytes_new(8)
    bytes_push_str(pay, "bad")
    w_ex = fs_write_nofollow("{o2_via_read}", pay)
    if w_ex != -2 {{ exit(5) }}
    w_new = fs_write_nofollow("{o2_via_new}", pay)
    if w_new != -2 {{ exit(6) }}
    print("OPENAT2_NOSYM_OK")
}}
"""
        brc, out, err, rrc = build_and_run(td, "v091_openat2_nosym", src_o2, extra_build=["--sandbox"])
        o2_x64 = os.path.join(td, "v091_openat2_x64")
        o2_src_p = os.path.join(td, "v091_openat2_nosym.spar")
        r_o2x = subprocess.run([SPAR, "build", o2_src_p, "--target=x86_64", "--sandbox", "-o", o2_x64], cwd=ROOT, capture_output=True, text=True)
        import struct as _st
        b437 = _st.pack("<HBBI", 0x15, 0, 1, 437) + _st.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        # Run the path checks natively. Seccomp only exists in the Linux images.
        bpf_rc, bpf_path = brc, os.path.join(td, "v091_openat2_nosym")
        if sys.platform == "darwin":
            bpf_rc, _, _, bpf_path = build_only(td, "v091_openat2_nosym", src_o2, "aarch64", ["--sandbox"])
        bpf_bytes = open(bpf_path, "rb").read() if bpf_rc == 0 else b""
        o2_x64_b = open(o2_x64, "rb").read() if r_o2x.returncode == 0 else b""
        check(
            "v0.9.1 openat2(RESOLVE_NO_SYMLINKS): blocks intermediate dir symlink (-2) on read/range/write under --sandbox + x86_64 BPF",
            brc == 0 and rrc == 0 and "OPENAT2_NOSYM_OK" in out and (not os.path.exists(o2_via_new))
            and r_o2x.returncode == 0 and (b437 in bpf_bytes) and (b437 in o2_x64_b),
            f"brc={brc} rrc={rrc} out={out!r} err={err!r} bpf_rc={bpf_rc} x64={r_o2x.returncode}",
        )

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSuite #47 summary: {passed} PASS, {failed} FAIL")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
