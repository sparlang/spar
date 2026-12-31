#!/usr/bin/env python3
"""
Suite #42: SparLang v0.6.10 Perf Wave 5 (ISSUE-067a/b/c/d) Verification Suite
Tests:
  - ISSUE-067a: Bounded-range SIMD find (`bytes_find_byte_range`, `bytes_find_any3_range`,
                `bytes_find_json_esc_range`, `bytes_find_non_ascii`, `bytes_find_non_ascii_range`)
  - ISSUE-067b: 32/16 B/iter NEON/SSE2 `bytes_copy_slice(dst, src, lo, hi) -> int`
                (clamping, multi-doubling grow, self-append `dst == src`, 0..4096 B edges)
  - ISSUE-067c: Zero-alloc `bytes_push_int(dst, v) -> int` (incl. INT64_MIN & INT64_MAX)
  - ISSUE-067d: Compiler `bytes`/`str` data-pointer LICM (nested/break/mutation-safety)
                & partitioned LUT `[wid * 256 + b]` / `[(st << 8) | b]` bounds elision (AArch64 + x86_64)
  - 5-target cross-build & PE32+ disassembly validation (`x86_64`, `windows-x86_64`, `windows-arm64`, `macos-arm64`)
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
sys.path.insert(0, os.path.join(ROOT, "tests"))

from test_windows_pe64 import verify_pe64_binary as validate_pe64
from test_windows_arm64 import verify_pe64_arm64_binary as validate_pe64_arm64

passed = 0
failed = 0


def ok(msg):
    global passed
    passed += 1
    print(f"  [PASS] {msg}")


def fail(msg):
    global failed
    failed += 1
    print(f"  [FAIL] {msg}")


def run_cmd(cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def build_and_run(td, name, src, target=None, sandbox=False):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build", sp, "-o", bp]
    if target:
        cmd.append(f"--target={target}")
    if sandbox:
        cmd.append("--sandbox")
    rb = run_cmd(cmd)
    if rb.returncode != 0:
        return rb.returncode, rb.stdout, rb.stderr, bp
    if target is not None:
        return 0, "", "", bp
    rr = run_cmd([bp])
    return rr.returncode, rr.stdout, rr.stderr, bp


def check_diag(td, name, src, expected_code, target=None):
    sp = os.path.join(td, f"{name}.spar")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "check", sp]
    if target:
        cmd.append(f"--target={target}")
    r = run_cmd(cmd)
    comb = (r.stdout or "") + (r.stderr or "")
    return (r.returncode != 0 and expected_code in comb), comb


def main():
    print("=== Suite #42: SparLang v0.6.10 Perf Wave 5 (ISSUE-067a/b/c/d) ===")
    td = tempfile.mkdtemp(prefix="spar_v0610_")
    try:
        # ------------------------------------------------------------------
        # 1. ISSUE-067a: Bounded-Range SIMD Find + Non-ASCII Fast-Skip
        # ------------------------------------------------------------------
        src_67a = """
allow stdout
allow alloc

pure fn check_pure_range_simd(s: str) int {
    a = bytes_find_byte_range(s, 44, 0, len(s))
    b = bytes_find_any3_range(s, 44, 10, 34, 0, len(s))
    c = bytes_find_json_esc_range(s, 0, len(s))
    d = bytes_find_non_ascii(s, 0)
    e = bytes_find_non_ascii_range(s, 0, len(s))
    return a + b + c + d + e
}

fn test_67a() int {
    errs = 0
    # Strict [start, end) confinement (MUST NOT read or match at index >= end!)
    s = "0123456789abcdef0123456789abcdef,\\"\\n"
    # ',' at 32, '"' at 33, '\\n' at 34
    if bytes_find_byte_range(s, 44, 0, 32) != -1 { errs += 1 }
    if bytes_find_byte_range(s, 44, 0, 33) != 32 { errs += 1 }
    if bytes_find_byte_range(s, 44, 16, 32) != -1 { errs += 1 }
    if bytes_find_byte_range(s, 44, 16, 33) != 32 { errs += 1 }
    if bytes_find_byte_range(s, 44, 32, 32) != -1 { errs += 1 }
    if bytes_find_byte_range(s, 44, 32, 0) != -1 { errs += 1 }
    if bytes_find_byte_range(s, 44, 0, -5) != -1 { errs += 1 }
    if bytes_find_byte_range(s, 44, 0, 999) != 32 { errs += 1 }
    if bytes_find_byte_range(s, 44, -1, 33) != 32 { errs += 1 }
    if bytes_find_byte_range(s, 48, 0, 1) != 0 { errs += 1 }
    if bytes_find_byte_range(s, 49, 0, 1) != -1 { errs += 1 }
    if bytes_find_byte_range(s, 102, 0, 16) != 15 { errs += 1 }
    if bytes_find_byte_range(s, 102, 0, 15) != -1 { errs += 1 }

    # bytes_find_any3_range
    if bytes_find_any3_range(s, 44, 34, 10, 0, 32) != -1 { errs += 1 }
    if bytes_find_any3_range(s, 44, 34, 10, 0, 33) != 32 { errs += 1 }
    if bytes_find_any3_range(s, 34, 10, -1, 0, 33) != -1 { errs += 1 }
    if bytes_find_any3_range(s, 34, 10, -1, 0, 34) != 33 { errs += 1 }
    if bytes_find_any3_range(s, 44, 34, 10, -10, 33) != 32 { errs += 1 }
    if bytes_find_any3_range(s, 44, 34, 10, 16, 32) != -1 { errs += 1 }
    if bytes_find_any3_range(s, 44, 34, 10, 33, 33) != -1 { errs += 1 }
    if bytes_find_any3_range(s, 44, 34, 10, 0, 999) != 32 { errs += 1 }
    if bytes_find_any3_range(s, -1, 256, -5, 0, 999) != -1 { errs += 1 }

    # bytes_find_json_esc_range
    if bytes_find_json_esc_range(s, 0, 33) != -1 { errs += 1 }
    if bytes_find_json_esc_range(s, 0, 34) != 33 { errs += 1 }
    if bytes_find_json_esc_range(s, 34, 35) != 34 { errs += 1 }
    if bytes_find_json_esc_range(s, 34, 34) != -1 { errs += 1 }
    if bytes_find_json_esc_range(s, -5, 34) != 33 { errs += 1 }
    if bytes_find_json_esc_range(s, 0, 999) != 33 { errs += 1 }

    # bytes_find_non_ascii & bytes_find_non_ascii_range
    # All ASCII 0x00..0x7F MUST return -1!
    asc = bytes_new(128)
    i = 0
    for i < 128 {
        bytes_push(asc, i)
        i += 1
    }
    if bytes_find_non_ascii(asc, 0) != -1 { errs += 1 }
    if bytes_find_non_ascii(asc, -10) != -1 { errs += 1 }
    if bytes_find_non_ascii_range(asc, 0, 128) != -1 { errs += 1 }
    if bytes_find_non_ascii("", 0) != -1 { errs += 1 }
    if bytes_find_non_ascii_range("", 0, 0) != -1 { errs += 1 }

    # Place 0x80 and 0xFF at exact SIMD & tail boundaries: 0, 15, 16, 17, 31, 32, 33, 47
    pos_arr = [0, 15, 16, 17, 31, 32, 33, 47]
    for p in pos_arr {
        buf = bytes_new(48)
        k = 0
        for k < 48 {
            bytes_push(buf, 65)
            k += 1
        }
        bytes_set(buf, p, 128)
        if bytes_find_non_ascii(buf, 0) != p { errs += 1 }
        if bytes_find_non_ascii(buf, p) != p { errs += 1 }
        if bytes_find_non_ascii(buf, p + 1) != -1 { errs += 1 }
        if bytes_find_non_ascii_range(buf, 0, p) != -1 { errs += 1 }
        if bytes_find_non_ascii_range(buf, 0, p + 1) != p { errs += 1 }
        bytes_set(buf, p, 255)
        if bytes_find_non_ascii(buf, 0) != p { errs += 1 }
        if bytes_find_non_ascii_range(buf, 0, p) != -1 { errs += 1 }
    }
    # UTF-8 multi-byte strings
    u1 = "0123456789abcdefcafé"
    if bytes_find_non_ascii(u1, 0) != 19 { errs += 1 }
    if bytes_find_non_ascii_range(u1, 0, 19) != -1 { errs += 1 }
    if bytes_find_non_ascii_range(u1, 0, 20) != 19 { errs += 1 }
    u2 = "hello🚀world"
    if bytes_find_non_ascii(u2, 0) != 5 { errs += 1 }
    if bytes_find_non_ascii_range(u2, 0, 5) != -1 { errs += 1 }
    # Pure fn verification
    if check_pure_range_simd("a,b\\"c") != (1 + 1 + 3 + -1 + -1) { errs += 1 }
    return errs
}

run {
    print(test_67a())
}
"""
        rc, out, err, _ = build_and_run(td, "t67a", src_67a)
        if rc == 0 and out.strip() == "0":
            ok("ISSUE-067a: bounded-range SIMD find + non-ASCII fast-skip (all boundaries, clamping, UTF-8, pure) PASS")
        else:
            fail(f"ISSUE-067a failed: rc={rc} out={out!r} err={err!r}")

        # ------------------------------------------------------------------
        # 2. ISSUE-067b: 32/16 B/iter SIMD bytes_copy_slice
        # ------------------------------------------------------------------
        src_67b = """
allow stdout
allow alloc

pure fn pure_copy_slice(b: bytes, src: str) int {
    n1 = bytes_copy_slice(b, src, 0, len(src))
    n2 = bytes_copy_slice(b, b, 0, len(b))
    return n1 + n2
}

fn test_67b() int {
    errs = 0
    # Build 4096-byte deterministic source buffer
    src = bytes_new(4096)
    i = 0
    for i < 4096 {
        bytes_push(src, (i * 7 + 13) & 255)
        i += 1
    }
    # Test clamping & clean no-ops
    dst = bytes_new(8)
    if bytes_copy_slice(dst, src, 5, 5) != 0 { errs += 1 }
    if bytes_copy_slice(dst, src, 10, 5) != 0 { errs += 1 }
    if bytes_copy_slice(dst, src, 5000, 6000) != 0 { errs += 1 }
    if bytes_copy_slice(dst, src, -10, -2) != 0 { errs += 1 }
    if len(dst) != 0 { errs += 1 }
    # Negative lo clamps to 0; hi > len clamps to len
    if bytes_copy_slice(dst, "hello", -5, 99) != 5 { errs += 1 }
    if str_slice(dst, 0, len(dst)) != "hello" { errs += 1 }

    # Exact copy sizes spanning 0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 128, 1000, 4096
    sizes = [0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 128, 1000, 4096]
    for sz in sizes {
        d = bytes_new(8)
        lo = 0
        if sz <= 4000 { lo = 19 }
        n = bytes_copy_slice(d, src, lo, lo + sz)
        if n != sz or len(d) != sz { errs += 1 }
        k = 0
        for k < sz {
            if bytes_get(d, k) != bytes_get(src, lo + k) {
                errs += 1
                break
            }
            k += 1
        }
    }

    # Self-append aliasing stress: dst == src across 9 doublings (8 -> 4096 B)
    sa = bytes_new(8)
    bytes_push_str(sa, "ABCDEFGH")
    step = 0
    for step < 9 {
        cur = len(sa)
        n = bytes_copy_slice(sa, sa, 0, cur)
        if n != cur or len(sa) != (cur * 2) { errs += 1 }
        step += 1
    }
    if len(sa) != 4096 { errs += 1 }
    j = 0
    for j < 4096 {
        if bytes_get(sa, j) != (65 + (j & 7)) {
            errs += 1
            break
        }
        j += 1
    }
    # Self-append subslice
    sb = bytes_new(8)
    bytes_push_str(sb, "0123456789")
    if bytes_copy_slice(sb, sb, 2, 7) != 5 { errs += 1 }
    if str_slice(sb, 0, len(sb)) != "012345678923456" { errs += 1 }

    # Pure fn call verification
    pb = bytes_new(8)
    if pure_copy_slice(pb, "SparLang!") != 18 { errs += 1 }
    return errs
}

run {
    print(test_67b())
}
"""
        rc, out, err, _ = build_and_run(td, "t67b", src_67b)
        if rc == 0 and out.strip() == "0":
            ok("ISSUE-067b: SIMD bytes_copy_slice (clamping, 0..4096B tails, multi-grow, dst==src self-append, pure) PASS")
        else:
            fail(f"ISSUE-067b failed: rc={rc} out={out!r} err={err!r}")

        # ------------------------------------------------------------------
        # 3. ISSUE-067c: Zero-Alloc bytes_push_int (incl. INT64_MIN)
        # ------------------------------------------------------------------
        src_67c = """
allow stdout
allow alloc

pure fn pure_push_int(b: bytes, v: int) int {
    return bytes_push_int(b, v)
}

fn check_pi(v: int, exp: str) int {
    b = bytes_new(4)
    n = bytes_push_int(b, v)
    if n != len(exp) { return 1 }
    if len(b) != len(exp) { return 1 }
    if str_slice(b, 0, len(b)) != exp { return 1 }
    return 0
}

fn test_67c() int {
    errs = 0
    errs += check_pi(0, "0")
    errs += check_pi(1, "1")
    errs += check_pi(-1, "-1")
    errs += check_pi(9, "9")
    errs += check_pi(-9, "-9")
    errs += check_pi(10, "10")
    errs += check_pi(-10, "-10")
    errs += check_pi(42, "42")
    errs += check_pi(-42, "-42")
    errs += check_pi(1000000, "1000000")
    errs += check_pi(-1000000, "-1000000")
    errs += check_pi(9223372036854775807, "9223372036854775807")
    imin = -9223372036854775807 - 1
    errs += check_pi(imin, "-9223372036854775808")
    # Multi-grow bulk append: 500 comma-separated ints into tiny initial bytes_new(8)
    b = bytes_new(8)
    total = 0
    i = -250
    for i < 250 {
        if i > -250 {
            bytes_push(b, 44)
            total += 1
        }
        total += bytes_push_int(b, i * 1000003)
        i += 1
    }
    if len(b) != total { errs += 1 }
    if str_slice(b, 0, 10) != "-250000750" { errs += 1 }
    pb2 = bytes_new(8)
    if pure_push_int(pb2, imin) != 20 { errs += 1 }
    return errs
}

run {
    print(test_67c())
}
"""
        rc, out, err, _ = build_and_run(td, "t67c", src_67c)
        if rc == 0 and out.strip() == "0":
            ok("ISSUE-067c: zero-alloc bytes_push_int (0, +-1, INT64_MAX, INT64_MIN, 500-int grow, pure) PASS")
        else:
            fail(f"ISSUE-067c failed: rc={rc} out={out!r} err={err!r}")

        # Pure 0-allow strict checks + E0407 Secret & E0301 Type checks (aarch64 + x86_64)
        pure_67 = """
pure fn all_wave5_pure(out: bytes, s: str) int {
    a = bytes_find_byte_range(s, 65, 0, len(s))
    b = bytes_find_any3_range(s, 65, 66, 67, 0, len(s))
    c = bytes_find_json_esc_range(s, 0, len(s))
    d = bytes_find_non_ascii(s, 0) + bytes_find_non_ascii_range(s, 0, len(s))
    e = bytes_copy_slice(out, s, 0, len(s)) + bytes_push_int(out, a + b + c + d)
    return e
}
run { _ = bytes_find_non_ascii("ABC", 0) }
"""
        p_pure = os.path.join(td, "t67_pure.spar")
        with open(p_pure, "w", encoding="utf-8") as f:
            f.write(pure_67)
        rp = run_cmd([SPAR, "check", "--strict", p_pure])
        if rp.returncode == 0:
            ok("ISSUE-067a/b/c: all 7 new Wave 5 builtins pass `spar check --strict` with 0 allow")
        else:
            fail(f"ISSUE-067 pure check failed: {rp.stdout} {rp.stderr}")

        for dname, dsrc, dcode in [
            ("non_ascii_secret", "allow stdout\nfn f(s: Secret) int { return bytes_find_non_ascii(s, 0) }\nrun { print(0) }\n", "E0407"),
            ("copy_slice_secret", "allow stdout\nfn f(b: bytes, s: Secret) int { return bytes_copy_slice(b, s, 0, 1) }\nrun { print(0) }\n", "E0407"),
            ("push_int_secret", "allow stdout\nfn f(b: bytes, s: Secret) int { return bytes_push_int(b, s) }\nrun { print(0) }\n", "E0407"),
            ("non_ascii_badty", "allow stdout\nfn f(x: int) int { return bytes_find_non_ascii(x, 0) }\nrun { print(0) }\n", "E0301"),
            ("copy_slice_badty", "allow stdout\nfn f(x: int, s: str) int { return bytes_copy_slice(x, s, 0, 1) }\nrun { print(0) }\n", "E0301"),
            ("push_int_badty", "allow stdout\nfn f(b: bytes, s: str) int { return bytes_push_int(b, s) }\nrun { print(0) }\n", "E0301"),
        ]:
            hit, _ = check_diag(td, dname, dsrc, dcode)
            hit_x, _ = check_diag(td, dname + "_x64", dsrc, dcode, target="x86_64")
            if hit and hit_x:
                ok(f"ISSUE-067a/b/c: {dname} enforces {dcode} (aarch64 + x86_64)")
            else:
                fail(f"ISSUE-067a/b/c: {dname} expected {dcode}, a64={hit} x64={hit_x}")

        # ------------------------------------------------------------------
        # 4. ISSUE-067d: Compiler Data-Pointer LICM & Partitioned LUT Elision
        # ------------------------------------------------------------------
        src_67d = """
allow stdout
allow alloc

pure fn partitioned_hist(hists: [int], buf: bytes, wid: int) int {
    if len(hists) < 1024 { return -1 }
    if wid < 0 or wid >= 4 { return -2 }
    base = wid * 256
    acc = 0
    for i in 0..len(buf) {
        b = bytes_get(buf, i)
        acc = acc +% hists[base + b]
    }
    return acc
}

pure fn dfa_shift_or(trans: [int], s: str) int {
    if len(trans) < 2048 { return -1 }
    st_v = 0
    acc = 0
    n = len(s)
    i = 0
    for i < n {
        b = str_byte(s, i)
        idx = ((st_v & 7) << 8) | b
        nxt = trans[idx]
        st_v = nxt & 7
        acc = acc +% nxt
        i += 1
    }
    return acc
}

fn licm_nested_and_mut_safe(s: str) int {
    # Nested loops + break/continue on immutable str (LICM active)
    sum1 = 0
    for r in 0..3 {
        for i in 0..len(s) {
            c = s[i]
            if c == 33 { break }
            sum1 += c
        }
    }
    # Adversarial: loop mutating `bytes` via bytes_push past initial capacity MUST NOT use stale ptr!
    b = bytes_new(8)
    bytes_push_str(b, "ABCD")
    sum2 = 0
    for k in 0..40 {
        bytes_push(b, 65 + (k & 15))
        sum2 += bytes_get(b, k + 4)
    }
    # Adversarial: loop mutating `bytes` via bytes_copy_slice MUST NOT use stale ptr!
    b2 = bytes_new(8)
    bytes_push_str(b2, "XY")
    sum3 = 0
    for k in 0..6 {
        _ = bytes_copy_slice(b2, b2, 0, len(b2))
        sum3 += b2[len(b2) - 1]
    }
    # Adversarial: loop reassigning `str` MUST NOT use stale ptr!
    cur = "aaaa"
    sum4 = 0
    for k in 0..4 {
        sum4 += cur[0]
        if k == 1 { cur = "zzzz" }
    }
    return sum1 + sum2 + sum3 + sum4
}

run {
    hists = ints_new(1024)
    for k in 0..1024 { ints_set(hists, k, (k * 3) + 1) }
    trans = ints_new(2048)
    for k in 0..2048 { ints_set(trans, k, (k * 5 + 7) & 15) }
    buf = bytes_new(32)
    bytes_push_str(buf, "SparLang-Wave5-LICM")
    r1 = partitioned_hist(hists, buf, 2)
    r2 = dfa_shift_or(trans, "SparLang-Wave5-LICM")
    r3 = licm_nested_and_mut_safe("Hello!World")
    print(r1)
    print(r2)
    print(r3)
}
"""
        rc, out, err, _ = build_and_run(td, "t67d", src_67d)
        s_w5 = b"SparLang-Wave5-LICM"
        exp_r1 = sum(((2 * 256 + b) * 3 + 1) for b in s_w5)
        st_v = 0
        exp_r2 = 0
        for b in s_w5:
            idx = (st_v << 8) | b
            nxt = (idx * 5 + 7) & 15
            st_v = nxt & 7
            exp_r2 += nxt
        exp_r3 = (3 * sum(b"Hello")) + sum(65 + (k & 15) for k in range(40)) + (6 * ord("Y")) + (2 * ord("a") + 2 * ord("z"))
        lines = out.strip().splitlines()
        if rc == 0 and len(lines) == 3 and [int(x) for x in lines] == [exp_r1, exp_r2, exp_r3]:
            ok(f"ISSUE-067d: partitioned LUT + DFA shift-or + LICM nested/mut-safety EXACT ({lines})")
        else:
            fail(f"ISSUE-067d failed: rc={rc} got={lines} exp={[exp_r1, exp_r2, exp_r3]} err={err!r}")

        # Verify `spar inspect --json` proves partitioned LUT & DFA bounds elision on BOTH native & x86_64!
        p_67d = os.path.join(td, "t67d.spar")
        for itgt in [None, "x86_64"]:
            cmd_i = [SPAR, "inspect", "--json", p_67d] if not itgt else [SPAR, "inspect", f"--target={itgt}", "--json", p_67d]
            ri = run_cmd(cmd_i)
            try:
                ji = json.loads(ri.stdout)
                fns = {f["name"]: f.get("proven_checks", 0) for f in ji.get("functions", [])}
                ph_p = fns.get("partitioned_hist", 0)
                df_p = fns.get("dfa_shift_or", 0)
            except Exception:
                ph_p = df_p = -1
            if ri.returncode == 0 and ph_p >= 2 and df_p >= 1:
                ok(f"ISSUE-067d ({itgt or 'native'}): spar inspect --json proves partitioned_hist={ph_p}, dfa_shift_or={df_p}")
            else:
                fail(f"ISSUE-067d ({itgt or 'native'}): expected proven checks ph>=2 & dfa>=1, got rc={ri.returncode} ph={ph_p} dfa={df_p}")

        # Soundness: partitioned LUT with out-of-range wid MUST still trap 103!
        src_67d_oob = """
allow stdout
allow alloc

pure fn bad_hist(hists: [int], buf: bytes, wid: int) int {
    if len(hists) < 1024 { return -1 }
    if wid < 0 or wid >= 5 { return -2 }
    base = wid * 256
    return hists[base + bytes_get(buf, 0)]
}

run {
    h = ints_new(1024)
    b = bytes_new(4)
    bytes_push(b, 10)
    print(bad_hist(h, b, 4))
}
"""
        rc_oob, _, _, _ = build_and_run(td, "t67d_oob", src_67d_oob)
        if rc_oob == 103:
            ok("ISSUE-067d soundness: wid=4 (base=1024 >= len=1024) cleanly traps 103")
        else:
            fail(f"ISSUE-067d soundness: expected trap 103, got rc={rc_oob}")

        # ------------------------------------------------------------------
        # 4b. Independent Red-Team Regressions (#1..#4)
        # ------------------------------------------------------------------
        src_rt5 = """
allow stdout
allow alloc

record Grower {
    step = 1
    fn max(b: bytes) int {
        bytes_push_str(b, "ABCDEFGHIJKLMNOP")
        return len(b)
    }
}

fn grow_cb(b: bytes) int {
    bytes_push_str(b, "0123456789ABCDEF")
    return len(b)
}

fn test_rt5() int {
    errs = 0
    # RT-#1: signed overflow in `hi - lo` when lo=INT64_MAX, hi=INT64_MIN+8 or lo=1, hi=INT64_MIN
    d = bytes_new(16)
    imax = 9223372036854775807
    imin = -9223372036854775807 - 1
    if bytes_copy_slice(d, "0123456789", imax, imin + 8) != 0 { errs += 1 }
    if bytes_copy_slice(d, "0123456789", 1, imin) != 0 { errs += 1 }
    if len(d) != 0 { errs += 1 }

    # RT-#2: mutating call inside `for cond` header MUST disable bytes LICM!
    bc = bytes_new(8)
    bytes_push_str(bc, "Z")
    ic = 0
    ac = 0
    for ic < 120 and bytes_push_int(bc, ic) > 0 {
        ac += bc[ic]
        ic += 1
    }
    if len(bc) <= 200 or ac <= 0 { errs += 1 }

    # RT-#3a: colliding method name `.max(b)` mutating `bytes` MUST disable LICM & invalidate bounds!
    g = Grower(step: 1)
    bm = bytes_new(8)
    bytes_push_str(bm, "X")
    am = 0
    for k in 0..30 {
        _ = g.max(bm)
        am += bm[len(bm) - 1]
    }
    if am != (30 * 80) { errs += 1 }

    # RT-#3b: indirect function-value call `cb(b)` mutating `bytes` MUST disable LICM!
    cb: fn(bytes) int = grow_cb
    bi = bytes_new(8)
    bytes_push_str(bi, "Y")
    ai = 0
    for k in 0..30 {
        _ = cb(bi)
        ai += bi[len(bi) - 1]
    }
    if ai != (30 * 70) { errs += 1 }
    return errs
}

run {
    print(test_rt5())
}
"""
        rc_rt, out_rt, err_rt, _ = build_and_run(td, "rt5", src_rt5)
        if rc_rt == 0 and out_rt.strip() == "0":
            ok("Red-Team #1..#4: copy_slice INT64 overflow, for-cond mutation LICM, .max() collision & indirect call PASS")
        else:
            fail(f"Red-Team #1..#4 failed: rc={rc_rt} out={out_rt!r} err={err_rt!r}")

        for rt_tgt in ["x86_64", "windows-x86_64", "windows-arm64"]:
            rc_rx, _, err_rx, bp_rx = build_and_run(td, f"rt5_{rt_tgt}", src_rt5, target=rt_tgt)
            if rc_rx == 0 and os.path.exists(bp_rx):
                if rt_tgt == "windows-x86_64":
                    with open(bp_rx, "rb") as f:
                        validate_pe64(f.read())
                elif rt_tgt == "windows-arm64":
                    with open(bp_rx, "rb") as f:
                        validate_pe64_arm64(f.read())
                ok(f"Red-Team #1..#4 cross-build --target={rt_tgt} PASS")
            else:
                fail(f"Red-Team #1..#4 cross-build --target={rt_tgt} failed: rc={rc_rx} err={err_rx[:200]}")

        # ------------------------------------------------------------------
        # 5. 5-Target Cross-Build & PE32+ Disassembly Validation
        # ------------------------------------------------------------------
        for tgt in ["x86_64", "windows-x86_64", "windows-arm64", "macos-arm64"]:
            all_ok = True
            for sname, ssrc in [("t67a", src_67a), ("t67b", src_67b), ("t67c", src_67c), ("t67d", src_67d)]:
                rc_x, _, err_x, bp_x = build_and_run(td, f"{sname}_{tgt}", ssrc, target=tgt)
                if rc_x != 0 or not os.path.exists(bp_x):
                    fail(f"Cross-build {sname} --target={tgt} failed: rc={rc_x} err={err_x[:200]}")
                    all_ok = False
                    break
                if tgt == "windows-x86_64":
                    try:
                        with open(bp_x, "rb") as f:
                            validate_pe64(f.read())
                    except Exception as ex:
                        fail(f"PE32+ x86_64 validation failed for {sname}: {ex}")
                        all_ok = False
                        break
                elif tgt == "windows-arm64":
                    try:
                        with open(bp_x, "rb") as f:
                            validate_pe64_arm64(f.read())
                    except Exception as ex:
                        fail(f"PE32+ ARM64 validation failed for {sname}: {ex}")
                        all_ok = False
                        break
            if all_ok:
                ok(f"Cross-target {tgt}: t67a + t67b + t67c + t67d build & binary validation PASS")

        print(f"\nSuite #42 (v0.6.10 Perf Wave 5) Summary: {passed} passed, {failed} failed")
        sys.exit(0 if failed == 0 else 1)
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
