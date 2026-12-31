#!/usr/bin/env python3
"""Suite #41: SparLang v0.6.9 Perf Wave 4 (ISSUE-066a/b/c/d) regression & adversarial tests.

Covers all 4 locked items of v0.6.9:
1. ISSUE-066a: Proven [0..255] byte-range LUT bounds elision (AArch64 & x86_64):
   - given/check/early-exit `len(lut) >= 256` & static `ints_new(256)`
   - str_byte, bytes_get, s[i], buf[i], x & 255, x & 127 + inline `lut[str_byte(s, i)]`
   - Soundness traps (103): b+1, & 256, & -1, inline +1000, branch/loop mutation, bytes_clear
2. ISSUE-066b: Precedence-gated dead pre-LHS load elision & straight-line store;load peephole:
   - Unary/precedence edge cases: -a+(b+c), ~a+(b+c), a+b*(c+d), a+b+c, a+match{a=99;1}
   - Spilled clamping pattern + loop back-edge & if/else join reload soundness
3. ISSUE-066c: Tree-shaken NEON + SSE2 `bytes_find_any3` & `bytes_find_json_esc`:
   - 0-allow `pure fn`, bytes & str, lengths 0/1/15/16/17/31/32/33/64
   - start<0 clamp to 0, start>=len -> -1, out-of-range needles (-1 sentinel never matches 0xFF)
   - UTF-8 high-bit 0x80..0xFF safety (never falsely matches <32), all 0x00..0x1F + '"' + '\\'
   - Secret E0407 & E0301 diagnostics; 5-target cross-build + PE32+ libLLVM validation (0 xmm6..xmm15!)
4. ISSUE-066d: Pure-stdlib `std/kv` `kv_put_batch` + single-pass `_kv_hash_no_nul`:
   - 200-key batch write, overwrite, reopen WAL, compact SSTable, NUL-key & len-mismatch atomicity
"""

import json
import os
import platform
import re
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


def run_cmd(cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=ROOT)


def build_and_run(td, name, src, target=None, args=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build", sp, "-o", bp]
    if target:
        cmd.append(f"--target={target}")
    rb = run_cmd(cmd)
    if rb.returncode != 0:
        return rb.returncode, rb.stdout, rb.stderr, bp
    if target is not None:
        return 0, "", "", bp
    rcmd = [bp] + (args or [])
    rr = run_cmd(rcmd)
    return rr.returncode, rr.stdout, rr.stderr, bp


def check_diag(td, name, src, expect_code, target=None):
    sp = os.path.join(td, f"{name}.spar")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "check", "--strict"]
    if target:
        cmd.append(f"--target={target}")
    cmd.append(sp)
    r = run_cmd(cmd)
    comb = r.stdout + "\n" + r.stderr
    return r.returncode != 0 and expect_code in comb, comb


def main():
    td = tempfile.mkdtemp(prefix="spar_v069_")
    host_arch = platform.machine().lower()
    try:
        print("=== Suite #41: SparLang v0.6.9 Perf Wave 4 (ISSUE-066a/b/c/d) ===")

        # ------------------------------------------------------------------
        # 1. ISSUE-066a: [0..255] LUT bounds elision + adversarial soundness
        # ------------------------------------------------------------------
        src_66a = """
allow stdout
allow alloc

pure fn lut_given(lut: [int], s: str) int {
    given len(lut) >= 256
    acc = 0
    n = len(s)
    i = 0
    for i < n {
        b = str_byte(s, i)
        acc = acc +% lut[b]
        i += 1
    }
    return acc
}

pure fn lut_early_exit(lut: [int], buf: bytes) int {
    if len(lut) < 256 { return -1 }
    acc = 0
    n = len(buf)
    i = 0
    for i < n {
        b = bytes_get(buf, i)
        acc = acc +% lut[b] +% lut[buf[i]] +% lut[bytes_get(buf, i)]
        i += 1
    }
    return acc
}

pure fn lut_mask_128(lut: [int], xs: [int]) int {
    given len(lut) >= 128
    acc = 0
    n = len(xs)
    i = 0
    for i < n {
        m = xs[i] & 127
        acc = acc +% lut[m] +% lut[xs[i] & 127]
        i += 1
    }
    return acc
}

run {
    lut = ints_new(256)
    k = 0
    for k < 256 {
        ints_set(lut, k, (k * 3) + 1)
        k += 1
    }
    s = "Hello, SparLang v0.6.9!"
    buf = bytes_new(32)
    bytes_push_str(buf, s)
    xs = [0, 127, 255, 1024, -1, 9999]
    r1 = lut_given(lut, s)
    r2 = lut_early_exit(lut, buf)
    r3 = lut_mask_128(lut, xs)
    print(r1)
    print(r2)
    print(r3)
}
"""
        rc, out, err, _ = build_and_run(td, "t66a", src_66a)
        lines = out.strip().splitlines()
        s_py = b"Hello, SparLang v0.6.9!"
        exp1 = sum(b * 3 + 1 for b in s_py)
        exp2 = exp1 * 3
        exp3 = sum(((x & 127) * 3 + 1) * 2 for x in [0, 127, 255, 1024, -1, 9999])
        if rc == 0 and len(lines) == 3 and int(lines[0]) == exp1 and int(lines[1]) == exp2 and int(lines[2]) == exp3:
            ok(f"ISSUE-066a: lut_given + lut_early_exit + lut_mask_128 exact ({lines})")
        else:
            fail(f"ISSUE-066a runtime failed: rc={rc} out={out!r} err={err!r} exp={[exp1, exp2, exp3]}")

        # Verify `spar inspect --json` proves lut[b] bounds elision across all 3 functions!
        ri = run_cmd([SPAR, "inspect", "--json", os.path.join(td, "t66a.spar")])
        if ri.returncode == 0:
            try:
                j = json.loads(ri.stdout)
                fns = {f["name"]: f for f in j.get("functions", [])}
                g_p = fns["lut_given"]["proven_checks"]
                e_p = fns["lut_early_exit"]["proven_checks"]
                m_p = fns["lut_mask_128"]["proven_checks"]
                if g_p >= 1 and e_p >= 3 and m_p >= 2:
                    ok(f"ISSUE-066a: spar inspect --json proves LUT bounds elision (lut_given={g_p}, lut_early_exit={e_p}, lut_mask_128={m_p})")
                else:
                    fail(f"ISSUE-066a: expected proven LUT checks, got lut_given={g_p}, lut_early_exit={e_p}, lut_mask_128={m_p}")
            except Exception as ex:
                fail(f"ISSUE-066a inspect JSON parse error: {ex}")
        else:
            fail(f"ISSUE-066a inspect failed: {ri.stdout[:200]}")

        # Soundness trap 103 tests (MUST NOT over-elide!)
        oob_66a = [
            ("oob_66a_b_plus_1", "allow stdout\nallow alloc\nfn f(lut: [int], s: str) int {\n  given len(lut) >= 256\n  b = str_byte(s, 0)\n  b = b + 200\n  return lut[b]\n}\nrun { lut = ints_new(256); print(f(lut, \"z\")) }\n", 103),
            ("oob_66a_mask_256", "allow stdout\nallow alloc\nfn f(lut: [int], x: int) int {\n  given len(lut) >= 256\n  b = x & 256\n  return lut[b]\n}\nrun { lut = ints_new(256); print(f(lut, 256)) }\n", 103),
            ("oob_66a_mask_neg1", "allow stdout\nallow alloc\nfn f(lut: [int], x: int) int {\n  given len(lut) >= 256\n  b = x & -1\n  return lut[b]\n}\nrun { lut = ints_new(256); print(f(lut, -1)) }\n", 103),
            ("oob_66a_inline_add", "allow stdout\nallow alloc\nfn f(lut: [int], s: str) int {\n  given len(lut) >= 256\n  return lut[str_byte(s, 0) + 1000]\n}\nrun { lut = ints_new(256); print(f(lut, \"a\")) }\n", 103),
            ("oob_66a_if_rebind", "allow stdout\nallow alloc\nfn f(lut: [int], s: str, k: int) int {\n  given len(lut) >= 256\n  b = str_byte(s, 0)\n  if k == 1 { b = 300 }\n  return lut[b]\n}\nrun { lut = ints_new(256); print(f(lut, \"a\", 1)) }\n", 103),
            ("oob_66a_loop_mut", "allow stdout\nallow alloc\nfn f(lut: [int], s: str) int {\n  given len(lut) >= 256\n  b = str_byte(s, 0)\n  i = 0\n  for i < 3 {\n    b = b + 100\n    i += 1\n  }\n  return lut[b]\n}\nrun { lut = ints_new(256); print(f(lut, \"a\")) }\n", 103),
            ("oob_66a_bytes_clear", "allow stdout\nallow alloc\nfn f(lut: bytes, s: str) int {\n  given len(lut) >= 256\n  b = str_byte(s, 0)\n  bytes_clear(lut)\n  return lut[b]\n}\nrun { lut = bytes_zeroed(256); print(f(lut, \"a\")) }\n", 103),
            ("oob_66a_given_violated", "allow stdout\nallow alloc\nfn f(lut: [int], s: str) int {\n  given len(lut) >= 256\n  b = str_byte(s, 0)\n  return lut[b]\n}\nrun { lut = ints_new(100); print(f(lut, \"a\")) }\n", 104),
        ]
        for cname, csrc, exp_rc in oob_66a:
            rc, out, err, _ = build_and_run(td, cname, csrc)
            if rc == exp_rc:
                ok(f"ISSUE-066a soundness: {cname} triggers exact trap {exp_rc}")
            else:
                fail(f"ISSUE-066a soundness: {cname} expected trap {exp_rc}, got rc={rc} out={out!r} err={err!r}")

        # ------------------------------------------------------------------
        # 2. ISSUE-066b: Pre-LHS dead load elision & straight-line store;load
        # ------------------------------------------------------------------
        colds_16 = "\n".join(f"    c{k} = {k + 1}" for k in range(16))
        csum_16 = " + ".join(f"c{k}" for k in range(16))
        src_66b = f"""
allow stdout
allow alloc

record Box {{
    v = 0
}}

pure fn bump(x: int) int {{
    return x + 1
}}

fn wave4_peepholes(a_in: int, b_in: int, c_in: int, d_in: int, arr: [int]) int {{
{colds_16}
    # Force all these locals onto stack spills (beyond 9 AArch64 / 5 x86_64 GPRs)
    a = a_in
    b = b_in
    c = c_in
    d = d_in
    bx = Box(v: 13)
    # Part A: precedence & unary edge cases with pre-LHS skip
    r0 = -a + (b + c)
    r1 = ~a + (b + c)
    r2 = a + b * (c + d)
    r3 = a + b + c
    r4 = 1 + (a * b)
    r5 = a + bx.v
    r6 = a + bump(b)
    r7 = a + -4 * 3
    r8 = a + arr[1]
    # Mutation inside match RHS must NOT skip pre-LHS load!
    m = 10
    r9 = m + (match 1 {{
        1 {{
            m = 99
            5
        }}
        else {{ 0 }}
    }})
    # Part B: straight-line store;load clamping pattern on spilled local
    eff = (a * b) + c
    if eff < 100 {{ eff = 100 }}
    # Adversarial loop back-edge test on spilled local (MUST reload x at loop head!)
    x = 0
    s_loop = 0
    for x < 5 {{
        s_loop = s_loop + x
        x = bump(x)
    }}
    # Adversarial if/else join-point test on spilled local (MUST reload y after join!)
    y = 1
    if a > 0 {{ y = 77 }}
    z = y + 3
    return ({csum_16}) + r0 + r1 + r2 + r3 + r4 + r5 + r6 + r7 + r8 + r9 + eff + s_loop + z + m
}}

run {{
    arr = [5, 11, 22]
    print(wave4_peepholes(3, 4, 5, 6, arr))
}}
"""
        rc, out, err, bp_66b = build_and_run(td, "t66b", src_66b)
        a, b, c, d = 3, 4, 5, 6
        exp_66b = (
            sum(range(1, 17))
            + (-a + (b + c))
            + (~a + (b + c))
            + (a + b * (c + d))
            + (a + b + c)
            + (1 + (a * b))
            + (a + 13)
            + (a + (b + 1))
            + (a + -4 * 3)
            + (a + 11)
            + (10 + 5)  # r9: pre-mutation m=10 + 5
            + 100       # eff = 17 < 100 -> 100
            + 10        # s_loop = 0+1+2+3+4
            + 80        # z = 77 + 3
            + 99        # m after match mutation
        )
        if rc == 0 and out.strip() == str(exp_66b):
            ok(f"ISSUE-066b: pre-LHS skip + match-mutation + store;load clamp + loop-backedge + if-join EXACT ({exp_66b})")
        else:
            fail(f"ISSUE-066b failed: rc={rc} got={out.strip()!r} exp={exp_66b} err={err!r}")

        # ------------------------------------------------------------------
        # 3. ISSUE-066c: SIMD bytes_find_any3 & bytes_find_json_esc
        # ------------------------------------------------------------------
        src_66c = """
allow stdout
allow alloc

pure fn check_pure_simd(s: str) int {
    a = bytes_find_any3(s, 44, 10, 34, 0)
    b = bytes_find_json_esc(s, 0)
    return a + b
}

fn test_any3_and_esc() int {
    errs = 0
    # Empty & tiny lengths (0, 1, 15, 16, 17, 31, 32, 33)
    if bytes_find_any3("", 10, 13, 0, 0) != -1 { errs += 1 }
    if bytes_find_json_esc("", 0) != -1 { errs += 1 }
    if bytes_find_any3("a", 97, 98, 99, 0) != 0 { errs += 1 }
    if bytes_find_any3("a", 97, 98, 99, -5) != 0 { errs += 1 }
    if bytes_find_any3("a", 97, 98, 99, 1) != -1 { errs += 1 }
    if bytes_find_any3("a", 97, 98, 99, 99) != -1 { errs += 1 }
    # Exact boundary positions: 0, 15, 16, 17, 31, 32, 33
    s15 = "0123456789abcde"
    s16 = "0123456789abcdef"
    s33 = "0123456789abcdef0123456789abcdef!"
    if bytes_find_any3(s15, 101, 10, 13, 0) != 14 { errs += 1 }
    if bytes_find_any3(s16, 102, 10, 13, 0) != 15 { errs += 1 }
    if bytes_find_any3(s33, 33, 10, 13, 0) != 32 { errs += 1 }
    if bytes_find_any3(s33, 33, 10, 13, 16) != 32 { errs += 1 }
    if bytes_find_any3(s33, 48, 10, 13, 1) != 16 { errs += 1 }
    if bytes_find_any3(s33, 49, 10, 13, 17) != 17 { errs += 1 }
    if bytes_find_any3(s33, 49, 10, 13, 18) != -1 { errs += 1 }
    # Out-of-range needles: c3 = -1 must NEVER match 0xFF!
    hi = bytes_new(64)
    i = 0
    for i < 64 {
        bytes_push(hi, 128 + (i & 127))
        i += 1
    }
    if bytes_find_any3(hi, 10, 13, -1, 0) != -1 { errs += 1 }
    if bytes_find_any3(hi, -1, 256, -99, 0) != -1 { errs += 1 }
    if bytes_find_any3(hi, -1, 255, 300, 0) != -1 { errs += 1 }
    bytes_set(hi, 17, 255)
    if bytes_find_any3(hi, -1, 255, 300, 0) != 17 { errs += 1 }
    if bytes_find_any3(hi, 10, 13, -1, 0) != -1 { errs += 1 }
    # NUL byte needle (0)
    bytes_set(hi, 31, 0)
    if bytes_find_any3(hi, 10, 13, 0, 0) != 31 { errs += 1 }
    if bytes_find_any3(hi, 10, 13, 0, 32) != -1 { errs += 1 }
    # bytes_find_json_esc: UTF-8 high-bit 0x80..0xFF MUST NOT falsely match < 32!
    utf = bytes_new(64)
    j = 0
    for j < 64 {
        bytes_push(utf, 128 + (j & 127))
        j += 1
    }
    if bytes_find_json_esc(utf, 0) != -1 { errs += 1 }
    if bytes_find_json_esc(utf, -10) != -1 { errs += 1 }
    if bytes_find_json_esc("0123456789abcdef0123456789abcdef", 0) != -1 { errs += 1 }
    # Match '"' (34), '\\' (92), and control bytes 0x00..0x1F across SIMD & scalar tail
    bytes_set(utf, 32, 34)
    if bytes_find_json_esc(utf, 0) != 32 { errs += 1 }
    bytes_set(utf, 17, 92)
    if bytes_find_json_esc(utf, 0) != 17 { errs += 1 }
    if bytes_find_json_esc(utf, 18) != 32 { errs += 1 }
    bytes_set(utf, 15, 31)
    if bytes_find_json_esc(utf, 0) != 15 { errs += 1 }
    bytes_set(utf, 0, 0)
    if bytes_find_json_esc(utf, 0) != 0 { errs += 1 }
    if bytes_find_json_esc(utf, -3) != 0 { errs += 1 }
    # 0x20 (space) and 0x7F (DEL) must NOT match
    sp = bytes_new(40)
    k = 0
    for k < 40 {
        if (k & 1) == 0 { bytes_push(sp, 32) } else { bytes_push(sp, 127) }
        k += 1
    }
    if bytes_find_json_esc(sp, 0) != -1 { errs += 1 }
    # Test all 32 control bytes 0..31 at index 16 (SIMD lane 0 of 2nd chunk) & index 37 (tail)
    cb = 0
    for cb < 32 {
        bytes_set(sp, 16, cb)
        if bytes_find_json_esc(sp, 0) != 16 { errs += 1 }
        bytes_set(sp, 16, 32)
        bytes_set(sp, 37, cb)
        if bytes_find_json_esc(sp, 0) != 37 { errs += 1 }
        bytes_set(sp, 37, 32)
        cb += 1
    }
    # Pure fn call verification
    if check_pure_simd("abc,def\\"ghi") != (3 + 7) { errs += 1 }
    return errs
}

run {
    print(test_any3_and_esc())
}
"""
        rc, out, err, _ = build_and_run(td, "t66c", src_66c)
        if rc == 0 and out.strip() == "0":
            ok("ISSUE-066c: bytes_find_any3 + bytes_find_json_esc (SIMD+tail+UTF8+0..31+sentinels+pure) PASS (0 errs)")
        else:
            fail(f"ISSUE-066c runtime failed: rc={rc} out={out!r} err={err!r}")

        # Pure 0-allow check for bytes_find_any3 & bytes_find_json_esc
        pure_src = """
pure fn scan_pure(s: str) int {
    return bytes_find_any3(s, 44, 10, 13, 0) + bytes_find_json_esc(s, 0)
}
run { _ = scan_pure("hello") }
"""
        p_pure = os.path.join(td, "t66c_pure.spar")
        with open(p_pure, "w", encoding="utf-8") as f:
            f.write(pure_src)
        rp = run_cmd([SPAR, "check", "--strict", p_pure])
        if rp.returncode == 0:
            ok("ISSUE-066c: bytes_find_any3 & bytes_find_json_esc are 100% pure (0 allow)")
        else:
            fail(f"ISSUE-066c pure check failed: {rp.stdout} {rp.stderr}")

        # Secret E0407 & type E0301 diagnostics on both intrinsics
        for dname, dsrc, dcode in [
            ("any3_secret", "allow stdout\nfn f(s: Secret) int { return bytes_find_any3(s, 1, 2, 3, 0) }\nrun { print(0) }\n", "E0407"),
            ("esc_secret", "allow stdout\nfn f(s: Secret) int { return bytes_find_json_esc(s, 0) }\nrun { print(0) }\n", "E0407"),
            ("any3_badty", "allow stdout\nfn f(x: int) int { return bytes_find_any3(x, 1, 2, 3, 0) }\nrun { print(0) }\n", "E0301"),
            ("esc_badty", "allow stdout\nfn f(x: int) int { return bytes_find_json_esc(x, 0) }\nrun { print(0) }\n", "E0301"),
        ]:
            hit, comb = check_diag(td, dname, dsrc, dcode)
            hit_x, comb_x = check_diag(td, dname + "_x64", dsrc, dcode, target="x86_64")
            if hit and hit_x:
                ok(f"ISSUE-066c: {dname} preserves {dcode} (aarch64 + x86_64)")
            else:
                fail(f"ISSUE-066c: {dname} expected {dcode}, a64={hit} x64={hit_x}")

        # Cross-build ALL Wave 4 suites across x86_64, windows-x86_64, windows-arm64, macos-arm64!
        for tgt in ["x86_64", "windows-x86_64", "windows-arm64", "macos-arm64"]:
            all_ok = True
            for sname, ssrc in [("t66a", src_66a), ("t66b", src_66b), ("t66c", src_66c)]:
                rc, out, err, bp = build_and_run(td, f"{sname}_{tgt}", ssrc, target=tgt)
                if rc != 0 or not os.path.exists(bp):
                    fail(f"Cross-build {sname} --target={tgt} failed: rc={rc} err={err[:200]}")
                    all_ok = False
                    break
                if tgt == "windows-x86_64":
                    try:
                        with open(bp, "rb") as f:
                            validate_pe64(f.read())
                    except Exception as ex:
                        fail(f"PE32+ x86_64 validation failed for {sname}: {ex}")
                        all_ok = False
                        break
                elif tgt == "windows-arm64":
                    try:
                        with open(bp, "rb") as f:
                            validate_pe64_arm64(f.read())
                    except Exception as ex:
                        fail(f"PE32+ ARM64 validation failed for {sname}: {ex}")
                        all_ok = False
                        break
            if all_ok:
                ok(f"Cross-target {tgt}: t66a + t66b + t66c build & binary validation PASS")

        # ------------------------------------------------------------------
        # 4. ISSUE-066d: std/kv kv_put_batch + single-pass _kv_hash_no_nul
        # ------------------------------------------------------------------
        kv_dir = os.path.join(td, "kv_test_store")
        os.makedirs(kv_dir, exist_ok=True)
        src_66d = f"""
allow stdout
allow fs.read
allow fs.write
allow alloc

use std/kv allow fs.read, fs.write, alloc

run {{
    dir = "{kv_dir}"
    db = kv_open(dir) catch e {{
        print("OPEN_FAIL")
        exit(1)
    }}
    errs = 0
    # Empty batch -> 0 syscalls, returns live_count (0)
    ek: [str] = seq_new(1)
    ev: [str] = seq_new(1)
    if kv_put_batch(db, ek, ev) != 0 {{ errs += 1 }}
    # Length mismatch -> -1
    k1 = ["a", "b"]
    v1 = ["1"]
    if kv_put_batch(db, k1, v1) != -1 {{ errs += 1 }}
    # NUL key inside batch -> atomic -1, ZERO writes!
    bad_k = bytes_new(4)
    bytes_push(bad_k, 97)
    bytes_push(bad_k, 0)
    bytes_push(bad_k, 98)
    bk = ["ok0", str_slice(bad_k, 0, 3), "ok2"]
    bv = ["v0", "v1", "v2"]
    if kv_put_batch(db, bk, bv) != -1 {{ errs += 1 }}
    if kv_count(db) != 0 {{ errs += 1 }}
    if kv_has(db, "ok0") {{ errs += 1 }}
    # 200-key batch put
    ks: [str] = seq_new(200)
    vs: [str] = seq_new(200)
    for i in 0..200 {{
        push(ks, "k_" + int_to_str(i))
        push(vs, "val_" + int_to_str(i * 10))
    }}
    if kv_put_batch(db, ks, vs) != 200 {{ errs += 1 }}
    if kv_count(db) != 200 {{ errs += 1 }}
    if (kv_get(db, "k_0") or "") != "val_0" {{ errs += 1 }}
    if (kv_get(db, "k_199") or "") != "val_1990" {{ errs += 1 }}
    # Overwrite subset via batch + single delete
    ok_k = ["k_0", "k_50", "k_new"]
    ok_v = ["updated_0", "updated_50", "fresh"]
    if kv_put_batch(db, ok_k, ok_v) != 201 {{ errs += 1 }}
    if kv_delete(db, "k_1") != 200 {{ errs += 1 }}
    # Reopen from WAL & verify exact persistence
    db2 = kv_open(dir) catch e {{
        print("REOPEN_FAIL")
        exit(2)
    }}
    if kv_count(db2) != 200 {{ errs += 1 }}
    if (kv_get(db2, "k_0") or "") != "updated_0" {{ errs += 1 }}
    if (kv_get(db2, "k_50") or "") != "updated_50" {{ errs += 1 }}
    if (kv_get(db2, "k_new") or "") != "fresh" {{ errs += 1 }}
    if kv_has(db2, "k_1") {{ errs += 1 }}
    # Compact to SSTable & reopen again
    if kv_compact(db2) != 200 {{ errs += 1 }}
    db3 = kv_open(dir) catch e {{
        print("REOPEN2_FAIL")
        exit(3)
    }}
    if kv_count(db3) != 200 {{ errs += 1 }}
    if (kv_get(db3, "k_199") or "") != "val_1990" {{ errs += 1 }}
    print(errs)
}}
"""
        rc, out, err, _ = build_and_run(td, "t66d", src_66d)
        if rc == 0 and out.strip() == "0":
            ok("ISSUE-066d: std/kv kv_put_batch + _kv_hash_no_nul (200-key batch, overwrite, WAL+SST reopen, NUL atomicity) PASS")
        else:
            fail(f"ISSUE-066d failed: rc={rc} out={out!r} err={err!r}")

        # ------------------------------------------------------------------
        # 5. Red-Team Regression Tests (#1..#4) — Native + x86_64 Prover/Codegen
        # ------------------------------------------------------------------
        # RT-#1a: call / ~ / builtin MUST NOT inherit stale [0..255] interval!
        src_rt1_check = """
allow stdout
allow alloc

fn bad(x: int) int { return 999999 }

fn rt1_call_oob(lut: [int]) int {
    if len(lut) < 256 { return 0 }
    k = bad(0)
    return lut[k]
}

fn rt1_bitnot_oob(lut: [int], s: bytes) int {
    if len(lut) < 256 or len(s) < 1 { return 0 }
    b = s[0]
    k = ~b
    return lut[k]
}

fn rt1_builtin_oob(lut: [int], b: bytes) int {
    if len(lut) < 256 or len(b) < 8 { return 0 }
    u = bytes_find_byte(b, 65, 0)
    return lut[u]
}

fn rt2_zero_trip_oob(lut: [int], n: int, idx: int) int {
    if len(lut) < 256 { return 0 }
    for _ in 0..n {
        if idx < 0 or idx >= 256 { return 0 }
    }
    return lut[idx]
}

run { print(0) }
"""
        p_rt1c = os.path.join(td, "rt12_check.spar")
        with open(p_rt1c, "w", encoding="utf-8") as f:
            f.write(src_rt1_check)
        for ctgt in [None, "x86_64"]:
            cmd_c = [SPAR, "inspect", "--json", p_rt1c]
            if ctgt:
                cmd_c = [SPAR, "inspect", f"--target={ctgt}", "--json", p_rt1c]
            rc_c = run_cmd(cmd_c)
            try:
                cj = json.loads(rc_c.stdout)
                cfns = {f["name"]: f.get("proven_checks", -1) for f in cj.get("functions", [])}
                # ONLY s[0] in rt1_bitnot_oob (guarded by len(s) >= 1) may be proven (<=1);
                # rt1_call_oob, rt1_builtin_oob, rt2_zero_trip_oob MUST all be 0!
                p_call = cfns.get("rt1_call_oob", -1)
                p_not = cfns.get("rt1_bitnot_oob", -1)
                p_bi = cfns.get("rt1_builtin_oob", -1)
                p_zt = cfns.get("rt2_zero_trip_oob", -1)
            except Exception:
                p_call = p_not = p_bi = p_zt = -1
            if rc_c.returncode == 0 and (p_call == 0 and p_not <= 1 and p_bi == 0 and p_zt == 0):
                ok(f"Red-Team #1/#2 ({ctgt or 'native'}): stale interval / 0-trip loop OOB checks NOT falsely elided (call={p_call}, not={p_not}, bi={p_bi}, zt={p_zt})")
            else:
                fail(f"Red-Team #1/#2 ({ctgt or 'native'}): rc={rc_c.returncode} call={p_call} not={p_not} bi={p_bi} zt={p_zt} err={rc_c.stderr[:160]}")

        # Runtime trap 103 verification for RT-#1 (call, ~b) and RT-#2 (0-trip loop)
        for rt_name, rt_body in [
            ("rt1_call", "k = bad(0)\n    print(lut[k])"),
            ("rt1_not", "s = bytes_new(1)\n    bytes_push(s, 65)\n    b = s[0]\n    k = ~b\n    print(lut[k])"),
            ("rt2_0trip", "idx = 999999\n    n = 0\n    for _ in 0..n { if idx < 0 or idx >= 256 { exit(0) } }\n    print(lut[idx])"),
        ]:
            src_trap = f"""
allow stdout
allow alloc

fn bad(x: int) int {{ return 999999 }}

run {{
    lut = ints_new(256)
    {rt_body}
}}
"""
            rc_t, out_t, err_t, _ = build_and_run(td, rt_name, src_trap)
            if rc_t == 103:
                ok(f"Red-Team {rt_name}: OOB access cleanly traps 103")
            else:
                fail(f"Red-Team {rt_name}: expected trap 103, got rc={rc_t} out={out_t!r} err={err_t!r}")

        # RT-#1b + RT-#3 (`try ... with <cmp>`) + RT-#4 (spilled match/or/catch merge `st[604]`)
        src_rt34 = f"""
allow stdout
allow alloc

fn bad(x: int) int {{ return 999999 }}

fn fail_i() int ! int {{
    fail 42
}}

fn rt3_try_with(x: int) int ! int {{
    err_code = 11
    _ = try fail_i() with err_code == (x + 1)
    return 0
}}

fn rt4_match_spill(sel: int, a: int, c: int) int {{
{colds_16}
    sp = 0
    _ = match sel {{
        1 {{ sp = 11; 1 }}
        2 {{ sp = 22; 2 }}
        else {{ sp = 33; 3 }}
    }}
    z = sp + 5
    call_add = bad(0) + (a + c)
    return ({csum_16}) + z + call_add
}}

run {{
    e1 = 0
    _ = rt3_try_with(10) catch err {{ e1 = err }}
    r1 = rt4_match_spill(1, 1, 2)
    r2 = rt4_match_spill(2, 1, 2)
    print(e1)
    print(r1)
    print(r2)
}}
"""
        rc34, out34, err34, _ = build_and_run(td, "rt34", src_rt34)
        base34 = sum(range(1, 17)) + 999999 + 3
        exp34 = f"42\n{base34 + 16}\n{base34 + 27}"
        if rc34 == 0 and out34.strip() == exp34:
            ok("Red-Team #1b/#3/#4: direct-call st[88..91], try-with precedence, match-merge st[604] EXACT")
        else:
            fail(f"Red-Team #1b/#3/#4 failed: rc={rc34} out={out34.strip()!r} exp={exp34!r} err={err34!r}")

        # Cross-build RT-#3/#4 on x86_64 & windows-x86_64
        for ctgt in ["x86_64", "windows-x86_64"]:
            rc_cx, _, err_cx, bp_cx = build_and_run(td, f"rt34_{ctgt}", src_rt34, target=ctgt)
            if rc_cx == 0 and os.path.exists(bp_cx):
                if ctgt == "windows-x86_64":
                    with open(bp_cx, "rb") as f:
                        validate_pe64(f.read())
                ok(f"Red-Team #1..#4 cross-build --target={ctgt} PASS")
            else:
                fail(f"Red-Team #1..#4 cross-build --target={ctgt} failed: rc={rc_cx} err={err_cx[:200]}")

        print(f"\nSuite #41 (v0.6.9 Perf Wave 4) Summary: {passed} passed, {failed} failed")
        sys.exit(0 if failed == 0 else 1)
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
