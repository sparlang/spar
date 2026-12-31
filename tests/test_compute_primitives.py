#!/usr/bin/env python3
"""Comprehensive regression & adversarial test suite for Compute Primitives:
  - Issue #22: Pure hardware bit-manipulation intrinsics (`bit_popcount`, `bit_clz`, `bit_ctz`, `bit_rotl`, `bit_rotr`)
  - Issue #23: Constant-divisor strength reduction (`x / C`, `x % C` — proven non-negative `/ 2^k`, `% 2^k`, negative `C <= -2`)
  - Issue #24: Pure zero-C `std/bigint` (`U128`, `u64_rem`/`u64_mod_mul`/`u64_mod_pow`/`u64_is_prime`, `BigInt`, `MontCtx`, `bigint_is_probable_prime`)
  - Issue #25: Persistent multi-core Apple Silicon `pthread` worker pool (`_rt_tensor_matmul` + `_rt_par_map`)

Multi-arch safe (Linux ARM64, Linux x86_64, Apple Silicon macOS).
"""

import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))

SYS_OS = platform.system().lower()
SYS_ARCH = platform.machine().lower()
IS_MACOS = SYS_OS == "darwin"
IS_ARM64 = SYS_ARCH in ("arm64", "aarch64")
HOST_TARGET = "macos-arm64" if IS_MACOS else ("aarch64" if IS_ARM64 else "x86_64")

passed = 0
failed = 0


def ok(name):
    global passed
    passed += 1
    print(f"  PASS: {name}")


def fail(name, detail):
    global failed
    failed += 1
    print(f"  FAIL: {name} -- {detail}")


def check(name, cond, detail=""):
    if cond:
        ok(name)
    else:
        fail(name, detail)


def build_and_run(td, name, src_text, sandbox=False, target=None, timeout=30):
    tgt = target or HOST_TARGET
    sp = os.path.join(td, f"{name}.spar")
    ep = os.path.join(td, f"{name}_bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src_text)
    cmd = [SPAR, "build", sp, f"--target={tgt}", "-o", ep]
    if sandbox:
        cmd.append("--sandbox")
    rb = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60)
    if rb.returncode != 0:
        return rb.returncode, rb.stdout, rb.stderr, ep, False
    if tgt != HOST_TARGET:
        return 0, rb.stdout, rb.stderr, ep, True
    rr = subprocess.run([ep], cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    return rr.returncode, rr.stdout, rr.stderr, ep, True


def check_error(td, name, src_text, expected_code, target=None):
    tgt = target or HOST_TARGET
    sp = os.path.join(td, f"{name}.spar")
    ep = os.path.join(td, f"{name}_bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src_text)
    r = subprocess.run([SPAR, "build", sp, f"--target={tgt}", "-o", ep],
                       cwd=ROOT, capture_output=True, text=True, timeout=30)
    combined = r.stdout + "\n" + r.stderr
    check(name, r.returncode != 0 and expected_code in combined,
          f"expected {expected_code}, rc={r.returncode}, out={combined.strip()[:240]}")


def test_issue22_bit_ops(td):
    print("\n[1/4] Issue #22: Hardware Bit-Manipulation Intrinsics")
    src = r'''
allow stdout
allow alloc

pure fn rot_mix(x: int) int {
    return bit_popcount(bit_rotl(x, 13) ^ bit_rotr(x, 7)) + bit_clz(x) + bit_ctz(x)
}

run {
    imin = -9223372036854775807 - 1
    imax = 9223372036854775807
    alt = 6148914691236517205   # 0x5555555555555555
    vals = [0, 1, -1, imin, imax, alt, 42, 1 << 40, -256]
    for i in 0..len(vals) {
        v = vals[i]
        print("b" + int_to_str(i) + "=" +
              int_to_str(bit_popcount(v)) + "," +
              int_to_str(bit_clz(v)) + "," +
              int_to_str(bit_ctz(v)) + "," +
              int_to_str(bit_rotl(v, 0)) + "," +
              int_to_str(bit_rotl(v, 7)) + "," +
              int_to_str(bit_rotl(v, 64)) + "," +
              int_to_str(bit_rotl(v, -5)) + "," +
              int_to_str(bit_rotr(v, 7)) + "," +
              int_to_str(bit_rotr(v, -5)) + "," +
              int_to_str(bit_rotr(bit_rotl(v, 29), 29)))
    }
    # Verify pure fn + par_map compatibility
    xs = ints_new(64)
    for i in 0..64 { ints_set(xs, i, i * 17 + 3) }
    ys = par_map(xs, rot_mix)
    pm_ok = 1
    for i in 0..64 {
        if ys[i] != rot_mix(i * 17 + 3) { pm_ok = 0 }
    }
    print("pm_ok=" + int_to_str(pm_ok))
}
'''
    rc, out, err, ep, built = build_and_run(td, "bit_ops", src, sandbox=IS_MACOS)
    check("bit_ops build & run", built and rc == 0, f"rc={rc} out={out} err={err}")
    if built and rc == 0:
        got = dict(line.split("=", 1) for line in out.strip().splitlines() if "=" in line)
        def u64(v): return v & 0xFFFFFFFFFFFFFFFF
        def s64(u): return u - (1 << 64) if u >= (1 << 63) else u
        def popc(v): return bin(u64(v)).count("1")
        def clz(v):
            u = u64(v)
            return 64 if u == 0 else 64 - u.bit_length()
        def ctz(v):
            u = u64(v)
            return 64 if u == 0 else (u & -u).bit_length() - 1
        def rotl(v, k):
            u = u64(v)
            s = k & 63
            return s64(((u << s) | (u >> ((64 - s) & 63))) & 0xFFFFFFFFFFFFFFFF) if s else v
        def rotr(v, k):
            u = u64(v)
            s = k & 63
            return s64(((u >> s) | (u << ((64 - s) & 63))) & 0xFFFFFFFFFFFFFFFF) if s else v

        vals = [0, 1, -1, -(1 << 63), (1 << 63) - 1, 0x5555555555555555, 42, 1 << 40, -256]
        all_match = True
        for i, v in enumerate(vals):
            exp = ",".join(str(x) for x in [
                popc(v), clz(v), ctz(v),
                rotl(v, 0), rotl(v, 7), rotl(v, 64), rotl(v, -5),
                rotr(v, 7), rotr(v, -5), v,
            ])
            if got.get(f"b{i}") != exp:
                fail(f"bit_ops[{i}] (v={v})", f"got={got.get(f'b{i}')} exp={exp}")
                all_match = False
        if all_match:
            ok("bit_ops exact 64-bit semantics across 9 boundary values")
        check("bit_ops pure fn + par_map", got.get("pm_ok") == "1", f"got={got.get('pm_ok')}")

        # Disassembly verification on macOS arm64: verify hardware NEON cnt/addv + clz + rbit + ror
        if IS_MACOS and shutil.which("otool"):
            d = subprocess.run(["otool", "-tv", ep], capture_output=True, text=True).stdout
            check("bit_ops AArch64 hardware insns (cnt/addv/clz/rbit/ror)",
                  ("cnt.8b" in d or "cnt\t" in d) and "clz\t" in d and "rbit\t" in d and "ror\t" in d,
                  "missing expected AArch64 bit instructions in disassembly")

    # Compile-time type/arity/Secret diagnostics on BOTH a64 and x64 backends!
    for tgt in (HOST_TARGET, "x86_64" if HOST_TARGET != "x86_64" else "aarch64"):
        check_error(td, f"bit_e0301_{tgt}", 'allow stdout\nrun { print(int_to_str(bit_popcount("abc"))) }\n', "E0301", target=tgt)
        check_error(td, f"bit_e0311_{tgt}", 'allow stdout\nrun { print(int_to_str(bit_clz(1, 2))) }\n', "E0311", target=tgt)
        check_error(td, f"bit_e0311_rot_{tgt}", 'allow stdout\nrun { print(int_to_str(bit_rotl(1))) }\n', "E0311", target=tgt)
        check_error(td, f"bit_e0407_{tgt}",
                    'allow stdout\nallow alloc\nrun {\n    s = secret_new(16)\n    print(int_to_str(bit_ctz(s)))\n}\n',
                    "E0407", target=tgt)

    # 5-target cross-compile check
    for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
        _, _, err, _, built_t = build_and_run(td, f"bit_x_{tgt}",
                                              'allow stdout\nrun { print(int_to_str(bit_popcount(42) + bit_clz(8) + bit_ctz(8) + bit_rotl(1, 3) + bit_rotr(8, 1))) }\n',
                                              target=tgt)
        check(f"bit_ops cross-compile --target={tgt}", built_t, err[:160])


def test_issue23_const_div(td):
    print("\n[2/4] Issue #23: Constant-Divisor Strength Reduction")
    src = r'''
allow stdout

pure fn nn_pow2_test(n: int) int {
    s = 0
    for i in 0..n {
        s += (i / 8) + (i % 8) + (i / 64) + (i % 64) + (i / 7) + (i % 7) + (i / 10) + (i % 10)
    }
    return s
}

run {
    imin = -9223372036854775807 - 1
    imax = 9223372036854775807
    xs = [0, 1, -1, 7, -7, 8, -8, 15, -15, 1000000007, -1000000007, imax, imin]
    for i in 0..len(xs) {
        x = xs[i]
        print("d" + int_to_str(i) + "=" +
              int_to_str(x / 2) + "," + int_to_str(x % 2) + "," +
              int_to_str(x / -2) + "," + int_to_str(x % -2) + "," +
              int_to_str(x / 8) + "," + int_to_str(x % 8) + "," +
              int_to_str(x / -8) + "," + int_to_str(x % -8) + "," +
              int_to_str(x / 3) + "," + int_to_str(x % 3) + "," +
              int_to_str(x / -3) + "," + int_to_str(x % -3) + "," +
              int_to_str(x / 7) + "," + int_to_str(x % 7) + "," +
              int_to_str(x / -7) + "," + int_to_str(x % -7) + "," +
              int_to_str(x / 10) + "," + int_to_str(x % 10) + "," +
              int_to_str(x / -10) + "," + int_to_str(x % -10) + "," +
              int_to_str(x / 65521) + "," + int_to_str(x % 65521) + "," +
              int_to_str(x / -65521) + "," + int_to_str(x % -65521) + "," +
              int_to_str(x / -2305843009213693952) + "," + int_to_str(x % -2305843009213693952) + "," +
              int_to_str(x / -2305843009213693951) + "," + int_to_str(x % -2305843009213693951))
    }
    print("nn=" + int_to_str(nn_pow2_test(500)))
}
'''
    rc, out, err, ep, built = build_and_run(td, "const_div", src, sandbox=IS_MACOS)
    check("const_div build & run", built and rc == 0, f"rc={rc} out={out} err={err}")
    if built and rc == 0:
        got = dict(line.split("=", 1) for line in out.strip().splitlines() if "=" in line)
        def cdiv(a, b):
            # Truncation toward zero (C/Spar/Rust signed division)
            q = abs(a) // abs(b)
            return -q if (a < 0) ^ (b < 0) else q
        def cmod(a, b):
            return a - cdiv(a, b) * b

        xs = [0, 1, -1, 7, -7, 8, -8, 15, -15, 1000000007, -1000000007, (1 << 63) - 1, -(1 << 63)]
        divs = [2, -2, 8, -8, 3, -3, 7, -7, 10, -10, 65521, -65521, -(1 << 61), -(1 << 61) + 1]
        all_ok = True
        for i, x in enumerate(xs):
            exp = ",".join(str(v) for d in divs for v in (cdiv(x, d), cmod(x, d)))
            if got.get(f"d{i}") != exp:
                fail(f"const_div[{i}] (x={x})", f"got={got.get(f'd{i}')}\nexp={exp}")
                all_ok = False
        if all_ok:
            ok("const_div exact truncation-toward-zero for +/-2,+/-8,+/-3,+/-7,+/-10,+/-65521 incl. INT64_MIN")
        exp_nn = sum((i // 8) + (i % 8) + (i // 64) + (i % 64) + (i // 7) + (i % 7) + (i // 10) + (i % 10)
                     for i in range(500))
        check("const_div proven non-negative loop", got.get("nn") == str(exp_nn),
              f"got={got.get('nn')} exp={exp_nn}")

    # Verify 1-instruction lsr/and for proven non-negative loop on macOS arm64 (ZERO sdiv!)
    if IS_MACOS and shutil.which("otool"):
        nn_src = r'''
allow stdout
pure fn f(n: int) int {
    s = 0
    for i in 0..n {
        s = (s +% (i / 16)) +% (i % 16)
    }
    return s
}
run { print(int_to_str(f(100))) }
'''
        rc2, out2, _, ep2, b2 = build_and_run(td, "const_div_nn_disasm", nn_src)
        d = subprocess.run(["otool", "-tv", ep2], capture_output=True, text=True)
        # Register allocation may reuse the destination for the shift.
        shift = re.search(r"\blsr\s+x\d+,\s*x\d+,\s*#(?:0x)?4\b", d.stdout)
        mask = re.search(r"\band\s+x\d+,\s*x\d+,\s*#(?:0xf|15)\b", d.stdout)
        check("const_div proven non-negative emits lsr/and with 0 sdiv",
              b2 and rc2 == 0 and out2.strip() == str(sum(i // 16 + i % 16 for i in range(100)))
              and d.returncode == 0 and shift and mask and not re.search(r"\bsdiv\b", d.stdout),
              f"expected correct sum, lsr #4 + and #0xf and zero sdiv, got {out2!r} {d.stderr}")

    # Verify x / -1 and x % -1 stay on the unreduced path and compute exact results
    rc_m1, out_m1, err_m1, _, b_m1 = build_and_run(
        td, "const_div_neg1",
        'allow stdout\nrun {\n    a = 42\n    b = -42\n    print(int_to_str(a / -1) + "," + int_to_str(b / -1) + "," + int_to_str(a % -1) + "," + int_to_str(b % -1))\n}\n',
    )
    check("const_div d == -1 exact", b_m1 and rc_m1 == 0 and out_m1.strip() == "-42,42,0,0",
          f"rc={rc_m1} out={out_m1!r} err={err_m1}")

    # Verify x / 0 still produces compile-time E0604
    check_error(td, "const_div_zero", 'allow stdout\nrun { x = 10\n print(int_to_str(x / 0)) }\n', "E0604")

    # 5-target cross-compile check
    for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
        _, _, err, _, built_t = build_and_run(td, f"cdiv_x_{tgt}",
                                              'allow stdout\nrun { x = -123456\n print(int_to_str((x / -7) + (x % -8))) }\n',
                                              target=tgt)
        check(f"const_div cross-compile --target={tgt}", built_t, err[:160])


def test_issue24_std_bigint(td):
    print("\n[3/4] Issue #24: Pure Zero-C std/bigint")
    # Strict check std/bigint.spar itself
    rc_chk = subprocess.run([SPAR, "check", "--strict", "std/bigint.spar"],
                            cwd=ROOT, capture_output=True, text=True)
    check("std/bigint.spar passes spar check --strict", rc_chk.returncode == 0,
          (rc_chk.stdout + rc_chk.stderr).strip())

    src = r'''
allow stdout
allow alloc

use std/bigint allow alloc

run {
    p61 = 2305843009213693951
    u_prime = -59               # 2^64 - 59 (largest 64-bit prime)
    u_carm = 341550071728321    # strong pseudoprime to first 7 prime bases

    # U128 arithmetic
    m128 = u128_mul64(1000000000000, 1000000000000)
    a128 = u128_add(m128, u128_from_int(42))
    s128 = u128_sub(a128, m128)
    print("u128_ok=" + int_to_str(u128_eq(s128, u128_from_int(42))))

    # Full unsigned 64-bit modular arithmetic & deterministic primality
    print("u64_mod_mul=" + int_to_str(u64_mod_mul(1234567890123456789, 987654321098765432, p61)))
    print("u64_mod_pow=" + int_to_str(u64_mod_pow(123456789, 987654321, p61)))
    print("u64_hi_mul=" + int_to_str(u64_mod_mul(-100, -200, u_prime)))
    print("u64_hi_pow=" + int_to_str(u64_mod_pow(5, 1000000007, u_prime)))
    print("primes=" +
          int_to_str(u64_is_prime(u_prime)) + "," +
          int_to_str(u64_is_prime(p61)) + "," +
          int_to_str(u64_is_prime(2)) + "," +
          int_to_str(u64_is_prime(u_carm)) + "," +
          int_to_str(u64_is_prime(561)) + "," +
          int_to_str(u64_is_prime(1729)) + "," +
          int_to_str(u64_is_prime(0)) + "," +
          int_to_str(u64_is_prime(1)))

    # INT64_MIN / INT64_MAX BigInt conversions
    imin = -9223372036854775807 - 1
    imax = 9223372036854775807
    bi_min = bigint_from_int(imin)
    bi_max = bigint_from_int(imax)
    print("bi_min=" + bigint_to_str(bi_min))
    print("bi_min_hex=" + bigint_to_hex(bi_min))
    print("bi_prod=" + bigint_to_str(bigint_mul(bi_min, bi_max)))

    # 256-bit / 512-bit BigInt + Montgomery CIOS + Miller-Rabin
    s1 = "115792089237316195423570985008687907853269984665640564039457584007908834671663"
    s2 = "98765432109876543210987654321098765432109876543210987654321098765432109876543"
    s3 = "-12345678901234567890123456789012345678901234567890"
    a = bigint_from_str(s1) or bigint_zero()
    b = bigint_from_str(s2) or bigint_zero()
    c = bigint_from_str(s3) or bigint_zero()

    print("add=" + bigint_to_str(bigint_add(a, b)))
    print("sub=" + bigint_to_str(bigint_sub(a, b)))
    print("mul=" + bigint_to_str(bigint_mul(a, b)))
    print("div_neg=" + bigint_to_str(bigint_div(c, bigint_from_int(97)) or bigint_zero()))
    print("mod_neg=" + bigint_to_str(bigint_mod(c, bigint_from_int(97)) or bigint_zero()))
    print("shl=" + bigint_to_str(bigint_shl(b, 73)))
    print("shr=" + bigint_to_str(bigint_shr(a, 73)))
    print("gcd=" + bigint_to_str(bigint_gcd(bigint_mul(a, bigint_from_int(42)), bigint_mul(a, bigint_from_int(70)))))
    inv = bigint_mod_inv(b, a) or bigint_zero()
    print("inv_chk=" + bigint_to_str(bigint_mod(bigint_mul(inv, b), a) or bigint_zero()))
    mp = bigint_mod_pow(b, bigint_from_int(65537), a) or bigint_zero()
    print("mod_pow=" + bigint_to_str(mp))

    mctx = mont_ctx(a) or MontCtx(mod_n: bigint_one(), k: 1, n0_inv: 1, r2: bigint_one())
    print("mont_pow=" + bigint_to_str(mont_pow(mctx, b, bigint_from_int(65537)) or bigint_zero()))

    m89 = bigint_sub(bigint_shl(bigint_one(), 89), bigint_one())
    m107 = bigint_sub(bigint_shl(bigint_one(), 107), bigint_one())
    m127 = bigint_sub(bigint_shl(bigint_one(), 127), bigint_one())
    comp = bigint_mul(m89, m107)
    print("bi_primes=" +
          int_to_str(bigint_is_probable_prime(m89, 10)) + "," +
          int_to_str(bigint_is_probable_prime(m107, 10)) + "," +
          int_to_str(bigint_is_probable_prime(m127, 10)) + "," +
          int_to_str(bigint_is_probable_prime(a, 10)) + "," +
          int_to_str(bigint_is_probable_prime(comp, 10)))

    # Error paths & Red-Team boundary cases
    bad_str = bigint_from_str("123xyz") or bigint_from_int(-999)
    bad_hex_u = bigint_from_str("0x_") or bigint_from_int(-998)
    bad_hex_nu = bigint_from_str("-0x___") or bigint_from_int(-997)
    bad_empty = bigint_from_str("") or bigint_from_int(-996)
    bad_sign = bigint_from_str("-") or bigint_from_int(-995)
    neg_zero = bigint_from_str("-0") or bigint_from_int(-994)
    neg_hex_zero = bigint_from_str("-0x0") or bigint_from_int(-993)
    div0 = bigint_div(a, bigint_zero()) or bigint_from_int(-888)
    even_m = mont_ctx(bigint_from_int(100)) or MontCtx(mod_n: bigint_zero(), k: 0, n0_inv: 0, r2: bigint_zero())
    inv_neg = bigint_mod_inv(bigint_from_int(-3), bigint_from_int(11)) or bigint_from_int(-777)
    inv_zero = bigint_mod_inv(bigint_zero(), bigint_from_int(11)) or bigint_from_int(-776)
    inv_ncop = bigint_mod_inv(bigint_from_int(6), bigint_from_int(9)) or bigint_from_int(-775)
    inv_badm = bigint_mod_inv(bigint_from_int(3), bigint_one()) or bigint_from_int(-774)
    print("errs=" + bigint_to_str(bad_str) + "," + bigint_to_str(div0) + "," + int_to_str(even_m.k))
    print("rt_parse=" + bigint_to_str(bad_hex_u) + "," + bigint_to_str(bad_hex_nu) + "," +
          bigint_to_str(bad_empty) + "," + bigint_to_str(bad_sign) + "," +
          bigint_to_str(neg_zero) + "," + bigint_to_str(neg_hex_zero))
    print("rt_inv=" + bigint_to_str(inv_neg) + "," + bigint_to_str(inv_zero) + "," +
          bigint_to_str(inv_ncop) + "," + bigint_to_str(inv_badm))
    print("rt_u64=" + int_to_str(u64_rem(42, 0)) + "," + int_to_str(u64_rem(42, 1)) + "," +
          int_to_str(u64_mod_mul(5, 7, 0)) + "," + int_to_str(u64_mod_pow(5, 0, 17)) + "," +
          int_to_str(u64_is_prime(-1)) + "," + int_to_str(u64_is_prime(imin)))
    print("rt_bip=" +
          int_to_str(bigint_is_probable_prime(bigint_zero(), 10)) + "," +
          int_to_str(bigint_is_probable_prime(bigint_one(), 10)) + "," +
          int_to_str(bigint_is_probable_prime(bigint_from_int(2), 10)) + "," +
          int_to_str(bigint_is_probable_prime(bigint_from_int(3), 10)) + "," +
          int_to_str(bigint_is_probable_prime(bigint_from_int(-5), 10)) + "," +
          int_to_str(bigint_is_probable_prime(bigint_from_int(4), 10)) + "," +
          int_to_str(bigint_is_probable_prime(bigint_from_int(9), 10)) + "," +
          int_to_str(bigint_is_probable_prime(bigint_from_int(25), 10)) + "," +
          int_to_str(bigint_is_probable_prime(bigint_from_int(97), 10)) + "," +
          int_to_str(bigint_is_probable_prime(bigint_from_int(101), 10)))
}
'''
    rc, out, err, _, built = build_and_run(td, "std_bigint", src, sandbox=IS_MACOS)
    check("std/bigint build & run under sandbox", built and rc == 0, f"rc={rc} out={out} err={err}")
    if built and rc == 0:
        got = dict(line.split("=", 1) for line in out.strip().splitlines() if "=" in line)
        p61 = (1 << 61) - 1
        u_prime = (1 << 64) - 59
        def to_i64(u):
            u &= (1 << 64) - 1
            return u - (1 << 64) if u >= (1 << 63) else u
        s1 = 115792089237316195423570985008687907853269984665640564039457584007908834671663
        s2 = 98765432109876543210987654321098765432109876543210987654321098765432109876543
        s3 = -12345678901234567890123456789012345678901234567890
        imin, imax = -(1 << 63), (1 << 63) - 1
        exp = {
            "u128_ok": "1",
            "u64_mod_mul": str((1234567890123456789 * 987654321098765432) % p61),
            "u64_mod_pow": str(pow(123456789, 987654321, p61)),
            "u64_hi_mul": str(to_i64((((1 << 64) - 100) * ((1 << 64) - 200)) % u_prime)),
            "u64_hi_pow": str(to_i64(pow(5, 1000000007, u_prime))),
            "primes": "1,1,1,0,0,0,0,0",
            "bi_min": str(imin),
            "bi_min_hex": "-0x8000000000000000",
            "bi_prod": str(imin * imax),
            "add": str(s1 + s2),
            "sub": str(s1 - s2),
            "mul": str(s1 * s2),
            "div_neg": str(-((-s3) // 97)),
            "mod_neg": str(-((-s3) % 97)),
            "shl": str(s2 << 73),
            "shr": str(s1 >> 73),
            "gcd": str(math.gcd(s1 * 42, s1 * 70)),
            "inv_chk": "1",
            "mod_pow": str(pow(s2, 65537, s1)),
            "mont_pow": str(pow(s2, 65537, s1)),
            "bi_primes": "1,1,1,1,0",
            "errs": "-999,-888,0",
            "rt_parse": "-998,-997,-996,-995,0,0",
            "rt_inv": "7,-776,-775,-774",
            "rt_u64": "0,0,0,1,0,0",
            "rt_bip": "0,0,1,1,0,0,0,0,1,1",
        }
        mism = [f"{k}: got={got.get(k)!r} exp={v!r}" for k, v in exp.items() if got.get(k) != v]
        check("std/bigint 22 bit-exact arithmetic/Montgomery/Miller-Rabin checks vs Python",
              len(mism) == 0, "; ".join(mism[:4]))

    # Cross-compile std/bigint across all 5 targets
    for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
        _, _, err, _, built_t = build_and_run(td, f"bi_x_{tgt}",
                                              'allow stdout\nallow alloc\nuse std/bigint allow alloc\nrun { print(bigint_to_str(bigint_mul(bigint_from_int(123456789), bigint_from_int(987654321)))) }\n',
                                              target=tgt)
        check(f"std/bigint cross-compile --target={tgt}", built_t, err[:160])


def test_issue25_worker_pool(td):
    print("\n[4/4] Issue #25: Persistent Multi-Core Worker Pool (par_map + Tensor @)")
    src = r'''
allow stdout
allow alloc
allow clock

pure fn mix_hash(x: int) int {
    h = (x *% 6364136223846793005) +% 1442695040888963407
    h = bit_rotl(h, 17) ^ (h >> 23)
    return bit_popcount(h) + (h & 0xFFFF)
}

run {
    # 1. 100x repeated par_map (8,192 elements)
    n = 8192
    xs = ints_new(n)
    for i in 0..n { ints_set(xs, i, i + 1) }
    exp_sum = 0
    for i in 0..n { exp_sum += mix_hash(i + 1) }
    ok_pm = 1
    for _r in 0..100 {
        ys = par_map(xs, mix_hash)
        s = 0
        for i in 0..n { s += ys[i] }
        if s != exp_sum { ok_pm = 0 }
    }
    print("pm100=" + int_to_str(ok_pm))

    # 2. 50x repeated Tensor @ (64x64) + odd shape (67x53 @ 53x71) + 10x 256x256
    a64 = tensor_fill(64, 64, 1.5)
    b64 = tensor_fill(64, 64, 2.0)
    ok_mm = 1
    for _r in 0..50 {
        c64 = a64 @ b64
        v = tensor_get(c64, 63, 63)
        if v < 191.99 or v > 192.01 { ok_mm = 0 }
    }
    ao = tensor_fill(67, 53, 1.0)
    bo = tensor_fill(53, 71, 3.0)
    co = ao @ bo
    if tensor_get(co, 66, 70) < 158.99 or tensor_get(co, 66, 70) > 159.01 { ok_mm = 0 }

    # Thin/tall boundary shapes right at the M=16/17 multi-core threshold
    a16 = tensor_fill(16, 1024, 0.5)
    b16 = tensor_fill(1024, 16, 2.0)
    c16 = a16 @ b16
    if tensor_get(c16, 15, 15) < 1023.99 or tensor_get(c16, 15, 15) > 1024.01 { ok_mm = 0 }
    a17 = tensor_fill(17, 1024, 0.5)
    b17 = tensor_fill(1024, 17, 2.0)
    c17 = a17 @ b17
    if tensor_get(c17, 16, 16) < 1023.99 or tensor_get(c17, 16, 16) > 1024.01 { ok_mm = 0 }

    a256 = tensor_fill(256, 256, 0.5)
    b256 = tensor_fill(256, 256, 0.25)
    for _r in 0..10 {
        c256 = a256 @ b256
        if tensor_get(c256, 255, 255) < 31.99 or tensor_get(c256, 255, 255) > 32.01 { ok_mm = 0 }
    }
    print("mm_ok=" + int_to_str(ok_mm))

    # 3. 5 ms idle transition -> wake -> interleaved par_map
    t0 = clock_ns()
    for (clock_ns() - t0) < 5000000 { }
    ys2 = par_map(xs, mix_hash)
    s2 = 0
    for i in 0..n { s2 += ys2[i] }
    ok_wake = 0
    if s2 == exp_sum { ok_wake = 1 }
    print("wake_ok=" + int_to_str(ok_wake))
}
'''
    rc, out, err, ep, built = build_and_run(td, "worker_pool", src, sandbox=IS_MACOS)
    check("worker_pool build & run (100x par_map + 50x mm64 + odd + 10x mm256 + idle-wake)",
          built and rc == 0, f"rc={rc} out={out} err={err}")
    if built and rc == 0:
        got = dict(line.split("=", 1) for line in out.strip().splitlines() if "=" in line)
        check("worker_pool par_map 100x exact", got.get("pm100") == "1", f"got={got}")
        check("worker_pool Tensor @ 64x64 + odd + 256x256 exact", got.get("mm_ok") == "1", f"got={got}")
        check("worker_pool idle-sleep -> wake -> interleaved par_map exact", got.get("wake_ok") == "1", f"got={got}")
        if IS_MACOS and shutil.which("otool"):
            libs = subprocess.run(["otool", "-L", ep], capture_output=True, text=True).stdout
            check("worker_pool Mach-O links ONLY /usr/lib/libSystem.B.dylib",
                  "/usr/lib/libSystem.B.dylib" in libs and libs.count(".dylib") == 1, libs)


def main():
    print(f"=== SparLang Compute Primitives Suite (#22-#25) [{HOST_TARGET}] ===")
    td = tempfile.mkdtemp(prefix="spar_compute_prim_")
    try:
        test_issue22_bit_ops(td)
        test_issue23_const_div(td)
        test_issue24_std_bigint(td)
        test_issue25_worker_pool(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nResult: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
