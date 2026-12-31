#!/usr/bin/env python3
"""v0.6 Core 10x Runtime Speed Sprint regression suite (Pass A, B, C)."""

import os
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
IS_MACOS = platform.system().lower() == "darwin"
HOST_TARGET = "macos-arm64" if IS_MACOS else ("aarch64" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64")

PASSED = 0
FAILED = 0


def check(name, cond, detail=""):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  [PASS] {name}")
    else:
        FAILED += 1
        print(f"  [FAIL] {name}" + (f": {detail}" if detail else ""))


def build_and_run(td, name, src, expect_rc=0, extra_args=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    args = list(extra_args or [])
    if not any(a.startswith("--target=") for a in args):
        args.append(f"--target={HOST_TARGET}")
    cmd = [SPAR, "build", sp, "-o", bp] + args
    b = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60)
    if b.returncode != 0:
        return b.returncode, b.stdout, b.stderr, False
    r = subprocess.run([bp], cwd=ROOT, capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout, r.stderr, True


def check_compile_error(td, name, src, code_str):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    b = subprocess.run([SPAR, "build", f"--target={HOST_TARGET}", sp, "-o", bp], cwd=ROOT, capture_output=True, text=True, timeout=60)
    comb = b.stdout + b.stderr
    check(name, b.returncode != 0 and code_str in comb, f"rc={b.returncode} out={comb.strip()[:200]}")


def main():
    td = tempfile.mkdtemp(prefix="spar_v06_core_speed_")
    try:
        # 1. d8..d15 callee-saved preservation across nested/recursive calls + NEON matmul
        rc, out, err, built = build_and_run(td, "fp_callee_save", """allow stdout
allow alloc

fn inner_clobber(x: float, y: float, depth: int) float {
    a = x * 1.5 + y * 0.25
    b = x * 0.75 - y * 0.5
    c = a * b + 1.0
    d = c - a * 0.5
    e = d + b * 2.0
    f = e * 0.5 + 0.125
    g = f - 0.0625
    if depth > 0 {
        return inner_clobber(a, b, depth - 1) + g - g
    }
    return a + b + c + d + e + f + g
}

fn outer_fp(n: int) float {
    f0 = 1.0
    f1 = 2.0
    f2 = 3.0
    f3 = 4.0
    f4 = 5.0
    f5 = 6.0
    f6 = 7.0
    f7 = 8.0
    f8 = 9.0
    f9 = 10.0
    t1 = tensor_fill(8, 8, 1.5)
    t2 = tensor_fill(8, 8, 2.0)
    for i in 0..n {
        z = inner_clobber(f0, f1, 3)
        t3 = t1 @ t2
        if z < -999999999.0 {
            f0 = tensor_get(t3, 0, 0)
        }
    }
    return f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7 + f8 + f9
}

run {
    print(outer_fp(5))
}
""")
        check("fp_d8_d15_callee_save_and_neon", built and rc == 0 and out.strip() == "55.0", f"rc={rc} out={out!r} err={err!r}")

        # 2. Self-referential FP assignment, compound ops, unary -, parens, `as int` postfix
        rc, out, err, built = build_and_run(td, "fp_self_ref_and_ops", """allow stdout
fn test_ops() int {
    a = 2.0
    b = 3.0
    c = 4.0
    # Self-reference AFTER complex subexpr must read OLD `a`
    a = (b * c) + a
    # a = 14.0
    b += a * 0.5
    # b = 10.0
    c -= (b - 2.0) / 4.0
    # c = 2.0
    c *= -a + 16.0
    # c = 2.0 * 2.0 = 4.0
    x: float = ((a + b) / c) * 2.0
    # x = (24.0 / 4.0) * 2.0 = 12.0
    k = (((x - 2.0) / 2.0) * 7.0) as int
    # k = 35
    return k
}
run {
    print(test_ops())
}
""")
        check("fp_self_ref_compound_and_as_int", built and rc == 0 and out.strip() == "35", f"rc={rc} out={out!r} err={err!r}")

        # 3. Block-scoped local slot reuse between float and int (st[516] bitmask coherence)
        rc, out, err, built = build_and_run(td, "fp_slot_reuse", """allow stdout
fn reuse(flag: int) int {
    out = 0
    if flag == 1 {
        a = 1.5
        b = 2.5
        c = a * b + 0.25
        out = (c * 4.0) as int
    }
    if flag == 1 {
        a = 10
        b = 20
        c = a + b
        out += c
    }
    if flag == 1 {
        x = 3.5
        y = 4.5
        out += (x + y) as int
    }
    return out
}
run {
    print(reuse(1))
}
""")
        check("fp_int_block_slot_reuse", built and rc == 0 and out.strip() == "54", f"rc={rc} out={out!r} err={err!r}")

        # 4. IEEE-754 edge cases (NaN, -0.0, +/-Inf) + E0301 mixed float/int error preserved
        rc, out, err, built = build_and_run(td, "fp_ieee754", """allow stdout
fn test_ieee() int {
    z = 0.0
    nz = -z
    pinf = 1.0 / z
    ninf = 1.0 / nz
    nan = z / z
    ok = 0
    if pinf > 1000000.0 { ok += 1 }
    if ninf < -1000000.0 { ok += 2 }
    if not (nan == nan) { ok += 4 }
    if nan != nan { ok += 8 }
    return ok
}
run {
    print(test_ieee())
}
""")
        check("fp_ieee754_nan_negzero_inf", built and rc == 0 and out.strip() == "15", f"rc={rc} out={out!r} err={err!r}")
        check_compile_error(td, "fp_mixed_e0301", "allow stdout\nrun {\n    x = 1.5 + 2\n    print(x)\n}\n", "E0301")

        # 5. Inline tensor_get, fast-path CoW tensor_set, and OOB trap 103
        rc, out, err, built = build_and_run(td, "tensor_inline_cow", """allow stdout
allow alloc
run {
    t1 = tensor_zeros(4, 5)
    for r in 0..4 {
        for c in 0..5 {
            tensor_set(t1, r, c, ((r * 10 + c) as float) + 0.5)
        }
    }
    t2 = tensor_clone(t1)
    # Must trigger CoW detach on t2 without mutating t1!
    tensor_set(t2, 2, 3, 999.25)
    # Subsequent unique writes on t2 take fast path!
    tensor_set(t2, 0, 0, tensor_get(t2, 2, 3) + 0.75)
    v1 = tensor_get(t1, 2, 3)
    v2 = tensor_get(t2, 2, 3)
    v3 = tensor_get(t2, 0, 0)
    print(v1)
    print(v2)
    print(v3)
}
""")
        lines = [l.strip() for l in out.strip().splitlines()]
        check("tensor_inline_get_set_cow", built and rc == 0 and lines == ["23.5", "999.25", "1000.0"], f"rc={rc} lines={lines} err={err!r}")

        for tag, r_idx, c_idx in [("neg_r", "-1", "0"), ("oob_r", "4", "0"), ("neg_c", "0", "-1"), ("oob_c", "0", "5")]:
            rc, out, err, built = build_and_run(td, f"tensor_get_{tag}", f"""allow stdout
allow alloc
run {{
    t = tensor_zeros(4, 5)
    x = tensor_get(t, {r_idx}, {c_idx}) + 1.0
    print(x)
}}
""")
            check(f"tensor_get_oob_trap103_{tag}", built and rc == 103, f"rc={rc}")

            rc, out, err, built = build_and_run(td, f"tensor_set_{tag}", f"""allow stdout
allow alloc
run {{
    t = tensor_zeros(4, 5)
    tensor_set(t, {r_idx}, {c_idx}, 1.0)
    print(0)
}}
""")
            check(f"tensor_set_oob_trap103_{tag}", built and rc == 103, f"rc={rc}")

        # 6. [float] direct FP indexing + OOB trap 103
        rc, out, err, built = build_and_run(td, "float_seq_idx", """allow stdout
fn dot_f(xs: [float], ys: [float]) float {
    s = 0.0
    n = len(xs)
    for i in 0..n {
        s += xs[i] * ys[i]
    }
    return s + xs[0]
}
run {
    a = [1.5, 2.0, 3.5]
    b = [2.0, 4.0, 2.0]
    print(dot_f(a, b))
}
""")
        check("float_seq_direct_index", built and rc == 0 and out.strip() == "19.5", f"rc={rc} out={out!r} err={err!r}")

        rc, out, err, built = build_and_run(td, "float_seq_oob", """allow stdout
run {
    a = [1.5, 2.0]
    i = 2
    x = a[i] + 1.0
    print(x)
}
""")
        check("float_seq_oob_trap103", built and rc == 103, f"rc={rc}")

        # 7. Zero-spill nested integer expressions, bit_rotr/bit_rotl, and E0201 preservation
        rc, out, err, built = build_and_run(td, "int_expr_and_rot", """allow stdout
fn test_int() int {
    a = 0x123456789ABCDEF0
    b = 0x0FEDCBA987654321
    c = 0x55AA55AA55AA55AA
    d = 0x33CC33CC33CC33CC
    e = ((a +% b) *% (c +% d)) +% ((a ^ c) +% (b ^ d))
    r1 = bit_rotr(a, 16)
    r2 = bit_rotl(r1, 16)
    r3 = bit_rotr(a, 0)
    r4 = (bit_rotr(c, 7) ^ bit_rotl(d, 13)) ^ (~e)
    sh = 16
    r5 = bit_rotl(bit_rotr(a, sh), sh)
    ok = 0
    if r2 == a { ok += 1 }
    if r3 == a { ok += 2 }
    if r5 == a { ok += 4 }
    if r4 != 0 { ok += 8 }
    return ok
}
run {
    print(test_int())
}
""")
        check("int_expr_zero_spill_and_bit_rot", built and rc == 0 and out.strip() == "15", f"rc={rc} out={out!r} err={err!r}")

        check_compile_error(td, "e0201_add_bit", "allow stdout\nrun {\n    a = 1\n    b = 2\n    c = 3\n    print(a +% b & c)\n}\n", "E0201")
        check_compile_error(td, "e0201_bit_add", "allow stdout\nrun {\n    a = 1\n    b = 2\n    c = 3\n    print(a ^ b +% c)\n}\n", "E0201")

        # 8. Tiny leaf pure fn inliner: shadowing, recursion guard, checked overflow trap 101, 1..10-arg calls
        rc, out, err, built = build_and_run(td, "leaf_inline_edges", """allow stdout
pure fn mix(x: int, y: int) int {
    return ((x ^ y) +% (x *% 31)) ^ (y >> 3)
}
pure fn clamp_i(v: int, lo: int, hi: int) int {
    if v < lo { return lo }
    if v > hi { return hi }
    return v
}
pure fn rec_sum(n: int) int {
    if n <= 0 { return 0 }
    return n + rec_sum(n - 1)
}
pure fn sum9(a: int, b: int, c: int, d: int, e: int, f: int, g: int, h: int, i: int) int {
    return a + b + c + d + e + f + g + h + i
}
pure fn sum8(a: int, b: int, c: int, d: int, e: int, f: int, g: int, h: int) int {
    return a + b + c + d + e + f + g + h
}
run {
    # Caller locals intentionally share names `x`, `y`, `v`, `lo`, `hi` with inlined leaf params!
    x = 777
    y = 888
    v = 999
    lo = 111
    hi = 222
    m = mix(10, 20)
    c1 = clamp_i(5, 10, 20)
    c2 = clamp_i(25, 10, 20)
    c3 = clamp_i(15, 10, 20)
    r = rec_sum(10)
    s8 = sum8(1, 2, 3, 4, 5, 6, 7, 8)
    s9 = sum9(1, 2, 3, 4, 5, 6, 7, 8, 9)
    print(x + y + v + lo + hi)
    print(c1 + c2 + c3)
    print(r)
    print(s8)
    print(s9)
    print(m)
}
""")
        lines = [l.strip() for l in out.strip().splitlines()]
        # mix(10, 20) = ((10^20) + 310) ^ (20>>3) = (30 + 310) ^ 2 = 340 ^ 2 = 342
        check("leaf_inline_shadow_rec_8_9_args", built and rc == 0 and lines == ["2997", "45", "55", "36", "45", "342"], f"rc={rc} lines={lines} err={err!r}")

        rc, out, err, built = build_and_run(td, "leaf_inline_ovf", """allow stdout
pure fn add_chk(a: int, b: int) int {
    return a + b
}
run {
    big = 9223372036854775807
    print(add_chk(big, 1))
}
""")
        check("leaf_inline_checked_overflow_trap101", built and rc == 101, f"rc={rc}")

        # 9. Crypto RFC bit-exact vectors (SHA-256, SHA-512, BLAKE3, SHA-3, ChaCha20, X25519, Ed25519)
        rc, out, err, built = build_and_run(td, "crypto_rfc_vectors", """allow stdout
allow alloc
use std/crypto allow alloc
run {
    abc = str_to_bytes("abc")
    print(bytes_to_hex(sha256_bytes(abc)))
    print(bytes_to_hex(sha512_bytes(abc)))
    print(bytes_to_hex(sha3_256_bytes(abc)))
    print(bytes_to_hex(blake3_bytes(abc)))
    seed = bytes_new(32)
    for i in 0..32 { bytes_push(seed, (i *% 7 +% 3) & 255) }
    pk = ed25519_public_key(seed)
    sig = ed25519_sign(seed, abc)
    ok1 = ed25519_verify(pk, abc, sig)
    bad = str_to_bytes("abd")
    ok2 = ed25519_verify(pk, bad, sig)
    if ok1 and (not ok2) { print("ed25519_ok") }
    else { print("ed25519_fail") }
    # RFC 7748 X25519 scalar*base vector
    sk = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bp = hex_to_bytes("0900000000000000000000000000000000000000000000000000000000000000")
    print(bytes_to_hex(x25519(sk, bp)))
}
""")
        lines = [l.strip() for l in out.strip().splitlines()]
        exp_sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        exp_sha512 = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        exp_sha3 = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        exp_b3 = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        exp_x25519 = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        check(
            "crypto_rfc_vectors_exact",
            built and rc == 0 and len(lines) == 6
            and lines[0] == exp_sha256
            and lines[1] == exp_sha512
            and lines[2] == exp_sha3
            and lines[3] == exp_b3
            and lines[4] == "ed25519_ok"
            and lines[5] == exp_x25519,
            f"rc={rc} lines={lines} err={err!r}",
        )

        # 10. 5-target cross-build verification
        cross_src = """allow stdout
allow alloc
use std/crypto allow alloc
pure fn mix(x: int, y: int) int {
    return ((x ^ y) +% (x *% 31)) ^ (y >> 3)
}
fn work(n: int) float {
    a = 1.25
    b = 0.75
    t = tensor_fill(4, 4, 2.0)
    for i in 0..n {
        a = a * 0.5 + b * 0.25 + tensor_get(t, 0, 0)
        tensor_set(t, 0, 0, a)
    }
    return a
}
run {
    print(mix(12, 34))
    print(work(3))
    print(len(sha256_bytes(str_to_bytes("abc"))))
}
"""
        cross_sp = os.path.join(td, "cross5.spar")
        with open(cross_sp, "w", encoding="utf-8") as f:
            f.write(cross_src)
        for tgt in ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
            out_bin = os.path.join(td, f"cross5_{tgt}")
            b = subprocess.run([SPAR, "build", f"--target={tgt}", cross_sp, "-o", out_bin], cwd=ROOT, capture_output=True, text=True, timeout=60)
            check(f"cross_build_{tgt}", b.returncode == 0 and os.path.exists(out_bin) and os.path.getsize(out_bin) > 500, b.stderr[:200])

        # 11. Red-Team audit regressions: parens st[35] reset + compound FP W1001 + token-0 leaf inline
        rt_sp = os.path.join(td, "rt_w1001.spar")
        with open(rt_sp, "w", encoding="utf-8") as f:
            f.write("""pure fn first_tok_leaf(a: int, b: int) int {
    return (a +% b) ^ 7
}
fn check_fp_w1001() int {
    x = 1.0
    x += 2.0
    return first_tok_leaf(3, 4)
}
run {
    y = check_fp_w1001()
    if y < 0 { y = 0 }
}
""")
        chk = subprocess.run([SPAR, "check", rt_sp], cwd=ROOT, capture_output=True, text=True, timeout=60)
        comb_chk = chk.stdout + chk.stderr
        check("rt_compound_fp_no_false_w1001_and_tok0_leaf", chk.returncode == 0 and "W1001" not in comb_chk, f"rc={chk.returncode} out={comb_chk[:200]}")

        rc, out, err, built = build_and_run(td, "rt_paren_st35", """allow stdout
run {
    a = 3
    b = 4
    c = ((a +% b) & 3) +% 1
    print(c)
}
""")
        check("rt_paren_i64_st35_reset", built and rc == 0 and out.strip() == "4", f"rc={rc} out={out!r} err={err!r}")

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\n[v06_core_speed] {PASSED} passed, {FAILED} failed")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
