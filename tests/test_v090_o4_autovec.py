#!/usr/bin/env python3
"""Suite #62 (v0.9.0 O4): Targeted AArch64 NEON Loop Auto-Vectorization & Bit-Exact --opt=0 Parity."""

import os
import platform
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

passed = 0
failed = 0


def run_diff(td: str, name: str, src: str, expect_rc: int = 0, expect_stdout_sub: str = ""):
    """Build with BOTH --opt=0 and default, execute both, assert bit-exact stdout/stderr/rc parity."""
    global passed, failed
    sp = os.path.join(td, f"{name}.spar")
    b0 = os.path.join(td, f"{name}_opt0")
    b1 = os.path.join(td, f"{name}_opt")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    c0 = subprocess.run([SPAR, "build", "--opt=0", sp, "-o", b0], capture_output=True, text=True)
    c1 = subprocess.run([SPAR, "build", sp, "-o", b1], capture_output=True, text=True)
    if c0.returncode != 0 or c1.returncode != 0:
        print(f"  [FAIL] {name}: compile failed opt0={c0.returncode} opt={c1.returncode}\n{c0.stdout}{c0.stderr}\n{c1.stdout}{c1.stderr}")
        failed += 1
        return None
    r0 = subprocess.run([b0], capture_output=True, text=True, timeout=15)
    r1 = subprocess.run([b1], capture_output=True, text=True, timeout=15)
    ok = (
        r0.returncode == expect_rc
        and r1.returncode == expect_rc
        and r0.stdout == r1.stdout
        and r0.stderr == r1.stderr
        and (not expect_stdout_sub or expect_stdout_sub in r1.stdout)
    )
    if ok:
        print(f"  [PASS] {name}")
        passed += 1
        return (b0, b1, r1.stdout)
    print(
        f"  [FAIL] {name}: expect_rc={expect_rc} opt0_rc={r0.returncode} opt_rc={r1.returncode}\n"
        f"    opt0_out={r0.stdout!r}\n    opt_out ={r1.stdout!r}\n    opt0_err={r0.stderr!r}\n    opt_err ={r1.stderr!r}"
    )
    failed += 1
    return None


def main():
    global passed, failed
    print("Suite #62 (v0.9.0 O4): Targeted NEON Loop Auto-Vectorization")
    with tempfile.TemporaryDirectory(prefix="spar_v090_o4_") as td:
        # 1. O4-A: [int] +% and ^ reductions (normal + swapped, all tail sizes, non-zero init, INT64_MIN/MAX)
        run_diff(td, "01_o4a_int_reduce_all_tails", """allow stdout
allow alloc

fn run_case(n: int, init_s: int, init_x: int) {
    a = ints_new(68)
    for k in 0..68 {
        v = ((k *% 0x9E3779B97F4A7C15) ^ (k *% 1315423911)) +% (1 << 62)
        if k == 0 { v = (1 << 63) }
        elif k == 1 { v = 9223372036854775807 }
        elif k == 2 { v = -1 }
        ints_set(a, k, v)
    }
    s1 = init_s
    for i in 0..n { s1 = s1 +% a[i] }
    s2 = init_s
    for i in 0..n { s2 = a[i] +% s2 }
    x1 = init_x
    for i in 0..n { x1 = x1 ^ a[i] }
    x2 = init_x
    for i in 0..n { x2 = a[i] ^ x2 }
    print("{n}:{s1}:{s2}:{x1}:{x2}")
}

run {
    ns = [-5, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65]
    for idx in 0..len(ns) {
        run_case(ns[idx], 123456789, -987654321)
    }
}
""", expect_stdout_sub="65:")

        # 2. O4-B: [float] elementwise +, -, * (array-array, array-scalar, scalar-array, NaN, -0.0, Inf, in-place)
        run_diff(td, "02_o4b_float_elemwise_ieee754", """allow stdout
allow alloc

fn hash_f64s(xs: [float], n: int) int {
    buf = bytes_new(n * 8)
    for i in 0..n {
        bytes_push_f64(buf, xs[i])
    }
    h = 1469598103934665603
    for j in 0..len(buf) {
        h = (h ^ bytes_get(buf, j)) *% 1099511628211
    }
    return h
}

fn run_f(n: int) {
    cap = 68
    a: [float] = []
    b: [float] = []
    c: [float] = []
    for k in 0..cap {
        push(a, ((k - 17) as float) * 0.375)
        push(b, ((k + 3) as float) * -0.125)
        push(c, 999.0)
    }
    # Inject exact IEEE-754 edge values: -0.0, +0.0, NaN, +Inf, -Inf
    a[0] = -0.0
    b[0] = -0.0
    a[1] = 0.0 / 0.0
    b[1] = 1.5
    a[2] = 1.0 / 0.0
    b[2] = -2.0
    a[3] = -1.0 / 0.0
    b[3] = 3.0

    for i in 0..n { c[i] = a[i] + b[i] }
    h1 = hash_f64s(c, cap)
    for i in 0..n { c[i] = a[i] - b[i] }
    h2 = hash_f64s(c, cap)
    for i in 0..n { c[i] = a[i] * b[i] }
    h3 = hash_f64s(c, cap)
    k_var = -2.25
    for i in 0..n { c[i] = a[i] * k_var }
    h4 = hash_f64s(c, cap)
    for i in 0..n { c[i] = -3.5 - a[i] }
    h5 = hash_f64s(c, cap)
    for i in 0..n { c[i] = 1.25 + a[i] }
    h6 = hash_f64s(c, cap)
    # In-place c == a and alias c == a == b
    for i in 0..n { c[i] = c[i] + b[i] }
    h7 = hash_f64s(c, cap)
    for i in 0..n { c[i] = c[i] * c[i] }
    h8 = hash_f64s(c, cap)
    print("{n}:{h1}:{h2}:{h3}:{h4}:{h5}:{h6}:{h7}:{h8}")
}

run {
    ns = [-3, 0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 65]
    for idx in 0..len(ns) { run_f(ns[idx]) }
}
""", expect_stdout_sub="65:")

        # 3. O4-C: [int] elementwise +%, -%, ^, &, | (c[i]= and ints_set, scalar/lit/neg-lit, swapped, in-place)
        run_diff(td, "03_o4c_int_elemwise_all_ops", """allow stdout
allow alloc

fn hash_ints(xs: [int], n: int) int {
    h = 0
    for i in 0..n { h = (h *% 6364136223846793005) ^ xs[i] }
    return h
}

fn run_i(n: int) {
    cap = 68
    a = ints_new(cap)
    b = ints_new(cap)
    c = ints_new(cap)
    for k in 0..cap {
        a[k] = (k *% 0x123456789ABCDEF) ^ (1 << 62)
        b[k] = (k *% -17) +% 9223372036854775800
        c[k] = 777
    }
    a[0] = (1 << 63)
    b[0] = -1
    for i in 0..n { c[i] = a[i] +% b[i] }
    h1 = hash_ints(c, cap)
    for i in 0..n { ints_set(c, i, a[i] -% b[i]) }
    h2 = hash_ints(c, cap)
    for i in 0..n { c[i] = a[i] ^ b[i] }
    h3 = hash_ints(c, cap)
    for i in 0..n { ints_set(c, i, a[i] & b[i]) }
    h4 = hash_ints(c, cap)
    for i in 0..n { c[i] = a[i] | b[i] }
    h5 = hash_ints(c, cap)
    kv = -42
    for i in 0..n { c[i] = kv -% a[i] }
    h6 = hash_ints(c, cap)
    for i in 0..n { ints_set(c, i, a[i] +% -7) }
    h7 = hash_ints(c, cap)
    # In-place
    for i in 0..n { c[i] = c[i] ^ b[i] }
    h8 = hash_ints(c, cap)
    print("{n}:{h1}:{h2}:{h3}:{h4}:{h5}:{h6}:{h7}:{h8}")
}

run {
    ns = [-2, 0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 65]
    for idx in 0..len(ns) { run_i(ns[idx]) }
}
""", expect_stdout_sub="65:")

        # 4. O4-D: bytes elementwise ^, &, | (bytes_set/bytes_get + c[i]=a[i], scalar/lit/neg-lit, in-place, ALL tails)
        run_diff(td, "04_o4d_bytes_elemwise_all_tails", """allow stdout
allow alloc

fn hash_bytes(b: bytes, n: int) int {
    h = 1469598103934665603
    for i in 0..n { h = (h ^ bytes_get(b, i)) *% 1099511628211 }
    return h
}

fn run_b(n: int) {
    cap = 132
    a = bytes_new(cap)
    b = bytes_new(cap)
    c = bytes_new(cap)
    for k in 0..cap {
        bytes_push(a, (k * 37 + 11) & 255)
        bytes_push(b, (k * 53 + 29) & 255)
        bytes_push(c, 0xAA)
    }
    for i in 0..n { bytes_set(c, i, bytes_get(a, i) ^ bytes_get(b, i)) }
    h1 = hash_bytes(c, cap)
    for i in 0..n { c[i] = a[i] & b[i] }
    h2 = hash_bytes(c, cap)
    for i in 0..n { bytes_set(c, i, bytes_get(a, i) | bytes_get(b, i)) }
    h3 = hash_bytes(c, cap)
    kv = -1
    for i in 0..n { bytes_set(c, i, bytes_get(a, i) ^ kv) }
    h4 = hash_bytes(c, cap)
    for i in 0..n { c[i] = 0x5A ^ a[i] }
    h5 = hash_bytes(c, cap)
    for i in 0..n { bytes_set(c, i, bytes_get(c, i) ^ 0x1234) }
    h6 = hash_bytes(c, cap)
    print("{n}:{h1}:{h2}:{h3}:{h4}:{h5}:{h6}")
}

run {
    ns = [-4, 0, 1, 2, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 127, 128, 129]
    for idx in 0..len(ns) { run_b(ns[idx]) }
}
""", expect_stdout_sub="129:")

        # 5. O4-D CRITICAL OVERLAP ALIAS GUARD: bytes_view overlapping destination c at offsets 1, 15, 16, 31, 32, 33!
        run_diff(td, "05_o4d_bytes_view_overlap_exact", """allow stdout
allow alloc

fn hash_bytes(b: bytes, n: int) int {
    h = 1469598103934665603
    for i in 0..n { h = (h ^ bytes_get(b, i)) *% 1099511628211 }
    return h
}

fn test_off(off: int, n: int) int {
    buf = bytes_new(160)
    for k in 0..160 { bytes_push(buf, (k * 19 + 7) & 255) }
    # v points into buf at `off`, so writing buf[i] mutates future reads of v if off > 0 (or past reads)
    v = bytes_view(buf, off, off + n)
    for i in 0..n {
        bytes_set(buf, i, bytes_get(v, i) ^ 0x55)
    }
    return hash_bytes(buf, 160)
}

fn test_off_rev(off: int, n: int) int {
    buf = bytes_new(160)
    for k in 0..160 { bytes_push(buf, (k * 23 + 3) & 255) }
    # Two views: c aliases buf[0..], a aliases buf[off..], b aliases buf[off..]
    v = bytes_view(buf, off, off + n)
    for i in 0..n {
        bytes_set(buf, i, bytes_get(buf, i) ^ bytes_get(v, i))
    }
    return hash_bytes(buf, 160)
}

run {
    offs = [0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 48]
    for idx in 0..len(offs) {
        o = offs[idx]
        print("{o}:{test_off(o, 80)}:{test_off_rev(o, 80)}")
    }
}
""", expect_stdout_sub="32:")

        # 6. O4 nested inside enclosing leaf loop (st[639] == 1) — verify NO outer register clobber!
        run_diff(td, "06_o4_nested_leaf_loop_no_clobber", """allow stdout
allow alloc

fn nested_kernel(n: int) int {
    a: [float] = []
    b: [float] = []
    c: [float] = []
    xs = ints_new(n)
    ys = ints_new(n)
    for i in 0..n {
        push(a, (i as float) * 0.25)
        push(b, ((i + 1) as float) * 0.5)
        push(c, 0.0)
        xs[i] = i * 3 + 1
        ys[i] = i * 5 + 2
    }
    f0 = 1.5; f1 = 2.5; f2 = 3.5; f3 = 4.5
    f4 = 5.5; f5 = 6.5; f6 = 7.5; f7 = 8.5
    f8 = 9.5; f9 = 10.5
    g0 = 11; g1 = 22; g2 = 33; g3 = 44
    g4 = 55; g5 = 66; g6 = 77; g7 = 88
    acc_i = 0
    acc_f = 0.0
    for outer in 0..8 {
        for i in 0..n { c[i] = a[i] + b[i] }
        for i in 0..n { xs[i] = xs[i] +% ys[i] }
        for i in 0..n { acc_i = acc_i +% xs[i] }
        acc_f = acc_f + c[n - 1] + f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7 + f8 + f9
        acc_i = acc_i +% g0 +% g1 +% g2 +% g3 +% g4 +% g5 +% g6 +% g7 +% outer
    }
    fb = bytes_new(8)
    bytes_push_f64(fb, acc_f)
    fh = 0
    for j in 0..8 { fh = (fh << 8) | bytes_get(fb, j) }
    return acc_i +% fh
}

run {
    print("nested={nested_kernel(37)}")
}
""", expect_stdout_sub="nested=")

        # 7. Safety Traps: OOB n > len(a), n > len(c), n > len(b) MUST trap 103 identically!
        run_diff(td, "07_o4_trap103_oob_reduce", """allow stdout
allow alloc
run {
    a = ints_new(16)
    s = 0
    n = 17
    for i in 0..n { s = s +% a[i] }
    print("{s}")
}
""", expect_rc=103)

        run_diff(td, "08_o4_trap103_oob_float", """allow stdout
allow alloc
run {
    a: [float] = []
    b: [float] = []
    c: [float] = []
    for k in 0..16 { push(a, 1.0); push(c, 0.0) }
    for k in 0..15 { push(b, 2.0) }
    n = 16
    for i in 0..n { c[i] = a[i] + b[i] }
    print("bad")
}
""", expect_rc=103)

        run_diff(td, "09_o4_trap103_const_ints", """allow stdout
allow alloc
const RO_INTS: [int] = [1, 2, 3, 4, 5, 6, 7, 8]
fn mut_arr(dst: [int], src: [int], n: int) {
    for i in 0..n { dst[i] = src[i] +% 1 }
}
run {
    src = ints_new(8)
    mut_arr(RO_INTS, src, 8)
    print("bad")
}
""", expect_rc=103)

        run_diff(td, "10_o4_trap103_bytes_view_ro", """allow stdout
allow alloc
fn mut_b(dst: bytes, src: bytes, n: int) {
    for i in 0..n { bytes_set(dst, i, bytes_get(src, i) ^ 0xFF) }
}
run {
    raw = bytes_new(32)
    for i in 0..32 { bytes_push(raw, i) }
    ro = bytes_view(raw, 0, 32)
    mut_b(ro, raw, 32)
    print("bad")
}
""", expect_rc=103)

        # 8. 0-trip loop on const / bytes_view / OOB-size array MUST NOT trap (exact --opt=0 parity)!
        run_diff(td, "11_o4_zero_trip_no_trap", """allow stdout
allow alloc
const RO_INTS: [int] = [1, 2, 3, 4]
fn mut_arr(dst: [int], src: [int], n: int) {
    for i in 0..n { dst[i] = src[i] +% 1 }
}
fn mut_b(dst: bytes, src: bytes, n: int) {
    for i in 0..n { bytes_set(dst, i, bytes_get(src, i) ^ 0xFF) }
}
run {
    src = ints_new(1)
    mut_arr(RO_INTS, src, 0)
    mut_arr(RO_INTS, src, -10)
    raw = bytes_new(4)
    for i in 0..4 { bytes_push(raw, i) }
    ro = bytes_view(raw, 0, 4)
    mut_b(ro, raw, 0)
    mut_b(ro, raw, -1)
    print("ok_zero_trip")
}
""", expect_stdout_sub="ok_zero_trip")

        # 9. Non-vectorized fallbacks: checked `+` on [int] MUST still trap 101 on overflow!
        run_diff(td, "12_o4_checked_int_add_still_traps101", """allow stdout
allow alloc
run {
    a = ints_new(8)
    b = ints_new(8)
    c = ints_new(8)
    for i in 0..8 { a[i] = 9223372036854775807; b[i] = 1 }
    for i in 0..8 { c[i] = a[i] + b[i] }
    print("bad")
}
""", expect_rc=101)

        # 10. Red-Team Regression #1 (HIGH): O4-A MUST NOT allow mutating read-only parameter (E0501 parity!)
        rt1_sp = os.path.join(td, "15_rt1_param_readonly.spar")
        with open(rt1_sp, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc

fn bad_reduce(acc: int, a: [int], n: int) int {
    for i in 0..n { acc = acc +% a[i] }
    return acc
}

run {
    a = ints_new(8)
    print("{bad_reduce(0, a, 8)}")
}
""")
        d0 = subprocess.run([SPAR, "build", "--opt=0", rt1_sp, "-o", os.path.join(td, "rt1_0")], capture_output=True, text=True)
        d1 = subprocess.run([SPAR, "build", rt1_sp, "-o", os.path.join(td, "rt1_1")], capture_output=True, text=True)
        if d0.returncode != 0 and d1.returncode != 0 and "E0501" in (d0.stdout + d0.stderr) and "E0501" in (d1.stdout + d1.stderr):
            print("  [PASS] 15_rt1_param_readonly_e0501_parity")
            passed += 1
        else:
            print(f"  [FAIL] 15_rt1_param_readonly_e0501_parity: opt0={d0.returncode} opt={d1.returncode}\n{d1.stdout}{d1.stderr}")
            failed += 1

        # 11. Red-Team Regression #2 (MEDIUM): Locals used only in O4 loop MUST NOT emit spurious W1001 warnings!
        rt2_sp = os.path.join(td, "16_rt2_no_spurious_w1001.spar")
        with open(rt2_sp, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc

record Pair {
    a: int
    b: int
}

fn make_pair(x: int, y: int) Pair {
    return Pair(a: x, b: y)
}

fn scale_and_sum(src: [int], dst: [int], n: int) int {
    k = 7
    for i in 0..n { dst[i] = src[i] +% k }
    total = 0
    for i in 0..n { total = total +% dst[i] }
    return total
}

run {
    p = make_pair(3, 5)
    src = ints_new(16)
    dst = ints_new(16)
    for i in 0..16 { src[i] = i +% p.a }
    print("{scale_and_sum(src, dst, 16)}:{p.b}")
}
""")
        w0 = subprocess.run([SPAR, "check", "--opt=0", rt2_sp], capture_output=True, text=True)
        w1 = subprocess.run([SPAR, "check", rt2_sp], capture_output=True, text=True)
        if w0.returncode == 0 and w1.returncode == 0 and "W1001" not in (w1.stdout + w1.stderr):
            print("  [PASS] 16_rt2_rt3_no_spurious_w1001_and_record_return_o4")
            passed += 1
        else:
            print(f"  [FAIL] 16_rt2_rt3_no_spurious_w1001_and_record_return_o4: rc0={w0.returncode} rc1={w1.returncode}\n{w1.stdout}{w1.stderr}")
            failed += 1

        # 12. Quantitative AArch64 NEON speedup check (>= 2.0x vs --opt=0 on ordinary `for i in 0..n` loops!)
        bench_res = run_diff(td, "13_o4_neon_speedup_bench", """allow stdout
allow alloc

record Tag {
    v: int
}
fn mk_tag(v: int) Tag { return Tag(v: v) }

fn bench_all(n: int, iters: int) int {
    fa: [float] = []
    fb: [float] = []
    fc: [float] = []
    ia = ints_new(n)
    ib = ints_new(n)
    ic = ints_new(n)
    ba = bytes_new(n)
    bb = bytes_new(n)
    bc = bytes_new(n)
    for i in 0..n {
        push(fa, ((i & 255) as float) * 0.25)
        push(fb, (((i + 7) & 255) as float) * 0.5)
        push(fc, 0.0)
        ia[i] = i * 3 + 1
        ib[i] = i * 5 + 2
        ic[i] = 0
        bytes_push(ba, i & 255)
        bytes_push(bb, (i * 7) & 255)
        bytes_push(bc, 0)
    }
    acc = 0
    for it in 0..iters {
        for i in 0..n { fc[i] = fa[i] * fb[i] }
        for i in 0..n { ic[i] = ia[i] +% ib[i] }
        for i in 0..n { acc = acc +% ic[i] }
        for i in 0..n { bytes_set(bc, i, bytes_get(ba, i) ^ bytes_get(bb, i)) }
    }
    fb8 = bytes_new(8)
    bytes_push_f64(fb8, fc[n - 1])
    fh = 0
    for j in 0..8 { fh = (fh << 8) | bytes_get(fb8, j) }
    return acc +% fh +% bytes_get(bc, n - 1)
}

run {
    t = mk_tag(0)
    print("bench={bench_all(4096, 400) +% t.v}")
}
""", expect_stdout_sub="bench=")

        if bench_res is not None and platform.machine().lower() in ("aarch64", "arm64"):
            b0, b1, _ = bench_res
            def time_min(bin_p: str) -> float:
                best = 1e9
                for _ in range(3):
                    t0 = time.perf_counter()
                    subprocess.run([bin_p], check=True, capture_output=True)
                    best = min(best, time.perf_counter() - t0)
                return best
            t_opt0 = time_min(b0)
            t_opt = time_min(b1)
            speedup = t_opt0 / max(t_opt, 1e-6)
            if speedup >= 2.0:
                print(f"  [PASS] 14_o4_aarch64_neon_speedup ({t_opt0*1000:.2f} ms --opt=0 -> {t_opt*1000:.2f} ms O4 NEON = {speedup:.2f}x >= 2.0x)")
                passed += 1
            else:
                print(f"  [FAIL] 14_o4_aarch64_neon_speedup ({t_opt0*1000:.2f} ms -> {t_opt*1000:.2f} ms = {speedup:.2f}x < 2.0x)")
                failed += 1

    print(f"Summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
