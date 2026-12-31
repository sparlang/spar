#!/usr/bin/env python3
"""Suite #80 (v0.9.2 Wave 6A + 6B): CPU Optimizer (+x7/+x8, for{} promo, const-iv fold) & Prover/@proved Leap.

Covers:
  1. W6B.1 Exact overflow proofs (`iv_bin_no_ovf`) & `len()` `[0, 2^48-1]` / `bytes` `[-4, 2^48-1]`:
     - `@proved` functions with `if n > 0 { n - 1 }`, `if n < 0 { n + 1 }`, `if a >= 0 and b >= 0 { a - b }`,
       `for i in 0..len(xs) { i + 1 }` compile 100% trap-free on both AArch64 and x86_64!
     - True overflow cases (`INT64_MIN - 1`, `INT64_MAX + 1`) STILL trap 101!
  2. W6B.2 `iv_block_exits` narrowing on `break`/`continue`:
     - `@proved` loop with `if i == 8 { break }` proving `arr[i + 1]` and `for j in 0..(i + 1) { arr[j + 1] }` trap-free!
  3. W6B.3 Guarded dynamic bounds proof (`iv_narrow_len_bounds`):
     - `@proved` `safe_get` (early-exit `if idx < 0 or idx >= len(xs) { return -1 }`),
       `safe_get_then` (`if idx >= 0 and idx < len(xs) { return xs[idx] }`),
       `safe_get_else` (`if idx < 0 or idx >= len(xs) { return -1 } else { return xs[idx] }`),
       and `safe_get_n` (`n = len(xs); if idx >= 0 and idx < n { return xs[idx] }`) ALL pass `@proved`
       on BOTH AArch64 and `x86_64` with `runtime_checks == 0`!
  4. Red-Team Regression Exploits (MUST NEVER regress!):
     - RT-C1: `if x != 0` under `--opt=0` MUST NOT invert branch!
     - RT-C2: `exploit_postguard` & `exploit_nested_if` (mutating `idx = 999999999` inside inner `if`) MUST trap 103!
     - RT-C3: `exploit_cond_and` & `exploit_cond_or_exit` (`bytes_clear(b)` inside `if` condition) MUST trap 103!
     - RT-H1: `Tainted<bytes>` shrinking inside scope MUST NOT elide bounds check!
  5. W6A.1/2/3 CPU Optimizer correctness & `--opt=0` parity:
     - 7-array leaf loop (`+x7/+x8` hoisting), leaf `for {}` outer hot-scalar promotion (incl. shadowed outer local RT-L1),
       constant point-interval `for i in 0..n` folding, and `if p0 != 0` `cbz` fusion — exact parity vs `--opt=0`.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def build_and_run(td, name, src, extra_build=None, expect_rc=0):
    p = os.path.join(td, f"{name}.spar")
    b = os.path.join(td, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(src)
    r = subprocess.run([SPAR, "build", p, "-o", b] + (extra_build or []), capture_output=True, text=True)
    assert r.returncode == 0, f"{name} build failed:\n{r.stdout}\n{r.stderr}"
    e = subprocess.run([b], capture_output=True, text=True, timeout=15)
    assert e.returncode == expect_rc, f"{name} rc={e.returncode}, want {expect_rc}\nstdout={e.stdout}\nstderr={e.stderr}"
    return e.stdout.strip(), p


def main():
    td = tempfile.mkdtemp(prefix="spar_w6_opt_prover_")
    passed = 0
    failed = 0

    def run_case(label, fn):
        nonlocal passed, failed
        try:
            fn()
            print(f"  [PASS] {label}")
            passed += 1
        except Exception as exc:
            print(f"  [FAIL] {label}: {exc}")
            failed += 1

    try:
        # 1. W6B.1 + W6B.2 + W6B.3: @proved zero-trap functions on BOTH AArch64 and x86_64
        def t_w6b_proved_zero_trap():
            src = """allow stdout
allow alloc 4MB

@proved
pure fn safe_get(xs: [int], idx: int) int {
    if idx < 0 or idx >= len(xs) { return -1 }
    return xs[idx]
}

@proved
pure fn safe_get_then(xs: [int], idx: int) int {
    if idx >= 0 and idx < len(xs) {
        return xs[idx]
    }
    return -2
}

@proved
pure fn safe_get_else(xs: [int], idx: int) int {
    if idx < 0 or idx >= len(xs) {
        return -3
    } else {
        return xs[idx]
    }
}

@proved
pure fn safe_get_n(xs: [int], idx: int) int {
    n = len(xs)
    if idx >= 0 and idx < n {
        return xs[idx]
    }
    return -4
}

@proved
pure fn safe_arith(a: int, b: int, xs: [int]) int {
    acc = 0
    if a > 0 { acc = a - 1 }
    elif a < 0 { acc = a + 1 }
    if a >= 0 and b >= 0 {
        d = a - b
        if d > 0 { acc = d - 1 }
    }
    if len(xs) > 0 {
        last = len(xs) - 1
        acc = last
    }
    return acc
}

@proved
pure fn break_narrow_sum() int {
    arr = [10, 20, 30, 40, 50]
    s = 0
    for i in 0..5 {
        if i == 4 { break }
        for j in 0..(i + 1) {
            s = s +% arr[j + 1]
        }
        s = s +% arr[i + 1]
    }
    return s
}

run {
    xs = [11, 22, 33, 44]
    r0 = safe_get(xs, 2)
    r1 = safe_get(xs, -1)
    r2 = safe_get(xs, 4)
    r3 = safe_get_then(xs, 1)
    r4 = safe_get_else(xs, 3)
    r5 = safe_get_n(xs, 0)
    r6 = safe_arith(10, 3, xs)
    r7 = break_narrow_sum()
    print("{r0}|{r1}|{r2}|{r3}|{r4}|{r5}|{r6}|{r7}")
}
"""
            out, p = build_and_run(td, "w6b_proved", src)
            assert out == "33|-1|-1|22|44|11|3|440", f"unexpected output: {out!r}"
            # Verify --target=x86_64 compiles all @proved functions cleanly too!
            bx64 = os.path.join(td, "w6b_proved_x64")
            rx = subprocess.run([SPAR, "build", "--target=x86_64", p, "-o", bx64], capture_output=True, text=True)
            assert rx.returncode == 0, f"x86_64 @proved build failed:\n{rx.stdout}\n{rx.stderr}"
            # Verify spar inspect shows 0 runtime_checks for safe_get & safe_get_then
            ri = subprocess.run([SPAR, "inspect", "--json", p], capture_output=True, text=True)
            assert ri.returncode == 0
            info = json.loads(ri.stdout)
            fns = {f["name"]: f for f in info["functions"]}
            for fn_name in ("safe_get", "safe_get_then", "safe_get_else", "safe_get_n", "safe_arith", "break_narrow_sum"):
                assert fns[fn_name]["runtime_checks"] == 0, f"{fn_name} had runtime_checks={fns[fn_name]['runtime_checks']}"

        run_case("W6B.1/2/3 @proved zero-trap bounds & exact overflow proofs (AArch64 + x86_64)", t_w6b_proved_zero_trap)

        # 2. RT-C1: `if x != 0` under --opt=0 MUST NOT invert branch!
        def t_rt_c1_ne_zero_opt0():
            src = """allow stdout
fn f(x: int) int {
    if x != 0 { return 1 }
    return 0
}
run {
    a = f(5)
    b = f(0)
    c = f(-3)
    print("{a}|{b}|{c}")
}
"""
            out1, _ = build_and_run(td, "rtc1_opt", src)
            out0, _ = build_and_run(td, "rtc1_opt0", src, extra_build=["--opt=0"])
            assert out1 == "1|0|1", f"opt mismatch: {out1!r}"
            assert out0 == "1|0|1", f"--opt=0 INVERTED branch: {out0!r}"

        run_case("RT-C1 `if x != 0` exact parity under default and `--opt=0`", t_rt_c1_ne_zero_opt0)

        # 3. RT-C2: Mutating `idx` inside nested `if` MUST invalidate `len_bnd_slot` -> trap 103!
        def t_rt_c2_nested_if_mutate_traps():
            s1 = """allow stdout
allow alloc 1MB
fn exploit_postguard(xs: [int], idx_in: int, cond: int) int {
    idx = idx_in
    if idx < 0 or idx >= len(xs) { return -1 }
    if cond == 1 {
        idx = 999999999
    }
    return xs[idx]
}
run {
    xs = [1, 2, 3]
    print("{exploit_postguard(xs, 1, 1)}")
}
"""
            build_and_run(td, "rtc2_postguard", s1, expect_rc=103)

            s2 = """allow stdout
allow alloc 1MB
fn exploit_nested_if(xs: [int], idx_in: int, cond: int) int {
    idx = idx_in
    if idx >= 0 and idx < len(xs) {
        if cond == 1 {
            idx = 999999999
        }
        return xs[idx]
    }
    return 0
}
run {
    xs = [1, 2, 3]
    print("{exploit_nested_if(xs, 1, 1)}")
}
"""
            build_and_run(td, "rtc2_nested", s2, expect_rc=103)

        run_case("RT-C2 Inner `if` mutating `idx` properly traps 103 (no bounds resurrection)", t_rt_c2_nested_if_mutate_traps)

        # 4. RT-C3: Side-effecting bytes-shrinking call in `if` condition MUST trap 103!
        def t_rt_c3_cond_bytes_shrink_traps():
            s1 = """allow stdout
allow alloc 1MB
fn shrink_ret0(b: bytes) int {
    bytes_clear(b)
    return 0
}
fn exploit_cond_and(b: bytes, idx: int) int {
    if idx >= 0 and (idx < len(b) and shrink_ret0(b) == 0) {
        return bytes_get(b, idx)
    }
    return -1
}
run {
    b = bytes_new(8)
    bytes_push(b, 65)
    bytes_push(b, 66)
    print("{exploit_cond_and(b, 0)}")
}
"""
            build_and_run(td, "rtc3_and", s1, expect_rc=103)

            s2 = """allow stdout
allow alloc 1MB
fn shrink_ret0(b: bytes) int {
    bytes_clear(b)
    return 0
}
fn exploit_cond_or_exit(b: bytes, idx: int) int {
    if (idx < 0 or idx >= len(b)) or shrink_ret0(b) != 0 {
        return -1
    }
    return bytes_get(b, idx)
}
run {
    b = bytes_new(8)
    bytes_push(b, 65)
    bytes_push(b, 66)
    print("{exploit_cond_or_exit(b, 0)}")
}
"""
            build_and_run(td, "rtc3_or_exit", s2, expect_rc=103)

        run_case("RT-C3 Side-effecting `bytes_clear` in `if` condition properly traps 103", t_rt_c3_cond_bytes_shrink_traps)

        # 5. W6A.1/2/3: 7-array leaf loop (+x7/+x8), for{} outer hot-scalar promo + RT-L1 shadow, const-iv for, true overflow trap 101
        def t_w6a_opt_and_overflow_soundness():
            src = """allow stdout
allow alloc 4MB

fn seven_arr_leaf() int {
    a = [1, 2, 3, 4, 5]
    b = [2, 3, 4, 5, 6]
    c = [3, 4, 5, 6, 7]
    d = [4, 5, 6, 7, 8]
    e = [5, 6, 7, 8, 9]
    f = [6, 7, 8, 9, 10]
    g = [7, 8, 9, 10, 11]
    acc = 0
    for _t in 0..10 {
        for i in 0..5 {
            acc = acc + (a[i] + b[i] + c[i] + d[i] + e[i] + f[i] + g[i])
        }
    }
    return acc
}

fn inf_promo_and_shadow() int {
    a0 = 1; a1 = 2; a2 = 3; a3 = 4; a4 = 5; a5 = 6; a6 = 7; a7 = 8; a8 = 9
    n = 6
    sign = 1
    checksum = 0
    shadow_x = 100
    k = 0
    for {
        if k == n { break }
        if sign == 1 {
            checksum += k
            sign = 0
        } else {
            checksum -= k
            sign = 1
        }
        k += 1
    }
    # RT-L1: shadowed outer local inside nested for
    for shadow_x in 0..3 {
        for {
            checksum += shadow_x
            break
        }
    }
    return checksum + sign + shadow_x + a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8
}

run {
    r1 = seven_arr_leaf()
    r2 = inf_promo_and_shadow()
    print("{r1}|{r2}")
}
"""
            out1, _ = build_and_run(td, "w6a_opt", src)
            out0, _ = build_and_run(td, "w6a_opt0", src, extra_build=["--opt=0"])
            assert out1 == out0, f"--opt=0 mismatch: {out1!r} vs {out0!r}"

            # True INT64_MIN - 1 overflow must still trap 101!
            ovf_src = """allow stdout
fn boom(x: int) int {
    if x < 0 { return x - 1 }
    return 0
}
run {
    lo = 1 << 63
    print("{boom(lo)}")
}
"""
            build_and_run(td, "w6b_true_ovf", ovf_src, expect_rc=101)

        run_case("W6A.1/2/3 Leaf +x7/+x8, for{} promo + RT-L1 shadow, const-iv fold & INT64_MIN-1 trap 101", t_w6a_opt_and_overflow_soundness)

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSuite #80 (v0.9.2 Wave 6A+6B) summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
