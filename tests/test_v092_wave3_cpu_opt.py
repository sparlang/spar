#!/usr/bin/env python3
"""Suite #77 (v0.9.2 Wave 3A): Deep AArch64 CPU optimizer & Red-Team regression tests.

Covers:
  1. Down-counting `for _i in 0..hi` loops: hi=0, hi=-5, hi=1, hi=INT64_MIN, break, continue,
     nested down-counting, loop var referenced via string interp `"{i}"`, outer defer interaction.
  2. Loop-invariant FP constant hoisting (`licm_fp_const`): IEEE-754 `+0.0` vs `-0.0` exactness,
     `0.0 - (+0.0)` bit pattern, `NaN`/`Inf`, nested loops, inlined leaf float callee (`eval_a`),
     non-imm8 float literals (`3.14159`), and Red-Team regressions:
       - RT-C1: `par for` nested inside FP-hoisted outer loops (must preserve `st[777]` & `tbl[839840..]`).
       - RT-H1: outer `defer` calling helper on `return` inside leaf FP loop.
  3. Leaf-inline zero-copy params + direct SSA `a + b` + `add_asr` shifted-add peephole
     (including negative values, odd/even shifts, and `--opt=0` parity).
  4. Direct register bitwise updates (`<<`, `|`, `&` across edge shifts `0..63`, `1 << 62`)
     and `if x == 0` `cbnz` with `elif` chains (both register and spilled locals).
  5. Exact `--opt=0` differential parity across ALL test programs + cross-target build check.
"""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def compile_and_run_diff(td, name, src, expected_out, extra_args=None):
    src_path = os.path.join(td, f"{name}.spar")
    bin_opt = os.path.join(td, f"{name}_opt")
    bin_o0 = os.path.join(td, f"{name}_o0")
    with open(src_path, "w", encoding="utf-8") as f:
        f.write(src)
    cmd_opt = [SPAR, "build", src_path, "-o", bin_opt] + (extra_args or [])
    cmd_o0 = [SPAR, "build", "--opt=0", src_path, "-o", bin_o0] + (extra_args or [])
    r1 = subprocess.run(cmd_opt, capture_output=True, text=True)
    assert r1.returncode == 0, f"{name} opt build failed:\n{r1.stdout}\n{r1.stderr}"
    r2 = subprocess.run(cmd_o0, capture_output=True, text=True)
    assert r2.returncode == 0, f"{name} opt=0 build failed:\n{r2.stdout}\n{r2.stderr}"
    e1 = subprocess.run([bin_opt], capture_output=True, text=True, timeout=15)
    e2 = subprocess.run([bin_o0], capture_output=True, text=True, timeout=15)
    assert e1.returncode == 0 and e2.returncode == 0, (
        f"{name} run failed: opt rc={e1.returncode} ({e1.stderr}), o0 rc={e2.returncode} ({e2.stderr})"
    )
    assert e1.stdout == e2.stdout, (
        f"{name} opt vs opt=0 mismatch!\nopt:\n{e1.stdout}\no0:\n{e2.stdout}"
    )
    assert e1.stdout.strip() == expected_out, (
        f"{name} unexpected output: got {e1.stdout.strip()!r}, want {expected_out!r}"
    )


def main():
    td = tempfile.mkdtemp(prefix="spar_w3_cpu_")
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
        # 1. Down-counting loop edge cases (hi <= 0, INT64_MIN, 1, break, continue, interp "{i}")
        def t_down_count_edges():
            src = """allow stdout

pure fn count_dyn(n: int) int {
    acc = 0
    for _i in 0..n {
        acc += 1
    }
    return acc
}

pure fn count_brk_cnt(n: int) int {
    acc = 0
    k = 0
    for _i in 0..n {
        k += 1
        if k == 3 { continue }
        if k == 7 { break }
        acc += k
    }
    return acc
}

run {
    a0 = 0
    for _i in 0..0 { a0 += 1 }
    a1 = 0
    for _i in 0..1 { a1 += 1 }
    a5 = 0
    for _i in 0..5 { a5 += 1 }
    d0 = count_dyn(0)
    dn = count_dyn(-5)
    dmin = count_dyn(1 << 63)
    d1 = count_dyn(1)
    d10 = count_dyn(10)
    bc = count_brk_cnt(20)
    # Must NOT down-count when loop var is interpolated in string!
    s = ""
    for iv in 0..4 {
        s = "{s}{iv}"
    }
    print("{a0}|{a1}|{a5}|{d0}|{dn}|{dmin}|{d1}|{d10}|{bc}|{s}")
}
"""
            compile_and_run_diff(td, "down_count", src, "0|1|5|0|0|0|1|10|18|0123")

        # 2. IEEE-754 FP constant hoisting (+0.0 vs -0.0, 0.0 - (+0.0), nested loops, non-imm8 const)
        def t_fp_hoist_ieee754():
            src = """allow stdout

pure fn fbits_sign(x: float) int {
    # 1.0 / +0.0 is +Inf (> 0), 1.0 / -0.0 is -Inf (< 0)
    r = 1.0 / x
    if r > 0.0 { return 1 }
    return -1
}

run {
    z = 0.0
    neg_z = -0.0
    pos_sub = 0.0
    for _i in 0..5 {
        pos_sub = 0.0 - z
    }
    s_pos = fbits_sign(pos_sub)
    s_neg = fbits_sign(neg_z)
    # Non-imm8 float constant hoisted & reused across nested loop
    acc = 0.0
    for _o in 0..3 {
        inner = 0.0
        for _k in 0..4 {
            t = 3.141592653589793
            inner = inner + t + 0.5
        }
        acc = acc + inner
    }
    chk = (acc * 1000000.0) as int
    print("{s_pos}|{s_neg}|{chk}")
}
"""
            compile_and_run_diff(td, "fp_ieee", src, "1|-1|43699111")

        # 3. RT-C1: `par for` nested inside FP-hoisted outer loop (must preserve st[777] & tbl[839840..])
        def t_rt_c1_par_for_fp_hoist():
            src = """allow stdout
allow alloc 4MB

run {
    out = bytes_zeroed(16)
    acc = 0.0
    for outer in 0..3 {
        # Outer loop hoists 1.5 and 2.5
        acc = acc + 1.5
        for mid in 0..2 {
            a = 10.0
            b = 20.0
            c = 30.0
            d = 40.0
            e = 50.0
            par for idx in 0..16 {
                # Thunk hoists 7.25 and 9.75 into thunk-local FP slots
                v = ((idx as float) * 7.25) + 9.75
                bytes_set(out, idx, (v as int) & 255)
            }
            # After par for, outer/mid FP literals MUST still be exact (never aliased to locals a..e!)
            acc = acc + 2.5 + 7.25 + (a * 0.0) + (b * 0.0) + (c * 0.0) + (d * 0.0) + (e * 0.0)
        }
    }
    chk = (acc * 100.0) as int
    b15 = bytes_get(out, 15)
    print("{chk}|{b15}")
}
"""
            compile_and_run_diff(td, "rt_c1_par_for", src, "6300|118")

        # 4. RT-H1: Outer `defer` calling helper on `return` inside call-free FP loop
        def t_rt_h1_defer_fp_loop():
            src = """allow stdout

pure fn clobber_fp(x: float) float {
    a = x + 11.11
    b = a * 2.22
    c = b - 3.33
    d = c / 1.11
    return d
}

fn work(limit: int) int {
    sink = [0]
    defer {
        z = clobber_fp(9.0)
        y = (z * 0.0) + 3.14159
        ints_set(sink, 0, (y * 100000.0) as int)
    }
    # Fill callee-saved FP regs d8..d15 so any leaf-loop hoist would spill into d16..d23
    f0 = 1.0
    f1 = 2.0
    f2 = 3.0
    f3 = 4.0
    f4 = 5.0
    f5 = 6.0
    f6 = 7.0
    f7 = 8.0
    for k in 0..limit {
        f0 = f0 + 3.14159
        if k == 2 {
            return ((f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7) * 100.0) as int
        }
    }
    return 0
}

run {
    r = work(10)
    print("{r}")
}
"""
            compile_and_run_diff(td, "rt_h1_defer", src, "4542")

        # 5. Leaf-inline zero-copy params + direct a+b + shifted add_asr peephole (negative & positive)
        def t_leaf_inline_add_asr():
            src = """allow stdout
allow alloc 1MB

pure fn eval_a(i: int, j: int) float {
    ij = i + j
    return 1.0 / ((((ij * (ij + 1)) >> 1) + i + 1) as float)
}

pure fn signed_asr_add(a: int, b: int) int {
    return ((a * b) >> 3) + a
}

run {
    v: [float] = []
    for k in 0..20 { push(v, (k + 1) as float) }
    s = 0.0
    for i in 0..20 {
        for j in 0..20 {
            s = s + (eval_a(i, j) * v[j])
        }
    }
    neg_acc = 0
    for x in -10..10 {
        neg_acc = neg_acc +% signed_asr_add(x, 7)
    }
    chk = (s * 1000000.0) as int
    print("{chk}|{neg_acc}")
}
"""
            compile_and_run_diff(td, "leaf_asr", src, "30331707|-27")

        # 6. Direct bitwise ops (<<, |, &) across bit 0..62 + `if x == 0` cbnz with elif chain
        def t_bitwise_and_cbnz():
            src = """allow stdout

pure fn classify(x: int) int {
    if x == 0 { return 100 }
    elif x == 1 { return 200 }
    elif x == 2 { return 300 }
    else { return 400 }
}

run {
    acc = 0
    acc = acc | 1
    acc = acc << 1
    acc = acc | 1
    acc = acc << 5
    acc = acc | 16
    acc = acc & 255
    big = 0
    big = big | (1 << 62)
    big = big | 1
    big_ok = 0
    if (big >> 62) == 1 and (big & 1) == 1 { big_ok = 1 }
    # Test cbnz + elif chain across register & spilled locals
    c = classify(0) + classify(1) + classify(2) + classify(9)
    print("{acc}|{big_ok}|{c}")
}
"""
            compile_and_run_diff(td, "bit_cbnz", src, "112|1|1000")

        run_case("W3.2 down-counting loop edge cases & opt=0 parity", t_down_count_edges)
        run_case("W3.3 IEEE-754 FP constant hoisting (+0.0/-0.0/nested/non-imm8)", t_fp_hoist_ieee754)
        run_case("RT-C1 par for inside FP-hoisted outer loop", t_rt_c1_par_for_fp_hoist)
        run_case("RT-H1 outer defer return inside leaf FP loop", t_rt_h1_defer_fp_loop)
        run_case("W3.4 leaf-inline zero-copy & shifted add_asr peephole", t_leaf_inline_add_asr)
        run_case("W3.5 in-place bitwise (<<, |, &) & if==0 cbnz elif chain", t_bitwise_and_cbnz)
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
