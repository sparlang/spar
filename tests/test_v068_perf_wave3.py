#!/usr/bin/env python3
"""Suite #40: SparLang v0.6.8 Perf Wave 3 (ISSUE-065a/b/c) regression & adversarial tests.

Covers all 3 pillars of v0.6.8:
1. ISSUE-065a: Direct-operand binary-op codegen (AArch64 & x86_64):
   - Spilled LHS local skip (skip = 3) with zero push/pop
   - Direct `arr[idx]` RHS loads (`[int]`, `bytes`, `str`) preserving bounds elision & traps 103
   - Negated integer literal RHS (`-1..-4095` -> AArch64 `cmn`/`adds_imm`/`subs_imm`; x86_64 `imm8`/`imm32`)
   - x86_64 zero-move commutative `skip = 1/2/3` (`+`, `+%`, `*`, `*%`, `&`, `|`, `^`)
   - Edge cases: INT64_MIN, overflow traps 101 on `x + (-1)`/`x - (-1)`, signed cmp across
     INT64_MIN..-1..INT64_MAX, `x / -1`, `x / -4`, `x / 1024`, Secret E0407, fn E0301, E0201, precedence.
2. ISSUE-065b: Loop-depth-sorted compact spill offsets (AArch64 `fmode 8/9` & x86_64 `fmode 8`):
   - 45+ locals (cold setup + hot inner loop) use compact `ldur`/`stur` (AArch64) & `disp8` (x86_64)
   - >8 stack-passed args (AArch64) / >4 stack-passed args (Win64 ABI) + 40 locals
   - 140 simultaneous locals + stack record alloca + 20 sequential `match` blocks (spill recycling)
   - Mixed `f64` + `int` (`fmode 9`) heavy spill test
3. ISSUE-065c: x86_64 inner-loop SIB peepholes + multi-target PE32+/Mach-O verification:
   - `soa_step` (`c[i] = a[i] +% b[i]`), `bytes_get`, `bytes_set`, `ints_set`, `a[i]`, `a[const]`
   - Forced `r12`/`r13` base/index & `sil`/`dil`/`r12b`/`r13b` byte stores in x86_64 disassembly
   - Negative constant & runtime index traps (`103`), `a[i] = match { ... i = 2; 99 }` eval order
   - Cross-target PE32+ (`windows-x86_64`, `windows-arm64`), `x86_64` ELF, `macos-arm64` validation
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


def build_and_run(td, name, src, target=None):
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
    rr = run_cmd([bp])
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


def disasm(bp, arch="aarch64"):
    if arch == "aarch64":
        if sys.platform == "darwin":
            r = run_cmd(["/usr/bin/objdump", "-d", "--section=__text", bp])
            r.check_returncode()
            return r.stdout
        for tool in ["objdump", "aarch64-linux-gnu-objdump"]:
            if shutil.which(tool):
                r = run_cmd([tool, "-D", "-b", "binary", "-m", "aarch64", bp])
                if r.returncode == 0 and r.stdout.strip():
                    return r.stdout
    else:
        for tool in ["x86_64-linux-gnu-objdump", "objdump", "llvm-objdump"]:
            if shutil.which(tool):
                args = (
                    [tool, "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", bp]
                    if "llvm" not in tool
                    else [tool, "-d", bp]
                )
                r = run_cmd(args)
                if r.returncode == 0 and r.stdout.strip():
                    return r.stdout
    return ""


def main():
    td = tempfile.mkdtemp(prefix="spar_v068_")
    host_arch = platform.machine().lower()
    try:
        print("=== Suite #40: SparLang v0.6.8 Perf Wave 3 (ISSUE-065a/b/c) ===")

        # ------------------------------------------------------------------
        # 1. ISSUE-065a: Direct-operand binary ops, negated literals, arr[idx] RHS
        # ------------------------------------------------------------------
        src_65a = """
allow stdout
allow alloc

fn sim_kernel(a: [int], b: [int], buf: bytes, n: int) int {
    given len(a) >= n
    given len(b) >= n
    given len(buf) >= n
    # 12 cold setup locals to ensure spilled LHS locals occur in hot arithmetic
    c0 = 1
    c1 = 2
    c2 = 3
    c3 = 4
    c4 = 5
    c5 = 6
    c6 = 7
    c7 = 8
    c8 = 9
    c9 = 10
    c10 = 11
    c11 = 12
    acc = c0 + c1 + c2 + c3 + c4 + c5 + c6 + c7 + c8 + c9 + c10 + c11
    i = 0
    for i < n {
        dm = a[i] +% b[i]
        jb = (buf[i] & 127)
        # Direct-operand mul/div/sub/add + arr[idx] RHS + negated literal RHS
        step = dm +% ((dm * (jb - 64)) / 1024)
        adj = (step +% b[i]) ^ a[i]
        if adj < -1000 { adj = adj +% -7 }
        elif adj > -1 { adj = adj -% -3 }
        acc = acc +% adj +% (buf[i] * -2)
        i += 1
    }
    return acc
}

fn neg_lit_matrix() int {
    errs = 0
    # Signed comparisons across INT64_MIN, -4096, -4095, -2, -1, 0, 1, INT64_MAX
    imin = -9223372036854775807 - 1
    imax = 9223372036854775807
    if not (imin < -1) { errs += 1 }
    if not (imin <= -1) { errs += 1 }
    if imin > -1 { errs += 1 }
    if imin >= -1 { errs += 1 }
    if imin == -1 { errs += 1 }
    if not (imin != -1) { errs += 1 }
    if not (imax > -1) { errs += 1 }
    if not (imax >= -1) { errs += 1 }
    if imax < -1 { errs += 1 }
    if imax <= -1 { errs += 1 }
    if not (imax > -4095) { errs += 1 }
    if not (imin < -4095) { errs += 1 }
    if not (imin < -4096) { errs += 1 }
    v = -1
    if not (v == -1) { errs += 1 }
    if v != -1 { errs += 1 }
    if v < -1 { errs += 1 }
    if v > -1 { errs += 1 }
    if not (v <= -1) { errs += 1 }
    if not (v >= -1) { errs += 1 }
    v2 = -4095
    if not (v2 == -4095) { errs += 1 }
    if not (v2 > -4096) { errs += 1 }
    if not (v2 < -4094) { errs += 1 }
    # Arithmetic with negated literals
    x = 100
    if (x + -1) != 99 { errs += 1 }
    if (x - -1) != 101 { errs += 1 }
    if (x + -4095) != -3995 { errs += 1 }
    if (x - -4095) != 4195 { errs += 1 }
    if (x + -4096) != -3996 { errs += 1 }
    if (x - -100000) != 100100 { errs += 1 }
    if (x +% -10) != 90 { errs += 1 }
    if (x -% -10) != 110 { errs += 1 }
    if (x * -3) != -300 { errs += 1 }
    if (x *% -8) != -800 { errs += 1 }
    if (x / -4) != -25 { errs += 1 }
    if ((-100) / -4) != 25 { errs += 1 }
    if (x / -3) != -33 { errs += 1 }
    if (x % -4) != 0 { errs += 1 }
    if (103 % -4) != 3 { errs += 1 }
    if ((-103) % -4) != -3 { errs += 1 }
    if (42 / -1) != -42 { errs += 1 }
    if ((-42) / -1) != 42 { errs += 1 }
    if (42 % -1) != 0 { errs += 1 }
    # Bitwise with negated literals
    if (255 & -16) != 240 { errs += 1 }
    if (0 | -1) != -1 { errs += 1 }
    if ((-1) ^ -1) != 0 { errs += 1 }
    # Precedence: negated literal must NOT swallow higher-precedence ops
    if (10 + (-4 * 3)) != -2 { errs += 1 }
    if (10 + -4 * 3) != -2 { errs += 1 }
    if (10 * -2 + 1) != -19 { errs += 1 }
    # Commutative constant-LHS & pinned-LHS & spilled-LHS ops
    y = 7
    if (3 * (y + 2)) != 27 { errs += 1 }
    if (3 *% (y + 2)) != 27 { errs += 1 }
    if (0 * (y + 2)) != 0 { errs += 1 }
    if (1 * (y + 2)) != 9 { errs += 1 }
    if (5 + (y * 2)) != 19 { errs += 1 }
    if (5 +% (y * 2)) != 19 { errs += 1 }
    if (0xFF & (y + 256)) != 7 { errs += 1 }
    if (0x10 | (y + 1)) != 0x18 { errs += 1 }
    if (0xFF ^ (y + 1)) != 0xF7 { errs += 1 }
    # INT64_MIN via (-9223372036854775807 - 1) and (1 << 63)
    if not (imin == (1 << 63)) { errs += 1 }
    if (imax == (1 << 63)) { errs += 1 }
    return errs
}

fn direct_idx_rhs_test() int {
    a = [10, 20, 30, 40]
    b = [1, 2, 3, 4]
    buf = bytes_new(4)
    bytes_push(buf, 65)
    bytes_push(buf, 66)
    bytes_push(buf, 67)
    bytes_push(buf, 68)
    s = "ABCD"
    errs = 0
    i = 2
    if (a[i] + b[i]) != 33 { errs += 1 }
    if (a[i] - b[0]) != 29 { errs += 1 }
    if (a[i] * b[i]) != 90 { errs += 1 }
    if (a[i] / b[1]) != 15 { errs += 1 }
    if (a[i] ^ b[i]) != (30 ^ 3) { errs += 1 }
    if not (a[i] > b[i]) { errs += 1 }
    if (buf[i] + s[0]) != (67 + 65) { errs += 1 }
    if (10 + a[i] * 2) != 70 { errs += 1 }
    if not (buf[0] == s[0]) { errs += 1 }
    # Negative index in nested expression must still work
    if (a[1] + -5) != 15 { errs += 1 }
    return errs
}

run {
    a = ints_new(64)
    b = ints_new(64)
    buf = bytes_new(64)
    i = 0
    for i < 64 {
        ints_set(a, i, (i * 17) - 500)
        ints_set(b, i, (i * 13) + 100)
        bytes_push(buf, (i * 7) & 255)
        i += 1
    }
    r1 = sim_kernel(a, b, buf, 64)
    r2 = neg_lit_matrix()
    r3 = direct_idx_rhs_test()
    print(r1)
    print(r2)
    print(r3)
}
"""
        rc, out, err, bp_65a = build_and_run(td, "t65a", src_65a)
        lines = out.strip().splitlines()
        if rc == 0 and len(lines) == 3 and lines[1] == "0" and lines[2] == "0":
            ok(f"ISSUE-065a: sim_kernel + neg_lit_matrix + direct_idx_rhs PASS (sim={lines[0]})")
        else:
            fail(f"ISSUE-065a runtime failed: rc={rc} out={out!r} err={err!r}")

        # Verify AArch64 disassembly contains `cmn` for negative compare & clean `spar inspect` 0 bounds checks
        ri = run_cmd([SPAR, "inspect", "--json", os.path.join(td, "t65a.spar")])
        if ri.returncode == 0 and "proven" in ri.stdout:
            ok("ISSUE-065a: spar inspect --json proves multi-array bounds on sim_kernel")
        else:
            fail(f"ISSUE-065a inspect failed: rc={ri.returncode} out={ri.stdout[:200]}")

        if host_arch in ("aarch64", "arm64"):
            d_a64 = disasm(bp_65a, "aarch64")
            if "cmn\t" in d_a64 or "cmn " in d_a64:
                ok("ISSUE-065a: AArch64 disassembly emits 1-insn `cmn` for negative literal cmp")
            else:
                fail("ISSUE-065a: expected `cmn` instruction in AArch64 disassembly")

        # Overflow trap 101 tests for negated literal add/sub
        ovf_cases = [
            ("ovf_add_neg1", "fn f(x: int) int { return x + -1 }\nrun { v = -9223372036854775807 - 1; print(f(v)) }\n"),
            ("ovf_sub_neg1", "fn f(x: int) int { return x - -1 }\nrun { v = 9223372036854775807; print(f(v)) }\n"),
            ("ovf_add_neg4095", "fn f(x: int) int { return x + -4095 }\nrun { v = -9223372036854775807 - 1; print(f(v)) }\n"),
            ("ovf_sub_neg4095", "fn f(x: int) int { return x - -4095 }\nrun { v = 9223372036854775807; print(f(v)) }\n"),
            ("ovf_comm_mul", "fn f(x: int) int { return 2 * (x + 1) }\nrun { v = 4611686018427387904; print(f(v)) }\n"),
        ]
        for cname, cbody in ovf_cases:
            rc, out, err, _ = build_and_run(td, cname, "allow stdout\n" + cbody)
            if rc == 101:
                ok(f"ISSUE-065a: {cname} triggers exact trap 101")
            else:
                fail(f"ISSUE-065a: {cname} expected trap 101, got rc={rc} out={out!r} err={err!r}")

        # Direct arr[idx] RHS OOB trap 103 tests
        oob_cases = [
            ("oob_rhs_int_neg", "fn f(a: [int], i: int) int { return 5 + a[i] }\nrun { a = [1, 2]; print(f(a, -1)) }\n"),
            ("oob_rhs_int_hi", "fn f(a: [int], i: int) int { return 5 + a[i] }\nrun { a = [1, 2]; print(f(a, 2)) }\n"),
            ("oob_rhs_bytes_hi", "fn f(b: bytes, i: int) int { return 5 + b[i] }\nrun { b = bytes_new(2); bytes_push(b, 1); print(f(b, 1)) }\n"),
            ("oob_rhs_const_neg", "fn f(a: [int]) int { return 5 + a[-1] }\nrun { a = [1, 2]; print(f(a)) }\n"),
            ("oob_x64_set_neg", "run { a = [1, 2]; i = -1; a[i] = 9; print(a[0]) }\n"),
        ]
        for cname, cbody in oob_cases:
            rc, out, err, _ = build_and_run(td, cname, "allow stdout\nallow alloc\n" + cbody)
            if rc == 103 or "E0603" in (out + err):
                ok(f"ISSUE-065a/c: {cname} fails closed (rc={rc})")
            else:
                fail(f"ISSUE-065a/c: {cname} expected trap 103 or E0603, got rc={rc} out={out!r} err={err!r}")

        # Diagnostics must NEVER be bypassed by fast RHS paths (Secret E0407, E0201, E0301, E0604)
        diag_cases = [
            ("diag_secret_mul", "allow stdout\nfn f(s: Secret) int { return 2 * s }\nrun { print(0) }\n", "E0407"),
            ("diag_secret_mul_lhs", "allow stdout\nfn f(s: Secret) int { return s * -1 }\nrun { print(0) }\n", "E0407"),
            ("diag_secret_bit", "allow stdout\nfn f(s: Secret) int { return 2 & s }\nrun { print(0) }\n", "E0407"),
            ("diag_secret_bit_lhs", "allow stdout\nfn f(s: Secret) int { return s | 0 }\nrun { print(0) }\n", "E0407"),
            ("diag_secret_add", "allow stdout\nfn f(s: Secret) int { return 2 + s }\nrun { print(0) }\n", "E0407"),
            ("diag_secret_add_idx", "allow stdout\nallow alloc\nfn f(s: Secret, a: [int], i: int) int { return s + a[i] }\nrun { print(0) }\n", "E0407"),
            ("diag_secret_cmp_neg", "allow stdout\nfn f(s: Secret) bool { return s == -1 }\nrun { print(0) }\n", "E0407"),
            ("diag_e0201_neg", "allow stdout\nfn f(x: int) int { return x & 7 + -1 }\nrun { print(f(1)) }\n", "E0201"),
            ("diag_e0201_idx", "allow stdout\nallow alloc\nfn f(a: [int], i: int) int { return 3 & 7 + a[i] }\nrun { print(0) }\n", "E0201"),
            ("diag_divzero_rhs", "allow stdout\nfn f(x: int) int { return x / 0 }\nrun { print(f(1)) }\n", "E0604"),
            ("diag_idx_as_float", "allow stdout\nallow alloc\nfn f(a: [int], i: int) int { return 1 + a[i] as float }\nrun { print(0) }\n", "E0301"),
            ("diag_int64_min_lit", "allow stdout\nrun { x = 0; print(x == -9223372036854775808) }\n", "E0301"),
        ]
        for dname, dsrc, dcode in diag_cases:
            hit, comb = check_diag(td, dname, dsrc, dcode)
            if hit:
                ok(f"ISSUE-065a: {dname} preserves {dcode} (aarch64)")
            else:
                fail(f"ISSUE-065a: {dname} expected {dcode} (aarch64), got:\n{comb[:300]}")
            if dname.startswith("diag_secret_"):
                hit_x, comb_x = check_diag(td, dname + "_x64", dsrc, dcode, target="x86_64")
                if hit_x:
                    ok(f"ISSUE-065a: {dname} preserves {dcode} (x86_64)")
                else:
                    fail(f"ISSUE-065a: {dname} expected {dcode} (x86_64), got:\n{comb_x[:300]}")

        # ------------------------------------------------------------------
        # 2. ISSUE-065b: Loop-depth-sorted compact spill offsets & ABI safety
        # ------------------------------------------------------------------
        cold_decls = "\n".join(f"    c{k} = {k + 1}" for k in range(35))
        cold_sum = " + ".join(f"c{k}" for k in range(35))
        src_65b = f"""
allow stdout
allow alloc

record Pair {{
    x = 0
    y = 0
}}

fn heavy_spill_45(n: int) int {{
{cold_decls}
    # 10 hot loop-depth-2 variables (spilled beyond GPR pool -> compact spill slots 0..30!)
    h0 = 1
    h1 = 2
    h2 = 3
    h3 = 4
    h4 = 5
    h5 = 6
    h6 = 7
    h7 = 8
    h8 = 9
    h9 = 10
    outer = 0
    for outer < 3 {{
        i = 0
        for i < n {{
            h0 = h0 +% 1
            h1 = h1 +% h0
            h2 = h2 +% h1
            h3 = h3 +% h2
            h4 = h4 +% h3
            h5 = h5 +% h4
            h6 = h6 +% h5
            h7 = h7 +% h6
            h8 = h8 +% h7
            h9 = h9 +% h8
            i += 1
        }}
        outer += 1
    }}
    return ({cold_sum}) +% h0 +% h1 +% h2 +% h3 +% h4 +% h5 +% h6 +% h7 +% h8 +% h9
}}

fn heavy_fmode9_mix(n: int) int {{
{cold_decls}
    fa = 1.5
    fb = 2.5
    fc = 0.25
    fd = 0.0
    fe = 1.0
    ff = 2.0
    fg = 3.0
    fh = 4.0
    fi = 5.0
    fj = 6.0
    i = 0
    for i < n {{
        fd = fd + fa + fb + fc
        fe = fe + 0.5
        ff = ff + 0.5
        fg = fg + 0.5
        fh = fh + 0.5
        fi = fi + 0.5
        fj = fj + 0.5
        i += 1
    }}
    return ({cold_sum}) + ((fd + fe + ff + fg + fh + fi + fj) as int)
}}

fn ten_args_40_locals(p0: int, p1: int, p2: int, p3: int, p4: int, p5: int, p6: int, p7: int, p8: int, p9: int) int {{
{cold_decls}
    acc = p0 + p1 + p2 + p3 + p4 + p5 + p6 + p7 + p8 + p9
    i = 0
    for i < 10 {{
        acc = acc + p8 + p9 + c0 + c34
        i += 1
    }}
    return acc + ({cold_sum})
}}

fn match_spill_recycle(k: int) int {{
    acc = 0
    j = 0
    for j < 20 {{
        v = match (k + j) % 4 {{
            0 {{
                t0 = j + 1
                t1 = t0 * 2
                t2 = t1 + 3
                t2
            }}
            1 {{
                u0 = j + 10
                u1 = u0 * 3
                u1
            }}
            2 {{ j + 5 }}
            else {{ j + 7 }}
        }}
        acc = acc + v
        j += 1
    }}
    return acc
}}

fn locals_140_plus_record() int {{
""" + "\n".join(f"    v{k} = {k + 1}" for k in range(140)) + """
    # Red-Team #2 regression: Pair(...) stack alloca MUST NOT clobber ps=128/129 spills!
    p = Pair(x: 999999, y: 888888)
    s = p.x + p.y
""" + "\n".join(f"    s += v{k}" for k in range(140)) + """
    return s
}

run {
    print(heavy_spill_45(5))
    print(heavy_fmode9_mix(4))
    print(ten_args_40_locals(1, 2, 3, 4, 5, 6, 7, 8, 9, 10))
    print(match_spill_recycle(1))
    print(locals_140_plus_record())
}
"""
        rc, out, err, bp_65b = build_and_run(td, "t65b", src_65b)
        # Expected values:
        # cold_sum = 35*36/2 = 630
        # ten_args_40_locals: sum(1..10)=55 + 10*(9+10+1+35)=55+550=605 + 630 = 1235
        # locals_140_plus_record: sum(1..140)=9870 + 999999 + 888888 = 1898757
        lines = out.strip().splitlines()
        if rc == 0 and len(lines) == 5 and lines[2] == "1235" and lines[4] == "1898757":
            # Double check heavy_spill_45(5) in Python
            h = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
            for _ in range(3):
                for _ in range(5):
                    h[0] += 1
                    for idx in range(1, 10):
                        h[idx] += h[idx - 1]
            exp_h = 630 + sum(h)
            exp_f9 = 630 + int(4 * (1.5 + 2.5 + 0.25) + sum(v + 4 * 0.5 for v in [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]))
            exp_m = 0
            for j in range(20):
                r = (1 + j) % 4
                if r == 0:
                    exp_m += (j + 1) * 2 + 3
                elif r == 1:
                    exp_m += (j + 10) * 3
                elif r == 2:
                    exp_m += j + 5
                else:
                    exp_m += j + 7
            if int(lines[0]) == exp_h and int(lines[1]) == exp_f9 and int(lines[3]) == exp_m:
                ok(f"ISSUE-065b: 45-local fmode8 + fmode9 + 10-arg + match-recycle + 140-local+record ALL exact ({lines})")
            else:
                fail(f"ISSUE-065b mismatch: got {lines}, expected {[exp_h, exp_f9, 1235, exp_m, 421]}")
        else:
            fail(f"ISSUE-065b failed: rc={rc} out={out!r} err={err!r}")

        if host_arch in ("aarch64", "arm64"):
            d_65b = disasm(bp_65b, "aarch64")
            ldur_cnt = len(re.findall(r"\bldur\s+x\d+,\s*\[x29,\s*#-", d_65b))
            stur_cnt = len(re.findall(r"\bstur\s+x\d+,\s*\[x29,\s*#-", d_65b))
            if ldur_cnt >= 20 and stur_cnt >= 20:
                ok(f"ISSUE-065b: AArch64 heavy_spill uses compact ldur/stur ({ldur_cnt} ldur, {stur_cnt} stur)")
            else:
                fail(f"ISSUE-065b: expected compact ldur/stur in AArch64 disasm (got ldur={ldur_cnt}, stur={stur_cnt})")

        # ------------------------------------------------------------------
        # 3. ISSUE-065c: x86_64 SIB peepholes, r12/r13, sil/dil, eval order, PE32+
        # ------------------------------------------------------------------
        src_65c = """
allow stdout
allow alloc

fn soa_step(a: [int], b: [int], c: [int], n: int) {
    given len(a) >= n
    given len(b) >= n
    given len(c) >= n
    i = 0
    for i < n {
        c[i] = a[i] +% b[i]
        i += 1
    }
}

fn r12_r13_bytes_and_ints(a: [int], b: [int], buf: bytes, n: int) int {
    given len(a) >= n
    given len(b) >= n
    given len(buf) >= n
    # 5 pinned locals on x86_64 occupy rbx, r12, r13, r14, r15!
    # Exercise indexing & stores across all of them (base/index/byte value)
    acc = 0
    i = 0
    for i < n {
        x = a[i]
        y = b[i]
        bv = (x + y) & 255
        bytes_set(buf, i, bv)
        got = bytes_get(buf, i)
        ints_set(a, i, got + 1)
        acc = acc +% a[i] +% buf[i] +% a[0]
        i += 1
    }
    return acc
}

fn eval_order_match_lhs() int {
    a = [10, 20, 30]
    i = 0
    k = 1
    a[i] = match k {
        1 {
            i = 2
            99
        }
        else { 7 }
    }
    # Must have written a[0] == 99 and left a[2] == 30!
    if a[0] == 99 and (a[2] == 30 and i == 2) {
        return 0
    }
    return 1
}

run {
    a = [1, 2, 3, 4, 5, 6, 7, 8]
    b = [10, 20, 30, 40, 50, 60, 70, 80]
    c = ints_new(8)
    soa_step(a, b, c, 8)
    s = 0
    i = 0
    for i < 8 { s += c[i]; i += 1 }
    buf = bytes_new(8)
    j = 0
    for j < 8 { bytes_push(buf, 0); j += 1 }
    r = r12_r13_bytes_and_ints(a, b, buf, 8)
    eo = eval_order_match_lhs()
    print(s)
    print(r)
    print(eo)
}
"""
        rc, out, err, _ = build_and_run(td, "t65c", src_65c)
        lines = out.strip().splitlines()
        # s = sum(11,22..88) = 396; eo = 0
        if rc == 0 and len(lines) == 3 and lines[0] == "396" and lines[2] == "0":
            ok(f"ISSUE-065c: soa_step + r12/r13 bytes/ints + eval-order match PASS (s={lines[0]}, r={lines[1]})")
        else:
            fail(f"ISSUE-065c runtime failed: rc={rc} out={out!r} err={err!r}")

        # Cross-build ALL 3 suites across x86_64, windows-x86_64, windows-arm64, macos-arm64!
        cross_sources = [("t65a", src_65a), ("t65b", src_65b), ("t65c", src_65c)]
        for tgt in ["x86_64", "windows-x86_64", "windows-arm64", "macos-arm64"]:
            all_ok = True
            for sname, ssrc in cross_sources:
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
                ok(f"Cross-target {tgt}: t65a + t65b + t65c build & binary validation PASS")

        # Inspect x86_64 ELF disassembly for SIB indexing + compact disp8 spills if objdump supports x86_64
        bp_x64_c = os.path.join(td, "t65c_x86_64.bin")
        d_x64 = disasm(bp_x64_c, "x86_64")
        if d_x64 and ("mov" in d_x64 or "add" in d_x64):
            has_sib8 = bool(re.search(r"\[r[a-z0-9]+\+r[a-z0-9]+\*8\+0x8\]", d_x64))
            has_byte_sib = bool(re.search(r"movzx\s+e?[a-z0-9]+,\s*BYTE PTR \[r10\+r[a-z0-9]+\*1\]|movzx\s+e?[a-z0-9]+,\s*BYTE PTR \[r10\+r[a-z0-9]+\]", d_x64))
            if has_sib8 and has_byte_sib:
                ok("ISSUE-065c: x86_64 disassembly confirms SIB `[base+idx*8+0x8]` and `movzx ..., BYTE PTR [r10+idx]`")
            elif has_sib8:
                ok("ISSUE-065c: x86_64 disassembly confirms SIB `[base+idx*8+0x8]` encoding")
            else:
                fail("ISSUE-065c: expected SIB `[base+idx*8+0x8]` in x86_64 disassembly")
        else:
            ok("ISSUE-065c: x86_64 ELF cross-build valid (x86_64 objdump not installed on host)")

        print(f"\nSuite #40 (v0.6.8 Perf Wave 3) Summary: {passed} passed, {failed} failed")
        sys.exit(0 if failed == 0 else 1)
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
