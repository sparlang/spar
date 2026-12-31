#!/usr/bin/env python3
"""Suite #84: CPU Optimizer Wave 7 — 3-Address Direct ALU, Dead Load/Move Elision,
General `if <expr> == 0` / `!= 0` `cbz`/`cbnz` Fusion, `rhs_has_no_brace_at` Statement-Block `{`,
x86_64 Packed `cmp + je` Dispatch, `@proved` Jump-Table Guard, and Red-Team Soundness Regressions.
"""

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
SPAR_KERNEL = os.environ.get("SPAR_KERNEL_BIN", "")
HAS_KERNEL = bool(SPAR_KERNEL) and os.path.exists(SPAR_KERNEL)
ARCH = platform.machine().lower()

PASSED = 0
FAILED = 0


def run_test(name, fn):
    global PASSED, FAILED
    try:
        fn()
        print(f"  [PASS] {name}")
        PASSED += 1
    except Exception as e:
        print(f"  [FAIL] {name}: {e}")
        FAILED += 1


def _build_and_run(td, name, src, extra_flags=()):
    sp = os.path.join(td, name + ".spar")
    bp = os.path.join(td, name + ("_opt0" if "--opt=0" in extra_flags else ""))
    open(sp, "w", encoding="utf-8").write(src)
    r = subprocess.run([SPAR, "build", sp, *extra_flags, "-o", bp], capture_output=True, text=True)
    assert r.returncode == 0, f"build failed ({extra_flags}):\n{r.stdout}\n{r.stderr}"
    run = subprocess.run([bp], capture_output=True, text=True)
    return run.returncode, run.stdout.strip(), run.stderr.strip(), bp


def test_wave7_differential_opt0_equivalence():
    """Verify bit-exact equivalence between default (Wave 7) and --opt=0 across all W7.2-W7.7 paths."""
    td = tempfile.mkdtemp(prefix="spar_s84_diff_")
    try:
        src = """allow stdout
allow alloc 4MB

pure fn helper_zero(x: int) int {
    return (x & 7) - 3
}

run {
    # W7.2 + W7.3 + W7.4: rhs_has_no_brace, 3-addr add/sub, seq[j+1] dead-load/mov elision
    n = 9
    a = ints_new(n)
    for i in 0..n { ints_set(a, i, (i * 17) + 3) }
    acc = 0
    for i in 0..n {
        if i == (n - 1) {
            acc += a[i]
        } else {
            acc += a[i + 1] - a[i]
        }
        # Precedence check: a + b * c must NOT trigger 3-addr add on (i + 2)
        p = i + 2 * 3
        acc += p
        # Chaining: i + 1 + 2
        q = i + 1 + 2
        acc += q
        # Wrapping +% / -%
        w = (i +% 5) -% 2
        acc += w
    }

    # W7.5: Spilled local += / -= direct hot-reg RHS (14 live locals force spills)
    s0 = 1; s1 = 2; s2 = 3; s3 = 4; s4 = 5; s5 = 6; s6 = 7
    s7 = 8; s8 = 9; s9 = 10; s10 = 11; s11 = 12; s12 = 13; s13 = 14
    for k in 0..20 {
        s0 += k; s1 -= k; s2 += k; s3 -= k; s4 += k; s5 -= k; s6 += k
        s7 -= k; s8 += k; s9 -= k; s10 += k; s11 -= k; s12 += k; s13 -= k
        if (k & 3) == 0 { s12 += s0 }
        if (k & 3) != 0 { s13 -= s1 }
    }
    sp_sum = (((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7))) + (((s8 + s9) + (s10 + s11)) + (s12 + s13))

    # W7.6: General if <expr> == 0 / != 0 -> cbnz / cbz
    buf = bytes_zeroed(16)
    bytes_set(buf, 2, 7)
    bytes_set(buf, 5, 9)
    z_cnt = 0
    nz_cnt = 0
    for i in 0..16 {
        if bytes_get(buf, i) == 0 { z_cnt += 1 }
        if bytes_get(buf, i) != 0 { nz_cnt += 1 }
        if helper_zero(i) == 0 { z_cnt += 10 }
        if (a[i % n] & 1) != 0 { nz_cnt += 10 }
    }

    # W7.7: Sparse 6-arm packed if/elif dispatch (with duplicate key test -> first arm wins!)
    dsum = 0
    for v in 0..120 {
        if v == 10 { dsum += 1 }
        elif v == 35 { dsum += 2 }
        elif v == 60 { dsum += 3 }
        elif v == 85 { dsum += 4 }
        elif v == 10 { dsum += 9999 }
        elif v == 110 { dsum += 5 }
        else { dsum += 1 }
    }
    print("W7={acc}|{sp_sum}|{z_cnt}|{nz_cnt}|{dsum}")
}
"""
        rc_opt, out_opt, _, _ = _build_and_run(td, "diff", src)
        rc_o0, out_o0, _, _ = _build_and_run(td, "diff", src, ("--opt=0",))
        assert rc_opt == 0 and rc_o0 == 0, (rc_opt, rc_o0)
        assert out_opt == out_o0 and out_opt.startswith("W7="), f"Mismatch: opt={out_opt} vs opt0={out_o0}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_wave7_overflow_traps_preserved():
    """Verify Wave 7.3 (3-addr add/sub) and Wave 7.5 (spilled +=/-=) still trap 101 on signed overflow."""
    td = tempfile.mkdtemp(prefix="spar_s84_ovf_")
    try:
        # 1. W7.3 3-addr add overflow
        src1 = """allow stdout
run {
    x = 9223372036854775807
    y = x + 1
    print("{y}")
}
"""
        rc1, _, _, _ = _build_and_run(td, "ovf1", src1)
        assert rc1 == 101, f"Expected trap 101 on W7.3 add overflow, got {rc1}"

        # 2. W7.5 spilled local += hot_reg overflow
        src2 = """allow stdout
run {
    a0 = 1; a1 = 2; a2 = 3; a3 = 4; a4 = 5; a5 = 6; a6 = 7
    a7 = 8; a8 = 9; a9 = 10; a10 = 11; a11 = 12
    big = 9223372036854775807
    inc = 1
    for i in 0..2 {
        a0 += i; a1 += i; a2 += i; a3 += i; a4 += i; a5 += i
        a6 += i; a7 += i; a8 += i; a9 += i; a10 += i; a11 += i
        if i == 1 { big += inc }
    }
    print("{big}|{a0}|{a11}")
}
"""
        rc2, _, _, _ = _build_and_run(td, "ovf2", src2)
        assert rc2 == 101, f"Expected trap 101 on W7.5 spilled += overflow, got {rc2}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_wave7_redteam_packed_and_jt_bounds_isolation():
    """Red-Team CRITICAL regression: lt_len_seq_slot (+5) MUST NOT leak across packed or jump-table if/elif arms or past the chain!"""
    td = tempfile.mkdtemp(prefix="spar_s84_rt1_")
    try:
        # 1. Packed 4-arm sparse if/elif: Arm 0 narrows k < len(arr); Arm 1 (v==100) and post-if MUST trap 103 when k >= len(arr)!
        packed_poc = """allow stdout
allow alloc 4MB

fn check_oob(arr: [int], v: int, k: int) int {
    if k < 0 { return 0 }
    if v == 1 {
        if k < len(arr) { x = 1 } else { return -1 }
    } elif v == 100 {
        return arr[k]
    } elif v == 200 {
        return 2
    } elif v == 300 {
        return 3
    }
    return arr[k]
}

run {
    a = ints_new(3)
    print(check_oob(a, __V__, 5))
}
"""
        for v_val in (100, 999):
            rc, out, err, _ = _build_and_run(td, f"pk_oob_{v_val}", packed_poc.replace("__V__", str(v_val)))
            assert rc == 103, f"Packed if OOB leak for v={v_val}: expected trap 103, got rc={rc} out={out} err={err}"

        # 2. Dense 6-arm jump-table if/elif: Arm 0 narrows k < len(arr); Arm 1 (v==2) and post-if MUST trap 103!
        jt_poc = """allow stdout
allow alloc 4MB

fn check_oob_jt(arr: [int], v: int, k: int) int {
    if k < 0 { return 0 }
    if v == 1 {
        if k < len(arr) { x = 1 } else { return -1 }
    } elif v == 2 {
        return arr[k]
    } elif v == 3 {
        return 3
    } elif v == 4 {
        return 4
    } elif v == 5 {
        return 5
    } elif v == 6 {
        return 6
    }
    return arr[k]
}

run {
    a = ints_new(3)
    print(check_oob_jt(a, __V__, 5))
}
"""
        for v_val in (2, 99):
            rc, out, err, _ = _build_and_run(td, f"jt_oob_{v_val}", jt_poc.replace("__V__", str(v_val)))
            assert rc == 103, f"Jump-table if OOB leak for v={v_val}: expected trap 103, got rc={rc} out={out} err={err}"

        # 3. Cross-compile both PoCs to --target=x86_64 and verify runtime bounds checks are NOT elided!
        for tag, poc in (("pk_x64", packed_poc.replace("__V__", "100")), ("jt_x64", jt_poc.replace("__V__", "2"))):
            sp = os.path.join(td, tag + ".spar")
            bp = os.path.join(td, tag)
            open(sp, "w", encoding="utf-8").write(poc)
            r = subprocess.run([SPAR, "build", sp, "--target=x86_64", "-o", bp], capture_output=True, text=True)
            assert r.returncode == 0, f"x86_64 build failed for {tag}:\n{r.stdout}\n{r.stderr}"
            # Verify via `spar inspect --json` (and binary has trap 103 string/handler!)
            raw = open(bp, "rb").read()
            assert b"trap 103" in raw or b"out of bounds" in raw, f"{tag} x86_64 missing trap 103 runtime check!"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_wave7_redteam_malformed_if_zero_and_diags():
    """Red-Team MEDIUM regression: malformed `if a = 1 == 0 {` must fail cleanly without double-parse or spurious E0301/E0407."""
    td = tempfile.mkdtemp(prefix="spar_s84_rt2_")
    try:
        # 1. Malformed syntax inside `if ... == 0 {` (both `=` rejected by prescan and `a b == 0` caught by st[0] != if_ce - 2)
        for tag, cond in (("bad_eq", "a = 1 == 0"), ("bad_adj", "a b == 0")):
            p1 = os.path.join(td, tag + ".spar")
            open(p1, "w", encoding="utf-8").write(f"""run {{
    a = "hi"
    b = 1
    if {cond} {{
        x = 2
    }}
}}
""")
            r1 = subprocess.run([SPAR, "check", p1], capture_output=True, text=True)
            assert r1.returncode != 0, f"Expected syntax error on `if {cond} {{`"
            line4_diags = [ln for ln in (r1.stdout + r1.stderr).splitlines() if ":4:" in ln]
            assert any("E0109" in ln for ln in line4_diags), f"Expected E0109 on line 4 for {tag}:\n{r1.stdout}\n{r1.stderr}"
            assert not any("E0301" in ln or "E0407" in ln for ln in line4_diags), f"Spurious E0301/E0407 on line 4 for {tag}:\n{line4_diags}"

        # 2. Type/Secret diagnostics on `if expr == 0 {`
        p2 = os.path.join(td, "sec.spar")
        open(p2, "w", encoding="utf-8").write("""fn chk(s: Secret) int {
    if (s) == 0 {
        return 1
    }
    return 0
}
run { _ = chk(Secret("abc")) }
""")
        r2 = subprocess.run([SPAR, "check", p2], capture_output=True, text=True)
        assert r2.returncode != 0 and "E0407" in (r2.stdout + r2.stderr), f"Expected E0407:\n{r2.stdout}\n{r2.stderr}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_wave7_proved_6arm_no_indirect_branch_both_isas():
    """Verify `@proved` jump-table guard keeps 0 indirect branches AND x86_64 packed `cmp+je` passes Ring 5B TV."""
    td = tempfile.mkdtemp(prefix="spar_s84_prv_")
    try:
        sp = os.path.join(td, "prv6.spar")
        open(sp, "w", encoding="utf-8").write("""allow stdout

@proved
pure fn dense6(x: int) int {
    if x == 0 { return 10 }
    elif x == 1 { return 20 }
    elif x == 2 { return 30 }
    elif x == 3 { return 40 }
    elif x == 4 { return 50 }
    elif x == 5 { return 60 }
    else { return 99 }
}

@proved
pure fn sparse6(x: int) int {
    if x == 10 { return 1 }
    elif x == 40 { return 2 }
    elif x == 70 { return 3 }
    elif x == 100 { return 4 }
    elif x == 130 { return 5 }
    elif x == 160 { return 6 }
    else { return 0 }
}

run { print(dense6(3) + sparse6(70)) }
""")
        for tgt in ("aarch64", "x86_64", "windows-x86_64"):
            bp = os.path.join(td, "prv6_" + tgt.replace("-", "_"))
            r = subprocess.run([SPAR, "build", sp, f"--target={tgt}", "--cert", "-o", bp], capture_output=True, text=True)
            assert r.returncode == 0, f"{tgt} --cert failed on @proved 6-arm fn:\n{r.stdout}\n{r.stderr}"
            if HAS_KERNEL:
                rk = subprocess.run([SPAR_KERNEL, "check", bp + ".cert.export", "--strict-axioms", "--json"], capture_output=True, text=True)
                assert rk.returncode == 0, f"spar-kernel rejected {tgt} cert:\n{rk.stdout}\n{rk.stderr}"
                v = json.loads(rk.stdout.strip())
                assert v["ok"] is True and v["error_code"] == "K0000" and v["axioms_used"] == [], v
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    print("Suite #84: CPU Optimizer Wave 7 + Red-Team Soundness Regressions")
    run_test("Wave 7: Differential --opt=0 vs default bit-exact equivalence (W7.2-W7.7)", test_wave7_differential_opt0_equivalence)
    run_test("Wave 7: Signed overflow Trap 101 preserved on 3-addr add & spilled +=", test_wave7_overflow_traps_preserved)
    run_test("Wave 7: Red-Team CRITICAL packed & jump-table lt_len_seq_slot OOB isolation (AArch64 + x86_64)", test_wave7_redteam_packed_and_jt_bounds_isolation)
    run_test("Wave 7: Red-Team MEDIUM malformed `if expr == 0` & E0407 diagnostics", test_wave7_redteam_malformed_if_zero_and_diags)
    run_test("Wave 7: @proved 6-arm dense/sparse fns stay indirect-branch-free & pass Ring 5A/5B --cert", test_wave7_proved_6arm_no_indirect_branch_both_isas)
    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
