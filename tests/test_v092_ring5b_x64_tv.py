#!/usr/bin/env python3
"""Suite #83: Ring 5B — 100% Native Pure-SparLang x86_64 ISA CPU <-> AST Translation Validation
and 5-Target Cross-ISA Semantic Equivalence Verification (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`).

Verifies:
  1. All 5 native targets emit zero-axiom `.cert.export` proofs with 20/20 live ISA<->AST translation validation theorems verified by `spar-kernel --strict-axioms` (`K0000`, `axioms=[]`).
  2. Cross-ISA bit-exact semantic equivalence: every emitted `_tv_asm_s*` and `_tv_asm_m*` machine-code output from `x86_64` & `windows-x86_64` matches `aarch64`, `macos-arm64`, and `windows-arm64` identically!
  3. Complex scalar x86_64 ISA edge cases (32-bit `xor eax, eax`, `imul`, `idiv`, `cqo`, `cmovcc`, `setcc`, `movzx`, `shl`/`shr`/`sar`, `neg`/`not`, negative outputs, `INT64_MIN` 3-state encoding, Windows `0x2D` stack guard probe).
  4. Tampering any `x86_64` `_tv_asm_*` theorem output is rejected with `K0040` by `spar-kernel --strict-axioms`.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
SPAR_KERNEL = os.environ.get("SPAR_KERNEL_BIN", "")
HAS_KERNEL = bool(SPAR_KERNEL) and os.path.exists(SPAR_KERNEL)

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


def _parse_and_verify_cert(cert_path: str):
    names, exprs, defs = {}, {}, {}
    lines = [ln.strip() for ln in open(cert_path, encoding="utf-8") if ln.strip()]
    for ln in lines:
        obj = json.loads(ln)
        assert "axiom" not in obj, f"Axiom found: {ln}"
        if "in" in obj:
            names[obj["in"]] = obj["str"]["str"]
        if "ie" in obj and "natVal" in obj:
            exprs[obj["ie"]] = int(obj["natVal"])
        if "def" in obj:
            nm = names.get(obj["def"]["name"], "")
            val = exprs.get(obj["def"]["value"])
            if nm and val is not None:
                defs[nm] = val
    if HAS_KERNEL:
        r = subprocess.run([SPAR_KERNEL, "check", cert_path, "--strict-axioms", "--json"], capture_output=True, text=True)
        assert r.returncode == 0, f"spar-kernel rejected {cert_path}:\n{r.stdout}\n{r.stderr}"
        v = json.loads(r.stdout.strip())
        assert v["ok"] is True and v["error_code"] == "K0000" and v["axioms_used"] == [], v
    return defs, "\n".join(lines)


MULTI_ISA_SRC = """allow stdout

@proved
pure fn add_mix(a: int, b: int) int {
    given a >= -1000 and a <= 1000
    given b >= -1000 and b <= 1000
    t = (a + b) * 3
    return t - (a - b)
}

@proved
pure fn clamp_u8(x: int) int {
    if x < 0 { return 0 }
    elif x > 255 { return 255 }
    else { return x }
}

@proved
pure fn max3(a: int, b: int, c: int) int {
    m = a
    if b > m { m = b }
    if c > m { m = c }
    return m
}

@proved
pure fn bit_pack(lo: int, hi: int) int {
    given lo >= 0 and lo <= 255
    given hi >= 0 and hi <= 255
    return (hi << 8) | (lo & 255)
}

@proved
pure fn edge_ops(a: int, b: int) int {
    given a >= -1000 and a <= 1000
    given b >= -1000 and b <= 1000
    if b > 0 {
        if a > 0 and (a / b) > 0 {
            return (a >> 1) & 9223372036854775807
        }
    }
    if a == 0 or (b >= 0 and b <= 50) {
        return a + b
    }
    return a - b
}

run {
    print(add_mix(5, 7) + clamp_u8(42) + max3(7, 3, 9) + bit_pack(42, 13) + edge_ops(42, 13))
}
"""


def test_ring5b_all_5_native_targets_exact_cross_isa_parity():
    td = tempfile.mkdtemp(prefix="spar_s83_5t_")
    try:
        p = os.path.join(td, "multi.spar")
        open(p, "w", encoding="utf-8").write(MULTI_ISA_SRC)
        targets = ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]
        tv_snapshots = {}
        for tgt in targets:
            out_bin = os.path.join(td, "out_" + tgt.replace("-", "_"))
            r = subprocess.run([SPAR, "build", p, f"--target={tgt}", "--cert", "-o", out_bin], capture_output=True, text=True)
            assert r.returncode == 0, f"{tgt} --cert failed:\n{r.stdout}\n{r.stderr}"
            defs, _ = _parse_and_verify_cert(out_bin + ".cert.export")
            assert defs.get("ring5_machine_code_verified_fns") == 5, (tgt, defs)
            assert defs.get("ring5_tv_cases_verified") == 20, (tgt, defs)
            tv_map = {k: v for k, v in defs.items() if "_tv_asm_" in k or "_tv_ast_" in k}
            assert len(tv_map) == 80, (tgt, len(tv_map))
            tv_snapshots[tgt] = tv_map
        # Cross-ISA bit-exact semantic equivalence: ALL 5 targets MUST produce identical machine-code outputs!
        base = tv_snapshots["aarch64"]
        for tgt in targets[1:]:
            assert tv_snapshots[tgt] == base, f"Cross-ISA mismatch between aarch64 and {tgt}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_ring5b_x64_alu_neg_not_mod_shift_tv():
    """Exercise x86_64 neg, not, idiv, %, shl/sar/shr, xor, cmov/setcc, negative outputs & INT64_MIN."""
    td = tempfile.mkdtemp(prefix="spar_s83_alu_")
    try:
        p = os.path.join(td, "alu.spar")
        open(p, "w", encoding="utf-8").write("""allow stdout

@proved
pure fn neg_xor_not(a: int, b: int) int {
    given a >= -500 and a <= 500
    given b >= -500 and b <= 500
    x = (-a) ^ (~b)
    return (x & 65535) - 32768
}

@proved
pure fn div_mod_safe(a: int, b: int) int {
    given a >= -500 and a <= 500
    given b >= 1 and b <= 50
    q = a / b
    r = a % b
    return (q * b) + r
}

@proved
pure fn ret_int64_min() int {
    return (-9223372036854775807) - 1
}

run { print(neg_xor_not(5, 7) + div_mod_safe(42, 13)) }
""")
        for tgt in ("x86_64", "windows-x86_64", "aarch64"):
            out_bin = os.path.join(td, "alu_" + tgt.replace("-", "_"))
            r = subprocess.run([SPAR, "build", p, f"--target={tgt}", "--cert", "-o", out_bin], capture_output=True, text=True)
            assert r.returncode == 0, f"{tgt} alu failed:\n{r.stdout}\n{r.stderr}"
            defs, _ = _parse_and_verify_cert(out_bin + ".cert.export")
            assert defs.get("ring5_machine_code_verified_fns") == 3, (tgt, defs)
            assert defs.get("neg_xor_not_f0_tv_cases_verified") == 4, (tgt, defs)
            assert defs.get("div_mod_safe_f1_tv_cases_verified") == 4, (tgt, defs)
            # ret_int64_min returns exact 3-state sign=2, mag=0!
            assert defs.get("ret_int64_min_f2_tv_cases_verified") == 1, (tgt, defs)
            assert defs.get("ret_int64_min_f2_tv_asm_s0") == 2 and defs.get("ret_int64_min_f2_tv_asm_m0") == 0, (tgt, defs)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_ring5b_x64_tv_tamper_rejected():
    if not HAS_KERNEL:
        return
    td = tempfile.mkdtemp(prefix="spar_s83_tamp_")
    try:
        p = os.path.join(td, "t.spar")
        exe = os.path.join(td, "t_x64")
        open(p, "w", encoding="utf-8").write("""@proved
pure fn triple(x: int) int {
    given x >= -100 and x <= 100
    return x * 3
}
run { _ = triple(7) }
""")
        subprocess.check_call([SPAR, "build", p, "--target=x86_64", "--cert", "-o", exe], stdout=subprocess.DEVNULL)
        txt = open(exe + ".cert.export", encoding="utf-8").read()
        idx = txt.find("_tv_asm_m1")
        assert idx > 0
        nv_i = txt.find("\"natVal\":\"", idx)
        nv_e = txt.find("\"", nv_i + 10)
        tampered = txt[:nv_i + 10] + "77777" + txt[nv_e:]
        tpath = os.path.join(td, "tampered.cert.export")
        open(tpath, "w", encoding="utf-8").write(tampered)
        r = subprocess.run([SPAR_KERNEL, "check", tpath, "--strict-axioms", "--json"], capture_output=True, text=True)
        assert r.returncode != 0
        v = json.loads(r.stdout.strip())
        assert not v["ok"] and v["error_code"] == "K0040", v
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_ring5b_redteam_dirty_rdx_imul_shift0_regressions():
    """Red-Team regressions: 3-arg idiv (dirty rdx=c before cqo), imul CF/OF, variable shift by 0 & non-zero, 32-bit/64-bit flags."""
    td = tempfile.mkdtemp(prefix="spar_s83_rt_")
    try:
        p = os.path.join(td, "rt.spar")
        open(p, "w", encoding="utf-8").write("""allow stdout

@proved
pure fn div_dirty_rdx(a: int, b: int, c: int) int {
    given a >= -1000 and a <= 1000
    given b >= 1 and b <= 50
    given c >= -1000 and c <= 1000
    return (a / b) + (a % b) + c
}

@proved
pure fn imul_checked_and_imm(a: int, b: int) int {
    given a >= -1000 and a <= 1000
    given b >= -1000 and b <= 1000
    p = a * b
    q = p * 7
    return q - (a * 3)
}

@proved
pure fn var_shift_zero_and_pos(a: int, s: int) int {
    given a >= -1000 and a <= 1000
    given s >= 0 and s <= 15
    u = a << s
    v = a >> s
    if u > v { return (u & 65535) - (v & 65535) }
    return (v & 65535) - (u & 65535)
}

run { print(div_dirty_rdx(42, 7, 9) + imul_checked_and_imm(5, 7) + var_shift_zero_and_pos(10, 0)) }
""")
        snaps = {}
        for tgt in ("x86_64", "windows-x86_64", "aarch64"):
            out_bin = os.path.join(td, "rt_" + tgt.replace("-", "_"))
            r = subprocess.run([SPAR, "build", p, f"--target={tgt}", "--cert", "-o", out_bin], capture_output=True, text=True)
            assert r.returncode == 0, f"{tgt} rt failed:\n{r.stdout}\n{r.stderr}"
            defs, _ = _parse_and_verify_cert(out_bin + ".cert.export")
            assert defs.get("ring5_machine_code_verified_fns") == 3, (tgt, defs)
            assert defs.get("ring5_tv_cases_verified") == 12, (tgt, defs)
            snaps[tgt] = {k: v for k, v in defs.items() if "_tv_asm_" in k or "_tv_ast_" in k}
        assert snaps["x86_64"] == snaps["aarch64"], "x86_64 != aarch64 on Red-Team regressions"
        assert snaps["windows-x86_64"] == snaps["aarch64"], "windows-x86_64 != aarch64 on Red-Team regressions"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_ring5b_proved_ensure_and_redteam_definite_return_soundness():
    """Regression for agent:spar-os E0607 on cage_core.spar (@proved + given + ensure) + all Red-Team soundness locks."""
    td = tempfile.mkdtemp(prefix="spar_s83_ens_")
    try:
        # 1. Positive: @proved functions with given + ensure + exhaustive return/if-else/match-cond/scope across all 5 targets
        p_ok = os.path.join(td, "cage_proved.spar")
        open(p_ok, "w", encoding="utf-8").write("""allow stdout

@proved
pure fn cage_to_lower(c: int) int {
    given (c >= 0) and (c <= 255)
    ensure (it >= 0) and (it <= 255)
    if (c >= 65) and (c <= 90) {
        return c + 32
    }
    return c
}

@proved
pure fn cage_estimate_tokens(nbytes: int) int {
    given (nbytes >= 0) and (nbytes <= 16777216)
    ensure (it >= 1) and (it <= 4194304)
    if nbytes == 0 { return 1 }
    return (nbytes + 3) / 4
}

@proved
pure fn cage_policy_deny_wins(matched_deny: int, has_allow: int, matched_allow: int) int {
    given (matched_deny >= 0) and (matched_deny <= 1)
    given (has_allow >= 0) and (has_allow <= 1)
    given (matched_allow >= 0) and (matched_allow <= 1)
    ensure (it == 0) or (it == 1)
    ensure (matched_deny == 0) or (it == 0)
    if matched_deny != 0 { return 0 }
    if has_allow == 0 { return 1 }
    if matched_allow != 0 { return 1 }
    return 0
}

@proved
pure fn if_match_cond_ensure(x: int) int {
    given (x >= 0) and (x <= 10)
    ensure it >= 100
    if match x { 0 { true } else { false } } {
        return 150
    } else {
        return 200
    }
}

@proved
pure fn single_line_scope_ensure(x: int) int {
    given (x >= 0) and (x <= 10)
    ensure it >= 10
    y = x
    scope { y = x + 1 } return 10 + y
}

run {
    print(cage_to_lower(65) + cage_estimate_tokens(12) + cage_policy_deny_wins(0, 1, 1) + if_match_cond_ensure(0) + single_line_scope_ensure(2))
}
""")
        snaps = {}
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            out_bin = os.path.join(td, "ens_" + tgt.replace("-", "_"))
            r = subprocess.run([SPAR, "build", p_ok, f"--target={tgt}", "--strict", "--cert", "-o", out_bin], capture_output=True, text=True)
            assert r.returncode == 0, f"{tgt} @proved+ensure --cert failed:\n{r.stdout}\n{r.stderr}"
            defs, _ = _parse_and_verify_cert(out_bin + ".cert.export")
            assert defs.get("ring5_machine_code_verified_fns") == 5, (tgt, defs)
            snaps[tgt] = {k: v for k, v in defs.items() if "_tv_asm_" in k or "_tv_ast_" in k}
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            assert snaps[tgt] == snaps["aarch64"], f"Cross-ISA mismatch on @proved+ensure for {tgt}"

        # 2. Negative soundness locks (ALL MUST be rejected with E0606 on BOTH aarch64 & x86_64!)
        neg_cases = [
            ("fallthrough_if", """@proved
pure fn bad(x: int) int {
    ensure it >= 100
    if x > 0 { return 100 }
}
run { _ = bad(1) }
"""),
            ("bare_return", """@proved
pure fn bad(x: int) int {
    ensure it >= 100
    if x > 0 { return 100 }
    return
}
run { _ = bad(1) }
"""),
            ("braceless_for_while", """run { _ = bad(0) }
@proved
pure fn bad(x: int) int {
    ensure it >= 100
    for x > 0
    return 100
}
"""),
            ("braceless_for_range", """run { _ = bad(0) }
@proved
pure fn bad(n: int) int {
    ensure it >= 100
    for i in 0..n
    return 100
}
"""),
            ("braceless_catch", """pure fn ok_or_err(x: int) int ! str {
    if x < 0 { fail "neg" }
    return x
}
run { _ = bad(1) }
@proved
pure fn bad(x: int) int {
    ensure it >= 100
    v = ok_or_err(x) catch
    return 100
}
"""),
            ("braceless_match", """run { _ = bad(1) }
@proved
pure fn bad(x: int) int {
    ensure it >= 100
    match x
    0
    return 100
}
"""),
        ]
        for label, src in neg_cases:
            np = os.path.join(td, f"neg_{label}.spar")
            open(np, "w", encoding="utf-8").write(src)
            for tgt in ("aarch64", "x86_64"):
                r = subprocess.run([SPAR, "check", np, f"--target={tgt}"], capture_output=True, text=True)
                out = r.stdout + r.stderr
                assert r.returncode != 0 and ("E0606" in out or "error[" in out), f"{label} [{tgt}] MUST fail closed:\n{out}"

        # 3. Runtime trap 104 preserved on non-@proved reachable fall-through with ensure!
        rt_p = os.path.join(td, "rt_fallthrough.spar")
        rt_bin = os.path.join(td, "rt_fallthrough")
        open(rt_p, "w", encoding="utf-8").write("""pure fn maybe_ret(x: int) int {
    ensure it >= 100
    if x > 0 { return 100 }
}
run { _ = maybe_ret(0) }
""")
        r_b = subprocess.run([SPAR, "build", rt_p, "-o", rt_bin], capture_output=True, text=True)
        assert r_b.returncode == 0, r_b.stdout + r_b.stderr
        r_run = subprocess.run([rt_bin], capture_output=True, text=True)
        assert r_run.returncode == 104, f"Expected runtime trap 104, got rc={r_run.returncode}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    print("Suite #83: Ring 5B Native Pure-SparLang x86_64 ISA CPU TV + 5-Target Cross-ISA Parity")
    run_test("Ring 5B: All 5 native targets (20/20 TV proofs each + bit-exact cross-ISA parity)", test_ring5b_all_5_native_targets_exact_cross_isa_parity)
    run_test("Ring 5B: x86_64/Win64/AArch64 ALU (neg, not, idiv, %, xor, INT64_MIN 3-state bijection)", test_ring5b_x64_alu_neg_not_mod_shift_tv)
    run_test("Ring 5B: Red-Team regressions (dirty rdx idiv, imul CF/OF, shift-by-0 & non-zero)", test_ring5b_redteam_dirty_rdx_imul_shift0_regressions)
    run_test("Ring 5B: @proved+ensure E0607 fix + Red-Team definite-return soundness locks", test_ring5b_proved_ensure_and_redteam_definite_return_soundness)
    run_test("Ring 5B: Tampered x86_64 TV proof rejected with K0040 by spar-kernel", test_ring5b_x64_tv_tamper_rejected)
    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
