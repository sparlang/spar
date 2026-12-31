#!/usr/bin/env python3
"""Permanent regression & Red-Team test suite for SparLang v0.6.0 Step 3A P0 Compiler Fixes:
  - ISSUE-002: Float string interpolation `"{x}"` via tree-shaken `_rt_f64_to_str` (st[514])
  - ISSUE-003: >= 19-digit & scientific float literals (`1.0e18`, `1.5e-6`, `1.7976931348623157e308`, `5e-324`)
  - ISSUE-004: `spar check --strict --format=agent` / compact / human buffer overflow `trap[103]` guard
  - ISSUE-020: AAPCS64 > 8 / 30-parameter calls (direct, method, sibling, module, indirect, ranged, x18-safe)
  - ISSUE-021: `{str: str}` map lookup `m["k"] or "MISS"` (str? lookahead, preserving stored `""`)
  - ISSUE-023: Target-consistent `pure fn` effect checking on `tensor_set` / `tensor_dot_row` / `tensor_l2_sq_row`
  - ISSUE-028: Float `+=` / `-=` / `*=` on locals and record fields (AArch64 + x86_64)
  - ISSUE-032: x86_64 / windows-x86_64 >= 17 & 25-param `disp32` stack-arg & frame lowering
  - ISSUE-033: `bytes` indexing `b[i]` / `b[i] = v` bounds-checked byte access + immutable `str` write rejection

Multi-arch safe (Linux ARM64, Linux x86_64, Apple Silicon macOS).
"""

import json
import os
import platform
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
ALL_TARGETS = ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]

passed = 0
failed = 0


def ok(name):
    global passed
    passed += 1
    print(f"  PASS: {name}")


def fail(name, detail):
    global failed
    failed += 1
    print(f"  FAIL: {name}: {detail}")


def run_cmd(args, cwd=ROOT):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=60)


def build_and_run(td, name, src, extra_files=None):
    if extra_files:
        for rel, content in extra_files.items():
            fp = os.path.join(td, rel)
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            with open(fp, "w", encoding="utf-8") as f:
                f.write(content)
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    rb = run_cmd([SPAR, "build", f"--target={HOST_TARGET}", sp, "-o", bp])
    if rb.returncode != 0:
        return rb, None
    rr = run_cmd([bp])
    return rb, rr


def cross_build_all(td, name, src, extra_files=None):
    if extra_files:
        for rel, content in extra_files.items():
            fp = os.path.join(td, rel)
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            with open(fp, "w", encoding="utf-8") as f:
                f.write(content)
    sp = os.path.join(td, f"{name}_x.spar")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    errs = []
    out_paths = {}
    for tgt in ALL_TARGETS:
        ext = ".exe" if tgt.startswith("windows-") else ""
        bp = os.path.join(td, f"{name}_{tgt}{ext}")
        rb = run_cmd([SPAR, "build", f"--target={tgt}", sp, "-o", bp])
        if rb.returncode != 0:
            errs.append(f"{tgt}: rc={rb.returncode} {rb.stdout.strip()} {rb.stderr.strip()}")
        else:
            out_paths[tgt] = bp
    return errs, out_paths


def main():
    td = tempfile.mkdtemp(prefix="spar_step3a_p0_")
    try:
        # 1. ISSUE-002: Float string interpolation (including large, scientific, NaN/Inf, arena, builtin-only)
        src_002 = """allow stdout
allow alloc

run {
    a = 0.0
    b = 3.14159
    c = -42.5
    d = 900000000000000.0
    e = 1000000000000000.0
    f = 1.0e18
    g = 1.5e-6
    h = 1.7976931348623157e308
    sub = 5e-324
    rnd = 9.99999
    z = 0.0
    nan_v = z / z
    pinf = 1.0 / z
    ninf = -1.0 / z
    print("a={a}|b={b}|c={c}")
    print("d={d}|e={e}")
    print("f={f}|g={g}|h={h}|sub={sub}|rnd={rnd}")
    print("sp={nan_v}|{pinf}|{ninf}")
    s_all = "{a}|{b}|{c}|{d}|{e}|{f}|{g}|{h}|{sub}|{rnd}|{nan_v}|{pinf}|{ninf}"
    print("str={s_all}")
    arena 65536 {
        s_ar = "{d},{f},{g}"
        print("ar={s_ar}")
    }
}
"""
        rb, rr = build_and_run(td, "issue002", src_002)
        exp_002 = (
            "a=0.0|b=3.1416|c=-42.5\n"
            "d=900000000000000.0|e=1000000000000000.0\n"
            "f=1.0e18|g=1.5e-6|h=1.7977e308|sub=4.9407e-324|rnd=10.0\n"
            "sp=NaN|Infinity|-Infinity\n"
            "str=0.0|3.1416|-42.5|900000000000000.0|1000000000000000.0|1.0e18|1.5e-6|1.7977e308|4.9407e-324|10.0|NaN|Infinity|-Infinity\n"
            "ar=900000000000000.0,1.0e18,1.5e-6\n"
        )
        if rb.returncode == 0 and rr.returncode == 0 and rr.stdout == exp_002:
            ok("ISSUE-002 float string interpolation (fixed, 9e14, 1e15, sci, subnormal, NaN/Inf, arena)")
        else:
            fail("ISSUE-002 float string interpolation", f"rc={rb.returncode}/{rr.returncode if rr else -1} out={rr.stdout if rr else rb.stdout!r} exp={exp_002!r}")

        # 1b. ISSUE-002: Float interpolation from builtin with ZERO float literals in file (st[53] prescan)
        src_002b = """allow stdout
allow alloc

run {
    t = tensor_zeros(1, 4)
    print("td={tensor_dot_row(t, 0, t, 0)}")
}
"""
        rb, rr = build_and_run(td, "issue002_no_lit", src_002b)
        if rb.returncode == 0 and rr.returncode == 0 and rr.stdout == "td=0.0\n":
            ok("ISSUE-002 float interpolation from tensor_dot_row with zero float literals")
        else:
            fail("ISSUE-002 zero-literal float interp", f"rc={rb.returncode}/{rr.returncode if rr else -1} out={rr.stdout if rr else rb.stdout!r}")

        errs, _ = cross_build_all(td, "issue002", src_002)
        if not errs:
            ok("ISSUE-002 5-target cross-build (aarch64/x86_64/macos/win-x64/win-arm64)")
        else:
            fail("ISSUE-002 5-target cross-build", "; ".join(errs))

        # 2. ISSUE-003: >= 19-digit & scientific float literals + imported module + exact 19-digit int preservation
        mod_003 = """pure fn big_const() float {
    return 1000000000000000000.0 + 1.0e18
}
pure fn tiny_const() float {
    return 1.5e-6 + 5e-7
}
"""
        src_003 = """allow stdout
allow alloc

use mod003

run {
    a = 1000000000000000000.0
    b = 1.0e18
    c = 1e18
    d = 1E+18
    e = 0.000000000000000000001
    i19 = 1000000000000000000
    imax = 9223372036854775807
    print("eq={a == b and b == c and c == d}")
    print("mod={big_const()}|{tiny_const()}|e={e}")
    print("ints={i19}|{imax}")
}
"""
        rb, rr = build_and_run(td, "issue003", src_003, extra_files={"mod003.spar": mod_003})
        exp_003 = (
            "eq=true\n"
            "mod=2.0e18|2.0e-6|e=1.0e-21\n"
            "ints=1000000000000000000|9223372036854775807\n"
        )
        if rb.returncode == 0 and rr.returncode == 0 and rr.stdout == exp_003:
            ok("ISSUE-003 >=19-digit & scientific float literals (root + imported module + INT64_MAX)")
        else:
            fail("ISSUE-003 float literals", f"rc={rb.returncode}/{rr.returncode if rr else -1} out={rr.stdout if rr else rb.stdout!r} exp={exp_003!r}")

        # 3. ISSUE-004: Cascading diagnostics in `spar check --strict --format=agent` / compact / human
        cascade_lines = ["allow stdout", "run {"]
        for idx in range(300):
            cascade_lines.append(f"    v{idx} = missing_ident_{idx} + also_missing_{idx}")
        cascade_lines.append("}")
        p004 = os.path.join(td, "issue004_cascade.spar")
        with open(p004, "w", encoding="utf-8") as f:
            f.write("\n".join(cascade_lines) + "\n")

        r_ag = run_cmd([SPAR, "check", "--strict", "--format=agent", p004])
        try:
            j_ag = json.loads(r_ag.stdout)
            if (
                r_ag.returncode == 1
                and j_ag.get("ok") is False
                and j_ag.get("errors", 0) >= 300
                and j_ag.get("truncated") is True
                and isinstance(j_ag.get("diagnostics"), list)
                and len(j_ag["diagnostics"]) > 0
            ):
                ok(f"ISSUE-004 --format=agent survives 600 cascading errors cleanly (valid JSON, truncated=true, {len(j_ag['diagnostics'])} diags)")
            else:
                fail("ISSUE-004 --format=agent", f"rc={r_ag.returncode} keys={list(j_ag.keys())} errs={j_ag.get('errors')} trunc={j_ag.get('truncated')}")
        except Exception as ex:
            fail("ISSUE-004 --format=agent JSON parse", f"rc={r_ag.returncode} err={ex} stderr={r_ag.stderr!r}")

        r_cp = run_cmd([SPAR, "check", "--strict", "--compact", p004])
        r_hu = run_cmd([SPAR, "check", "--strict", p004])
        if r_cp.returncode == 1 and r_hu.returncode == 1 and "E0303" in r_cp.stdout and "E0303" in r_hu.stdout:
            ok("ISSUE-004 --compact and human check survive 600 cascading errors without trap[103]")
        else:
            fail("ISSUE-004 compact/human", f"rc={r_cp.returncode}/{r_hu.returncode}")

        # 4. ISSUE-020: > 8 & 30-parameter functions (direct, method, sibling, module, indirect, ranged)
        mod_020 = """pure fn mod12(a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, a8: int, a9: int, a10: int, a11: int, a12: int) int {
    return (a1 * 100) + a8 + a9 + (a12 * 10)
}
"""
        src_020 = """allow stdout
allow alloc

use mod020

record Acc {
    base: int
    fn sib12(a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, a8: int, a9: int, a10: int, a11: int, a12: int) int {
        return base + a1 + a8 + a9 + a12
    }
    fn call_sib(a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, a8: int, a9: int, a10: int, a11: int, a12: int) int {
        return sib12(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12)
    }
}

pure fn sum30(a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, a8: int, a9: int, a10: int, a11: int, a12: int, a13: int, a14: int, a15: int, a16: int, a17: int, a18: int, a19: int, a20: int, a21: int, a22: int, a23: int, a24: int, a25: int, a26: int, a27: int, a28: int, a29: int, a30: int) int {
    return (((((a1 + a2) + (a3 + a4)) + ((a5 + a6) + (a7 + a8))) + (((a9 + a10) + (a11 + a12)) + ((a13 + a14) + (a15 + a16)))) + ((((a17 + a18) + (a19 + a20)) + ((a21 + a22) + (a23 + a24))) + (((a25 + a26) + (a27 + a28)) + (a29 + a30))))
}

fn str30(s1: str, s2: str, s3: str, s4: str, s5: str, s6: str, s7: str, s8: str, s9: str, s10: str, s11: str, s12: str, s13: str, s14: str, s15: str, s16: str, s17: str, s18: str, s19: str, s20: str, s21: str, s22: str, s23: str, s24: str, s25: str, s26: str, s27: str, s28: str, s29: str, s30: str) str {
    return "{s1}-{s8}-{s9}-{s17}-{s18}-{s25}-{s30}"
}

pure fn check_ranged10(a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, a8: int, a9: int, a10: 0..100) int {
    return a1 + a9 + a10
}

pure fn ind7(a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int) int {
    return (a1 * 1000) + (a6 * 10) + a7
}

run {
    s = sum30(1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30)
    t = str30("p1","p2","p3","p4","p5","p6","p7","p8","p9","p10","p11","p12","p13","p14","p15","p16","p17","p18","p19","p20","p21","p22","p23","p24","p25","p26","p27","p28","p29","p30")
    acc = Acc(base: 1000)
    m1 = acc.call_sib(1,2,3,4,5,6,7,8,9,10,11,12)
    m2 = mod020.mod12(1,2,3,4,5,6,7,8,9,10,11,12)
    fp = ind7
    iv = fp(1,2,3,4,5,6,7)
    rv = check_ranged10(1,2,3,4,5,6,7,8,9,50)
    print("sum30={s}|str30={t}|m1={m1}|m2={m2}|iv={iv}|rv={rv}")
}
"""
        rb, rr = build_and_run(td, "issue020", src_020, extra_files={"mod020.spar": mod_020})
        exp_020 = "sum30=465|str30=p1-p8-p9-p17-p18-p25-p30|m1=1030|m2=237|iv=1067|rv=60\n"
        if rb.returncode == 0 and rr.returncode == 0 and rr.stdout == exp_020:
            ok("ISSUE-020 30-param int & str calls + method/sibling/module/indirect/ranged")
        else:
            fail("ISSUE-020 30-param calls", f"rc={rb.returncode}/{rr.returncode if rr else -1} out={rr.stdout if rr else rb.stdout!r} exp={exp_020!r}")

        # 4b. ISSUE-020: Ranged param at slot >= 8 traps 102 when out of range
        src_020_trap = """allow stdout
pure fn check_ranged10(a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, a8: int, a9: int, a10: 0..100) int {
    return a10
}
run {
    x = 150
    print(check_ranged10(1,2,3,4,5,6,7,8,9,x))
}
"""
        rb, rr = build_and_run(td, "issue020_trap", src_020_trap)
        if rb.returncode == 0 and rr.returncode == 105:
            ok("ISSUE-020 ranged param at position 10 traps 105 on out-of-range value")
        else:
            fail("ISSUE-020 ranged param trap", f"rc={rb.returncode}/{rr.returncode if rr else -1}")

        errs, _ = cross_build_all(td, "issue020", src_020, extra_files={"mod020.spar": mod_020})
        if not errs:
            ok("ISSUE-020 5-target cross-build (30 params across all 5 targets)")
        else:
            fail("ISSUE-020 5-target cross-build", "; ".join(errs))

        # 5. ISSUE-021: `{str: str}` map lookup `or` fallback
        src_021 = """allow stdout
allow alloc

run {
    ms = {"a": "alpha", "empty": ""}
    v1 = ms["a"] or "MISS"
    v2 = ms["missing"] or "MISS"
    v3 = ms["empty"] or "MISS"
    v4 = ms["missing"]
    print("v1={v1}|v2={v2}|v3=[{v3}]|v4=[{v4}]")
}
"""
        rb, rr = build_and_run(td, "issue021", src_021)
        exp_021 = "v1=alpha|v2=MISS|v3=[]|v4=[]\n"
        if rb.returncode == 0 and rr.returncode == 0 and rr.stdout == exp_021:
            ok("ISSUE-021 {str: str} map lookup `or` fallback (hit, miss, stored empty, bare lookup)")
        else:
            fail("ISSUE-021 {str: str} or fallback", f"rc={rb.returncode}/{rr.returncode if rr else -1} out={rr.stdout if rr else rb.stdout!r}")

        r_c21 = run_cmd([SPAR, "check", "--strict", os.path.join(td, "issue021.spar")])
        if r_c21.returncode == 0:
            ok("ISSUE-021 passes `spar check --strict` with 0 errors/warnings")
        else:
            fail("ISSUE-021 strict check", f"rc={r_c21.returncode} out={r_c21.stdout}")

        # 6. ISSUE-023: Target-consistent `pure fn` effect checking on `tensor_set` (E0402 on all 5)
        #    and read-only `tensor_dot_row` / `tensor_l2_sq_row` / `tensor_get` (pure on all 5)
        src_023 = """allow stdout
allow alloc

fn fill_row(t: Tensor, row: int, d: int) int {
    for j in 0..d { tensor_set(t, row, j, 1.0) }
    return d
}

pure fn dot_and_l2(t: Tensor) float {
    return (tensor_dot_row(t, 0, t, 0) + tensor_l2_sq_row(t, 0, t, 0)) + tensor_get(t, 0, 0)
}

run {
    t = tensor_zeros(1, 4)
    _n = fill_row(t, 0, 4)
    print("res={dot_and_l2(t)}")
}
"""
        rb, rr = build_and_run(td, "issue023", src_023)
        if rb.returncode == 0 and rr.returncode == 0 and rr.stdout == "res=5.0\n":
            ok("ISSUE-023 pure fn read-only tensor_dot_row/tensor_l2_sq_row/tensor_get native run")
        else:
            fail("ISSUE-023 native run", f"rc={rb.returncode}/{rr.returncode if rr else -1} out={rr.stdout if rr else rb.stdout!r}")

        errs, _ = cross_build_all(td, "issue023", src_023)
        if not errs:
            ok("ISSUE-023 5-target parity (read-only tensor ops pure on all 5 targets)")
        else:
            fail("ISSUE-023 5-target parity", "; ".join(errs))

        src_023_bad = """allow stdout
allow alloc
pure fn bad_fill(t: Tensor) {
    tensor_set(t, 0, 0, 1.0)
}
run {
    t = tensor_zeros(1, 4)
    bad_fill(t)
}
"""
        p023b = os.path.join(td, "issue023_bad.spar")
        with open(p023b, "w", encoding="utf-8") as f:
            f.write(src_023_bad)
        e402_errs = []
        for tgt in ALL_TARGETS:
            rb_b = run_cmd([SPAR, "build", f"--target={tgt}", p023b, "-o", os.path.join(td, f"bad23_{tgt}")])
            if rb_b.returncode == 0 or "E0402" not in rb_b.stdout:
                e402_errs.append(f"{tgt}: rc={rb_b.returncode} out={rb_b.stdout.strip()}")
        if not e402_errs:
            ok("ISSUE-023 5-target parity (tensor_set inside pure fn rejected with E0402 on all 5 targets)")
        else:
            fail("ISSUE-023 tensor_set E0402 parity", "; ".join(e402_errs))

        # 7. ISSUE-028: Float `+=` / `-=` / `*=` on locals & record fields
        src_028 = """allow stdout
allow alloc

record Stats {
    total: float
    fn add_val(v: float) {
        total += v
    }
    fn sub_val(v: float) {
        total -= v
    }
    fn mul_val(v: float) {
        total *= v
    }
}

run {
    acc = 0.0
    acc += 1.5
    acc += 2.25
    acc -= 0.75
    acc *= 2.0
    big = 1000000000000000.0
    big += 1.0
    st = Stats(total: 10.0)
    st.add_val(5.5)
    st.sub_val(3.5)
    st.mul_val(2.0)
    print("acc={acc}|big={big}|rec={st.total}")
}
"""
        rb, rr = build_and_run(td, "issue028", src_028)
        exp_028 = "acc=6.0|big=1000000000000001.0|rec=24.0\n"
        if rb.returncode == 0 and rr.returncode == 0 and rr.stdout == exp_028:
            ok("ISSUE-028 float +=/-=/*= on locals (incl. 1e15) and record fields")
        else:
            fail("ISSUE-028 float compound assign", f"rc={rb.returncode}/{rr.returncode if rr else -1} out={rr.stdout if rr else rb.stdout!r}")

        errs, _ = cross_build_all(td, "issue028", src_028)
        if not errs:
            ok("ISSUE-028 5-target cross-build")
        else:
            fail("ISSUE-028 5-target cross-build", "; ".join(errs))

        # 8. ISSUE-032: >= 17 & 25 int params on x86_64 / windows-x86_64 (disp32 verification + native run)
        src_032 = """allow stdout

fn f16(a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, a8: int, a9: int, a10: int, a11: int, a12: int, a13: int, a14: int, a15: int, a16: int) int {
    return a1 + a16
}

fn f17(a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, a8: int, a9: int, a10: int, a11: int, a12: int, a13: int, a14: int, a15: int, a16: int, a17: int) int {
    return (a1 * 100) + (a2 * 10) + a17
}

fn f25(a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, a8: int, a9: int, a10: int, a11: int, a12: int, a13: int, a14: int, a15: int, a16: int, a17: int, a18: int, a19: int, a20: int, a21: int, a22: int, a23: int, a24: int, a25: int) int {
    return (a1 * 1000) + (a2 * 100) + a21 + a25
}

run {
    r16 = f16(1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16)
    r17 = f17(1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17)
    r25 = f25(1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25)
    print(r16)
    print(r17)
    print(r25)
}
"""
        rb, rr = build_and_run(td, "issue032", src_032)
        if rb.returncode == 0 and rr.returncode == 0 and rr.stdout == "17\n137\n1246\n":
            ok("ISSUE-032 16/17/25-param native execution exact")
        else:
            fail("ISSUE-032 native execution", f"rc={rb.returncode}/{rr.returncode if rr else -1} out={rr.stdout if rr else rb.stdout!r}")

        errs, xpaths = cross_build_all(td, "issue032", src_032)
        if not errs:
            # Verify x86_64 ELF & Windows PE32+ binaries contain disp32 `mov rdi, [rsp + 128]` (48 8B BC 24 80 00 00 00)
            # and disp32 `mov rax, [rbp + 128]` (48 8B 85 80 00 00 00) instead of truncated disp8!
            pat_rsp128 = bytes([0x48, 0x8B, 0xBC, 0x24, 0x80, 0x00, 0x00, 0x00])
            pat_rbp128 = bytes([0x48, 0x8B, 0x85, 0x80, 0x00, 0x00, 0x00])
            x64_blob = open(xpaths["x86_64"], "rb").read()
            win_blob = open(xpaths["windows-x86_64"], "rb").read()
            if (pat_rsp128 in x64_blob and pat_rbp128 in x64_blob) and (pat_rsp128 in win_blob and pat_rbp128 in win_blob):
                ok("ISSUE-032 x86_64 & windows-x86_64 emit exact disp32 [rsp+128] & [rbp+128] (no disp8 wrap)")
            else:
                fail("ISSUE-032 disp32 encoding check", f"x64=({pat_rsp128 in x64_blob},{pat_rbp128 in x64_blob}) win=({pat_rsp128 in win_blob},{pat_rbp128 in win_blob})")
        else:
            fail("ISSUE-032 5-target cross-build", "; ".join(errs))

        # 9. ISSUE-033: `bytes` indexing `b[i]` / `b[i] = v` + immutable `str` write rejection
        src_033 = """allow stdout
allow alloc

run {
    b = bytes_new(16)
    bytes_push(b, 65)
    bytes_push(b, 66)
    bytes_push(b, 67)
    idx = 2
    b[1] = 90
    s = "abc"
    print("b={b[0]},{b[1]},{b[idx]}|bg={bytes_get(b, 1)}|s={s[0]},{s[0..2]}")
}
"""
        rb, rr = build_and_run(td, "issue033", src_033)
        exp_033 = "b=65,90,67|bg=90|s=97,ab\n"
        if rb.returncode == 0 and rr.returncode == 0 and rr.stdout == exp_033:
            ok("ISSUE-033 bytes indexing b[0]/b[idx]/b[1]=90 and str byte indexing s[0] + slice s[0..2]")
        else:
            fail("ISSUE-033 bytes indexing", f"rc={rb.returncode}/{rr.returncode if rr else -1} out={rr.stdout if rr else rb.stdout!r}")

        # 9b. ISSUE-033: Out-of-bounds `b[3]` traps 103
        src_033_oob = """allow stdout
allow alloc
run {
    b = bytes_new(16)
    bytes_push(b, 65)
    bytes_push(b, 66)
    bytes_push(b, 67)
    print(b[3])
}
"""
        rb, rr = build_and_run(td, "issue033_oob", src_033_oob)
        if rb.returncode == 0 and rr.returncode == 103:
            ok("ISSUE-033 out-of-bounds bytes index b[3] traps 103")
        else:
            fail("ISSUE-033 OOB trap", f"rc={rb.returncode}/{rr.returncode if rr else -1}")

        # 9c. ISSUE-033: Mutating immutable `str` via `s[0] = 65` rejected with E0301
        src_033_strw = """allow stdout
run {
    s = "abc"
    s[0] = 65
    print(s)
}
"""
        p_sw = os.path.join(td, "issue033_strw.spar")
        with open(p_sw, "w", encoding="utf-8") as f:
            f.write(src_033_strw)
        r_sw = run_cmd([SPAR, "check", p_sw])
        if r_sw.returncode != 0 and "E0301" in r_sw.stdout:
            ok("ISSUE-033 mutating immutable str via s[0] = 65 rejected with E0301")
        else:
            fail("ISSUE-033 immutable str write", f"rc={r_sw.returncode} out={r_sw.stdout}")

        errs, _ = cross_build_all(td, "issue033", src_033)
        if not errs:
            ok("ISSUE-033 5-target cross-build")
        else:
            fail("ISSUE-033 5-target cross-build", "; ".join(errs))

        # 10. Red-Team Regressions (RT-1..RT-4)
        # RT-1: Chained `or` on {str: str} and {str: int}
        src_rt1 = """allow stdout
allow alloc
run {
    ms = {"b": "beta", "empty": ""}
    mi = {"b": 42}
    c1 = ms["a"] or ms["b"] or "MISS"
    c2 = ms["a"] or ms["z"] or "MISS"
    c3 = ms["empty"] or ms["b"] or "MISS"
    c4 = mi["a"] or mi["b"] or 99
    c5 = mi["a"] or mi["z"] or 99
    print("rt1={c1}|{c2}|[{c3}]|{c4}|{c5}")
}
"""
        rb, rr = build_and_run(td, "rt1_chained_or", src_rt1)
        if rb.returncode == 0 and rr.returncode == 0 and rr.stdout == "rt1=beta|MISS|[]|42|99\n":
            ok("RT-1 chained `or` on {str: str} and {str: int} (no sentinel leak)")
        else:
            fail("RT-1 chained or", f"rc={rb.returncode}/{rr.returncode if rr else -1} out={rr.stdout if rr else rb.stdout!r}")

        # RT-2: Exact IEEE-754 round-to-nearest-even (no double-rounding or trailing-zero sticky bug; 33-digit precision)
        src_rt2 = """allow stdout
run {
    e_even = 4503599627370496.5000
    e_lo1 = 4503599627370496.495
    e_lo2 = 4503599627370496.499
    e_base = 4503599627370496.0
    e_below = 1.00000000000000011102230246251565
    e_above = 1.00000000000000011102230246251566
    print("eq1={e_even == e_base}|eq2={e_lo1 == e_base}|eq3={e_lo2 == e_base}|lo={e_below == 1.0}|gt={e_above > 1.0}")
}
"""
        rb, rr = build_and_run(td, "rt2_ieee_round", src_rt2)
        if rb.returncode == 0 and rr.returncode == 0 and rr.stdout == "eq1=true|eq2=true|eq3=true|lo=true|gt=true\n":
            ok("RT-2 exact IEEE-754 midpoint rounding (.5000/.495/.499 & 33-digit 10^-32 discrimination)")
        else:
            fail("RT-2 IEEE-754 rounding", f"rc={rb.returncode}/{rr.returncode if rr else -1} out={rr.stdout if rr else rb.stdout!r}")

        # RT-3: Overflowing non-float integer literal rejected with E0301 (no silent truncation)
        p_rt3 = os.path.join(td, "rt3_int_ovf.spar")
        with open(p_rt3, "w", encoding="utf-8") as f:
            f.write("allow stdout\nrun {\n    x = 9223372036854775808\n    print(x)\n}\n")
        r_rt3 = run_cmd([SPAR, "check", p_rt3])
        if r_rt3.returncode != 0 and "E0301" in r_rt3.stdout:
            ok("RT-3 overflowing decimal integer literal (INT64_MAX+1) rejected with E0301")
        else:
            fail("RT-3 int overflow diagnostic", f"rc={r_rt3.returncode} out={r_rt3.stdout}")

        # RT-4: Float/int type mismatch on compound assignment rejected with E0301 on both backends
        p_rt4 = os.path.join(td, "rt4_cmp_assign.spar")
        with open(p_rt4, "w", encoding="utf-8") as f:
            f.write("allow stdout\nrun {\n    f = 1.5\n    f += 1\n    n = 2\n    n += 1.5\n    print(f)\n    print(n)\n}\n")
        rt4_errs = []
        for tgt in ["aarch64", "x86_64"]:
            r_rt4 = run_cmd([SPAR, "build", f"--target={tgt}", p_rt4, "-o", os.path.join(td, f"rt4_{tgt}")])
            if r_rt4.returncode == 0 or r_rt4.stdout.count("E0301") < 2:
                rt4_errs.append(f"{tgt}: rc={r_rt4.returncode} out={r_rt4.stdout.strip()}")
        if not rt4_errs:
            ok("RT-4 float+=int and int+=float rejected with E0301 on both aarch64 and x86_64")
        else:
            fail("RT-4 compound assign mismatch", "; ".join(rt4_errs))

        # 11. Zero-bloat check: minimal hello still exact on all 5 targets
        hello = os.path.join(td, "minimal_hello.spar")
        with open(hello, "w", encoding="utf-8") as f:
            f.write('allow stdout\n\nrun {\n    print("hello")\n}\n')
        floors = {
            "aarch64": 680,
            "x86_64": 568,
            "macos-arm64": 33300,
            "windows-x86_64": 2048,
            "windows-arm64": 2560,
        }
        floor_errs = []
        for tgt, exp_sz in floors.items():
            ext = ".exe" if tgt.startswith("windows-") else ""
            bp = os.path.join(td, f"hello_{tgt}{ext}")
            rb = run_cmd([SPAR, "build", f"--target={tgt}", hello, "-o", bp])
            if rb.returncode != 0:
                floor_errs.append(f"{tgt} build failed")
            else:
                got = os.path.getsize(bp)
                if got != exp_sz:
                    floor_errs.append(f"{tgt}: got {got} B, expected {exp_sz} B")
        if not floor_errs:
            ok("Zero-bloat 5-target hello binary floors exact (680/568/33300/2048/2560 B)")
        else:
            fail("Zero-bloat 5-target hello floors", "; ".join(floor_errs))

        print(f"\nStep 3A P0 Compiler Fixes: {passed} passed, {failed} failed")
        return 0 if failed == 0 else 1
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
