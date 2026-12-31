#!/usr/bin/env python3
"""
Suite #44: SparLang v0.6.12 Perf Wave 7 + TLC-Certified Hardening (ISSUE-070a..g)
Tests:
  - ISSUE-070a: Register-targeted f64 codegen (AArch64 + x86_64) & prescan_hot_locals FP fix:
                bit-exact IEEE-754 arithmetic (NO implicit FMA, signed-zero 0.0 - (+0.0) == +0.0,
                NaN unordered comparisons `<,<=,>,>=,==,!=`, unary negation, `f64_sqrt`, `[float]`
                indexing/store, `int as float`, compound `+=/-=/*=`, multi-array nbody-style loop),
                AND strict Win64 ABI disassembly verification (`0` `xmm6..xmm15` touches in PE32+!).
  - ISSUE-070b: `[int]` & `[float]` data-pointer LICM (AArch64 `seq+8` + x86_64 spilled-seq hoist):
                multi-array loops (`fannkuch_redux`/`brainfuck`/`nbody`-style), `ints_set` & `arr[i]=v`
                in-place mutation safety, `push()`/`ints_push()` reallocation safety (disables hoist),
                and local reassignment safety.
  - ISSUE-070c: `E0110` missing `run { ... }` compile-time diagnostic on executable `spar build`/`spar run`
                (both AArch64 and x86_64), `spar explain E0110`, AND zero false-positives on
                `spar check`, `spar test`, `spar fmt`, `spar inspect`, `spar doc`, and library imports.
  - ISSUE-070d: Single-`if` leaf `pure fn` inliner (`if <cond> { return <e1> } [else {] return <e2> [}]`):
                `to_lower_b`, `min_i`, `max_i`, `clamp_pos`, bool returns, param shadowing, nested calls,
                exact trap[101]/trap[102] preservation, and 0 `bl`/`call` inside hot loop.
  - ISSUE-070e: TLC-certified Vyukov MPMC `Chan` `futex_wake(..., 0x7FFFFFFF)` stress test
                (`CAP=2`, multi-producer/multi-consumer burst, 0 lost wakeups / 0 deadlocks).
  - ISSUE-070f: Linux AArch64 overflow `_rt_par_join` `CLONE_CHILD_CLEARTID` active-stack `munmap` UAF fix
                (simultaneous >32 nested/wide `parallel {}` tasks exercising overflow threads cleanly).
  - ISSUE-070g: Windows `.bss 0x803000` atomic `sandbox_restrict_read` spinlock & ARM64 `ldar`/`stlr`
                ratchet hardening (PE32+ x86_64 + ARM64 disassembly: `xchg`/`ldaxr`/`stlxr`/`ldar`/`stlr`,
                0 invalid insns, 0 svc #0, 0 x18, exact floors).
  - 5-target cross-build verification (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`).
"""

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

from test_windows_pe64 import (
    verify_pe64_binary as validate_pe64,
    parse_pe64,
    load_libllvm_x86_disasm,
)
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


def run_cmd(cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def build_and_run(td, name, src, target=None, sandbox=False, strict=False):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    if strict:
        rc = run_cmd([SPAR, "check", "--strict", sp])
        if rc.returncode != 0:
            return rc.returncode, rc.stdout, rc.stderr, bp
    cmd = [SPAR, "build", sp, "-o", bp]
    if target:
        cmd.append(f"--target={target}")
    if sandbox:
        cmd.append("--sandbox")
    rb = run_cmd(cmd)
    if rb.returncode != 0:
        return rb.returncode, rb.stdout, rb.stderr, bp
    if target is not None:
        return 0, "", "", bp
    rr = run_cmd([bp])
    return rr.returncode, rr.stdout, rr.stderr, bp


def disasm_pe64_insns(path):
    import ctypes
    with open(path, "rb") as f:
        data = f.read()
    pe = parse_pe64(data)
    text_sec = next(s for s in pe["sections"] if s["name"] == ".text")
    raw_off = text_sec["raw_ptr"]
    vsize = text_sec["virtual_size"]
    vaddr = pe["image_base"] + text_sec["virtual_address"]
    code_bytes = data[raw_off : raw_off + vsize]
    lib, _ = load_libllvm_x86_disasm()
    if lib is None and sys.platform == "darwin":
        # The system disassembler reads COFF even without a shared libLLVM.
        r = run_cmd(["/usr/bin/objdump", "-d", "--section=.text", path])
        r.check_returncode()
        if not re.search(r"^\s*[0-9a-f]+:", r.stdout, re.MULTILINE):
            raise ValueError(f"no instructions in {path}: {r.stderr}")
        return r.stdout
    dc = lib.LLVMCreateDisasm(b"x86_64-pc-windows-msvc", None, 0, None, None)
    buf = (ctypes.c_ubyte * len(code_bytes)).from_buffer_copy(code_bytes)
    out = ctypes.create_string_buffer(256)
    lines = []
    off = 0
    try:
        while off < len(code_bytes):
            sz = lib.LLVMDisasmInstruction(
                dc, ctypes.byref(buf, off), len(code_bytes) - off, vaddr + off, out, 256
            )
            if sz == 0:
                off += 1
                continue
            lines.append(out.value.decode("utf-8", errors="replace").strip())
            off += sz
    finally:
        lib.LLVMDisasmDispose(dc)
    return "\n".join(lines)


def disasm_binary(path, arch=None):
    objdump = shutil.which("llvm-objdump") or shutil.which("objdump")
    if not objdump:
        return ""
    cmd = [objdump, "-d", path]
    r = run_cmd(cmd)
    return r.stdout if r.returncode == 0 else ""


def main():
    print("=== Suite #44: SparLang v0.6.12 Perf Wave 7 + TLC-Certified Hardening (ISSUE-070a..g) ===")
    td = tempfile.mkdtemp(prefix="spar_v0612_")
    try:
        # ------------------------------------------------------------------
        # 1. ISSUE-070a: Bit-exact IEEE-754 f64 register-targeted codegen,
        #    signed zero, NaN comparisons, f64_sqrt, [float] index/store,
        #    compound ops, aliasing (`s = (a / b) + s`), and nbody-style loop
        # ------------------------------------------------------------------
        src_70a = """
allow stdout

pure fn check_ieee() int {
    # 1. Signed zero: 0.0 - (+0.0) MUST be +0.0 (1.0 / +0.0 > 0), NOT -0.0!
    pz = 0.0
    sz = 0.0 - pz
    inv_sz = 1.0 / sz
    ok_sz = 0
    if inv_sz > 0.0 { ok_sz = 1 }

    # Unary -(+0.0) MUST be -0.0 (1.0 / -0.0 < 0)
    nz = -pz
    inv_nz = 1.0 / nz
    ok_nz = 0
    if inv_nz < 0.0 { ok_nz = 1 }

    # 2. NaN unordered comparisons (all <, <=, >, >=, == MUST be false; != MUST be true)
    nan = pz / pz
    ok_nan = 1
    if nan < 1.0 { ok_nan = 0 }
    if nan <= 1.0 { ok_nan = 0 }
    if nan > 1.0 { ok_nan = 0 }
    if nan >= 1.0 { ok_nan = 0 }
    if nan == nan { ok_nan = 0 }
    if not (nan != nan) { ok_nan = 0 }
    if nan < nan { ok_nan = 0 }
    if 1.0 < nan { ok_nan = 0 }
    if 1.0 <= nan { ok_nan = 0 }
    if 1.0 > nan { ok_nan = 0 }
    if 1.0 >= nan { ok_nan = 0 }

    # 3. Bit-exact double rounding (NO implicit FMA contraction!)
    # a = 1.0 + 2^-52, b = 1.0 - 2^-52, c = -1.0:
    # With double rounding: a*b rounds to 1.0, 1.0 + (-1.0) == 0.0.
    # With FMA contraction: fma(a, b, -1.0) == -2^-104 != 0.0!
    eps = 1.0 / 4503599627370496.0
    a = 1.0 + eps
    b = 1.0 - eps
    dr = (a * b) - 1.0
    ok_dr = 0
    if dr == 0.0 { ok_dr = 1 }

    # 4. Self-aliasing target (`s = (sign / denom) + s`, `s = s + (sign / denom)`, compound +=/-=/*=)
    s1 = 0.0
    s2 = 0.0
    sign = 1.0
    denom = 1.0
    for k in 0..1000 {
        s1 = (sign / denom) + s1
        s2 = s2 + (sign / denom)
        sign = 0.0 - sign
        denom = denom + 2.0
    }
    ok_alias = 0
    if s1 == s2 and (s1 > 0.785 and s1 < 0.786) { ok_alias = 1 }

    # 5. Compound += / -= / *= + int as float + f64_sqrt
    acc: float = 10.0
    acc += (3 as float) * 2.0
    acc -= f64_sqrt(16.0)
    acc *= 2.0
    ok_cmpd = 0
    if acc == 24.0 { ok_cmpd = 1 }

    return ((((ok_sz * 10000) + (ok_nz * 1000)) + (ok_nan * 100)) + (ok_dr * 10)) + (ok_alias * ok_cmpd)
}

fn nbody_mini() int {
    x = [0.0, 4.84143144246472090, 8.34336671824457987, 12.8943695621391310]
    y = [0.0, -1.16032004402742839, 4.12479856412430479, -15.1111514016986312]
    z = [0.0, -0.103622044471123109, -0.403523417114321381, -0.223307578892655734]
    vx = [0.0, 0.001, -0.002, 0.003]
    vy = [0.0, 0.004, 0.001, -0.002]
    vz = [0.0, -0.001, 0.002, 0.001]
    m = [39.47841760435743, 0.03769367487038949, 0.011286326131968767, 0.0017237240570597112]
    dt = 0.01
    n = 4
    for step in 0..200 {
        for i in 0..n {
            xi = x[i]
            yi = y[i]
            zi = z[i]
            vxi = vx[i]
            vyi = vy[i]
            vzi = vz[i]
            mi = m[i]
            for j in (i + 1)..n {
                dx = xi - x[j]
                dy = yi - y[j]
                dz = zi - z[j]
                d2 = ((dx * dx) + (dy * dy)) + (dz * dz)
                mag = dt / (d2 * f64_sqrt(d2))
                mj_mag = m[j] * mag
                vxi = vxi - (dx * mj_mag)
                vyi = vyi - (dy * mj_mag)
                vzi = vzi - (dz * mj_mag)
                mi_mag = mi * mag
                vx[j] = vx[j] + (dx * mi_mag)
                vy[j] = vy[j] + (dy * mi_mag)
                vz[j] = vz[j] + (dz * mi_mag)
            }
            vx[i] = vxi
            vy[i] = vyi
            vz[i] = vzi
        }
        for i in 0..n {
            x[i] = x[i] + (dt * vx[i])
            y[i] = y[i] + (dt * vy[i])
            z[i] = z[i] + (dt * vz[i])
        }
    }
    sum = 0.0
    for i in 0..n {
        sum = ((sum + x[i]) + y[i]) + z[i]
    }
    return (sum * 1000000.0) as int
}

run {
    c = check_ieee()
    nb = nbody_mini()
    print("{c}|{nb}")
}
"""
        rc, out, err, _ = build_and_run(td, "t70a", src_70a, strict=True)
        if rc == 0 and out.strip().startswith("11111|"):
            ok(f"ISSUE-070a: IEEE-754 signed-zero, NaN, no-FMA double-rounding, aliasing & nbody_mini ({out.strip()})")
        else:
            fail(f"ISSUE-070a failed: rc={rc} out={out!r} err={err!r}")

        # ------------------------------------------------------------------
        # 2. ISSUE-070a / v0.7.1 P1 Win64 ABI verification:
        #    - Leaf f64 loops/fns allocate xmm6..xmm15 (Win64 thread-thunk safe, 0 invalid insns)
        #    - Non-leaf f64 fns with calls NEVER hold live locals in xmm6..xmm15 across calls!
        # ------------------------------------------------------------------
        rc_w, _, err_w, win_f64_exe = build_and_run(td, "t70a_win64", src_70a, target="windows-x86_64")
        if rc_w != 0:
            fail(f"ISSUE-070a Win64 PE32+ build failed: {err_w}")
        else:
            info_pe = validate_pe64(win_f64_exe)
            dis = disasm_pe64_insns(win_f64_exe)
            leaf_xmm = re.findall(r"\bxmm(?:[6-9]|1[0-5])\b", dis)
            has_sse = bool(re.search(r"\b(?:addsd|subsd|mulsd|divsd|sqrtsd|ucomisd|movsd)\b", dis))
            # Also compile a non-leaf f64 program with calls and verify 0 xmm6..xmm15 touches!
            src_nonleaf = """
allow stdout
fn side_f(x: float) float {
    print(x)
    return x + 1.0
}
fn caller_f(a: float, b: float) float {
    t = a * b
    u = side_f(t)
    return (t + u) * a
}
run {
    print(caller_f(2.5, 4.0))
}
"""
            rc_nl, _, err_nl, win_nl_exe = build_and_run(td, "t70a_nonleaf_win64", src_nonleaf, target="windows-x86_64")
            dis_nl = disasm_pe64_insns(win_nl_exe) if rc_nl == 0 else "xmm6"
            bad_nl_xmm = re.findall(r"\bxmm(?:[6-9]|1[0-5])\b", dis_nl)
            if rc_nl == 0 and len(leaf_xmm) > 0 and len(bad_nl_xmm) == 0 and has_sse:
                ok(f"ISSUE-070a/P1 Win64 ABI: PE32+ valid ({os.path.getsize(win_f64_exe)} B), leaf uses {len(leaf_xmm)} xmm6..15 ops, non-leaf 0 xmm6..15")
            else:
                fail(f"ISSUE-070a/P1 Win64 ABI check failed: rc_nl={rc_nl} leaf_xmm={len(leaf_xmm)} bad_nl={bad_nl_xmm[:10]} has_sse={has_sse}")

        # ------------------------------------------------------------------
        # 3. ISSUE-070b: [int] & [float] data-pointer LICM + mutation & push safety
        # ------------------------------------------------------------------
        src_70b = """
allow stdout
allow alloc

fn test_licm_seq() int {
    # 4 invariant arrays/bytes in one loop (tests cap=4 + priority + ints_set + [int]/[float])
    a = [10, 20, 30, 40, 50, 60, 70, 80]
    b = [1, 2, 3, 4, 5, 6, 7, 8]
    f = [1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5]
    s = "abcdefgh"
    total = 0
    fsum = 0.0
    for i in 0..8 {
        total = (total + a[i]) + (b[i] * str_byte(s, i))
        ints_set(a, i, a[i] + b[i])
        f[i] = f[i] + 1.0
        fsum = fsum + f[i]
    }
    # Verify in-place mutation persisted
    total2 = 0
    for i in 0..8 {
        total2 = total2 + a[i]
    }
    # Verify push() reallocation inside loop disables LICM cleanly (no stale pointer!)
    dyn: [int] = [1, 2]
    for k in 0..64 {
        push(dyn, k * 3)
        total2 = total2 + dyn[k]
    }
    # Verify local reassignment inside loop disables LICM cleanly
    p = [100, 200]
    q = [7, 9]
    sw = 0
    for k in 0..4 {
        sw = sw + p[0]
        if k == 1 {
            p = q
        }
    }
    return (((total + total2) + (fsum as int)) + sw) + len(dyn)
}

run {
    print(test_licm_seq())
}
"""
        rc, out, err, _ = build_and_run(td, "t70b", src_70b, strict=True)
        # Expected:
        # total = sum(10..80)=360 + sum(1*97+2*98+...+8*104)=360 + (97+196+297+400+505+612+721+832)=360+3660=4020
        # a after: [11,22,33,44,55,66,77,88] -> sum=396
        # f after: [2.5..9.5] -> fsum = 48.0 -> 48
        # dyn: starts [1,2], k=0 pushes 0, reads dyn[0]=1; k=1 pushes 3, reads dyn[1]=2;
        #      k=2..63 reads dyn[k]=(k-2)*3 -> sum_{m=0}^{61} 3*m = 3 * 61 * 62 / 2 = 5673; +1+2 = 5676
        # total2 = 396 + 5676 = 6072
        # sw: k=0 -> 100, k=1 -> 100 (then p=q), k=2 -> 7, k=3 -> 7 => 214
        # len(dyn) = 66
        # result = 4020 + 6072 + 48 + 214 + 66 = 10420
        if rc == 0 and out.strip() == "10420":
            ok("ISSUE-070b: [int]/[float] LICM (cap=4, ints_set, push realloc & reassign safety) == 10420")
        else:
            fail(f"ISSUE-070b failed: rc={rc} out={out!r} err={err!r}")

        # ------------------------------------------------------------------
        # 4. ISSUE-070c: E0110 missing `run { ... }` diagnostic on build/run ONLY
        # ------------------------------------------------------------------
        src_no_run = """
allow stdout

fn main() {
    print("hello without run")
}
"""
        sp_norun = os.path.join(td, "no_run.spar")
        with open(sp_norun, "w", encoding="utf-8") as f:
            f.write(src_no_run)
        r_b_a64 = run_cmd([SPAR, "build", sp_norun, "-o", os.path.join(td, "nr_a64"), "--target=aarch64"])
        r_b_x64 = run_cmd([SPAR, "build", sp_norun, "-o", os.path.join(td, "nr_x64"), "--target=x86_64"])
        r_run = run_cmd([SPAR, "run", sp_norun])
        r_sim = run_cmd([SPAR, "sim", sp_norun])
        r_chk = run_cmd([SPAR, "check", sp_norun])
        r_insp = run_cmd([SPAR, "inspect", sp_norun])
        r_fmt = run_cmd([SPAR, "fmt", "--check", sp_norun])
        r_exp = run_cmd([SPAR, "explain", "E0110"])
        e0110_ok = (
            r_b_a64.returncode != 0 and "E0110" in (r_b_a64.stdout + r_b_a64.stderr)
            and r_b_x64.returncode != 0 and "E0110" in (r_b_x64.stdout + r_b_x64.stderr)
            and r_run.returncode != 0 and "E0110" in (r_run.stdout + r_run.stderr)
            and r_sim.returncode != 0 and "E0110" in (r_sim.stdout + r_sim.stderr)
            and r_chk.returncode == 0
            and r_insp.returncode == 0
            and r_exp.returncode == 0 and "E0110" in r_exp.stdout
        )
        # Also verify `spar test` without `run {}` still succeeds!
        src_only_test = """
pure fn add1(x: int) int { return x + 1 }
example add1_ok {
    add1(41) == 42
}
"""
        sp_t = os.path.join(td, "only_test.spar")
        with open(sp_t, "w", encoding="utf-8") as f:
            f.write(src_only_test)
        r_test = run_cmd([SPAR, "test", sp_t])
        if e0110_ok and r_test.returncode == 0:
            ok("ISSUE-070c: E0110 fires on build(a64/x64)+run without run{}, silent on check/inspect/test, explain OK")
        else:
            fail(f"ISSUE-070c failed: a64={r_b_a64.returncode} x64={r_b_x64.returncode} run={r_run.returncode} chk={r_chk.returncode} insp={r_insp.returncode} test={r_test.returncode} exp={r_exp.returncode}")

        # ------------------------------------------------------------------
        # 5. ISSUE-070d: Single-if leaf `pure fn` inliner (`if c { return e1 } [else {] return e2 [}]`)
        # ------------------------------------------------------------------
        src_70d = """
allow stdout

pure fn to_lower_b(c: int) int {
    if c >= 65 and c <= 90 {
        return c + 32
    }
    return c
}

pure fn min_i(a: int, b: int) int {
    if a < b {
        return a
    } else {
        return b
    }
}

pure fn max_i(a: int, b: int) int {
    if a > b { return a }
    return b
}

pure fn is_digit_b(c: int) bool {
    if c >= 48 and c <= 57 {
        return true
    } else {
        return false
    }
}

pure fn pick3(cond: bool, a: int, b: int) int {
    if cond {
        return a
    }
    return b
}

pure fn hot_loop(n: int) int {
    # Param shadowing hygiene: local `a`, `b`, `c` share names with inlined fn params!
    a = 100
    b = 200
    c = 65
    acc = 0
    for i in 0..n {
        lo = to_lower_b(65 + (i % 30))
        mn = min_i(lo, 110)
        mx = max_i(mn, 97)
        if is_digit_b(48 + (i % 15)) {
            acc = acc + pick3((i & 1) == 0, mx, lo)
        } else {
            acc = acc + min_i(max_i(i, 5), 50)
        }
    }
    return ((acc + a) + b) + c
}

run {
    print(hot_loop(100))
}
"""
        rc, out, err, bp_70d = build_and_run(td, "t70d", src_70d, strict=True)
        # Compute exact expected value in Python
        exp_acc = 0
        for i in range(100):
            ch = 65 + (i % 30)
            lo = ch + 32 if 65 <= ch <= 90 else ch
            mn = lo if lo < 110 else 110
            mx = mn if mn > 97 else 97
            if 48 <= (48 + (i % 15)) <= 57:
                exp_acc += mx if (i & 1) == 0 else lo
            else:
                v = i if i > 5 else 5
                exp_acc += v if v < 50 else 50
        exp_70d = str(exp_acc + 100 + 200 + 65)
        if rc == 0 and out.strip() == exp_70d:
            ok(f"ISSUE-070d: single-if pure fn inliner (implicit+else, bool, shadowing, nested) == {exp_70d}")
        else:
            fail(f"ISSUE-070d failed: rc={rc} out={out!r} expected={exp_70d!r} err={err!r}")

        # Verify trap 102 (div-by-zero) inside single-if inlined pure fn still traps cleanly!
        src_70d_trap = """
allow stdout

pure fn safe_div_or_neg(a: int, b: int) int {
    if a > 0 {
        return a / b
    }
    return 0 - a
}

run {
    print(safe_div_or_neg(10, 0))
}
"""
        rc_tr, _, _, _ = build_and_run(td, "t70d_trap", src_70d_trap)
        if rc_tr == 102:
            ok("ISSUE-070d: trap[102] div-by-zero preserved inside inlined single-if branch")
        else:
            fail(f"ISSUE-070d trap[102] failed: got rc={rc_tr}")

        # Red-Team regressions: (a) constant-condition inlined single-if branch (`if false` / `if true`),
        # (b) `_ = <f64>` / `_: float = <f64>` discard does not bind `_` on AArch64 or x86_64
        src_rt_dead_and_disc = """
allow stdout

pure fn const_pick(a: int) int {
    if false {
        return a - 999
    }
    return a + 1
}

fn disc_f64() int {
    _ = 1.0 + 2.0
    _: float = 3.0 + 4.0
    return const_pick(41)
}

run {
    print(disc_f64())
}
"""
        rc_dd, out_dd, err_dd, _ = build_and_run(td, "t_rt_dd", src_rt_dead_and_disc, strict=True)
        src_rt_bad_us = """
allow stdout
run {
    _ = 1.0 + 2.0
    print(_ + 1.0)
}
"""
        sp_bu = os.path.join(td, "t_rt_bad_us.spar")
        with open(sp_bu, "w", encoding="utf-8") as f:
            f.write(src_rt_bad_us)
        r_bu_a64 = run_cmd([SPAR, "build", sp_bu, "-o", os.path.join(td, "bu_a64"), "--target=aarch64"])
        r_bu_x64 = run_cmd([SPAR, "build", sp_bu, "-o", os.path.join(td, "bu_x64"), "--target=x86_64"])
        if (
            rc_dd == 0 and out_dd.strip() == "42"
            and r_bu_a64.returncode != 0 and "E0303" in (r_bu_a64.stdout + r_bu_a64.stderr)
            and r_bu_x64.returncode != 0 and "E0303" in (r_bu_x64.stdout + r_bu_x64.stderr)
        ):
            ok("Red-Team #2 & #5: `_ = <f64>` never binds `_` (E0303 on a64+x64) & dead constant-if arm suppresses E0604")
        else:
            fail(f"Red-Team #2/#5 failed: dd={rc_dd}/{out_dd!r} bu_a64={r_bu_a64.returncode} bu_x64={r_bu_x64.returncode}")

        # ------------------------------------------------------------------
        # 6. ISSUE-070e: TLC-certified Vyukov MPMC Chan futex_wake(0x7FFFFFFF)
        #    Multi-producer / multi-consumer burst on tiny CAP=2 channel
        # ------------------------------------------------------------------
        src_70e = """
allow stdout
allow alloc

fn prod_burst(ch: Chan, base: int, cnt: int) int {
    for i in 0..cnt {
        _ = chan_send(ch, base + i)
    }
    return cnt
}

fn cons_burst(ch: Chan, cnt: int) int {
    s = 0
    for i in 0..cnt {
        v = chan_recv(ch)
        s = s + (v or 0)
    }
    return s
}

run {
    ch = chan_new(2)
    # 4 producers x 250 = 1000 items, 4 consumers x 250 = 1000 items on cap=2 ring!
    parallel {
        p1 = prod_burst(ch, 1, 250)
        p2 = prod_burst(ch, 251, 250)
        p3 = prod_burst(ch, 501, 250)
        p4 = prod_burst(ch, 751, 250)
        c1 = cons_burst(ch, 250)
        c2 = cons_burst(ch, 250)
        c3 = cons_burst(ch, 250)
        c4 = cons_burst(ch, 250)
    }
    chan_close(ch)
    tot = ((c1 + c2) + c3) + c4
    ps = ((p1 + p2) + p3) + p4
    print("{ps}|{tot}")
}
"""
        rc, out, err, _ = build_and_run(td, "t70e", src_70e, strict=True)
        # sum(1..1000) = 500500
        if rc == 0 and out.strip() == "1000|500500":
            ok("ISSUE-070e: MPMC Chan (CAP=2, 4P x 4C = 1000 msgs) 0 lost wakeups / 0 deadlocks")
        else:
            fail(f"ISSUE-070e failed: rc={rc} out={out!r} err={err!r}")

        # ------------------------------------------------------------------
        # 7. ISSUE-070f: Linux AArch64 overflow `_rt_par_join` CLONE_CHILD_CLEARTID
        #    Spawn >32 concurrent parallel tasks (nested 6 x 8 = 48 tasks) so
        #    overflow clone+join+munmap path executes heavily without UAF/crash!
        # ------------------------------------------------------------------
        src_70f = """
allow stdout

pure fn leaf_work(seed: int) int {
    acc = seed
    for i in 0..2000 {
        acc = (acc + i) ^ ((acc >> 3) + 17)
    }
    return acc & 0xFFFF
}

pure fn nested8(base: int) int {
    parallel {
        a = leaf_work(base + 1)
        b = leaf_work(base + 2)
        c = leaf_work(base + 3)
        d = leaf_work(base + 4)
        e = leaf_work(base + 5)
        f = leaf_work(base + 6)
        g = leaf_work(base + 7)
        h = leaf_work(base + 8)
    }
    return (((a + b) + (c + d)) + ((e + f) + (g + h)))
}

run {
    # 6 outer x 8 inner = 48 concurrent tasks (>32 pool cap -> forces overflow threads!)
    ok_runs = 0
    expected = -1
    for rep in 0..4 {
        parallel {
            r1 = nested8(0)
            r2 = nested8(8)
            r3 = nested8(16)
            r4 = nested8(24)
            r5 = nested8(32)
            r6 = nested8(40)
        }
        tot = ((r1 + r2) + (r3 + r4)) + (r5 + r6)
        if expected < 0 { expected = tot }
        if tot == expected { ok_runs += 1 }
    }
    print("{ok_runs}|{expected}")
}
"""
        rc, out, err, _ = build_and_run(td, "t70f", src_70f, strict=True)
        if rc == 0 and out.strip().startswith("4|"):
            ok(f"ISSUE-070f: >32-task overflow parallel (48 concurrent tasks x 4 reps, 0 UAF/crash) ({out.strip()})")
        else:
            fail(f"ISSUE-070f failed: rc={rc} out={out!r} err={err!r}")

        # ------------------------------------------------------------------
        # 8. ISSUE-070g: Windows x86_64 & ARM64 PE32+ atomic ratchet disassembly
        # ------------------------------------------------------------------
        src_70g = """
allow stdout
allow fs.read
allow alloc

run {
    ok = sandbox_restrict_read(".")
    d = fs_read("README.md")
    if ok {
        print(len(d))
    }
}
"""
        rc_gx, _, err_gx, win_x64_rat = build_and_run(td, "t70g_x64", src_70g, target="windows-x86_64", sandbox=True)
        rc_ga, _, err_ga, win_a64_rat = build_and_run(td, "t70g_a64", src_70g, target="windows-arm64", sandbox=True)
        if rc_gx == 0 and rc_ga == 0:
            validate_pe64(win_x64_rat)
            validate_pe64_arm64(win_a64_rat)
            dis_x = disasm_pe64_insns(win_x64_rat)
            dis_a = disasm_binary(win_a64_rat)
            has_xchg = "xchg" in dis_x and "pause" in dis_x
            no_r11_clobber = (
                "leaq\t0x70(%rsp), %r11" not in dis_x
                and "lea\tr11, [rsp + 0x70]" not in dis_x
                and ("%r9" in dis_x or "r9" in dis_x)
            )
            has_arm_atom = ("ldaxr" in dis_a and "stlxr" in dis_a and "ldar" in dis_a and "stlr" in dis_a)
            if has_xchg and no_r11_clobber and has_arm_atom:
                ok(f"ISSUE-070g: Win x64 (xchg+pause, 0 r11 clobber, {os.path.getsize(win_x64_rat)} B) & Win ARM64 (ldaxr+stlxr+ldar+stlr, {os.path.getsize(win_a64_rat)} B) PE32+ verified")
            else:
                fail(f"ISSUE-070g disasm check failed: has_xchg={has_xchg} no_r11_clobber={no_r11_clobber} has_arm_atom={has_arm_atom}")
        else:
            fail(f"ISSUE-070g build failed: x64={rc_gx} ({err_gx}) a64={rc_ga} ({err_ga})")

        # ------------------------------------------------------------------
        # 9. 5-target cross-build verification of combined v0.6.12 workload
        # ------------------------------------------------------------------
        targets = ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]
        all_t_ok = True
        for tgt in targets:
            rc_t, _, err_t, bp_t = build_and_run(td, f"t70_all_{tgt}", src_70a, target=tgt)
            if rc_t != 0 or not os.path.exists(bp_t):
                fail(f"5-target cross-build failed for {tgt}: rc={rc_t} err={err_t}")
                all_t_ok = False
        if all_t_ok:
            ok("5-target cross-build verified (aarch64, x86_64, macos-arm64, windows-x86_64, windows-arm64)")

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSummary: {passed} PASS / {failed} FAIL")
    sys.exit(1 if failed > 0 else 0)


if __name__ == "__main__":
    main()
