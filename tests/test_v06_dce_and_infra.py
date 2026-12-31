#!/usr/bin/env python3
"""Permanent regression & Red-Team test suite for SparLang v0.6.0 Zero-Bloat Foundations:
  - Issue #11: Expanded st[1024], tbl[1310720], 65,536 add_call_patch slots & unified Tensor tag 18 / Tensor? 28
  - ISSUE-006: Function-level reachability DCE + runtime helper tree-shaking across all 5 targets
  - ISSUE-027: E0406 vs W1004 Catch-22 resolution for used imported modules
  - Red-Team Regressions RT-1..RT-6: extern fn + map/fn-type before run, record check invariants,
    record/choice str runtime prescan (st[105]), Tensor/Tensor? compatibility + @schema,
    contextual-keyword method calls (.run), and E0301/E0402 checking in root functions.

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


def build_and_run(td, name, src, sandbox=False, extra_files=None):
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
    cmd = [SPAR, "build", f"--target={HOST_TARGET}", sp, "-o", bp]
    if sandbox:
        cmd.insert(2, "--sandbox")
    rb = run_cmd(cmd)
    if rb.returncode != 0:
        return rb, None, 0
    sz = os.path.getsize(bp)
    rr = run_cmd([bp])
    return rb, rr, sz


def main():
    print(f"=== SparLang v0.6.0 DCE, Infra (#11) & Red-Team Suite [{HOST_TARGET}] ===")
    td = tempfile.mkdtemp(prefix="spar_v06_dce_")
    try:
        # 1. ISSUE-006: Function-level DCE + runtime tree-shaking across all 5 targets
        print("\n[1/5] ISSUE-006: Function-Level DCE & Binary Size Ceilings")
        p_stats = os.path.join(td, "dce_stats.spar")
        with open(p_stats, "w", encoding="utf-8") as f:
            f.write('allow stdout\nallow alloc\nuse std/stats allow alloc\nrun {\n    print("ok")\n}\n')
        ceilings_stats = {
            "aarch64": 12000,
            "x86_64": 12000,
            "macos-arm64": 34000,
            "windows-x86_64": 16000,
            "windows-arm64": 16000,
        }
        for tgt, cap in ceilings_stats.items():
            out = os.path.join(td, f"stats_{tgt}")
            r = run_cmd([SPAR, "build", f"--target={tgt}", p_stats, "-o", out])
            if r.returncode != 0:
                fail(f"dce std/stats 0-calls [{tgt}]", r.stdout + r.stderr)
            else:
                sz = os.path.getsize(out)
                if sz <= cap:
                    ok(f"dce std/stats 0-calls [{tgt}] = {sz:,} B (<= {cap:,} B)")
                else:
                    fail(f"dce std/stats 0-calls [{tgt}]", f"size {sz:,} B > {cap:,} B")

        p_crypto = os.path.join(td, "dce_crypto.spar")
        with open(p_crypto, "w", encoding="utf-8") as f:
            f.write('allow stdout\nallow alloc\nuse std/crypto allow alloc\nrun {\n    print(sha256_hex("abc"))\n}\n')
        ceilings_crypto = {
            "aarch64": 32000,
            "x86_64": 32000,
            "macos-arm64": 66000,
            "windows-x86_64": 36000,
            "windows-arm64": 36000,
        }
        for tgt, cap in ceilings_crypto.items():
            out = os.path.join(td, f"crypto_{tgt}")
            r = run_cmd([SPAR, "build", f"--target={tgt}", p_crypto, "-o", out])
            if r.returncode != 0:
                fail(f"dce std/crypto sha256_hex [{tgt}]", r.stdout + r.stderr)
            else:
                sz = os.path.getsize(out)
                if sz <= cap:
                    ok(f"dce std/crypto sha256_hex [{tgt}] = {sz:,} B (<= {cap:,} B)")
                else:
                    fail(f"dce std/crypto sha256_hex [{tgt}]", f"size {sz:,} B > {cap:,} B")
        rr_c = run_cmd([os.path.join(td, f"crypto_{HOST_TARGET}")])
        exp_sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        if rr_c.returncode == 0 and rr_c.stdout.strip() == exp_sha:
            ok("dce std/crypto sha256_hex('abc') exact runtime output")
        else:
            fail("dce std/crypto sha256_hex('abc')", f"rc={rr_c.returncode} out={rr_c.stdout!r}")

        # 2. RT-1: extern fn & {K: V} + fn(...) before run {}
        print("\n[2/5] Red-Team RT-1: extern fn & {K: V} + fn-type before run")
        rb, rr, _ = build_and_run(
            td,
            "rt1_map_fn",
            """allow stdout
allow alloc
use std/math
fn id(x: int) int { return x }
fn wrap(m: {str: int}) int {
    cb: fn(int) int = id
    return cb(m["a"] or 0)
}
run {
    m = {"a": 10}
    print("{wrap(m)}:{math_floor(4.7) as int}")
}
""",
        )
        if rb.returncode == 0 and rr is not None and rr.returncode == 0 and rr.stdout.strip() == "10:4":
            ok("RT-1b: {K: V} param + fn-type before run preserves imported math_floor & runtime flags")
        else:
            fail("RT-1b", f"build={rb.returncode} {rb.stdout}{rb.stderr} run={rr and rr.returncode} {rr and rr.stdout!r}")

        if not IS_MACOS:
            p_ext = os.path.join(td, "rt1_extern.spar")
            with open(p_ext, "w", encoding="utf-8") as f:
                f.write("""allow ffi("libc.so.6")
allow stdout
use std/math
extern fn abs(x: int) int
run {
    print("{abs(-5)}:{math_floor(4.7) as int}")
}
""")
            r_ext = run_cmd([SPAR, "build", f"--target={HOST_TARGET}", p_ext, "-o", os.path.join(td, "rt1_ext.bin")])
            if r_ext.returncode == 0:
                ok("RT-1a: extern fn before run does not swallow run {} or DCE imported math_floor")
            else:
                fail("RT-1a", r_ext.stdout + r_ext.stderr)
        else:
            ok("RT-1a: extern fn check (Linux ELF FFI skipped on macOS)")

        # 3. RT-2 & RT-3: Record check invariants & record/choice str runtime prescan
        print("\n[3/5] Red-Team RT-2 & RT-3: Record checks, str fields, choice variants & .run() methods")
        mod_pos = """pure fn ok_pos(x: int) bool { return x > 0 }
record Pos {
    x: int = 1
    check ok_pos(x)
}
record Runner {
    seed: int = 1
    fn run(n: int) int {
        return seed + n
    }
}
"""
        rb2, rr2, _ = build_and_run(
            td,
            "rt2_check",
            """allow stdout
allow alloc
use mod_pos
run {
    p = Pos(x: 7)
    r = Runner(seed: 3)
    print("{p.x}:{r.run(5)}")
}
""",
            extra_files={"mod_pos.spar": mod_pos},
        )
        if rb2.returncode == 0 and rr2 is not None and rr2.returncode == 0 and rr2.stdout.strip() == "7:8":
            ok("RT-2: imported record check helper ok_pos & contextual .run() method preserved")
        else:
            fail("RT-2", f"build={rb2.returncode} {rb2.stdout}{rb2.stderr} run={rr2 and rr2.returncode} {rr2 and rr2.stdout!r}")

        rb2b, rr2b, _ = build_and_run(
            td,
            "rt2_check_trap",
            """allow stdout
allow alloc
use mod_pos
run {
    p = Pos(x: -3)
    print("{p.x}")
}
""",
        )
        if rb2b.returncode == 0 and rr2b is not None and rr2b.returncode == 104:
            ok("RT-2b: imported record check traps with exit 104 on violation")
        else:
            fail("RT-2b", f"build={rb2b.returncode} run={rr2b and rr2b.returncode}")

        rb3, rr3, _ = build_and_run(
            td,
            "rt3_rec_choice_str",
            """allow stdout
allow alloc
record User { name: str }
choice Msg {
    Empty
    Text(str)
}
run {
    u = User(name: "alice")
    v = User(name: "bob")
    eq1 = (u.name == v.name)
    cat = u.name + v.name
    m = Msg.Text("hi")
    out = ""
    match m {
        Empty { out = "none" }
        Text(s) { out = s + "!" }
    }
    print("{eq1}:{cat}:{out}")
}
""",
        )
        if rb3.returncode == 0 and rr3 is not None and rr3.returncode == 0 and rr3.stdout.strip() == "false:alicebob:hi!":
            ok("RT-3: record str fields & choice str payloads preserve st[105] string runtime")
        else:
            fail("RT-3", f"build={rb3.returncode} {rb3.stdout}{rb3.stderr} run={rr3 and rr3.returncode} {rr3 and rr3.stdout!r}")

        # 4. Issue #11 & RT-4: Unified Tensor (18) & Tensor? (28)
        print("\n[4/5] Issue #11 & RT-4: Tensor (18) / Tensor? (28) & @schema / spar doc")
        rb4, rr4, _ = build_and_run(
            td,
            "rt4_tensor_opt",
            """allow stdout
allow alloc
@schema
record ModelBox {
    w: Tensor
    bias: Tensor?
}
fn check_opt(t: Tensor?) int {
    r = t or tensor_zeros(1, 3)
    return tensor_cols(r)
}
fn make_none() Tensor? {
    return none
}
run {
    f: fn() Tensor? = make_none
    a = check_opt(f())
    t = tensor_zeros(2, 5)
    b = check_opt(t)
    print("{a}:{b}")
}
""",
        )
        if rb4.returncode == 0 and rr4 is not None and rr4.returncode == 0 and rr4.stdout.strip() == "3:5":
            ok("RT-4a: Tensor? param, none fallback, fn() Tensor? ptr all compile & execute")
        else:
            fail("RT-4a", f"build={rb4.returncode} {rb4.stdout}{rb4.stderr} run={rr4 and rr4.returncode} {rr4 and rr4.stdout!r}")

        p_rt4 = os.path.join(td, "rt4_tensor_opt.spar")
        r_doc = run_cmd([SPAR, "doc", "--json", p_rt4])
        if r_doc.returncode == 0 and '"Tensor?"' in r_doc.stdout and '"void?"' not in r_doc.stdout:
            ok("RT-4b: spar doc --json emits 'Tensor?' (never 'void?')")
        else:
            fail("RT-4b", f"rc={r_doc.returncode} out={r_doc.stdout[:400]}")

        r_sch = run_cmd([SPAR, "doc", "--schema", p_rt4])
        if r_sch.returncode == 0:
            try:
                sch = json.loads(r_sch.stdout)
                props = sch["schemas"][0]["properties"]
                w_ok = "anyOf" not in props["w"]
                b_ok = "anyOf" in props["bias"]
                if w_ok and b_ok:
                    ok("RT-4c: @schema emits Tensor non-nullable and Tensor? nullable")
                else:
                    fail("RT-4c", f"props={props}")
            except Exception as exc:
                fail("RT-4c", f"json parse error {exc}: {r_sch.stdout[:300]}")
        else:
            fail("RT-4c", r_sch.stdout + r_sch.stderr)

        # 5. ISSUE-027: E0406 vs W1004 Catch-22 resolved without weakening E0406 or W1004
        print("\n[5/5] ISSUE-027: E0406 / W1004 Catch-22 Resolution")
        p_27_ok = os.path.join(td, "issue27_ok.spar")
        with open(p_27_ok, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc
allow fs.read
allow fs.write
use std/provenance allow fs.read, fs.write, alloc
run {
    k = _prov_schema_v1()
    print("{k}")
}
""")
        r27_ok = run_cmd([SPAR, "check", "--strict", p_27_ok])
        if r27_ok.returncode == 0 and "W1004" not in (r27_ok.stdout + r27_ok.stderr):
            ok("ISSUE-027a: std/provenance pure call passes spar check --strict with 0 W1004")
        else:
            fail("ISSUE-027a", f"rc={r27_ok.returncode} {r27_ok.stdout}{r27_ok.stderr}")

        p_27_warn = os.path.join(td, "issue27_warn.spar")
        with open(p_27_warn, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc
allow fs.read
allow fs.write
allow net.connect
use std/provenance allow fs.read, fs.write, alloc
run {
    k = _prov_schema_v1()
    print("{k}")
}
""")
        r27_w = run_cmd([SPAR, "check", "--strict", p_27_warn])
        if r27_w.returncode != 0 and "W1004" in (r27_w.stdout + r27_w.stderr):
            ok("ISSUE-027b: genuinely unused allow net.connect still triggers W1004 under --strict")
        else:
            fail("ISSUE-027b", f"rc={r27_w.returncode} {r27_w.stdout}{r27_w.stderr}")

        p_27_e406 = os.path.join(td, "issue27_e406.spar")
        with open(p_27_e406, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc
allow fs.read
allow fs.write
use std/provenance allow alloc
run {
    k = _prov_schema_v1()
    print("{k}")
}
""")
        r27_e = run_cmd([SPAR, "check", p_27_e406])
        if r27_e.returncode != 0 and "E0406" in (r27_e.stdout + r27_e.stderr):
            ok("ISSUE-027c: ungranted use std/provenance still strictly rejected with E0406")
        else:
            fail("ISSUE-027c", f"rc={r27_e.returncode} {r27_e.stdout}{r27_e.stderr}")

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nResult: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
