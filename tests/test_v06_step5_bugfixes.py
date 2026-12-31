#!/usr/bin/env python3
"""Regression test suite for SparLang v0.6 Step 5 core compiler bugfixes:
  - ISSUE-036: `[bytes]` slice type preservation (`len(box[0])`, `b = box[0]; len(b)`,
               `for b in box`, `push(box, b)`, `box[0] = b`, `par_map`, x86_64/5-target builds)
  - ISSUE-034: Fail-closed `trap[104]` when `push()` on a by-value `[T]` parameter exceeds
               capacity (preventing silent UAF/truncation), while pre-sized param buffers &
               `record`-boxed `[T]` continue to work cleanly
  - Bug S1:    Bare `return` inside `run { ... }` exits deterministically with `0`
  - ISSUE-009: `$SPAR_HOME` fallback for `use std/<mod>` from arbitrary working directories
  - Bug S2:    Unclosed `{` inside string literal emits clean syntax diagnostic (no SIGSEGV)
"""

import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", str(ROOT / "bin" / "spar")))
IS_MACOS = platform.system().lower() == "darwin"
HOST_TARGET = "macos-arm64" if IS_MACOS else ("aarch64" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64")

PASSED = 0
FAILED = 0


def run_test(name, fn):
    global PASSED, FAILED
    try:
        fn()
        print(f"  [PASS] {name}")
        PASSED += 1
    except Exception as exc:
        print(f"  [FAIL] {name}: {exc}")
        FAILED += 1


def build_and_run(tmp: Path, name: str, code: str, extra_flags=None, cwd=None, env=None):
    src = tmp / f"{name}.spar"
    out = tmp / name
    src.write_text(code)
    flags = list(extra_flags or [])
    if not any(f.startswith("--target=") for f in flags):
        flags.append(f"--target={HOST_TARGET}")
    cmd = [SPAR, "build"] + flags + [str(src), "-o", str(out)]
    r_b = subprocess.run(cmd, cwd=cwd or str(ROOT), env=env, capture_output=True, text=True)
    assert r_b.returncode == 0, f"build failed: {r_b.stdout}\n{r_b.stderr}"
    r_r = subprocess.run([str(out)], cwd=cwd or str(ROOT), env=env, capture_output=True, text=True)
    return r_r


def main():
    tmp = Path(tempfile.mkdtemp(prefix="spar_v06_s5_"))
    try:
        # 1. ISSUE-036: [bytes] slice literal, indexing, local bind, push, mutation, for-in
        def t_issue036_bytes_seq_full():
            code = """allow stdout
allow alloc

fn check_box(box: [bytes]) int {
    bytes_push(box[0], 65)
    bytes_push(box[0], 66)
    d = len(box[0])
    b = box[0]
    l = len(b)
    b2 = bytes_new(8)
    bytes_push(b2, 90)
    box[1] = b2
    tot = 0
    for item in box {
        tot += len(item)
    }
    print("d={d} l={l} tot={tot} ch={bytes_get(box[1], 0)}")
    return tot
}

run {
    b0 = bytes_new(16)
    b1 = bytes_new(16)
    box: [bytes] = [b0, b1]
    _ = check_box(box)
    # Empty seq_new upgraded via push(b)
    dyn: [bytes] = seq_new(4)
    push(dyn, b0)
    push(dyn, b1)
    print("dyn={len(dyn)} d0={len(dyn[0])}")
}
"""
            r = build_and_run(tmp, "i036", code)
            assert r.returncode == 0, r.stderr
            assert r.stdout.strip() == "d=2 l=2 tot=3 ch=90\ndyn=2 d0=2", repr(r.stdout)

        # 2. ISSUE-036: [bytes] inside arena escape promotion & 5-target cross-build
        def t_issue036_bytes_seq_targets():
            code = """allow stdout
allow alloc
fn get_len(box: [bytes]) int {
    b = box[0]
    return len(box[0]) + len(b)
}
run {
    b = bytes_new(8)
    bytes_push(b, 65)
    box: [bytes] = [b]
    print(get_len(box))
}
"""
            src = tmp / "i036_t.spar"
            src.write_text(code)
            for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
                out = tmp / f"i036_{tgt}"
                r = subprocess.run([SPAR, "build", f"--target={tgt}", str(src), "-o", str(out)], cwd=str(ROOT), capture_output=True, text=True)
                assert r.returncode == 0, f"target={tgt} failed: {r.stdout} {r.stderr}"

        # 3. ISSUE-034: by-value [T] param push past capacity fails closed (trap 104), no UAF/truncation
        def t_issue034_param_push_overflow_traps_104():
            code = """allow stdout
allow alloc
fn append_many(s: [int], n: int) {
    for i in 0..n { push(s, i) }
}
run {
    s: [int] = seq_new(4)
    append_many(s, 100)
    print(len(s))
}
"""
            r = build_and_run(tmp, "i034_fail", code)
            assert r.returncode == 104, f"Expected fail-closed trap 104, got rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"

        # 4. ISSUE-034: pre-sized [T] param & record-boxed [T] still work cleanly
        def t_issue034_presized_and_record_box_work():
            code = """allow stdout
allow alloc
record IntBox {
    xs: [int]
}
fn append_presized(s: [int], n: int) {
    for i in 0..n { push(s, i) }
}
fn append_boxed(b: IntBox, n: int) {
    for i in 0..n { push(b.xs, i) }
}
run {
    s: [int] = seq_new(32)
    append_presized(s, 20)
    bx = IntBox(xs: seq_new(4))
    append_boxed(bx, 100)
    print("pre={len(s)} box={len(bx.xs)} last={bx.xs[99]}")
}
"""
            r = build_and_run(tmp, "i034_ok", code)
            assert r.returncode == 0, r.stderr
            assert r.stdout.strip() == "pre=20 box=100 last=99", repr(r.stdout)

        # 5. Bug S1: bare `return` inside `run {}` exits deterministically with 0
        def t_bug_s1_bare_return_in_run_exits_zero():
            code = """allow stdout
run {
    for i in 0..7 {
        if i == 3 { continue }
    }
    print("done")
    return
}
"""
            r = build_and_run(tmp, "s1_ret", code)
            assert r.returncode == 0 and r.stdout.strip() == "done", f"rc={r.returncode} out={r.stdout!r}"
            # Also verify under --sandbox
            r_sb = build_and_run(tmp, "s1_ret_sb", code, extra_flags=["--sandbox"])
            assert r_sb.returncode == 0 and r_sb.stdout.strip() == "done"

        # 6. ISSUE-009: $SPAR_HOME module resolution from external working directory
        def t_issue009_spar_home_external_cwd():
            ext_dir = tmp / "external_project"
            ext_dir.mkdir()
            code = """allow stdout
allow alloc
use std/crypto allow alloc
run {
    h = bytes_to_hex(sha256_bytes(str_to_bytes("spar")))
    print(h[0..16])
}
"""
            env = dict(os.environ)
            env["SPAR_HOME"] = str(ROOT)
            r = build_and_run(ext_dir, "ext_app", code, cwd=str(ext_dir), env=env)
            assert r.returncode == 0 and len(r.stdout.strip()) == 16, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"

        # 7. Bug S2: unescaped `{` before `\"` inside string literal emits clean error (no SIGSEGV)
        def t_bug_s2_unescaped_brace_no_segfault():
            src = tmp / "s2_brace.spar"
            lines = ['allow stdout\nfn f() {\n']
            for i in range(40):
                lines.append(f'    print("{{\\"k{i}\\":")\n')
            lines.append('}\nrun { f() }\n')
            src.write_text("".join(lines))
            r = subprocess.run([SPAR, "check", str(src)], cwd=str(ROOT), capture_output=True, text=True)
            assert r.returncode == 1, f"Expected clean rc=1 error (not crash), got rc={r.returncode} err={r.stderr!r}"
            assert "error[" in r.stdout

        # 8. Red-Team H1/H4/H5/H6: record [bytes] field, [bytes]? or-unwrap, fn() [bytes], par_map -> [bytes], outer arena promotion
        def t_rt_h1_h4_h5_h6_bytes_seq_complete():
            code = """allow stdout
allow alloc

record BufHolder {
    bufs: [bytes]
}

pure fn id_bytes(b: bytes) bytes {
    return b
}

fn ret_opt_bs(flag: bool) [bytes]? {
    if flag {
        b = bytes_new(8)
        bytes_push(b, 65)
        bytes_push(b, 66)
        return [b]
    }
    return none
}

fn get_fn_ret() [bytes] {
    b = bytes_new(4)
    bytes_push(b, 99)
    return [b]
}

fn call_fn_ptr(f: fn() [bytes]) int {
    bs = f()
    return len(bs[0])
}

run {
    b0 = bytes_new(8)
    bytes_push(b0, 70)
    h = BufHolder(bufs: seq_new(4))
    push(h.bufs, b0)
    # Outer [bytes] arena promotion
    arena 4096 {
        ba = bytes_new(8)
        bytes_push(ba, 71)
        bytes_push(ba, 72)
        bytes_push(ba, 73)
        push(h.bufs, ba)
    }
    # Optional [bytes]? or fallback unwrap
    fb = [b0]
    u1 = ret_opt_bs(true) or fb
    u2 = ret_opt_bs(false) or fb
    fp_len = call_fn_ptr(get_fn_ret)
    pm_out = par_map(h.bufs, id_bytes)
    print("rec={len(h.bufs[0])},{len(h.bufs[1])},{bytes_get(h.bufs[1], 2)} opt={len(u1[0])},{len(u2[0])} fp={fp_len} pm={len(pm_out[1])}")
}
"""
            r = build_and_run(tmp, "rt_h1456", code)
            assert r.returncode == 0, f"rc={r.returncode} err={r.stderr}"
            assert r.stdout.strip() == "rec=1,3,73 opt=2,1 fp=1 pm=3", repr(r.stdout)

        # 9. Red-Team H2: single unclosed `{` in `print(...)` and x86_64 first interp rejected cleanly
        def t_rt_h2_unclosed_brace_print_and_x64():
            for name, code, extra in [
                ("print_a64", 'allow stdout\nrun { print("{\\"vendor\\":") }\n', []),
                ("print_x64", 'allow stdout\nrun { print("{\\"vendor\\":") }\n', ["--target=x86_64"]),
                ("expr_x64", 'allow stdout\nrun { s = "{\\"vendor\\:"\nprint(s) }\n', ["--target=x86_64"]),
            ]:
                src = tmp / f"{name}.spar"
                src.write_text(code)
                r = subprocess.run([SPAR, "build"] + extra + [str(src), "-o", str(tmp / name)], cwd=str(ROOT), capture_output=True, text=True)
                assert r.returncode == 1 and "error[" in r.stdout, f"{name} unexpectedly succeeded: rc={r.returncode} out={r.stdout!r}"

        # 10. Red-Team H3 & stack literal param push: stale is_param cleared in add_local + stack literal param traps 104
        def t_rt_h3_stale_is_param_and_stack_lit_param():
            code_ok = """allow stdout
allow alloc
fn has_params(a: int, b: int, c: int, d: int, e: int) int {
    return a + b + c + d + e
}
run {
    # Bind local seqs in slots 0..4 after a 5-param function; must NOT falsely trap 104!
    xs: [int] = seq_new(2)
    for k in 0..20 { push(xs, k) }
    sum_p = has_params(1, 2, 3, 4, 5)
    print("len={len(xs)} sum={sum_p}")
}
"""
            r_ok = build_and_run(tmp, "rt_h3_ok", code_ok)
            assert r_ok.returncode == 0 and r_ok.stdout.strip() == "len=20 sum=15", f"rc={r_ok.returncode} out={r_ok.stdout!r} err={r_ok.stderr!r}"

            code_lit = """allow stdout
allow alloc
fn bad_push(s: [int]) { push(s, 99) }
run {
    bad_push([1, 2])
}
"""
            r_lit = build_and_run(tmp, "rt_h3_lit", code_lit)
            assert r_lit.returncode == 104, f"Expected trap 104 on stack-lit param push, got {r_lit.returncode}"

        # 11. Red-Team M1: standalone `spar check stage1/cli.spar` passes with 0 E0406 errors
        def t_rt_m1_cli_standalone_check():
            r = subprocess.run([SPAR, "check", "stage1/cli.spar"], cwd=str(ROOT), capture_output=True, text=True)
            assert r.returncode == 0, f"cli.spar standalone check failed: {r.stdout}\n{r.stderr}"

        run_test("01_issue036_bytes_seq_full", t_issue036_bytes_seq_full)
        run_test("02_issue036_bytes_seq_5_targets", t_issue036_bytes_seq_targets)
        run_test("03_issue034_param_push_overflow_traps_104", t_issue034_param_push_overflow_traps_104)
        run_test("04_issue034_presized_and_record_box_work", t_issue034_presized_and_record_box_work)
        run_test("05_bug_s1_bare_return_in_run_exits_zero", t_bug_s1_bare_return_in_run_exits_zero)
        run_test("06_issue009_spar_home_external_cwd", t_issue009_spar_home_external_cwd)
        run_test("07_bug_s2_unescaped_brace_no_segfault", t_bug_s2_unescaped_brace_no_segfault)
        run_test("08_rt_h1_h4_h5_h6_bytes_seq_complete", t_rt_h1_h4_h5_h6_bytes_seq_complete)
        run_test("09_rt_h2_unclosed_brace_print_and_x64", t_rt_h2_unclosed_brace_print_and_x64)
        run_test("10_rt_h3_stale_is_param_and_stack_lit_param", t_rt_h3_stale_is_param_and_stack_lit_param)
        run_test("11_rt_m1_cli_standalone_check", t_rt_m1_cli_standalone_check)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nSUMMARY: {PASSED} PASS, {FAILED} FAIL")
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
