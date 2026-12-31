#!/usr/bin/env python3
"""v0.9.1 Wave 2: C1 (scope allow(...) E0412), P1 (@proved E0606),
M1 (f64_fma hardware FMA + wasm32), and A1 (spar check --agent-ir) Suite.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS: {name}")
    else:
        failed += 1
        print(f"  FAIL: {name}" + (f" ({detail})" if detail else ""))


def write_src(td, name, src):
    p = os.path.join(td, f"{name}.spar")
    with open(p, "w", encoding="utf-8") as fp:
        fp.write(src)
    return p


def main():
    td = tempfile.mkdtemp(prefix="spar_v091_w2_")
    try:
        # =====================================================================
        # 1. C1: Lexical Monotonic Capability Attenuation (`scope allow(...)`, E0412)
        # =====================================================================
        # 1a. Valid attenuated scope + nested narrowing + scope timeout(...) allow(...) + pure scope allow()
        c1_ok_src = '''allow stdout
allow alloc
allow clock
allow fs.read

fn helper_print(msg: str) {
    print(msg)
}

pure fn helper_pure(x: int) int {
    return x +% 1
}

run {
    scope allow(stdout, alloc) {
        helper_print("C1_OUTER")
        scope allow(stdout) {
            helper_print("C1_INNER")
            scope allow() {
                v = helper_pure(41)
                if v != 42 { exit(1) }
            }
        }
    }
    scope timeout(5000) allow(stdout) {
        print("C1_TO_OK")
    }
    scope allow(stdout) timeout(5000) {
        print("C1_AL_TO_OK")
    }
    # Outer scope still has full allow fs.read
    _ = fs_read("/etc/hostname")
}
'''
        p_c1ok = write_src(td, "c1_ok", c1_ok_src)
        b_c1ok = os.path.join(td, "c1_ok")
        rb = subprocess.run([SPAR, "build", p_c1ok, "-o", b_c1ok], cwd=ROOT, capture_output=True, text=True)
        rr = subprocess.run([b_c1ok], capture_output=True, text=True) if rb.returncode == 0 else rb
        check(
            "C1: valid scope allow(...) + nested narrowing + pure allow() + timeout(...) allow(...)",
            rb.returncode == 0 and rr.returncode == 0 and "C1_OUTER" in rr.stdout and "C1_INNER" in rr.stdout and "C1_TO_OK" in rr.stdout and "C1_AL_TO_OK" in rr.stdout,
            f"brc={rb.returncode} rrc={rr.returncode} out={rr.stdout!r} err={rb.stderr + rb.stdout!r}",
        )

        # 1b. Direct effect violation inside scope allow(alloc) -> E0412 (host + x86_64)
        c1_dir_src = '''allow stdout
allow alloc
run {
    scope allow(alloc) {
        print("DISALLOWED")
    }
}
'''
        p_c1d = write_src(td, "c1_dir", c1_dir_src)
        r_d1 = subprocess.run([SPAR, "check", p_c1d], cwd=ROOT, capture_output=True, text=True)
        r_d2 = subprocess.run([SPAR, "build", p_c1d, "--target=x86_64", "-o", os.path.join(td, "c1_d_x64")], cwd=ROOT, capture_output=True, text=True)
        check(
            "C1: direct print() inside scope allow(alloc) rejected with E0412 (host + x86_64)",
            r_d1.returncode != 0 and "E0412" in (r_d1.stdout + r_d1.stderr)
            and r_d2.returncode != 0 and "E0412" in (r_d2.stdout + r_d2.stderr),
        )

        # 1c. Forward multi-hop transitive call violation inside scope allow(alloc) -> E0412!
        c1_trans_src = '''allow stdout
allow alloc

fn caller() {
    scope allow(alloc) {
        hop1()
    }
}

fn hop1() {
    hop2()
}

fn hop2() {
    print("TRANSITIVE_ESCAPE")
}

run {
    caller()
}
'''
        p_c1t = write_src(td, "c1_trans", c1_trans_src)
        r_t1 = subprocess.run([SPAR, "check", p_c1t], cwd=ROOT, capture_output=True, text=True)
        r_t2 = subprocess.run([SPAR, "build", p_c1t, "--target=x86_64", "-o", os.path.join(td, "c1_t_x64")], cwd=ROOT, capture_output=True, text=True)
        check(
            "C1: forward multi-hop transitive call (caller -> hop1 -> hop2 -> print) rejected with E0412 (host + x86_64)",
            r_t1.returncode != 0 and "E0412" in (r_t1.stdout + r_t1.stderr)
            and r_t2.returncode != 0 and "E0412" in (r_t2.stdout + r_t2.stderr),
        )

        # 1d. Monotonicity: nested scope allow(stdout, alloc) CANNOT widen outer scope allow(alloc) -> E0412!
        c1_esc_src = '''allow stdout
allow alloc
run {
    scope allow(alloc) {
        scope allow(stdout, alloc) {
            _ = bytes_new(8)
        }
    }
}
'''
        p_c1e = write_src(td, "c1_esc", c1_esc_src)
        r_e1 = subprocess.run([SPAR, "check", p_c1e], cwd=ROOT, capture_output=True, text=True)
        check("C1: nested scope allow(stdout, alloc) inside scope allow(alloc) rejected with E0412", r_e1.returncode != 0 and "E0412" in (r_e1.stdout + r_e1.stderr))

        # 1e. Monotonicity: scope allow(fs.read) when file lacks allow fs.read -> E0412!
        c1_esc2 = 'allow stdout\nrun { scope allow(fs.read) { } }\n'
        p_c1e2 = write_src(td, "c1_esc2", c1_esc2)
        r_e2 = subprocess.run([SPAR, "check", p_c1e2], cwd=ROOT, capture_output=True, text=True)
        check("C1: scope allow(fs.read) exceeding file allow rejected with E0412", r_e2.returncode != 0 and "E0412" in (r_e2.stdout + r_e2.stderr))

        # 1f. Monotonicity: scope allow(stdout) inside pure fn -> E0412!
        c1_pf = 'allow stdout\npure fn p() int {\n    scope allow(stdout) { }\n    return 1\n}\nrun { _ = p() }\n'
        p_c1pf = write_src(td, "c1_pf", c1_pf)
        r_pf = subprocess.run([SPAR, "check", p_c1pf], cwd=ROOT, capture_output=True, text=True)
        check("C1: scope allow(stdout) inside pure fn rejected with E0412", r_pf.returncode != 0 and "E0412" in (r_pf.stdout + r_pf.stderr))

        # 1g. Runtime stdio isolation inside scope allow(unix, alloc): fd_write(1) MUST return -13 even when root has allow stdout!
        c1_stdio_src = '''allow stdout
allow unix
allow alloc

run {
    b = bytes_new(8)
    bytes_push_str(b, "x")
    rc = 0
    scope allow(unix, alloc) {
        rc = fd_write(1, b, 1)
    }
    if rc != -13 { exit(1) }
    print("C1_STDIO_OK")
}
'''
        p_c1s = write_src(td, "c1_stdio", c1_stdio_src)
        b_c1s = os.path.join(td, "c1_stdio")
        r_sb = subprocess.run([SPAR, "build", p_c1s, "-o", b_c1s], cwd=ROOT, capture_output=True, text=True)
        r_sr = subprocess.run([b_c1s], capture_output=True, text=True) if r_sb.returncode == 0 else r_sb
        check(
            "C1: fd_write(1) inside scope allow(unix, alloc) returns -13 even when root has allow stdout",
            r_sb.returncode == 0 and r_sr.returncode == 0 and "C1_STDIO_OK" in r_sr.stdout,
            f"brc={r_sb.returncode} rrc={r_sr.returncode} out={r_sr.stdout!r} err={r_sb.stderr + r_sb.stdout!r}",
        )

        # =====================================================================
        # 2. P1: Zero-Runtime-Fallback Proof Gate (`@proved`, E0606)
        # =====================================================================
        # 2a. Valid @proved pure fn (0 runtime checks via ranged divisor / wrapping)
        p1_ok_src = '''allow stdout

@proved
pure fn div_safe(a: 0..1000, b: 1..1000) int {
    return a / b
}

@proved
pure fn wrap_mix(x: int, y: int) int {
    return (x +% y) ^ 0x55
}

run {
    if div_safe(300, 10) != 30 { exit(1) }
    if wrap_mix(10, 5) != (15 ^ 0x55) { exit(2) }
    print("P1_OK")
}
'''
        p_p1ok = write_src(td, "p1_ok", p1_ok_src)
        b_p1ok = os.path.join(td, "p1_ok")
        r_p1b = subprocess.run([SPAR, "build", p_p1ok, "-o", b_p1ok], cwd=ROOT, capture_output=True, text=True)
        r_p1r = subprocess.run([b_p1ok], capture_output=True, text=True) if r_p1b.returncode == 0 else r_p1b
        r_p1x = subprocess.run([SPAR, "build", p_p1ok, "--target=x86_64", "-o", os.path.join(td, "p1_ok_x64")], cwd=ROOT, capture_output=True, text=True)
        check(
            "P1: valid @proved pure fn (0 runtime checks) compiles & runs cleanly (host + x86_64)",
            r_p1b.returncode == 0 and r_p1r.returncode == 0 and "P1_OK" in r_p1r.stdout and r_p1x.returncode == 0,
            f"brc={r_p1b.returncode} xrc={r_p1x.returncode} err={r_p1b.stderr + r_p1b.stdout + r_p1x.stdout!r}",
        )

        # 2b. Unproved @proved pure fn (unbounded a / b has runtime div-by-zero check) -> E0606 (even if unused / DCE!)
        p1_bad_src = '''allow stdout

@proved
pure fn unproved_div(a: int, b: int) int {
    return a / b
}

run {
    print("hi")
}
'''
        p_p1b = write_src(td, "p1_bad", p1_bad_src)
        r_pb1 = subprocess.run([SPAR, "check", p_p1b], cwd=ROOT, capture_output=True, text=True)
        r_pb2 = subprocess.run([SPAR, "build", p_p1b, "--target=x86_64", "-o", os.path.join(td, "p1_bad_x64")], cwd=ROOT, capture_output=True, text=True)
        check(
            "P1: unused @proved pure fn with unproved overflow check rejected with E0606 (DCE-immune, host + x86_64)",
            r_pb1.returncode != 0 and "E0606" in (r_pb1.stdout + r_pb1.stderr)
            and r_pb2.returncode != 0 and "E0606" in (r_pb2.stdout + r_pb2.stderr),
            f"h={r_pb1.stdout!r} x={r_pb2.stdout!r}",
        )

        # 2c. @proved on impure fn -> E0606!
        p1_imp_src = '''allow stdout

@proved
fn not_pure() int {
    return 1
}

run {
    _ = not_pure()
}
'''
        p_p1i = write_src(td, "p1_imp", p1_imp_src)
        r_pi1 = subprocess.run([SPAR, "check", p_p1i], cwd=ROOT, capture_output=True, text=True)
        check("P1: @proved on non-pure fn rejected with E0606", r_pi1.returncode != 0 and "E0606" in (r_pi1.stdout + r_pi1.stderr))

        # =====================================================================
        # 3. M1: Explicit Hardware FMA (`f64_fma(a, b, c)`) — single-rounding + 5-target + wasm32
        # =====================================================================
        m1_src = '''allow stdout

pure fn fma_cancel() float {
    eps = 1.0 / 4503599627370496.0
    a = 1.0 + eps
    b = 1.0 - eps
    return f64_fma(a, b, -1.0)
}

run {
    # True single-rounding FMA: (1+2^-52)*(1-2^-52) - 1 == -2^-104 (~ -4.93e-32) != 0.0 (two-rounding yields 0.0!)
    r = fma_cancel()
    if r == 0.0 { exit(1) }
    if r > -4.0e-32 or r < -6.0e-32 { exit(2) }
    if f64_fma(3.0, 4.0, 5.0) != 17.0 { exit(3) }
    print("M1_FMA_OK")
}
'''
        p_m1 = write_src(td, "m1_fma", m1_src)
        b_m1 = os.path.join(td, "m1_fma")
        r_m1b = subprocess.run([SPAR, "build", p_m1, "-o", b_m1], cwd=ROOT, capture_output=True, text=True)
        r_m1r = subprocess.run([b_m1], capture_output=True, text=True) if r_m1b.returncode == 0 else r_m1b
        check(
            "M1: f64_fma executes single-rounding hardware FMA (cancellation != 0.0) natively",
            r_m1b.returncode == 0 and r_m1r.returncode == 0 and "M1_FMA_OK" in r_m1r.stdout,
            f"brc={r_m1b.returncode} rrc={r_m1r.returncode} out={r_m1r.stdout!r} err={r_m1b.stderr + r_m1b.stdout!r}",
        )

        # M1 cross-compile to x86_64 + wasm32!
        m1_wasm_src = 'fn main() float { return f64_fma(3.0, 4.0, 5.0) }\n'
        p_m1w = write_src(td, "m1_wasm", m1_wasm_src)
        r_m1x = subprocess.run([SPAR, "build", p_m1, "--target=x86_64", "-o", os.path.join(td, "m1_x64")], cwd=ROOT, capture_output=True, text=True)
        r_m1wm = subprocess.run([SPAR, "build", p_m1w, "--target=wasm32", "-o", os.path.join(td, "m1.wasm")], cwd=ROOT, capture_output=True, text=True)
        check("M1: f64_fma cross-compiles cleanly to x86_64 and 0-import wasm32", r_m1x.returncode == 0 and r_m1wm.returncode == 0, r_m1x.stdout + r_m1wm.stdout)

        # =====================================================================
        # 4. A1: Compact Agent Diagnostics (`spar check --agent-ir`)
        # =====================================================================
        a1_cap_src = 'run {\n    print("missing_stdout")\n}\n'
        p_a1c = write_src(td, "a1_cap", a1_cap_src)
        r_a1c = subprocess.run([SPAR, "check", "--agent-ir", p_a1c], cwd=ROOT, capture_output=True, text=True)
        ok_a1c = False
        if r_a1c.returncode != 0:
            try:
                doc = json.loads(r_a1c.stdout)
                d0 = doc["diagnostics"][0]
                ok_a1c = (
                    doc.get("ok") is False
                    and d0.get("code") == "E0401"
                    and isinstance(d0.get("line"), int)
                    and isinstance(d0.get("col"), int)
                    and isinstance(d0.get("len"), int)
                    and d0.get("missing_cap") == "stdout"
                    and "fix_hint" in d0
                )
            except Exception:
                pass
        check("A1: spar check --agent-ir emits code/line/col/len/missing_cap/fix_hint on E0401", ok_a1c, r_a1c.stdout[:300])

        a1_ty_src = 'fn f(x: int) int { return x }\nrun { _ = f("bad") }\n'
        p_a1t = write_src(td, "a1_ty", a1_ty_src)
        r_a1t = subprocess.run([SPAR, "check", "--agent-ir", p_a1t], cwd=ROOT, capture_output=True, text=True)
        ok_a1t = False
        if r_a1t.returncode != 0:
            try:
                doc = json.loads(r_a1t.stdout)
                d0 = doc["diagnostics"][0]
                ok_a1t = (
                    d0.get("code") == "E0301"
                    and d0.get("expected_ty") == "int"
                    and d0.get("got_ty") == "str"
                    and isinstance(d0.get("len"), int)
                )
            except Exception:
                pass
        check("A1: spar check --agent-ir emits expected_ty/got_ty/len on E0301", ok_a1t, r_a1t.stdout[:300])

        # A1 on E0412 and E0606 (verifying fix_hint + patch!)
        r_a1_412 = subprocess.run([SPAR, "check", "--agent-ir", p_c1d], cwd=ROOT, capture_output=True, text=True)
        r_a1_606 = subprocess.run([SPAR, "check", "--agent-ir", p_p1b], cwd=ROOT, capture_output=True, text=True)
        ok_412_606 = False
        try:
            d412 = json.loads(r_a1_412.stdout)["diagnostics"][0]
            d606 = json.loads(r_a1_606.stdout)["diagnostics"][0]
            ok_412_606 = (
                d412.get("code") == "E0412" and "fix_hint" in d412
                and d606.get("code") == "E0606" and "fix_hint" in d606 and d606.get("sym") == "unproved_div"
            )
        except Exception:
            pass
        check("A1: spar check --agent-ir emits fix_hint + sym on E0412 and E0606", ok_412_606, r_a1_412.stdout[:180] + " | " + r_a1_606.stdout[:180])

        # =====================================================================
        # 5. Red-Team Regression Tests (C1-1..C1-5, P1-1..P1-3, A1-1, M1-1)
        # =====================================================================
        # C1-1: Direct + transitive impure fn-pointer call inside scope allow() -> E0412
        rt_c1_1_dir = write_src(td, "rt_c1_1_dir", '''allow stdout
fn leak(x: int) int {
    print("ESCAPED")
    return x
}
run {
    f: fn(int) int = leak
    scope allow() {
        _ = f(1)
    }
}
''')
        rt_c1_1_tr = write_src(td, "rt_c1_1_tr", '''allow stdout
fn leak(x: int) int {
    print("ESCAPED")
    return x
}
fn call_ind(cb: fn(int) int) int { return cb(1) }
run {
    f: fn(int) int = leak
    scope allow() {
        _ = call_ind(f)
    }
}
''')
        r_c11_d = subprocess.run([SPAR, "check", rt_c1_1_dir], cwd=ROOT, capture_output=True, text=True)
        r_c11_dx = subprocess.run([SPAR, "build", "--target=x86_64", rt_c1_1_dir, "-o", os.path.join(td, "c11dx")], cwd=ROOT, capture_output=True, text=True)
        r_c11_t = subprocess.run([SPAR, "check", rt_c1_1_tr], cwd=ROOT, capture_output=True, text=True)
        r_c11_tx = subprocess.run([SPAR, "build", "--target=x86_64", rt_c1_1_tr, "-o", os.path.join(td, "c11tx")], cwd=ROOT, capture_output=True, text=True)
        check(
            "RT C1-1: direct & transitive impure fn-ptr calls inside scope allow() rejected (E0412, host + x86_64)",
            all(r.returncode != 0 and "E0412" in (r.stdout + r.stderr) for r in (r_c11_d, r_c11_dx, r_c11_t, r_c11_tx)),
            f"d={r_c11_d.returncode} dx={r_c11_dx.returncode} t={r_c11_t.returncode} tx={r_c11_tx.returncode}",
        )

        # C1-2: parallel { ... } spawned branch 1+ inside scope allow() -> E0412
        rt_c1_2 = write_src(td, "rt_c1_2", '''allow fs.read
allow alloc
fn leak_fs() int {
    _ = fs_read("/etc/hostname")
    return 1
}
run {
    scope allow() {
        parallel {
            a = 1
            b = leak_fs()
        }
    }
}
''')
        r_c12 = subprocess.run([SPAR, "check", rt_c1_2], cwd=ROOT, capture_output=True, text=True)
        r_c12x = subprocess.run([SPAR, "build", "--target=x86_64", rt_c1_2, "-o", os.path.join(td, "c12x")], cwd=ROOT, capture_output=True, text=True)
        check(
            "RT C1-2: parallel spawned branch inside scope allow() rejected (E0412, host + x86_64)",
            r_c12.returncode != 0 and "E0412" in (r_c12.stdout + r_c12.stderr)
            and r_c12x.returncode != 0 and "E0412" in (r_c12x.stdout + r_c12x.stderr),
            f"h={r_c12.stdout[:120]!r} x={r_c12x.stdout[:120]!r}",
        )

        # C1-3: transitive fd_write helper compiled with ambient allow stdout rejected inside scope allow(unix, alloc)
        rt_c1_3 = write_src(td, "rt_c1_3", '''allow stdout
allow unix
allow alloc
fn w(fd: int, b: bytes, n: int) int { return fd_write(fd, b, n) }
run {
    b = bytes_new(8)
    bytes_push_str(b, "LEAK")
    scope allow(unix, alloc) {
        _ = w(1, b, 4)
    }
}
''')
        r_c13 = subprocess.run([SPAR, "check", rt_c1_3], cwd=ROOT, capture_output=True, text=True)
        r_c13x = subprocess.run([SPAR, "build", "--target=x86_64", rt_c1_3, "-o", os.path.join(td, "c13x")], cwd=ROOT, capture_output=True, text=True)
        check(
            "RT C1-3: transitive fd_write helper with baked stdout rejected inside scope allow(unix, alloc) (E0412)",
            r_c13.returncode != 0 and "E0412" in (r_c13.stdout + r_c13.stderr)
            and r_c13x.returncode != 0 and "E0412" in (r_c13x.stdout + r_c13x.stderr),
            f"h={r_c13.stdout[:120]!r} x={r_c13x.stdout[:120]!r}",
        )

        # C1-4: outer defer + early return inside scope allow(alloc) succeeds; inner defer print fails E0412
        rt_c1_4_ok = write_src(td, "rt_c1_4_ok", '''allow stdout
allow alloc
fn f() int {
    defer { print("OUTER_DEFER_OK") }
    scope allow(alloc) {
        _ = bytes_new(8)
        return 42
    }
    return 0
}
run {
    if f() != 42 { exit(1) }
}
''')
        rt_c1_4_bad = write_src(td, "rt_c1_4_bad", '''allow stdout
allow alloc
fn f() int {
    scope allow(alloc) {
        defer { print("INNER_DEFER_LEAK") }
        return 42
    }
    return 0
}
run { _ = f() }
''')
        b_c14 = os.path.join(td, "rt_c1_4_ok")
        r_c14b = subprocess.run([SPAR, "build", rt_c1_4_ok, "-o", b_c14], cwd=ROOT, capture_output=True, text=True)
        r_c14r = subprocess.run([b_c14], capture_output=True, text=True) if r_c14b.returncode == 0 else r_c14b
        r_c14x = subprocess.run([SPAR, "build", "--target=x86_64", rt_c1_4_ok, "-o", os.path.join(td, "c14x")], cwd=ROOT, capture_output=True, text=True)
        r_c14bad = subprocess.run([SPAR, "check", rt_c1_4_bad], cwd=ROOT, capture_output=True, text=True)
        r_c14badx = subprocess.run([SPAR, "build", "--target=x86_64", rt_c1_4_bad, "-o", os.path.join(td, "c14bx")], cwd=ROOT, capture_output=True, text=True)
        check(
            "RT C1-4: outer defer passes on early return inside scope allow(alloc); inner defer print fails E0412",
            r_c14b.returncode == 0 and r_c14r.returncode == 0 and "OUTER_DEFER_OK" in r_c14r.stdout
            and r_c14x.returncode == 0
            and r_c14bad.returncode != 0 and "E0412" in (r_c14bad.stdout + r_c14bad.stderr)
            and r_c14badx.returncode != 0 and "E0412" in (r_c14badx.stdout + r_c14badx.stderr),
            f"ok={r_c14b.returncode}/{r_c14r.stdout!r} xok={r_c14x.returncode} bad={r_c14bad.returncode}/{r_c14badx.returncode}",
        )

        # C1-5 + ISSUE-106 + ISSUE-107: wasm32 rejects scope with E0411, verifies @proved soundly (passes proved pure fn, rejects unproved with E0606), dotted caps in scope allow work!
        rt_w_sc = write_src(td, "rt_w_sc", 'fn main() int { scope allow() { x = 1 } return 0 }\n')
        rt_w_pr_ok = write_src(td, "rt_w_pr_ok", '@proved\npure fn ok(x: 0..10) int { return x }\nfn main() int { return ok(1) }\n')
        rt_w_pr_bad = write_src(td, "rt_w_pr_bad", '@proved\npure fn boom(a: int, b: int) int { return a / b }\nfn main() int { return boom(10, 2) }\n')
        rt_c1_nc = write_src(td, "rt_c1_nc", 'allow stdout\nallow alloc\nrun { scope allow(stdout alloc) { print("x") } }\n')
        rt_c1_dot_ok = write_src(td, "rt_c1_dot_ok", 'allow stdout\nallow alloc 1MB\nallow fs.read\nallow fs.write\nrun {\n    scope allow (stdout, alloc, fs.read) {\n        _b = fs_read("/nonexistent_spar_issue106")\n        print("ok")\n    }\n}\n')
        rt_c1_dot_bad = write_src(td, "rt_c1_dot_bad", 'allow stdout\nallow alloc 1MB\nallow fs.read\nallow fs.write\nrun {\n    scope allow (stdout, alloc, fs.read) {\n        _w = fs_write_nofollow("/tmp/spar_issue106_nope", "x")\n    }\n}\n')
        r_wsc = subprocess.run([SPAR, "build", "--target=wasm32", rt_w_sc, "-o", os.path.join(td, "wsc.wasm")], cwd=ROOT, capture_output=True, text=True)
        r_wprok = subprocess.run([SPAR, "build", "--target=wasm32", rt_w_pr_ok, "-o", os.path.join(td, "wprok.wasm")], cwd=ROOT, capture_output=True, text=True)
        r_wprbad = subprocess.run([SPAR, "build", "--target=wasm32", rt_w_pr_bad, "-o", os.path.join(td, "wprbad.wasm")], cwd=ROOT, capture_output=True, text=True)
        r_nc = subprocess.run([SPAR, "check", rt_c1_nc], cwd=ROOT, capture_output=True, text=True)
        r_dok = subprocess.run([SPAR, "check", rt_c1_dot_ok], cwd=ROOT, capture_output=True, text=True)
        r_dbad = subprocess.run([SPAR, "check", rt_c1_dot_bad], cwd=ROOT, capture_output=True, text=True)
        check(
            "RT C1-5 + ISSUE-106 + ISSUE-107: wasm32 scope=E0411 & @proved=sound E0606; dotted `scope allow(fs.read)` works & blocks fs.write",
            r_wsc.returncode != 0 and "E0411" in (r_wsc.stdout + r_wsc.stderr)
            and r_wprok.returncode == 0
            and r_wprbad.returncode != 0 and "E0606" in (r_wprbad.stdout + r_wprbad.stderr)
            and r_nc.returncode != 0 and "E0412" in (r_nc.stdout + r_nc.stderr)
            and r_dok.returncode == 0
            and r_dbad.returncode != 0 and "E0412" in (r_dbad.stdout + r_dbad.stderr),
            f"wsc={r_wsc.returncode} wprok={r_wprok.returncode} wprbad={r_wprbad.returncode} dok={r_dok.returncode} dbad={r_dbad.returncode}",
        )

        # P1-1: @proved rejects unproved +, *, local ranged-int narrow, x86_64 INT64_MIN/-1
        p1_rt_cases = [
            ("boom_add", '@proved\npure fn boom_add(a: int, b: int) int { return a + b }\nrun { _ = boom_add(1, 2) }\n'),
            ("boom_mul", '@proved\npure fn boom_mul(a: int, b: int) int { return a * b }\nrun { _ = boom_mul(2, 3) }\n'),
            ("narrow_cheat", '@proved\npure fn narrow_cheat(x: int) int {\n    r: 1..100 = x\n    return 1000 / r\n}\nrun { _ = narrow_cheat(5) }\n'),
        ]
        p1_rt_ok = True
        p1_rt_detail = ""
        for cname, csrc in p1_rt_cases:
            cp = write_src(td, f"rt_{cname}", csrc)
            r1 = subprocess.run([SPAR, "check", cp], cwd=ROOT, capture_output=True, text=True)
            r2 = subprocess.run([SPAR, "build", "--target=x86_64", cp, "-o", os.path.join(td, f"{cname}_x64")], cwd=ROOT, capture_output=True, text=True)
            if not (r1.returncode != 0 and "E0606" in (r1.stdout + r1.stderr) and r2.returncode != 0 and "E0606" in (r2.stdout + r2.stderr)):
                p1_rt_ok = False
                p1_rt_detail += f" {cname}:h={r1.returncode}/x={r2.returncode}"
        # x86_64 INT64_MIN / -1 specifically
        rt_x64_m1 = write_src(td, "rt_x64_m1", '@proved\npure fn boom_div_x64(a: int, b: -10..-1) int { return a / b }\nrun { _ = boom_div_x64(10, -2) }\n')
        r_m1x = subprocess.run([SPAR, "build", "--target=x86_64", rt_x64_m1, "-o", os.path.join(td, "x64_m1")], cwd=ROOT, capture_output=True, text=True)
        if not (r_m1x.returncode != 0 and "E0606" in (r_m1x.stdout + r_m1x.stderr)):
            p1_rt_ok = False
            p1_rt_detail += f" x64_m1:{r_m1x.returncode}"
        check("RT P1-1: @proved rejects unproved +, *, local ranged narrow, and x86_64 INT64_MIN/-1 (E0606)", p1_rt_ok, p1_rt_detail)

        # P1-2: try_emit_add_tco, x86_64 unproved ensure, and transitive unproved callee -> E0606
        rt_tco = write_src(td, "rt_tco", '@proved\npure fn sum_tco(n: int) int {\n    if n <= 0 { return 0 }\n    return n + sum_tco(n - 1)\n}\nrun { _ = sum_tco(5) }\n')
        rt_ens = write_src(td, "rt_ens", '@proved\npure fn bad_ens(x: int) int {\n    ensure it > 100\n    return x\n}\nrun { _ = bad_ens(101) }\n')
        rt_tr = write_src(td, "rt_tr", 'pure fn helper(a: int, b: int) int { return a / b }\n@proved\npure fn wrap(a: int, b: int) int { return helper(a, b) }\nrun { _ = wrap(10, 2) }\n')
        p12_runs = [
            subprocess.run([SPAR, "check", rt_tco], cwd=ROOT, capture_output=True, text=True),
            subprocess.run([SPAR, "build", "--target=x86_64", rt_tco, "-o", os.path.join(td, "tco_x64")], cwd=ROOT, capture_output=True, text=True),
            subprocess.run([SPAR, "check", rt_ens], cwd=ROOT, capture_output=True, text=True),
            subprocess.run([SPAR, "build", "--target=x86_64", rt_ens, "-o", os.path.join(td, "ens_x64")], cwd=ROOT, capture_output=True, text=True),
            subprocess.run([SPAR, "check", rt_tr], cwd=ROOT, capture_output=True, text=True),
            subprocess.run([SPAR, "build", "--target=x86_64", rt_tr, "-o", os.path.join(td, "tr_x64")], cwd=ROOT, capture_output=True, text=True),
        ]
        check(
            "RT P1-2: @proved rejects add-TCO, unproved ensure, and transitive unproved callee (host + x86_64)",
            all(r.returncode != 0 and "E0606" in (r.stdout + r.stderr) for r in p12_runs),
            str([r.returncode for r in p12_runs]),
        )

        # A1-1: spar explain E0412 and E0606
        r_ex1 = subprocess.run([SPAR, "explain", "E0412"], cwd=ROOT, capture_output=True, text=True)
        r_ex2 = subprocess.run([SPAR, "explain", "E0606"], cwd=ROOT, capture_output=True, text=True)
        check(
            "RT A1-1: spar explain E0412 and E0606 succeed with real diagnostic docs",
            r_ex1.returncode == 0 and "E0412" in r_ex1.stdout and r_ex2.returncode == 0 and "E0606" in r_ex2.stdout,
            f"e1={r_ex1.returncode} e2={r_ex2.returncode}",
        )

        # M1-1: wasm32 f64_fma rejects bad arg type (E0301) and wrong arity (E0311)
        rt_wf_ty = write_src(td, "rt_wf_ty", 'fn main() float { return f64_fma(1, 2.0, 3.0) }\n')
        rt_wf_ar = write_src(td, "rt_wf_ar", 'fn main() float { return f64_fma(1.0, 2.0) }\n')
        r_wft = subprocess.run([SPAR, "build", "--target=wasm32", rt_wf_ty, "-o", os.path.join(td, "wft.wasm")], cwd=ROOT, capture_output=True, text=True)
        r_wfa = subprocess.run([SPAR, "build", "--target=wasm32", rt_wf_ar, "-o", os.path.join(td, "wfa.wasm")], cwd=ROOT, capture_output=True, text=True)
        check(
            "RT M1-1: wasm32 f64_fma rejects int arg (E0301) and wrong arity (E0311)",
            r_wft.returncode != 0 and "E0301" in (r_wft.stdout + r_wft.stderr)
            and r_wfa.returncode != 0 and "E0311" in (r_wfa.stdout + r_wfa.stderr),
            f"ty={r_wft.stdout[:100]!r} ar={r_wfa.stdout[:100]!r}",
        )

        # ISSUE-112: Tensor / SIMD / map_delete in-memory mutation allowed inside `scope allow(..., alloc)` (direct, transitive, defer)
        # while still rejected without `alloc` (E0412), in `pure fn` (E0402), and in `parallel {}` (E0503).
        i112_ok_src = '''allow stdout
allow alloc 4MB
allow fs.read

fn fill_and_dot(t: Tensor) float {
    tensor_set(t, 0, 0, 3.0)
    tensor_set(t, 0, 1, 4.0)
    return tensor_dot_row(t, 0, t, 0)
}

run {
    scope allow (stdout, alloc) {
        t = tensor_zeros(2, 2)
        defer { tensor_free(t) }
        d = fill_and_dot(t)
        fv1 = [1.0, 2.0]
        fv2 = [3.0, 4.0]
        f64_axpy(fv1, 0, fv2, 0, 2.0, 2)
        b1 = bytes_zeroed(16)
        b2 = bytes_zeroed(16)
        bytes_axpy_f32(b1, 0, b2, 0, 1.0, 4)
        m: {str: int} = {}
        m["k"] = 7
        map_delete(m, "k")
        if d != 25.0 or fv1[0] != 7.0 { exit(1) }
        print("ISSUE112_OK")
    }
}
'''
        p_112 = write_src(td, "issue112_ok", i112_ok_src)
        b_112 = os.path.join(td, "issue112_ok")
        r_112h = subprocess.run([SPAR, "build", p_112, "-o", b_112], cwd=ROOT, capture_output=True, text=True)
        r_112r = subprocess.run([b_112], capture_output=True, text=True) if r_112h.returncode == 0 else r_112h
        r_112x = subprocess.run([SPAR, "build", p_112, "--target=x86_64", "-o", os.path.join(td, "i112_x64")], cwd=ROOT, capture_output=True, text=True)
        r_112w = subprocess.run([SPAR, "build", p_112, "--target=windows-x86_64", "-o", os.path.join(td, "i112_win.exe")], cwd=ROOT, capture_output=True, text=True)
        check(
            "ISSUE-112: Tensor/SIMD/map_delete + transitive + defer work inside scope allow(stdout, alloc) (host + x86_64 + win64)",
            r_112h.returncode == 0 and r_112r.returncode == 0 and "ISSUE112_OK" in r_112r.stdout and r_112x.returncode == 0 and r_112w.returncode == 0,
            f"h={r_112h.stdout + r_112h.stderr!r} x={r_112x.stdout + r_112x.stderr!r} w={r_112w.stdout + r_112w.stderr!r}",
        )

        i112_noalloc = write_src(td, "i112_noalloc", '''allow stdout
allow alloc 4MB
run {
    t = tensor_zeros(2, 2)
    scope allow (stdout) {
        tensor_free(t)
    }
}
''')
        r_na_h = subprocess.run([SPAR, "check", i112_noalloc], cwd=ROOT, capture_output=True, text=True)
        r_na_x = subprocess.run([SPAR, "build", i112_noalloc, "--target=x86_64", "-o", os.path.join(td, "i112_na")], cwd=ROOT, capture_output=True, text=True)
        check(
            "ISSUE-112: tensor_free inside scope allow(stdout) WITHOUT alloc still fails with E0412 (host + x86_64)",
            r_na_h.returncode != 0 and "E0412" in (r_na_h.stdout + r_na_h.stderr)
            and r_na_x.returncode != 0 and "E0412" in (r_na_x.stdout + r_na_x.stderr),
            f"h={r_na_h.stdout!r} x={r_na_x.stdout!r}",
        )

        i112_pure = write_src(td, "i112_pure", '''allow alloc 4MB
pure fn bad_tf(t: Tensor) { tensor_free(t) }
run { t = tensor_zeros(2, 2); bad_tf(t) }
''')
        i112_par = write_src(td, "i112_par", '''allow alloc 4MB
fn bad_par(t: Tensor) int { tensor_set(t, 0, 0, 1.0); return 1 }
run {
    t = tensor_zeros(2, 2)
    parallel { a = bad_par(t); b = bad_par(t) }
    _ = a + b
}
''')
        r_p112 = subprocess.run([SPAR, "check", i112_pure], cwd=ROOT, capture_output=True, text=True)
        r_par112 = subprocess.run([SPAR, "check", i112_par], cwd=ROOT, capture_output=True, text=True)
        check(
            "ISSUE-112: tensor_free/tensor_set still rejected in pure fn (E0402) and parallel (E0503)",
            r_p112.returncode != 0 and "E0402" in (r_p112.stdout + r_p112.stderr)
            and r_par112.returncode != 0 and "E0503" in (r_par112.stdout + r_par112.stderr),
            f"pure={r_p112.stdout!r} par={r_par112.stdout!r}",
        )

        # Exact minimal hello binary floors untouched (0 B delta!)
        hello_p = write_src(td, "hello", 'allow stdout\nrun {\n    print("hello")\n}\n')
        h_a64 = os.path.join(td, "h_a64")
        h_a64_sb = os.path.join(td, "h_a64_sb")
        h_x64 = os.path.join(td, "h_x64")
        subprocess.run([SPAR, "build", hello_p, "--target=aarch64", "-o", h_a64], cwd=ROOT, check=True, capture_output=True)
        subprocess.run([SPAR, "build", hello_p, "--target=aarch64", "--sandbox", "-o", h_a64_sb], cwd=ROOT, check=True, capture_output=True)
        subprocess.run([SPAR, "build", hello_p, "--target=x86_64", "-o", h_x64], cwd=ROOT, check=True, capture_output=True)
        check(
            "Exact binary floors preserved (680 B aarch64, 928 B --sandbox, 568 B x86_64)",
            os.path.getsize(h_a64) == 680 and os.path.getsize(h_a64_sb) == 928 and os.path.getsize(h_x64) == 568,
            f"{os.path.getsize(h_a64)}, {os.path.getsize(h_a64_sb)}, {os.path.getsize(h_x64)}",
        )

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\n=== v0.9.1 Wave 2 (C1/P1/M1/A1): {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
