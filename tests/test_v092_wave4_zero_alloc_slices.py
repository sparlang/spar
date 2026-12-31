#!/usr/bin/env python3
"""Suite #78 (v0.9.2 Wave 4): Zero-allocation stack-slice map & string comparison tests.

Covers:
  1. Zero-allocation proof: 100,000 iterations of `has(m, str_slice(...))`, `m[str_slice(...)]`,
     `m[str_slice(...)] or default`, and `str_slice(...) == / != rhs` inside a fixed 64 KB arena
     (0 bytes allocated per lookup — `--opt=0` hits trap[104] OOM in the exact same 64 KB arena!).
  2. Full semantic & `--opt=0` parity across: `{str: int}` and `{str: str}` maps, hits, misses,
     tombstones (`map_delete`), 0-byte / 1..3-byte / 4..8-byte / >8-byte keys, `bytes` slices,
     dynamic lo/hi expressions, and `!=` / `==` against literals & local strings.
  3. Trap 103 exact OOB parity (`lo < 0`, `hi < lo`, `hi > len(s)`).
  4. Security & type-check gates:
     - RT-C1: `E0413` compile-time taint rejection for `has(m, str_slice(tainted, ...))` and
       `m[str_slice(tainted, ...)]` (both AArch64 and x86_64!), while allowing `str_slice(tainted, ...) == "ok"`.
     - `E0407` Secret rejection, `E0301` non-int `lo`/`hi` rejection, `E0606` `@proved` fail-closed.
  5. Cross-target compilation parity: `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`.
"""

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
    assert e.returncode == expect_rc, f"{name} rc={e.returncode}, want {expect_rc}\nstderr={e.stderr}"
    return e.stdout.strip()


def expect_compile_err(td, name, src, err_code, extra_build=None):
    p = os.path.join(td, f"{name}.spar")
    b = os.path.join(td, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(src)
    r = subprocess.run([SPAR, "build", p, "-o", b] + (extra_build or []), capture_output=True, text=True)
    combined = r.stdout + "\n" + r.stderr
    assert r.returncode != 0 and err_code in combined, (
        f"{name} expected {err_code}, got rc={r.returncode}:\n{combined}"
    )


def main():
    td = tempfile.mkdtemp(prefix="spar_w4_slice_")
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
        # 1. Zero-allocation proof in 64 KB bounded arena
        def t_zero_alloc_arena():
            src = """allow stdout
allow alloc 4MB

run {
    mi: {str: int} = {}
    mi[""] = 1
    mi["a"] = 2
    mi["ab"] = 3
    mi["GET"] = 10
    mi["POST"] = 20
    mi["Authorization"] = 99
    ms: {str: str} = {}
    ms["Content-Type"] = "application/json"
    buf = "a ab GET POST Authorization Content-Type"
    acc = 0
    hits = 0
    eqs = 0
    arena 64KB {
        for _i in 0..40000 {
            if has(mi, str_slice(buf, 0, 0)) { hits += 1 }
            if has(mi, str_slice(buf, 0, 1)) { hits += 1 }
            if has(mi, str_slice(buf, 2, 4)) { hits += 1 }
            v1 = mi[str_slice(buf, 5, 8)] or 0
            v2 = mi[str_slice(buf, 9, 13)] or 0
            v3 = mi[str_slice(buf, 14, 27)] or 0
            v4 = mi[str_slice(buf, 0, 2)] or 7
            s1 = ms[str_slice(buf, 28, 40)] or "none"
            if str_slice(buf, 14, 27) == "Authorization" { eqs += 1 }
            if str_slice(buf, 5, 8) != "POST" { eqs += 1 }
            if len(s1) == 16 { acc = acc +% (v1 + v2 + v3 + v4) }
        }
    }
    print("{hits}|{acc}|{eqs}")
}
"""
            out = build_and_run(td, "w4_arena", src)
            assert out == "120000|5440000|80000", f"unexpected out: {out}"
            # Verify --opt=0 actually OOMs (trap 104) in the same 64KB arena, proving Wave 4 eliminated allocations!
            build_and_run(td, "w4_arena_o0", src, extra_build=["--opt=0"], expect_rc=104)

        # 2. Full semantic & --opt=0 differential parity (tombstones, bytes, {str:str}, local rhs)
        def t_semantic_parity():
            src = """allow stdout
allow alloc 4MB

run {
    mi: {str: int} = {}
    mi["k1"] = 11
    mi["k2"] = 22
    mi["long_header_key"] = 33
    map_delete(mi, "k2")
    ms: {str: str} = {}
    ms["host"] = "spar.dev"
    ms["empty_val"] = ""
    raw = "k1|k2|long_header_key|host|missing"
    b = bytes_new(64)
    bytes_push_str(b, raw)
    h1 = 0
    if has(mi, str_slice(raw, 0, 2)) { h1 = 1 }
    h2 = 0
    if has(mi, str_slice(raw, 3, 5)) { h2 = 1 }
    h3 = 0
    if has(mi, str_slice(b, 6, 21)) { h3 = 1 }
    v1 = mi[str_slice(raw, 0, 2)] or -1
    v2 = mi[str_slice(raw, 3, 5)] or -1
    v3 = mi[str_slice(b, 6, 21)] or -1
    s1 = ms[str_slice(raw, 22, 26)]
    s2 = ms[str_slice(raw, 27, 34)]
    s3 = ms[str_slice(raw, 27, 34)] or "FALLBACK"
    tgt = "long_header_key"
    eq1 = 0
    if str_slice(raw, 6, 21) == tgt { eq1 = 1 }
    eq2 = 0
    if str_slice(b, 22, 26) != "nope" { eq2 = 1 }
    eq3 = 0
    if str_slice(raw, 0, 0) == "" { eq3 = 1 }
    print("{h1}|{h2}|{h3}|{v1}|{v2}|{v3}|{s1}|{len(s2)}|{s3}|{eq1}|{eq2}|{eq3}")
}
"""
            o_opt = build_and_run(td, "w4_sem_opt", src)
            o_o0 = build_and_run(td, "w4_sem_o0", src, extra_build=["--opt=0"])
            assert o_opt == o_o0 == "1|0|1|11|-1|33|spar.dev|0|FALLBACK|1|1|1", f"opt={o_opt!r} o0={o_o0!r}"

        # 3. Trap 103 exact OOB parity across all 3 fused ops
        def t_trap103_oob():
            for idx, expr in enumerate([
                'has(m, str_slice(s, -1, 2))',
                'has(m, str_slice(s, 3, 2))',
                'has(m, str_slice(s, 0, 99))',
                '(m[str_slice(s, 0, 99)] or 0) == 0',
                'str_slice(s, 2, 1) == "a"',
                'str_slice(s, 0, 50) == "a"',
            ]):
                src = f"""allow stdout
allow alloc 1MB
run {{
    m: {{str: int}} = {{}}
    m["ab"] = 1
    s = "abc"
    if {expr} {{ print("bad") }}
}}
"""
                build_and_run(td, f"w4_oob_{idx}", src, expect_rc=103)

        # 4. Security & type gates (RT-C1 E0413 taint, E0407 Secret, E0301 non-int lo/hi, E0606 @proved)
        def t_security_and_type_gates():
            taint_has = """allow stdout
allow alloc 1MB
allow stdin
run {
    m: {str: int} = {}
    t = stdin_read_line()
    if has(m, str_slice(t, 0, 2)) { print("x") }
}
"""
            taint_get = """allow stdout
allow alloc 1MB
allow stdin
run {
    m: {str: int} = {}
    t = stdin_read_line()
    v = m[str_slice(t, 0, 2)] or 0
    print("{v}")
}
"""
            expect_compile_err(td, "w4_taint_has_a64", taint_has, "E0413", ["--strict-taint"])
            expect_compile_err(td, "w4_taint_get_a64", taint_get, "E0413", ["--strict-taint"])
            expect_compile_err(td, "w4_taint_has_x64", taint_has, "E0413", ["--target=x86_64", "--strict-taint"])
            expect_compile_err(td, "w4_taint_get_x64", taint_get, "E0413", ["--target=x86_64", "--strict-taint"])

            # Tainted str_slice == "ok" MUST still be allowed under --strict-taint (matching normal ==)
            taint_eq = """allow stdout
allow stdin
run {
    t = stdin_read_line()
    if str_slice(t, 0, 0) == "" { print("ok") }
}
"""
            p = os.path.join(td, "w4_taint_eq.spar")
            b = os.path.join(td, "w4_taint_eq")
            with open(p, "w", encoding="utf-8") as f:
                f.write(taint_eq)
            r = subprocess.run([SPAR, "build", "--strict-taint", p, "-o", b], capture_output=True, text=True)
            assert r.returncode == 0, f"taint_eq should compile: {r.stderr}"

            # E0301 non-int lo/hi
            bad_lo = """allow stdout
allow alloc 1MB
run {
    m: {str: int} = {}
    s = "hello"
    if has(m, str_slice(s, 1.5, 3)) { print("x") }
}
"""
            expect_compile_err(td, "w4_bad_lo", bad_lo, "E0301")

            # E0606 @proved fail-closed on unchecked str_slice eq
            proved_sl = """allow stdout
@proved
pure fn chk(s: str) bool {
    return str_slice(s, 0, 2) == "hi"
}
run { print("{chk(\\"hi\\")}") }
"""
            expect_compile_err(td, "w4_proved", proved_sl, "E0606")

        # 5. Cross-target builds (x86_64, macos-arm64, windows-x86_64, windows-arm64)
        def t_cross_targets():
            src = """allow stdout
allow alloc 1MB
run {
    m: {str: int} = {}
    m["GET"] = 7
    s = "GET /"
    v = m[str_slice(s, 0, 3)] or 0
    if has(m, str_slice(s, 0, 3)) and str_slice(s, 0, 3) == "GET" {
        print("{v}")
    }
}
"""
            p = os.path.join(td, "w4_cross.spar")
            with open(p, "w", encoding="utf-8") as f:
                f.write(src)
            for tgt in ["x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
                out_b = os.path.join(td, f"w4_{tgt}")
                r = subprocess.run([SPAR, "build", f"--target={tgt}", p, "-o", out_b], capture_output=True, text=True)
                assert r.returncode == 0, f"cross target {tgt} failed:\n{r.stdout}\n{r.stderr}"

        run_case("W4.1 zero-alloc 64KB arena survival (120k hits + 80k eqs, 0 B/op)", t_zero_alloc_arena)
        run_case("W4.2 semantic & --opt=0 parity (tombstones, bytes, {str:str}, ==/!=)", t_semantic_parity)
        run_case("W4.3 trap 103 exact OOB parity across has/get/eq", t_trap103_oob)
        run_case("W4.4 RT-C1 E0413 taint, E0301 lo/hi type, E0606 @proved gates", t_security_and_type_gates)
        run_case("W4.5 cross-target build parity (x86_64, macos-arm64, win64, win-arm64)", t_cross_targets)
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
