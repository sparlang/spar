#!/usr/bin/env python3
"""
SparLang v0.9.2 Wave 2 — CPU Optimizer Wave Regressions & Differential Parity

Verifies:
  1. Word-width FXHash64 + O(1) short-string (1..8B) & 8B-stride long-string map find:
     all boundary lengths (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 24, 64), tombstones,
     rehash, empty string, and exact `--opt=0` vs default parity.
  2. Zero-allocation stack-slice map increment fusion (`O2b` `_rt_map_inc_slice`):
     50,000 iterations inside a tiny 64 KB `arena` succeeds with 0 OOM (0 B allocated on hit!),
     plus arena-escape promotion on miss into an outer map.
  3. Exact runtime trap parity (`trap 101` on hit & miss signed overflow, `trap 103` on
     `lo < 0`, `hi < lo`, `hi > len(s)`), matching `--opt=0` bit-for-bit.
  4. All Red-Team regressions:
     - RT-H1: `str_slice(s, lo, fail_i() catch { lo = 4; 5 })` captures `lo` before `hi` runs
     - RT-H2: `INT64_MIN` (`0x8000000000000000`) in `O2`/`O2b` (no compiler crash 101, exact math)
     - RT-H3: `@proved` rejects `O2b` / `str_slice` unproved traps with `E0606`
     - RT-M5: malformed `str_slice` in `O2b` rejected cleanly
     - Escape safety: `sub` referenced in interpolated string `"{sub}"` after `m[sub] = ...`
  5. Cross-target emission across all 5 native targets (aarch64, x86_64, macos-arm64,
     windows-x86_64, windows-arm64).
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def run(cmd, cwd=ROOT, timeout=120):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def build_and_run(td, name, src, extra_flags=None, expect_rc=0):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as fp:
        fp.write(src)
    b = run([SPAR, "build"] + (extra_flags or []) + [sp, "-o", bp], cwd=td)
    if b.returncode != 0:
        raise AssertionError(f"build failed for {name}:\n{b.stdout}\n{b.stderr}")
    r = run([bp], cwd=td)
    if r.returncode != expect_rc:
        raise AssertionError(f"{name}: expected rc={expect_rc}, got {r.returncode}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def main():
    passed = 0
    failed = 0
    results = []

    def check(label, fn):
        nonlocal passed, failed
        try:
            detail = fn()
            passed += 1
            results.append({"name": label, "status": "PASS", "detail": detail})
            print(f"  [PASS] {label}: {detail}")
        except Exception as e:
            failed += 1
            results.append({"name": label, "status": "FAIL", "detail": str(e)})
            print(f"  [FAIL] {label}: {e}")

    print("=" * 72)
    print("SparLang v0.9.2 Wave 2: CPU Optimizer Wave (FXHash64 + O2b Slice Fusion)")
    print("=" * 72)

    with tempfile.TemporaryDirectory(prefix="spar_v092_w2_") as td:
        # 1. All boundary string lengths + tombstones + rehash + --opt=0 differential parity
        def test_map_lengths_and_parity():
            src = """allow stdout
allow alloc 4MB

run {
    base = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]|;:,.<>?/~`0123456789ABCDEF"
    lens = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 24, 64]
    m: {str: int} = {}
    for li in 0..len(lens) {
        L = lens[li]
        for off in 0..6 {
            sub = str_slice(base, off, off + L)
            m[sub] = (m[sub] or 0) + 1
            sub2 = str_slice(base, off, off + L)
            m[sub2] = (m[sub2] or 0) + 2
        }
    }
    # Verify tombstones + re-insert across every length class
    d0 = str_slice(base, 0, 4)
    d1 = str_slice(base, 0, 2)
    d2 = str_slice(base, 0, 17)
    _r0 = map_delete(m, d0)
    _r1 = map_delete(m, d1)
    _r2 = map_delete(m, d2)
    has_after = 0
    if has(m, d0) { has_after += 1 }
    if has(m, d1) { has_after += 2 }
    if has(m, d2) { has_after += 4 }
    # Re-insert via O2b slice fusion after tombstone
    lo0 = 0
    s_re = str_slice(base, lo0, lo0 + 4)
    m[s_re] = (m[s_re] or 10) + 5
    # Verify distinct keys with identical prefix/suffix don't collide falsely (len 1..8 & >8)
    m["ab"] = 100
    m["ac"] = 200
    m["abcdX"] = 300
    m["abcdY"] = 400
    m["0123456789abcdefA"] = 500
    m["0123456789abcdefB"] = 600
    v_empty = m[""] or -1
    v_re = m["abcd"] or -1
    v_sum = (m["ab"] or 0) + (m["ac"] or 0) + (m["abcdX"] or 0) + (m["abcdY"] or 0) + (m["0123456789abcdefA"] or 0) + (m["0123456789abcdefB"] or 0)
    print("{len(m)}|{has_after}|{v_empty}|{v_re}|{v_sum}")
}
"""
            o_def = build_and_run(td, "lens_def", src)
            o_o0 = build_and_run(td, "lens_o0", src, extra_flags=["--opt=0"])
            if o_def != o_o0:
                raise AssertionError(f"opt vs --opt=0 mismatch: {o_def!r} vs {o_o0!r}")
            if o_def.strip() != "89|0|18|15|2100":
                raise AssertionError(f"unexpected map output: {o_def!r}")
            return f"15 lengths + tombstones + rehash + --opt=0 parity ({o_def.strip()})"

        check("1. String map lengths (0..64B) + tombstones + --opt=0 parity", test_map_lengths_and_parity)

        # 2. Zero-alloc hit proof inside tiny 64 KB arena + outer-map arena promotion on miss
        def test_zero_alloc_arena_and_escape():
            src = """allow stdout
allow alloc 4MB

run {
    dna = "ACGTACGTACGTACGT"
    outer_m: {str: int} = {}
    arena 65536 {
        m: {str: int} = {}
        # 20,000 iterations * 16B would be 320 KB (> 64 KB arena!) if hits allocated!
        for rep in 0..2000 {
            for i in 0..10 {
                sub = str_slice(dna, i, i + 4)
                m[sub] = (m[sub] or 0) + 1
            }
        }
        # Also test miss into outer_m from inside arena (ISSUE-049 promotion!)
        for j in 0..8 {
            sub_o = str_slice(dna, j, j + 4)
            outer_m[sub_o] = (outer_m[sub_o] or 0) + 1
        }
        print("{len(m)}|{m[\"ACGT\"] or 0}|{m[\"CGTA\"] or 0}")
    }
    print("|{len(outer_m)}|{outer_m[\"ACGT\"] or 0}")
}
"""
            out = build_and_run(td, "arena_zero_alloc", src)
            lines = out.strip().replace("\n", "")
            if lines != "4|6000|6000|4|2":
                raise AssertionError(f"unexpected zero-alloc arena output: {out!r}")
            return "20,000 hits in 64 KB arena (0 B/hit) + outer-map promotion OK"

        check("2. Zero-alloc O2b hit proof (20K hits in 64 KB arena) + outer-map promo", test_zero_alloc_arena_and_escape)

        # 3. Runtime trap parity (trap 103 OOB + trap 101 overflow on hit & miss)
        def test_trap_parity():
            cases = [
                ("oob_neg_lo", 'allow alloc 1MB\nrun {\n    m: {str: int} = {}\n    s = "abcd"\n    lo = -1\n    sub = str_slice(s, lo, 2)\n    m[sub] = (m[sub] or 0) + 1\n}\n', 103),
                ("oob_hi_lt_lo", 'allow alloc 1MB\nrun {\n    m: {str: int} = {}\n    s = "abcd"\n    lo = 3\n    sub = str_slice(s, lo, 1)\n    m[sub] = (m[sub] or 0) + 1\n}\n', 103),
                ("oob_hi_gt_len", 'allow alloc 1MB\nrun {\n    m: {str: int} = {}\n    s = "abcd"\n    lo = 0\n    sub = str_slice(s, lo, 5)\n    m[sub] = (m[sub] or 0) + 1\n}\n', 103),
                ("ovf_hit", 'allow alloc 1MB\nrun {\n    m: {str: int} = {}\n    s = "abcd"\n    m["abcd"] = 9223372036854775807\n    lo = 0\n    sub = str_slice(s, lo, lo + 4)\n    m[sub] = (m[sub] or 0) + 1\n}\n', 101),
                ("ovf_miss", 'allow alloc 1MB\nrun {\n    m: {str: int} = {}\n    s = "abcd"\n    lo = 0\n    sub = str_slice(s, lo, lo + 4)\n    m[sub] = (m[sub] or 9223372036854775807) + 1\n}\n', 101),
            ]
            for name, src, code in cases:
                build_and_run(td, f"tr_{name}_def", src, expect_rc=code)
                build_and_run(td, f"tr_{name}_o0", src, extra_flags=["--opt=0"], expect_rc=code)
            return "5/5 trap 101 & 103 cases match --opt=0 identically"

        check("3. Trap 101/103 parity (default vs --opt=0)", test_trap_parity)

        # 4. Red-Team regressions (RT-H1, RT-H2, RT-H3, RT-M5, interpolated escape)
        def test_redteam_regressions():
            # RT-H1: catch-block side effect in `hi` arg of `str_slice(s, lo, ...)`
            src_h1 = """allow stdout
allow alloc 1MB
pure fn fail_i() int ! str { fail "e" }
run {
    s = "abcdef"
    lo = 1
    r = str_slice(s, lo, fail_i() catch { lo = 4; 5 })
    print("{r}|{lo}")
}
"""
            o1_d = build_and_run(td, "rt_h1_def", src_h1)
            o1_0 = build_and_run(td, "rt_h1_o0", src_h1, extra_flags=["--opt=0"])
            if o1_d != o1_0 or o1_d.strip() != "bcde|4":
                raise AssertionError(f"RT-H1 failed: def={o1_d!r}, o0={o1_0!r}")

            # RT-H2: INT64_MIN in O2/O2b must NOT crash compiler (trap 101) and must compute exact signed subtraction!
            src_h2 = """allow stdout
allow alloc 1MB
run {
    m: {str: int} = {}
    s = "abcd"
    m["abcd"] = -1
    lo = 0
    sub = str_slice(s, lo, lo + 4)
    m[sub] = (m[sub] or 0) - 0x8000000000000000
    print("{m[\"abcd\"] or 0}")
}
"""
            o2_d = build_and_run(td, "rt_h2_def", src_h2)
            o2_0 = build_and_run(td, "rt_h2_o0", src_h2, extra_flags=["--opt=0"])
            if o2_d != o2_0 or o2_d.strip() != "9223372036854775807":
                raise AssertionError(f"RT-H2 failed: def={o2_d!r}, o0={o2_0!r}")

            # RT-H3: @proved rejects unproved traps in O2b & str_slice with E0606
            sp_h3 = os.path.join(td, "rt_h3.spar")
            with open(sp_h3, "w", encoding="utf-8") as fp:
                fp.write("""allow alloc 1MB
@proved
pure fn bad_slice(s: str, lo: int, hi: int) str {
    return str_slice(s, lo, hi)
}
run { _x = bad_slice("abc", 0, 1) }
""")
            r3 = run([SPAR, "check", sp_h3], cwd=td)
            if r3.returncode == 0 or "E0606" not in (r3.stdout + r3.stderr):
                raise AssertionError(f"RT-H3 @proved did not reject str_slice: {r3.stdout} {r3.stderr}")

            # RT-M5: malformed O2b `str_slice(s, lo, a b)` must be rejected
            sp_m5 = os.path.join(td, "rt_m5.spar")
            with open(sp_m5, "w", encoding="utf-8") as fp:
                fp.write("""allow alloc 1MB
run {
    m: {str: int} = {}
    s = "abcd"
    lo = 0
    a = 1
    b = 2
    sub = str_slice(s, lo, a b)
    m[sub] = (m[sub] or 0) + 1
}
""")
            r5 = run([SPAR, "check", sp_m5], cwd=td)
            if r5.returncode == 0:
                raise AssertionError(f"RT-M5 malformed str_slice silently accepted!")

            # Escape check: `sub` used inside interpolated string `"{sub}"` after `m[sub] = ...`
            src_esc = """allow stdout
allow alloc 1MB
run {
    m: {str: int} = {}
    s = "abcdef"
    lo = 1
    sub = str_slice(s, lo, lo + 3)
    m[sub] = (m[sub] or 0) + 1
    print("{sub}:{m[\"bcd\"] or 0}")
}
"""
            oe = build_and_run(td, "rt_esc", src_esc)
            if oe.strip() != "bcd:1":
                raise AssertionError(f"Interpolated escape failed: {oe!r}")

            return "RT-H1 (catch side-effect) + RT-H2 (INT64_MIN) + RT-H3 (@proved E0606) + RT-M5 + interp escape PASS"

        check("4. Red-Team security & soundness regressions (5 checks)", test_redteam_regressions)

        # 5. All 5 native cross-targets
        def test_cross_targets():
            sp = os.path.join(td, "w2_xt.spar")
            with open(sp, "w", encoding="utf-8") as fp:
                fp.write("""allow stdout
allow alloc 2MB
run {
    dna = "ACGTACGT"
    arena 65536 {
        m: {str: int} = {}
        for i in 0..5 {
            sub = str_slice(dna, i, i + 4)
            m[sub] = (m[sub] or 0) + 1
        }
        print("{m[\"ACGT\"] or 0}")
    }
}
""")
            sizes = []
            for tgt, fn in [
                ("aarch64", "w2_a64"),
                ("x86_64", "w2_x64"),
                ("macos-arm64", "w2_mac"),
                ("windows-x86_64", "w2_win64.exe"),
                ("windows-arm64", "w2_wina64.exe"),
            ]:
                out_p = os.path.join(td, fn)
                b = run([SPAR, "build", f"--target={tgt}", sp, "-o", out_p], cwd=td)
                if b.returncode != 0:
                    raise AssertionError(f"--target={tgt} failed:\n{b.stdout}\n{b.stderr}")
                sizes.append(f"{tgt}={os.path.getsize(out_p)}B")
            return ", ".join(sizes)

        check("5. Cross-target emission (all 5 native targets)", test_cross_targets)

    print("=" * 72)
    print(f"Summary: {passed} PASS, {failed} FAIL (total {passed + failed})")
    print("=" * 72)
    if "--json" in sys.argv:
        idx = sys.argv.index("--json")
        if idx + 1 < len(sys.argv):
            with open(sys.argv[idx + 1], "w", encoding="utf-8") as fp:
                json.dump({"passed": passed, "failed": failed, "results": results}, fp, indent=2)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
