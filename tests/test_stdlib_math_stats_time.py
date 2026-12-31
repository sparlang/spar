#!/usr/bin/env python3
"""Comprehensive accuracy, edge-case & cross-target test suite for:
  - std/math.spar  (100% pure, 0 allow)
  - std/time.spar  (100% pure, 0 allow)
  - std/stats.spar (allow alloc only, zero I/O)

Supports SPAR_BIN env var (defaults to ./bin/spar) and optional CLI filter:
  python3 tests/test_stdlib_math_stats_time.py [--only=math,time,stats,xcompile]
"""

import datetime
import json
import math
import os
import statistics
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

_passed = 0
_failed = 0
_cases = []


def run_test(pkg, name, fn):
    global _passed, _failed
    t0 = time.monotonic()
    try:
        detail = fn() or "ok"
        ms = int((time.monotonic() - t0) * 1000)
        _passed += 1
        _cases.append({"package": pkg, "name": name, "status": "PASS", "ms": ms, "detail": str(detail)})
        print(f"  [PASS] ({pkg}) {name} ({ms}ms)")
    except AssertionError as e:
        ms = int((time.monotonic() - t0) * 1000)
        _failed += 1
        _cases.append({"package": pkg, "name": name, "status": "FAIL", "ms": ms, "detail": str(e)})
        print(f"  [FAIL] ({pkg}) {name} ({ms}ms): {e}")
    except Exception as e:
        ms = int((time.monotonic() - t0) * 1000)
        _failed += 1
        _cases.append({"package": pkg, "name": name, "status": "FAIL", "ms": ms, "detail": f"{type(e).__name__}: {e}"})
        print(f"  [FAIL] ({pkg}) {name} ({ms}ms): {type(e).__name__}: {e}")


def run_cmd(args, cwd=ROOT):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True)


def build_and_run_spar(src, extra_build_args=None):
    with tempfile.TemporaryDirectory() as d:
        sp = os.path.join(d, "prog.spar")
        bp = os.path.join(d, "prog")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(src)
        cmd = [SPAR_BIN, "build", sp, "-o", bp]
        if extra_build_args:
            cmd.extend(extra_build_args)
        r_build = run_cmd(cmd)
        assert r_build.returncode == 0, f"build failed:\nSTDOUT: {r_build.stdout}\nSTDERR: {r_build.stderr}"
        r_run = subprocess.run([bp], cwd=d, capture_output=True, text=True, timeout=30)
        assert r_run.returncode == 0, f"run failed (rc={r_run.returncode}):\nSTDOUT: {r_run.stdout}\nSTDERR: {r_run.stderr}"
        return r_run.stdout


def build_and_read_f64_stream(src):
    """Compiles a Spar program that writes IEEE-754 f64 values into `out.bin` and returns list[float]."""
    with tempfile.TemporaryDirectory() as d:
        sp = os.path.join(d, "prog.spar")
        bp = os.path.join(d, "prog")
        out_bin = os.path.join(d, "out.bin")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(src.replace("__OUT_BIN__", out_bin))
        r_build = run_cmd([SPAR_BIN, "build", sp, "-o", bp])
        assert r_build.returncode == 0, f"build failed:\nSTDOUT: {r_build.stdout}\nSTDERR: {r_build.stderr}"
        r_run = subprocess.run([bp], cwd=d, capture_output=True, text=True, timeout=30)
        assert r_run.returncode == 0, f"run failed (rc={r_run.returncode}):\nSTDOUT: {r_run.stdout}\nSTDERR: {r_run.stderr}"
        raw = open(out_bin, "rb").read()
        assert len(raw) % 8 == 0, f"expected multiple of 8 bytes, got {len(raw)}"
        vals = list(struct.unpack(f"<{len(raw) // 8}d", raw))
        return vals, r_run.stdout


def assert_close_f64(label, actual, expected, rel_tol=1e-12, abs_tol=1e-12):
    if math.isnan(expected):
        assert math.isnan(actual), f"{label}: expected NaN, got {actual!r}"
        return
    if math.isinf(expected):
        assert math.isinf(actual) and (math.copysign(1.0, actual) == math.copysign(1.0, expected)), \
            f"{label}: expected {expected!r}, got {actual!r}"
        return
    assert math.isfinite(actual), f"{label}: expected finite {expected!r}, got {actual!r}"
    diff = abs(actual - expected)
    limit = max(abs_tol, rel_tol * abs(expected))
    assert diff <= limit, f"{label}: actual={actual!r} expected={expected!r} diff={diff:.3e} > tol={limit:.3e}"


def spar_float_expr(v):
    """Encode any Python float into a lossless SparLang expression (no sci notation, <=15 digits)."""
    if math.isnan(v):
        return "math_nan()"
    if math.isinf(v):
        return "math_inf()" if v > 0 else "(0.0 - math_inf())"
    if v == 0.0:
        return "(-1.0 * 0.0)" if math.copysign(1.0, v) < 0 else "0.0"
    # Decompose v = m * 2^e where m * 2^53 is an EXACT 53-bit integer in [2^52, 2^53)
    m, e = math.frexp(v)
    mant = int(m * (1 << 53))
    shift = e - 53
    base = f"({mant} as float)"
    if shift == 0:
        return base
    # Scale by powers of 2 via math_pow(2.0, shift) — wait: for testing math_pow itself, use ldexp-free scaling!
    # We can scale by exact powers of 2 in chunks of 30 bits (2^30 = 1073741824.0)
    expr = base
    s = shift
    while s >= 30:
        expr = f"({expr} * 1073741824.0)"
        s -= 30
    if s > 0:
        expr = f"({expr} * {float(1 << s):.1f})"
    while s <= -30:
        expr = f"({expr} / 1073741824.0)"
        s += 30
    if s < 0:
        expr = f"({expr} / {float(1 << (-s)):.1f})"
    return expr


# =============================================================================
# 1. Static Checks: fmt --check, check --strict, inspect --json
# =============================================================================

def verify_static_module(rel_path, expected_allowed, expected_prefix, min_exported):
    full = os.path.join(ROOT, rel_path)
    r_fmt = run_cmd([SPAR_BIN, "fmt", "--check", full])
    assert r_fmt.returncode == 0, f"fmt --check failed on {rel_path}: {r_fmt.stdout} {r_fmt.stderr}"

    r_chk = run_cmd([SPAR_BIN, "check", "--strict", full])
    assert r_chk.returncode == 0, f"check --strict failed on {rel_path}:\n{r_chk.stdout}\n{r_chk.stderr}"
    assert "warning[" not in r_chk.stdout and "warning[" not in r_chk.stderr, \
        f"unexpected warning in {rel_path}: {r_chk.stdout} {r_chk.stderr}"

    r_ins = run_cmd([SPAR_BIN, "inspect", "--json", full])
    assert r_ins.returncode == 0, f"inspect --json failed on {rel_path}: {r_ins.stderr}"
    info = json.loads(r_ins.stdout)
    assert info["allowed"] == expected_allowed, \
        f"{rel_path}: expected allowed={expected_allowed!r}, got {info['allowed']!r}"
    if expected_allowed == "pure":
        assert info.get("alloc_budget", 0) == 0, f"{rel_path}: non-zero alloc_budget"
        for fn in info["functions"]:
            assert fn["pure"] is True, f"{rel_path}: function {fn['name']} is not pure"
            assert fn["effects"] == "pure", f"{rel_path}: function {fn['name']} has effects={fn['effects']}"
    exported = [f["name"] for f in info["functions"] if f["name"].startswith(expected_prefix)]
    assert len(exported) >= min_exported, \
        f"{rel_path}: expected >= {min_exported} {expected_prefix}* functions, got {len(exported)}"
    return f"fmt+strict+inspect OK ({len(exported)} exported, allowed={info['allowed']})"


# =============================================================================
# 2. std/math Tests
# =============================================================================

def test_math_constants_and_classification():
    src = """allow stdout
allow alloc
allow fs.write

use std/math

run {
    b = bytes_new(128)
    bytes_push_f64(b, math_pi())
    bytes_push_f64(b, math_tau())
    bytes_push_f64(b, math_e())
    bytes_push_f64(b, math_ln2())
    bytes_push_f64(b, math_ln10())
    bytes_push_f64(b, math_sqrt2())
    bytes_push_f64(b, math_inf())
    bytes_push_f64(b, 0.0 - math_inf())
    bytes_push_f64(b, math_nan())
    fs_write_file("__OUT_BIN__", b)

    nan_v = math_nan()
    pinf = math_inf()
    ninf = 0.0 - math_inf()
    nz = -1.0 * 0.0
    print(math_is_nan(nan_v))
    print(math_is_nan(0.0))
    print(math_is_nan(pinf))
    print(math_is_inf(pinf))
    print(math_is_inf(ninf))
    print(math_is_inf(nan_v))
    print(math_is_inf(1.0))
    print(math_is_finite(0.0))
    print(math_is_finite(nz))
    print(math_is_finite(1000000000.0))
    print(math_is_finite(pinf))
    print(math_is_finite(ninf))
    print(math_is_finite(nan_v))
}
"""
    vals, out = build_and_read_f64_stream(src)
    assert_close_f64("pi", vals[0], math.pi, 1e-15, 1e-15)
    assert_close_f64("tau", vals[1], math.tau, 1e-15, 1e-15)
    assert_close_f64("e", vals[2], math.e, 1e-15, 1e-15)
    assert_close_f64("ln2", vals[3], math.log(2.0), 1e-15, 1e-15)
    assert_close_f64("ln10", vals[4], math.log(10.0), 1e-15, 1e-15)
    assert_close_f64("sqrt2", vals[5], math.sqrt(2.0), 1e-15, 1e-15)
    assert math.isinf(vals[6]) and vals[6] > 0
    assert math.isinf(vals[7]) and vals[7] < 0
    assert math.isnan(vals[8])

    expected_bools = [
        "true", "false", "false",
        "true", "true", "false", "false",
        "true", "true", "true", "false", "false", "false",
    ]
    got = out.strip().splitlines()
    assert got == expected_bools, f"classification mismatch: {got} != {expected_bools}"
    return "9 constants exact + 13 classification checks"


def test_math_basic_and_rounding():
    # Test abs, min, max, clamp, sign, floor, ceil, round, trunc, fmod, deg_to_rad, rad_to_deg
    round_inputs = [
        0.0, -0.0, 0.49999999999999994, 0.5, 1.5, 2.3, 2.7,
        -0.49999999999999994, -0.5, -1.5, -2.3, -2.7,
        4503599627370495.5, 4503599627370496.0, -4503599627370496.0, 1e20, -1e20,
        float("inf"), float("-inf"), float("nan"),
    ]
    fmod_pairs = [
        (5.5, 2.0), (-5.5, 2.0), (5.5, -2.0), (-5.5, -2.0),
        (6.0, 3.0), (-6.0, 3.0), (0.0, 2.5), (-0.0, 2.5),
        (1e100, 3.0), (-1e100, 3.0), (1e200, 1e-100),
        (1.0, float("inf")), (1.0, float("-inf")),
        (1.0, 0.0), (float("inf"), 1.0), (float("nan"), 1.0), (1.0, float("nan")),
    ]
    lines = [
        "allow stdout",
        "allow alloc",
        "allow fs.write",
        "use std/math",
        "run {",
        "    b = bytes_new(2048)",
    ]
    expected = []

    def add_case(label, expr, exp_val):
        lines.append(f"    bytes_push_f64(b, {expr})")
        expected.append((label, exp_val))

    for x in round_inputs:
        sx = spar_float_expr(x)
        add_case(f"abs({x})", f"math_abs({sx})", abs(x))
        add_case(f"trunc({x})", f"math_trunc({sx})", math.trunc(x) if math.isfinite(x) else x)
        add_case(f"floor({x})", f"math_floor({sx})", math.floor(x) if math.isfinite(x) else x)
        add_case(f"ceil({x})", f"math_ceil({sx})", math.ceil(x) if math.isfinite(x) else x)
        if not math.isfinite(x) or x == 0.0:
            exp_r = x
        elif x > 0:
            exp_r = math.floor(x) + (1.0 if (x - math.floor(x)) >= 0.5 else 0.0)
        else:
            exp_r = math.ceil(x) - (1.0 if (math.ceil(x) - x) >= 0.5 else 0.0)
        add_case(f"round({x})", f"math_round({sx})", exp_r)
        exp_s = x if (math.isnan(x) or x == 0.0) else (1.0 if x > 0 else -1.0)
        add_case(f"sign({x})", f"math_sign({sx})", exp_s)

    # min/max/clamp
    add_case("min(2,5)", "math_min(2.0, 5.0)", 2.0)
    add_case("min(-3,1)", "math_min(-3.0, 1.0)", -3.0)
    add_case("min(nan,1)", "math_min(math_nan(), 1.0)", float("nan"))
    add_case("max(2,5)", "math_max(2.0, 5.0)", 5.0)
    add_case("max(1,nan)", "math_max(1.0, math_nan())", float("nan"))
    add_case("clamp(5,0,10)", "math_clamp(5.0, 0.0, 10.0)", 5.0)
    add_case("clamp(-5,0,10)", "math_clamp(-5.0, 0.0, 10.0)", 0.0)
    add_case("clamp(15,0,10)", "math_clamp(15.0, 0.0, 10.0)", 10.0)
    add_case("clamp(5,10,0)", "math_clamp(5.0, 10.0, 0.0)", float("nan"))
    add_case("clamp(nan,0,1)", "math_clamp(math_nan(), 0.0, 1.0)", float("nan"))
    add_case("deg_to_rad(180)", "math_deg_to_rad(180.0)", math.pi)
    add_case("deg_to_rad(-90)", "math_deg_to_rad(-90.0)", -math.pi / 2.0)
    add_case("rad_to_deg(pi)", "math_rad_to_deg(math_pi())", 180.0)

    for a, b in fmod_pairs:
        sa, sb = spar_float_expr(a), spar_float_expr(b)
        if not math.isfinite(a) or math.isnan(b) or b == 0.0:
            exp_m = float("nan")
        else:
            exp_m = math.fmod(a, b)
        add_case(f"fmod({a},{b})", f"math_fmod({sa}, {sb})", exp_m)

    lines.append('    fs_write_file("__OUT_BIN__", b)')
    lines.append("}")
    vals, _ = build_and_read_f64_stream("\n".join(lines))
    assert len(vals) == len(expected)
    for (label, exp_v), got_v in zip(expected, vals):
        assert_close_f64(label, got_v, exp_v, rel_tol=1e-13, abs_tol=1e-13)
        if label in ("sign(-0.0)", "sign(0.0)"):
            assert math.copysign(1.0, got_v) == math.copysign(1.0, exp_v), \
                f"{label}: sign bit mismatch got={got_v!r} exp={exp_v!r}"
    return f"{len(expected)} basic/rounding/fmod checks passed"


def test_math_roots_exp_log_pow():
    lines = [
        "allow stdout",
        "allow alloc",
        "allow fs.write",
        "use std/math",
        "run {",
        "    b = bytes_new(4096)",
    ]
    expected = []

    def add_case(label, expr, exp_val, tol=1e-12):
        lines.append(f"    bytes_push_f64(b, {expr})")
        expected.append((label, exp_val, tol))

    # sqrt (including smallest subnormal 5e-324 and DBL_MAX)
    for x in [0.0, -0.0, 5e-324, 0.25, 1.0, 2.0, 3.0, 9.0, 12345.6789, 1e-300, 1e300, sys.float_info.max, float("inf"), -1.0, float("nan")]:
        exp_v = math.sqrt(x) if (not math.isnan(x) and x >= 0.0) else float("nan")
        add_case(f"sqrt({x})", f"math_sqrt({spar_float_expr(x)})", exp_v, 1e-14)

    # hypot (overflow/underflow safe!)
    hypot_cases = [
        (3.0, 4.0), (0.0, 0.0), (-5.0, 12.0), (1e200, 1e200), (1e-200, 1e-200),
        (float("inf"), float("nan")), (float("-inf"), 1.0), (float("nan"), 1.0),
    ]
    for a, b in hypot_cases:
        add_case(f"hypot({a},{b})", f"math_hypot({spar_float_expr(a)}, {spar_float_expr(b)})", math.hypot(a, b), 1e-14)

    # exp
    for x in [-800.0, -746.0, -700.0, -100.0, -10.0, -1.0, -0.5, 0.0, 0.5, 1.0, 10.0, 100.0, 709.0, 709.78, 710.0, float("inf"), float("-inf"), float("nan")]:
        if math.isnan(x):
            exp_v = float("nan")
        elif x > 709.782712893384:
            exp_v = float("inf")
        elif x < -745.1332191019412:
            exp_v = 0.0
        else:
            exp_v = math.exp(x)
        add_case(f"exp({x})", f"math_exp({spar_float_expr(x)})", exp_v, 1e-12)

    # expm1
    for x in [-100.0, -5.0, -0.2, -1e-6, -1e-12, -1e-15, 0.0, 1e-15, 1e-12, 1e-6, 0.2, 1.0, 50.0, 710.0, float("-inf"), float("inf"), float("nan")]:
        if math.isnan(x):
            exp_v = float("nan")
        elif x > 709.782712893384:
            exp_v = float("inf")
        else:
            exp_v = math.expm1(x)
        add_case(f"expm1({x})", f"math_expm1({spar_float_expr(x)})", exp_v, 1e-12)

    # ln, log10, log2 (including subnormal 5e-324 and DBL_MAX)
    for x in [5e-324, 1e-300, 1e-100, 0.001, 0.5, 0.999999, 1.0, 1.000001, 2.0, math.e, 10.0, 1000.0, 1e100, 1e300, sys.float_info.max, 0.0, -1.0, float("inf"), float("nan")]:
        sx = spar_float_expr(x)
        if math.isnan(x) or x < 0.0:
            e_ln = e_l10 = e_l2 = float("nan")
        elif x == 0.0:
            e_ln = e_l10 = e_l2 = float("-inf")
        elif math.isinf(x):
            e_ln = e_l10 = e_l2 = float("inf")
        else:
            e_ln, e_l10, e_l2 = math.log(x), math.log10(x), math.log2(x)
        add_case(f"ln({x})", f"math_ln({sx})", e_ln, 1e-12)
        add_case(f"log10({x})", f"math_log10({sx})", e_l10, 1e-12)
        add_case(f"log2({x})", f"math_log2({sx})", e_l2, 1e-12)

    # pow
    pow_cases = [
        (2.0, 0.0), (0.0, 0.0), (float("nan"), 0.0), (1.0, float("nan")), (1.0, float("inf")),
        (2.0, 10.0), (2.0, -10.0), (10.0, -3.0),
        (-2.0, 3.0), (-2.0, 2.0), (-2.0, -3.0), (-2.0, -2.0), (-2.0, 0.5), (-2.0, 1.5),
        (2.5, 3.7), (0.5, -4.5), (9.0, 0.5), (27.0, 1.0 / 3.0),
        (0.0, 2.0), (0.0, -2.0), (-0.0, 3.0), (-0.0, -3.0),
        (float("inf"), 2.0), (float("inf"), -2.0),
        (float("-inf"), 3.0), (float("-inf"), 2.0), (float("-inf"), -3.0), (float("-inf"), -2.0),
        (2.0, float("inf")), (2.0, float("-inf")), (0.5, float("inf")), (0.5, float("-inf")),
        (-1.0, float("inf")), (-1.0, float("-inf")),
        (-1.0, 4503599627370497.0), (-1.0, 4503599627370496.0),
        # F12 regression: subnormal negative integer exponents where base^|n| overflows to +Inf
        (1e10, -31.0), (-1e10, -31.0), (-1e10, -32.0),
    ]
    for a, b in pow_cases:
        if a < 0 and math.isfinite(a) and math.isfinite(b) and math.trunc(b) != b:
            exp_v = float("nan")
        elif a == 0.0 and b < 0:
            is_odd = math.isfinite(b) and math.trunc(b) == b and (abs(b) % 2 == 1)
            exp_v = float("-inf") if (is_odd and math.copysign(1.0, a) < 0) else float("inf")
        else:
            exp_v = math.pow(a, b)
        tol_p = 1e-10 if (abs(exp_v) > 0.0 and abs(exp_v) < 1e-300) else 1e-12
        add_case(f"pow({a},{b})", f"math_pow({spar_float_expr(a)}, {spar_float_expr(b)})", exp_v, tol_p)

    lines.append('    fs_write_file("__OUT_BIN__", b)')
    lines.append("}")
    vals, _ = build_and_read_f64_stream("\n".join(lines))
    assert len(vals) == len(expected)
    for (label, exp_v, tol), got_v in zip(expected, vals):
        abs_t = 0.0 if (math.isfinite(exp_v) and abs(exp_v) > 0.0 and abs(exp_v) < 1e-300) else tol
        assert_close_f64(label, got_v, exp_v, rel_tol=tol, abs_tol=abs_t)
    return f"{len(expected)} root/exp/log/pow checks passed (<1e-12)"


def test_math_trig_hyperbolic_activations():
    lines = [
        "allow stdout",
        "allow alloc",
        "allow fs.write",
        "use std/math",
        "run {",
        "    b = bytes_new(8192)",
    ]
    expected = []

    def add_case(label, expr, exp_val, tol=1e-12):
        lines.append(f"    bytes_push_f64(b, {expr})")
        expected.append((label, exp_val, tol))

    # sin, cos, tan
    trig_xs = [
        0.0, -0.0, 0.1, -0.1, math.pi / 6.0, math.pi / 4.0, math.pi / 3.0,
        math.pi / 2.0, math.pi, -math.pi, 1.5 * math.pi, 2.0 * math.pi,
        10.0, -10.0, 100.0, -1000.0, 1000000.0, -10000000.0,
        # F11 regression: 3-part Cody-Waite direct reduction up to 2.5e8
        50000001.0, -50000001.0, 200000000.0, -200000000.0, 249999999.5,
        float("inf"), float("-inf"), float("nan"),
    ]
    for x in trig_xs:
        sx = spar_float_expr(x)
        if not math.isfinite(x):
            add_case(f"sin({x})", f"math_sin({sx})", float("nan"))
            add_case(f"cos({x})", f"math_cos({sx})", float("nan"))
            add_case(f"tan({x})", f"math_tan({sx})", float("nan"))
        else:
            add_case(f"sin({x})", f"math_sin({sx})", math.sin(x), 1e-12)
            add_case(f"cos({x})", f"math_cos({sx})", math.cos(x), 1e-12)
            if abs(math.cos(x)) > 1e-6:
                add_case(f"tan({x})", f"math_tan({sx})", math.tan(x), 1e-11)

    # atan
    for x in [-1e6, -10.0, -1.5, -1.0, -0.5, -0.1, 0.0, 0.1, 0.26, 0.27, 0.5, 1.0, 1.5, 10.0, 1e6, float("inf"), float("-inf"), float("nan")]:
        add_case(f"atan({x})", f"math_atan({spar_float_expr(x)})", math.atan(x), 1e-13)

    # atan2
    atan2_pairs = [
        (0.0, 1.0), (1.0, 1.0), (1.0, 0.0), (1.0, -1.0), (0.0, -1.0),
        (-1.0, -1.0), (-1.0, 0.0), (-1.0, 1.0), (3.0, -4.0), (-3.0, 4.0),
        (0.0, 0.0), (-0.0, 0.0), (0.0, -0.0), (-0.0, -0.0),
        (float("inf"), float("inf")), (float("inf"), float("-inf")),
        (float("-inf"), float("inf")), (float("-inf"), float("-inf")),
        (float("inf"), 1.0), (1.0, float("inf")), (1.0, float("-inf")),
        (float("nan"), 1.0), (1.0, float("nan")),
    ]
    for y, x in atan2_pairs:
        add_case(f"atan2({y},{x})", f"math_atan2({spar_float_expr(y)}, {spar_float_expr(x)})", math.atan2(y, x), 1e-13)

    # asin & acos
    for x in [-1.5, -1.0, -0.999999, -0.5, -0.1, 0.0, 0.1, 0.5, 0.999999, 1.0, 1.5, float("nan")]:
        sx = spar_float_expr(x)
        e_as = math.asin(x) if (not math.isnan(x) and abs(x) <= 1.0) else float("nan")
        e_ac = math.acos(x) if (not math.isnan(x) and abs(x) <= 1.0) else float("nan")
        add_case(f"asin({x})", f"math_asin({sx})", e_as, 1e-12)
        add_case(f"acos({x})", f"math_acos({sx})", e_ac, 1e-12)

    # sinh, cosh, tanh
    for x in [-720.0, -710.0, -25.0, -5.0, -1.0, -0.1, -1e-10, 0.0, 1e-10, 0.1, 1.0, 5.0, 25.0, 710.0, 720.0, float("inf"), float("-inf"), float("nan")]:
        sx = spar_float_expr(x)
        if math.isnan(x):
            es = ec = et = float("nan")
        else:
            es = (float("inf") if x > 0 else float("-inf")) if abs(x) > 710.4758600739439 else math.sinh(x)
            ec = float("inf") if abs(x) > 710.4758600739439 else math.cosh(x)
            et = math.tanh(x)
        add_case(f"sinh({x})", f"math_sinh({sx})", es, 1e-12)
        add_case(f"cosh({x})", f"math_cosh({sx})", ec, 1e-12)
        add_case(f"tanh({x})", f"math_tanh({sx})", et, 1e-12)

    # sigmoid
    for x in [-1000.0, -50.0, -5.0, -1.0, 0.0, 1.0, 5.0, 50.0, 1000.0, float("inf"), float("-inf"), float("nan")]:
        sx = spar_float_expr(x)
        if math.isnan(x):
            esig = float("nan")
        elif x >= 0:
            esig = 1.0 / (1.0 + math.exp(-x)) if x < 700 else 1.0
        else:
            ex = math.exp(x) if x > -700 else 0.0
            esig = ex / (1.0 + ex)
        add_case(f"sigmoid({x})", f"math_sigmoid({sx})", esig, 1e-13)

    # erf
    for x in [-6.5, -5.0, -3.5, -2.21, -2.19, -1.0, -0.5, -0.01, 0.0, 0.01, 0.5, 1.0, 2.19, 2.21, 3.5, 5.0, 6.5, float("inf"), float("-inf"), float("nan")]:
        add_case(f"erf({x})", f"math_erf({spar_float_expr(x)})", math.erf(x), 1e-12)

    # Verify huge trig angle 1e300 does not hang or overflow int64
    lines.append(f"    bytes_push_f64(b, math_sin({spar_float_expr(1e300)}))")
    lines.append(f"    bytes_push_f64(b, math_cos({spar_float_expr(1e300)}))")
    lines.append('    fs_write_file("__OUT_BIN__", b)')
    lines.append("}")
    vals, _ = build_and_read_f64_stream("\n".join(lines))
    assert len(vals) == len(expected) + 2
    for (label, exp_v, tol), got_v in zip(expected, vals[:-2]):
        assert_close_f64(label, got_v, exp_v, rel_tol=tol, abs_tol=tol)
    assert math.isfinite(vals[-2]) and abs(vals[-2]) <= 1.0, f"sin(1e300) invalid: {vals[-2]}"
    assert math.isfinite(vals[-1]) and abs(vals[-1]) <= 1.0, f"cos(1e300) invalid: {vals[-1]}"
    return f"{len(expected) + 2} trig/hyperbolic/sigmoid/erf checks passed (<1e-12)"


# =============================================================================
# 3. std/time Tests
# =============================================================================

def test_time_calendar_unix_and_weekday():
    unix_samples = [
        -62135596800,  # 0001-01-01T00:00:00Z
        -2208988800,   # 1900-01-01T00:00:00Z
        -2203977600,   # 1900-02-28T00:00:00Z (non-leap!)
        -2203891200,   # 1900-03-01T00:00:00Z
        -1483228800,   # 1923-01-01T00:00:00Z
        -86401,        # 1969-12-30T23:59:59Z
        -86400,        # 1969-12-31T00:00:00Z
        -1,            # 1969-12-31T23:59:59Z
        0,             # 1970-01-01T00:00:00Z
        1,             # 1970-01-01T00:00:01Z
        951782400,     # 2000-02-29T00:00:00Z (leap!)
        1709164800,    # 2024-02-29T00:00:00Z (leap!)
        1709251199,    # 2024-02-29T23:59:59Z
        2147483647,    # Y2038 max signed 32-bit
        2147483648,    # Y2038 + 1s
        4102444800,    # 2100-01-01T00:00:00Z (non-leap century!)
        4107456000,    # 2100-02-28T00:00:00Z
        4107542400,    # 2100-03-01T00:00:00Z
        32503680000,   # 3000-01-01T00:00:00Z
        253402300799,  # 9999-12-31T23:59:59Z
    ]
    lines = [
        "allow stdout",
        "use std/time",
        "run {",
    ]
    # Leap year checks
    leap_years = [1600, 1900, 1999, 2000, 2023, 2024, 2100, 2400, 0, -4, -100, -400]
    for y in leap_years:
        lines.append(f'    if time_is_leap_year({y}) {{ print("LEAP:{y}:1") }} else {{ print("LEAP:{y}:0") }}')
    for y, m in [(2024, 2), (2023, 2), (1900, 2), (2000, 2), (2024, 4), (2024, 12), (2024, 0), (2024, 13)]:
        lines.append(f'    print("DIM:{y}:{m}:" + int_to_str(time_days_in_month({y}, {m})))')

    for u in unix_samples:
        lines.append(f"""    dt = time_from_unix({u})
    rt = time_to_unix(dt) or -999999
    wd = time_weekday({u})
    doy = time_day_of_year(dt.year, dt.month, dt.day) or -1
    s = time_format_rfc3339(dt) or "ERR"
    print("UNIX:{u}:" + int_to_str(dt.year) + "-" + int_to_str(dt.month) + "-" + int_to_str(dt.day) + " " + int_to_str(dt.hour) + ":" + int_to_str(dt.minute) + ":" + int_to_str(dt.second) + "|" + int_to_str(rt) + "|" + int_to_str(wd) + "|" + int_to_str(doy) + "|" + s)""")

    lines.append("}")
    out = build_and_run_spar("\n".join(lines))
    out_lines = out.strip().splitlines()
    idx = 0

    for y in leap_years:
        exp = "1" if ((y % 4 == 0) and ((y % 100 != 0) or (y % 400 == 0))) else "0"
        assert out_lines[idx] == f"LEAP:{y}:{exp}", f"leap mismatch: {out_lines[idx]}"
        idx += 1

    dim_expected = [(2024, 2, 29), (2023, 2, 28), (1900, 2, 28), (2000, 2, 29), (2024, 4, 30), (2024, 12, 31), (2024, 0, 0), (2024, 13, 0)]
    for y, m, d in dim_expected:
        assert out_lines[idx] == f"DIM:{y}:{m}:{d}", f"dim mismatch: {out_lines[idx]}"
        idx += 1

    for u in unix_samples:
        pdt = datetime.datetime.fromtimestamp(u, tz=datetime.timezone.utc)
        exp_wd = (pdt.weekday() + 1) % 7  # 0=Sunday..6=Saturday
        exp_doy = pdt.timetuple().tm_yday
        exp_rfc = f"{pdt.year:04d}-{pdt.month:02d}-{pdt.day:02d}T{pdt.hour:02d}:{pdt.minute:02d}:{pdt.second:02d}Z"
        exp_line = f"UNIX:{u}:{pdt.year}-{pdt.month}-{pdt.day} {pdt.hour}:{pdt.minute}:{pdt.second}|{u}|{exp_wd}|{exp_doy}|{exp_rfc}"
        assert out_lines[idx] == exp_line, f"unix mismatch:\n  got: {out_lines[idx]}\n  exp: {exp_line}"
        idx += 1
    return f"{len(leap_years)} leap + {len(dim_expected)} dim + {len(unix_samples)} unix/weekday/doy/rfc3339 round-trips"


def test_time_rfc3339_offsets_arith_duration():
    valid_cases = [
        ("1970-01-01T00:00:00Z", 0, 0, "1970-01-01T00:00:00Z"),
        ("1969-12-31T23:59:59z", -1, 0, "1969-12-31T23:59:59Z"),
        ("2024-02-29T12:34:56+05:30", int(datetime.datetime(2024, 2, 29, 12, 34, 56, tzinfo=datetime.timezone(datetime.timedelta(hours=5, minutes=30))).timestamp()), 19800, "2024-02-29T12:34:56+05:30"),
        ("2024-07-04t08:15:30-08:00", int(datetime.datetime(2024, 7, 4, 8, 15, 30, tzinfo=datetime.timezone(datetime.timedelta(hours=-8))).timestamp()), -28800, "2024-07-04T08:15:30-08:00"),
        ("2024-07-04 08:15:30.123456Z", int(datetime.datetime(2024, 7, 4, 8, 15, 30, tzinfo=datetime.timezone.utc).timestamp()), 0, "2024-07-04T08:15:30Z"),
        ("2000-02-29T23:59:59.9+00:00", int(datetime.datetime(2000, 2, 29, 23, 59, 59, tzinfo=datetime.timezone.utc).timestamp()), 0, "2000-02-29T23:59:59Z"),
        ("0000-02-29T00:00:00Z", -62167219200 + 59 * 86400, 0, "0000-02-29T00:00:00Z"),
        ("0001-01-01T00:00:00Z", -62135596800, 0, "0001-01-01T00:00:00Z"),
        ("9999-12-31T23:59:59Z", 253402300799, 0, "9999-12-31T23:59:59Z"),
    ]
    invalid_cases = [
        "",
        "2024-01-01",
        "2023-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2024-13-01T00:00:00Z",
        "2024-00-10T00:00:00Z",
        "2024-04-31T00:00:00Z",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:60:00Z",
        "2024-01-01T00:00:60Z",
        "2024-01-01T00:00:00",
        "2024-01-01T00:00:00.Z",
        "2024-01-01T00:00:00.12aZ",
        "2024-01-01T00:00:00+24:00",
        "2024-01-01T00:00:00+05:60",
        "2024-01-01T00:00:00Zextra",
        "2024/01/01T00:00:00Z",
        "2024-01-01X00:00:00Z",
    ]
    lines = [
        "allow stdout",
        "use std/time",
        "run {",
    ]
    for s, _, _, _ in valid_cases:
        lines.append(f"""    r = time_parse_rfc3339("{s}")
    if is_ok(r) {{
        dt = r or time_from_unix(0)
        u = time_to_unix(dt) or -999
        f = time_format_rfc3339(dt) or "FMT_ERR"
        dt2 = time_from_unix_offset(u, dt.offset_sec) or time_from_unix(0)
        f2 = time_format_rfc3339(dt2) or "FMT2_ERR"
        print("OK:" + int_to_str(u) + ":" + int_to_str(dt.offset_sec) + ":" + f + ":" + f2)
    }} else {{
        print("UNEXPECTED_ERR")
    }}""")

    for s in invalid_cases:
        lines.append(f'    if is_err(time_parse_rfc3339("{s}")) {{ print("REJECTED") }} else {{ print("ACCEPTED_BAD:{s}") }}')

    # Offset bounds, add_sec, diff_sec, duration formatting (including INT64_MIN!)
    lines.append("""    if is_err(time_from_unix_offset(0, 86400)) { print("OFF_HI_ERR") } else { print("BAD") }
    if is_err(time_from_unix_offset(0, -86400)) { print("OFF_LO_ERR") } else { print("BAD") }
    bad_off_dt = DateTime(year: 2024, month: 1, day: 1, hour: 0, minute: 0, second: 0, offset_sec: 3630)
    if is_err(time_format_rfc3339(bad_off_dt)) { print("SUBMIN_ERR") } else { print("BAD") }
    bad_yr_dt = DateTime(year: 10000, month: 1, day: 1, hour: 0, minute: 0, second: 0, offset_sec: 0)
    if is_err(time_format_rfc3339(bad_yr_dt)) { print("YR10K_ERR") } else { print("BAD") }

    a = time_parse_rfc3339("2024-02-28T23:00:00+05:30") or time_from_unix(0)
    b = time_add_sec(a, 7200) or time_from_unix(0)
    print("ADD:" + (time_format_rfc3339(b) or "ERR"))
    print("DIFF:" + int_to_str(time_diff_sec(b, a) or -1))

    c = time_parse_rfc3339("2024-03-01T00:00:00Z") or time_from_unix(0)
    d = time_parse_rfc3339("2024-02-29T16:00:00-08:00") or time_from_unix(0)
    print("DIFF_TZ:" + int_to_str(time_diff_sec(c, d) or -999))

    print("DUR:" + time_format_duration(0))
    print("DUR:" + time_format_duration(45))
    print("DUR:" + time_format_duration(-5))
    print("DUR:" + time_format_duration(125))
    print("DUR:" + time_format_duration(5400))
    print("DUR:" + time_format_duration(-190))
    i64_min = (-9223372036854775807) - 1
    i64_max = 9223372036854775807
    print("DUR_MIN:" + time_format_duration(i64_min))
    dt_min = time_from_unix(i64_min)
    dt_max = time_from_unix(i64_max)
    if time_is_valid(dt_min) and time_is_valid(dt_max) { print("EXTREME_UNIX_OK") } else { print("BAD") }
    # F14 regression: exact INT64_MIN / INT64_MAX round-trip & out-of-range rejection without Trap 101
    rt_min = time_to_unix(dt_min) or 0
    rt_max = time_to_unix(dt_max) or 0
    if (rt_min == i64_min) and (rt_max == i64_max) { print("EXTREME_RT_OK") } else { print("BAD_RT") }
    dt_max_tz = DateTime(year: 292277026596, month: 12, day: 4, hour: 16, minute: 30, second: 7, offset_sec: 3600)
    dt_min_tz = DateTime(year: -292277022657, month: 1, day: 27, hour: 7, minute: 29, second: 52, offset_sec: -3600)
    if ((time_to_unix(dt_max_tz) or 0) == i64_max) and ((time_to_unix(dt_min_tz) or 0) == i64_min) { print("EXTREME_TZ_OK") } else { print("BAD_TZ") }
    dt_over = DateTime(year: 292277026596, month: 12, day: 4, hour: 15, minute: 30, second: 8, offset_sec: 0)
    dt_under = DateTime(year: -292277022657, month: 1, day: 27, hour: 8, minute: 29, second: 51, offset_sec: 0)
    if is_err(time_to_unix(dt_over)) and is_err(time_to_unix(dt_under)) { print("EXTREME_OOB_ERR") } else { print("BAD_OOB") }
    wd_min = time_weekday(i64_min)
    wd_max = time_weekday(i64_max)
    if ((wd_min >= 0) and (wd_min <= 6)) and ((wd_max >= 0) and (wd_max <= 6)) { print("EXTREME_WD_OK") } else { print("BAD") }
}""")
    out = build_and_run_spar("\n".join(lines))
    got = out.strip().splitlines()
    idx = 0
    for s, exp_u, exp_off, exp_fmt in valid_cases:
        exp_line = f"OK:{exp_u}:{exp_off}:{exp_fmt}:{exp_fmt}"
        assert got[idx] == exp_line, f"valid RFC3339 {s!r}: got {got[idx]!r}, exp {exp_line!r}"
        idx += 1
    for s in invalid_cases:
        assert got[idx] == "REJECTED", f"invalid RFC3339 {s!r} was not rejected: {got[idx]!r}"
        idx += 1
    tail_expected = [
        "OFF_HI_ERR", "OFF_LO_ERR", "SUBMIN_ERR", "YR10K_ERR",
        "ADD:2024-02-29T01:00:00+05:30",
        "DIFF:7200",
        "DIFF_TZ:0",
        "DUR:0s",
        "DUR:45s",
        "DUR:-5s",
        "DUR:2m5s",
        "DUR:1h30m0s",
        "DUR:-3m10s",
        "DUR_MIN:-2562047788015215h30m8s",
        "EXTREME_UNIX_OK",
        "EXTREME_RT_OK",
        "EXTREME_TZ_OK",
        "EXTREME_OOB_ERR",
        "EXTREME_WD_OK",
    ]
    assert got[idx:] == tail_expected, f"tail mismatch:\n  got: {got[idx:]}\n  exp: {tail_expected}"
    return f"{len(valid_cases)} valid + {len(invalid_cases)} rejected RFC3339 + offsets/arith/durations"


# =============================================================================
# 4. std/stats Tests (native [float])
# =============================================================================

def test_stats_descriptive_and_order():
    xs = [12.5, -3.25, 7.0, 42.125, 0.5, -18.75, 7.0, 99.5, 3.125]
    xs_even = [10.0, 2.0, 8.0, 4.0, 6.0, 12.0]
    # Huge-offset Welford test (catastrophic cancellation test for naive E[X^2]-E[X]^2!)
    xs_huge = [1000000001.0, 1000000002.0, 1000000003.0]

    def py_quantile(arr, q):
        s = sorted(arr)
        pos = q * (len(s) - 1)
        lo = math.floor(pos)
        hi = lo + 1
        if hi >= len(s):
            return s[-1]
        return s[lo] + (pos - lo) * (s[hi] - s[lo])

    src = f"""allow stdout
allow alloc
allow fs.write

use std/math
use std/stats allow alloc

fn run_suite() int ! str {{
    xs = [{", ".join(spar_float_expr(v) for v in xs)}]
    xs_even = [{", ".join(spar_float_expr(v) for v in xs_even)}]
    xs_huge = [{", ".join(spar_float_expr(v) for v in xs_huge)}]
    xs_neumaier = [10000000000000000.0, 1.0, -10000000000000000.0]
    b = bytes_new(512)
    bytes_push_f64(b, stats_sum(xs))
    bytes_push_f64(b, stats_sum(xs_neumaier))
    bytes_push_f64(b, try stats_mean(xs))
    bytes_push_f64(b, try stats_variance(xs))
    bytes_push_f64(b, try stats_sample_variance(xs))
    bytes_push_f64(b, try stats_stddev(xs))
    bytes_push_f64(b, try stats_sample_stddev(xs))
    bytes_push_f64(b, try stats_min(xs))
    bytes_push_f64(b, try stats_max(xs))
    bytes_push_f64(b, try stats_median(xs))
    bytes_push_f64(b, try stats_median(xs_even))
    bytes_push_f64(b, try stats_quantile(xs, 0.0))
    bytes_push_f64(b, try stats_quantile(xs, 0.25))
    bytes_push_f64(b, try stats_quantile(xs, 0.5))
    bytes_push_f64(b, try stats_quantile(xs, 0.75))
    bytes_push_f64(b, try stats_quantile(xs, 1.0))
    bytes_push_f64(b, try stats_iqr(xs))
    bytes_push_f64(b, try stats_variance(xs_huge))
    bytes_push_f64(b, try stats_sample_variance(xs_huge))
    # Verify non-mutation of original xs after median/quantile!
    bytes_push_f64(b, xs[0])
    bytes_push_f64(b, xs[1])
    fs_write_file("__OUT_BIN__", b)
    return 0
}}

run {{
    rc = run_suite() or 1
    if rc != 0 {{ exit(rc) }}
}}
"""
    vals, _ = build_and_read_f64_stream(src)
    expected = [
        ("sum", sum(xs)),
        ("sum_neumaier", 1.0),
        ("mean", statistics.fmean(xs)),
        ("pvariance", statistics.pvariance(xs)),
        ("variance", statistics.variance(xs)),
        ("pstdev", statistics.pstdev(xs)),
        ("stdev", statistics.stdev(xs)),
        ("min", min(xs)),
        ("max", max(xs)),
        ("median_odd", statistics.median(xs)),
        ("median_even", statistics.median(xs_even)),
        ("q0", py_quantile(xs, 0.0)),
        ("q25", py_quantile(xs, 0.25)),
        ("q50", py_quantile(xs, 0.5)),
        ("q75", py_quantile(xs, 0.75)),
        ("q100", py_quantile(xs, 1.0)),
        ("iqr", py_quantile(xs, 0.75) - py_quantile(xs, 0.25)),
        ("welford_pvar_huge", 2.0 / 3.0),
        ("welford_svar_huge", 1.0),
        ("non_mut_0", xs[0]),
        ("non_mut_1", xs[1]),
    ]
    assert len(vals) == len(expected)
    for (label, exp_v), got_v in zip(expected, vals):
        assert_close_f64(label, got_v, exp_v, rel_tol=1e-12, abs_tol=1e-12)
    return f"{len(expected)} descriptive/order/Welford/non-mutating checks passed"


def test_stats_bivariate_ols_vector_ml():
    xs = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]
    ys = [2.9, 5.1, 7.2, 8.8, 11.1, 13.0]
    va = [3.0, -4.0, 12.0]
    vb = [6.0, -8.0, 24.0]
    vc = [4.0, 3.0, 0.0]
    logits = [1000.0, 1001.0, 1002.0, 999.0]

    mx = statistics.fmean(xs)
    my = statistics.fmean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    syy = sum((y - my) ** 2 for y in ys)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    exp_cov = sxy / (len(xs) - 1)
    exp_r = sxy / (math.sqrt(sxx) * math.sqrt(syy))
    exp_slope = sxy / sxx
    exp_intercept = my - exp_slope * mx
    exp_r2 = exp_r * exp_r

    m_xs = statistics.fmean(xs)
    sd_xs = statistics.pstdev(xs)
    exp_z = [(x - m_xs) / sd_xs for x in xs]

    ml = max(logits)
    exps = [math.exp(v - ml) for v in logits]
    s_exps = sum(exps)
    exp_sm = [e / s_exps for e in exps]

    src = f"""allow stdout
allow alloc
allow fs.write

use std/math
use std/stats allow alloc

fn run_suite() int ! str {{
    xs = [{", ".join(spar_float_expr(v) for v in xs)}]
    ys = [{", ".join(spar_float_expr(v) for v in ys)}]
    va = [{", ".join(spar_float_expr(v) for v in va)}]
    vb = [{", ".join(spar_float_expr(v) for v in vb)}]
    vc = [{", ".join(spar_float_expr(v) for v in vc)}]
    big = [{spar_float_expr(1e200)}, {spar_float_expr(1e200)}]
    big_x = [{spar_float_expr(1e200)}, {spar_float_expr(2e200)}, {spar_float_expr(3e200)}]
    big_y = [{spar_float_expr(3e200)}, {spar_float_expr(2e200)}, {spar_float_expr(1e200)}]
    logits = [{", ".join(spar_float_expr(v) for v in logits)}]
    z = try stats_zscore(xs)
    sm = try stats_softmax(logits)

    b = bytes_new(512)
    bytes_push_f64(b, try stats_covariance(xs, ys))
    bytes_push_f64(b, try stats_pearson(xs, ys))
    bytes_push_f64(b, try stats_pearson(big_x, big_y))
    bytes_push_f64(b, try stats_ols_slope(xs, ys))
    bytes_push_f64(b, try stats_ols_intercept(xs, ys))
    bytes_push_f64(b, try stats_ols_r2(xs, ys))
    bytes_push_f64(b, stats_l2_norm(va))
    bytes_push_f64(b, stats_l2_norm(big))
    bytes_push_f64(b, try stats_cosine(va, vb))
    bytes_push_f64(b, try stats_cosine(va, vc))
    for i in 0..len(z) {{ bytes_push_f64(b, z[i]) }}
    for i in 0..len(sm) {{ bytes_push_f64(b, sm[i]) }}
    fs_write_file("__OUT_BIN__", b)

    print(try stats_argmax(logits))
    print(try stats_argmax([-5.0, -2.0, -2.0, -9.0]))
    return 0
}}

run {{
    rc = run_suite() or 1
    if rc != 0 {{ exit(rc) }}
}}
"""
    vals, out = build_and_read_f64_stream(src)
    expected = [
        ("cov", exp_cov),
        ("pearson", exp_r),
        ("pearson_1e200", -1.0),
        ("ols_slope", exp_slope),
        ("ols_intercept", exp_intercept),
        ("ols_r2", exp_r2),
        ("l2_norm", 13.0),
        ("l2_norm_big", 1e200 * math.sqrt(2.0)),
        ("cosine_parallel", 1.0),
        ("cosine_orthog", 0.0),
    ]
    for i, zv in enumerate(exp_z):
        expected.append((f"zscore[{i}]", zv))
    for i, sv in enumerate(exp_sm):
        expected.append((f"softmax[{i}]", sv))

    assert len(vals) == len(expected)
    for (label, exp_v), got_v in zip(expected, vals):
        assert_close_f64(label, got_v, exp_v, rel_tol=1e-12, abs_tol=1e-12)
    assert out.strip().splitlines() == ["2", "1"], f"argmax mismatch: {out!r}"
    return f"{len(expected)} bivariate/OLS/zscore/norm/cosine/softmax + 2 argmax checks passed"


def test_stats_errors_and_large_heapsort():
    # Verify ALL error cases fail cleanly (never crash!) + 400-element heapsort median/quantile
    src = """allow stdout
allow alloc
allow fs.write

use std/math
use std/stats allow alloc

run {
    empty: [float] = seq_new(1)
    one = [42.0]
    const3 = [5.0, 5.0, 5.0]
    two = [1.0, 2.0]
    three = [1.0, 2.0, 3.0]
    zeros = [0.0, 0.0]
    with_nan = [1.0, math_nan(), 3.0]

    print(stats_sum(empty) == 0.0)
    print(stats_l2_norm(empty) == 0.0)
    print(is_err(stats_mean(empty)))
    print(is_err(stats_variance(empty)))
    print(is_err(stats_sample_variance(empty)))
    print(is_err(stats_sample_variance(one)))
    print(is_err(stats_stddev(empty)))
    print(is_err(stats_sample_stddev(one)))
    print(is_err(stats_min(empty)))
    print(is_err(stats_max(empty)))
    print(is_err(stats_median(empty)))
    print(is_err(stats_quantile(empty, 0.5)))
    print(is_err(stats_quantile(three, -0.1)))
    print(is_err(stats_quantile(three, 1.1)))
    print(is_err(stats_quantile(three, math_nan())))
    print(is_err(stats_iqr(empty)))
    print(is_err(stats_covariance(two, three)))
    print(is_err(stats_covariance(one, one)))
    print(is_err(stats_pearson(const3, three)))
    print(is_err(stats_pearson(two, three)))
    print(is_err(stats_ols_slope(const3, three)))
    print(is_err(stats_ols_intercept(const3, three)))
    print(is_err(stats_ols_r2(const3, three)))
    print(is_err(stats_zscore(empty)))
    print(is_err(stats_zscore(const3)))
    print(is_err(stats_cosine(empty, empty)))
    print(is_err(stats_cosine(two, three)))
    print(is_err(stats_cosine(zeros, two)))
    print(is_err(stats_softmax(empty)))
    print(is_err(stats_softmax(with_nan)))
    print(is_err(stats_argmax(empty)))
    print(is_err(stats_argmax(with_nan)))

    # 400-element pseudo-random permutation of 0..399 for O(n log n) heapsort check
    big: [float] = seq_new(400)
    for i in 0..400 {
        v = ((i * 73) + 19) % 400
        push(big, v as float)
    }
    b = bytes_new(64)
    bytes_push_f64(b, stats_median(big) or math_nan())
    bytes_push_f64(b, stats_quantile(big, 0.25) or math_nan())
    bytes_push_f64(b, stats_quantile(big, 0.75) or math_nan())
    bytes_push_f64(b, stats_iqr(big) or math_nan())
    fs_write_file("__OUT_BIN__", b)
}
"""
    vals, out = build_and_read_f64_stream(src)
    lines = out.strip().splitlines()
    assert len(lines) == 32 and all(x == "true" for x in lines), f"error-check failures: {lines}"
    # 0..399 sorted: median = 199.5, q25 = 0.25 * 399 = 99.75, q75 = 0.75 * 399 = 299.25, iqr = 199.5
    assert_close_f64("big_median", vals[0], 199.5, 1e-13, 1e-13)
    assert_close_f64("big_q25", vals[1], 99.75, 1e-13, 1e-13)
    assert_close_f64("big_q75", vals[2], 299.25, 1e-13, 1e-13)
    assert_close_f64("big_iqr", vals[3], 199.5, 1e-13, 1e-13)
    return "32 error-path checks + 400-elem O(n log n) heapsort verified"


def test_stats_extreme_scale_regressions():
    """F01..F04 red-team regressions: overflow-safe sum/mean, scaled var/stddev/zscore, quantile/iqr, OLS."""
    src = f"""allow stdout
allow alloc
allow fs.write

use std/math
use std/stats allow alloc

fn run_suite() int ! str {{
    e308 = {spar_float_expr(1e308)}
    ne308 = {spar_float_expr(-1e308)}
    dmax = {spar_float_expr(sys.float_info.max)}
    e200 = {spar_float_expr(1e200)}
    ne200 = {spar_float_expr(-1e200)}
    e200_2 = {spar_float_expr(2e200)}
    em200 = {spar_float_expr(1e-200)}
    nem200 = {spar_float_expr(-1e-200)}
    em200_2 = {spar_float_expr(2e-200)}
    em200_3 = {spar_float_expr(3e-200)}
    e15_308 = {spar_float_expr(1.5e308)}
    ne15_308 = {spar_float_expr(-1.5e308)}

    pos308 = [e308, e308]
    neg308 = [ne308, ne308]
    mix308 = [e308, e308, ne308]
    dmax3 = [dmax, dmax, dmax]
    sym308 = [ne308, e308]
    sym200 = [e200, ne200]
    symm200 = [em200, nem200]
    ols_big_x = [e200, e200_2]
    ols_big_y = [e200, e200_2]
    ols_tiny_x = [em200, em200_2]
    ols_tiny_y = [em200, em200_2]
    ols_tiny3_x = [em200, em200_2, em200_3]
    ols_tiny3_y = [em200_3, em200_2, em200]
    p308 = [ne15_308, e15_308, e15_308]

    z200 = try stats_zscore(sym200)
    zm200 = try stats_zscore(symm200)
    z308 = try stats_zscore(sym308)

    b = bytes_new(512)
    # F01: stats_sum & stats_mean overflow safety
    bytes_push_f64(b, stats_sum(pos308))
    bytes_push_f64(b, stats_sum(neg308))
    bytes_push_f64(b, try stats_mean(pos308))
    bytes_push_f64(b, try stats_mean(neg308))
    bytes_push_f64(b, try stats_mean(mix308))
    bytes_push_f64(b, try stats_mean(dmax3))
    bytes_push_f64(b, try stats_mean([math_inf(), 0.0 - math_inf()]))
    # F02: variance, sample_variance, stddev, sample_stddev, zscore scaling
    bytes_push_f64(b, try stats_variance(sym308))
    bytes_push_f64(b, try stats_sample_variance(sym308))
    bytes_push_f64(b, try stats_stddev(sym308))
    bytes_push_f64(b, try stats_stddev(sym200))
    bytes_push_f64(b, try stats_stddev(symm200))
    bytes_push_f64(b, try stats_sample_stddev(symm200))
    bytes_push_f64(b, z200[0])
    bytes_push_f64(b, z200[1])
    bytes_push_f64(b, zm200[0])
    bytes_push_f64(b, zm200[1])
    bytes_push_f64(b, z308[0])
    bytes_push_f64(b, z308[1])
    # F03: quantile & iqr interpolation overflow
    bytes_push_f64(b, try stats_quantile(sym308, 0.5))
    bytes_push_f64(b, try stats_quantile(sym308, 0.25))
    bytes_push_f64(b, try stats_quantile(sym308, 0.75))
    bytes_push_f64(b, try stats_iqr(sym308))
    # F04: OLS slope / intercept / r2 / pearson scale normalization
    bytes_push_f64(b, try stats_ols_slope(ols_big_x, ols_big_y))
    bytes_push_f64(b, try stats_ols_slope(ols_tiny_x, ols_tiny_y))
    bytes_push_f64(b, try stats_ols_slope(sym308, sym308))
    bytes_push_f64(b, try stats_ols_slope(ols_big_x, [5.0, 5.0]))
    bytes_push_f64(b, try stats_ols_intercept(ols_big_x, ols_big_y))
    bytes_push_f64(b, try stats_ols_intercept(ols_tiny_x, ols_tiny_y))
    bytes_push_f64(b, try stats_ols_r2(ols_tiny3_x, ols_tiny3_y))
    bytes_push_f64(b, try stats_pearson(p308, p308))
    fs_write_file("__OUT_BIN__", b)
    return 0
}}

run {{
    rc = run_suite() or 1
    if rc != 0 {{ exit(rc) }}
}}
"""
    vals, _ = build_and_read_f64_stream(src)
    expected = [
        ("F01_sum_pos308", float("inf")),
        ("F01_sum_neg308", float("-inf")),
        ("F01_mean_pos308", 1e308),
        ("F01_mean_neg308", -1e308),
        ("F01_mean_mix308", 1e308 / 3.0),
        ("F01_mean_dmax3", sys.float_info.max),
        ("F01_mean_inf_ninf", float("nan")),
        ("F02_var_sym308", float("inf")),
        ("F02_svar_sym308", float("inf")),
        ("F02_sd_sym308", 1e308),
        ("F02_sd_sym200", 1e200),
        ("F02_sd_symm200", 1e-200),
        ("F02_ssd_symm200", 1e-200 * math.sqrt(2.0)),
        ("F02_z200_0", 1.0),
        ("F02_z200_1", -1.0),
        ("F02_zm200_0", 1.0),
        ("F02_zm200_1", -1.0),
        ("F02_z308_0", -1.0),
        ("F02_z308_1", 1.0),
        ("F03_q50_sym308", 0.0),
        ("F03_q25_sym308", -5e307),
        ("F03_q75_sym308", 5e307),
        ("F03_iqr_sym308", 1e308),
        ("F04_ols_slope_1e200", 1.0),
        ("F04_ols_slope_1e-200", 1.0),
        ("F04_ols_slope_1e308", 1.0),
        ("F04_ols_slope_const_y", 0.0),
        ("F04_ols_int_1e200", 0.0),
        ("F04_ols_int_1e-200", 0.0),
        ("F04_ols_r2_1e-200", 1.0),
        ("F04_pearson_1.5e308", 1.0),
    ]
    assert len(vals) == len(expected)
    for (label, exp_v), got_v in zip(expected, vals):
        abs_t = 0.0 if (math.isfinite(exp_v) and abs(exp_v) > 0.0 and abs(exp_v) < 1e-100) else 1e-12
        assert_close_f64(label, got_v, exp_v, rel_tol=1e-12, abs_tol=abs_t)
    return f"{len(expected)} extreme-scale F01..F04 regression checks passed"


# =============================================================================
# 5. Cross-Compilation Matrix Test (aarch64, x86_64, macos-arm64, windows-x86_64)
# =============================================================================

def test_cross_compile_all_4_targets(include_stats=True):
    stats_import = "use std/stats allow alloc\n" if include_stats else ""
    stats_body = """    xs = [1.0, 2.0, 3.0, 4.0]
    m = stats_mean(xs) or 0.0
    md = stats_median(xs) or 0.0
    print(m + md)
""" if include_stats else ""
    alloc_allow = "allow alloc\n" if include_stats else ""

    src = f"""allow stdout
{alloc_allow}
use std/math
use std/time
{stats_import}
run {{
    v = math_sin(math_pi() * 0.25) + math_exp(1.0) + math_erf(0.5)
    print(v)
    dt = time_from_unix(1709164800)
    s = time_format_rfc3339(dt) or "err"
    print(s)
{stats_body}}}
"""
    targets = [
        ("aarch64", b"\x7fELF", "ELF64 AArch64"),
        ("x86_64", b"\x7fELF", "ELF64 x86_64"),
        ("macos-arm64", b"\xcf\xfa\xed\xfe", "Mach-O 64 ARM64"),
        ("windows-x86_64", b"MZ", "PE32+ Win64"),
    ]
    sizes = []
    with tempfile.TemporaryDirectory() as d:
        sp = os.path.join(d, "combined.spar")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(src)
        for tgt, magic, desc in targets:
            out_p = os.path.join(d, f"out_{tgt}")
            r = run_cmd([SPAR_BIN, "build", f"--target={tgt}", sp, "-o", out_p])
            assert r.returncode == 0, f"cross-compile --target={tgt} failed:\n{r.stdout}\n{r.stderr}"
            data = open(out_p, "rb").read()
            assert data.startswith(magic), f"{tgt}: expected {desc} magic {magic!r}, got {data[:4]!r}"
            if tgt == "windows-x86_64":
                pe_off = struct.unpack("<I", data[0x3C:0x40])[0]
                assert data[pe_off:pe_off + 4] == b"PE\x00\x00", f"windows-x86_64: missing PE header"
            sizes.append(f"{tgt}={len(data)}B")
    return "4/4 targets compiled: " + ", ".join(sizes)


def main():
    only = {"math", "time", "stats", "xcompile"}
    for arg in sys.argv[1:]:
        if arg.startswith("--only="):
            only = set(arg.split("=", 1)[1].split(","))

    print(f"=== SparLang Stdlib Test Suite (math / stats / time) ===")
    print(f"Compiler: {SPAR_BIN}")

    if "math" in only:
        run_test("std/math", "fmt --check + check --strict (0 warnings) + inspect pure (0 allow)",
                 lambda: verify_static_module("std/math.spar", "pure", "math_", 43))
        run_test("std/math", "exact IEEE-754 constants & NaN/Inf/finite classification",
                 test_math_constants_and_classification)
        run_test("std/math", "basic/min/max/clamp/sign/floor/ceil/round/trunc/fmod/deg-rad",
                 test_math_basic_and_rounding)
        run_test("std/math", "sqrt/hypot/exp/expm1/ln/log10/log2/pow (<1e-12 & edge cases)",
                 test_math_roots_exp_log_pow)
        run_test("std/math", "sin/cos/tan/atan/atan2/asin/acos/sinh/cosh/tanh/sigmoid/erf",
                 test_math_trig_hyperbolic_activations)

    if "time" in only:
        run_test("std/time", "fmt --check + check --strict (0 warnings) + inspect pure (0 allow)",
                 lambda: verify_static_module("std/time.spar", "pure", "time_", 13))
        run_test("std/time", "leap years, days_in_month, pre-1970/epoch/Y2038+ unix & weekday/doy",
                 test_time_calendar_unix_and_weekday)
        run_test("std/time", "RFC 3339 strict parse/format, timezone offsets, add/diff, durations",
                 test_time_rfc3339_offsets_arith_duration)

    if "stats" in only:
        run_test("std/stats", "fmt --check + check --strict (0 warnings) + inspect allow alloc ONLY",
                 lambda: verify_static_module("std/stats.spar", "alloc", "stats_", 21))
        run_test("std/stats", "sum/mean/Welford variance/stddev/min/max/median/quantile/iqr",
                 test_stats_descriptive_and_order)
        run_test("std/stats", "covariance/pearson/OLS/zscore/l2_norm/cosine/softmax/argmax",
                 test_stats_bivariate_ols_vector_ml)
        run_test("std/stats", "empty/constant/mismatched/NaN errors & 400-elem O(n log n) heapsort",
                 test_stats_errors_and_large_heapsort)
        run_test("std/stats", "F01..F04 extreme-scale overflow/underflow regressions (1e308/1e200/1e-200)",
                 test_stats_extreme_scale_regressions)

    if "xcompile" in only:
        inc_stats = "stats" in only
        label = "combined math+time+stats" if inc_stats else "combined math+time"
        run_test("xcompile", f"{label} -> aarch64, x86_64, macos-arm64, windows-x86_64",
                 lambda: test_cross_compile_all_4_targets(include_stats=inc_stats))

    print("\n==========================================")
    print(f"Results: {_passed} passed, {_failed} failed (total {len(_cases)})")
    print("==========================================")
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
