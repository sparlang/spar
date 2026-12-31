#!/usr/bin/env python3
"""Verification suite for SparLang v0.6 Flagship Showcases & AI/ML Benchmarks:
  1. examples/showcase_web_api/01_sandboxed_rest_api.spar
     (std/router + std/json json_decode<T> + std/time + std/regex + arena_reset())
  2. benchmarks/run_ai_ml_bench.py smoke verification

Checks:
  - `spar fmt --check` canonical formatting
  - `spar check --strict` zero warnings
  - Minimal least-privilege capability manifests
  - Live `--sandbox` build & execution + quantitative metric assertions
  - 4-target `--sandbox` cross-compilation (aarch64, x86_64, macos-arm64, windows-x86_64)
"""

import json
import os
import platform
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

WEB_SHOWCASE = os.path.join(ROOT, "examples", "showcase_web_api", "01_sandboxed_rest_api.spar")
AI_BENCH = os.path.join(ROOT, "benchmarks", "run_ai_ml_bench.py")

_passed = 0
_failed = 0


def run_cmd(args, cwd=ROOT, timeout=60):
    return subprocess.run(
        args,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def run_test(group, name, fn):
    global _passed, _failed
    try:
        fn()
        _passed += 1
        print(f"  [PASS] {group}: {name}", flush=True)
    except Exception as exc:
        _failed += 1
        print(f"  [FAIL] {group}: {name} -> {exc}", flush=True)


def verify_magic(path, target):
    with open(path, "rb") as f:
        hdr = f.read(4)
    if target in ("aarch64", "x86_64"):
        assert hdr == b"\x7fELF", f"expected ELF magic for {target}, got {hdr!r}"
    elif target == "macos-arm64":
        assert hdr in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"), (
            f"expected Mach-O 64 magic for {target}, got {hdr!r}"
        )
    elif target == "windows-x86_64":
        assert hdr[:2] == b"MZ", f"expected PE32+ MZ magic for {target}, got {hdr!r}"


def parse_kv_int(text, key):
    m = re.search(rf"\b{re.escape(key)}=(-?\d+)\b", text)
    assert m is not None, f"missing key {key}=<int> in output:\n{text}"
    return int(m.group(1))


# =============================================================================
# 1. Web API Showcase Tests
# =============================================================================


def test_web_api_fmt_and_strict_check():
    assert os.path.isfile(WEB_SHOWCASE), f"missing {WEB_SHOWCASE}"
    r_fmt = run_cmd([SPAR_BIN, "fmt", "--check", WEB_SHOWCASE])
    assert r_fmt.returncode == 0, f"fmt --check failed:\n{r_fmt.stdout}\n{r_fmt.stderr}"

    r_chk = run_cmd([SPAR_BIN, "check", "--strict", WEB_SHOWCASE])
    assert r_chk.returncode == 0, f"check --strict failed:\n{r_chk.stdout}\n{r_chk.stderr}"
    assert "warning[" not in r_chk.stdout.lower(), f"unexpected warnings:\n{r_chk.stdout}"


def test_web_api_least_privilege_manifest():
    with open(WEB_SHOWCASE, encoding="utf-8") as f:
        src = f.read()
    allows = [ln.strip() for ln in src.splitlines() if ln.strip().startswith("allow ")]
    assert allows == ["allow stdout", "allow alloc"], (
        f"expected strict ['allow stdout', 'allow alloc'], got {allows}"
    )
    for mod in ("use std/json", "use std/time", "use std/regex allow alloc", "use std/router allow alloc"):
        assert mod in src, f"expected module import {mod!r}"
    assert "json_decode<JobRequest>" in src, "expected compile-time json_decode<JobRequest>"
    assert "arena 262144" in src and "arena_reset()" in src, "expected scoped arena_reset() loop"
    # RT-01: ensure /static/*path decodes percent-encoding BEFORE checking traversal/backslash/leading-slash
    idx_decode = src.index("http_path_decode(rel)")
    idx_dotdot = src.index('str_index_of(decoded_rel, "..")')
    assert idx_decode < idx_dotdot, "RT-01: http_path_decode must run BEFORE traversal check"
    assert 'str_index_of(decoded_rel, "\\\\")' in src and "str_byte(decoded_rel, 0) == 47" in src, (
        "RT-01: must reject backslash and leading slash after percent-decoding"
    )
    assert "/static/%2e%2e/%2e%2e/etc/passwd" in src, "RT-01: missing %2e%2e traversal regression request"


def test_web_api_sandbox_live_execution():
    with tempfile.TemporaryDirectory(prefix="spar_v06_web_") as td:
        bin_path = os.path.join(td, "web_api_sb")
        r_bld = run_cmd([SPAR_BIN, "build", "--sandbox", WEB_SHOWCASE, "-o", bin_path])
        assert r_bld.returncode == 0, f"build --sandbox failed:\n{r_bld.stdout}\n{r_bld.stderr}"
        assert os.path.getsize(bin_path) > 0

        r_run = run_cmd([bin_path])
        assert r_run.returncode == 0, f"sandbox execution failed:\n{r_run.stdout}\n{r_run.stderr}"
        out = r_run.stdout
        assert "TIMESTAMP_RFC3339=2026-12-11T12:00:00Z" in out, f"bad timestamp:\n{out}"
        assert "ROUTES_4_STATUS=200,200,201,200" in out, f"bad route statuses:\n{out}"
        assert "SMUGGLING_BLOCKED=3/3" in out, f"smuggling checks failed:\n{out}"
        assert "VALIDATION_BLOCKED=4/4" in out, f"validation checks failed:\n{out}"
        assert "TRAVERSAL_STATUS=400" in out, f"percent-encoded %2e%2e traversal not blocked with 400:\n{out}"
        assert "ARENA_CYCLES=1000 OK_200=750 OK_201=250" in out, f"arena cycle counts mismatch:\n{out}"
        assert '"queued":"nightly-embed"' in out, f"missing decoded JSON job output:\n{out}"
        assert "STATUS=PASS" in out, f"expected STATUS=PASS:\n{out}"

        # Verify flat O(1) Peak RSS on Linux
        if platform.system() == "Linux" and os.path.isfile("/usr/bin/time"):
            rt = run_cmd(["/usr/bin/time", "-f", "%M", bin_path])
            assert rt.returncode == 0
            rss_kb = int(rt.stderr.strip().splitlines()[-1])
            assert rss_kb < 8192, f"expected flat arena RSS < 8192 KB, got {rss_kb} KB"


def test_web_api_four_target_cross_compile():
    with tempfile.TemporaryDirectory(prefix="spar_v06_web_4t_") as td:
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64"):
            ext = ".exe" if tgt == "windows-x86_64" else ""
            out = os.path.join(td, f"web_{tgt}{ext}")
            r = run_cmd([SPAR_BIN, "build", "--sandbox", f"--target={tgt}", WEB_SHOWCASE, "-o", out])
            assert r.returncode == 0, f"target={tgt} build failed:\n{r.stdout}\n{r.stderr}"
            verify_magic(out, tgt)


# =============================================================================
# 3. AI/ML Benchmark Harness Smoke Verification
# =============================================================================


def test_ai_ml_bench_smoke():
    assert os.path.isfile(AI_BENCH), f"missing {AI_BENCH}"
    r = run_cmd(
        [sys.executable, AI_BENCH, "--spar", SPAR_BIN, "--only", "tensor_matmul,ml_kmeans", "--warmup", "0", "--runs", "1"],
        timeout=90,
    )
    assert r.returncode == 0, f"run_ai_ml_bench smoke failed:\n{r.stdout}\n{r.stderr}"
    assert "[MATMUL=-1676]" in r.stdout, f"missing MATMUL checksum:\n{r.stdout}"
    assert "[KMEANS=6|45261|2226854]" in r.stdout, f"missing KMEANS checksum:\n{r.stdout}"
    assert "## Table 1:" in r.stdout and "## Table 3:" in r.stdout
    assert "2-pass NaN-checked" in r.stdout and "full-backward parity" in r.stdout, (
        f"RT-16: missing benchmark transparency notes:\n{r.stdout}"
    )


def main():
    print("=== SparLang v0.6 Flagship Showcases & AI/ML Benchmarks Test Suite ===", flush=True)
    run_test("web_api", "fmt --check & check --strict (0 warnings)", test_web_api_fmt_and_strict_check)
    run_test("web_api", "least-privilege manifest & module imports", test_web_api_least_privilege_manifest)
    run_test("web_api", "--sandbox live execution, anti-smuggling & 1K arena loop", test_web_api_sandbox_live_execution)
    run_test("web_api", "4-target --sandbox cross-compilation", test_web_api_four_target_cross_compile)

    run_test("bench", "run_ai_ml_bench.py multi-language checksum smoke", test_ai_ml_bench_smoke)

    print(f"\nSummary: {_passed} PASS, {_failed} FAIL", flush=True)
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
