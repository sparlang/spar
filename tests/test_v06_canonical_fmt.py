#!/usr/bin/env python3
"""
Permanent test suite for #14 Always-Canonical Formatting Workflow & v0.6 polish:
  - Recursive `spar fmt --check <dir>` and `spar fmt -w <dir>` (with .git/stage0/bin exclusion)
  - Bare `spar fmt <dir>` rejected cleanly with exit code 2
  - Idempotent `-w` (preserves mtime on already-canonical files)
  - `spar check --strict-fmt` emits W1008 on non-canonical files (human + --format=agent) and passes on canonical
  - `tools/spar_mcp.spar` returns canonical `formatted_code` on unformatted snippets (and `null` on canonical)
  - VS Code `configurationDefaults` formatOnSave + `scripts/pre-commit-fmt.sh` syntax/behavior
  - Regression checks for ISSUE-020 (30 slice params), ISSUE-021 ({str: str} `or` fallback), ISSUE-023 (x86_64 pure tensor_dot_row)
"""
import json
import os
import platform
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
ARCH = platform.machine()
IS_MACOS = platform.system().lower() == "darwin"
HOST_TARGET = "macos-arm64" if IS_MACOS else ("x86_64" if ARCH in ("x86_64", "AMD64") else "aarch64")
if "SPAR_BIN" not in os.environ:
    if IS_MACOS and os.path.exists(os.path.join(ROOT, "bin", "spar-macos-arm64")):
        SPAR = os.path.join(ROOT, "bin", "spar-macos-arm64")
    elif ARCH in ("x86_64", "AMD64") and os.path.exists(os.path.join(ROOT, "bin", "spar-x86_64")):
        SPAR = os.path.join(ROOT, "bin", "spar-x86_64")

PASSED = 0
FAILED = 0


def run_case(name, fn):
    global PASSED, FAILED
    try:
        fn()
        PASSED += 1
        print(f"  [PASS] {name}")
    except Exception as exc:
        FAILED += 1
        print(f"  [FAIL] {name}: {exc}")


def test_recursive_fmt_dir_and_exclusions():
    with tempfile.TemporaryDirectory(prefix="spar_fmt_dir_") as td:
        sub = os.path.join(td, "sub", "deep")
        os.makedirs(sub)
        os.makedirs(os.path.join(td, ".git"))
        os.makedirs(os.path.join(td, "stage0"))
        os.makedirs(os.path.join(td, "bin"))

        bad_src = "pure fn add(a: int, b: int) int {\nreturn a+b\n}\n"
        f1 = os.path.join(td, "a.spar")
        f2 = os.path.join(sub, "b.spar")
        f_git = os.path.join(td, ".git", "ignored.spar")
        f_st0 = os.path.join(td, "stage0", "legacy.spar")
        f_bin = os.path.join(td, "bin", "gen.spar")
        for p in (f1, f2, f_git, f_st0, f_bin):
            open(p, "w", encoding="utf-8").write(bad_src)

        # Bare directory without --check/-w must exit 2
        r_bare = subprocess.run([SPAR, "fmt", td], capture_output=True, text=True, timeout=15)
        assert r_bare.returncode == 2, f"expected rc=2, got {r_bare.returncode}: {r_bare.stdout}"

        # --check must report both f1 and f2 and ignore .git/stage0/bin
        r_chk = subprocess.run([SPAR, "fmt", "--check", td], capture_output=True, text=True, timeout=15)
        assert r_chk.returncode == 1, f"expected rc=1, got {r_chk.returncode}"
        assert "a.spar" in r_chk.stdout and "b.spar" in r_chk.stdout, r_chk.stdout
        assert "ignored.spar" not in r_chk.stdout and "legacy.spar" not in r_chk.stdout and "gen.spar" not in r_chk.stdout

        # -w formats f1 and f2 in-place, leaves ignored dirs untouched
        r_w = subprocess.run([SPAR, "fmt", "-w", td], capture_output=True, text=True, timeout=15)
        assert r_w.returncode == 0, f"fmt -w failed: {r_w.stdout}{r_w.stderr}"
        assert open(f_git).read() == bad_src
        assert open(f_st0).read() == bad_src
        assert open(f_bin).read() == bad_src

        # Second --check passes with rc=0
        r_chk2 = subprocess.run([SPAR, "fmt", "--check", td], capture_output=True, text=True, timeout=15)
        assert r_chk2.returncode == 0, f"expected rc=0 after fmt -w, got {r_chk2.returncode}: {r_chk2.stdout}"

        # Idempotent -w does NOT touch mtime of already-canonical file
        t_old = os.path.getmtime(f1) - 10.0
        os.utime(f1, (t_old, t_old))
        r_w2 = subprocess.run([SPAR, "fmt", "-w", td], capture_output=True, text=True, timeout=15)
        assert r_w2.returncode == 0
        assert abs(os.path.getmtime(f1) - t_old) < 0.01, "already-canonical file mtime was modified!"


def test_check_strict_fmt():
    with tempfile.TemporaryDirectory(prefix="spar_sfmt_") as td:
        p = os.path.join(td, "u.spar")
        open(p, "w", encoding="utf-8").write("pure fn sq(x: int) int {\nreturn x*x\n}\n")

        # Regular `spar check` does NOT fail on formatting
        r0 = subprocess.run([SPAR, "check", p], capture_output=True, text=True, timeout=15)
        assert r0.returncode == 0, r0.stdout

        # `spar check --strict-fmt` fails with W1008
        r1 = subprocess.run([SPAR, "check", "--strict-fmt", p], capture_output=True, text=True, timeout=15)
        assert r1.returncode == 1, f"expected rc=1: {r1.stdout}"
        assert "W1008" in r1.stdout, r1.stdout

        # `--strict-fmt --format=agent` emits JSON with ok=false and W1008
        r_ag = subprocess.run([SPAR, "check", "--strict-fmt", "--format=agent", p], capture_output=True, text=True, timeout=15)
        assert r_ag.returncode == 1, r_ag.stdout
        data = json.loads(r_ag.stdout)
        assert data["ok"] is False
        assert "W1008" in r_ag.stdout

        # Format in place -> `--strict --strict-fmt` passes cleanly
        subprocess.run([SPAR, "fmt", "-w", p], check=True, timeout=15)
        r2 = subprocess.run([SPAR, "check", "--strict", "--strict-fmt", p], capture_output=True, text=True, timeout=15)
        assert r2.returncode == 0, f"expected rc=0 after fmt -w: {r2.stdout}"


def test_editor_defaults_and_precommit_hook():
    pkg = json.load(open(os.path.join(ROOT, "editors", "vscode", "package.json"), "r", encoding="utf-8"))
    cfg = pkg["contributes"]["configurationDefaults"]["[spar]"]
    assert cfg["editor.formatOnSave"] is True
    assert cfg["editor.defaultFormatter"] == "sparlang.sparlang-vscode"

    hook = os.path.join(ROOT, "scripts", "pre-commit-fmt.sh")
    assert os.path.exists(hook) and os.access(hook, os.X_OK)
    r = subprocess.run(["bash", "-n", hook], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_mcp_verify_code_returns_formatted_code():
    with tempfile.TemporaryDirectory(prefix="spar_mcp_fmt_") as td:
        mcp_bin = os.path.join(td, "spar-mcp")
        mcp_src = os.path.join(ROOT, "tools", "spar_mcp.spar")
        if IS_MACOS:
            abs_root = os.path.realpath(ROOT)
            abs_spar = os.path.realpath(SPAR)
            raw_mcp = open(mcp_src, "r", encoding="utf-8").read()
            patched = (
                raw_mcp.replace(
                    'allow fs.read(".")\nallow fs.write("/tmp")',
                    f'allow fs.read("{abs_root}")\nallow fs.read("/tmp")\nallow fs.write("/tmp")',
                )
                .replace('allow proc("bin/spar")', "allow proc")
                .replace('    return "bin/spar"\n', f'    return "{abs_spar}"\n', 1)
            )
            mcp_src = os.path.join(td, "spar_mcp_macos.spar")
            open(mcp_src, "w", encoding="utf-8").write(patched)
        b = subprocess.run([SPAR, "build", f"--target={HOST_TARGET}", mcp_src, "-o", mcp_bin],
                           cwd=ROOT, capture_output=True, text=True, timeout=30)
        assert b.returncode == 0, f"build spar_mcp failed: {b.stdout}{b.stderr}"

        unfmt = "pure fn add(a: int, b: int) int {\nreturn a+b\n}\n"
        req1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "spar_verify_code", "arguments": {"code": unfmt, "strict": True}}})
        clean = "pure fn add(a: int, b: int) int {\n    return a + b\n}\n"
        req2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                           "params": {"name": "spar_verify_code", "arguments": {"code": clean, "strict": True}}})
        p = subprocess.run([mcp_bin], cwd=ROOT, input=req1 + "\n" + req2 + "\n",
                           capture_output=True, text=True, timeout=20)
        assert p.returncode == 0, p.stderr
        lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
        assert len(lines) == 2, lines
        r1 = json.loads(json.loads(lines[0])["result"]["content"][0]["text"])
        r2 = json.loads(json.loads(lines[1])["result"]["content"][0]["text"])
        assert r1["ok"] is True and r1["formatted"] is False
        assert r1["formatted_code"] == clean, f"unexpected formatted_code: {r1['formatted_code']!r}"
        assert r2["ok"] is True and r2["formatted"] is True and r2["formatted_code"] is None


def test_issue_020_021_023_regressions():
    c20 = (
        "allow stdout\nallow alloc\n"
        "fn many(" + ", ".join(f"a{i}: [int]" for i in range(1, 31)) + ") int {\n"
        "    return len(a1) + len(a30)\n}\n"
        "run {\n    x = ints_new(1)\n    print(\"{many(" + ",".join(["x"] * 30) + ")}\")\n}\n"
    )
    c21 = (
        "allow stdout\nallow alloc\nrun {\n"
        "    ms: {str: str} = {}\n"
        "    ms[\"k1\"] = \"world\"\n"
        "    vs = ms[\"k1\"] or \"MISS\"\n"
        "    vs_miss = ms[\"missing\"] or \"MISS\"\n"
        "    print(\"interp={vs},{vs_miss}\")\n"
        "    print(\"concat=\" + vs + \",\" + vs_miss)\n}\n"
    )
    c23 = (
        "allow stdout\nallow alloc\n"
        "pure fn dot(a: Tensor, b: Tensor) float { return tensor_dot_row(a, 0, b, 0) }\n"
        "run {\n    t = tensor_zeros(2, 2)\n    tensor_set(t, 0, 0, 3.0)\n    print(dot(t, t))\n}\n"
    )
    with tempfile.TemporaryDirectory(prefix="spar_i2023_") as td:
        for name, src, exp in (
            ("i20", c20, "2\n"),
            ("i21", c21, "interp=world,MISS\nconcat=world,MISS\n"),
            ("i23", c23, "9.0\n"),
        ):
            sp = os.path.join(td, f"{name}.spar")
            ob = os.path.join(td, name)
            open(sp, "w").write(src)
            r_b = subprocess.run([SPAR, "build", f"--target={HOST_TARGET}", sp, "-o", ob], cwd=ROOT, capture_output=True, text=True, timeout=20)
            assert r_b.returncode == 0, f"{name} build failed: {r_b.stdout}{r_b.stderr}"
            r_x = subprocess.run([ob], cwd=ROOT, capture_output=True, text=True, timeout=10)
            assert r_x.returncode == 0 and r_x.stdout == exp, f"{name}: got rc={r_x.returncode} out={r_x.stdout!r}"
        # Verify ISSUE-023 cross-compiles cleanly to x86_64 as well
        r_x64 = subprocess.run([SPAR, "build", "--target=x86_64", os.path.join(td, "i23.spar"),
                                "-o", os.path.join(td, "i23_x64")], cwd=ROOT, capture_output=True, text=True, timeout=20)
        assert r_x64.returncode == 0, f"i23 x86_64 failed: {r_x64.stdout}{r_x64.stderr}"


def test_redteam_symlink_readonly_json_and_explain():
    with tempfile.TemporaryDirectory(prefix="spar_fmt_rt_") as td:
        work = os.path.join(td, "work")
        outside = os.path.join(td, "outside")
        os.makedirs(work)
        os.makedirs(outside)

        bad = "pure fn f(x: int) int {\nreturn x+1\n}\n"
        out_file = os.path.join(outside, "ext.spar")
        open(out_file, "w", encoding="utf-8").write(bad)
        # H3: symlink loop & out-of-tree symlink must NEVER be followed (O_NOFOLLOW)!
        os.symlink(".", os.path.join(work, "loop_a"))
        os.symlink(".", os.path.join(work, "loop_b"))
        os.symlink(outside, os.path.join(work, "escape"))
        ro_file = os.path.join(work, "ro.spar")
        open(ro_file, "w", encoding="utf-8").write(bad)
        os.chmod(ro_file, 0o444)

        try:
            # H1: write error on read-only file must exit 1 (fail-closed) and finish instantly despite loop symlinks
            r_ro = subprocess.run([SPAR, "fmt", "-w", work], capture_output=True, text=True, timeout=10)
            assert r_ro.returncode == 1, f"expected rc=1 on read-only file write error, got {r_ro.returncode}"
            # H3: outside/ext.spar must remain untouched
            assert open(out_file).read() == bad, "symlink escape modified out-of-tree file!"
        finally:
            os.chmod(ro_file, 0o644)

        # H2 & M4: --strict-fmt --diag=json and --prove --strict-fmt must both emit ok:false and exit 1
        r_j = subprocess.run([SPAR, "check", "--strict-fmt", "--diag=json", ro_file],
                             capture_output=True, text=True, timeout=15)
        assert r_j.returncode == 1
        assert json.loads(r_j.stdout)["ok"] is False, r_j.stdout

        r_p = subprocess.run([SPAR, "check", "--prove", "--strict-fmt", "--diag=json", ro_file],
                             capture_output=True, text=True, timeout=15)
        assert r_p.returncode == 1
        assert json.loads(r_p.stdout)["ok"] is False, r_p.stdout

        # L1: `spar explain W1008` works cleanly
        r_ex = subprocess.run([SPAR, "explain", "W1008"], cwd=ROOT, capture_output=True, text=True, timeout=10)
        assert r_ex.returncode == 0 and "W1008" in r_ex.stdout, r_ex.stdout

        # C1: Linux x86_64 cross-build of fs_is_dir + fs_list_dir compiles cleanly (real openat + getdents64)
        xsrc = os.path.join(td, "xdir.spar")
        xbin = os.path.join(td, "xdir_x64")
        open(xsrc, "w").write("allow stdout\nallow alloc\nallow fs.read\nrun {\n    if fs_is_dir(\".\") == 1 {\n        print(len(fs_list_dir(\".\")))\n    }\n}\n")
        rx = subprocess.run([SPAR, "build", "--target=x86_64", xsrc, "-o", xbin],
                            cwd=ROOT, capture_output=True, text=True, timeout=20)
        assert rx.returncode == 0, f"x86_64 fs_list_dir build failed: {rx.stdout}{rx.stderr}"


def main():
    print("=== Always-Canonical Formatting Workflow (#14) & v0.6 Polish Suite ===")
    run_case("1. Recursive `spar fmt --check/-w <dir>` + exclusions + idempotent mtime", test_recursive_fmt_dir_and_exclusions)
    run_case("2. `spar check --strict-fmt` emits W1008 (human + --format=agent) & passes canonical", test_check_strict_fmt)
    run_case("3. VS Code formatOnSave configurationDefaults & pre-commit-fmt.sh", test_editor_defaults_and_precommit_hook)
    run_case("4. `spar_mcp` spar_verify_code returns canonical `formatted_code`", test_mcp_verify_code_returns_formatted_code)
    run_case("5. ISSUE-020 (30 slice params), ISSUE-021 ({str:str} or), ISSUE-023 (x86_64 tensor_dot_row)", test_issue_020_021_023_regressions)
    run_case("6. Red-Team C1/H1/H2/H3/M4/L1: O_NOFOLLOW symlink guard, ro fail-closed, --diag=json, W1008, x64 fs_list_dir", test_redteam_symlink_readonly_json_and_explain)
    print(f"\nSUMMARY: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
