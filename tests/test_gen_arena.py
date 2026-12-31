#!/usr/bin/env python3
"""Test wrapper for `std/gen_arena.spar` (O(1) generational handle arena).

Verifies:
  1. `spar check --strict --strict-taint --strict-safety --strict-fmt std/gen_arena.spar`
  2. `spar prove std/gen_arena.spar` (verifies >= 6 contract functions)
  3. `spar inspect --json std/gen_arena.spar` (`allowed == "alloc"`, zero ambient I/O)
  4. `spar check --strict --strict-taint --strict-safety --strict-fmt tests/test_gen_arena.spar`
  5. `spar build --sandbox tests/test_gen_arena.spar` + native sandboxed execution
  6. Cross-target compile verification (`x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`)
"""

import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

passed = 0
failed = 0


def check(label: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {label}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {label}" + (f" ({detail})" if detail else ""))


def run_cmd(args: list[str], cwd: str = ROOT) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=60)


def main() -> int:
    print("== std/gen_arena: Generational Handle Arena & Sandbox Suite ==")

    # 1. Strict check on std/gen_arena.spar
    r1 = run_cmd([SPAR, "check", "--strict", "--strict-taint", "--strict-safety", "--strict-fmt", "std/gen_arena.spar"])
    check("std/gen_arena.spar strict check", r1.returncode == 0, r1.stdout.strip() or r1.stderr.strip())

    # 2. Formal prove on std/gen_arena.spar
    r2 = run_cmd([SPAR, "prove", "std/gen_arena.spar"])
    m_prov = re.search(r"verified\s+(\d+)\s+contract", r2.stdout)
    n_prov = int(m_prov.group(1)) if m_prov else 0
    check("std/gen_arena.spar spar prove (>= 6 contracts)", r2.returncode == 0 and n_prov >= 6, r2.stdout.strip())

    # 3. Least-privilege capability audit (allow alloc ONLY)
    r3 = run_cmd([SPAR, "inspect", "--json", "std/gen_arena.spar"])
    insp_ok = False
    if r3.returncode == 0:
        try:
            obj = json.loads(r3.stdout)
            insp_ok = (obj.get("allowed") == "alloc") and (obj.get("ffi_libs") == []) and (obj.get("proc_bins") == [])
        except Exception:
            insp_ok = False
    check("std/gen_arena.spar allow alloc only", insp_ok, r3.stdout.strip()[:120])

    # 4. Strict check on tests/test_gen_arena.spar
    r4 = run_cmd([SPAR, "check", "--strict", "--strict-taint", "--strict-safety", "--strict-fmt", "tests/test_gen_arena.spar"])
    check("tests/test_gen_arena.spar strict check", r4.returncode == 0, r4.stdout.strip() or r4.stderr.strip())

    # 5. Build --sandbox + execute under kernel sandbox
    with tempfile.TemporaryDirectory(prefix="spar_gen_arena_") as td:
        exe = os.path.join(td, "test_gen_arena")
        r5 = run_cmd([SPAR, "build", "--sandbox", "tests/test_gen_arena.spar", "-o", exe])
        check("build --sandbox tests/test_gen_arena.spar", r5.returncode == 0 and os.path.isfile(exe), r5.stderr.strip())
        if r5.returncode == 0 and os.path.isfile(exe):
            os.chmod(exe, 0o755)
            r6 = run_cmd([exe], cwd=td)
            m_run = re.search(r"(\d+)\s+passed,\s+(\d+)\s+failed", r6.stdout)
            sub_p = int(m_run.group(1)) if m_run else 0
            sub_f = int(m_run.group(2)) if m_run else 1
            check(
                "execute --sandbox tests/test_gen_arena.spar",
                r6.returncode == 0 and sub_p >= 60 and sub_f == 0,
                r6.stdout.strip() or r6.stderr.strip(),
            )

        # 6. Cross-target compile verification
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            out_b = os.path.join(td, f"gen_arena_{tgt.replace('-', '_')}")
            rt = run_cmd([SPAR, "build", f"--target={tgt}", "tests/test_gen_arena.spar", "-o", out_b])
            check(f"cross-compile --target={tgt}", rt.returncode == 0 and os.path.isfile(out_b), rt.stderr.strip())

    print(f"test_gen_arena wrapper: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
