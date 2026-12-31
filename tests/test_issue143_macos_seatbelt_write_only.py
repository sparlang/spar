#!/usr/bin/env python3
"""Regression test for ISSUE-143: macOS Seatbelt --sandbox write-only fs_write_nofollow.

Verifies that declaring `allow fs.write` (unscoped or scoped) without `allow fs.read`
emits metadata-only `(allow file-read-metadata ...)` in the embedded Seatbelt SBPL
profile when `fs_write_nofollow` / `fs_write_nofollow_mode` / `fs_create_excl_nofollow`
is used, without granting any `file-read-data` or blanket `file-read*` capability.
"""

import os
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
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}: {detail}")


def main():
    env = dict(os.environ, SPAR_HOME=ROOT)
    with tempfile.TemporaryDirectory(prefix="spar_issue143_") as td:
        # 1. Unscoped write-only fs_write_nofollow
        p1 = os.path.join(td, "w_unscoped.spar")
        b1 = os.path.join(td, "w_unscoped")
        with open(p1, "w", encoding="utf-8") as f:
            f.write(
                'allow stdout, fs.write, alloc\n'
                'run {\n'
                '    b = bytes_new(4)\n'
                '    bytes_push_str(b, "hi")\n'
                '    rc = fs_write_nofollow("/private/tmp/spar_i143_a", b)\n'
                '    print(rc)\n'
                '}\n'
            )
        r1 = subprocess.run(
            [SPAR, "build", "--target=macos-arm64", "--sandbox", p1, "-o", b1],
            env=env,
            capture_output=True,
            text=True,
        )
        check("build unscoped write-only macos-arm64 --sandbox", r1.returncode == 0, r1.stderr)
        if r1.returncode == 0:
            raw1 = open(b1, "rb").read()
            check("unscoped emits (allow file-write*)(allow file-read-metadata)", b"(allow file-write*)(allow file-read-metadata)" in raw1)
            check("unscoped does NOT grant blanket (allow file-read*)", b"(allow file-read*)" not in raw1)
            check("unscoped does NOT grant file-read-data", b"file-read-data" not in raw1)

        # 2. Scoped write-only fs_write_nofollow
        p2 = os.path.join(td, "w_scoped.spar")
        b2 = os.path.join(td, "w_scoped")
        with open(p2, "w", encoding="utf-8") as f:
            f.write(
                'allow stdout, alloc\n'
                'allow fs.write("/tmp/spar_i143_out")\n'
                'run {\n'
                '    b = bytes_new(4)\n'
                '    bytes_push_str(b, "hi")\n'
                '    rc = fs_write_nofollow("/tmp/spar_i143_out/x", b)\n'
                '    print(rc)\n'
                '}\n'
            )
        r2 = subprocess.run(
            [SPAR, "build", "--target=macos-arm64", "--sandbox", p2, "-o", b2],
            env=env,
            capture_output=True,
            text=True,
        )
        check("build scoped write-only macos-arm64 --sandbox", r2.returncode == 0, r2.stderr)
        if r2.returncode == 0:
            raw2 = open(b2, "rb").read()
            check(
                "scoped emits subpath file-read-metadata",
                b'(allow file-write* (subpath "/tmp/spar_i143_out"))(allow file-read-metadata (subpath "/tmp/spar_i143_out"))' in raw2,
            )
            check(
                "scoped emits /private alias subpath file-read-metadata",
                b'(allow file-write* (subpath "/private/tmp/spar_i143_out"))(allow file-read-metadata (subpath "/private/tmp/spar_i143_out"))' in raw2,
            )
            check("scoped does NOT leak blanket (allow file-read-metadata)", b"(allow file-read-metadata)" not in raw2)
            check("scoped does NOT grant file-read-data", b"file-read-data" not in raw2)

        # 3. Minimal hello (no fs.write) unaffected
        p3 = os.path.join(td, "hello.spar")
        b3 = os.path.join(td, "hello")
        with open(p3, "w", encoding="utf-8") as f:
            f.write('allow stdout\nrun {\n    print("hello")\n}\n')
        r3 = subprocess.run(
            [SPAR, "build", "--target=macos-arm64", "--sandbox", p3, "-o", b3],
            env=env,
            capture_output=True,
            text=True,
        )
        check("minimal macos --sandbox hello builds & stays <= 34000 B", r3.returncode == 0 and os.path.getsize(b3) <= 34000)

    print(f"test_issue143_macos_seatbelt_write_only: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
