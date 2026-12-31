#!/usr/bin/env python3
"""Wave 13D Regression Suite: `sys_geteuid()` and zero-alloc `fs_lstat_uid(path)` across all targets."""
from __future__ import annotations
import os
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOST_OS = platform.system().lower()
HOST_ARCH = platform.machine().lower()
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar.exe" if HOST_OS == "windows" else "spar"))


def run(cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def main():
    passed = 0
    failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
        else:
            failed += 1
            print(f"  [FAIL] {name}" + (f" — {detail}" if detail else ""))

    td = tempfile.mkdtemp(prefix="spar_uid_test_")
    try:
        ext = ".exe" if HOST_OS == "windows" else ""

        # 1. sys_geteuid() native execution (0 allow other than stdout)
        p_uid = os.path.join(td, "euid.spar")
        b_uid = os.path.join(td, "euid" + ext)
        with open(p_uid, "w", encoding="utf-8") as f:
            f.write("allow stdout\nrun {\n    print(sys_geteuid())\n}\n")
        rb = run([SPAR, "build", p_uid, "-o", b_uid])
        rr = run([b_uid]) if rb.returncode == 0 else None
        want_euid = -38 if HOST_OS == "windows" else os.geteuid()
        check(
            "sys_geteuid() matches host euid with zero extra capabilities",
            rb.returncode == 0 and rr is not None and rr.returncode == 0 and rr.stdout.strip() == str(want_euid),
            f"want={want_euid}, got={rr.stdout.strip() if rr else rb.stdout + rb.stderr!r}",
        )

        # 2. sys_geteuid() works under Linux --sandbox AND preserves 928 B minimal --sandbox hello floor
        if HOST_OS == "linux":
            b_uid_sb = os.path.join(td, "euid_sb")
            rbs = run([SPAR, "build", "--sandbox", p_uid, "-o", b_uid_sb])
            rrs = run([b_uid_sb]) if rbs.returncode == 0 else None
            check(
                "sys_geteuid() succeeds inside Linux --sandbox Seccomp-BPF",
                rbs.returncode == 0 and rrs is not None and rrs.returncode == 0 and rrs.stdout.strip() == str(want_euid),
                f"rc={rrs.returncode if rrs else rbs.returncode}, out={rrs.stdout.strip() if rrs else ''!r}",
            )
            if HOST_ARCH in ("aarch64", "arm64"):
                p_hello = os.path.join(td, "hello.spar")
                b_hello_sb = os.path.join(td, "hello_sb")
                with open(p_hello, "w", encoding="utf-8") as f:
                    f.write('allow stdout\nrun {\n    print("hello")\n}\n')
                rh = run([SPAR, "build", "--sandbox", p_hello, "-o", b_hello_sb])
                sz = os.path.getsize(b_hello_sb) if os.path.exists(b_hello_sb) else -1
                check(
                    "Tree-shaken sys_geteuid preserves 928 B --sandbox hello floor",
                    rh.returncode == 0 and sz == 928,
                    f"{sz} B",
                )

        # 3. fs_lstat_uid(path): zero-alloc (allow stdout, allow fs.read ONLY!) + regular file, dir, "/", symlink, trailing '/', errors
        sample_file = os.path.join(td, "file.txt")
        with open(sample_file, "w", encoding="utf-8") as f:
            f.write("ok\n")
        sample_dir = os.path.join(td, "sub")
        os.makedirs(sample_dir, exist_ok=True)
        sym_dir = os.path.join(td, "sym_dir")
        if HOST_OS != "windows":
            os.symlink(sample_dir, sym_dir)
        missing_file = os.path.join(td, "does_not_exist")

        p_lsu = os.path.join(td, "lsu.spar")
        b_lsu = os.path.join(td, "lsu" + ext)
        with open(p_lsu, "w", encoding="utf-8") as f:
            f.write(
                f'allow stdout\nallow fs.read\nrun {{\n'
                f'    print(fs_lstat_uid("{sample_file}"))\n'
                f'    print(fs_lstat_uid("{sample_dir}"))\n'
                f'    print(fs_lstat_uid("/"))\n'
                f'    print(fs_lstat_uid("///"))\n'
                f'    print(fs_lstat_uid("{sym_dir}///"))\n'
                f'    print(fs_lstat_uid("{missing_file}"))\n'
                f'    print(fs_lstat_uid(""))\n'
                f'    print(fs_lstat_uid("/etc/passwd"))\n'
                f'}}\n'
            )
        rb = run([SPAR, "build", p_lsu, "-o", b_lsu])
        rr = run([b_lsu]) if rb.returncode == 0 else None
        if HOST_OS == "windows":
            want_lines = ["-38"] * 8
        else:
            want_lines = [
                str(os.lstat(sample_file).st_uid),
                str(os.lstat(sample_dir).st_uid),
                str(os.lstat("/").st_uid),
                str(os.lstat("/").st_uid),
                str(os.lstat(sym_dir).st_uid),
                "-2",
                "-22",
                str(os.lstat("/etc/passwd").st_uid) if os.path.exists("/etc/passwd") else "-2",
            ]
        got_lines = rr.stdout.strip().splitlines() if (rr and rr.returncode == 0) else []
        check(
            "fs_lstat_uid() zero-alloc (0 allow alloc) matches host st_uid & errnos",
            rb.returncode == 0 and rr is not None and rr.returncode == 0 and got_lines == want_lines,
            f"want={want_lines}, got={got_lines}",
        )

        # 4. fs_lstat_uid() embedded NUL (-22) & >4095 B path (-36) (POSIX)
        if HOST_OS != "windows":
            p_edge = os.path.join(td, "edge.spar")
            b_edge = os.path.join(td, "edge")
            with open(p_edge, "w", encoding="utf-8") as f:
                f.write(
                    'allow stdout\nallow fs.read\nallow alloc\nrun {\n'
                    '    b = bytes_new(8)\n'
                    '    bytes_push(b, 47)\n'
                    '    bytes_push(b, 0)\n'
                    '    bytes_push(b, 97)\n'
                    '    s_nul = bytes_take_str(b)\n'
                    '    print(fs_lstat_uid(s_nul))\n'
                    '    bl = bytes_new(4105)\n'
                    '    bytes_push(bl, 47)\n'
                    '    for i in 0..4094 { bytes_push(bl, 97) }\n'
                    '    s_4095 = bytes_take_str(bl)\n'
                    '    print(fs_lstat_uid(s_4095))\n'
                    '    bl2 = bytes_new(4105)\n'
                    '    bytes_push(bl2, 47)\n'
                    '    for i in 0..4095 { bytes_push(bl2, 97) }\n'
                    '    s_4096 = bytes_take_str(bl2)\n'
                    '    print(fs_lstat_uid(s_4096))\n'
                    '}\n'
                )
            rb = run([SPAR, "build", p_edge, "-o", b_edge])
            rr = run([b_edge]) if rb.returncode == 0 else None
            got_e = rr.stdout.strip().splitlines() if (rr and rr.returncode == 0) else []
            check(
                "fs_lstat_uid() rejects embedded NUL (-22), 4095 B passes copy_cpath (-36/-2), and 4096 B returns -36",
                rb.returncode == 0 and rr is not None and rr.returncode == 0 and len(got_e) == 3 and got_e[0] == "-22" and got_e[1] in ("-2", "-36") and got_e[2] == "-36",
                f"got={got_e}",
            )

            # 4b. Red-Team Critical-2 regression: interval prover must NOT elide bounds trap after fs_lstat_uid!
            p_iv = os.path.join(td, "iv_trap.spar")
            b_iv = os.path.join(td, "iv_trap")
            with open(p_iv, "w", encoding="utf-8") as f:
                f.write(
                    f'allow stdout\nallow fs.read\nallow alloc\nrun {{\n'
                    f'    arr = [10, 20, 30]\n'
                    f'    u = 1\n'
                    f'    u = fs_lstat_uid("{missing_file}")\n'
                    f'    print(arr[u])\n'
                    f'}}\n'
                )
            riv = run([SPAR, "build", p_iv, "-o", b_iv])
            rriv = run([b_iv]) if riv.returncode == 0 else None
            check(
                "Red-Team Critical-2: fs_lstat_uid clears interval prover state (arr[-2] traps 103)",
                riv.returncode == 0 and rriv is not None and rriv.returncode == 103,
                f"rc={rriv.returncode if rriv else riv.returncode}",
            )

        # 5. Linux --sandbox with scoped allow fs.read "<dir>" works with fs_lstat_uid
        if HOST_OS == "linux":
            p_sb = os.path.join(td, "lsu_sb.spar")
            b_sb = os.path.join(td, "lsu_sb")
            with open(p_sb, "w", encoding="utf-8") as f:
                f.write(f'allow stdout\nallow fs.read("{td}")\nrun {{\n    print(fs_lstat_uid("{sample_file}"))\n}}\n')
            rb = run([SPAR, "build", "--sandbox", p_sb, "-o", b_sb])
            rr = run([b_sb]) if rb.returncode == 0 else None
            check(
                "fs_lstat_uid() works inside Linux Landlock+Seccomp --sandbox",
                rb.returncode == 0 and rr is not None and rr.returncode == 0 and rr.stdout.strip() == str(os.lstat(sample_file).st_uid),
                f"rc={rr.returncode if rr else rb.returncode}, out={rr.stdout.strip() if rr else ''!r}",
            )
            # 5b. Red-Team Medium-1: allow proc --sandbox parent (without sys_geteuid) spawning child calling sys_geteuid
            p_par = os.path.join(td, "par_sb.spar")
            b_par = os.path.join(td, "par_sb")
            with open(p_par, "w", encoding="utf-8") as f:
                f.write(
                    f'allow stdout\nallow alloc\nallow proc("{b_uid_sb}")\nrun {{\n'
                    f'    lim = ints_new(2)\n'
                    f'    rco = ints_new(1)\n'
                    f'    out = proc_exec("{b_uid_sb}", ["{b_uid_sb}"], lim, rco)\n'
                    f'    print(out)\n'
                    f'}}\n'
                )
            rpar = run([SPAR, "build", "--sandbox", p_par, "-o", b_par])
            rrpar = run([b_par]) if rpar.returncode == 0 else None
            check(
                "Red-Team Medium-1: nested --sandbox child calling sys_geteuid succeeds under allow proc parent",
                rpar.returncode == 0 and rrpar is not None and rrpar.returncode == 0 and rrpar.stdout.strip() == str(want_euid),
                f"rc={rrpar.returncode if rrpar else rpar.returncode}, out={rrpar.stdout.strip() if rrpar else ''!r}",
            )

        # 6. Negative compile-time capability, purity, scope, taint, secret, and type proofs
        neg_cases = [
            ("E0401 missing allow fs.read", "E0401", 'allow stdout\nrun {\n    print(fs_lstat_uid("/"))\n}\n'),
            ("E0402 pure fn cannot call fs_lstat_uid", "E0402", 'allow stdout\nallow fs.read\npure fn bad() int { return fs_lstat_uid("/") }\nrun {\n    print(bad())\n}\n'),
            ("E0412 scope allow (stdout) rejects fs_lstat_uid", "E0412", 'allow stdout\nallow fs.read\nrun {\n    scope allow (stdout) {\n        print(fs_lstat_uid("/"))\n    }\n}\n'),
            ("E0413 Tainted<str> rejected by fs_lstat_uid", "E0413", 'allow stdout\nallow fs.read\nrun {\n    t = taint("/")\n    print(fs_lstat_uid(t))\n}\n'),
            ("E0407 Secret rejected by fs_lstat_uid", "E0407", 'allow stdout\nallow fs.read\nallow alloc\nrun {\n    s = secret_new("/")\n    print(fs_lstat_uid(s))\n}\n'),
            ("E0301 non-str arg rejected by fs_lstat_uid", "E0301", 'allow stdout\nallow fs.read\nrun {\n    print(fs_lstat_uid(42))\n}\n'),
            ("Red-Team High-1: E0402 pure fn cannot call sys_geteuid", "E0402", 'allow stdout\npure fn bad() int { return sys_geteuid() }\nrun {\n    print(bad())\n}\n'),
            ("Red-Team High-1: E0412 scope allow (stdout) rejects sys_geteuid", "E0412", 'allow stdout\nrun {\n    scope allow (stdout) {\n        print(sys_geteuid())\n    }\n}\n'),
            ("Red-Team High-1: E0503 parallel rejects sys_geteuid", "E0503", 'allow stdout\nrun {\n    x = 0\n    y = 0\n    parallel {\n        x = sys_geteuid()\n    } and {\n        y = 1\n    }\n    print(x + y)\n}\n'),
        ]
        for idx, (label, err_code, src) in enumerate(neg_cases):
            np = os.path.join(td, f"neg_{idx}.spar")
            with open(np, "w", encoding="utf-8") as f:
                f.write(src)
            rn = run([SPAR, "check", np])
            out = rn.stdout + rn.stderr
            check(f"Negative proof: {label}", rn.returncode != 0 and err_code in out, f"rc={rn.returncode}, want={err_code}")

        # 7. Cross-target builds (x86_64, macos-arm64, windows-x86_64, windows-arm64) + wasm32 E0411 fail-closed
        p_both = os.path.join(td, "both.spar")
        with open(p_both, "w", encoding="utf-8") as f:
            f.write('allow stdout\nallow fs.read\nrun {\n    print(sys_geteuid())\n    print(fs_lstat_uid("/"))\n}\n')
        for tgt, suf in [
            ("x86_64", "_x64"),
            ("macos-arm64", "_mac"),
            ("windows-x86_64", "_w64.exe"),
            ("windows-arm64", "_wa64.exe"),
        ]:
            ob = os.path.join(td, "both" + suf)
            rt = run([SPAR, "build", f"--target={tgt}", p_both, "-o", ob])
            ok = rt.returncode == 0 and os.path.exists(ob) and os.path.getsize(ob) > 128
            if tgt == "macos-arm64" and ok:
                raw = open(ob, "rb").read()
                ok = (b"_geteuid\x00" in raw) and (b"_lstat\x00" in raw)
            check(f"Cross-target build --target={tgt} (sys_geteuid + fs_lstat_uid)", ok, f"rc={rt.returncode}")

        for fn_name, src in [
            ("sys_geteuid", "allow stdout\nrun {\n    print(sys_geteuid())\n}\n"),
            ("fs_lstat_uid", 'allow stdout\nallow fs.read\nrun {\n    print(fs_lstat_uid("/"))\n}\n'),
        ]:
            wp = os.path.join(td, f"wasm_{fn_name}.spar")
            wo = os.path.join(td, f"wasm_{fn_name}.wasm")
            with open(wp, "w", encoding="utf-8") as f:
                f.write(src)
            rw = run([SPAR, "build", "--target=wasm32", wp, "-o", wo])
            out = rw.stdout + rw.stderr
            check(f"wasm32 fail-closed E0411 for {fn_name}", rw.returncode != 0 and "E0411" in out, f"rc={rw.returncode}")

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
