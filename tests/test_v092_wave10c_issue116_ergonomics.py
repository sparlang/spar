#!/usr/bin/env python3
"""Suite #90: v0.9.2 Wave 10C — ISSUE-116 fs_last_errno() + Raw Strings + Comma Allow + spar fix."""
import os
import platform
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
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}: {detail}")


def run_cmd(args, cwd=None, timeout=30):
    return subprocess.run(args, cwd=cwd or ROOT, capture_output=True, text=True, timeout=timeout)


def main():
    td = tempfile.mkdtemp(prefix="spar_w10c_")
    try:
        # ------------------------------------------------------------------
        # 1. ISSUE-116: fs_last_errno() across all error cases + --sandbox
        # ------------------------------------------------------------------
        p_empty = os.path.join(td, "empty_ok.txt")
        p_data = os.path.join(td, "hello.txt")
        p_noacc = os.path.join(td, "empty_000.txt")
        p_link = os.path.join(td, "sym.txt")
        p_dir = os.path.join(td, "adir")
        p_miss = os.path.join(td, "does_not_exist.txt")
        p_big = os.path.join(td, "big.txt")

        open(p_empty, "wb").close()
        open(p_data, "wb").write(b"hello")
        open(p_noacc, "wb").close()
        os.chmod(p_noacc, 0o000)
        os.symlink(p_empty, p_link)
        os.mkdir(p_dir)
        open(p_big, "wb").write(b"A" * 64)

        is_root = hasattr(os, "geteuid") and os.geteuid() == 0

        src_errno = f'''allow stdout, alloc 1MB, fs.read("{td}")

run {{
    # Missing file -> -1, ENOENT (2)
    b_miss = fs_read_nofollow("{p_miss}", 1024)
    print("miss:" + int_to_str(len(b_miss)) + ":" + int_to_str(fs_last_errno()))

    # 0-byte readable file clears prior errno back to 0!
    b_emp = fs_read_nofollow("{p_empty}", 1024)
    print("empty:" + int_to_str(len(b_emp)) + ":" + int_to_str(fs_last_errno()))

    # Symlink -> -2, ELOOP (40)
    b_lnk = fs_read_nofollow("{p_link}", 1024)
    print("link:" + int_to_str(len(b_lnk)) + ":" + int_to_str(fs_last_errno()))

    # Directory -> -3, EISDIR (21)
    b_dir = fs_read_nofollow("{p_dir}", 1024)
    print("dir:" + int_to_str(len(b_dir)) + ":" + int_to_str(fs_last_errno()))

    # Oversize -> -4, EFBIG (27)
    b_big = fs_read_nofollow("{p_big}", 16)
    print("big:" + int_to_str(len(b_big)) + ":" + int_to_str(fs_last_errno()))

    # Invalid args (negative max_bytes) -> -1, EINVAL (22)
    b_inv = fs_read_nofollow("{p_empty}", -1)
    print("inv:" + int_to_str(len(b_inv)) + ":" + int_to_str(fs_last_errno()))

    # Non-empty valid read clears errno -> 5, 0
    b_ok = fs_read_nofollow("{p_data}", 1024)
    print("ok:" + int_to_str(len(b_ok)) + ":" + int_to_str(fs_last_errno()))

    # 0-byte chmod 0000 -> -1, EACCES (13) (when non-root)
    b_no = fs_read_nofollow("{p_noacc}", 1024)
    print("noacc:" + int_to_str(len(b_no)) + ":" + int_to_str(fs_last_errno()))
}}
'''
        f_errno = os.path.join(td, "errno_test.spar")
        open(f_errno, "w").write(src_errno)
        bin_errno = os.path.join(td, "errno_test")
        rb = run_cmd([SPAR, "build", "--sandbox", f_errno, "-o", bin_errno])
        check("ISSUE-116: build --sandbox with comma allow + fs_last_errno", rb.returncode == 0, rb.stdout + rb.stderr)
        if rb.returncode == 0:
            rr = run_cmd([bin_errno])
            lines = [ln.strip() for ln in rr.stdout.strip().splitlines()]
            expected_prefix = [
                "miss:-1:2",
                "empty:0:0",
                "link:-2:40",
                "dir:-3:21",
                "big:-4:27",
                "inv:-1:22",
                "ok:5:0",
            ]
            check("ISSUE-116: exact errno codes under --sandbox", rr.returncode == 0 and lines[:7] == expected_prefix, f"rc={rr.returncode} lines={lines}")
            if not is_root:
                check("ISSUE-116: 0-byte chmod 0000 -> -1 and EACCES(13)", len(lines) >= 8 and lines[7] == "noacc:-1:13", f"lines={lines}")
            else:
                check("ISSUE-116: root skip chmod 0000 check", True)

        # Standalone fs_last_errno() without fs_read_nofollow (ensures .bss mapped)
        f_solo = os.path.join(td, "errno_solo.spar")
        open(f_solo, "w").write("allow stdout, fs.read\nrun {\n    print(fs_last_errno())\n}\n")
        rs = run_cmd([SPAR, "run", f_solo])
        check("ISSUE-116: standalone fs_last_errno() without alloc returns 0", rs.returncode == 0 and rs.stdout.strip() == "0", rs.stdout + rs.stderr)

        # Capability/purity/wasm32 gates for fs_last_errno()
        f_nocap = os.path.join(td, "errno_nocap.spar")
        open(f_nocap, "w").write("allow stdout\nrun {\n    print(fs_last_errno())\n}\n")
        rnc = run_cmd([SPAR, "check", f_nocap])
        check("ISSUE-116: fs_last_errno() requires allow fs.read (E0401)", rnc.returncode != 0 and "E0401" in (rnc.stdout + rnc.stderr), rnc.stdout + rnc.stderr)

        f_pure = os.path.join(td, "errno_pure.spar")
        open(f_pure, "w").write("allow fs.read\npure fn bad() int {\n    return fs_last_errno()\n}\nrun {\n    _x = bad()\n}\n")
        rp = run_cmd([SPAR, "check", f_pure])
        check("ISSUE-116: fs_last_errno() rejected in pure fn (E0402)", rp.returncode != 0 and "E0402" in (rp.stdout + rp.stderr), rp.stdout + rp.stderr)

        f_wasm = os.path.join(td, "errno_wasm.spar")
        open(f_wasm, "w").write("allow fs.read\nrun {\n    _e = fs_last_errno()\n}\n")
        rw = run_cmd([SPAR, "build", "--target=wasm32", f_wasm, "-o", os.path.join(td, "e.wasm")])
        check("ISSUE-116: fs_last_errno() fail-closed E0411 on wasm32", rw.returncode != 0 and "E0411" in (rw.stdout + rw.stderr), rw.stdout + rw.stderr)

        # 5-target cross-build verification for fs_read_nofollow + fs_last_errno
        f_x5 = os.path.join(td, "errno_x5.spar")
        open(f_x5, "w").write('allow stdout, alloc 1MB, fs.read\nrun {\n    _b = fs_read_nofollow("missing.txt", 128)\n    print(fs_last_errno())\n}\n')
        x5_ok = True
        x5_err = ""
        for tgt in ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
            outp = os.path.join(td, f"x5_{tgt}.bin")
            rx = run_cmd([SPAR, "build", f"--target={tgt}", f_x5, "-o", outp])
            if rx.returncode != 0 or not os.path.exists(outp) or os.path.getsize(outp) < 256:
                x5_ok = False
                x5_err += f"[{tgt}: rc={rx.returncode} {rx.stdout} {rx.stderr}] "
        check("ISSUE-116: 5-target cross-build (aarch64/x86_64/macos/win-x64/win-arm64)", x5_ok, x5_err)

        # ------------------------------------------------------------------
        # 2. Raw string literals r"..."
        # ------------------------------------------------------------------
        f_mod = os.path.join(td, "rawmod.spar")
        open(f_mod, "w").write('pure fn mod_raw() str {\n    return r"C:\\Users\\spar\\"\n}\n')
        f_raw = os.path.join(td, "raw_test.spar")
        open(f_raw, "w").write(
            'allow stdout, alloc 1MB\n'
            'use rawmod\n\n'
            'pure fn id<T>(v: T) T {\n'
            '    _r = r"generic\\{T}\\"\n'
            '    return v\n'
            '}\n\n'
            'run {\n'
            '    x = 42\n'
            '    a = r"\\d+\\s+\\w+"\n'
            '    b = r"hello {x} \\n\\t"\n'
            '    c = r"trailing\\"\n'
            '    d = "normal r\\"quoted\\" {x}"\n'
            '    e = mod_raw()\n'
            '    f = id<str>(r"gen\\ok")\n'
            '    print(a)\n'
            '    print(b)\n'
            '    print(c)\n'
            '    print(d)\n'
            '    print(e)\n'
            '    print(f)\n'
            '}\n'
        )
        rr_raw = run_cmd([SPAR, "run", f_raw])
        exp_raw = [
            r"\d+\s+\w+",
            r"hello {x} \n\t",
            "trailing\\",
            'normal r"quoted" 42',
            r"C:\Users\spar\\",
            r"gen\ok",
        ]
        # Fix python raw string trailing backslash expectation
        exp_raw[4] = "C:\\Users\\spar\\"
        got_raw = rr_raw.stdout.splitlines()
        check("Raw strings r\"...\": escapes, braces, trailing \\, modules, generics", rr_raw.returncode == 0 and got_raw == exp_raw, f"rc={rr_raw.returncode} got={got_raw} err={rr_raw.stderr}")

        # spar fmt preserves r"..." verbatim and is idempotent
        rf1 = run_cmd([SPAR, "fmt", "-w", f_raw])
        rf2 = run_cmd([SPAR, "fmt", "--check", f_raw])
        rr_raw2 = run_cmd([SPAR, "run", f_raw])
        check("Raw strings r\"...\": spar fmt idempotent & preserves semantics", rf1.returncode == 0 and rf2.returncode == 0 and rr_raw2.stdout.splitlines() == exp_raw, f"rf1={rf1.returncode} rf2={rf2.returncode} out={rr_raw2.stdout}")

        # Unterminated raw string rejected cleanly with E0101
        f_unterm = os.path.join(td, "raw_unterm.spar")
        open(f_unterm, "w").write('allow stdout\nrun {\n    s = r"unterminated\n}\n')
        ru = run_cmd([SPAR, "check", f_unterm])
        check("Raw strings r\"...\": unterminated rejected with E0101", ru.returncode != 0 and "E0101" in (ru.stdout + ru.stderr), ru.stdout + ru.stderr)

        # ------------------------------------------------------------------
        # 3. Comma-separated allow declarations
        # ------------------------------------------------------------------
        f_ca = os.path.join(td, "comma_allow.spar")
        open(f_ca, "w").write(
            'allow stdout, stderr, alloc 2MB, net.listen("127.0.0.1:*"), net.connect("127.0.0.1:8080")\n'
            'run {\n'
            '    b = bytes_new(16)\n'
            '    print(len(b))\n'
            '}\n'
        )
        rca = run_cmd([SPAR, "run", f_ca])
        check("Comma allow: multi-cap with alloc budget & scoped net runs", rca.returncode == 0 and rca.stdout.strip() == "0", rca.stdout + rca.stderr)

        # Comma allow still enforces scoped net E0410
        f_ca_bad = os.path.join(td, "comma_allow_bad.spar")
        open(f_ca_bad, "w").write(
            'allow stdout, net.connect("127.0.0.1:8080")\n'
            'run {\n'
            '    _fd = tcp_connect(9999)\n'
            '}\n'
        )
        rcab = run_cmd([SPAR, "check", f_ca_bad])
        check("Comma allow: scoped net E0410 still enforced", rcab.returncode != 0 and "E0410" in (rcab.stdout + rcab.stderr), rcab.stdout + rcab.stderr)

        # Comma allow enforces --max-allow E0409
        rcam = run_cmd([SPAR, "check", "--max-allow=stdout", f_ca])
        check("Comma allow: --max-allow E0409 enforced", rcam.returncode != 0 and "E0409" in (rcam.stdout + rcam.stderr), rcam.stdout + rcam.stderr)

        # --fix-safe must NOT delete multi-item comma allow line when one cap is unused
        f_fsafe = os.path.join(td, "comma_fixsafe.spar")
        open(f_fsafe, "w").write('allow stdout, stderr\nrun {\n    print("hi")\n}\n')
        rfs = run_cmd([SPAR, "check", "--fix-safe", f_fsafe])
        rfs_after = open(f_fsafe).read()
        check("Comma allow: --fix-safe never deletes shared comma allow line", rfs.returncode == 0 and "allow stdout, stderr" in rfs_after, f"rc={rfs.returncode} content={rfs_after!r}")

        # ------------------------------------------------------------------
        # 4. spar fix [--check] <file.spar>
        # ------------------------------------------------------------------
        f_fix = os.path.join(td, "needs_fix.spar")
        open(f_fix, "w").write(
            '# Demo comment with else if inside\n'
            'fn classify(x: int) str {\n'
            '  if x < 0 {\n'
            '    return "else if negative"\n'
            '  } else if x == 0 {\n'
            '    return r"else if zero"\n'
            '  } else   if x == 1 {\n'
            '    return "one"\n'
            '  } else {\n'
            '    return "many"\n'
            '  }\n'
            '}\n'
            'run {\n'
            '  b = bytes_new(8)\n'
            '  print(classify(0) + ":" + int_to_str(len(b)))\n'
            '}\n'
        )
        orig_fix_text = open(f_fix).read()
        rfx_chk = run_cmd([SPAR, "fix", "--check", f_fix])
        check("spar fix --check detects issues and does NOT modify file", rfx_chk.returncode == 1 and open(f_fix).read() == orig_fix_text, rfx_chk.stdout + rfx_chk.stderr)

        rfx_run = run_cmd([SPAR, "fix", f_fix])
        fixed_text = open(f_fix).read()
        check("spar fix repairs else if + missing allows + formats", rfx_run.returncode == 0 and "elif x == 0" in fixed_text and "elif x == 1" in fixed_text and "allow stdout" in fixed_text and "allow alloc" in fixed_text, f"rc={rfx_run.returncode} out={rfx_run.stdout} text={fixed_text}")
        check("spar fix preserves else if inside comments/strings/raw strings", "# Demo comment with else if inside" in fixed_text and '"else if negative"' in fixed_text and 'r"else if zero"' in fixed_text, fixed_text)

        rfx_chk2 = run_cmd([SPAR, "fix", "--check", f_fix])
        rfx_strict = run_cmd([SPAR, "check", "--strict", "--strict-fmt", f_fix])
        rfx_exec = run_cmd([SPAR, "run", f_fix])
        check("spar fix result passes --check, spar check --strict --strict-fmt, and runs", rfx_chk2.returncode == 0 and rfx_strict.returncode == 0 and rfx_exec.returncode == 0 and rfx_exec.stdout.strip() == "else if zero:0", f"chk2={rfx_chk2.returncode} strict={rfx_strict.returncode} ({rfx_strict.stdout}) exec={rfx_exec.stdout}")

        # spar fix must NEVER auto-grant high-privilege proc/ffi
        f_hi = os.path.join(td, "no_autoproc.spar")
        open(f_hi, "w").write('run {\n    _rc = proc_exec("echo", ["hi"])\n}\n')
        rhi = run_cmd([SPAR, "fix", f_hi])
        hi_text = open(f_hi).read()
        check("spar fix refuses to auto-grant high-privilege allow proc", "allow proc" not in hi_text, f"rc={rhi.returncode} text={hi_text}")

        # ------------------------------------------------------------------
        # 4b. Red-Team regressions (CRITICAL-1, HIGH-1..5, MEDIUM-1/4/5/6, LOW-4)
        # ------------------------------------------------------------------
        # CRITICAL-1: trailing \ and unbalanced { in raw strings before generics & json_decode<T>
        f_rt_c1 = os.path.join(td, "rt_c1_raw_gen.spar")
        open(f_rt_c1, "w").write(
            'allow stdout, alloc 1MB\n'
            'use std/json\n'
            'record Cfg {\n'
            '    pat = r"\\d+"\n'
            '}\n'
            'pure fn id<T>(v: T) T {\n'
            '    return v\n'
            '}\n'
            'run {\n'
            '    c = r"trailing\\"\n'
            '    p = r"unbalanced{"\n'
            '    res = json_decode<Cfg>("\\{\\"pat\\":\\"ok\\"\\}") catch _e { Cfg(pat: "err") }\n'
            '    print(id<str>(c) + "|" + id<str>(p) + "|" + res.pat)\n'
            '}\n'
        )
        rc1 = run_cmd([SPAR, "run", f_rt_c1])
        check("RT CRITICAL-1: raw trailing \\ & unbalanced { before generics + json_decode<T>", rc1.returncode == 0 and rc1.stdout.strip() == "trailing\\|unbalanced{|ok", f"rc={rc1.returncode} out={rc1.stdout} err={rc1.stderr}")

        # HIGH-1 & MEDIUM-6: trailing comma, missing comma, unknown capability in allow rejected
        f_rt_h1a = os.path.join(td, "rt_h1_trail.spar")
        open(f_rt_h1a, "w").write('allow stdout,\nrun {\n    print("hi")\n}\n')
        rh1a = run_cmd([SPAR, "check", f_rt_h1a])
        check("RT HIGH-1: trailing comma in allow rejected (never swallows run {})", rh1a.returncode != 0 and "E0101" in (rh1a.stdout + rh1a.stderr), rh1a.stdout + rh1a.stderr)

        f_rt_m6a = os.path.join(td, "rt_m6_bogus.spar")
        open(f_rt_m6a, "w").write('allow stdout, bogus_cap\nrun {\n    print("hi")\n}\n')
        rm6a = run_cmd([SPAR, "check", f_rt_m6a])
        check("RT MEDIUM-6: unknown capability in allow rejected with E0410", rm6a.returncode != 0 and "E0410" in (rm6a.stdout + rm6a.stderr), rm6a.stdout + rm6a.stderr)

        f_rt_m6b = os.path.join(td, "rt_m6_nocomma.spar")
        open(f_rt_m6b, "w").write('allow stdout alloc\nrun {\n    print("hi")\n}\n')
        rm6b = run_cmd([SPAR, "check", f_rt_m6b])
        check("RT MEDIUM-6: missing comma in allow rejected with E0101", rm6b.returncode != 0 and "E0101" in (rm6b.stdout + rm6b.stderr), rm6b.stdout + rm6b.stderr)

        # HIGH-2: spar fix respects --max-allow ceiling
        f_rt_h2 = os.path.join(td, "rt_h2_maxallow.spar")
        open(f_rt_h2, "w").write('run {\n    print("hi")\n    _r = fs_write_file("/tmp/nope", bytes_new(4))\n}\n')
        rh2 = run_cmd([SPAR, "fix", "--max-allow=stdout", f_rt_h2])
        h2_txt = open(f_rt_h2).read()
        check("RT HIGH-2: spar fix --max-allow=stdout never inserts allow fs.write", rh2.returncode == 0 and "allow stdout" in h2_txt and "allow fs.write" not in h2_txt, f"rc={rh2.returncode} txt={h2_txt}")

        # HIGH-3: spar fix preserves multi-line allow(...) without splitting it
        f_rt_h3 = os.path.join(td, "rt_h3_multiline.spar")
        open(f_rt_h3, "w").write(
            'allow fs.read(\n'
            '    "/tmp"\n'
            ')\n'
            'run {\n'
            '    print("ok")\n'
            '    _e = fs_last_errno()\n'
            '}\n'
        )
        rh3 = run_cmd([SPAR, "fix", f_rt_h3])
        rh3_chk = run_cmd([SPAR, "check", f_rt_h3])
        check("RT HIGH-3: spar fix preserves multi-line allow(...) cleanly", rh3.returncode == 0 and rh3_chk.returncode == 0, f"fix={rh3.returncode} chk={rh3_chk.returncode} ({rh3_chk.stdout}) txt={open(f_rt_h3).read()}")

        # HIGH-4: spar fix fixes missing allow in library files (no run {}) and example {} blocks
        f_rt_h4 = os.path.join(td, "rt_h4_lib.spar")
        open(f_rt_h4, "w").write('fn greet() {\n    print("hi")\n}\n')
        rh4 = run_cmd([SPAR, "fix", f_rt_h4])
        rh4_chk = run_cmd([SPAR, "check", f_rt_h4])
        check("RT HIGH-4: spar fix adds missing allow in library file (no run {})", rh4.returncode == 0 and "allow stdout" in open(f_rt_h4).read() and rh4_chk.returncode == 0, f"fix={rh4.returncode} chk={rh4_chk.returncode} ({rh4_chk.stdout})")

        # HIGH-5: spar fix handles r"...\" inside {interp} without desync
        f_rt_h5 = os.path.join(td, "rt_h5_interp_raw.spar")
        open(f_rt_h5, "w").write(
            'allow stdout\n'
            'run {\n'
            '    s = "{r"\\"}"\n'
            '    x = 1\n'
            '    if x == 0 {\n'
            '        print(s)\n'
            '    } else if x == 1 {\n'
            '        print("else if literal")\n'
            '    }\n'
            '}\n'
        )
        rh5 = run_cmd([SPAR, "fix", f_rt_h5])
        h5_txt = open(f_rt_h5).read()
        check("RT HIGH-5: spar fix handles r\"...\\\" inside {interp} cleanly", rh5.returncode == 0 and "elif x == 1" in h5_txt and '"else if literal"' in h5_txt, f"rc={rh5.returncode} txt={h5_txt}")

        # MEDIUM-1: fs_last_errno(1) rejects extra argument with E0311
        f_rt_m1 = os.path.join(td, "rt_m1_arity.spar")
        open(f_rt_m1, "w").write('allow stdout, fs.read\nrun {\n    print(fs_last_errno(1))\n}\n')
        rm1 = run_cmd([SPAR, "check", f_rt_m1])
        check("RT MEDIUM-1: fs_last_errno(1) rejected with E0311", rm1.returncode != 0 and "E0311" in (rm1.stdout + rm1.stderr), rm1.stdout + rm1.stderr)

        # MEDIUM-4: spar fix refuses to overwrite syntactically broken file
        f_rt_m4 = os.path.join(td, "rt_m4_broken.spar")
        broken_src = 'allow stdout\nrun {\n    s = r"unterminated\n}\n'
        open(f_rt_m4, "w").write(broken_src)
        rm4 = run_cmd([SPAR, "fix", f_rt_m4])
        check("RT MEDIUM-4: spar fix refuses to clobber syntax-broken file", rm4.returncode != 0 and open(f_rt_m4).read() == broken_src and "E0101" in (rm4.stdout + rm4.stderr), f"rc={rm4.returncode} out={rm4.stdout}")

        # ------------------------------------------------------------------
        # 5. Binary floor preservation (0 B bloat)
        # ------------------------------------------------------------------
        f_hi0 = os.path.join(td, "hello.spar")
        open(f_hi0, "w").write('allow stdout\nrun {\n    print("hello")\n}\n')
        b_a64 = os.path.join(td, "hello_a64")
        b_x64 = os.path.join(td, "hello_x64")
        ra = run_cmd([SPAR, "build", "--target=aarch64", f_hi0, "-o", b_a64])
        rx = run_cmd([SPAR, "build", "--target=x86_64", f_hi0, "-o", b_x64])
        check("Binary floors preserved: 680 B (aarch64) & 568 B (x86_64)", ra.returncode == 0 and rx.returncode == 0 and os.path.getsize(b_a64) == 680 and os.path.getsize(b_x64) == 568, f"a64={os.path.getsize(b_a64) if os.path.exists(b_a64) else -1} x64={os.path.getsize(b_x64) if os.path.exists(b_x64) else -1}")

    finally:
        for p in [os.path.join(td, "empty_000.txt")]:
            if os.path.exists(p):
                os.chmod(p, 0o644)
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSuite #90 (Wave 10C): {passed} PASS, {failed} FAIL")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
