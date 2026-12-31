#!/usr/bin/env python3
"""
Suite #101 (Wave 17C — @agent:spar-os #8076731828 Linux Runtime Primitives):
  1. `pty_spawn` & `pty_spawn_fd` child signal-mask reset (`rt_sigprocmask(SIG_SETMASK, 0)`)
  2. `fd_fstat(fd: int, out_ints: [int]) int` (`allow fs.read`, `0 allow alloc`)
  3. `proc_kill(pid: int, sig: int) int` (`allow proc`, `0 allow alloc`, `pid > 1`, `sig in 1..64`)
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


def ok(name):
    global passed
    passed += 1
    print(f"  [PASS] {name}")


def fail(name, detail=""):
    global failed
    failed += 1
    print(f"  [FAIL] {name}: {detail}")


def run_spar(args, timeout=30):
    return subprocess.run([SPAR] + args, cwd=ROOT, capture_output=True, text=True, timeout=timeout)


def build_and_run(td, name, src, extra_flags=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    r = run_spar(["build", sp, "-o", bp] + (extra_flags or []))
    if r.returncode != 0:
        return False, f"build failed ({r.returncode}): {r.stdout}\n{r.stderr}", -1
    rr = subprocess.run([bp], capture_output=True, text=True, timeout=15)
    return True, rr.stdout, rr.returncode


def expect_diag(td, name, src, code, extra_flags=None, check_x64=True):
    sp = os.path.join(td, f"{name}.spar")
    bp_a = os.path.join(td, f"{name}_a64.bin")
    bp_x = os.path.join(td, f"{name}_x64.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    flags = extra_flags or []
    ra = run_spar(["build", sp, "-o", bp_a] + flags)
    out_a = ra.stdout + "\n" + ra.stderr
    if ra.returncode == 0 or code not in out_a:
        fail(f"{name} (native)", f"want {code}, rc={ra.returncode}, out={out_a[:220]}")
        return
    if check_x64:
        rx = run_spar(["build", sp, "-o", bp_x, "--target=x86_64"] + flags)
        out_x = rx.stdout + "\n" + rx.stderr
        if rx.returncode == 0 or code not in out_x:
            fail(f"{name} (x86_64)", f"want {code}, rc={rx.returncode}, out={out_x[:220]}")
            return
    ok(name)


def main():
    td = tempfile.mkdtemp(prefix="spar_wave17c_os_")
    try:
        print("=== Suite #101: Wave 17C Linux OS Primitives (sigmask reset, fd_fstat, proc_kill) ===")

        # ------------------------------------------------------------------
        # 1. fd_fstat: exact match against os.stat + edge cases + --sandbox
        # ------------------------------------------------------------------
        probe_file = os.path.join(td, "probe.dat")
        with open(probe_file, "wb") as f:
            f.write(b"0123456789abcdef_wave17c!")
        os.chmod(probe_file, 0o640)
        st_py = os.stat(probe_file)

        fstat_src = f"""
allow stdout, fs.read, alloc

const RO_BUF: [int] = [0, 0, 0, 0, 0]

fn fstat_aliased(fd: int, buf: [int]) int {{
    return fd_fstat(fd, buf)
}}

run {{
    fd = fd_open_ro_nofollow("{probe_file}")
    out = [0, 0, 0, 0, 0]
    rc = fd_fstat(fd, out)
    print(rc)
    print(out[0])
    print(out[1])
    print(out[2])
    print(out[3])
    print(out[4])
    # Arena-allocated [int] must also work (header [-8] == 0x8000... | cap != 0x8000...)
    arena {{
        abuf = ints_new(5)
        for i in 0..5 {{ push(abuf, 0) }}
        arc = fd_fstat(fd, abuf)
        print(arc)
        print(abuf[4])
    }}
    # Negative runtime edge cases (including 64-bit truncation & aliased const [int] defense-in-depth)
    print(fd_fstat(-1, out))
    print(fd_fstat(4294967296, out))
    print(fd_fstat(2147483648, out))
    print(fd_fstat(-9223372036854775807 - 1, out))
    print(fd_fstat(99999, out))
    small = [0, 0, 0, 0]
    print(fd_fstat(fd, small))
    print(fstat_aliased(fd, RO_BUF))
}}
"""
        want_fstat = (
            f"0\n{st_py.st_dev}\n{st_py.st_ino}\n{st_py.st_mode}\n{st_py.st_uid}\n{st_py.st_size}\n"
            f"0\n{st_py.st_size}\n"
            "-9\n-9\n-9\n-9\n-9\n-22\n-22\n"
        )
        for label, flags in [("01_fd_fstat_default", []), ("02_fd_fstat_sandbox", ["--sandbox"])]:
            b_ok, out, rc = build_and_run(td, label, fstat_src, flags)
            if b_ok and rc == 0 and out == want_fstat:
                ok(label)
            else:
                fail(label, f"b_ok={b_ok}, rc={rc}, got={out!r}, want={want_fstat!r}")

        # Verify fd_fstat requires ONLY fs.read (0 alloc effect) via spar inspect --json
        sp_fa = os.path.join(td, "03_fd_fstat_zero_alloc.spar")
        with open(sp_fa, "w", encoding="utf-8") as f:
            f.write("""
allow fs.read
fn check_fd(fd: int, out: [int]) int {
    return fd_fstat(fd, out)
}
run { }
""")
        ri = run_spar(["inspect", "--json", sp_fa])
        if ri.returncode == 0 and '"fs.read"' in ri.stdout and '"alloc"' not in ri.stdout:
            ok("03_fd_fstat_zero_alloc_effect")
        else:
            fail("03_fd_fstat_zero_alloc_effect", f"rc={ri.returncode}, out={ri.stdout[:240]}")

        # ------------------------------------------------------------------
        # 2. pty_spawn & pty_spawn_fd child signal mask reset (SigBlk == 0)
        # ------------------------------------------------------------------
        # Helper child binary written in Spar that prints its own SigBlk line from /proc/self/status
        child_sp = os.path.join(td, "sigblk_child.spar")
        child_bin = os.path.join(td, "sigblk_child")
        with open(child_sp, "w", encoding="utf-8") as f:
            f.write("""
allow stdout, fs.read, alloc
run {
    s = fs_read("/proc/self/status")
    lines = str_split(s, "\\n")
    for i in 0..len(lines) {
        if str_starts_with(lines[i], "SigBlk:") {
            print(lines[i])
        }
    }
}
""")
        rc_cb = run_spar(["build", child_sp, "-o", child_bin])
        if rc_cb.returncode != 0:
            fail("04_build_sigblk_child", f"{rc_cb.stdout}\n{rc_cb.stderr}")
        else:
            ok("04_build_sigblk_child")

        sigmask_src = f"""
allow stdout, fs.read, proc, alloc

run {{
    # Block SIGINT (2 -> bit 1) and SIGTERM (15 -> bit 14) in parent via signalfd_open
    sfd = signalfd_open((1 << 1) | (1 << 14))
    if sfd < 0 {{ print("sfd_err") }}
    # Verify parent itself has non-zero SigBlk
    ps = fs_read("/proc/self/status")
    if str_contains(ps, "SigBlk:\\t0000000000004002") {{
        print("parent_blocked_ok")
    }} else {{
        print("parent_unexpected")
    }}
    # Spawn child via pty_spawn_fd with slave_fd == -1 (inherits stdout)
    efd = fd_open_ro_nofollow("{child_bin}")
    pid1 = pty_spawn_fd(-1, efd, ["{child_bin}"], ["PATH=/usr/bin:/bin"])
    if pid1 > 1 {{
        st1 = proc_waitpid(pid1, 0)
        if (st1 >> 16) == pid1 and (st1 & 65535) == 0 {{ print("pfd_ok") }} else {{ print("pfd_bad") }}
    }} else {{
        print("pfd_spawn_err")
    }}
    # Spawn child via pty_spawn with real PTY master/slave
    fds = [0, 0]
    prc = pty_open(24, 80, fds)
    if prc == 0 {{
        pid2 = pty_spawn(fds[1], "{child_bin}", ["{child_bin}"], ["PATH=/usr/bin:/bin"])
        if pid2 > 1 {{
            _ = proc_waitpid(pid2, 0)
            buf = bytes_new(256)
            nr = fd_read(fds[0], buf, 256)
            if nr > 0 and str_contains(bytes_take_str(buf), "SigBlk:\\t0000000000000000") {{
                print("pty_unblocked_ok")
            }} else {{
                print("pty_bad")
            }}
        }} else {{
            print("pty_spawn_err")
        }}
    }}
}}
"""
        want_sig = "parent_blocked_ok\nSigBlk:\t0000000000000000\npfd_ok\npty_unblocked_ok\n"
        for label, flags in [("05_child_sigmask_reset_default", []), ("06_child_sigmask_reset_sandbox", ["--sandbox"])]:
            b_ok, out, rc = build_and_run(td, label, sigmask_src, flags)
            if b_ok and rc == 0 and out == want_sig:
                ok(label)
            else:
                fail(label, f"b_ok={b_ok}, rc={rc}, got={out!r}, want={want_sig!r}")

        # ------------------------------------------------------------------
        # 3. proc_kill: live SIGTERM delivery + fail-closed bounds + scoped proc
        # ------------------------------------------------------------------
        sleeper_sp = os.path.join(td, "sleeper_child.spar")
        sleeper_bin = os.path.join(td, "sleeper_child")
        with open(sleeper_sp, "w", encoding="utf-8") as f:
            f.write("""
allow clock
run {
    sleep_ns(10000000000)
}
""")
        rc_sb = run_spar(["build", sleeper_sp, "-o", sleeper_bin])
        if rc_sb.returncode != 0:
            fail("07_build_sleeper_child", f"{rc_sb.stdout}\n{rc_sb.stderr}")
        else:
            ok("07_build_sleeper_child")

        kill_src = f"""
allow stdout, fs.read, proc, alloc

run {{
    # Block SIGTERM in parent first to prove child ALSO receives SIGTERM after sigmask reset!
    _ = signalfd_open(1 << 14)
    # Fail-closed boundary validation
    print(proc_kill(1, 15))
    print(proc_kill(0, 15))
    print(proc_kill(-1, 15))
    print(proc_kill(-999, 15))
    print(proc_kill(4294967296, 15))
    print(proc_kill(4294967297, 15))
    print(proc_kill(2147483648, 15))
    print(proc_kill(-4294967295, 15))
    print(proc_kill(-9223372036854775807 - 1, 15))
    print(proc_kill(999999, 0))
    print(proc_kill(999999, -1))
    print(proc_kill(999999, 65))
    print(proc_kill(999999, 4294967311))
    # Spawn sleeper and terminate with SIGTERM (15)
    efd = fd_open_ro_nofollow("{sleeper_bin}")
    pid = pty_spawn_fd(-1, efd, ["{sleeper_bin}"], ["PATH=/usr/bin:/bin"])
    if pid > 1 {{
        kr = proc_kill(pid, 15)
        print(kr)
        wst = proc_waitpid(pid, 0)
        # Linux waitpid status for signal 15 termination: (wst & 0x7F) == 15
        print(wst & 127)
    }} else {{
        print("spawn_fail")
    }}
}}
"""
        want_kill = "-22\n-22\n-22\n-22\n-22\n-22\n-22\n-22\n-22\n-22\n-22\n-22\n-22\n0\n15\n"
        for label, flags in [("08_proc_kill_live_default", []), ("09_proc_kill_live_sandbox", ["--sandbox"])]:
            b_ok, out, rc = build_and_run(td, label, kill_src, flags)
            if b_ok and rc == 0 and out == want_kill:
                ok(label)
            else:
                fail(label, f"b_ok={b_ok}, rc={rc}, got={out!r}, want={want_kill!r}")

        # Scoped allow proc("/bin/true") -> proc_kill fails closed with -13 (-EACCES)
        scoped_kill_src = """
allow stdout, proc("/bin/true")
run {
    print(proc_kill(99999, 15))
}
"""
        for label, flags in [("10_proc_kill_scoped_default", []), ("11_proc_kill_scoped_sandbox", ["--sandbox"])]:
            b_ok, out, rc = build_and_run(td, label, scoped_kill_src, flags)
            if b_ok and rc == 0 and out == "-13\n":
                ok(label)
            else:
                fail(label, f"b_ok={b_ok}, rc={rc}, got={out!r}, want='-13\\n'")

        # ------------------------------------------------------------------
        # 4. Compile-time security, effect, purity & type gates (a64 + x64)
        # ------------------------------------------------------------------
        expect_diag(td, "12_fd_fstat_missing_cap_E0401", "allow alloc\nrun { a = [0,0,0,0,0]; _ = fd_fstat(0, a) }\n", "E0401")
        expect_diag(td, "13_fd_fstat_pure_fn_E0402", "allow fs.read, alloc\npure fn f(a: [int]) int { return fd_fstat(0, a) }\nrun { }\n", "E0402")
        expect_diag(td, "14_fd_fstat_tainted_fd_E0413", "allow fs.read, alloc\nrun { t = taint(\"0\"); a = [0,0,0,0,0]; _ = fd_fstat(t, a) }\n", "E0413")
        expect_diag(td, "15_fd_fstat_bad_arg_E0301", "allow fs.read, alloc\nrun { _ = fd_fstat(0, \"bad\") }\n", "E0301")
        expect_diag(td, "16_fd_fstat_secret_E0407", "allow fs.read, alloc\nrun { s = secret_new(8); a = [0,0,0,0,0]; _ = fd_fstat(s, a) }\n", "E0407")
        expect_diag(td, "17_proc_kill_missing_cap_E0401", "run { _ = proc_kill(2, 15) }\n", "E0401")
        expect_diag(td, "18_proc_kill_pure_fn_E0402", "allow proc\npure fn f() int { return proc_kill(2, 15) }\nrun { }\n", "E0402")
        expect_diag(td, "19_proc_kill_bad_arg_E0301", "allow proc\nrun { _ = proc_kill(\"2\", 15) }\n", "E0301")
        expect_diag(td, "20_proc_kill_secret_E0407", "allow proc, alloc\nrun { s = secret_new(8); _ = proc_kill(s, 15) }\n", "E0407")
        expect_diag(td, "21_proc_kill_tainted_E0413", "allow proc, alloc\nrun { t = taint(\"2\"); _ = proc_kill(t, 15) }\n", "E0413")
        expect_diag(td, "21b_fd_fstat_direct_const_E0501", "allow fs.read\nconst RO: [int] = [0,0,0,0,0]\nrun { _ = fd_fstat(0, RO) }\n", "E0501")
        expect_diag(td, "21c_fd_fstat_scope_denied_E0401", "allow stdout, fs.read, alloc\nrun { a = [0,0,0,0,0]; scope allow (stdout) { _ = fd_fstat(0, a) } }\n", "E0401")
        expect_diag(td, "21d_proc_kill_scope_denied_E0401", "allow stdout, proc\nrun { scope allow (stdout) { _ = proc_kill(2, 15) } }\n", "E0401")
        scope_ok_sp = os.path.join(td, "21e_scope_allow_ok.spar")
        scope_ok_bin = os.path.join(td, "21e_scope_allow_ok.bin")
        with open(scope_ok_sp, "w", encoding="utf-8") as f:
            f.write("allow fs.read, proc, alloc\nrun {\n    a = [0,0,0,0,0]\n    scope allow (fs.read) { _ = fd_fstat(0, a) }\n    scope allow (proc) { _ = proc_kill(1, 15) }\n}\n")
        rs_ok = run_spar(["build", scope_ok_sp, "-o", scope_ok_bin])
        if rs_ok.returncode == 0:
            ok("21e_scope_allow_ok")
        else:
            fail("21e_scope_allow_ok", f"rc={rs_ok.returncode}: {rs_ok.stdout}\n{rs_ok.stderr}")

        # ------------------------------------------------------------------
        # 5. Cross-target compilation (x86_64, macos-arm64, windows-x86_64, windows-arm64, wasm32)
        # ------------------------------------------------------------------
        x_sp = os.path.join(td, "22_cross.spar")
        with open(x_sp, "w", encoding="utf-8") as f:
            f.write("""
allow fs.read, proc, alloc
run {
    out = [0, 0, 0, 0, 0]
    _ = fd_fstat(0, out)
    _ = proc_kill(2, 15)
    _ = pty_spawn_fd(-1, 3, ["/bin/true"], ["PATH=/bin"])
}
""")
        for tgt in ["x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
            out_b = os.path.join(td, f"22_cross_{tgt}.bin")
            fl = ["--target=" + tgt]
            if tgt == "x86_64":
                fl.append("--sandbox")
            rx = run_spar(["build", x_sp, "-o", out_b] + fl)
            if rx.returncode == 0 and os.path.exists(out_b) and os.path.getsize(out_b) > 128:
                ok(f"22_cross_build_{tgt}")
            else:
                fail(f"22_cross_build_{tgt}", f"rc={rx.returncode}: {rx.stdout}\n{rx.stderr}")

        for wname, wsrc in [
            ("23_wasm32_fd_fstat_E0411", "allow fs.read, alloc\nrun { a = [0,0,0,0,0]; _ = fd_fstat(0, a) }\n"),
            ("24_wasm32_proc_kill_E0411", "allow proc\nrun { _ = proc_kill(2, 15) }\n"),
        ]:
            wsp = os.path.join(td, f"{wname}.spar")
            wout = os.path.join(td, f"{wname}.wasm")
            with open(wsp, "w", encoding="utf-8") as f:
                f.write(wsrc)
            rw = run_spar(["build", "--target=wasm32", wsp, "-o", wout])
            if rw.returncode != 0 and "E0411" in (rw.stdout + rw.stderr):
                ok(wname)
            else:
                fail(wname, f"rc={rw.returncode}, out={(rw.stdout+rw.stderr)[:200]}")

        # ------------------------------------------------------------------
        # 6. Binary floor invariance (680 / 928 / 568 B)
        # ------------------------------------------------------------------
        hsp = os.path.join(td, "hello_floor.spar")
        with open(hsp, "w", encoding="utf-8") as f:
            f.write('allow stdout\nrun { print("hello") }\n')
        for fname, fflags, want_sz in [
            ("25_floor_aarch64", ["--target=aarch64"], 680),
            ("25_floor_aarch64_sandbox", ["--target=aarch64", "--sandbox"], 928),
            ("25_floor_x86_64", ["--target=x86_64"], 568),
        ]:
            bp = os.path.join(td, f"{fname}.bin")
            r = run_spar(["build", hsp, "-o", bp] + fflags)
            sz = os.path.getsize(bp) if os.path.exists(bp) else -1
            if r.returncode == 0 and sz == want_sz:
                ok(f"{fname} ({sz} B == {want_sz} B)")
            else:
                fail(fname, f"rc={r.returncode}, got={sz} B, want={want_sz} B")

        # ------------------------------------------------------------------
        # 7. ISSUE-128: fs_list_dir & fs_list_dir_typed populate fs_last_errno()
        # ------------------------------------------------------------------
        empty_d = os.path.join(td, "i128_empty")
        noacc_d = os.path.join(td, "i128_noacc")
        file_p = os.path.join(td, "i128_reg.txt")
        sym_d = os.path.join(td, "i128_sym")
        miss_d = os.path.join(td, "i128_missing")
        os.mkdir(empty_d)
        os.mkdir(noacc_d)
        with open(file_p, "w", encoding="utf-8") as f:
            f.write("hi")
        os.symlink(empty_d, sym_d)
        os.chmod(noacc_d, 0o000)
        try:
            i128_src = f"""
allow stdout, fs.read, alloc
run {{
    a = fs_list_dir("{empty_d}")
    e1 = fs_last_errno()
    b = fs_list_dir("{noacc_d}")
    e2 = fs_last_errno()
    _ = fs_list_dir("{miss_d}")
    e3 = fs_last_errno()
    _ = fs_list_dir("{file_p}")
    e4 = fs_last_errno()
    _ = fs_list_dir("{sym_d}")
    e5 = fs_last_errno()
    t1 = fs_list_dir_typed("{empty_d}")
    te1 = fs_last_errno()
    t2 = fs_list_dir_typed("{noacc_d}")
    te2 = fs_last_errno()
    print(int_to_str(len(a)) + "," + int_to_str(e1) + "," + int_to_str(len(b)) + "," + int_to_str(e2) + "," + int_to_str(e3) + "," + int_to_str(e4) + "," + int_to_str(e5) + "," + int_to_str(len(t1)) + "," + int_to_str(te1) + "," + int_to_str(len(t2)) + "," + int_to_str(te2))
}}
"""
            b_ok, out128, rc128 = build_and_run(td, "26_issue128_list_dir_errno", i128_src, [])
            vals = [int(x) for x in out128.strip().split(",")] if (b_ok and rc128 == 0 and out128.strip()) else []
            # Note: under root (euid==0), chmod 000 dir may still be readable; check non-root EACCES=13!
            want_e2 = 0 if os.geteuid() == 0 else 13
            if len(vals) == 11 and vals[0:4] == [0, 0, 0, want_e2] and vals[4] == 2 and vals[5] == 20 and vals[6] in (20, 40) and vals[7:11] == [0, 0, 0, want_e2]:
                ok(f"26_issue128_fs_list_dir_errno ({out128.strip()})")
            else:
                fail("26_issue128_fs_list_dir_errno", f"b_ok={b_ok}, rc={rc128}, got={out128!r}")
            # Cross-build x86_64 & macos-arm64 with fs_list_dir + fs_last_errno
            i128_sp = os.path.join(td, "26_issue128_list_dir_errno.spar")
            for xt in ["x86_64", "macos-arm64"]:
                rx = run_spar(["build", f"--target={xt}", i128_sp, "-o", os.path.join(td, f"i128_{xt}")])
                if rx.returncode == 0:
                    ok(f"26b_issue128_cross_{xt}")
                else:
                    fail(f"26b_issue128_cross_{xt}", f"rc={rx.returncode}: {rx.stdout}\n{rx.stderr}")
        finally:
            os.chmod(noacc_d, 0o755)

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSuite #101 summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
