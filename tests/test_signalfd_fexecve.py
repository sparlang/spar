#!/usr/bin/env python3
"""Wave 16A Comprehensive Test Suite: signalfd_open, signalfd_read, fd_open_ro_nofollow, pty_spawn_fd.

Verifies:
1. Live Linux signal delivery via signalfd_open / signalfd_read (SIGCHLD, SIGUSR1, EAGAIN, SIGKILL/SIGSTOP masking, error bounds)
2. True zero-TOCTOU fd_open_ro_nofollow -> fd_read -> unlink/replace -> pty_spawn_fd(-1, ...) execution of original inode
3. Controlling PTY spawn via pty_open + pty_spawn_fd(slave_fd, exec_fd, argv, envp) and empty argv
4. Security regressions: symlink/dir-symlink -ELOOP (-40), dir -EISDIR (-21), regfile/ -ENOTDIR (-20),
   FIFO non-blocking -EINVAL (-22), empty/NUL -22, >4095B -36, 0-allow-alloc verification
5. pty_spawn_fd fail-closed scoped allow proc("...") -> -13 (-EACCES), bad fds, slave_fd == exec_fd, bad argv/envp, --trust count
6. --sandbox execution (direct + nested --sandbox child via ISSUE-099)
7. Diagnostics: E0401, E0402, E0412, E0407 (Secret), E0413 (Tainted), wasm32 E0411
8. Cross-target compilation (x86_64, macos-arm64, windows-x86_64, windows-arm64) & binary floor invariance
"""

import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
HOST_ARCH = platform.machine()
IS_LINUX = platform.system() == "Linux"

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}" + (f" :: {detail}" if detail else ""))


def build_spar(src_code, td, name, extra_args=None):
    src_path = os.path.join(td, f"{name}.spar")
    out_path = os.path.join(td, name)
    with open(src_path, "w", encoding="utf-8") as f:
        f.write(src_code)
    cmd = [SPAR, "build", src_path, "-o", out_path] + (extra_args or [])
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=30)
    return r, src_path, out_path


def run_bin(path, args=None, timeout=10):
    return subprocess.run([path] + (args or []), capture_output=True, text=True, timeout=timeout)


def main():
    td = tempfile.mkdtemp(prefix="spar_wave16a_")
    try:
        # 1. Helper binaries for zero-TOCTOU test
        helper_v1_src = """allow stdout, env, alloc

run {
    print("HELPER_V1_OK")
    if arg_count() > 1 {
        print("ARG1=" + arg_at(1))
    }
    v = env_get("SPAR_FD_KEY") or "MISSING"
    print("ENV=" + v)
}
"""
        helper_v2_src = """allow stdout

run {
    print("HELPER_V2_SWAPPED")
}
"""
        r1, _, h1_bin = build_spar(helper_v1_src, td, "helper_v1")
        r2, _, h2_bin = build_spar(helper_v2_src, td, "helper_v2")
        check("build helper_v1 & helper_v2", r1.returncode == 0 and r2.returncode == 0,
              f"r1={r1.returncode} {r1.stdout}{r1.stderr} r2={r2.returncode} {r2.stdout}{r2.stderr}")

        # 2. True zero-TOCTOU fd_open_ro_nofollow -> fd_read(EOF) -> unlink/rename -> pty_spawn_fd(-1, ...)
        #    AND signalfd_open / signalfd_read SIGCHLD delivery + error bounds
        toctou_src = f"""allow stdout, fs.read, fs.write, proc, alloc

run {{
    # Open signalfd for SIGCHLD (17 -> bit 16)
    sfd = signalfd_open(1 << 16)
    if sfd >= 3 {{ print("SFD_OK=1") }} else {{ print("SFD_OK=0") }}
    print("SFD_EAGAIN=" + int_to_str(signalfd_read(sfd)))
    print("SFD_ZERO=" + int_to_str(signalfd_open(0)))
    print("SFD_NEG=" + int_to_str(signalfd_open(-1)))
    print("SFD_KILL=" + int_to_str(signalfd_open(1 << 8)))
    print("SFD_STOP=" + int_to_str(signalfd_open(1 << 18)))
    print("SFD_BOTH=" + int_to_str(signalfd_open((1 << 8) | (1 << 18))))
    print("SFD_RD_BAD=" + int_to_str(signalfd_read(-1)))
    print("SFD_RD_0=" + int_to_str(signalfd_read(0)))
    print("SFD_RD_2=" + int_to_str(signalfd_read(2)))
    print("SFD_RD_HI=" + int_to_str(signalfd_read(99999)))

    # Open helper_v1 via fd_open_ro_nofollow
    p1 = "{h1_bin}"
    p2 = "{h2_bin}"
    efd = fd_open_ro_nofollow(p1)
    if efd >= 3 {{ print("EFD_OK=1") }} else {{ print("EFD_OK=0") }}

    # Read entire file to EOF (verifies ELF header + proves execveat ignores file offset!)
    buf = bytes_zeroed(4096)
    tot = 0
    elf_ok = 0
    for _ in 0..256 {{
        n = fd_read(efd, buf, 4096)
        if tot == 0 and n >= 4 {{
            if buf[0] == 127 and (buf[1] == 69 and (buf[2] == 76 and buf[3] == 70)) {{
                elf_ok = 1
            }}
        }}
        if n <= 0 {{ break }}
        tot = tot + n
    }}
    print("ELF_OK=" + int_to_str(elf_ok))
    if tot > 500 {{ print("READ_TOT_OK=1") }} else {{ print("READ_TOT_OK=0") }}

    # SWAP the file on disk! Unlink p1 and move helper_v2 to p1's exact path!
    _ = fs_unlink(p1)
    _ = fs_rename(p2, p1)

    # Execute original inode via pty_spawn_fd(-1, efd, ...)
    pid = pty_spawn_fd(-1, efd, ["v1-proc", "hello-arg"], ["SPAR_FD_KEY=zero_toctou"])
    if pid > 0 {{ print("PID_OK=1") }} else {{ print("PID_OK=0") }}
    ws = proc_waitpid(pid, 0)
    if (ws & 65535) == 0 {{ print("EXIT_OK=1") }} else {{ print("EXIT_OK=0") }}

    # Drain SIGCHLD (17) from signalfd!
    got_sig = 0
    for _ in 0..1000 {{
        sg = signalfd_read(sfd)
        if sg > 0 {{
            got_sig = sg
            break
        }}
    }}
    print("SIGCHLD=" + int_to_str(got_sig))

    # Also test empty argv [] succeeds
    pid2 = pty_spawn_fd(-1, efd, [], [])
    ws2 = proc_waitpid(pid2, 0)
    if pid2 > 0 and (ws2 & 65535) == 0 {{ print("EMPTY_ARGV_OK=1") }} else {{ print("EMPTY_ARGV_OK=0") }}

    # Bad fd / argv / envp rejections
    print("BAD_SLAVE=" + int_to_str(pty_spawn_fd(-2, efd, [], [])))
    print("BAD_EXEC0=" + int_to_str(pty_spawn_fd(-1, 0, [], [])))
    print("BAD_EXEC2=" + int_to_str(pty_spawn_fd(-1, 2, [], [])))
    print("SAME_FD=" + int_to_str(pty_spawn_fd(efd, efd, [], [])))
    print("BAD_ENV=" + int_to_str(pty_spawn_fd(-1, efd, [], ["NO_EQUALS"])))
    print("BAD_ENV2=" + int_to_str(pty_spawn_fd(-1, efd, [], ["=LEADING"])))
}}
"""
        rt, _, toctou_bin = build_spar(toctou_src, td, "toctou_test")
        check("build zero-TOCTOU + signalfd test", rt.returncode == 0, rt.stdout + rt.stderr)
        if rt.returncode == 0 and IS_LINUX:
            rr = run_bin(toctou_bin)
            out = rr.stdout
            check("zero-TOCTOU exit 0", rr.returncode == 0, f"rc={rr.returncode} out={out} err={rr.stderr}")
            check("signalfd_open SIGCHLD + EAGAIN", "SFD_OK=1" in out and "SFD_EAGAIN=0" in out, out)
            check("signalfd_open rejects 0/-1/SIGKILL/SIGSTOP",
                  all(x in out for x in ["SFD_ZERO=-22", "SFD_NEG=-22", "SFD_KILL=-22", "SFD_STOP=-22", "SFD_BOTH=-22"]), out)
            check("signalfd_read rejects bad fds",
                  all(x in out for x in ["SFD_RD_BAD=-9", "SFD_RD_0=-9", "SFD_RD_2=-9", "SFD_RD_HI=-9"]), out)
            check("fd_open_ro_nofollow + fd_read ELF at EOF",
                  "EFD_OK=1" in out and "ELF_OK=1" in out and "READ_TOT_OK=1" in out, out)
            check("TRUE ZERO-TOCTOU: original helper_v1 inode ran after disk swap",
                  "HELPER_V1_OK" in out and "ARG1=hello-arg" in out and "ENV=zero_toctou" in out
                  and "HELPER_V2_SWAPPED" not in out, out)
            check("SIGCHLD (17) delivered via signalfd_read", "SIGCHLD=17" in out, out)
            check("empty argv [] works via pty_spawn_fd", "EMPTY_ARGV_OK=1" in out, out)
            check("pty_spawn_fd rejects bad fds/same_fd/bad_envp",
                  all(x in out for x in ["BAD_SLAVE=-9", "BAD_EXEC0=-9", "BAD_EXEC2=-9",
                                         "SAME_FD=-22", "BAD_ENV=-22", "BAD_ENV2=-22"]), out)

        # 3. Live SIGUSR1 (10) delivery from external process (tests SIGKILL mask stripping too!)
        sigusr_src = """allow stdout, stderr, proc, clock, alloc

run {
    # Pass SIGUSR1 (1<<9) | SIGKILL (1<<8): SIGKILL must be masked out cleanly, SIGUSR1 delivered!
    sfd = signalfd_open((1 << 9) | (1 << 8))
    if sfd < 3 {
        eprint("ERR_OPEN")
        exit(2)
    }
    eprint("READY")
    for _ in 0..200 {
        sg = signalfd_read(sfd)
        if sg > 0 {
            print("GOT_SIG=" + int_to_str(sg))
            exit(0)
        }
        sleep_ns(10000000)
    }
    print("TIMEOUT")
    exit(1)
}
"""
        rs, _, sigusr_bin = build_spar(sigusr_src, td, "sigusr_test")
        check("build live SIGUSR1 test", rs.returncode == 0, rs.stdout + rs.stderr)
        if rs.returncode == 0 and IS_LINUX:
            p = subprocess.Popen([sigusr_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            line1 = p.stderr.readline().strip()
            if line1 == "READY":
                os.kill(p.pid, signal.SIGUSR1)
            out_rest, err_rest = p.communicate(timeout=5)
            check("live SIGUSR1 (10) delivered via signalfd",
                  p.returncode == 0 and line1 == "READY" and "GOT_SIG=10" in out_rest,
                  f"rc={p.returncode} l1={line1} rest={out_rest} err={err_rest}")

        # 4. Controlling PTY spawn via pty_open + pty_spawn_fd(slave_fd, exec_fd, ...)
        r_pty_h, _, pty_h_bin = build_spar(helper_v1_src, td, "pty_helper")
        pty_fd_src = f"""allow stdout, fs.read, proc, alloc

run {{
    fds = ints_new(2)
    rc = pty_open(24, 80, fds)
    if rc != 0 {{
        print("PTY_SKIP")
        exit(0)
    }}
    mfd = fds[0]
    sfd = fds[1]
    efd = fd_open_ro_nofollow("{pty_h_bin}")
    if efd < 3 {{
        print("EFD_FAIL")
        exit(2)
    }}
    pid = pty_spawn_fd(sfd, efd, ["pty-child", "pty-arg"], ["SPAR_FD_KEY=pty_ok"])
    if pid <= 0 {{
        print("SPAWN_FAIL=" + int_to_str(pid))
        exit(3)
    }}
    _ = proc_waitpid(pid, 0)
    _ = fd_set_nonblock(mfd)
    buf = bytes_zeroed(512)
    n = fd_read(mfd, buf, 512)
    if n > 0 {{
        outb = bytes_new(n)
        for bi in 0..n {{
            bytes_push(outb, buf[bi])
        }}
        print("PTY_READ=1")
        print("PTY_BODY=" + bytes_take_str(outb))
    }} else {{
        print("PTY_READ=0")
    }}
}}
"""
        rp, _, pty_bin = build_spar(pty_fd_src, td, "pty_spawn_fd_test")
        check("build controlling PTY pty_spawn_fd test", rp.returncode == 0, rp.stdout + rp.stderr)
        if rp.returncode == 0 and IS_LINUX:
            rr = run_bin(pty_bin)
            if "PTY_SKIP" in rr.stdout:
                check("controlling PTY pty_spawn_fd (no /dev/ptmx in container)", rr.returncode == 0, rr.stdout)
            else:
                check("controlling PTY pty_spawn_fd captures child output",
                      rr.returncode == 0 and "PTY_READ=1" in rr.stdout
                      and "HELPER_V1_OK" in rr.stdout and "ENV=pty_ok" in rr.stdout,
                      f"rc={rr.returncode} out={rr.stdout} err={rr.stderr}")

        # 5. fd_open_ro_nofollow security regressions + 0-allow-alloc verification (NO allow alloc!)
        reg_file = os.path.join(td, "reg.txt")
        with open(reg_file, "w") as f:
            f.write("hello")
        sub_dir = os.path.join(td, "sub")
        os.mkdir(sub_dir)
        sub_file = os.path.join(sub_dir, "inner.txt")
        with open(sub_file, "w") as f:
            f.write("inner")
        sym_file = os.path.join(td, "sym_file")
        os.symlink(reg_file, sym_file)
        sym_dir = os.path.join(td, "sym_dir")
        os.symlink(sub_dir, sym_dir)
        fifo_path = os.path.join(td, "test.fifo")
        os.mkfifo(fifo_path)

        sec_src = f"""allow stdout, fs.read

run {{
    r0 = fd_open_ro_nofollow("{reg_file}")
    if r0 >= 3 {{ print(1) }} else {{ print(0) }}
    print(fd_open_ro_nofollow("{sym_file}"))
    print(fd_open_ro_nofollow("{sym_dir}"))
    print(fd_open_ro_nofollow("{sym_dir}/inner.txt"))
    print(fd_open_ro_nofollow("{sub_dir}"))
    print(fd_open_ro_nofollow("{reg_file}/"))
    print(fd_open_ro_nofollow("{fifo_path}"))
    print(fd_open_ro_nofollow("/dev/null"))
    print(fd_open_ro_nofollow(""))
    print(fd_open_ro_nofollow("{td}/does_not_exist_999"))
}}
"""
        rsec, sec_path, sec_bin = build_spar(sec_src, td, "fd_open_sec")
        check("build fd_open_ro_nofollow security test (0 allow alloc!)", rsec.returncode == 0, rsec.stdout + rsec.stderr)
        if rsec.returncode == 0 and IS_LINUX:
            rr = run_bin(sec_bin, timeout=5)
            lines = [x.strip() for x in rr.stdout.strip().splitlines()]
            expected = ["1", "-40", "-40", "-40", "-21", "-20", "-22", "-22", "-22", "-2"]
            check("fd_open_ro_nofollow rejects symlink/dir-sym/dir/reg-slash/FIFO/chardev/empty/noent without hanging",
                  rr.returncode == 0 and lines == expected,
                  f"rc={rr.returncode} got={lines} expected={expected} err={rr.stderr}")
            # Verify 0 allow alloc via spar inspect --json
            ri = subprocess.run([SPAR, "inspect", "--json", sec_path], cwd=ROOT, capture_output=True, text=True, timeout=15)
            insp = json.loads(ri.stdout) if ri.returncode == 0 else {}
            allowed = insp.get("allowed", "")
            check("fd_open_ro_nofollow requires 0 allow alloc in spar inspect",
                  "fs.read" in allowed and "alloc" not in allowed and insp.get("alloc_budget", -1) == 0,
                  f"allowed={allowed} alloc_budget={insp.get('alloc_budget')}")

        # 5b. Embedded NUL and >4095B path in fd_open_ro_nofollow
        long_nul_src = """allow stdout, fs.read, alloc

run {
    b = bytes_new(16)
    bytes_push(b, 47)
    bytes_push(b, 0)
    bytes_push(b, 97)
    s_nul = bytes_take_str(b)
    print(fd_open_ro_nofollow(s_nul))
    bl = bytes_new(4100)
    for _ in 0..4100 {
        bytes_push(bl, 97)
    }
    s_long = bytes_take_str(bl)
    print(fd_open_ro_nofollow(s_long))
}
"""
        rln, _, ln_bin = build_spar(long_nul_src, td, "fd_open_nul_long")
        check("build fd_open_ro_nofollow NUL/4096B test", rln.returncode == 0, rln.stdout + rln.stderr)
        if rln.returncode == 0 and IS_LINUX:
            rr = run_bin(ln_bin)
            lines = [x.strip() for x in rr.stdout.strip().splitlines()]
            check("fd_open_ro_nofollow NUL=-22 and >4095B=-36",
                  rr.returncode == 0 and lines == ["-22", "-36"], f"got={lines}")

        # 6. Scoped allow proc("/usr/bin/true") MUST fail closed (-13 -EACCES) for pty_spawn_fd!
        scoped_src = f"""allow stdout, fs.read, proc("/usr/bin/true")

run {{
    efd = fd_open_ro_nofollow("{pty_h_bin}")
    r = pty_spawn_fd(-1, efd, [], [])
    print(r)
}}
"""
        rsc, sc_path, sc_bin = build_spar(scoped_src, td, "scoped_proc_fd")
        check("build scoped allow proc fail-closed test", rsc.returncode == 0, rsc.stdout + rsc.stderr)
        if rsc.returncode == 0 and IS_LINUX:
            rr = run_bin(sc_bin)
            check("scoped allow proc rejects pty_spawn_fd with -13 (-EACCES)",
                  rr.returncode == 0 and rr.stdout.strip() == "-13", f"rc={rr.returncode} out={rr.stdout}")
        # Verify --trust counts pty_spawn_fd in proc_exec_calls
        rt_insp = subprocess.run([SPAR, "inspect", "--trust", "--json", sc_path], cwd=ROOT, capture_output=True, text=True, timeout=15)
        trust_ok = False
        if rt_insp.returncode == 0:
            try:
                tdat = json.loads(rt_insp.stdout)
                tb = tdat.get("trust_boundaries", {})
                trust_ok = int(tb.get("proc_exec_calls", 0)) >= 1
            except Exception:
                trust_ok = False
        check("spar inspect --trust counts pty_spawn_fd", trust_ok, rt_insp.stdout[:400])

        # 7. --sandbox execution (direct + nested --sandbox child via ISSUE-099)
        sb_child_src = f"""allow stdout, fs.read, proc

run {{
    sfd = signalfd_open(1 << 9)
    efd = fd_open_ro_nofollow("{reg_file}")
    if (sfd >= 3 and efd >= 3) and signalfd_read(sfd) == 0 {{
        print("SB_CHILD_OK=1")
    }} else {{
        print("SB_CHILD_OK=0")
    }}
}}
"""
        rsbc, _, sbc_bin = build_spar(sb_child_src, td, "sb_child", ["--sandbox"])
        check("build --sandbox child (signalfd + fd_open_ro_nofollow)", rsbc.returncode == 0, rsbc.stdout + rsbc.stderr)

        sb_parent_src = f"""allow stdout, fs.read, proc

run {{
    sfd = signalfd_open(1 << 16)
    efd = fd_open_ro_nofollow("{sbc_bin}")
    if sfd < 3 or efd < 3 {{
        print("SB_PARENT_FAIL_OPEN")
        exit(2)
    }}
    pid = pty_spawn_fd(-1, efd, ["sb-child"], [])
    if pid <= 0 {{
        print("SB_PARENT_FAIL_SPAWN")
        exit(3)
    }}
    ws = proc_waitpid(pid, 0)
    sg = 0
    for _ in 0..1000 {{
        x = signalfd_read(sfd)
        if x > 0 {{
            sg = x
            break
        }}
    }}
    if (ws & 65535) == 0 and sg == 17 {{
        print("SB_PARENT_OK=1")
    }} else {{
        print("SB_PARENT_OK=0")
    }}
}}
"""
        rsbp, _, sbp_bin = build_spar(sb_parent_src, td, "sb_parent", ["--sandbox"])
        check("build --sandbox parent (signalfd + fd_open_ro_nofollow + pty_spawn_fd)", rsbp.returncode == 0, rsbp.stdout + rsbp.stderr)
        if rsbc.returncode == 0 and rsbp.returncode == 0 and IS_LINUX:
            rr = run_bin(sbp_bin)
            check("direct + nested --sandbox execution PASS",
                  rr.returncode == 0 and "SB_CHILD_OK=1" in rr.stdout and "SB_PARENT_OK=1" in rr.stdout,
                  f"rc={rr.returncode} out={rr.stdout} err={rr.stderr}")

        # 8. Compile-time capability & security diagnostics
        neg_cases = [
            ("E0401 signalfd_open without allow proc", "E0401",
             "allow stdout\nrun { _ = signalfd_open(1) }\n"),
            ("E0401 signalfd_read without allow proc", "E0401",
             "allow stdout\nrun { _ = signalfd_read(3) }\n"),
            ("E0401 fd_open_ro_nofollow without allow fs.read", "E0401",
             'allow stdout\nrun { _ = fd_open_ro_nofollow("/tmp/a") }\n'),
            ("E0401 pty_spawn_fd without allow proc", "E0401",
             "allow stdout\nrun { _ = pty_spawn_fd(-1, 3, [], []) }\n"),
            ("E0402 signalfd_open in pure fn", "E0402",
             "allow proc\npure fn f() int { return signalfd_open(1) }\nrun { _ = f() }\n"),
            ("E0412 fd_open_ro_nofollow inside scope allow(stdout)", "E0412",
             'allow stdout, fs.read\nrun { scope allow(stdout) { _ = fd_open_ro_nofollow("/tmp/a") } }\n'),
            ("E0407 Secret to fd_open_ro_nofollow", "E0407",
             'allow fs.read, alloc\nrun { s = secret_new(4)\n _ = fd_open_ro_nofollow(s) }\n'),
            ("E0413 Tainted<str> to fd_open_ro_nofollow", "E0413",
             'allow fs.read\nrun { t: Tainted<str> = taint("/tmp/a")\n _ = fd_open_ro_nofollow(t) }\n'),
            ("E0407 Secret to signalfd_open", "E0407",
             "allow proc, alloc\nrun { s = secret_new(4)\n _ = signalfd_open(s) }\n"),
            ("E0413 Tainted<int> to signalfd_read", "E0413",
             "allow proc\nrun { t: Tainted<int> = taint(3)\n _ = signalfd_read(t) }\n"),
            ("E0301 wrong arg type to signalfd_open", "E0301",
             'allow proc\nrun { _ = signalfd_open("bad") }\n'),
            ("E0301 wrong arg type to fd_open_ro_nofollow", "E0301",
             "allow fs.read\nrun { _ = fd_open_ro_nofollow(123) }\n"),
            ("E0301 [int] argv to pty_spawn_fd", "E0301",
             "allow proc, alloc\nrun { _ = pty_spawn_fd(-1, 3, [1, 2], []) }\n"),
            ("E0311 missing arg to signalfd_open()", "E0311",
             "allow proc\nrun { _ = signalfd_open() }\n"),
            ("E0311 extra arg to fd_open_ro_nofollow", "E0311",
             'allow fs.read\nrun { _ = fd_open_ro_nofollow("/tmp/a", 1) }\n'),
        ]
        for idx, (label, code_id, src) in enumerate(neg_cases):
            r, _, _ = build_spar(src, td, f"neg_{idx}")
            comb = r.stdout + r.stderr
            check(label, r.returncode != 0 and code_id in comb, f"rc={r.returncode} out={comb[:200]}")

        # 8b. Red-Team regression: pty_spawn_fd NUL in argv/envp, >31 args, >64 envp, [""], non-exec fd -> exit 127
        edge_src = f"""allow stdout, fs.read, proc, alloc

run {{
    efd = fd_open_ro_nofollow("{pty_h_bin}")
    rfd = fd_open_ro_nofollow("{reg_file}")
    bn = bytes_new(8)
    bytes_push(bn, 65)
    bytes_push(bn, 0)
    bytes_push(bn, 66)
    s_nul = bytes_take_str(bn)
    be = bytes_new(8)
    bytes_push(be, 65)
    bytes_push(be, 61)
    bytes_push(be, 0)
    bytes_push(be, 66)
    e_nul = bytes_take_str(be)
    print("NUL_ARG=" + int_to_str(pty_spawn_fd(-1, efd, ["p", s_nul], [])))
    print("NUL_ENV=" + int_to_str(pty_spawn_fd(-1, efd, ["p"], [e_nul])))
    big_a = ["a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a"]
    print("BIG_ARG=" + int_to_str(pty_spawn_fd(-1, efd, big_a, [])))
    big_e = seq_new(66)
    for _ in 0..65 {{
        push(big_e, "K=V")
    }}
    print("BIG_ENV=" + int_to_str(pty_spawn_fd(-1, efd, ["p"], big_e)))
    pid_e = pty_spawn_fd(-1, efd, [""], [])
    ws_e = proc_waitpid(pid_e, 0)
    print("EMPTY_STR_ARG=" + int_to_str(pid_e > 0 and (ws_e & 65535) == 0))
    pid_nx = pty_spawn_fd(-1, rfd, ["nonexec"], [])
    ws_nx = proc_waitpid(pid_nx, 0)
    print("NONEXEC_CODE=" + int_to_str((ws_nx >> 8) & 255))
}}
"""
        redge, _, edge_bin = build_spar(edge_src, td, "pty_fd_edges")
        check("build pty_spawn_fd Red-Team edge-case test", redge.returncode == 0, redge.stdout + redge.stderr)
        if redge.returncode == 0 and IS_LINUX:
            rr = run_bin(edge_bin)
            out = rr.stdout
            check("pty_spawn_fd NUL/32-args/65-envp/-22, empty-str arg, non-exec exit 127",
                  rr.returncode == 0
                  and "NUL_ARG=-22" in out
                  and "NUL_ENV=-22" in out
                  and "BIG_ARG=-22" in out
                  and "BIG_ENV=-22" in out
                  and "EMPTY_STR_ARG=1" in out
                  and "NONEXEC_CODE=127" in out,
                  f"rc={rr.returncode} out={out} err={rr.stderr}")

        # 8c. Red-Team regression: local variables shadowing builtin names do NOT trigger capabilities or Seccomp
        shad_src = """run {
    signalfd_open = 1
    signalfd_read = 2
    fd_open_ro_nofollow = 3
    pty_spawn_fd = 4
    if ((signalfd_open + signalfd_read) + (fd_open_ro_nofollow + pty_spawn_fd)) != 10 { exit(1) }
}
"""
        rsh, _, sh_bin = build_spar(shad_src, td, "shadow_0allow", ["--sandbox"])
        check("0-allow --sandbox local shadowing of Wave 16A names builds & runs cleanly",
              rsh.returncode == 0 and (not IS_LINUX or run_bin(sh_bin).returncode == 0),
              rsh.stdout + rsh.stderr)

        # 9. wasm32 E0411 rejection for all 4 builtins
        for bname, expr in [
            ("signalfd_open", "signalfd_open(1)"),
            ("signalfd_read", "signalfd_read(3)"),
            ("fd_open_ro_nofollow", 'fd_open_ro_nofollow("/tmp/a")'),
            ("pty_spawn_fd", "pty_spawn_fd(-1, 3, [], [])"),
        ]:
            wsrc = f"allow proc, fs.read\nrun {{ _ = {expr} }}\n"
            rw, _, _ = build_spar(wsrc, td, f"wasm_{bname}", ["--target=wasm32"])
            comb = rw.stdout + rw.stderr
            check(f"wasm32 rejects {bname} with E0411", rw.returncode != 0 and "E0411" in comb, comb[:200])

        # 10. Cross-target compilation (x86_64, macos-arm64, windows-x86_64, windows-arm64)
        xsrc = """allow stdout, fs.read, proc

run {
    s = signalfd_open(1 << 16)
    _ = signalfd_read(s)
    f = fd_open_ro_nofollow("/usr/bin/true")
    _ = pty_spawn_fd(-1, f, ["true"], ["A=1"])
}
"""
        for tgt in ["x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
            rx, _, xout = build_spar(xsrc, td, f"cross_{tgt}", [f"--target={tgt}"])
            check(f"cross-target --target={tgt} builds cleanly",
                  rx.returncode == 0 and os.path.exists(xout) and os.path.getsize(xout) > 1000,
                  f"rc={rx.returncode} out={rx.stdout} err={rx.stderr}")

        # 11. Binary floor invariance (680 B, 928 B --sandbox, 568 B x86_64)
        hello_src = 'allow stdout\nrun { print("hello") }\n'
        rh1, _, hb1 = build_spar(hello_src, td, "hello_a64")
        rh2, _, hb2 = build_spar(hello_src, td, "hello_a64_sb", ["--sandbox"])
        rh3, _, hb3 = build_spar(hello_src, td, "hello_x64", ["--target=x86_64"])
        if HOST_ARCH == "aarch64":
            check("exact binary floors preserved (680 / 928 / 568 B)",
                  rh1.returncode == 0 and os.path.getsize(hb1) == 680
                  and rh2.returncode == 0 and os.path.getsize(hb2) == 928
                  and rh3.returncode == 0 and os.path.getsize(hb3) == 568,
                  f"rc={rh1.returncode}/{rh2.returncode}/{rh3.returncode} "
                  f"sizes={os.path.getsize(hb1) if os.path.exists(hb1) else -1}/"
                  f"{os.path.getsize(hb2) if os.path.exists(hb2) else -1}/"
                  f"{os.path.getsize(hb3) if os.path.exists(hb3) else -1}")
        else:
            check("exact x86_64 binary floor preserved (568 B)",
                  rh3.returncode == 0 and os.path.getsize(hb3) == 568,
                  f"rc={rh3.returncode} size={os.path.getsize(hb3) if os.path.exists(hb3) else -1}")

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
