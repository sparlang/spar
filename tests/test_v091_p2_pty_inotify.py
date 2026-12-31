#!/usr/bin/env python3
"""v0.9.1 P1.1 PR 2: Linux PTY (pty_open/pty_set_winsize/pty_spawn) & inotify Suite.

Verifies live Linux PTY allocation (/dev/ptmx + TIOCSPTLCK + TIOCGPTN + TIOCSWINSZ),
setsid + TIOCSCTTY controlling-terminal spawn, scoped allow proc("/bin/sh") allowlist
enforcement, live non-blocking inotify file-watch events driven by an independent
Python writer thread, --sandbox Seccomp-BPF tree-shaking, E0401/E0411/E0503 safety
gates, 5-target cross-compilation, and exact minimal binary floors.
"""
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
HOST_ARCH = platform.machine().lower()
IS_X64 = HOST_ARCH in ("x86_64", "amd64")

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS: {name}")
    else:
        failed += 1
        print(f"  FAIL: {name}" + (f" ({detail})" if detail else ""))


def build_spar(src, out_bin, extra_args=None, td=None):
    src_path = os.path.join(td, os.path.basename(out_bin) + ".spar")
    with open(src_path, "w", encoding="utf-8") as fp:
        fp.write(src)
    cmd = [SPAR, "build", src_path, "-o", out_bin]
    if extra_args:
        cmd.extend(extra_args)
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=30)
    return r, src_path


def run_bin(path, timeout=15):
    return subprocess.run([path], capture_output=True, text=True, timeout=timeout)


def check_elf_wx(path):
    with open(path, "rb") as fp:
        data = fp.read()
    if data[:4] != b"\x7fELF":
        return False, "not ELF"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    for i in range(e_phnum):
        p_type, p_flags = struct.unpack_from("<II", data, e_phoff + i * e_phentsize)
        if p_type == 1 and (p_flags & 3) == 3:
            return False, f"RWE PT_LOAD {i}"
    return True, f"W^X clean ({len(data)} B)"


def main():
    td = tempfile.mkdtemp(prefix="spar_p2_pty_inotify_")
    try:
        # 1. Live PTY end-to-end: pty_open + pty_set_winsize + pty_spawn + scoped allow proc("/bin/sh")
        pty_out = os.path.join(td, "pty_child_out.txt")
        pty_src = f'''allow proc("/bin/sh")
allow alloc
allow fs.read
allow stdout
allow clock

run {{
    fds = ints_new(4)
    rc = pty_open(24, 80, fds)
    if rc != 0 or len(fds) != 2 {{
        print("PTY_OPEN_ERR")
        exit(1)
    }}
    mfd = fds[0]
    sfd = fds[1]
    if mfd < 0 or sfd < 0 {{ exit(2) }}
    if pty_set_winsize(mfd, 42, 132) != 0 {{
        print("PTY_WS_ERR")
        exit(3)
    }}
    # Scoped allow proc("/bin/sh") MUST deny /bin/true with -13 (-EACCES)
    denied = pty_spawn(sfd, "/bin/true", ["/bin/true"], ["A=1"])
    if denied != -13 {{
        print("PTY_ALLOWLIST_BYPASS")
        exit(4)
    }}
    # Spawn /bin/sh on slave PTY; verify tty == /dev/pts/*, stty size == 42 132, env == 42
    pid = pty_spawn(
        sfd,
        "/bin/sh",
        ["/bin/sh", "-c", "printf '%s|%s|%s\\n' \\"$(tty)\\" \\"$(stty size)\\" \\"$SPAR_PTY_KEY\\" > {pty_out}"],
        ["SPAR_PTY_KEY=42", "PATH=/usr/bin:/bin"]
    )
    if pid <= 0 {{
        print("PTY_SPAWN_ERR")
        exit(5)
    }}
    _ = fd_close(sfd)
    # Wait up to 3s for child output file
    got = ""
    for tries in 0..300 {{
        sleep_ns(10000000)
        b = fs_read("{pty_out}")
        if len(b) > 0 {{
            got = bytes_take_str(b)
            break
        }}
    }}
    _ = fd_close(mfd)
    print(got)
}}
'''
        pty_bin = os.path.join(td, "p2_pty_e2e")
        r_pb, _ = build_spar(pty_src, pty_bin, td=td)
        check("Build PTY e2e binary (scoped allow proc(\"/bin/sh\"))", r_pb.returncode == 0, r_pb.stderr + r_pb.stdout)
        if r_pb.returncode == 0:
            r_pr = run_bin(pty_bin)
            out = r_pr.stdout.strip()
            check(
                "Live PTY: /dev/pts/* controlling tty + TIOCSWINSZ 42x132 + envp + scoped allowlist",
                r_pr.returncode == 0 and out.startswith("/dev/pts/") and "|42 132|42" in out,
                f"rc={r_pr.returncode} out={out!r} err={r_pr.stderr!r}",
            )

        # 2. Live --sandbox PTY open + resize + adversarial checks
        pty_sb_src = '''allow proc
allow alloc
allow stdout

run {
    fds = ints_new(2)
    if pty_open(0, 80, fds) != -22 { exit(1) }
    if pty_open(65536, 80, fds) != -22 { exit(2) }
    if pty_open(24, 80, ints_new(1)) != -22 { exit(3) }
    if pty_open(30, 100, fds) != 0 or len(fds) != 2 { exit(4) }
    mfd = fds[0]
    sfd = fds[1]
    if pty_set_winsize(-1, 24, 80) != -9 { exit(5) }
    if pty_set_winsize(1 << 32, 24, 80) != -9 { exit(6) }
    if pty_set_winsize(mfd, 0, 80) != -22 { exit(7) }
    if pty_set_winsize(mfd, 50, 120) != 0 { exit(8) }
    if pty_spawn(-1, "/bin/sh", [], []) != -9 { exit(9) }
    if pty_spawn(1 << 32, "/bin/sh", [], []) != -9 { exit(10) }
    if pty_spawn(sfd, "/bin/sh", [], ["NOEQUALS"]) != -22 { exit(11) }
    _ = fd_close(sfd)
    _ = fd_close(mfd)
    print("PTY_SB_OK")
}
'''
        pty_sb_bin = os.path.join(td, "p2_pty_sb")
        r_psb, _ = build_spar(pty_sb_src, pty_sb_bin, extra_args=["--sandbox"], td=td)
        r_psr = run_bin(pty_sb_bin) if r_psb.returncode == 0 else r_psb
        check(
            "Live --sandbox PTY open + TIOCSWINSZ + adversarial input validation",
            r_psb.returncode == 0 and r_psr.returncode == 0 and "PTY_SB_OK" in r_psr.stdout,
            f"rc={r_psr.returncode} out={r_psr.stdout!r} err={r_psr.stderr!r}",
        )

        # 3. Live --sandbox inotify end-to-end driven by independent Python writer thread
        watch_dir = os.path.join(td, "watch_cfg")
        os.makedirs(watch_dir, exist_ok=True)
        in_ready = os.path.join(td, "in_ready.flag")

        inot_src = f'''allow fs.read
allow fs.write
allow alloc
allow clock
allow stdout

run {{
    ifd = inotify_init()
    if ifd < 0 {{ exit(1) }}
    buf = bytes_new(1024)
    # Empty non-blocking queue MUST return -11 (-EAGAIN)
    eag = inotify_read(ifd, buf, 1024)
    if eag != -11 {{ exit(2) }}
    # Adversarial validation
    if inotify_add_watch(-1, "{watch_dir}", 8) != -9 {{ exit(3) }}
    if inotify_add_watch(1 << 32, "{watch_dir}", 8) != -9 {{ exit(4) }}
    if inotify_add_watch(ifd, "{watch_dir}", 0) != -22 {{ exit(5) }}
    if inotify_add_watch(ifd, "", 8) != -22 {{ exit(6) }}
    if inotify_read(-1, buf, 16) != -9 {{ exit(7) }}
    if inotify_read(1 << 32, buf, 16) != -9 {{ exit(8) }}
    if inotify_read(ifd, buf, 0) != -22 {{ exit(9) }}
    # Watch IN_CLOSE_WRITE (0x08) | IN_CREATE (0x100) = 264
    wd = inotify_add_watch(ifd, "{watch_dir}", 264)
    if wd < 0 {{ exit(10) }}
    _ = fs_write_file("{in_ready}", "go")
    got_n = 0
    for tries in 0..300 {{
        n = inotify_read(ifd, buf, 1024)
        if n >= 16 {{
            got_n = n
            break
        }}
        sleep_ns(10000000)
    }}
    if got_n < 16 or len(buf) != got_n {{ exit(11) }}
    # Parse struct inotify_event: u32 wd @ +0, u32 mask @ +4, u32 len @ +12, name @ +16
    ev_wd = bytes_get(buf, 0) | (bytes_get(buf, 1) << 8)
    ev_nlen = bytes_get(buf, 12) | (bytes_get(buf, 13) << 8)
    if ev_wd != wd or ev_nlen < 13 {{ exit(12) }}
    # Check "theme_v2.toml" prefix at +16 ('t'=116, 'h'=104, 'e'=101, 'm'=109, 'e'=101)
    if bytes_get(buf, 16) != 116 or bytes_get(buf, 17) != 104 or bytes_get(buf, 20) != 101 {{ exit(13) }}
    _ = fd_close(ifd)
    print("INOTIFY_OK")
}}
'''
        inot_bin = os.path.join(td, "p2_inotify_sb")
        r_ib, _ = build_spar(inot_src, inot_bin, extra_args=["--sandbox"], td=td)
        check("Build --sandbox inotify binary", r_ib.returncode == 0, r_ib.stderr + r_ib.stdout)
        if r_ib.returncode == 0:
            p_in = subprocess.Popen([inot_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            t0 = time.time()
            while not os.path.exists(in_ready) and (time.time() - t0) < 5.0:
                time.sleep(0.01)
            with open(os.path.join(watch_dir, "theme_v2.toml"), "w", encoding="utf-8") as fp:
                fp.write('accent = "#33ccff"\n')
            in_out, in_err = p_in.communicate(timeout=10)
            check(
                "Live --sandbox inotify_init + EAGAIN + inotify_add_watch + inotify_read event parse",
                p_in.returncode == 0 and "INOTIFY_OK" in in_out,
                f"rc={p_in.returncode} out={in_out!r} err={in_err!r}",
            )

        # 4. Capability, par_for E0503, and wasm32 E0411 gates
        r_nc1, _ = build_spar('allow alloc\nrun { _ = pty_open(24, 80, ints_new(2)) }\n', os.path.join(td, "nc_pty"), td=td)
        check("pty_open without allow proc fails with E0401", r_nc1.returncode != 0 and "E0401" in (r_nc1.stdout + r_nc1.stderr))

        r_nc2, _ = build_spar('allow alloc\nrun { _ = inotify_init() }\n', os.path.join(td, "nc_in"), td=td)
        check("inotify_init without allow fs.read fails with E0401", r_nc2.returncode != 0 and "E0401" in (r_nc2.stdout + r_nc2.stderr))

        par_in_src = '''allow fs.read
allow alloc
run {
    obuf = bytes_new(64)
    par for i in 0..4 {
        _ = inotify_read(i, obuf, 16)
    }
}
'''
        r_pi, _ = build_spar(par_in_src, os.path.join(td, "par_in"), td=td)
        check("par for mutating outer buf via inotify_read rejected with E0503", r_pi.returncode != 0 and "E0503" in (r_pi.stdout + r_pi.stderr))

        par_pty_src = '''allow proc
allow alloc
run {
    ofds = ints_new(2)
    par for i in 0..4 {
        _ = pty_open(24, 80, ofds)
    }
}
'''
        r_pp, _ = build_spar(par_pty_src, os.path.join(td, "par_pty"), td=td)
        check("par for mutating outer fds via pty_open rejected with E0503", r_pp.returncode != 0 and "E0503" in (r_pp.stdout + r_pp.stderr))

        r_wp, _ = build_spar('allow alloc\nfn main() int { return pty_set_winsize(0, 24, 80) }\n', os.path.join(td, "w_pty.wasm"), extra_args=["--target=wasm32"], td=td)
        check("pty_set_winsize under --target=wasm32 rejected fail-closed with E0411", r_wp.returncode != 0 and "E0411" in (r_wp.stdout + r_wp.stderr))

        r_wi, _ = build_spar('allow alloc\nfn main() int { return inotify_init() }\n', os.path.join(td, "w_in.wasm"), extra_args=["--target=wasm32"], td=td)
        check("inotify_init under --target=wasm32 rejected fail-closed with E0411", r_wi.returncode != 0 and "E0411" in (r_wi.stdout + r_wi.stderr))

        # 5. Seccomp tree-shaking: non-call locals named pty_open / inotify_init do NOT open ioctl or inotify_init1
        nc_sb_src = '''run {
    pty_open = 1
    inotify_init = 2
    if pty_open + inotify_init != 3 { exit(1) }
}
'''
        nc_sb_bin = os.path.join(td, "p2_nc_sb")
        r_ncsb, _ = build_spar(nc_sb_src, nc_sb_bin, extra_args=["--sandbox"], td=td)
        nc_bytes = open(nc_sb_bin, "rb").read() if r_ncsb.returncode == 0 else b""
        nr_ioctl = 16 if IS_X64 else 29
        nr_inot = 294 if IS_X64 else 26
        b_ioctl = struct.pack("<HBBI", 0x15, 0, 1, nr_ioctl) + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        b_inot = struct.pack("<HBBI", 0x15, 0, 1, nr_inot) + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        check(
            "0-allow --sandbox locals 'pty_open'/'inotify_init' do NOT open ioctl/inotify_init1 in Seccomp",
            r_ncsb.returncode == 0 and (b_ioctl not in nc_bytes) and (b_inot not in nc_bytes),
        )

        # 6. Cross-target compilation (x86_64, x86_64 --sandbox, macos-arm64, windows-x86_64, windows-arm64)
        x64_pty_sb = os.path.join(td, "p2_pty_x64_sb")
        x64_in_sb = os.path.join(td, "p2_in_x64_sb")
        r_xp, _ = build_spar(pty_sb_src, x64_pty_sb, extra_args=["--target=x86_64", "--sandbox"], td=td)
        r_xi, _ = build_spar(inot_src, x64_in_sb, extra_args=["--target=x86_64", "--sandbox"], td=td)
        wx_p, _ = check_elf_wx(x64_pty_sb) if r_xp.returncode == 0 else (False, "fail")
        wx_i, _ = check_elf_wx(x64_in_sb) if r_xi.returncode == 0 else (False, "fail")
        check("Cross-compile PTY + inotify to --target=x86_64 --sandbox (W^X)", r_xp.returncode == 0 and r_xi.returncode == 0 and wx_p and wx_i, r_xp.stdout + r_xi.stdout)

        for tgt, ext in [("macos-arm64", ".macho"), ("windows-x86_64", ".exe"), ("windows-arm64", "_a64.exe")]:
            r_t1, _ = build_spar(pty_sb_src, os.path.join(td, f"p2_pty_{tgt}{ext}"), extra_args=[f"--target={tgt}"], td=td)
            r_t2, _ = build_spar(inot_src, os.path.join(td, f"p2_in_{tgt}{ext}"), extra_args=[f"--target={tgt}"], td=td)
            check(f"Cross-compile PTY + inotify to --target={tgt} (-38 stubs)", r_t1.returncode == 0 and r_t2.returncode == 0, r_t1.stdout + r_t2.stdout)

        # 7. Red-Team Regression Suite (C-1, H-2, H-3, H-4, H-5, M-6, M-7, M-8)
        # 7a. [C-1] Live --sandbox Landlock enforcement on inotify_add_watch
        ll_dir = os.path.join(td, "ll_allowed")
        os.makedirs(ll_dir, exist_ok=True)
        ll_src = f'''allow fs.read("{ll_dir}")
allow alloc
allow stdout

run {{
    ifd = inotify_init()
    if ifd < 0 {{ exit(1) }}
    # Watching allowed directory MUST succeed
    wd_ok = inotify_add_watch(ifd, "{ll_dir}", 8)
    if wd_ok < 0 {{ exit(2) }}
    # Watching /etc/passwd outside Landlock ruleset MUST fail with -13 (-EACCES)!
    wd_deny = inotify_add_watch(ifd, "/etc/passwd", 8)
    if wd_deny != -13 {{ exit(3) }}
    _ = fd_close(ifd)
    print("LL_INOTIFY_OK")
}}
'''
        ll_bin = os.path.join(td, "p2_ll_inotify")
        r_llb, _ = build_spar(ll_src, ll_bin, extra_args=["--sandbox"], td=td)
        r_llr = run_bin(ll_bin) if r_llb.returncode == 0 else r_llb
        check(
            "[C-1] Live --sandbox Landlock blocks inotify_add_watch outside scoped allow fs.read (-13)",
            r_llb.returncode == 0 and r_llr.returncode == 0 and "LL_INOTIFY_OK" in r_llr.stdout,
            f"rc={r_llr.returncode} out={r_llr.stdout!r} err={r_llr.stderr!r}",
        )

        # 7b. [H-2] --sandbox PTY binary uses allowlisted PTY ioctl BPF (no unconditional ioctl allow, no TIOCSTI)
        pty_sb_bytes = open(pty_sb_bin, "rb").read() if os.path.exists(pty_sb_bin) else b""
        x64_pty_sb_bytes = open(x64_pty_sb, "rb").read() if os.path.exists(x64_pty_sb) else b""
        b_ioctl_host_uncond = struct.pack("<HBBI", 0x15, 0, 1, 16 if IS_X64 else 29) + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        b_ioctl_x64_uncond = struct.pack("<HBBI", 0x15, 0, 1, 16) + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        b_tiocsptlck = struct.pack("<HBBI", 0x15, 10, 0, 0x40045431)
        b_tiocsti = struct.pack("<I", 0x5412)
        check(
            "[H-2] --sandbox PTY Seccomp-BPF enforces PTY ioctl allowlist (no unconditional ioctl / TIOCSTI)",
            (b_ioctl_host_uncond not in pty_sb_bytes)
            and (b_tiocsptlck in pty_sb_bytes)
            and (b_ioctl_x64_uncond not in x64_pty_sb_bytes)
            and (b_tiocsptlck in x64_pty_sb_bytes)
            and (b_tiocsti not in pty_sb_bytes)
            and (b_tiocsti not in x64_pty_sb_bytes),
        )

        # 7c. [H-3] pty_spawn when slave_fd lands in {0, 1, 2} clears FD_CLOEXEC so all stdio fds remain live TTYs
        h3_out = os.path.join(td, "h3_tty.txt")
        h3_src = f'''allow proc("/bin/sh")
allow fs.read
allow alloc
allow clock

run {{
    _ = fd_close(0)
    _ = fd_close(1)
    _ = fd_close(2)
    fds = ints_new(2)
    if pty_open(24, 80, fds) != 0 {{ exit(1) }}
    mfd = fds[0]
    sfd = fds[1]
    if sfd > 2 {{ exit(2) }}
    pid = pty_spawn(
        sfd,
        "/bin/sh",
        ["/bin/sh", "-c", "[ -t 0 ] && [ -t 1 ] && [ -t 2 ] && printf 'H3_ALL_TTY' > {h3_out}"],
        ["PATH=/usr/bin:/bin"]
    )
    if pid <= 0 {{ exit(3) }}
    _ = fd_close(sfd)
    ok = 0
    for tries in 0..300 {{
        sleep_ns(10000000)
        b = fs_read("{h3_out}")
        if len(b) >= 10 {{
            ok = 1
            break
        }}
    }}
    _ = fd_close(mfd)
    if ok == 0 {{ exit(4) }}
}}
'''
        h3_bin = os.path.join(td, "p2_h3_lowfd")
        r_h3b, _ = build_spar(h3_src, h3_bin, td=td)
        r_h3r = run_bin(h3_bin) if r_h3b.returncode == 0 else r_h3b
        h3_txt = open(h3_out, "r", encoding="utf-8").read() if os.path.exists(h3_out) else ""
        check(
            "[H-3] pty_spawn with slave_fd in {0,1,2} clears FD_CLOEXEC (all 3 stdio fds are live TTYs)",
            r_h3b.returncode == 0 and r_h3r.returncode == 0 and h3_txt == "H3_ALL_TTY",
            f"rc={r_h3r.returncode} txt={h3_txt!r}",
        )

        # 7d. [H-4] pty_spawn child fails closed (exit 126) when TIOCSCTTY fails on bad slave_fd
        h4_out = os.path.join(td, "h4_escaped.txt")
        h4_src = f'''allow proc("/bin/sh")
allow alloc
allow clock

run {{
    pid = pty_spawn(999, "/bin/sh", ["/bin/sh", "-c", "printf 'ESCAPED' > {h4_out}"], ["PATH=/usr/bin:/bin"])
    if pid <= 0 {{ exit(1) }}
    sleep_ns(150000000)
}}
'''
        h4_bin = os.path.join(td, "p2_h4_failclosed")
        r_h4b, _ = build_spar(h4_src, h4_bin, td=td)
        r_h4r = run_bin(h4_bin) if r_h4b.returncode == 0 else r_h4b
        check(
            "[H-4] pty_spawn child fails closed when TIOCSCTTY fails on bad slave_fd (no execve)",
            r_h4b.returncode == 0 and r_h4r.returncode == 0 and (not os.path.exists(h4_out)),
            f"rc={r_h4r.returncode} escaped={os.path.exists(h4_out)}",
        )

        # 7e. [H-5] pty_spawn rejects non-empty [int] for argv / envp with E0301 (host + x86_64)
        bad_argv_src = 'allow proc\nallow alloc\nrun { _ = pty_spawn(0, "/bin/sh", [1, 2], []) }\n'
        bad_envp_src = 'allow proc\nallow alloc\nrun { _ = pty_spawn(0, "/bin/sh", [], [1]) }\n'
        r_ba1, _ = build_spar(bad_argv_src, os.path.join(td, "h5_ba_host"), td=td)
        r_be1, _ = build_spar(bad_envp_src, os.path.join(td, "h5_be_host"), td=td)
        r_ba2, _ = build_spar(bad_argv_src, os.path.join(td, "h5_ba_x64"), extra_args=["--target=x86_64"], td=td)
        r_be2, _ = build_spar(bad_envp_src, os.path.join(td, "h5_be_x64"), extra_args=["--target=x86_64"], td=td)
        check(
            "[H-5] pty_spawn rejects non-empty [int] argv/envp with E0301 (host + x86_64)",
            all(r.returncode != 0 and "E0301" in (r.stdout + r.stderr) for r in (r_ba1, r_be1, r_ba2, r_be2)),
        )

        # 7f. [M-6 & M-7] Pre-clone validation returns -22 cleanly (NUL in bin/argv/envp, argc > 31)
        m67_src = '''allow proc
allow alloc
allow stdout

run {
    fds = ints_new(2)
    if pty_open(24, 80, fds) != 0 { exit(1) }
    mfd = fds[0]
    sfd = fds[1]
    # Build bin with embedded NUL
    bn = bytes_new(16)
    bytes_push_str(bn, "/bin/sh")
    bytes_push(bn, 0)
    bytes_push(bn, 120)
    bad_bin = bytes_take_str(bn)
    if pty_spawn(sfd, bad_bin, [], []) != -22 { exit(2) }
    # Build argv with embedded NUL
    an = bytes_new(16)
    bytes_push_str(an, "arg")
    bytes_push(an, 0)
    bytes_push(an, 121)
    bad_arg = bytes_take_str(an)
    if pty_spawn(sfd, "/bin/sh", ["/bin/sh", bad_arg], []) != -22 { exit(3) }
    # Build argv with 32 elements (exceeds 31 cap -> -22 pre-clone, no silent truncation!)
    big_argv = [
        "0","1","2","3","4","5","6","7","8","9","10","11","12","13","14","15",
        "16","17","18","19","20","21","22","23","24","25","26","27","28","29","30","31"
    ]
    if pty_spawn(sfd, "/bin/sh", big_argv, []) != -22 { exit(4) }
    # Build envp with embedded NUL
    en = bytes_new(16)
    bytes_push_str(en, "K=V")
    bytes_push(en, 0)
    bytes_push(en, 122)
    bad_env = bytes_take_str(en)
    if pty_spawn(sfd, "/bin/sh", [], [bad_env]) != -22 { exit(5) }
    _ = fd_close(sfd)
    _ = fd_close(mfd)
    print("M67_OK")
}
'''
        m67_bin = os.path.join(td, "p2_m67_preclone")
        r_m67b, _ = build_spar(m67_src, m67_bin, td=td)
        r_m67r = run_bin(m67_bin) if r_m67b.returncode == 0 else r_m67b
        check(
            "[M-6/M-7] pty_spawn pre-clone rejects NUL in bin/argv/envp and argc==32 with -22",
            r_m67b.returncode == 0 and r_m67r.returncode == 0 and "M67_OK" in r_m67r.stdout,
            f"rc={r_m67r.returncode} out={r_m67r.stdout!r} err={r_m67r.stderr!r}",
        )

        # 7g. [M-8] spar inspect --trust --json counts pty_spawn under proc_exec_calls
        m8_path = os.path.join(td, "m8_trust.spar")
        with open(m8_path, "w", encoding="utf-8") as fp:
            fp.write(pty_sb_src)
        r_tr = subprocess.run([SPAR, "inspect", "--trust", "--json", m8_path], cwd=ROOT, capture_output=True, text=True, timeout=30)
        tr_ok = False
        tr_detail = r_tr.stdout + r_tr.stderr
        if r_tr.returncode == 0:
            try:
                tdoc = json.loads(r_tr.stdout)
                tb = tdoc.get("trust_boundaries", {})
                tr_ok = int(tb.get("proc_exec_calls", 0)) >= 1
                tr_detail = f"proc_exec_calls={tb.get('proc_exec_calls')}"
            except Exception as exc:
                tr_detail = f"json err: {exc}"
        check("[M-8] spar inspect --trust --json reports proc_exec_calls >= 1 for pty_spawn", tr_ok, tr_detail)

        # 8. Exact minimal hello floors untouched (0 B delta!)
        hello_src = 'allow stdout\nrun {\n    print("hello")\n}\n'
        h_a64 = os.path.join(td, "hello_a64")
        h_a64_sb = os.path.join(td, "hello_a64_sb")
        h_x64 = os.path.join(td, "hello_x64")
        r_ha, _ = build_spar(hello_src, h_a64, extra_args=["--target=aarch64"], td=td)
        r_has, _ = build_spar(hello_src, h_a64_sb, extra_args=["--target=aarch64", "--sandbox"], td=td)
        r_hx, _ = build_spar(hello_src, h_x64, extra_args=["--target=x86_64"], td=td)
        sz_a64 = os.path.getsize(h_a64) if r_ha.returncode == 0 else -1
        sz_a64_sb = os.path.getsize(h_a64_sb) if r_has.returncode == 0 else -1
        sz_x64 = os.path.getsize(h_x64) if r_hx.returncode == 0 else -1
        check(
            "Exact binary floors preserved (680 B aarch64, 928 B --sandbox, 568 B x86_64)",
            sz_a64 == 680 and sz_a64_sb == 928 and sz_x64 == 568,
            f"a64={sz_a64}, a64_sb={sz_a64_sb}, x64={sz_x64}",
        )

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\n=== v0.9.1 P1.1 PR 2 PTY + inotify: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
