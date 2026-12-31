#!/usr/bin/env python3
"""v0.9.1 P1.1 PR 2b: Zero-Net FD I/O (fd_read/fd_write/fd_set_nonblock),
proc_waitpid, and Module-Relative `use ../` Resolution Suite.
"""
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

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
    td = tempfile.mkdtemp(prefix="spar_p2b_fd_io_")
    try:
        # 1. Live 0-net --sandbox PTY interactive round-trip with nested zero-C SparLang child:
        #    pty_open -> fd_set_nonblock -> fd_read(-EAGAIN) -> pty_spawn(spar_child)
        #    -> fd_write -> epoll_wait + fd_read -> proc_waitpid reap (exit 42) -> -ECHILD
        child_bin = os.path.join(td, "p2b_child_tty")
        child_src = '''allow stdin
allow stdout
allow fs.read
allow alloc

run {
    b = bytes_new(64)
    n = fd_read(0, b, 64)
    if n > 0 and str_contains(str_slice(b, 0, n), "PING") {
        print("SPAR_PTY_RW_OK")
        exit(42)
    }
    exit(99)
}
'''
        r_cb, _ = build_spar(child_src, child_bin, td=td)
        check("Build zero-C SparLang PTY child helper", r_cb.returncode == 0, r_cb.stderr + r_cb.stdout)

        pty_rw_src = f'''allow proc("{child_bin}")
allow alloc
allow clock
allow stdout

run {{
    fds = ints_new(2)
    if pty_open(24, 80, fds) != 0 {{ exit(1) }}
    mfd = fds[0]
    sfd = fds[1]
    if fd_set_nonblock(mfd) != 0 {{ exit(2) }}
    rbuf = bytes_new(512)
    # Empty non-blocking PTY master MUST return -11 (-EAGAIN)
    if fd_read(mfd, rbuf, 512) != -11 {{ exit(3) }}
    pid = pty_spawn(sfd, "{child_bin}", ["{child_bin}"], [])
    if pid <= 0 {{ exit(4) }}
    _ = fd_close(sfd)
    # WNOHANG while child is waiting for input should return 0 (or reaped if ultra-fast)
    w0 = proc_waitpid(pid, 1)
    if w0 < 0 {{ exit(5) }}
    cmd = bytes_new(64)
    bytes_push_str(cmd, "PING\\n")
    wn = fd_write(mfd, cmd, len(cmd))
    if wn != len(cmd) {{ exit(6) }}
    ep = epoll_new()
    if ep < 0 {{ exit(7) }}
    if epoll_add(ep, mfd, 1) != 0 {{ exit(8) }}
    out = bytes_new(1024)
    evs = ints_new(8)
    found = 0
    for tries in 0..200 {{
        _ = epoll_wait(ep, evs, 20)
        n = fd_read(mfd, rbuf, 512)
        if n > 0 {{
            for bi in 0..n {{
                bytes_push(out, bytes_get(rbuf, bi))
            }}
            if str_contains(str_slice(out, 0, len(out)), "SPAR_PTY_RW_OK") {{
                found = 1
                break
            }}
        }}
    }}
    if found == 0 {{ exit(9) }}
    # Reap child blocking (nohang=0): packed (reaped_pid << 16) | (wstatus & 0xFFFF)
    wr = proc_waitpid(pid, 0)
    if wr <= 0 {{ exit(10) }}
    rpid = wr >> 16
    ws = wr & 0xFFFF
    ec = (ws >> 8) & 0xFF
    sig = ws & 0x7F
    if rpid != pid or sig != 0 or ec != 42 {{ exit(11) }}
    # Already reaped -> -10 (-ECHILD)
    if proc_waitpid(pid, 0) != -10 {{ exit(12) }}
    _ = fd_close(ep)
    _ = fd_close(mfd)
    print("P2B_PTY_RW_OK")
}}
'''
        pty_rw_bin = os.path.join(td, "p2b_pty_rw")
        r_b1, _ = build_spar(pty_rw_src, pty_rw_bin, extra_args=["--sandbox"], td=td)
        check("Build 0-net --sandbox interactive PTY + epoll + waitpid binary", r_b1.returncode == 0, r_b1.stderr + r_b1.stdout)
        if r_b1.returncode == 0:
            r_r1 = run_bin(pty_rw_bin)
            check(
                "Live 0-net --sandbox PTY fd_set_nonblock + fd_write + epoll_wait + fd_read + proc_waitpid(exit=42)",
                r_r1.returncode == 0 and "P2B_PTY_RW_OK" in r_r1.stdout,
                f"rc={r_r1.returncode} out={r_r1.stdout!r} err={r_r1.stderr!r}",
            )

        # 2. Live 0-net --sandbox allow unix + fd_set_nonblock + fd_write + fd_read + stdio capability isolation (-13)
        sock_path = os.path.join(td, "p2b_ux.sock")
        ux_io_src = f'''allow unix
allow alloc

run {{
    # No allow stdin / stdout / stderr -> stdio FDs 0/1/2 MUST fail closed with -13 (-EACCES)!
    buf = bytes_new(32)
    bytes_push_str(buf, "hello")
    if fd_read(0, buf, 8) != -13 {{ exit(1) }}
    if fd_write(1, buf, 5) != -13 {{ exit(2) }}
    if fd_write(2, buf, 5) != -13 {{ exit(3) }}
    if fd_set_nonblock(0) != -13 {{ exit(4) }}
    if fd_set_nonblock(1) != -13 {{ exit(5) }}
    if fd_set_nonblock(2) != -13 {{ exit(6) }}
    # Adversarial FD & buffer validation
    if fd_read(-1, buf, 8) != -9 {{ exit(7) }}
    if fd_read(1 << 32, buf, 8) != -9 {{ exit(8) }}
    if fd_write(-1, buf, 1) != -9 {{ exit(9) }}
    if fd_write(1 << 32, buf, 1) != -9 {{ exit(10) }}
    if fd_set_nonblock(-1) != -9 {{ exit(11) }}
    if fd_set_nonblock(1 << 32) != -9 {{ exit(12) }}
    # Live AF_UNIX non-blocking round-trip
    lfd = unix_listen("{sock_path}")
    if lfd < 0 {{ exit(13) }}
    if fd_set_nonblock(lfd) != 0 {{ exit(14) }}
    cfd = unix_connect("{sock_path}")
    if cfd < 0 {{ exit(15) }}
    sfd = unix_accept(lfd)
    if sfd < 0 {{ exit(16) }}
    if fd_set_nonblock(sfd) != 0 {{ exit(17) }}
    rb = bytes_new(64)
    # Empty non-blocking unix socket -> -11 (-EAGAIN)
    if fd_read(sfd, rb, 64) != -11 {{ exit(18) }}
    # Read-only bytes_view rejected on fd_read (-22), allowed on fd_write!
    vw = bytes_view(buf, 0, 5)
    if fd_read(sfd, vw, 5) != -22 {{ exit(19) }}
    if fd_write(cfd, buf, -1) != -22 {{ exit(20) }}
    if fd_write(cfd, buf, 6) != -22 {{ exit(21) }}
    if fd_write(cfd, buf, 0) != 0 {{ exit(22) }}
    if fd_write(cfd, vw, 5) != 5 {{ exit(23) }}
    n = fd_read(sfd, rb, 64)
    if n != 5 or len(rb) != 5 {{ exit(24) }}
    if bytes_get(rb, 0) != 104 or bytes_get(rb, 4) != 111 {{ exit(25) }}
    _ = fd_close(sfd)
    _ = fd_close(cfd)
    _ = fd_close(lfd)
}}
'''
        ux_io_bin = os.path.join(td, "p2b_ux_io")
        r_b2, _ = build_spar(ux_io_src, ux_io_bin, extra_args=["--sandbox"], td=td)
        r_r2 = run_bin(ux_io_bin) if r_b2.returncode == 0 else r_b2
        check(
            "Live 0-net --sandbox AF_UNIX fd_set_nonblock + fd_write(bytes_view) + fd_read + stdio -13 isolation",
            r_b2.returncode == 0 and r_r2.returncode == 0,
            f"brc={r_b2.returncode} rrc={r_r2.returncode} err={r_b2.stderr + r_b2.stdout!r}",
        )

        # 3. proc_waitpid adversarial PID validation + pid == -1 reap-any (live /bin/sh)
        wp_src = '''allow proc("/bin/sh")
allow alloc
allow stdout

run {
    if proc_waitpid(0, 0) != -22 { exit(1) }
    if proc_waitpid(-2, 0) != -22 { exit(2) }
    if proc_waitpid(1 << 32, 0) != -22 { exit(3) }
    fds = ints_new(2)
    if pty_open(24, 80, fds) != 0 { exit(4) }
    pid = pty_spawn(fds[1], "/bin/sh", ["/bin/sh", "-c", "exit 7"], ["PATH=/usr/bin:/bin"])
    if pid <= 0 { exit(5) }
    _ = fd_close(fds[1])
    wr = proc_waitpid(-1, 0)
    if (wr >> 16) != pid or ((wr >> 8) & 0xFF) != 7 { exit(6) }
    _ = fd_close(fds[0])
    print("WP_ANY_OK")
}
'''
        wp_bin = os.path.join(td, "p2b_wp_any")
        r_b3, _ = build_spar(wp_src, wp_bin, td=td)
        r_r3 = run_bin(wp_bin) if r_b3.returncode == 0 else r_b3
        check(
            "Live proc_waitpid(-1, 0) reap-any (/bin/sh exit 7) + adversarial PID validation (-22)",
            r_b3.returncode == 0 and r_r3.returncode == 0 and "WP_ANY_OK" in r_r3.stdout,
            f"rc={r_r3.returncode} out={r_r3.stdout!r} err={r_r3.stderr!r}",
        )

        # 4. Compile-time capability, purity, par_for E0503, and wasm32 E0411 gates
        r_c1, _ = build_spar('allow alloc\nrun { _ = fd_read(3, bytes_new(8), 8) }\n', os.path.join(td, "c_fdr"), td=td)
        check("fd_read with allow alloc-only rejected with E0401", r_c1.returncode != 0 and "E0401" in (r_c1.stdout + r_c1.stderr))

        r_c2, _ = build_spar('allow alloc\nrun { _ = fd_write(3, bytes_new(8), 0) }\n', os.path.join(td, "c_fdw"), td=td)
        check("fd_write with allow alloc-only rejected with E0401", r_c2.returncode != 0 and "E0401" in (r_c2.stdout + r_c2.stderr))

        r_c3, _ = build_spar('allow alloc\nrun { _ = fd_set_nonblock(3) }\n', os.path.join(td, "c_fdn"), td=td)
        check("fd_set_nonblock with allow alloc-only rejected with E0401", r_c3.returncode != 0 and "E0401" in (r_c3.stdout + r_c3.stderr))

        r_c4, _ = build_spar('allow unix\nrun { _ = proc_waitpid(1, 1) }\n', os.path.join(td, "c_wp"), td=td)
        check("proc_waitpid without allow proc rejected with E0401", r_c4.returncode != 0 and "E0401" in (r_c4.stdout + r_c4.stderr))

        r_c5, _ = build_spar('allow unix\nallow alloc\npure fn bad() int { return fd_set_nonblock(3) }\nrun { _ = bad() }\n', os.path.join(td, "c_pure"), td=td)
        check("fd_set_nonblock inside pure fn rejected with E0402", r_c5.returncode != 0 and "E0402" in (r_c5.stdout + r_c5.stderr))

        par_fdr_src = 'allow unix\nallow alloc\nrun {\n    b = bytes_new(16)\n    par for i in 0..2 { _ = fd_read(i + 3, b, 8) }\n}\n'
        r_pf, _ = build_spar(par_fdr_src, os.path.join(td, "c_par_fdr"), td=td)
        check("par for mutating outer buf via fd_read rejected with E0503", r_pf.returncode != 0 and "E0503" in (r_pf.stdout + r_pf.stderr))

        r_w1, _ = build_spar('allow alloc\nfn main() int { return fd_set_nonblock(3) }\n', os.path.join(td, "w_fdn.wasm"), extra_args=["--target=wasm32"], td=td)
        r_w2, _ = build_spar('allow alloc\nfn main() int { return proc_waitpid(1, 1) }\n', os.path.join(td, "w_wp.wasm"), extra_args=["--target=wasm32"], td=td)
        check("fd_set_nonblock & proc_waitpid under --target=wasm32 rejected with E0411",
              r_w1.returncode != 0 and "E0411" in (r_w1.stdout + r_w1.stderr) and r_w2.returncode != 0 and "E0411" in (r_w2.stdout + r_w2.stderr))

        # 5. Seccomp-BPF: strict fcntl(F_GETFL|F_SETFL)-only filter (NO unconditional fcntl allow!) + tree-shaking
        x64_ux_bin = os.path.join(td, "p2b_ux_x64_sb")
        r_xu, _ = build_spar(ux_io_src, x64_ux_bin, extra_args=["--target=x86_64", "--sandbox"], td=td)
        wx_u, _ = check_elf_wx(x64_ux_bin) if r_xu.returncode == 0 else (False, "fail")
        ux_host_bytes = open(ux_io_bin, "rb").read() if os.path.exists(ux_io_bin) else b""
        ux_x64_bytes = open(x64_ux_bin, "rb").read() if os.path.exists(x64_ux_bin) else b""
        b_fcntl_host_uncond = struct.pack("<HBBI", 0x15, 0, 1, 72 if IS_X64 else 25) + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        b_fcntl_x64_uncond = struct.pack("<HBBI", 0x15, 0, 1, 72) + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        b_f_getfl = struct.pack("<HBBI", 0x15, 1, 0, 3) + struct.pack("<HBBI", 0x15, 0, 1, 4)
        check(
            "Seccomp-BPF restricts fd_set_nonblock fcntl to F_GETFL|F_SETFL only (host + x86_64 W^X)",
            r_xu.returncode == 0 and wx_u
            and (b_fcntl_host_uncond not in ux_host_bytes)
            and (b_fcntl_x64_uncond not in ux_x64_bytes)
            and (b_f_getfl in ux_host_bytes)
            and (b_f_getfl in ux_x64_bytes),
        )

        # 6. Module loader fix: relative `use ../...` inside an imported module resolves relative to the importing module's dir!
        mod_root = os.path.join(td, "mod_rel_test")
        os.makedirs(os.path.join(mod_root, "apps", "shell"), exist_ok=True)
        os.makedirs(os.path.join(mod_root, "libs", "ui", "src"), exist_ok=True)
        os.makedirs(os.path.join(mod_root, "libs", "font"), exist_ok=True)
        with open(os.path.join(mod_root, "libs", "font", "glyph.spar"), "w", encoding="utf-8") as fp:
            fp.write("pure fn glyph_magic() int {\n    return 777\n}\n")
        with open(os.path.join(mod_root, "libs", "ui", "src", "draw.spar"), "w", encoding="utf-8") as fp:
            fp.write("use ../../font/glyph\npure fn draw_val() int {\n    return glyph.glyph_magic() + 1\n}\n")
        entry_spar = os.path.join(mod_root, "apps", "shell", "main.spar")
        with open(entry_spar, "w", encoding="utf-8") as fp:
            fp.write("allow stdout\nuse ../../libs/ui/src/draw\nrun {\n    if draw.draw_val() != 778 { exit(1) }\n    print(\"REL_MOD_OK\")\n}\n")
        mod_bin = os.path.join(td, "p2b_rel_mod")
        r_mb = subprocess.run([SPAR, "build", entry_spar, "-o", mod_bin], cwd=ROOT, capture_output=True, text=True, timeout=30)
        r_mr = run_bin(mod_bin) if r_mb.returncode == 0 else r_mb
        check(
            "Transitive relative `use ../../...` inside imported module resolves relative to importing module's dir",
            r_mb.returncode == 0 and r_mr.returncode == 0 and "REL_MOD_OK" in r_mr.stdout,
            f"brc={r_mb.returncode} rrc={r_mr.returncode} out={r_mr.stdout!r} err={r_mb.stderr + r_mb.stdout!r}",
        )

        # 6b. Red-Team Regression Suite (F-1, F-2, F-3, F-4, F-5)
        # [F-1] Zero-authority module isolation on stdio FDs: root has stdin/stdout/stderr,
        #       imported module only has allow unix, alloc -> MUST get -13 on fd 0/1/2!
        f1_dir = os.path.join(td, "f1_mod")
        os.makedirs(f1_dir, exist_ok=True)
        with open(os.path.join(f1_dir, "untrusted.spar"), "w", encoding="utf-8") as fp:
            fp.write('''allow unix
allow alloc

fn probe_stdio() int {
    b = bytes_new(16)
    bytes_push_str(b, "x")
    if fd_read(0, b, 1) != -13 { return 1 }
    if fd_write(1, b, 1) != -13 { return 2 }
    if fd_write(2, b, 1) != -13 { return 3 }
    if fd_set_nonblock(0) != -13 { return 4 }
    if fd_set_nonblock(1) != -13 { return 5 }
    if fd_set_nonblock(2) != -13 { return 6 }
    return 0
}
''')
        f1_main = os.path.join(f1_dir, "main.spar")
        with open(f1_main, "w", encoding="utf-8") as fp:
            fp.write('''allow stdin
allow stdout
allow stderr
allow unix
allow alloc
use untrusted allow unix, alloc

run {
    if untrusted.probe_stdio() != 0 { exit(1) }
    print("F1_OK")
}
''')
        f1_bin = os.path.join(td, "p2b_f1")
        r_f1b = subprocess.run([SPAR, "build", f1_main, "-o", f1_bin], cwd=ROOT, capture_output=True, text=True, timeout=30)
        r_f1r = run_bin(f1_bin) if r_f1b.returncode == 0 else r_f1b
        check(
            "[F-1] Imported module without stdio grant gets -13 on fd 0/1/2 even when root has allow stdin/stdout/stderr",
            r_f1b.returncode == 0 and r_f1r.returncode == 0 and "F1_OK" in r_f1r.stdout,
            f"brc={r_f1b.returncode} rrc={r_f1r.returncode} out={r_f1r.stdout!r} err={r_f1b.stderr + r_f1b.stdout!r}",
        )

        # [F-2] Cross-direction stdio isolation: fd_read(1/2) ALWAYS -13 even with allow stdout/stderr; fd_write(0) ALWAYS -13 even with allow stdin!
        f2_src = '''allow stdin
allow stdout
allow stderr
allow unix
allow alloc

run {
    b = bytes_new(16)
    bytes_push_str(b, "x")
    if fd_read(1, b, 1) != -13 { exit(1) }
    if fd_read(2, b, 1) != -13 { exit(2) }
    if fd_write(0, b, 1) != -13 { exit(3) }
    print("F2_OK")
}
'''
        f2_bin = os.path.join(td, "p2b_f2")
        r_f2b, _ = build_spar(f2_src, f2_bin, td=td)
        r_f2r = run_bin(f2_bin) if r_f2b.returncode == 0 else r_f2b
        check(
            "[F-2] Cross-direction stdio blocked: fd_read(1/2)==-13 and fd_write(0)==-13 even with full stdio allow",
            r_f2b.returncode == 0 and r_f2r.returncode == 0 and "F2_OK" in r_f2r.stdout,
            f"rc={r_f2r.returncode} out={r_f2r.stdout!r} err={r_f2r.stderr!r}",
        )

        # [F-3] Directional fs.read / fs.write enforcement + directional Seccomp-BPF (fs.read + fd_read MUST NOT open SYS_write!)
        r_f3a, _ = build_spar('allow fs.read\nallow alloc\nrun { b = bytes_new(8); _ = fd_write(3, b, 0) }\n', os.path.join(td, "f3_ro_wr"), td=td)
        r_f3b, _ = build_spar('allow fs.write\nallow alloc\nrun { b = bytes_new(8); _ = fd_read(3, b, 8) }\n', os.path.join(td, "f3_wo_rd"), td=td)
        f3_ro_bin = os.path.join(td, "f3_ro_sb")
        r_f3c, _ = build_spar('allow fs.read\nallow alloc\nrun { b = bytes_new(8); _ = fd_read(3, b, 8) }\n', f3_ro_bin, extra_args=["--sandbox"], td=td)
        f3_bytes = open(f3_ro_bin, "rb").read() if r_f3c.returncode == 0 else b""
        b_write_host = struct.pack("<HBBI", 0x15, 0, 1, 1 if IS_X64 else 64) + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        check(
            "[F-3] allow fs.read rejects fd_write (E0401) & omits SYS_write in --sandbox; allow fs.write rejects fd_read (E0401)",
            r_f3a.returncode != 0 and "E0401" in (r_f3a.stdout + r_f3a.stderr)
            and r_f3b.returncode != 0 and "E0401" in (r_f3b.stdout + r_f3b.stderr)
            and r_f3c.returncode == 0 and (b_write_host not in f3_bytes),
        )

        # [F-4] Normalized resolved-path deduplication: diamond import loads once AND distinct `../common/util` from two dirs do NOT collide!
        f4_root = os.path.join(td, "f4_diamond")
        os.makedirs(os.path.join(f4_root, "apps", "shell"), exist_ok=True)
        os.makedirs(os.path.join(f4_root, "libs", "ui", "src"), exist_ok=True)
        os.makedirs(os.path.join(f4_root, "libs", "font"), exist_ok=True)
        os.makedirs(os.path.join(f4_root, "a", "sub"), exist_ok=True)
        os.makedirs(os.path.join(f4_root, "a", "common"), exist_ok=True)
        os.makedirs(os.path.join(f4_root, "b", "sub"), exist_ok=True)
        os.makedirs(os.path.join(f4_root, "b", "common"), exist_ok=True)
        with open(os.path.join(f4_root, "libs", "font", "glyph.spar"), "w", encoding="utf-8") as fp:
            fp.write("record Glyph { w: int }\npure fn glyph_v() int { return 100 }\n")
        with open(os.path.join(f4_root, "libs", "ui", "src", "draw.spar"), "w", encoding="utf-8") as fp:
            fp.write("use ../../font/glyph\npure fn draw_v() int { return glyph.glyph_v() + 23 }\n")
        with open(os.path.join(f4_root, "a", "common", "util.spar"), "w", encoding="utf-8") as fp:
            fp.write("pure fn a_val() int { return 10 }\n")
        with open(os.path.join(f4_root, "b", "common", "util.spar"), "w", encoding="utf-8") as fp:
            fp.write("pure fn b_val() int { return 20 }\n")
        with open(os.path.join(f4_root, "a", "sub", "ma.spar"), "w", encoding="utf-8") as fp:
            fp.write("use ../common/util\npure fn get_a() int { return a_val() }\n")
        with open(os.path.join(f4_root, "b", "sub", "mb.spar"), "w", encoding="utf-8") as fp:
            fp.write("use ../common/util\npure fn get_b() int { return b_val() }\n")
        f4_main = os.path.join(f4_root, "apps", "shell", "main.spar")
        with open(f4_main, "w", encoding="utf-8") as fp:
            fp.write('''allow stdout
use ../../libs/font/glyph
use ../../libs/ui/src/draw
use ../../a/sub/ma
use ../../b/sub/mb

run {
    tot = glyph.glyph_v() + draw.draw_v() + ma.get_a() + mb.get_b()
    if tot != 253 { exit(1) }
    print("F4_OK")
}
''')
        f4_bin = os.path.join(td, "p2b_f4")
        r_f4b = subprocess.run([SPAR, "build", f4_main, "-o", f4_bin], cwd=ROOT, capture_output=True, text=True, timeout=30)
        r_f4r = run_bin(f4_bin) if r_f4b.returncode == 0 else r_f4b
        check(
            "[F-4] Normalized resolved-path dedup: diamond import loads once & distinct ../common/util files both load",
            r_f4b.returncode == 0 and r_f4r.returncode == 0 and "F4_OK" in r_f4r.stdout,
            f"brc={r_f4b.returncode} rrc={r_f4r.returncode} out={r_f4r.stdout!r} err={r_f4b.stderr + r_f4b.stdout!r}",
        )

        # 7. Cross-target compilation (macos-arm64, windows-x86_64, windows-arm64) + exact minimal floors
        xtarget_src = '''allow proc
allow alloc

run {
    b = bytes_new(16)
    _ = fd_set_nonblock(3)
    _ = fd_set_cloexec(3, true)
    _ = fd_set_cloexec(3, false)
    _ = fd_read(3, b, 8)
    _ = fd_write(3, b, 0)
    _ = proc_waitpid(1, 1)
}
'''
        for tgt, ext in [("macos-arm64", ".macho"), ("windows-x86_64", ".exe"), ("windows-arm64", "_a64.exe")]:
            r_t, _ = build_spar(xtarget_src, os.path.join(td, f"p2b_{tgt}{ext}"), extra_args=[f"--target={tgt}"], td=td)
            check(f"Cross-compile PR 2b + ISSUE-131 to --target={tgt} (-38 stubs)", r_t.returncode == 0, r_t.stdout + r_t.stderr)

        # 8. ISSUE-131: fd_set_cloexec(fd: int, cloexec: bool) int — live --sandbox exec inheritance, stdio isolation, Seccomp-BPF & gates!
        child_probe_bin = os.path.join(td, "cloexec_child_probe")
        r_cpb, _ = build_spar('''allow fs.read
allow env
allow alloc
run {
    if arg_count() < 2 { exit(99) }
    s = arg_at(1)
    tfd = 0
    for i in 0..len(s) {
        c = str_byte(s, i)
        if c >= 48 and c <= 57 { tfd = (tfd * 10) + (c - 48) }
    }
    st = ints_new(8)
    rc = fd_fstat(tfd, st)
    if rc == 0 { exit(42) }
    exit(43)
}
''', child_probe_bin, td=td)
        parent_cloexec_bin = os.path.join(td, "cloexec_parent_sb")
        r_pcb, _ = build_spar(f'''allow proc
allow fs.read
allow alloc

fn check_stdio_isolated() int {{
    if fd_set_cloexec(0, true) != -13 {{ return 1 }}
    if fd_set_cloexec(1, false) != -13 {{ return 2 }}
    if fd_set_cloexec(2, true) != -13 {{ return 3 }}
    if fd_set_cloexec(-1, true) != -9 {{ return 4 }}
    if fd_set_cloexec(1 << 32, false) != -9 {{ return 5 }}
    return 0
}}

run {{
    if check_stdio_isolated() != 0 {{ exit(10) }}
    in_b = bytes_new(0)
    out_b = bytes_new(64)
    err_b = bytes_new(64)
    # 1. memfd_create_rw sets MFD_CLOEXEC by default -> child gets -EBADF (exit 43)
    mfd = memfd_create_rw("i131_test", 4096)
    if mfd < 0 {{ exit(11) }}
    c1 = proc_exec_io("{child_probe_bin}", ["{child_probe_bin}", int_to_str(mfd)], [], "", in_b, out_b, err_b)
    if c1 != 43 {{ exit(12) }}
    # 2. fd_set_cloexec(mfd, false) clears FD_CLOEXEC -> child inherits mfd (fd_fstat==0, exit 42)!
    if fd_set_cloexec(mfd, false) != 0 {{ exit(13) }}
    c2 = proc_exec_io("{child_probe_bin}", ["{child_probe_bin}", int_to_str(mfd)], [], "", in_b, out_b, err_b)
    if c2 != 42 {{ exit(14) }}
    # 3. fd_set_cloexec(mfd, true) restores FD_CLOEXEC -> child gets -EBADF again (exit 43)!
    if fd_set_cloexec(mfd, true) != 0 {{ exit(15) }}
    c3 = proc_exec_io("{child_probe_bin}", ["{child_probe_bin}", int_to_str(mfd)], [], "", in_b, out_b, err_b)
    if c3 != 43 {{ exit(16) }}
    # 4. Also works on fd_open_ro_nofollow!
    rfd = fd_open_ro_nofollow("{child_probe_bin}")
    if rfd < 0 {{ exit(17) }}
    if fd_set_cloexec(rfd, false) != 0 {{ exit(18) }}
    c4 = proc_exec_io("{child_probe_bin}", ["{child_probe_bin}", int_to_str(rfd)], [], "", in_b, out_b, err_b)
    if c4 != 42 {{ exit(19) }}
    if fd_set_cloexec(rfd, true) != 0 {{ exit(20) }}
    c5 = proc_exec_io("{child_probe_bin}", ["{child_probe_bin}", int_to_str(rfd)], [], "", in_b, out_b, err_b)
    if c5 != 43 {{ exit(21) }}
    exit(0)
}}
''', parent_cloexec_bin, extra_args=["--sandbox"], td=td)
        r_pcr = run_bin(parent_cloexec_bin) if (r_cpb.returncode == 0 and r_pcb.returncode == 0) else r_pcb
        check(
            "[ISSUE-131] Live --sandbox fd_set_cloexec(mfd/rfd, false|true) exec inheritance + stdio -13 + bad-fd -9",
            r_cpb.returncode == 0 and r_pcb.returncode == 0 and r_pcr.returncode == 0,
            f"cpb={r_cpb.returncode} pcb={r_pcb.returncode} run={r_pcr.returncode} err={(r_pcb.stdout + r_pcb.stderr)[:200]}",
        )

        # Seccomp-BPF isolation for fd_set_cloexec: ONLY cmd==2 (F_SETFD) & arg in {0,1}; NEVER widens F_GETFL/F_SETFL!
        # Also execute LIVE --sandbox binary combining fd_set_nonblock + fd_set_cloexec WITHOUT proc_exec_io (M2)!
        clx_host_sb = os.path.join(td, "clx_only_host_sb")
        clx_x64_sb = os.path.join(td, "clx_only_x64_sb")
        nb_only_sb = os.path.join(td, "nb_only_host_sb")
        clx_live_sb = os.path.join(td, "clx_live_seccomp_sb")
        clx_only_src = 'allow unix\nrun { _ = fd_set_cloexec(3, true) }\n'
        r_ch, _ = build_spar(clx_only_src, clx_host_sb, extra_args=["--sandbox"], td=td)
        r_cx, _ = build_spar(clx_only_src, clx_x64_sb, extra_args=["--target=x86_64", "--sandbox"], td=td)
        r_nb, _ = build_spar('allow unix\nrun { _ = fd_set_nonblock(3) }\n', nb_only_sb, extra_args=["--sandbox"], td=td)
        r_clive, _ = build_spar(f'''allow fs.read
run {{
    rfd = fd_open_ro_nofollow("{child_probe_bin}")
    if rfd < 0 {{ exit(1) }}
    if fd_set_nonblock(rfd) != 0 {{ exit(2) }}
    if fd_set_cloexec(rfd, false) != 0 {{ exit(3) }}
    if fd_set_cloexec(rfd, true) != 0 {{ exit(4) }}
    exit(0)
}}
''', clx_live_sb, extra_args=["--sandbox"], td=td)
        r_clive_run = run_bin(clx_live_sb) if r_clive.returncode == 0 else r_clive
        ch_b = open(clx_host_sb, "rb").read() if r_ch.returncode == 0 else b""
        cx_b = open(clx_x64_sb, "rb").read() if r_cx.returncode == 0 else b""
        nb_b = open(nb_only_sb, "rb").read() if r_nb.returncode == 0 else b""
        # Expect BPF snippet: JEQ 2 (F_SETFD), LD [36], JEQ 0, LD [32], JEQ 0 -> ALLOW, JEQ 1 -> ALLOW
        bpf_setfd_tail = (
            struct.pack("<HBBI", 0x15, 0, 6, 2) +
            struct.pack("<HBBI", 0x20, 0, 0, 36) +
            struct.pack("<HBBI", 0x15, 0, 4, 0) +
            struct.pack("<HBBI", 0x20, 0, 0, 32) +
            struct.pack("<HBBI", 0x15, 1, 0, 0) +
            struct.pack("<HBBI", 0x15, 0, 1, 1) +
            struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        )
        bpf_getfl = struct.pack("<HBBI", 0x15, 1, 0, 3) + struct.pack("<HBBI", 0x15, 0, 1, 4)
        check(
            "[ISSUE-131] Seccomp-BPF strict mutual isolation (F_SETFD(0|1) vs F_GETFL|F_SETFL, host + x86_64) + LIVE --sandbox execution",
            r_ch.returncode == 0 and r_cx.returncode == 0 and r_nb.returncode == 0
            and r_clive.returncode == 0 and r_clive_run.returncode == 0
            and (bpf_setfd_tail in ch_b) and (bpf_getfl not in ch_b)
            and (bpf_setfd_tail in cx_b) and (bpf_getfl not in cx_b)
            and (bpf_setfd_tail not in nb_b),
            f"live_rc={r_clive_run.returncode}",
        )

        # Static capability, purity, type, Secret (E0407), and Wasm32 fail-closed gates for fd_set_cloexec
        r_ic1, _ = build_spar('allow alloc\nrun { _ = fd_set_cloexec(3, true) }\n', os.path.join(td, "ic_e0401"), td=td)
        r_ic2, _ = build_spar('allow unix\npure fn bad() int { return fd_set_cloexec(3, true) }\nrun { _ = bad() }\n', os.path.join(td, "ic_e0402"), td=td)
        r_ic3, _ = build_spar('allow unix\nrun { _ = fd_set_cloexec(3, 1) }\n', os.path.join(td, "ic_e0301"), td=td)
        r_ic4, _ = build_spar('allow alloc\nfn main() int { return fd_set_cloexec(3, true) }\n', os.path.join(td, "ic_w.wasm"), extra_args=["--target=wasm32"], td=td)
        r_ic5, _ = build_spar('allow unix\nallow alloc\nrun { s = secret_new(4); _ = fd_set_cloexec(s, true) }\n', os.path.join(td, "ic_e0407"), td=td)
        check(
            "[ISSUE-131] Fail-closed gates: E0401 (alloc-only), E0402 (pure fn), E0301 (int vs bool), E0407 (Secret), E0411 (wasm32)",
            r_ic1.returncode != 0 and "E0401" in (r_ic1.stdout + r_ic1.stderr)
            and r_ic2.returncode != 0 and "E0402" in (r_ic2.stdout + r_ic2.stderr)
            and r_ic3.returncode != 0 and "E0301" in (r_ic3.stdout + r_ic3.stderr)
            and r_ic4.returncode != 0 and "E0411" in (r_ic4.stdout + r_ic4.stderr)
            and r_ic5.returncode != 0 and "E0407" in (r_ic5.stdout + r_ic5.stderr),
            f"rc=({r_ic1.returncode},{r_ic2.returncode},{r_ic3.returncode},{r_ic4.returncode},{r_ic5.returncode})",
        )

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

    print(f"\n=== v0.9.1 P1.1 PR 2b FD I/O + waitpid + rel-use: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
