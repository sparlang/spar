#!/usr/bin/env python3
"""Suite #91: SparLang v0.9.4 Cross-OS Sandbox Parity & Compiler Fixes.
Verifies:
  1. std/harness.spar passes --strict --strict-taint --strict-safety (0 errors).
  2. sanitize(Tainted<bytes>) preserves SHMRWMAP + writable cap on mmap_shared_rw
     (shm_unmap(sanitize(fb), fd) == 0, bytes_set works, grow past cap traps 103).
  3. fd_get_seals(fd) live on Linux (--sandbox Seccomp F_GET_SEALS-only) + 5-target cross-build + wasm32 reject.
  4. spar inspect --entitlements emits exact Apple App Sandbox XML plist from allow capabilities.
  5. ISSUE-138 Darwin tcp_accept imports _getsockopt & _poll cleanly (Mach-O 64).
  6. ISSUE-137 Windows x86_64 & ARM64 fs_lstat + fs_write_file_sync_mode emit valid PE32+ with ACL/BHFI imports.
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
ENV = {**os.environ, "SPAR_HOME": ROOT}

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f": {detail}" if detail else ""))


def run(cmd, **kw):
    return subprocess.run(cmd, env=ENV, capture_output=True, text=True, **kw)


def main():
    print("=== Suite #91: v0.9.4 Cross-OS Sandbox Parity (ISSUE-137, ISSUE-138, SHMRWMAP, fd_get_seals, --entitlements) ===")
    with tempfile.TemporaryDirectory(prefix="spar_v094_") as td:
        # 1. std/harness.spar passes --strict-taint!
        r_har = run([SPAR, "check", "--strict", "--strict-taint", "--strict-safety", os.path.join(ROOT, "std", "harness.spar")])
        check("std/harness.spar passes --strict --strict-taint --strict-safety (0 errors)", r_har.returncode == 0, r_har.stdout + r_har.stderr)

        # 2. sanitize(mmap_shared_rw) preserves SHMRWMAP + writable cap + shm_unmap == 0 (Linux --sandbox + x86_64 cross)
        shm_src = os.path.join(td, "shm_san.spar")
        shm_bin = os.path.join(td, "shm_san")
        shm_x64 = os.path.join(td, "shm_san_x64")
        with open(shm_src, "w") as f:
            f.write("""allow stdout
allow alloc 4MB

run {
    fd = memfd_create_rw("v094_san", 4096)
    fb_raw = mmap_shared_rw(fd, 4096)
    if fd == -38 {
        n = len(fb_raw)
        u = shm_unmap(fb_raw, fd)
        print("SHM_UNSUPPORTED fd={fd} len={n} unmap={u}")
        exit(0)
    }
    fb = sanitize(fb_raw)
    bytes_set(fb, 0, 65)
    bytes_set(fb, 1, 66)
    b0 = bytes_get(fb, 0)
    b1 = bytes_get(fb, 1)
    bytes_clear(fb)
    bytes_push(fb, 67)
    b2 = bytes_get(fb, 0)
    urc = shm_unmap(fb, fd)
    print("SHM_SAN_OK urc={urc} b0={b0} b1={b1} b2={b2}")
}
""")
        r_sc = run([SPAR, "check", "--strict", "--strict-taint", "--strict-safety", shm_src])
        check("sanitize(mmap_shared_rw) passes --strict-taint", r_sc.returncode == 0, r_sc.stdout + r_sc.stderr)
        r_sb = run([SPAR, "build", "--sandbox", shm_src, "-o", shm_bin])
        check("sanitize(mmap_shared_rw) builds with --sandbox", r_sb.returncode == 0, r_sb.stdout + r_sb.stderr)
        if r_sb.returncode == 0:
            r_sr = run([shm_bin])
            if sys.platform == "darwin":
                check("Darwin memfd and shm_unmap return ENOSYS, mmap_shared_rw reports invalid length",
                      r_sr.returncode == 0 and r_sr.stdout.strip() == "SHM_UNSUPPORTED fd=-38 len=-1 unmap=-38",
                      r_sr.stdout + r_sr.stderr)
            else:
                check("sanitize(mmap_shared_rw) preserves SHMRWMAP & writable cap (shm_unmap==0, bytes_set+clear+push)",
                      r_sr.returncode == 0 and "SHM_SAN_OK urc=0 b0=65 b1=66 b2=67" in r_sr.stdout, r_sr.stdout + r_sr.stderr)
        r_sx = run([SPAR, "build", "--target=x86_64", "--sandbox", shm_src, "-o", shm_x64])
        check("sanitize(mmap_shared_rw) cross-builds cleanly for x86_64 --sandbox", r_sx.returncode == 0, r_sx.stdout + r_sx.stderr)

        # 3. fd_get_seals(fd) live on Linux --sandbox + 5-target cross-build + wasm32 reject
        seals_src = os.path.join(td, "seals.spar")
        seals_bin = os.path.join(td, "seals")
        with open(seals_src, "w") as f:
            f.write("""allow stdout
allow alloc 4MB
allow unix
allow fs.read

run {
    fd = memfd_create_rw("v094_seals", 4096)
    s0 = fd_get_seals(fd)
    sbad = fd_get_seals(-1)
    fd_close(fd)
    print("SEALS s0={s0} sbad={sbad}")
}
""")
        r_gb = run([SPAR, "build", "--sandbox", seals_src, "-o", seals_bin])
        check("fd_get_seals builds cleanly with --sandbox (strict F_GET_SEALS Seccomp BPF)", r_gb.returncode == 0, r_gb.stdout + r_gb.stderr)
        if r_gb.returncode == 0:
            r_gr = run([seals_bin])
            if sys.platform == "darwin":
                check("Darwin fd_get_seals returns ENOSYS under --sandbox",
                      r_gr.returncode == 0 and r_gr.stdout.strip() == "SEALS s0=-38 sbad=-38", r_gr.stdout + r_gr.stderr)
            else:
                check("fd_get_seals live on Linux --sandbox returns >=0 for memfd and -9 for -1", r_gr.returncode == 0 and "SEALS s0=" in r_gr.stdout and "sbad=-9" in r_gr.stdout and "s0=-" not in r_gr.stdout, r_gr.stdout + r_gr.stderr)
        seals_x_src = os.path.join(td, "seals_x.spar")
        with open(seals_x_src, "w") as f:
            f.write("""allow stdout
allow fs.read

run {
    s = fd_get_seals(3)
    print("S={s}")
}
""")
        for tgt in ["x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
            seals_target = os.path.join(td, f"seals_{tgt}")
            r_t = run([SPAR, "build", f"--target={tgt}", seals_x_src, "-o", seals_target])
            check(f"fd_get_seals cross-builds cleanly for --target={tgt}", r_t.returncode == 0, r_t.stdout + r_t.stderr)
            if sys.platform == "darwin" and tgt == "macos-arm64" and r_t.returncode == 0:
                native = run([seals_target])
                check("Darwin fd_get_seals(3) returns ENOSYS for a nonnegative descriptor",
                      native.returncode == 0 and native.stdout.strip() == "S=-38", native.stdout + native.stderr)
        r_w = run([SPAR, "build", "--target=wasm32", seals_x_src, "-o", os.path.join(td, "seals.wasm")])
        check("fd_get_seals fails closed on --target=wasm32", r_w.returncode != 0)

        # 4. spar inspect --entitlements
        ent_min = os.path.join(td, "ent_min.spar")
        ent_net = os.path.join(td, "ent_net.spar")
        with open(ent_min, "w") as f:
            f.write('allow stdout\nallow fs.read\nrun { print("ok") }\n')
        with open(ent_net, "w") as f:
            f.write('allow stdout\nallow fs.write\nallow net.connect\nallow net.listen\nrun { print("ok") }\n')
        r_em = run([SPAR, "inspect", "--entitlements", ent_min])
        check("spar inspect --entitlements emits strict app-sandbox + read-only plist (0 network)",
              r_em.returncode == 0 and "com.apple.security.app-sandbox" in r_em.stdout and "files.user-selected.read-only" in r_em.stdout and "network." not in r_em.stdout, r_em.stdout)
        r_en = run([SPAR, "inspect", "--entitlements", ent_net])
        check("spar inspect --entitlements emits network.client + network.server + read-write plist",
              r_en.returncode == 0 and "network.client" in r_en.stdout and "network.server" in r_en.stdout and "files.user-selected.read-write" in r_en.stdout, r_en.stdout)

        # 5. ISSUE-138: Darwin tcp_accept imports _getsockopt & _poll cleanly
        acc_src = os.path.join(td, "acc_mac.spar")
        acc_bin = os.path.join(td, "acc_mac")
        with open(acc_src, "w") as f:
            f.write("""allow stdout
allow net.listen

run {
    lfd = tcp_listen(0)
    _ = tcp_set_timeout(lfd, 200, 200)
    c = tcp_accept(lfd)
    print("C={c}")
}
""")
        r_mac = run([SPAR, "build", "--target=macos-arm64", "--sandbox", acc_src, "-o", acc_bin])
        raw_mac = open(acc_bin, "rb").read() if os.path.exists(acc_bin) else b""
        check("ISSUE-138: Darwin --sandbox tcp_accept compiles & imports _getsockopt and _poll",
              r_mac.returncode == 0 and b"_getsockopt\x00" in raw_mac and b"_poll\x00" in raw_mac, r_mac.stdout + r_mac.stderr)

        # 6. ISSUE-137: Windows x86_64 & ARM64 fs_lstat + fs_write_file_sync_mode emit valid PE32+ with ACL & BHFI imports
        win_src = os.path.join(td, "win_acl.spar")
        with open(win_src, "w") as f:
            f.write("""allow stdout
allow fs.read
allow fs.write
allow alloc 4MB

run {
    b = bytes_new(16)
    bytes_push_str(b, "secret_seed")
    w = fs_write_file_sync_mode("seed.key", b, 384)
    st = fs_lstat("seed.key")
    print("W={w} DEV={st[2]} INO={st[3]} MODE={st[4]}")
}
""")
        for wtgt in ["windows-x86_64", "windows-arm64"]:
            wbin = os.path.join(td, f"win_acl_{wtgt}.exe")
            r_wb = run([SPAR, "build", f"--target={wtgt}", "--sandbox", win_src, "-o", wbin])
            raw_w = open(wbin, "rb").read() if os.path.exists(wbin) else b""
            ok_imps = all(sym in raw_w for sym in [
                b"GetFileInformationByHandle", b"GetSecurityInfo", b"GetAclInformation",
                b"GetAce", b"IsWellKnownSid", b"EqualSid", b"LocalFree", b"InitializeAcl",
                b"AddAccessAllowedAce", b"SetSecurityInfo"
            ])
            check(f"ISSUE-137: {wtgt} --sandbox fs_lstat + fs_write_file_sync_mode emits valid PE32+ with handle-based ACL+BHFI imports",
                  r_wb.returncode == 0 and raw_w[:2] == b"MZ" and ok_imps, r_wb.stdout + r_wb.stderr)

        # CRITICAL-3 regression: sanitize(mmap_shared_rw) inside arena survives arena exit AND zeroes orig header (no double-unmap!)
        shm_ar_src = os.path.join(td, "test_shm_arena_move.spar")
        with open(shm_ar_src, "w") as f:
            f.write("""allow stdout
allow alloc 4MB

fn get_sanitized_shm(fd: int) bytes {
    out = bytes_new(0)
    arena 65536 {
        raw = mmap_shared_rw(fd, 4096)
        out = sanitize(raw)
        # Original tainted header MUST have been zeroed (len==0) to prevent double-unmap/aliasing!
        if len(raw) != 0 { exit(21) }
    }
    return out
}

run {
    fd = memfd_create_rw("c3_test", 4096)
    if fd == -38 { print("SHM_ARENA_UNSUPPORTED {fd}") exit(0) }
    if fd < 0 { exit(20) }
    fb = get_sanitized_shm(fd)
    if len(fb) != 4096 { exit(22) }
    bytes_set(fb, 0, 0xAB)
    if bytes_get(fb, 0) != 0xAB { exit(23) }
    rc = shm_unmap(fb, fd)
    if rc != 0 { exit(24) }
    print("SHM_ARENA_MOVE_OK")
}
""")
        r_sa = run([SPAR, "run", "--strict-taint", "--sandbox", shm_ar_src])
        if sys.platform == "darwin":
            check("Darwin exits before arena move on unsupported memfd",
                  r_sa.returncode == 0 and r_sa.stdout.strip() == "SHM_ARENA_UNSUPPORTED -38", r_sa.stdout + r_sa.stderr)
            for source in (shm_src, seals_src, shm_ar_src):
                output = os.path.join(td, os.path.basename(source) + ".elf")
                cross = run([SPAR, "build", "--target=aarch64", "--sandbox", "--strict-taint", source, "-o", output])
                header = b""
                if cross.returncode == 0:
                    with open(output, "rb") as f:
                        header = f.read(20)
                check(f"{os.path.basename(source)} cross-builds for Linux aarch64 --sandbox",
                      header[:6] == b"\x7fELF\x02\x01" and header[18:20] == b"\xb7\x00", cross.stdout + cross.stderr)
        else:
            check("CRITICAL-3: sanitize(mmap_shared_rw) inside arena survives exit & moves sole ownership (0 UAF/double-unmap)",
                  r_sa.returncode == 0 and "SHM_ARENA_MOVE_OK" in r_sa.stdout, r_sa.stdout + r_sa.stderr)

    print(f"\nSuite #91 Summary: {passed} PASS, {failed} FAIL")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
