#!/usr/bin/env python3
"""
Suite #92: v0.9.2 Wave 11C — ISSUE-117 & ISSUE-118 Secret-Vault & Atomic FS Primitives
Tests across host (default + --sandbox) and 5-target cross-compilation:
  1. fs_write_nofollow_mode(path, data, mode) — exact 0600 creation, tightening existing 0644,
     empty buffer, invalid mode rejection (<0, >0o777, setuid/setgid/sticky), leaf/mid-dir symlinks (-2),
     dirs (-3), empty/NUL paths (-1), under default & strict --sandbox (Landlock+Seccomp-BPF).
  2. fs_write_file_sync_mode(path, data, mode) — exact 0600 + durable fdatasync/fsync/FlushFileBuffers,
     tightening existing 0644, invalid mode & symlink/dir rejection, under default & --sandbox.
  3. fs_unlink(path) — regular file unlink (0), nonexistent (<0), symlink unlink (removes link, keeps target),
     empty/NUL paths (<0), under default & --sandbox.
  4. stdout_write_bytes(data) — raw binary bytes (incl. NUL 0x00 & 0xFF), mixed ordering with
     buffered print()/stdout_write() inside loop, empty bytes (0), >64 KiB payload exact SHA-256,
     under default & --sandbox.
  5. Compile-time security/type/arity/effect gates: E0401, E0407 (Secret), E0411 (wasm32),
     E0413 (--strict-taint), E0301 (type), E0311 (arity).
  6. 5-target cross-compilation (aarch64, x86_64, macos-arm64, windows-x86_64, windows-arm64)
     incl. upgraded Windows native fs_create_excl_nofollow + valid headers + zero floor bloat.
"""

import hashlib
import os
import platform
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
HOST_ARCH = platform.machine().lower()
HOST_TARGET = "x86_64" if HOST_ARCH in ("x86_64", "amd64") else "aarch64"

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}" + (f": {detail}" if detail else ""))


def run_cmd(args, cwd=ROOT, timeout=30):
    return subprocess.run(args, cwd=cwd, capture_output=True, timeout=timeout)


def build_and_run(td, name, src, extra_build_flags=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build", sp, "-o", bp] + (extra_build_flags or [])
    r = run_cmd(cmd)
    if r.returncode != 0:
        return False, None, r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")
    rr = run_cmd([bp])
    return True, rr, ""


def expect_compile_err(td, name, src, err_code, extra_flags=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build", sp, "-o", bp] + (extra_flags or [])
    r = run_cmd(cmd)
    out = r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")
    check(
        f"compile-reject {name} ({err_code})",
        r.returncode != 0 and err_code in out,
        f"rc={r.returncode} out={out.strip()[:300]}",
    )


def main():
    td = tempfile.mkdtemp(prefix="spar_wave11c_")
    try:
        print("=== Suite #92: Wave 11C (ISSUE-117 & ISSUE-118 Secret-Vault & Atomic FS) ===")

        # 1 & 2. fs_write_nofollow_mode + fs_write_file_sync_mode + fs_unlink (default & --sandbox)
        for mode_label, flags in [("default", []), ("sandbox", ["--sandbox"])]:
            sub = os.path.join(td, f"fs_{mode_label}")
            os.makedirs(sub, exist_ok=True)
            p_new600 = os.path.join(sub, "key_600.sk")
            p_tighten = os.path.join(sub, "pre_644.sk")
            with open(p_tighten, "wb") as f:
                f.write(b"OLD_LONGER_WORLD_READABLE_CONTENT_123456")
            os.chmod(p_tighten, 0o644)

            p_empty = os.path.join(sub, "empty_600.sk")
            p_640 = os.path.join(sub, "cfg_640.dat")
            p_bad_neg = os.path.join(sub, "bad_neg.sk")
            p_bad_suid = os.path.join(sub, "bad_suid.sk")
            p_bad_512 = os.path.join(sub, "bad_512.sk")

            p_sync_new = os.path.join(sub, "sync_600.sk")
            p_sync_tighten = os.path.join(sub, "sync_pre644.sk")
            with open(p_sync_tighten, "wb") as f:
                f.write(b"OLD_SYNC_644_PAYLOAD_000000")
            os.chmod(p_sync_tighten, 0o644)
            p_sync_bad = os.path.join(sub, "sync_bad.sk")

            p_target = os.path.join(sub, "real_target.txt")
            with open(p_target, "wb") as f:
                f.write(b"KEEP_TARGET_SAFE")
            p_leaf_sym = os.path.join(sub, "leaf_sym.txt")
            os.symlink(p_target, p_leaf_sym)

            real_dir = os.path.join(sub, "real_dir")
            os.makedirs(real_dir, exist_ok=True)
            sym_dir = os.path.join(sub, "sym_dir")
            os.symlink(real_dir, sym_dir)
            p_mid_sym = os.path.join(sym_dir, "escaped.sk")

            p_ul_file = os.path.join(sub, "to_unlink.tmp")
            with open(p_ul_file, "wb") as f:
                f.write(b"orphan")
            p_ul_sym_tgt = os.path.join(sub, "ul_sym_tgt.txt")
            with open(p_ul_sym_tgt, "wb") as f:
                f.write(b"MUST_SURVIVE")
            p_ul_sym = os.path.join(sub, "ul_sym.link")
            os.symlink(p_ul_sym_tgt, p_ul_sym)
            p_ul_missing = os.path.join(sub, "does_not_exist.tmp")

            src = f'''allow stdout, fs.write, alloc 4MB

fn mk_bytes(s: str) bytes {{
    b = bytes_new(len(s))
    bytes_push_str(b, s)
    return b
}}

run {{
    d1 = mk_bytes("SECRET_KEY_V1")
    d2 = mk_bytes("TIGHT")
    d0 = bytes_new(0)
    ds = mk_bytes("DURABLE_SIGNER_SK")
    ds2 = mk_bytes("SYNC_TIGHT")

    r_new600 = fs_write_nofollow_mode("{p_new600}", d1, 384)
    r_tight = fs_write_nofollow_mode("{p_tighten}", d2, 384)
    r_empty = fs_write_nofollow_mode("{p_empty}", d0, 384)
    r_640 = fs_write_nofollow_mode("{p_640}", d1, 416)
    r_bneg = fs_write_nofollow_mode("{p_bad_neg}", d1, -1)
    r_bsuid = fs_write_nofollow_mode("{p_bad_suid}", d1, 2432)
    r_b512 = fs_write_nofollow_mode("{p_bad_512}", d1, 512)
    r_lsym = fs_write_nofollow_mode("{p_leaf_sym}", d1, 384)
    r_msym = fs_write_nofollow_mode("{p_mid_sym}", d1, 384)
    r_dir = fs_write_nofollow_mode("{real_dir}", d1, 384)
    r_emp = fs_write_nofollow_mode("", d1, 384)

    s_new600 = fs_write_file_sync_mode("{p_sync_new}", ds, 384)
    s_tight = fs_write_file_sync_mode("{p_sync_tighten}", ds2, 384)
    s_bad = fs_write_file_sync_mode("{p_sync_bad}", ds, 2559)
    s_lsym = fs_write_file_sync_mode("{p_leaf_sym}", ds, 384)
    s_msym = fs_write_file_sync_mode("{p_mid_sym}", ds, 384)
    s_dir = fs_write_file_sync_mode("{real_dir}", ds, 384)

    u_ok = fs_unlink("{p_ul_file}")
    u_sym = fs_unlink("{p_ul_sym}")
    u_miss = fs_unlink("{p_ul_missing}")
    u_emp = fs_unlink("")

    print("M:{{r_new600}},{{r_tight}},{{r_empty}},{{r_640}},{{r_bneg}},{{r_bsuid}},{{r_b512}},{{r_lsym}},{{r_msym}},{{r_dir}},{{r_emp}}")
    print("S:{{s_new600}},{{s_tight}},{{s_bad}},{{s_lsym}},{{s_msym}},{{s_dir}}")
    print("U:{{u_ok}},{{u_sym}},{{u_miss}},{{u_emp}}")
}}
'''
            ok, rr, err = build_and_run(td, f"fs_ops_{mode_label}", src, flags)
            check(f"fs_ops ({mode_label}) compile+run", ok and rr.returncode == 0, err or f"rc={rr.returncode} stderr={rr.stderr}")
            if ok and rr.returncode == 0:
                lines = rr.stdout.decode("utf-8").strip().splitlines()
                check(
                    f"fs_write_nofollow_mode ({mode_label}) return codes",
                    len(lines) >= 3 and lines[0] == "M:13,5,0,13,-1,-1,-1,-2,-2,-3,-1",
                    f"got={lines}",
                )
                check(
                    f"fs_write_file_sync_mode ({mode_label}) return codes",
                    len(lines) >= 3 and lines[1] == "S:17,10,-1,-2,-2,-3",
                    f"got={lines}",
                )
                u_parts = lines[2].split(":")[1].split(",") if len(lines) >= 3 else []
                check(
                    f"fs_unlink ({mode_label}) return codes",
                    len(u_parts) == 4 and u_parts[0] == "0" and u_parts[1] == "0" and int(u_parts[2]) < 0 and int(u_parts[3]) < 0,
                    f"got={lines}",
                )
                # Verify exact POSIX mode bits & file contents
                check(
                    f"fs_write_nofollow_mode ({mode_label}) exact 0600 + content",
                    (stat.S_IMODE(os.stat(p_new600).st_mode) == 0o600)
                    and open(p_new600, "rb").read() == b"SECRET_KEY_V1",
                    f"mode={oct(stat.S_IMODE(os.stat(p_new600).st_mode))}",
                )
                check(
                    f"fs_write_nofollow_mode ({mode_label}) tightens 0644->0600 + truncates",
                    (stat.S_IMODE(os.stat(p_tighten).st_mode) == 0o600)
                    and open(p_tighten, "rb").read() == b"TIGHT",
                    f"mode={oct(stat.S_IMODE(os.stat(p_tighten).st_mode))} data={open(p_tighten, 'rb').read()!r}",
                )
                check(
                    f"fs_write_nofollow_mode ({mode_label}) empty 0600 & 0640 & rejects bad modes",
                    (stat.S_IMODE(os.stat(p_empty).st_mode) == 0o600)
                    and open(p_empty, "rb").read() == b""
                    and (stat.S_IMODE(os.stat(p_640).st_mode) == 0o640)
                    and not os.path.exists(p_bad_neg)
                    and not os.path.exists(p_bad_suid)
                    and not os.path.exists(p_bad_512),
                )
                check(
                    f"fs_write_file_sync_mode ({mode_label}) exact 0600 + tighten + reject bad mode",
                    (stat.S_IMODE(os.stat(p_sync_new).st_mode) == 0o600)
                    and open(p_sync_new, "rb").read() == b"DURABLE_SIGNER_SK"
                    and (stat.S_IMODE(os.stat(p_sync_tighten).st_mode) == 0o600)
                    and open(p_sync_tighten, "rb").read() == b"SYNC_TIGHT"
                    and not os.path.exists(p_sync_bad),
                )
                check(
                    f"symlink target untouched + fs_unlink removed link only ({mode_label})",
                    open(p_target, "rb").read() == b"KEEP_TARGET_SAFE"
                    and not os.path.exists(p_mid_sym)
                    and not os.path.exists(p_ul_file)
                    and not os.path.lexists(p_ul_sym)
                    and open(p_ul_sym_tgt, "rb").read() == b"MUST_SURVIVE",
                )

        # 3. Embedded NUL path rejection in fs_write_nofollow_mode, fs_write_file_sync_mode, fs_unlink
        nul_target = os.path.join(td, "nul_probe.sk")
        src_nul = f'''allow stdout, fs.write, alloc 1MB

run {{
    pb = bytes_new(64)
    bytes_push_str(pb, "{nul_target}")
    bytes_push(pb, 0)
    bytes_push_str(pb, ".tail")
    p = str_slice(pb, 0, len(pb))
    d = bytes_new(4)
    bytes_push_str(d, "DATA")
    r1 = fs_write_nofollow_mode(p, d, 384)
    r2 = fs_write_file_sync_mode(p, d, 384)
    r3 = fs_unlink(p)
    print("NUL:{{r1}},{{r2}},{{r3}}")
}}
'''
        ok, rr, err = build_and_run(td, "nul_path_reject", src_nul, ["--sandbox"])
        check(
            "embedded NUL path rejected across all 3 FS builtins (--sandbox)",
            ok and rr.returncode == 0
            and rr.stdout.decode().strip().startswith("NUL:-1,-1,-")
            and not os.path.exists(nul_target),
            err or f"out={rr.stdout if rr else ''}",
        )

        # 4. stdout_write_bytes: raw binary (incl. NUL & 0xFF), buffered stdout flush ordering, empty & 70 KiB payload
        for mode_label, flags in [("default", []), ("sandbox", ["--sandbox"])]:
            src_swb = '''allow stdout, alloc 4MB

run {
    # Loop print activates 8 KiB .bss buffered stdout (st[549] == 1)
    for i in 0..2 {
        stdout_write("L")
    }
    raw = bytes_new(8)
    bytes_push(raw, 0)
    bytes_push(raw, 1)
    bytes_push(raw, 127)
    bytes_push(raw, 128)
    bytes_push(raw, 254)
    bytes_push(raw, 255)
    bytes_push(raw, 0)
    bytes_push(raw, 65)
    n1 = stdout_write_bytes(raw)
    empty = bytes_new(0)
    n0 = stdout_write_bytes(empty)
    big = bytes_new(70000)
    for j in 0..70000 {
        bytes_push(big, (j * 37 + 13) & 255)
    }
    n2 = stdout_write_bytes(big)
    stdout_write("|")
    print("{n1},{n0},{n2}")
}
'''
            ok, rr, err = build_and_run(td, f"swb_{mode_label}", src_swb, flags)
            expected_big = bytes((j * 37 + 13) & 255 for j in range(70000))
            expected_out = b"LL" + bytes([0, 1, 127, 128, 254, 255, 0, 65]) + expected_big + b"|8,0,70000\n"
            check(
                f"stdout_write_bytes ({mode_label}) binary + flush order + empty + 70 KiB SHA-256",
                ok and rr.returncode == 0
                and len(rr.stdout) == len(expected_out)
                and hashlib.sha256(rr.stdout).hexdigest() == hashlib.sha256(expected_out).hexdigest(),
                err or f"rc={rr.returncode if rr else None} got_len={len(rr.stdout) if rr else 0} exp_len={len(expected_out)}",
            )

        # 4b. ISSUE-135: stdout_write(< 8 KiB) returns -1 immediately on closed pipe even when st[549]==1 buffered stdout is active
        src_i135 = '''allow stdout, stdin, alloc

fn emit_small(s: str) int {
    return stdout_write(s)
}

run {
    print("INIT")
    stdout_flush()
    _ = stdin_read()
    r0: int = emit_small("XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX")
    if r0 < 0 {
        exit(42)
    }
    exit(0)
}
'''
        sp_135 = os.path.join(td, "issue135_epipe.spar")
        bp_135 = os.path.join(td, "issue135_epipe.bin")
        with open(sp_135, "w", encoding="utf-8") as f:
            f.write(src_i135)
        r_b135 = run_cmd([SPAR, "build", sp_135, "-o", bp_135, "--sandbox"])
        if r_b135.returncode == 0:
            p135 = subprocess.Popen(
                [bp_135],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=lambda: signal.signal(signal.SIGPIPE, signal.SIG_IGN),
            )
            line135 = p135.stdout.readline()
            p135.stdout.close()
            p135.stdin.close()
            rc135 = p135.wait(timeout=10)
            check(
                "ISSUE-135: stdout_write(< 8 KiB) with buffered stdout active returns -1 immediately on closed pipe (--sandbox)",
                line135 == b"INIT\n" and rc135 == 42,
                f"line={line135!r} rc={rc135}",
            )
        else:
            check(
                "ISSUE-135: stdout_write(< 8 KiB) closed-pipe compile",
                False,
                (r_b135.stdout + r_b135.stderr).decode("utf-8", "replace")[:300],
            )
        for tgt135 in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            r_x135 = run_cmd([SPAR, "build", sp_135, "-o", os.path.join(td, f"issue135_{tgt135}"), f"--target={tgt135}", "--sandbox"])
            check(
                f"ISSUE-135: stdout_write direct-write cross-compile ({tgt135} --sandbox)",
                r_x135.returncode == 0,
                (r_x135.stdout + r_x135.stderr).decode("utf-8", "replace")[:200],
            )

        # 5. Compile-time security, effect, type, arity & wasm32 gates
        expect_compile_err(td, "cap_wnm", 'allow alloc 1MB\nrun { _ = fs_write_nofollow_mode("/tmp/x", bytes_new(1), 384) }\n', "E0401")
        expect_compile_err(td, "cap_wsm", 'allow alloc 1MB\nrun { _ = fs_write_file_sync_mode("/tmp/x", bytes_new(1), 384) }\n', "E0401")
        expect_compile_err(td, "cap_ul", 'run { _ = fs_unlink("/tmp/x") }\n', "E0401")
        expect_compile_err(td, "cap_swb", 'allow alloc 1MB\nrun { _ = stdout_write_bytes(bytes_new(1)) }\n', "E0401")

        expect_compile_err(td, "sec_swb", 'allow stdout, alloc 1MB\nrun { s = secret_new("k"); _ = stdout_write_bytes(s) }\n', "E0407")
        expect_compile_err(td, "sec_wnm", 'allow fs.write, alloc 1MB\nrun { s = secret_new("k"); _ = fs_write_nofollow_mode("/tmp/x", s, 384) }\n', "E0407")
        expect_compile_err(td, "sec_wsm", 'allow fs.write, alloc 1MB\nrun { s = secret_new("k"); _ = fs_write_file_sync_mode("/tmp/x", s, 384) }\n', "E0407")
        expect_compile_err(td, "sec_ul", 'allow fs.write, alloc 1MB\nrun { s = secret_new("k"); _ = fs_unlink(s) }\n', "E0407")

        expect_compile_err(
            td, "taint_swb",
            'allow stdout, stdin, alloc 1MB\nrun { x = stdin_read_max(16); _ = stdout_write_bytes(x) }\n',
            "E0413", ["--strict-taint"],
        )
        expect_compile_err(
            td, "taint_wnm",
            'allow fs.write, env, alloc 1MB\nrun { p = env_get("P"); _ = fs_write_nofollow_mode(p, bytes_new(1), 384) }\n',
            "E0413", ["--strict-taint"],
        )
        expect_compile_err(
            td, "taint_ul",
            'allow fs.write, env\nrun { p = env_get("P"); _ = fs_unlink(p) }\n',
            "E0413", ["--strict-taint"],
        )

        expect_compile_err(td, "ty_swb", 'allow stdout\nrun { _ = stdout_write_bytes("not_bytes") }\n', "E0301")
        expect_compile_err(td, "ty_ul", 'allow fs.write\nrun { _ = fs_unlink(123) }\n', "E0301")
        expect_compile_err(td, "ty_wnm_mode", 'allow fs.write, alloc 1MB\nrun { _ = fs_write_nofollow_mode("/tmp/x", bytes_new(1), "0600") }\n', "E0301")
        expect_compile_err(td, "arity_swb0", 'allow stdout\nrun { _ = stdout_write_bytes() }\n', "E0311")
        expect_compile_err(td, "arity_swb2", 'allow stdout, alloc 1MB\nrun { _ = stdout_write_bytes(bytes_new(1), 2) }\n', "E0311")
        expect_compile_err(td, "arity_ul0", 'allow fs.write\nrun { _ = fs_unlink() }\n', "E0311")
        expect_compile_err(td, "arity_ul2", 'allow fs.write\nrun { _ = fs_unlink("a", "b") }\n', "E0311")
        expect_compile_err(td, "arity_wnm2", 'allow fs.write, alloc 1MB\nrun { _ = fs_write_nofollow_mode("/tmp/x", bytes_new(1)) }\n', "E0311")
        expect_compile_err(td, "arity_wsm4", 'allow fs.write, alloc 1MB\nrun { _ = fs_write_file_sync_mode("/tmp/x", bytes_new(1), 384, 99) }\n', "E0311")

        # wasm32 fail-closed E0411
        for wname, wcall in [
            ("wasm_wnm", 'allow fs.write, alloc 1MB\nrun { _ = fs_write_nofollow_mode("a", bytes_new(1), 384) }\n'),
            ("wasm_wsm", 'allow fs.write, alloc 1MB\nrun { _ = fs_write_file_sync_mode("a", bytes_new(1), 384) }\n'),
            ("wasm_ul", 'allow fs.write\nrun { _ = fs_unlink("a") }\n'),
            ("wasm_sul", 'allow fs.write\nrun { _ = sys_unlink("a") }\n'),
            ("wasm_swb", 'allow stdout, alloc 1MB\nrun { _ = stdout_write_bytes(bytes_new(1)) }\n'),
        ]:
            expect_compile_err(td, wname, wcall, "E0411", ["--target=wasm32"])

        # 6. Red-Team L8 permanent regressions:
        # 6a. Edge modes (0o000, INT64_MIN, INT64_MAX, 0x100000180) + umask(0o077)/umask(0o000) + user-fn DCE
        rt_dir = os.path.join(td, "rt_edge")
        os.makedirs(rt_dir, exist_ok=True)
        p_m0 = os.path.join(rt_dir, "m0.sk")
        p_m64 = os.path.join(rt_dir, "m64.sk")
        p_mmin = os.path.join(rt_dir, "mmin.sk")
        p_mmax = os.path.join(rt_dir, "mmax.sk")
        p_um77 = os.path.join(rt_dir, "um77_640.sk")
        p_um00 = os.path.join(rt_dir, "um00_600.sk")
        src_edge = f'''allow stdout, fs.write, alloc 1MB

fn write_in_helper(p: str, m: int) int {{
    b = bytes_new(4)
    bytes_push_str(b, "EDGE")
    return fs_write_file_sync_mode(p, b, m)
}}

run {{
    r0 = write_in_helper("{p_m0}", 0)
    r64 = write_in_helper("{p_m64}", 4294967680)
    rmin = write_in_helper("{p_mmin}", -9223372036854775807 - 1)
    rmax = write_in_helper("{p_mmax}", 9223372036854775807)
    print("E:{{r0}},{{r64}},{{rmin}},{{rmax}}")
}}
'''
        ok, rr, err = build_and_run(td, "rt_edge_modes", src_edge, ["--sandbox"])
        check(
            "L8 edge modes (0o000 ok; 0x100000180/INT64_MIN/INT64_MAX rejected) via user fn (--sandbox)",
            ok and rr.returncode == 0
            and rr.stdout.decode().strip() == "E:4,-1,-1,-1"
            and os.path.exists(p_m0) and stat.S_IMODE(os.stat(p_m0).st_mode) == 0o000
            and not os.path.exists(p_m64) and not os.path.exists(p_mmin) and not os.path.exists(p_mmax),
            err or f"out={rr.stdout if rr else ''}",
        )
        if os.path.exists(p_m0):
            os.chmod(p_m0, 0o600)

        # 6b. Restrictive umask(0o077) -> fchmod exact 0o640 & permissive umask(0o000) -> exact 0o600
        src_umask = f'''allow fs.write, alloc 1MB
run {{
    b = bytes_new(2)
    bytes_push_str(b, "OK")
    _ = fs_write_nofollow_mode("{p_um77}", b, 416)
    _ = fs_write_file_sync_mode("{p_um00}", b, 384)
}}
'''
        sp_um = os.path.join(td, "rt_umask.spar")
        bp_um = os.path.join(td, "rt_umask.bin")
        with open(sp_um, "w", encoding="utf-8") as f:
            f.write(src_umask)
        r_um_b = run_cmd([SPAR, "build", sp_um, "--sandbox", "-o", bp_um])
        old_u = os.umask(0o077)
        try:
            r_um_1 = run_cmd([bp_um])
        finally:
            os.umask(old_u)
        m_um77 = stat.S_IMODE(os.stat(p_um77).st_mode) if os.path.exists(p_um77) else -1
        os.unlink(p_um77)
        os.unlink(p_um00)
        old_u = os.umask(0o000)
        try:
            r_um_2 = run_cmd([bp_um])
        finally:
            os.umask(old_u)
        m_um00 = stat.S_IMODE(os.stat(p_um00).st_mode) if os.path.exists(p_um00) else -1
        check(
            "L8 umask(0o077)->0o640 & umask(0o000)->0o600 exact via fchmod (--sandbox)",
            r_um_b.returncode == 0 and r_um_1.returncode == 0 and r_um_2.returncode == 0
            and m_um77 == 0o640 and m_um00 == 0o600,
            f"m77={oct(m_um77)} m00={oct(m_um00)}",
        )

        # 6c. Isolated --sandbox binaries (each builtin alone: no print, no other fs calls!)
        src_iso_swb = '''allow stdout, alloc 1MB
run {
    b = bytes_new(6)
    bytes_push_str(b, "AB")
    bytes_push(b, 0)
    bytes_push_str(b, "XYZ")
    v = bytes_view(b, 1, 4)
    _ = stdout_write_bytes(v)
}
'''
        ok, rr, err = build_and_run(td, "iso_swb", src_iso_swb, ["--sandbox"])
        check(
            "L8 isolated stdout_write_bytes + bytes_view (st[549]==0, --sandbox)",
            ok and rr.returncode == 0 and rr.stdout == b"B\x00X",
            err or f"out={rr.stdout if rr else ''}",
        )

        p_iso_ul = os.path.join(rt_dir, "iso_ul.tmp")
        with open(p_iso_ul, "wb") as f:
            f.write(b"x")
        ok, rr, err = build_and_run(td, "iso_ul", f'allow fs.write\nrun {{ _ = fs_unlink("{p_iso_ul}") }}\n', ["--sandbox"])
        check(
            "L8 isolated fs_unlink-only binary (--sandbox)",
            ok and rr.returncode == 0 and not os.path.exists(p_iso_ul),
            err or f"rc={rr.returncode if rr else None}",
        )

        p_iso_sync = os.path.join(rt_dir, "iso_sync.sk")
        ok, rr, err = build_and_run(
            td, "iso_sync",
            f'allow fs.write, alloc 1MB\nrun {{ b = bytes_new(3); bytes_push_str(b, "KEY"); _ = fs_write_file_sync_mode("{p_iso_sync}", b, 384) }}\n',
            ["--sandbox"],
        )
        check(
            "L8 isolated fs_write_file_sync_mode-only binary (SYS_fsync seccomp --sandbox)",
            ok and rr.returncode == 0 and os.path.exists(p_iso_sync)
            and stat.S_IMODE(os.stat(p_iso_sync).st_mode) == 0o600
            and open(p_iso_sync, "rb").read() == b"KEY",
            err or f"rc={rr.returncode if rr else None}",
        )

        # 6d. pure fn, scope allow(...), fs_unlink(bytes), and Secret/Tainted in all 3 arg slots
        expect_compile_err(td, "pure_swb", 'allow stdout, alloc 1MB\npure fn f(b: bytes) int { return stdout_write_bytes(b) }\nrun { _ = f(bytes_new(1)) }\n', "E0402")
        expect_compile_err(td, "pure_ul", 'allow fs.write\npure fn f(p: str) int { return fs_unlink(p) }\nrun { _ = f("a") }\n', "E0402")
        expect_compile_err(td, "pure_wnm", 'allow fs.write, alloc 1MB\npure fn f(p: str, b: bytes) int { return fs_write_nofollow_mode(p, b, 384) }\nrun { _ = f("a", bytes_new(1)) }\n', "E0402")
        expect_compile_err(td, "scope_ul", 'allow fs.write, stdout\nrun { scope allow(stdout) { _ = fs_unlink("a") } }\n', "E0412")
        expect_compile_err(td, "scope_swb", 'allow stdout, alloc 1MB\nrun { b = bytes_new(1); scope allow(alloc) { _ = stdout_write_bytes(b) } }\n', "E0412")
        expect_compile_err(td, "ty_ul_bytes", 'allow fs.write, alloc 1MB\nrun { _ = fs_unlink(bytes_new(2)) }\n', "E0301")
        expect_compile_err(td, "sec_wnm_arg0", 'allow fs.write, alloc 1MB\nrun { s = secret_new("p"); _ = fs_write_nofollow_mode(s, bytes_new(1), 384) }\n', "E0407")
        expect_compile_err(td, "sec_wnm_arg2", 'allow fs.write, alloc 1MB\nrun { s = secret_new("m"); _ = fs_write_nofollow_mode("/tmp/x", bytes_new(1), s) }\n', "E0407")
        expect_compile_err(
            td, "taint_wsm_arg1",
            'allow fs.write, stdin, alloc 1MB\nrun { b = stdin_read_max(8); _ = fs_write_file_sync_mode("/tmp/x", b, 384) }\n',
            "E0413", ["--strict-taint"],
        )

        # 7. 5-target cross-compilation (including upgraded native Windows fs_create_excl_nofollow + DeleteFileW!)
        x_src = '''allow stdout, fs.write, alloc 1MB

run {
    b = bytes_new(8)
    bytes_push_str(b, "KEYDATA!")
    _ = fs_write_nofollow_mode("a.sk", b, 384)
    _ = fs_write_file_sync_mode("b.sk", b, 384)
    _ = fs_create_excl_nofollow("c.sk", b)
    _ = fs_unlink("c.sk")
    _ = stdout_write_bytes(b)
}
'''
        x_sp = os.path.join(td, "x5.spar")
        with open(x_sp, "w", encoding="utf-8") as f:
            f.write(x_src)
        target_magics = [
            ("aarch64", b"\x7fELF"),
            ("x86_64", b"\x7fELF"),
            ("macos-arm64", b"\xcf\xfa\xed\xfe"),
            ("windows-x86_64", b"MZ"),
            ("windows-arm64", b"MZ"),
        ]
        for tgt, magic in target_magics:
            outp = os.path.join(td, f"x5_{tgt}.bin")
            r = run_cmd([SPAR, "build", x_sp, f"--target={tgt}", "--sandbox", "-o", outp])
            raw_bin = open(outp, "rb").read() if (r.returncode == 0 and os.path.exists(outp)) else b""
            ok_t = r.returncode == 0 and raw_bin.startswith(magic)
            check(f"5-target cross-compile --target={tgt} --sandbox", ok_t, r.stderr.decode("utf-8", "replace"))
            if tgt == "windows-arm64" and ok_t:
                check(
                    "H1 windows-arm64 imports DeleteFileW (UTF-16LE)",
                    b"DeleteFileW" in raw_bin,
                )

        # 7. ISSUE-122: stdout_write exact byte-count return on buffered/empty/medium/large/broken-pipe paths
        i122_src = '''allow stdout, stderr, alloc 1MB

run {
    r0 = stdout_write("")
    r1 = stdout_write("AB")
    r2 = stdout_write("hello world!")
    # Fill past 8192 B buffer to exercise overflow-flush + medium (< 8192 B) buffered path
    b4k = bytes_new(4096)
    for _ in 0..4096 { bytes_push(b4k, 65) }
    s4k = bytes_take_str(b4k)
    r3 = stdout_write(s4k)
    r4 = stdout_write(s4k)
    r5 = stdout_write("TAIL")
    # Direct large write (>= 8192 B)
    b16k = bytes_new(16384)
    for _ in 0..16384 { bytes_push(b16k, 66) }
    s16k = bytes_take_str(b16k)
    r6 = stdout_write(s16k)
    stderr_write("R:" + int_to_str(r0) + "," + int_to_str(r1) + "," + int_to_str(r2) + "," + int_to_str(r3) + "," + int_to_str(r4) + "," + int_to_str(r5) + "," + int_to_str(r6) + "\\n")
}
'''
        ok_122, rr_122, err_122 = build_and_run(td, "issue122_stdout_ret", i122_src, ["--sandbox"])
        exp_out_122 = b"ABhello world!" + (b"A" * 8192) + b"TAIL" + (b"B" * 16384)
        check(
            "ISSUE-122 stdout_write returns exact byte counts (0,2,12,4096,4096,4,16384) & exact payload (--sandbox)",
            ok_122 and rr_122.returncode == 0
            and rr_122.stderr.decode().strip() == "R:0,2,12,4096,4096,4,16384"
            and rr_122.stdout == exp_out_122,
            err_122 or f"rc={rr_122.returncode if rr_122 else -1} stderr={rr_122.stderr!r} out_len={len(rr_122.stdout) if rr_122 else -1}",
        )

        # ISSUE-122 multi-threaded buffered stdout_write (sb_mt == 1 spinlock path)
        i122_mt_src = '''allow stdout, stderr, alloc 1MB

pure fn pad_dummy(n: int) int { return n + 1 }

run {
    a = 0
    b = 0
    parallel {
        a = pad_dummy(1)
        b = pad_dummy(2)
    }
    r0 = stdout_write("")
    r1 = stdout_write("MT")
    stderr_write("MT:" + int_to_str(a + b) + ":" + int_to_str(r0) + "," + int_to_str(r1) + "\\n")
}
'''
        ok_mt, rr_mt, err_mt = build_and_run(td, "issue122_mt", i122_mt_src, ["--sandbox"])
        check(
            "ISSUE-122 multi-threaded buffered stdout_write returns exact counts (0,2) (--sandbox)",
            ok_mt and rr_mt.returncode == 0
            and rr_mt.stderr.decode().strip() == "MT:5:0,2"
            and rr_mt.stdout == b"MT",
            err_mt or f"stderr={rr_mt.stderr!r} stdout={rr_mt.stdout!r}",
        )

        # ISSUE-122 5-target cross-build verification
        i122_sp = os.path.join(td, "issue122_stdout_ret.spar")
        for tgt, magic in target_magics:
            outp = os.path.join(td, f"i122_{tgt}.bin")
            r = run_cmd([SPAR, "build", i122_sp, f"--target={tgt}", "--sandbox", "-o", outp])
            raw_bin = open(outp, "rb").read() if (r.returncode == 0 and os.path.exists(outp)) else b""
            check(f"ISSUE-122 stdout_write cross-compile --target={tgt} --sandbox", r.returncode == 0 and raw_bin.startswith(magic))

        # 8. Binary floor invariant (0 B bloat on minimal hello!)
        h_sp = os.path.join(td, "hello.spar")
        with open(h_sp, "w", encoding="utf-8") as f:
            f.write('allow stdout\nrun {\n    print("hello")\n}\n')
        for tgt, flags, exact_sz in [
            ("aarch64", [], 680),
            ("aarch64", ["--sandbox"], 928),
            ("x86_64", [], 568),
        ]:
            hp = os.path.join(td, f"hello_{tgt}_{len(flags)}.bin")
            r = run_cmd([SPAR, "build", h_sp, f"--target={tgt}", "-o", hp] + flags)
            sz = os.path.getsize(hp) if r.returncode == 0 and os.path.exists(hp) else -1
            check(f"binary floor {tgt} {' '.join(flags)} == {exact_sz} B", sz == exact_sz, f"got {sz} B")

        print(f"\nWave 11C Summary: {PASS} PASS, {FAIL} FAIL")
        return 0 if FAIL == 0 else 1
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
