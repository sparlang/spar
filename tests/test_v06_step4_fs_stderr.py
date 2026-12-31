#!/usr/bin/env python3
"""v0.6 Step 4 regression suite: fs_list_dir, fs_is_dir, fs_stat_size, stderr_write, eprint."""

import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
IS_MACOS = platform.system().lower() == "darwin"
HOST_TARGET = "macos-arm64" if IS_MACOS else ("aarch64" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64")

PASSED = 0
FAILED = 0


def check(name, cond, detail=""):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  [PASS] {name}")
    else:
        FAILED += 1
        print(f"  [FAIL] {name}" + (f": {detail}" if detail else ""))


def build_and_run(td, name, src, extra_args=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    args = list(extra_args or [])
    if not any(a.startswith("--target=") for a in args):
        args.append(f"--target={HOST_TARGET}")
    b = subprocess.run([SPAR, "build", sp, "-o", bp] + args, cwd=ROOT, capture_output=True, text=True, timeout=60)
    if b.returncode != 0:
        return b.returncode, b.stdout, b.stderr, False
    r = subprocess.run([bp], cwd=ROOT, capture_output=True, text=True, timeout=15)
    return r.returncode, r.stdout, r.stderr, True


def check_err(td, name, src, code):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    b = subprocess.run([SPAR, "build", f"--target={HOST_TARGET}", sp, "-o", bp], cwd=ROOT, capture_output=True, text=True, timeout=60)
    comb = b.stdout + b.stderr
    check(name, b.returncode != 0 and code in comb, f"rc={b.returncode} out={comb[:200]}")


def main():
    td = tempfile.mkdtemp(prefix="spar_step4_fs_")
    is_a64_linux = platform.system() == "Linux" and platform.machine() == "aarch64"
    has_native_dir = is_a64_linux or IS_MACOS
    try:
        scan_dir = os.path.join(td, "scan_root")
        empty_dir = os.path.join(scan_dir, "empty_sub")
        os.makedirs(empty_dir)
        for i in range(180):
            with open(os.path.join(scan_dir, f"doc_item_{i:04d}_payload.txt"), "w") as f:
                f.write("x" * (i * 3))
        zero_f = os.path.join(scan_dir, "zero.bin")
        open(zero_f, "wb").close()
        big_f = os.path.join(scan_dir, "sized.bin")
        with open(big_f, "wb") as f:
            f.write(b"A" * 1234)

        # 1. stderr_write + eprint strictly write to stderr (all Linux hosts)
        rc, out, err, built = build_and_run(td, "stderr_test", """allow stdout
allow stderr
run {
    print("OUT_LINE")
    stderr_write("ERR_PART_")
    eprint("DONE")
}
""")
        check("stderr_write_and_eprint", built and rc == 0 and out == "OUT_LINE\n" and err == "ERR_PART_DONE\n", f"rc={rc} out={out!r} err={err!r}")

        if has_native_dir:
            # 2. fs_list_dir (> 4KB multi-getdents64 / Darwin fdopendir+readdir), fs_is_dir, fs_stat_size
            rc, out, err, built = build_and_run(td, "fs_basic", f"""allow stdout
allow fs.read
allow alloc
run {{
    ents = fs_list_dir("{scan_dir}")
    has_dot = 0
    for i in 0..len(ents) {{
        if ents[i] == "." or ents[i] == ".." {{ has_dot = 1 }}
    }}
    emp = fs_list_dir("{empty_dir}")
    miss = fs_list_dir("{scan_dir}/does_not_exist")
    notd = fs_list_dir("{big_f}")
    print(len(ents))
    print(has_dot)
    print(len(emp))
    print(len(miss))
    print(len(notd))
    if fs_is_dir("{scan_dir}") {{ print("dir_yes") }}
    if not fs_is_dir("{big_f}") {{ print("file_not_dir") }}
    if not fs_is_dir("{scan_dir}/nope") {{ print("miss_not_dir") }}
    print(fs_stat_size("{zero_f}"))
    print(fs_stat_size("{big_f}"))
    print(fs_stat_size("{scan_dir}"))
    print(fs_stat_size("{scan_dir}/nope"))
}}
""")
            lines = [l.strip() for l in out.strip().splitlines()]
            check(
                "fs_list_dir_stat_is_dir_183_entries",
                built and rc == 0 and lines == ["183", "0", "0", "0", "0", "dir_yes", "file_not_dir", "miss_not_dir", "0", "1234", "-1", "-1"],
                f"rc={rc} lines={lines} err={err!r}",
            )

            # 3. Red-Team regressions: FIFO non-blocking, symlinks (file/dir/dangling), > 4095B path
            fifo_p = os.path.join(td, "test.fifo")
            os.mkfifo(fifo_p)
            sym_file = os.path.join(td, "sym_file")
            sym_dir = os.path.join(td, "sym_dir")
            sym_scan = os.path.join(td, "sym_scan")
            sym_dead = os.path.join(td, "sym_dead")
            os.symlink(big_f, sym_file)
            os.symlink(empty_dir, sym_dir)
            os.symlink(scan_dir, sym_scan)
            os.symlink(os.path.join(td, "nonexistent_target"), sym_dead)
            long_p = "/" + ("a" * 4200)
            rc, out, err, built = build_and_run(td, "fs_rt_edges", f"""allow stdout
allow fs.read
allow alloc
run {{
    print(fs_stat_size("{fifo_p}"))
    print(fs_stat_size("{sym_file}"))
    print(fs_stat_size("{sym_dir}"))
    print(fs_stat_size("{sym_dead}"))
    if fs_is_dir("{sym_dir}") {{ print("sdir_yes") }}
    if not fs_is_dir("{sym_file}") {{ print("sfile_no") }}
    if not fs_is_dir("{sym_dead}") {{ print("sdead_no") }}
    if not fs_is_dir("{long_p}") {{ print("long_no") }}
    print(len(fs_list_dir("{long_p}")))
    print(len(fs_list_dir("{sym_scan}")))
}}
""")
            lines = [l.strip() for l in out.strip().splitlines()]
            check(
                "rt_fifo_nonblock_symlinks_and_long_path",
                built and rc == 0 and lines == ["-1", "-1", "-1", "-1", "sfile_no", "sdead_no", "long_no", "0", "0"],
                f"rc={rc} lines={lines} err={err!r}",
            )

            # 4. --sandbox (Landlock LSM + Seccomp-BPF): allows scoped dir, blocks /etc!
            rc, out, err, built = build_and_run(td, "fs_sandbox", f"""allow stdout
allow stderr
allow fs.read("{scan_dir}")
allow alloc
run {{
    ents = fs_list_dir("{scan_dir}")
    blocked = fs_list_dir("/etc")
    etc_dir = fs_is_dir("/etc")
    sz = fs_stat_size("{big_f}")
    print(len(ents))
    print(len(blocked))
    if etc_dir {{ print("ETC_LEAK") }} else {{ print("ETC_BLOCKED") }}
    print(sz)
    eprint("SB_ERR_OK")
}}
""", extra_args=["--sandbox"])
            lines = [l.strip() for l in out.strip().splitlines()]
            check(
                "fs_dir_and_stderr_under_sandbox_landlock",
                built and rc == 0 and lines == ["183", "0", "ETC_BLOCKED", "1234"] and err == "SB_ERR_OK\n",
                f"rc={rc} lines={lines} err={err!r}",
            )

            # 5. Red-Team regression: zero-alloc `allow stderr` `--sandbox` must NOT allow SYS_mmap (222) (Linux Seccomp-BPF)
            if is_a64_linux:
                sb_err_sp = os.path.join(td, "sb_stderr_only.spar")
                sb_err_bin = os.path.join(td, "sb_stderr_only")
                with open(sb_err_sp, "w") as f:
                    f.write('allow stderr\nrun {\n    eprint("ONLY_ERR")\n}\n')
                b_sb = subprocess.run([SPAR, "build", "--sandbox", sb_err_sp, "-o", sb_err_bin], cwd=ROOT, capture_output=True, text=True, timeout=60)
                r_sb = subprocess.run([sb_err_bin], cwd=ROOT, capture_output=True, text=True, timeout=15) if b_sb.returncode == 0 else None
                raw_sb = open(sb_err_bin, "rb").read() if b_sb.returncode == 0 else b""
                # BPF_JMP|BPF_JEQ|BPF_K (0x0015), jt=0, jf=..., k=222 (SYS_mmap aarch64)
                bpf_mmap_pat = struct.pack("<HBBI", 0x0015, 0, 0, 222)
                has_mmap_bpf = False
                for off in range(0, max(0, len(raw_sb) - 8), 4):
                    code_op, jt, jf, kval = struct.unpack_from("<HBBI", raw_sb, off)
                    if code_op == 0x0015 and kval == 222 and jt > 0 and jf == 0:
                        has_mmap_bpf = True
                        break
                check(
                    "rt_stderr_only_sandbox_no_mmap_bpf",
                    b_sb.returncode == 0 and r_sb is not None and r_sb.returncode == 0 and r_sb.stderr == "ONLY_ERR\n" and not has_mmap_bpf,
                    f"rc={b_sb.returncode} has_mmap_bpf={has_mmap_bpf}",
                )

        # 6. Capability, Secret & Type guards (E0301, E0401, E0402, E0407)
        check_err(td, "e0401_list_dir", "allow stdout\nallow alloc\nrun {\n    xs = fs_list_dir(\".\")\n    print(len(xs))\n}\n", "E0401")
        check_err(td, "e0401_eprint", "allow stdout\nrun {\n    eprint(\"hi\")\n}\n", "E0401")
        check_err(td, "e0402_pure_stat", "allow fs.read\npure fn f() int { return fs_stat_size(\"/etc/hostname\") }\nrun { x = f() }\n", "E0402")
        check_err(td, "e0407_eprint_secret", "allow stderr\nallow alloc\nrun {\n    s = secret_new(\"tok\")\n    eprint(s)\n}\n", "E0407")
        check_err(td, "e0301_eprint_int", "allow stderr\nrun {\n    eprint(42)\n}\n", "E0301")
        check_err(td, "e0301_fs_is_dir_int", "allow fs.read\nrun {\n    b = fs_is_dir(123)\n}\n", "E0301")

        # 7. Red-Team regression: macOS ARM64 Mach-O `eprint` binds `_write` (sym 1), not `_exit` (sym 0)
        mac_sp = os.path.join(td, "mac_eprint.spar")
        mac_bin = os.path.join(td, "mac_eprint")
        with open(mac_sp, "w") as f:
            f.write('allow stderr\nrun {\n    eprint("MAC_ERR")\n}\n')
        bm = subprocess.run([SPAR, "build", "--target=macos-arm64", mac_sp, "-o", mac_bin], cwd=ROOT, capture_output=True, text=True, timeout=60)
        mac_raw = open(mac_bin, "rb").read() if bm.returncode == 0 else b""
        check("rt_macos_eprint_binds_write", bm.returncode == 0 and b"_write\x00" in mac_raw, f"rc={bm.returncode}")

        # 8. 5-target cross-build
        cross_sp = os.path.join(td, "cross_step4.spar")
        with open(cross_sp, "w") as f:
            f.write("""allow stdout
allow stderr
allow fs.read
allow alloc
run {
    xs = fs_list_dir(".")
    if fs_is_dir(".") { print(len(xs)) }
    print(fs_stat_size("README.md"))
    eprint("done")
}
""")
        for tgt in ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
            ob = os.path.join(td, f"c4_{tgt}")
            b = subprocess.run([SPAR, "build", f"--target={tgt}", cross_sp, "-o", ob], cwd=ROOT, capture_output=True, text=True, timeout=60)
            check(f"cross_build_{tgt}", b.returncode == 0 and os.path.exists(ob) and os.path.getsize(ob) > 500, b.stderr[:200])

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\n[v06_step4_fs_stderr] {PASSED} passed, {FAILED} failed")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
