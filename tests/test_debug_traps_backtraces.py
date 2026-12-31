#!/usr/bin/env python3
"""Wave 13B (--debug-traps): Zero-bloat opt-in trap source locations + symbolic stack traces.

Verifies:
  1. 0 B overhead when --debug-traps is NOT passed (exact 680 B aarch64 / 568 B x86_64 hello).
  2. Trap 101 (signed integer overflow) with exact line + multi-frame stack trace.
  3. Trap 102 (division by zero) with exact line + multi-frame stack trace (including leaf fns).
  4. Trap 103 (index out of bounds — both inline and runtime helper paths) + exact stack trace.
  5. Trap 104 (contract invariant: given / check / ensure) with exact line + stack trace.
  6. Trap 105 (declared range violation) with exact line + stack trace.
  7. Trap 106 (spar test --debug-traps failing example assertion) with exact line + <test> frame.
  8. Deep recursion (>25 frames) bounded cleanly at <= 16 frames with zero crash.
  9. --sandbox --debug-traps works cleanly BOTH with `allow stdout` AND with `0 allow` (Seccomp-safe, no SIGSYS).
 10. Buffered stdout flushes cleanly BEFORE stderr trap backtrace.
 11. `spar run --debug-traps` and `--opt=0 --debug-traps` work identically.
 12. Cross-target ELF64 (--target=x86_64) & Mach-O (--target=macos-arm64) emission + strict W^X.
 13. Fail-closed E0411 on unsupported targets (--target=wasm32, --target=windows-x86_64, --target=windows-arm64, --shared).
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
if platform.system() == "Windows":
    SPAR = os.path.join(ROOT, "bin", "spar.exe")

HOST_ARCH = platform.machine().lower()
HOST_OS = platform.system().lower()

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  [PASS] {name}")
        passed += 1
    else:
        print(f"  [FAIL] {name}: {detail}")
        failed += 1


def build_and_run(td, name, src, extra_flags=None, run_args=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build"] + (extra_flags or []) + [sp, "-o", bp]
    rb = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if rb.returncode != 0:
        return rb, None, bp
    rr = subprocess.run([bp] + (run_args or []), capture_output=True, text=True, timeout=15)
    return rb, rr, bp


def verify_elf64_wx(path, expect_machine):
    data = open(path, "rb").read()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return False, "bad ELF magic"
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != expect_machine:
        return False, f"machine={e_machine}, expected {expect_machine}"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize = struct.unpack_from("<H", data, 54)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        if p_type == 1 and (p_flags & 3) == 3:  # W and X
            return False, f"W^X violation in phdr {i}: flags={p_flags}"
    return True, f"{len(data)} B"


def main():
    td = tempfile.mkdtemp(prefix="spar_dbg_traps_")
    try:
        # 1. Zero-bloat default binary floor check
        hello_src = 'allow stdout\nrun {\n    print("hello")\n}\n'
        sp_h = os.path.join(td, "hello.spar")
        open(sp_h, "w", encoding="utf-8").write(hello_src)
        b_a64 = os.path.join(td, "hello_a64")
        b_x64 = os.path.join(td, "hello_x64")
        r1 = subprocess.run([SPAR, "build", "--target=aarch64", sp_h, "-o", b_a64], capture_output=True, text=True)
        r2 = subprocess.run([SPAR, "build", "--target=x86_64", sp_h, "-o", b_x64], capture_output=True, text=True)
        check(
            "1. Zero-bloat default floors (680 B aarch64, 568 B x86_64)",
            r1.returncode == 0 and r2.returncode == 0 and os.path.getsize(b_a64) == 680 and os.path.getsize(b_x64) == 568,
            f"a64={os.path.getsize(b_a64) if os.path.exists(b_a64) else -1}, x64={os.path.getsize(b_x64) if os.path.exists(b_x64) else -1}",
        )

        # Native execution tests on Linux (aarch64/x86_64) and macOS (arm64)
        can_run_native = HOST_OS in ("linux", "darwin")
        if can_run_native:
            # 2. Trap 101 (signed integer overflow) + multi-frame stack trace (including small leaf fn!)
            src_101 = (
                "allow stdout\n"
                "pure fn bump_ovf(x: int) int {\n"
                "    y = x + 1\n"
                "    return y\n"
                "}\n"
                "fn wrap_ovf(v: int) int {\n"
                "    return bump_ovf(v)\n"
                "}\n"
                "run {\n"
                "    m = 9223372036854775807\n"
                "    print(wrap_ovf(m))\n"
                "}\n"
            )
            rb, rr, _ = build_and_run(td, "t101", src_101, ["--debug-traps"])
            check(
                "2. Trap 101 overflow line + 3-frame backtrace",
                rb.returncode == 0
                and rr is not None
                and rr.returncode == 101
                and "trap[101]: signed integer overflow" in rr.stderr
                and "  at line 3\n" in rr.stderr
                and "  #0 bump_ovf\n" in rr.stderr
                and "  #1 wrap_ovf\n" in rr.stderr
                and "  #2 <run>\n" in rr.stderr,
                f"rc={rr.returncode if rr else -1} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 3. Trap 102 (division by zero) + 4-frame stack trace
            src_102 = (
                "allow stdout\n"
                "fn leaf_div(a: int, b: int) int {\n"
                "    return a / b\n"
                "}\n"
                "fn mid_b(x: int) int {\n"
                "    return leaf_div(x, 0)\n"
                "}\n"
                "fn mid_a(x: int) int {\n"
                "    return mid_b(x + 1)\n"
                "}\n"
                "run {\n"
                "    print(mid_a(41))\n"
                "}\n"
            )
            rb, rr, _ = build_and_run(td, "t102", src_102, ["--debug-traps"])
            check(
                "3. Trap 102 div-by-zero line + 4-frame backtrace",
                rb.returncode == 0
                and rr is not None
                and rr.returncode == 102
                and "trap[102]: integer division by zero" in rr.stderr
                and "  at line 3\n" in rr.stderr
                and "  #0 leaf_div\n" in rr.stderr
                and "  #1 mid_b\n" in rr.stderr
                and "  #2 mid_a\n" in rr.stderr
                and "  #3 <run>\n" in rr.stderr,
                f"rc={rr.returncode if rr else -1} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 4. Trap 103 (OOB inline index) + exact line + backtrace
            src_103 = (
                "allow stdout, alloc\n"
                "fn fetch_bad(xs: [int], idx: int) int {\n"
                "    v = xs[idx]\n"
                "    return v\n"
                "}\n"
                "run {\n"
                "    a = [10, 20, 30]\n"
                "    print(fetch_bad(a, 9))\n"
                "}\n"
            )
            rb, rr, _ = build_and_run(td, "t103", src_103, ["--debug-traps"])
            check(
                "4. Trap 103 OOB index line + backtrace",
                rb.returncode == 0
                and rr is not None
                and rr.returncode == 103
                and "trap[103]: index out of bounds" in rr.stderr
                and "  at line 3\n" in rr.stderr
                and "  #0 fetch_bad\n" in rr.stderr
                and "  #1 <run>\n" in rr.stderr,
                f"rc={rr.returncode if rr else -1} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 4b. Trap 103 from runtime helper (`arg_at(999)`, multi-arch aarch64+x86_64!) — NO bogus line, exact caller #0!
            src_103_arg = (
                "allow stdout\n"
                "fn get_bad_arg(idx: int) str {\n"
                "    return arg_at(idx)\n"
                "}\n"
                "run {\n"
                "    print(get_bad_arg(999))\n"
                "}\n"
            )
            rb, rr, _ = build_and_run(td, "t103_arg", src_103_arg, ["--debug-traps"])
            check(
                "4b. Trap 103 runtime helper arg_at(999) omits bogus line + keeps #0 caller (multi-arch)",
                rb.returncode == 0
                and rr is not None
                and rr.returncode == 103
                and "trap[103]: index out of bounds" in rr.stderr
                and "at line 999" not in rr.stderr
                and "at line 0" not in rr.stderr
                and "  #0 get_bad_arg\n" in rr.stderr
                and "  #1 <run>\n" in rr.stderr,
                f"rc={rr.returncode if rr else -1} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 4c. AArch64/macOS runtime helper (`str_slice` OOB) — x86_64 clamps str_slice by design
            if HOST_ARCH in ("aarch64", "arm64"):
                src_103_rt = (
                    "allow stdout, alloc\n"
                    "fn bad_slice(s: str, n: int) str {\n"
                    "    return str_slice(s, 0, n)\n"
                    "}\n"
                    "run {\n"
                    '    print(bad_slice("hi", 99999))\n'
                    "}\n"
                )
                rb, rr, _ = build_and_run(td, "t103_rt", src_103_rt, ["--debug-traps"])
                check(
                    "4c. Trap 103 runtime helper str_slice omits bogus line + keeps #0 caller",
                    rb.returncode == 0
                    and rr is not None
                    and rr.returncode == 103
                    and "trap[103]: index out of bounds" in rr.stderr
                    and "at line 99999" not in rr.stderr
                    and "at line 0" not in rr.stderr
                    and "  #0 bad_slice\n" in rr.stderr
                    and "  #1 <run>\n" in rr.stderr,
                    f"rc={rr.returncode if rr else -1} stderr={rr.stderr if rr else rb.stderr!r}",
                )

            # 4d. Multi-file `use` module trap reports exact MODULE-LOCAL 1-based line (Red-Team HIGH-2 regression!)
            mod_path = os.path.join(td, "submod_dbg.spar")
            open(mod_path, "w", encoding="utf-8").write(
                "# line 1 comment\n"
                "# line 2 comment\n"
                "fn sub_div(x: int, y: int) int {\n"
                "    return x / y\n"
                "}\n"
            )
            src_mod = (
                "allow stdout\n"
                "use submod_dbg\n"
                "# pad 3\n# pad 4\n# pad 5\n# pad 6\n# pad 7\n# pad 8\n# pad 9\n# pad 10\n"
                "run {\n"
                "    print(sub_div(10, 0))\n"
                "}\n"
            )
            rb, rr, _ = build_and_run(td, "t_mod", src_mod, ["--debug-traps"])
            check(
                "4d. Multi-file `use` module trap reports exact module-local line 4 (HIGH-2)",
                rb.returncode == 0
                and rr is not None
                and rr.returncode == 102
                and "  at line 4\n" in rr.stderr
                and "  #0 sub_div\n" in rr.stderr
                and "  #1 <run>\n" in rr.stderr,
                f"rc={rr.returncode if rr else -1} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 4e. Record method parameter range trap 105 reports exact method header line (Red-Team MEDIUM-1 regression!)
            src_meth = (
                "allow stdout\n"
                "fn decoy() int {\n"
                "    a = 1\n"
                "    b = 2\n"
                "    c = 3\n"
                "    return a + b + c\n"
                "}\n"
                "record Box {\n"
                "    base: int\n"
                "    fn set_p(p: 1..100) int {\n"
                "        return base + p\n"
                "    }\n"
                "}\n"
                "fn bad_val() int {\n"
                "    return 500\n"
                "}\n"
                "run {\n"
                "    bx = Box(base: decoy())\n"
                "    print(bx.set_p(bad_val()))\n"
                "}\n"
            )
            rb, rr, _ = build_and_run(td, "t_meth", src_meth, ["--debug-traps"])
            check(
                "4e. Record method ranged param trap 105 reports exact method line 10 (MEDIUM-1)",
                rb.returncode == 0
                and rr is not None
                and rr.returncode == 105
                and "trap[105]: value outside declared range" in rr.stderr
                and "  at line 10\n" in rr.stderr
                and "  #0 set_p\n" in rr.stderr
                and "  #1 <run>\n" in rr.stderr,
                f"rc={rr.returncode if rr else -1} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 5. Trap 104 (given + ensure contract violation)
            src_104 = (
                "allow stdout\n"
                "fn guarded(n: int) int {\n"
                "    given n > 0\n"
                "    return n * 2\n"
                "}\n"
                "fn caller_c(k: int) int {\n"
                "    return guarded(k)\n"
                "}\n"
                "run {\n"
                "    print(caller_c(-5))\n"
                "}\n"
            )
            rb, rr, _ = build_and_run(td, "t104", src_104, ["--debug-traps"])
            check(
                "5. Trap 104 given contract violation line + backtrace",
                rb.returncode == 0
                and rr is not None
                and rr.returncode == 104
                and "trap[104]: contract invariant violated" in rr.stderr
                and "  at line 3\n" in rr.stderr
                and "  #0 guarded\n" in rr.stderr
                and "  #1 caller_c\n" in rr.stderr
                and "  #2 <run>\n" in rr.stderr,
                f"rc={rr.returncode if rr else -1} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 6. Trap 105 (declared range violation)
            src_105 = (
                "allow stdout\n"
                "fn open_port(p: 1..65535) int {\n"
                "    return p\n"
                "}\n"
                "fn bad_port() int {\n"
                "    return 70000\n"
                "}\n"
                "run {\n"
                "    print(open_port(bad_port()))\n"
                "}\n"
            )
            rb, rr, _ = build_and_run(td, "t105", src_105, ["--debug-traps"])
            check(
                "6. Trap 105 declared range violation line + backtrace",
                rb.returncode == 0
                and rr is not None
                and rr.returncode == 105
                and "trap[105]: value outside declared range" in rr.stderr
                and "  at line 2\n" in rr.stderr
                and "  #0 open_port\n" in rr.stderr
                and "  #1 <run>\n" in rr.stderr,
                f"rc={rr.returncode if rr else -1} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 7. Trap 106 (`spar test --debug-traps` failing example assertion)
            src_106 = (
                "pure fn dbl(x: int) int {\n"
                "    return x * 2\n"
                "}\n"
                "example {\n"
                "    dbl(2) == 4\n"
                "    dbl(3) == 99\n"
                "}\n"
            )
            sp_106 = os.path.join(td, "t106.spar")
            open(sp_106, "w", encoding="utf-8").write(src_106)
            r_106 = subprocess.run([SPAR, "test", "--debug-traps", sp_106], capture_output=True, text=True, timeout=30)
            check(
                "7. Trap 106 `spar test --debug-traps` exact line + <test> frame",
                r_106.returncode == 106
                and "trap[106]: example assertion failed" in r_106.stderr
                and "  at line 6\n" in r_106.stderr
                and "  #0 <test>\n" in r_106.stderr,
                f"rc={r_106.returncode} stderr={r_106.stderr!r}",
            )

            # 8. Deep recursion (>25 frames) cleanly capped at 16 frames (including 2-digit #10..#15)
            src_rec = (
                "allow stdout\n"
                "fn deep_rec(n: int) int {\n"
                "    if n <= 0 {\n"
                "        return 1 / n\n"
                "    }\n"
                "    return 1 + deep_rec(n - 1)\n"
                "}\n"
                "run {\n"
                "    print(deep_rec(25))\n"
                "}\n"
            )
            rb, rr, _ = build_and_run(td, "t_rec", src_rec, ["--debug-traps"])
            frame_lines = [ln for ln in (rr.stderr.splitlines() if rr else []) if ln.startswith("  #")]
            check(
                "8. Deep recursion bounded cleanly at 16 frames (#0..#15)",
                rb.returncode == 0
                and rr is not None
                and rr.returncode == 102
                and "  at line 4\n" in rr.stderr
                and len(frame_lines) == 16
                and frame_lines[0] == "  #0 deep_rec"
                and frame_lines[10] == "  #10 deep_rec"
                and frame_lines[15] == "  #15 deep_rec",
                f"rc={rr.returncode if rr else -1} nframes={len(frame_lines)} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 9a. --sandbox --debug-traps WITH allow stdout (Seccomp permits write(2, ...))
            rb, rr, _ = build_and_run(td, "t_sb_io", src_102, ["--sandbox", "--debug-traps"])
            check(
                "9a. --sandbox --debug-traps (allow stdout) prints full backtrace",
                rb.returncode == 0
                and rr is not None
                and rr.returncode == 102
                and "  at line 3\n" in rr.stderr
                and "  #0 leaf_div\n" in rr.stderr
                and "  #3 <run>\n" in rr.stderr,
                f"rc={rr.returncode if rr else -1} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 9b. --sandbox --debug-traps with ZERO allow (pure compute: Seccomp blocks SYS_write; MUST exit 102, NEVER SIGSYS!)
            src_pure_sb = (
                "fn boom(x: int) int {\n"
                "    return 10 / x\n"
                "}\n"
                "run {\n"
                "    _ = boom(0)\n"
                "}\n"
            )
            rb, rr, _ = build_and_run(td, "t_sb_pure", src_pure_sb, ["--sandbox", "--debug-traps"])
            check(
                "9b. --sandbox --debug-traps (0 allow) exits 102 cleanly without SIGSYS",
                rb.returncode == 0 and rr is not None and rr.returncode == 102,
                f"rc={rr.returncode if rr else -1} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 10. Buffered stdout flushes BEFORE trap backtrace (uses print in loop to trigger st[549] == 1)
            src_buf = (
                "allow stdout\n"
                "fn fail_after_io(z: int) int {\n"
                "    return 100 / z\n"
                "}\n"
                "run {\n"
                "    for i in 0..3 {\n"
                '        print("line-{i}")\n'
                "    }\n"
                "    print(fail_after_io(0))\n"
                "}\n"
            )
            rb, rr, _ = build_and_run(td, "t_buf", src_buf, ["--debug-traps"])
            check(
                "10. Buffered stdout flushed cleanly + exact backtrace preserved",
                rb.returncode == 0
                and rr is not None
                and rr.returncode == 102
                and "line-0\nline-1\nline-2\n" in rr.stdout
                and "  at line 3\n" in rr.stderr
                and "  #0 fail_after_io\n" in rr.stderr
                and "  #1 <run>\n" in rr.stderr,
                f"rc={rr.returncode if rr else -1} stdout={rr.stdout if rr else ''!r} stderr={rr.stderr if rr else rb.stderr!r}",
            )

            # 11. `spar run --debug-traps` and `--opt=0 --debug-traps`
            sp_run = os.path.join(td, "t_run.spar")
            open(sp_run, "w", encoding="utf-8").write(src_102)
            r_run = subprocess.run([SPAR, "run", "--debug-traps", sp_run], capture_output=True, text=True, timeout=30)
            rb0, rr0, _ = build_and_run(td, "t_opt0", src_102, ["--opt=0", "--debug-traps"])
            check(
                "11. `spar run --debug-traps` and `--opt=0 --debug-traps`",
                r_run.returncode == 102
                and "  #0 leaf_div\n" in r_run.stderr
                and rb0.returncode == 0
                and rr0 is not None
                and rr0.returncode == 102
                and "  at line 3\n" in rr0.stderr
                and "  #0 leaf_div\n" in rr0.stderr,
                f"run_rc={r_run.returncode} opt0_rc={rr0.returncode if rr0 else -1}",
            )

        # 12. Cross-target ELF64 (--target=x86_64) & Mach-O (--target=macos-arm64) emission + W^X
        sp_x = os.path.join(td, "cross.spar")
        open(sp_x, "w", encoding="utf-8").write(
            "allow stdout\nfn inner_x(a: int, b: int) int {\n    return a / b\n}\nrun {\n    print(inner_x(10, 0))\n}\n"
        )
        bx64 = os.path.join(td, "cross_x64")
        bmac = os.path.join(td, "cross_mac")
        rx = subprocess.run([SPAR, "build", "--target=x86_64", "--debug-traps", sp_x, "-o", bx64], capture_output=True, text=True)
        rm = subprocess.run([SPAR, "build", "--target=macos-arm64", "--debug-traps", sp_x, "-o", bmac], capture_output=True, text=True)
        wx_ok, wx_msg = verify_elf64_wx(bx64, 62) if rx.returncode == 0 else (False, rx.stderr)
        mac_bytes = open(bmac, "rb").read() if rm.returncode == 0 else b""
        mac_ok = (
            rm.returncode == 0
            and len(mac_bytes) >= 32
            and struct.unpack_from("<I", mac_bytes, 0)[0] == 0xFEEDFACF
            and b"inner_x" in mac_bytes
            and b"<run>" in mac_bytes
        )
        x64_syms = rx.returncode == 0 and b"inner_x" in open(bx64, "rb").read() and b"<run>" in open(bx64, "rb").read()
        check(
            "12. Cross-target x86_64 ELF64 (W^X) + macos-arm64 Mach-O symtab emission",
            wx_ok and x64_syms and mac_ok,
            f"x64={wx_msg} x64_syms={x64_syms} mac_ok={mac_ok} mac_err={rm.stderr!r}",
        )

        # 13. Fail-closed E0411 on unsupported targets & --shared
        bad_cases = [
            ["build", "--target=wasm32", "--debug-traps", sp_x, "-o", os.path.join(td, "bad.wasm")],
            ["build", "--target=windows-x86_64", "--debug-traps", sp_x, "-o", os.path.join(td, "bad_w64.exe")],
            ["build", "--target=windows-arm64", "--debug-traps", sp_x, "-o", os.path.join(td, "bad_wa64.exe")],
            ["build", "--shared", "--debug-traps", sp_x, "-o", os.path.join(td, "bad.so")],
        ]
        all_fc = True
        fc_detail = ""
        for bc in bad_cases:
            r_fc = subprocess.run([SPAR] + bc, capture_output=True, text=True)
            if r_fc.returncode == 0 or "E0411" not in (r_fc.stdout + r_fc.stderr):
                all_fc = False
                fc_detail = f"case {bc} rc={r_fc.returncode} out={r_fc.stdout!r} err={r_fc.stderr!r}"
                break
        check("13. Fail-closed E0411 on wasm32/windows/--shared", all_fc, fc_detail)

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
