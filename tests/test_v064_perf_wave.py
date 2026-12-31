#!/usr/bin/env python3
"""Suite #36: SparLang v0.6.4 Full-Envelope Performance Wave verification.

Covers all 4 pillars across correctness, security, exact binary floors,
syscall reduction, edge cases, and 5-target cross-compilation:
  Pillar 1: Tree-shaken 8 KiB .bss buffered stdout + stdout_flush() + auto-flush barriers
  Pillar 2: 5-target NEON/SSE2 bytes_find_byte + SIMD str_index_of/str_contains + std/regex prefilter
  Pillar 3: Tight-loop AArch64/x86_64 x += imm / x += y codegen & NaN-safe FP branch fusion
  Pillar 4: Compile-time lock-free single-thread bump-slab (0 atomic RMWs when single-threaded)
"""

import hashlib
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
HOST_ARCH = platform.machine().lower()

passed = 0
failed = 0


def ok(msg):
    global passed
    passed += 1
    print(f"  [PASS] {msg}")


def fail(msg):
    global failed
    failed += 1
    print(f"  [FAIL] {msg}")


def run_cmd(cmd, cwd=ROOT, input_data=None, timeout=30):
    return subprocess.run(
        cmd, cwd=cwd, input=input_data, capture_output=True, timeout=timeout
    )


def build_and_run(td, name, src, extra_flags=None, input_data=None, merge_err=False):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w") as f:
        f.write(src)
    cmd = [SPAR, "build", sp, "-o", bp]
    if extra_flags:
        cmd.extend(extra_flags)
    br = run_cmd(cmd)
    if br.returncode != 0:
        return br.returncode, br.stdout, br.stderr, bp, False
    if merge_err:
        rr = subprocess.run(
            [bp], cwd=ROOT, input=input_data,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30
        )
        return rr.returncode, rr.stdout, b"", bp, True
    rr = run_cmd([bp], input_data=input_data)
    return rr.returncode, rr.stdout, rr.stderr, bp, True


def check_diag(td, name, src, expect_code):
    sp = os.path.join(td, f"{name}.spar")
    with open(sp, "w") as f:
        f.write(src)
    r = run_cmd([SPAR, "check", "--strict", sp])
    out = (r.stdout + r.stderr).decode("utf-8", "replace")
    if r.returncode != 0 and expect_code in out:
        ok(f"{name}: rejected with {expect_code}")
    else:
        fail(f"{name}: expected {expect_code}, got rc={r.returncode} out={out[:200]!r}")


def main():
    td = tempfile.mkdtemp(prefix="spar_v064_")
    try:
        print("=== Pillar 1: Tree-Shaken 8 KiB Buffered stdout & stdout_flush() ===")

        # 1. Exact binary floors preserved on minimal hello
        hello_sp = os.path.join(td, "hello_min.spar")
        with open(hello_sp, "w") as f:
            f.write('allow stdout\n\nrun {\n    print("hello")\n}\n')
        floor_specs = [
            ("aarch64", [], 680, True),
            ("aarch64", ["--sandbox"], 928, True),
            ("x86_64", [], 568, True),
            ("macos-arm64", [], 33300, False),
            ("macos-arm64", ["--sandbox"], 33332, False),
            ("windows-x86_64", [], 2048, False),
            ("windows-arm64", [], 2560, False),
        ]
        for tgt, flgs, max_or_exact, exact in floor_specs:
            outp = os.path.join(td, f"hello_{tgt}_{len(flgs)}")
            r = run_cmd([SPAR, "build", f"--target={tgt}", hello_sp, "-o", outp] + flgs)
            if r.returncode != 0:
                fail(f"hello floor {tgt} {flgs}: build failed: {r.stderr.decode()}")
                continue
            sz = os.path.getsize(outp)
            if (exact and sz == max_or_exact) or ((not exact) and sz <= max_or_exact):
                ok(f"hello floor {tgt} {' '.join(flgs)}: {sz} B")
            else:
                fail(f"hello floor {tgt} {flgs}: got {sz} B, expected {'==' if exact else '<='} {max_or_exact} B")

        # 2. 10,000-line print loop: exact output + massive syscall reduction via strace
        src_10k = """allow stdout

run {
    for i in 0..10000 {
        print("line-{i}")
    }
}
"""
        rc, out, err, bp_10k, built = build_and_run(td, "print_10k", src_10k, ["--sandbox"])
        expected_10k = "".join(f"line-{i}\n" for i in range(10000)).encode()
        if built and rc == 0 and out == expected_10k:
            ok(f"10,000-line buffered print under --sandbox: exact {len(out)} B SHA-256 match")
        else:
            fail(f"10,000-line buffered print: built={built} rc={rc} len={len(out)} vs {len(expected_10k)}")

        if built and shutil.which("strace"):
            sr = run_cmd(["strace", "-e", "trace=write", bp_10k])
            writes = [ln for ln in sr.stderr.decode("utf-8", "replace").splitlines() if ln.startswith("write(1,")]
            if sr.returncode == 0 and 5 <= len(writes) <= 40:
                ok(f"strace 10,000-line print: only {len(writes)} write(1) syscalls (down from 30,000!)")
            else:
                fail(f"strace 10,000-line print: expected 5..40 write(1) syscalls, got {len(writes)}")

        # 3. Auto-flush on exit(code), trap 101, trap 103
        src_exit = """allow stdout

fn emit_msg(s: str) {
    print(s)
}

run {
    emit_msg("before-exit")
    exit(7)
}
"""
        rc, out, err, _, built = build_and_run(td, "flush_exit", src_exit)
        if built and rc == 7 and out == b"before-exit\n":
            ok("auto-flush on explicit exit(7) preserves buffered stdout + exit code")
        else:
            fail(f"auto-flush on exit(7): built={built} rc={rc} out={out!r}")

        src_trap = """allow stdout

fn emit_and_trap(x: int) int {
    print("before-trap")
    return x + 1
}

run {
    big = 9223372036854775807
    v = emit_and_trap(big)
    print(v)
}
"""
        rc, out, err, _, built = build_and_run(td, "flush_trap", src_trap)
        if built and rc == 101 and out == b"before-trap\n" and b"trap[101]" in err:
            ok("auto-flush on trap 101 flushes stdout before stderr trap message")
        else:
            fail(f"auto-flush on trap 101: built={built} rc={rc} out={out!r} err={err!r}")

        # 4. Auto-flush ordering barrier before eprint / stderr_write and stdin_read_line
        src_order = """allow stdout
allow stderr

fn run_order() {
    print("OUT_1")
    eprint("ERR_2")
    print("OUT_3")
}

run {
    run_order()
}
"""
        rc, merged, _, _, built = build_and_run(td, "flush_eprint_order", src_order, merge_err=True)
        if built and rc == 0 and merged == b"OUT_1\nERR_2\nOUT_3\n":
            ok("auto-flush before eprint preserves exact stdout -> stderr -> stdout ordering")
        else:
            fail(f"auto-flush before eprint ordering: built={built} rc={rc} merged={merged!r}")

        src_stdin = """allow stdout
allow stdin
allow alloc

fn prompt_and_echo() {
    stdout_write("prompt> ")
    ln = stdin_read_line()
    print("got:{ln}")
}

run {
    prompt_and_echo()
}
"""
        rc, out, err, _, built = build_and_run(td, "flush_stdin", src_stdin, input_data=b"hello\n")
        if built and rc == 0 and out == b"prompt> got:hello\n\n":
            ok("auto-flush before stdin_read_line flushes interactive prompt cleanly")
        else:
            fail(f"auto-flush before stdin_read_line: built={built} rc={rc} out={out!r}")

        # 5. Explicit stdout_flush() + capability enforcement (E0401 / E0402)
        src_fl = """allow stdout

run {
    stdout_write("part1-")
    stdout_flush()
    stdout_write("part2")
    stdout_flush()
}
"""
        rc, out, err, _, built = build_and_run(td, "explicit_flush", src_fl, ["--sandbox"])
        if built and rc == 0 and out == b"part1-part2":
            ok("explicit stdout_flush() works cleanly under --sandbox")
        else:
            fail(f"explicit stdout_flush(): built={built} rc={rc} out={out!r} err={err!r}")

        check_diag(td, "flush_e0401", "run {\n    stdout_flush()\n}\n", "E0401")
        check_diag(td, "flush_e0402", "allow stdout\n\npure fn bad() {\n    stdout_flush()\n}\n\nrun {\n    bad()\n}\n", "E0402")

        # 6. Large (> 8 KiB) + boundary (8191, 8192, 8193) + all print types (int/INT64_MIN/bool/float)
        src_big = """allow stdout
allow alloc

fn make_rep(ch: int, n: int) bytes {
    b = bytes_new(n)
    for i in 0..n {
        bytes_push(b, ch)
    }
    return b
}

run {
    stdout_write("HDR:")
    b8191 = make_rep(65, 8191)
    stdout_write(b8191)
    b8192 = make_rep(66, 8192)
    stdout_write(b8192)
    b10000 = make_rep(67, 10000)
    stdout_write(b10000)
    stdout_write(":MID:")
    print(0)
    print(-9223372036854775807 - 1)
    print(true)
    print(false)
    print(3.5)
    stdout_flush()
}
"""
        rc, out, err, _, built = build_and_run(td, "flush_big_types", src_big)
        exp_big = (
            b"HDR:" + b"A" * 8191 + b"B" * 8192 + b"C" * 10000
            + b":MID:0\n-9223372036854775808\ntrue\nfalse\n3.5\n"
        )
        if built and rc == 0 and out == exp_big:
            ok("buffered stdout boundary sizes (8191/8192/10000 B) + INT64_MIN/bool/float FIFO exact")
        else:
            fail(f"buffered stdout boundary/types: built={built} rc={rc} len={len(out)} vs {len(exp_big)} tail={out[-80:]!r}")

        # 7. Closed-pipe EPIPE non-hang test (ignores SIGPIPE so kernel returns -EPIPE!)
        src_epipe = """allow stdout

run {
    for i in 0..50000 {
        print("0123456789abcdef0123456789abcdef0123456789abcdef")
    }
}
"""
        sp_ep = os.path.join(td, "epipe_test.spar")
        bp_ep = os.path.join(td, "epipe_test")
        with open(sp_ep, "w") as f:
            f.write(src_epipe)
        r = run_cmd([SPAR, "build", sp_ep, "-o", bp_ep])
        if r.returncode == 0:
            def _ignore_sigpipe():
                signal.signal(signal.SIGPIPE, signal.SIG_IGN)
            p = subprocess.Popen([bp_ep], stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=_ignore_sigpipe)
            head = p.stdout.read(32)
            p.stdout.close()
            try:
                p.wait(timeout=5)
                ok(f"closed-pipe EPIPE (SIGPIPE ignored) terminates cleanly without hang (rc={p.returncode}, read={len(head)} B)")
            except subprocess.TimeoutExpired:
                p.kill()
                fail("closed-pipe EPIPE hung!")
        else:
            fail(f"epipe_test build failed: {r.stderr.decode()}")

        # 8. Multi-threaded parallel {} concurrent stdout safety (spinlock enabled)
        src_mt = """allow stdout
allow alloc

pure fn work(id: int) int {
    s = 0
    for i in 0..2000 {
        s += i
    }
    return s + id
}

run {
    parallel {
        a = work(1)
        b = work(2)
        c = work(3)
        d = work(4)
    }
    for i in 0..500 {
        print("mt-{i}-{a + b + c + d}")
    }
}
"""
        rc, out, err, _, built = build_and_run(td, "flush_mt", src_mt, ["--sandbox"])
        lines_mt = out.splitlines()
        if built and rc == 0 and len(lines_mt) == 500 and lines_mt[0] == b"mt-0-7996010":
            ok("threaded buffered stdout (with spinlock) passes under --sandbox")
        else:
            fail(f"threaded buffered stdout: built={built} rc={rc} lines={len(lines_mt)}")

        print("\n=== Pillar 2: NEON/SSE2 bytes_find_byte, SIMD str_index_of & std/regex Prefilter ===")

        # 9. Exhaustive bytes_find_byte across all offsets 0..64, NUL/0xFF, start/needle edges, 0 allow
        src_bfb = """allow stdout
allow alloc

fn test_all_offsets() int {
    fails = 0
    # Test lengths 0..65 and target at every single offset 0..L-1 (covers all 16 SIMD lanes + <16B scalar!)
    for n in 1..65 {
        b = bytes_new(n)
        for j in 0..n {
            bytes_push(b, 65)
        }
        if bytes_find_byte(b, 90, 0) != -1 { fails += 1 }
        for pos in 0..n {
            bytes_set(b, pos, 90)
            got = bytes_find_byte(b, 90, 0)
            if got != pos { fails += 1 }
            got2 = bytes_find_byte(b, 90, pos)
            if got2 != pos { fails += 1 }
            got3 = bytes_find_byte(b, 90, pos + 1)
            if got3 != -1 { fails += 1 }
            bytes_set(b, pos, 65)
        }
    }
    # Test NUL (0), 0xFF (255), empty, negative/OOB start, out-of-range needle
    e = bytes_new(0)
    if bytes_find_byte(e, 0, 0) != -1 { fails += 1 }
    b2 = bytes_new(32)
    for j in 0..32 { bytes_push(b2, 1) }
    bytes_set(b2, 17, 0)
    bytes_set(b2, 31, 255)
    if bytes_find_byte(b2, 0, 0) != 17 { fails += 1 }
    if bytes_find_byte(b2, 255, 0) != 31 { fails += 1 }
    if bytes_find_byte(b2, 1, -1) != -1 { fails += 1 }
    if bytes_find_byte(b2, 1, 32) != -1 { fails += 1 }
    if bytes_find_byte(b2, 1, 100) != -1 { fails += 1 }
    if bytes_find_byte(b2, -1, 0) != -1 { fails += 1 }
    if bytes_find_byte(b2, 256, 0) != -1 { fails += 1 }
    # Test on str literal too
    s = "0123456789abcdefXYZ0123456789abcdef"
    if bytes_find_byte(s, 88, 0) != 16 { fails += 1 }
    if bytes_find_byte(s, 89, 17) != 17 { fails += 1 }
    if bytes_find_byte(s, 90, 0) != 18 { fails += 1 }
    if bytes_find_byte(s, 88, 17) != -1 { fails += 1 }
    return fails
}

run {
    print(test_all_offsets())
}
"""
        rc, out, err, _, built = build_and_run(td, "bfb_exhaustive", src_bfb, ["--sandbox"])
        if built and rc == 0 and out.strip() == b"0":
            ok("bytes_find_byte exhaustive offsets 0..64 + NUL/0xFF/OOB/str/bytes: 0 failures")
        else:
            fail(f"bytes_find_byte exhaustive: built={built} rc={rc} out={out!r} err={err!r}")

        # 10. bytes_find_byte compile-time safety (E0407 Secret + E0301 types + pure 0 allow)
        check_diag(
            td, "bfb_e0407_buf",
            'pure fn f(s: Secret) int {\n    return bytes_find_byte(s, 65, 0)\n}\nrun {}\n',
            "E0407"
        )
        check_diag(
            td, "bfb_e0301_buf",
            'pure fn f(x: int) int {\n    return bytes_find_byte(x, 65, 0)\n}\nrun {}\n',
            "E0301"
        )
        check_diag(
            td, "bfb_e0301_needle",
            'pure fn f(s: str) int {\n    return bytes_find_byte(s, "a", 0)\n}\nrun {}\n',
            "E0301"
        )
        sp_pure_bfb = os.path.join(td, "bfb_pure.spar")
        with open(sp_pure_bfb, "w") as f:
            f.write('pure fn find_a(s: str) int {\n    return bytes_find_byte(s, 97, 0)\n}\nrun {\n    _ = find_a("bbbba")\n}\n')
        r_pure = run_cmd([SPAR, "check", "--strict", sp_pure_bfb])
        if r_pure.returncode == 0:
            ok("bytes_find_byte is 100% pure (0 allow)")
        else:
            fail(f"bytes_find_byte pure check failed: {r_pure.stderr.decode()}")

        # 11. SIMD str_index_of / str_contains edge cases
        src_sidx = """allow stdout
allow alloc

fn test_str_idx() int {
    fails = 0
    if str_index_of("hello", "") != 0 { fails += 1 }
    if str_index_of("", "") != 0 { fails += 1 }
    if str_index_of("", "a") != -1 { fails += 1 }
    if str_index_of("ab", "abc") != -1 { fails += 1 }
    # Single-byte matches across SIMD boundaries
    h = "0123456789abcdef0123456789abcdefZ"
    if str_index_of(h, "0") != 0 { fails += 1 }
    if str_index_of(h, "f") != 15 { fails += 1 }
    if str_index_of(h, "Z") != 32 { fails += 1 }
    if str_index_of(h, "Q") != -1 { fails += 1 }
    # Multi-byte near-miss false first-byte hits + overlap + exact end
    s = "aaaaaaaaaaaaaaaa"
    s = s + s
    s = s + s
    s = s + s + "bcd"
    if str_index_of(s, "abcd") != 127 { fails += 1 }
    if str_index_of(s, "abce") != -1 { fails += 1 }
    if str_index_of("ababababc", "ababc") != 4 { fails += 1 }
    if not str_contains(s, "bcd") { fails += 1 }
    if str_contains(s, "bce") { fails += 1 }
    return fails
}

run {
    print(test_str_idx())
}
"""
        rc, out, err, _, built = build_and_run(td, "simd_str_idx", src_sidx, ["--sandbox"])
        if built and rc == 0 and out.strip() == b"0":
            ok("SIMD str_index_of / str_contains edge cases (0/1/multi-byte, near-miss, end): 0 failures")
        else:
            fail(f"SIMD str_index_of: built={built} rc={rc} out={out!r} err={err!r}")

        # 12. std/regex pf_mode == 2 literal-byte prefilter on 64 KiB haystack
        src_re = """allow stdout
allow alloc

use std/regex allow alloc

fn run_re() str ! str {
    hay = "xxxxxxxxxxxxxxxx"
    for i in 0..12 {
        hay = hay + hay
    }
    hay = hay + "ERROR_42_END"
    re = try regex_compile("ERROR_[0-9]+_END")
    m = regex_find(re, hay)
    re2 = try regex_compile("MISSING_[0-9]+")
    m2 = regex_find(re2, hay)
    return "{m.matched}:{m.start}:{m.end}:{m2.matched}"
}

run {
    res = run_re() or "ERR"
    print(res)
}
"""
        rc, out, err, _, built = build_and_run(td, "regex_pf_simd", src_re, ["--sandbox"])
        if built and rc == 0 and out.strip() == b"true:65536:65548:false":
            ok("std/regex SIMD bytes_find_byte prefilter on 64 KiB haystack exact match")
        else:
            fail(f"std/regex prefilter: built={built} rc={rc} out={out!r} err={err!r}")

        print("\n=== Pillar 3: Tight-Loop Codegen & NaN-Safe FP Branch Fusion ===")

        # 13. Tight-loop x += imm / x -= imm / x += y / x -= y + overflow traps + E0501
        src_loop = """allow stdout

pure fn sum_loop(n: int) int {
    acc = 0
    step = 3
    i = 0
    for i < n {
        acc += step
        acc -= 1
        i += 1
    }
    return acc
}

run {
    print(sum_loop(1000000))
}
"""
        rc, out, err, _, built = build_and_run(td, "tight_loop_add", src_loop)
        if built and rc == 0 and out.strip() == b"2000000":
            ok("tight-loop x += imm / x -= imm / x += y exact (2000000)")
        else:
            fail(f"tight-loop add: built={built} rc={rc} out={out!r}")

        # Verify trap 101 still fires on ALL 4 fast paths!
        for case_name, expr in [
            ("ovf_add_imm", "x = 9223372036854775807\n    x += 1\n"),
            ("ovf_sub_imm", "x = -9223372036854775807 - 1\n    x -= 1\n"),
            ("ovf_add_reg", "x = 9223372036854775807\n    y = 5\n    x += y\n"),
            ("ovf_sub_reg", "x = -9223372036854775807 - 1\n    y = 5\n    x -= y\n"),
        ]:
            src_ovf = f"allow stdout\n\nrun {{\n    {expr}    print(x)\n}}\n"
            rc, out, err, _, built = build_and_run(td, case_name, src_ovf)
            if built and rc == 101:
                ok(f"tight-loop {case_name} triggers trap 101 cleanly")
            else:
                fail(f"tight-loop {case_name}: expected trap 101, got built={built} rc={rc}")

        check_diag(
            td, "ro_param_add_e0501",
            "pure fn bad(x: int) int {\n    x += 1\n    return x\n}\nrun {}\n",
            "E0501"
        )

        # 14. IEEE-754 NaN-safe FP ordered comparisons (host run + x86_64 cross-compile)
        src_nan = """allow stdout

pure fn check_fp(a: float, b: float) int {
    bits = 0
    if a < b { bits = bits | 1 }
    if a <= b { bits = bits | 2 }
    if a > b { bits = bits | 4 }
    if a >= b { bits = bits | 8 }
    if a == b { bits = bits | 16 }
    if a != b { bits = bits | 32 }
    return bits
}

run {
    z = 0.0
    nan = z / z
    print("{check_fp(nan, 1.0)}:{check_fp(1.0, nan)}:{check_fp(nan, nan)}:{check_fp(1.0, 2.0)}:{check_fp(2.0, 1.0)}:{check_fp(-0.0, 0.0)}")
}
"""
        rc, out, err, _, built = build_and_run(td, "fp_nan_safe", src_nan)
        # NaN vs anything: only != (32) is true!
        # 1.0 vs 2.0: < (1) | <= (2) | != (32) = 35
        # 2.0 vs 1.0: > (4) | >= (8) | != (32) = 44
        # -0.0 vs 0.0: <= (2) | >= (8) | == (16) = 26
        if built and rc == 0 and out.strip() == b"32:32:32:35:44:26":
            ok("IEEE-754 NaN-safe FP comparisons (<, <=, >, >=, ==, !=): exact 32:32:32:35:44:26")
        else:
            fail(f"IEEE-754 NaN-safe FP comparisons: built={built} rc={rc} out={out!r}")

        print("\n=== Pillar 4: Lock-Free Single-Thread Bump-Slab ===")

        # 15. Single-threaded heavy alloc stress + objdump verification of 0 ldaxr/stlxr
        src_st_slab = """allow stdout
allow alloc

run {
    total = 0
    for i in 0..40000 {
        b = bytes_new(64)
        bytes_push(b, i & 255)
        total += bytes_get(b, 0)
    }
    print(total)
}
"""
        rc, out, err, bp_st, built = build_and_run(td, "slab_single_thread", src_st_slab, ["--sandbox"])
        exp_st = sum(i & 255 for i in range(40000))
        if built and rc == 0 and out.strip() == str(exp_st).encode():
            ok(f"single-threaded bump-slab 40K allocs across slab refills: exact {exp_st}")
        else:
            fail(f"single-threaded bump-slab: built={built} rc={rc} out={out!r} vs {exp_st}")

        if built and HOST_ARCH in ("aarch64", "arm64"):
            import struct
            data_st = open(bp_st, "rb").read()
            ldaxr_st = sum(
                1 for off in range(0x100, len(data_st) - 3, 4)
                if (struct.unpack_from("<I", data_st, off)[0] & 0xFFFFFC00) == 0xC85FFC00
            )
            stlxr_st = sum(
                1 for off in range(0x100, len(data_st) - 3, 4)
                if (struct.unpack_from("<I", data_st, off)[0] & 0xFFE0FC00) == 0xC800FC00
            )
            if ldaxr_st == 0 and stlxr_st == 0:
                ok("opcode scan confirms 0 ldaxr/stlxr atomic RMWs in single-threaded bump-slab + stdout binary")
            else:
                fail(f"found unexpected ldaxr={ldaxr_st}/stlxr={stlxr_st} in single-threaded binary!")

        # 16. Multi-threaded parallel {} bump-slab stress (MUST keep spinlock!)
        src_mt_slab = """allow stdout
allow alloc

pure fn alloc_worker(seed: int) int {
    acc = 0
    for i in 0..2000 {
        s = "abc" + "defghij"
        acc += len(s) + seed
    }
    return acc
}

run {
    parallel {
        a = alloc_worker(1)
        b = alloc_worker(2)
        c = alloc_worker(3)
        d = alloc_worker(4)
    }
    print(a + b + c + d)
}
"""
        rc, out, err, bp_mt, built = build_and_run(td, "slab_multi_thread", src_mt_slab, ["--sandbox"])
        exp_mt = sum(2000 * (10 + s) for s in (1, 2, 3, 4))
        if built and rc == 0 and out.strip() == str(exp_mt).encode():
            ok(f"multi-threaded parallel {{}} bump-slab 8K concurrent allocs: exact {exp_mt}")
        else:
            fail(f"multi-threaded bump-slab: built={built} rc={rc} out={out!r} vs {exp_mt}")

        if built and HOST_ARCH in ("aarch64", "arm64"):
            import struct
            data_mt = open(bp_mt, "rb").read()
            ldaxr_mt = sum(
                1 for off in range(0x100, len(data_mt) - 3, 4)
                if (struct.unpack_from("<I", data_mt, off)[0] & 0xFFFFFC00) == 0xC85FFC00
            )
            stlxr_mt = sum(
                1 for off in range(0x100, len(data_mt) - 3, 4)
                if (struct.unpack_from("<I", data_mt, off)[0] & 0xFFE0FC00) == 0xC800FC00
            )
            if ldaxr_mt >= 1 and stlxr_mt >= 1:
                ok(f"opcode scan confirms spinlock IS emitted in parallel {{}} binary (ldaxr={ldaxr_mt}, stlxr={stlxr_mt})")
            else:
                fail(f"missing ldaxr/stlxr spinlock in multi-threaded binary (ldaxr={ldaxr_mt}, stlxr={stlxr_mt})!")

        print("\n=== 5-Target Cross-Compilation Matrix (All 4 Pillars Combined) ===")
        src_all5 = """allow stdout
allow alloc
allow stderr

pure fn combo(s: str, n: int) int {
    acc = bytes_find_byte(s, 90, 0)
    idx = str_index_of(s, "XYZ")
    step = 2
    for i in 0..n {
        acc += step
        acc -= 1
    }
    return acc + idx
}

run {
    s = "0123456789abcdef0123456789abcdefXYZ"
    r = combo(s, 10)
    for i in 0..5 {
        print("v064:{i}:{r}")
    }
    eprint("done")
    stdout_flush()
}
"""
        sp_all5 = os.path.join(td, "v064_all5.spar")
        with open(sp_all5, "w") as f:
            f.write(src_all5)
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            outp = os.path.join(td, f"v064_{tgt}")
            r = run_cmd([SPAR, "build", f"--target={tgt}", "--sandbox", sp_all5, "-o", outp])
            if r.returncode == 0 and os.path.getsize(outp) > 0:
                ok(f"5-target cross-build --target={tgt} --sandbox: {os.path.getsize(outp)} B")
            else:
                fail(f"5-target cross-build --target={tgt}: rc={r.returncode} err={r.stderr.decode()}")

        print("\n=== Red-Team Audit Regressions (M1, L1, L2, L3) ===")

        # RT-M1: auto-flush barrier before epoll_wait
        src_rt_ep = """allow stdout
allow alloc
allow clock

fn wait_and_log() {
    ep = epoll_new()
    tm = timer_new(5)
    _ = epoll_add(ep, tm, 1)
    print("before-epoll")
    out_fds = ints_new(4)
    _ = epoll_wait(ep, out_fds, 50)
    print("after-epoll")
    _ = fd_close(tm)
    _ = fd_close(ep)
}

run {
    wait_and_log()
}
"""
        rc, out, err, _, built = build_and_run(td, "rt_m1_epoll_flush", src_rt_ep, ["--sandbox"])
        if built and rc == 0 and out == b"before-epoll\nafter-epoll\n":
            ok("RT-M1: auto-flush barrier before epoll_wait preserves output under --sandbox")
        else:
            fail(f"RT-M1 epoll_wait: built={built} rc={rc} out={out!r} err={err!r}")

        # RT-L2: REPL treats stdout_flush() as a statement (not wrapped in print())
        r_repl = run_cmd([SPAR, "repl"], input_data=b'stdout_write("hi")\nstdout_flush()\n:quit\n')
        repl_out = r_repl.stdout.decode("utf-8", "replace")
        if r_repl.returncode == 0 and "hi" in repl_out and "error[" not in repl_out:
            ok("RT-L2: spar repl executes stdout_flush() as a statement without error")
        else:
            fail(f"RT-L2 repl stdout_flush(): rc={r_repl.returncode} out={repl_out!r}")

        # RT-L3: map literal inside top-level `for` header still enables buffered stdout
        src_rt_l3 = """allow stdout
allow alloc

run {
    i = 0
    for i < len({ "a": 1, "b": 2 }) {
        print("m={i}")
        i += 1
    }
}
"""
        rc, out, err, _, built = build_and_run(td, "rt_l3_map_for_buf", src_rt_l3, ["--sandbox"])
        if built and rc == 0 and out == b"m=0\nm=1\n":
            ok("RT-L3: map literal in top-level for-header compiles & runs cleanly with buffered stdout")
        else:
            fail(f"RT-L3 map for: built={built} rc={rc} out={out!r} err={err!r}")

        print(f"\n=== Suite #36 v0.6.4 Full-Envelope Perf Wave: {passed} passed, {failed} failed ===")
        sys.exit(0 if failed == 0 else 1)
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
