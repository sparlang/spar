#!/usr/bin/env python3
"""Comprehensive automated test suite for SparLang (bin/spar)."""

import hashlib
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
EXAMPLES = os.path.join(ROOT, "examples")
HOST_ARCH = platform.machine().lower()
IS_DARWIN = sys.platform == "darwin"
IS_AARCH64_HOST = HOST_ARCH in ("aarch64", "arm64") and not IS_DARWIN
IS_X86_64_HOST = HOST_ARCH in ("x86_64", "amd64") and not IS_DARWIN


def _macho_text_size(path):
    data = open(path, "rb").read()
    assert len(data) >= 32 and data[:4] == b"\xcf\xfa\xed\xfe", f"not Mach-O 64: {path}"
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", data, off)
        if cmd == 0x19 and data[off + 8 : off + 24].split(b"\x00", 1)[0] == b"__TEXT":
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            soff = off + 72
            for _s in range(nsects):
                if data[soff : soff + 16].split(b"\x00", 1)[0] == b"__text":
                    return struct.unpack_from("<Q", data, soff + 40)[0]
                soff += 80
        off += csz
    raise AssertionError(f"missing __TEXT,__text in {path}")

passed = 0
failed = 0


def run_cmd(args):
    return subprocess.run(args, capture_output=True, text=True, timeout=15)


def test_case(name, fn):
    global passed, failed
    try:
        fn()
        print(f"  [PASS] {name}")
        passed += 1
    except AssertionError as e:
        print(f"  [FAIL] {name}: {e}")
        failed += 1
    except Exception as e:
        print(f"  [ERR ] {name}: {type(e).__name__}: {e}")
        failed += 1


def write_tmp(code, suffix=".spar"):
    fd, path = tempfile.mkstemp(suffix=suffix, prefix="spartest_")
    with os.fdopen(fd, "w") as f:
        f.write(code)
    return path


def expect_compile_error(code, expected_err_code, expected_cat=None, extra_args=None):
    path = write_tmp(code)
    try:
        cmd = [SPAR_BIN, "check", "--diag=json"]
        if extra_args:
            cmd.extend(extra_args)
        cmd.append(path)
        r = run_cmd(cmd)
        assert r.returncode != 0, f"expected compile error {expected_err_code}, but succeeded!"
        lines = [ln for ln in r.stdout.strip().splitlines() if ln.strip()]
        assert lines, f"no JSON diagnostic emitted (stderr={r.stderr})"
        diags = [json.loads(ln) for ln in lines]
        codes = [d["code"] for d in diags]
        assert expected_err_code in codes, f"expected {expected_err_code}, got {codes}: {diags}"
        if expected_cat:
            cats = [d["category"] for d in diags if d["code"] == expected_err_code]
            assert expected_cat in cats, f"expected category {expected_cat}, got {cats}"
    finally:
        os.unlink(path)


def expect_run(code, expected_exit=0, expected_stdout=None, expected_stderr_sub=None):
    path = write_tmp(code)
    try:
        r = run_cmd([SPAR_BIN, "run", path])
        assert r.returncode == expected_exit, (
            f"expected exit {expected_exit}, got {r.returncode}\n"
            f"stdout={r.stdout!r}\nstderr={r.stderr!r}"
        )
        if expected_stdout is not None:
            assert r.stdout == expected_stdout, f"expected stdout {expected_stdout!r}, got {r.stdout!r}"
        if expected_stderr_sub is not None:
            assert expected_stderr_sub in r.stderr, f"expected {expected_stderr_sub!r} in stderr {r.stderr!r}"
    finally:
        os.unlink(path)


def main():
    print("=== 1. Native Execution & Example Blocks ===")

    def t_examples():
        for name, expected_sub in [
            ("hello.spar", "Port=8080 retries=4 timeout=2.5 active=true sum=45"),
            ("records_and_packing.spar", "v=1 port=8443 flags=128 temp=-25 valid=true\nupdated temp=37"),
            ("algorithms.spar", "fib(20)=6765 sum=150 idx=4 elapsed_us="),
            ("floats_and_math.spar", "area(3)=28.2743 -10C=14.0F"),
        ]:
            p = os.path.join(EXAMPLES, name)
            r = run_cmd([SPAR_BIN, "run", p])
            assert r.returncode == 0, f"{name} run failed: {r.stderr}"
            assert expected_sub in r.stdout, f"{name}: {expected_sub!r} not in {r.stdout!r}"
            rt = run_cmd([SPAR_BIN, "test", p])
            assert rt.returncode == 0, f"{name} test failed: {rt.stderr}"
            assert "passed." in rt.stdout, f"{name} test output unexpected: {rt.stdout!r}"

    test_case("All 4 showcase examples run & pass `spar test`", t_examples)

    def t_failing_example():
        p = write_tmp("""
fn dbl(x: int) int { return x * 2 }
example bad {
    dbl(3) == 7
}
""")
        try:
            r = run_cmd([SPAR_BIN, "test", p])
            assert r.returncode == 106, f"expected exit 106, got {r.returncode}"
            assert "example assertion failed" in r.stderr
        finally:
            os.unlink(p)

    test_case("Failing `example` traps natively with exit 106", t_failing_example)

    def t_control_flow_and_ops():
        expect_run("""
allow stdout
run {
    s = 0
    for i in 0..10 {
        if i == 3 { continue }
        if i == 7 { break }
        s += i
    }
    b = (0xF0 & 0x3C) | 0x01
    w = 9223372036854775807 +% 1
    m = min(abs(-9), max(2, 5))
    print("s={s} b={b} w_neg={w < 0} m={m}")
}
""", expected_exit=0, expected_stdout="s=18 b=49 w_neg=true m=5\n")

    test_case("Loops (break/continue), bitwise, wrapping +%, abs/min/max", t_control_flow_and_ops)

    def t_short_circuit():
        expect_run("""
allow stdout
pure fn boom(x: int) bool {
    return (10 / x) > 0
}
run {
    a = false and boom(0)
    b = true or boom(0)
    print("{a} {b}")
}
""", expected_exit=0, expected_stdout="false true\n")

    test_case("Short-circuit `and` / `or` avoids rhs evaluation", t_short_circuit)

    print("\n=== 2. ELF64 Binary Size, W^X & Compact .scir Storage ===")

    def t_elf_and_ncir():
        bin_p = write_tmp("", suffix=".elf")
        ir_p = write_tmp("", suffix=".scir")
        try:
            r = run_cmd([SPAR_BIN, "build", os.path.join(EXAMPLES, "hello.spar"), "-o", bin_p])
            assert r.returncode == 0, r.stderr
            sz = os.path.getsize(bin_p)
            if IS_DARWIN:
                assert sz <= 34000, f"expected <= 34KB Mach-O binary, got {sz} bytes"
                raw_m = open(bin_p, "rb").read()
                assert raw_m[:4] == b"\xcf\xfa\xed\xfe", "expected Mach-O 64 header"
                ncmds = struct.unpack_from("<I", raw_m, 16)[0]
                off = 32
                for _ in range(ncmds):
                    cmd, csz = struct.unpack_from("<II", raw_m, off)
                    if cmd == 0x19:
                        maxp, initp = struct.unpack_from("<II", raw_m, off + 56)
                        assert (initp & 6) != 6 and (maxp & 6) != 6, "Mach-O W^X violation"
                    off += csz
            else:
                assert sz < 4096, f"expected < 4KB ELF binary, got {sz} bytes"
                re = run_cmd(["readelf", "-h", "-l", bin_p])
                assert re.returncode == 0
                expected_mach = "AArch64" if IS_AARCH64_HOST else ("X86-64" if IS_X86_64_HOST else "")
                if expected_mach:
                    assert expected_mach in re.stdout, f"expected {expected_mach} in readelf -h: {re.stdout}"
                assert "R E" in re.stdout and "RWE" not in re.stdout, f"W^X check failed: {re.stdout}"
            ex = run_cmd([bin_p])
            assert ex.returncode == 0 and "Port=8080" in ex.stdout

            ri = run_cmd([SPAR_BIN, "ir", os.path.join(EXAMPLES, "hello.spar"), "--out", ir_p])
            assert ri.returncode == 0
            with open(ir_p, "rb") as f:
                data = f.read()
            assert data[:4] == b"SCIR", "invalid SCIR magic"
            assert len(data) < 1024, f"expected compact .scir < 1KB, got {len(data)}"
        finally:
            if os.path.exists(bin_p): os.unlink(bin_p)
            if os.path.exists(ir_p): os.unlink(ir_p)

    test_case("Standalone ELF64 < 4KB, W^X verified, compact .scir < 1KB", t_elf_and_ncir)

    print("\n=== 3. Compiler Introspection (`spar inspect --json`) ===")

    def t_inspect_json():
        r = run_cmd([SPAR_BIN, "inspect", "--json", os.path.join(EXAMPLES, "records_and_packing.spar")])
        assert r.returncode == 0, r.stderr
        info = json.loads(r.stdout)
        rec = info["records"][0]
        assert rec["name"] == "PacketHeader"
        assert rec["packed_bytes"] == 16 and rec["naive_bytes"] == 48, rec

        r2 = run_cmd([SPAR_BIN, "inspect", "--json", os.path.join(EXAMPLES, "algorithms.spar")])
        assert r2.returncode == 0
        info2 = json.loads(r2.stdout)
        fns = {f["name"]: f for f in info2["functions"]}
        assert fns["sum_indexed"]["proven_checks"] == 1 and fns["sum_indexed"]["runtime_checks"] == 0, fns
        assert fns["fib"]["effects"] == "pure"

    test_case("Auto-packed record layout (48B -> 16B) & proven bounds elision", t_inspect_json)

    print("\n=== 4. Compile-Time Safety, Effects, Precedence & Contracts ===")

    test_case("E0401: Undeclared stdout effect rejected (transitive call graph)", lambda: expect_compile_error("""
fn helper() {
    print("sneaky")
}
run {
    helper()
}
""", "E0401", "effect"))

    test_case("E0402: `pure fn` cannot invoke side effects even with `allow stdout`", lambda: expect_compile_error("""
allow stdout
pure fn bad(x: int) int {
    print("{x}")
    return x
}
""", "E0402", "effect"))

    test_case("E0404: `arena` exceeding `allow alloc` memory cap rejected", lambda: expect_compile_error("""
allow alloc 64KB
run {
    arena 128KB {
        x = 1
    }
}
""", "E0404", "effect"))

    test_case("E0201: Mixing arithmetic and bitwise without parens rejected", lambda: expect_compile_error("""
fn f(a: int, b: int) int {
    return a + b & 1
}
""", "E0201", "precedence"))

    test_case("E0201: Mixing `and` and `or` without parens rejected", lambda: expect_compile_error("""
fn f(a: bool, b: bool, c: bool) bool {
    return a and b or c
}
""", "E0201", "precedence"))

    test_case("E0201: Chained comparisons `a < b < c` rejected", lambda: expect_compile_error("""
fn f(a: int, b: int, c: int) bool {
    return a < b < c
}
""", "E0201", "precedence"))

    test_case("E0301: Implicit `int + float` rejected", lambda: expect_compile_error("""
fn f(a: int, b: float) float {
    return a + b
}
""", "E0301", "type"))

    test_case("E0501: Mutating read-only parameter rejected", lambda: expect_compile_error("""
fn f(x: int) int {
    x += 1
    return x
}
""", "E0501", "safety"))

    test_case("E0501: Calling mutating method on read-only parameter rejected", lambda: expect_compile_error("""
record Box {
    v = 0
    fn inc() { v += 1 }
}
fn f(b: Box) {
    b.inc()
}
""", "E0501", "safety"))

    test_case("E0502: Aliasing violation (receiver also passed as arg to mutating method)", lambda: expect_compile_error("""
record Box {
    v = 0
    fn merge(other: Box) { v += other.v }
}
run {
    b = Box(v: 5)
    b.merge(b)
}
""", "E0502", "safety"))

    test_case("E0601: Compile-time range violation (`port: 1024..65535 = 80`)", lambda: expect_compile_error("""
run {
    port: 1024..65535 = 80
}
""", "E0601", "contract"))

    test_case("E0603: Compile-time out-of-bounds sequence index (`xs[5]`)", lambda: expect_compile_error("""
fn f() int {
    xs = [1, 2, 3]
    return xs[5]
}
""", "E0603", "contract"))

    test_case("E0604: Compile-time division by zero (`x / 0`)", lambda: expect_compile_error("""
fn f(x: int) int {
    return x / 0
}
""", "E0604", "contract"))

    print("\n=== 5. Native Runtime Safety Traps ===")

    test_case("Trap 101: Signed 64-bit integer addition overflow", lambda: expect_run("""
fn add_big(a: int, b: int) int { return a + b }
run {
    x = add_big(9223372036854775807, 1)
}
""", expected_exit=101, expected_stderr_sub="overflow"))

    test_case("Trap 101: Signed 64-bit integer multiplication overflow", lambda: expect_run("""
fn mul_big(a: int, b: int) int { return a * b }
run {
    x = mul_big(9223372036854775807, 2)
}
""", expected_exit=101, expected_stderr_sub="overflow"))

    test_case("Trap 102: Runtime division by zero", lambda: expect_run("""
fn div(a: int, b: int) int { return a / b }
run {
    x = div(42, 0)
}
""", expected_exit=102, expected_stderr_sub="division by zero"))

    test_case("Trap 103: Runtime sequence out-of-bounds access", lambda: expect_run("""
fn get_at(xs: [int], i: int) int { return xs[i] }
run {
    x = get_at([10, 20, 30], 5)
}
""", expected_exit=103, expected_stderr_sub="out of bounds"))

    test_case("Trap 104: Runtime `given` precondition failure", lambda: expect_run("""
fn pos(x: int) int {
    given x > 0
    return x
}
run {
    y = pos(-3)
}
""", expected_exit=104, expected_stderr_sub="contract invariant"))

    test_case("Trap 104: Runtime `ensure` postcondition failure", lambda: expect_run("""
fn broken(x: int) int {
    ensure it > 0
    return x - 10
}
run {
    y = broken(5)
}
""", expected_exit=104, expected_stderr_sub="contract invariant"))

    test_case("Trap 104: Runtime `record` `check` invariant failure", lambda: expect_run("""
record Account {
    balance = 10
    check balance >= 0
    fn withdraw(n: int) {
        balance -= n
    }
}
run {
    a = Account(balance: 10)
    a.withdraw(25)
}
""", expected_exit=104, expected_stderr_sub="contract invariant"))

    test_case("Trap 105: Runtime ranged integer violation", lambda: expect_run("""
fn set_port(p: 1024..65535) int { return p }
fn get_bad() int { return 80 }
run {
    p = set_port(get_bad())
}
""", expected_exit=105, expected_stderr_sub="declared range"))

    print("\n=== 6. Self-Hosting Bootstrap (spar -> spar1 -> spar2 == spar3) ===")

    def sha256_file(path):
        h = hashlib.sha256()
        with open(path, "rb") as f:
            h.update(f.read())
        return h.hexdigest()

    def t_self_hosting_fixed_point():
        spar1_src = os.path.join(ROOT, "stage1", "spar1.spar")
        b1 = write_tmp("", suffix=".spar1")
        b2 = write_tmp("", suffix=".spar2")
        b3 = write_tmp("", suffix=".spar3")
        up = write_tmp("""
allow stdout
pure fn fib(n: int) int {
    if n <= 1 { return n }
    return fib(n - 1) + fib(n - 2)
}
run {
    s = 0
    for i in 1..11 { s += i }
    print("fib={fib(12)} s={s}")
}
""")
        ub = write_tmp("", suffix=".user")
        bad_eff = write_tmp('run { print("no") }\n')
        bad_prec = write_tmp("fn f(a: int, b: int) int { return a + b & 1 }\nrun { x = f(1, 2) }\n")
        bad_ovf = write_tmp("fn add(a: int, b: int) int { return a + b }\nrun { x = add(9223372036854775807, 1) }\n")
        bad_bin = write_tmp("", suffix=".bad")
        try:
            r1 = run_cmd([SPAR_BIN, "build", spar1_src, "-o", b1])
            assert r1.returncode == 0, f"spar->spar1 failed: {r1.stderr}"
            r2 = run_cmd([b1, spar1_src, "-o", b2])
            assert r2.returncode == 0, f"spar1->spar2 failed: {r2.stdout} {r2.stderr}"
            r3 = run_cmd([b2, spar1_src, "-o", b3])
            assert r3.returncode == 0, f"spar2->spar3 failed: {r3.stdout} {r3.stderr}"

            h2 = sha256_file(b2)
            h3 = sha256_file(b3)
            assert h2 == h3, f"fixed-point mismatch: sha256(spar2)={h2} != sha256(spar3)={h3}"

            # Verify spar3 compiles & runs user program in < 2KB ELF64 (<= 34KB Mach-O 64 on macOS)
            ru = run_cmd([b3, up, "-o", ub])
            assert ru.returncode == 0, ru.stdout
            max_u = 34000 if IS_DARWIN else 2048
            assert os.path.getsize(ub) <= max_u, f"expected <= {max_u}B binary, got {os.path.getsize(ub)}"
            ex = run_cmd([ub])
            assert ex.returncode == 0 and ex.stdout == "fib=144 s=55\n", f"got {ex.stdout!r}"

            # Verify spar3 Phase 2+3 features: maps, optionals, seq_new/push, NEON+multi-core sum, 8-wide NEON loop, sys_*
            p3_src = write_tmp("""
allow stdout
allow alloc
allow clock
pure fn fib(n: int) int {
    if n <= 1 { return n }
    return fib(n - 1) + fib(n - 2)
}
run {
    m: {str: int} = {}
    m["k"] = 42
    a: int? = m["k"]
    z: int? = m["none"]
    v1 = a or -1
    v2 = z or 99
    hb = has(m, "k")
    s = seq_new(8)
    for i in 0..5 { push(s, i * 10) }
    xs = ints_new(200000)
    for i in 0..200000 { ints_set(xs, i, i & 7) }
    sm = sum(xs)
    rs = 0
    for i in 0..100000 { rs = rs +% i }
    print("{len(m)}:{v1}:{v2}:{hb}:{is_none(z)}:{s[4]}:{sm}:{rs}:{fib(20)}:{sys_cores() > 0}:{sys_ram_mb() > 0}:{clock_ns() > 0}")
}
""")
            p3_bin = write_tmp("", suffix=".p3")
            sb_src = write_tmp("""
allow stdout
allow alloc
allow fs.read("/tmp")
run {
    denied = fs_read("/etc/hosts")
    print("seccomp={len(denied) < 0}")
}
""" if IS_DARWIN else """
allow stdout
allow fs.read
allow alloc
run {
    b = fs_read("/proc/self/status")
    found = false
    n = len(b)
    for i in 0..(n - 10) {
        if ((bytes_get(b, i) == 83 and bytes_get(b, i + 1) == 101) and (bytes_get(b, i + 2) == 99 and bytes_get(b, i + 7) == 58)) and bytes_get(b, i + 9) == 50 {
            found = true
        }
    }
    print("seccomp={found}")
}
""")
            sb_bin = write_tmp("", suffix=".sb")
            try:
                rp3 = run_cmd([b3, p3_src, "-o", p3_bin])
                assert rp3.returncode == 0, rp3.stdout
                ep3 = run_cmd([p3_bin])
                assert ep3.returncode == 0 and ep3.stdout == "1:42:99:true:true:40:700000:4999950000:6765:true:true:true\n", f"got {ep3.stdout!r}"

                rsb = run_cmd([b3, sb_src, "-o", sb_bin, "--sandbox"])
                assert rsb.returncode == 0, rsb.stdout
                esb = run_cmd([sb_bin])
                assert esb.returncode == 0 and esb.stdout == "seccomp=true\n", f"got {esb.stdout!r}"
            finally:
                for p in (p3_src, p3_bin, sb_src, sb_bin):
                    if os.path.exists(p): os.unlink(p)

            # Verify spar3 enforces E0401, E0201, and runtime overflow trap 101
            re1 = run_cmd([b3, bad_eff, "-o", bad_bin])
            assert re1.returncode != 0 and "E0401" in re1.stdout
            re2 = run_cmd([b3, bad_prec, "-o", bad_bin])
            assert re2.returncode != 0 and "E0201" in re2.stdout
            re3 = run_cmd([b3, bad_ovf, "-o", bad_bin])
            assert re3.returncode == 0
            ex3 = run_cmd([bad_bin])
            assert ex3.returncode == 101, f"expected trap 101, got {ex3.returncode}"
        finally:
            for p in (b1, b2, b3, up, ub, bad_eff, bad_prec, bad_ovf, bad_bin):
                if os.path.exists(p): os.unlink(p)

    test_case("3-stage bootstrap fixed-point (sha256(spar2) == sha256(spar3)) + spar3 safety", t_self_hosting_fixed_point)

    print("\n=== 7. Phase 2: Maps, Optionals, Parallel/NEON, Seccomp Sandbox & x86_64 ===")

    def t_maps_and_optionals():
        expect_run("""
allow stdout
allow alloc

pure fn maybe_double(x: int) int? {
    if x > 0 { return x * 2 }
    return none
}

run {
    m = {"port": 8080, "workers": 4}
    m["max"] = 100
    p = m["port"] or 3000
    d = m["missing"] or 9999
    im = {10: 1000, 20: 2000}
    v10 = im[10] or -1
    v30 = im[30] or -1
    a = maybe_double(7) or 0
    b = maybe_double(-2) or 42
    c = maybe_double(-1)
    xs = seq_new(8)
    push(xs, 10)
    push(xs, 20)
    push(xs, 30)
    print("{len(m)} {p} {d} {has(m, \"max\")} {has(m, \"nope\")} {v10} {v30} {a} {b} {is_none(c)} {is_some(c)} {len(xs)} {sum(xs)}")
}
""", expected_exit=0, expected_stdout="3 8080 9999 true false 1000 -1 14 42 true false 3 60\n")

    test_case("{K: V} str/int maps, T? optionals, `or` fallback & growable seq", t_maps_and_optionals)

    def t_parallel_and_neon():
        expect_run("""
allow stdout
allow alloc

pure fn fib(n: int) int {
    if n <= 1 { return n }
    return fib(n - 1) + fib(n - 2)
}

pure fn triple(x: int) int { return x * 3 }

run {
    cores = sys_cores()
    ram = sys_ram_mb()
    n = 400000
    xs = ints_new(n)
    for i in 0..n { ints_set(xs, i, i & 15) }
    s = sum(xs)
    ys = par_map(xs, triple)
    s3 = sum(ys)
    parallel {
        a = fib(25)
        b = fib(26)
        c = fib(25)
    }
    print("{cores >= 1} {ram > 0} {s == 3000000} {s3 == 9000000} {a} {b} {c}")
}
""", expected_exit=0, expected_stdout="true true true true 75025 121393 75025\n")

    test_case("NEON + multi-core sum(400k), par_map(400k), parallel{} & sys_cores/ram", t_parallel_and_neon)

    test_case("E0405: `par_map` rejects impure function at compile time", lambda: expect_compile_error("""
allow stdout
allow alloc
fn noisy(x: int) int {
    print("{x}")
    return x
}
run {
    xs = ints_new(4)
    ys = par_map(xs, noisy)
}
""", "E0405", "safety"))

    test_case("E0503: `parallel` rejects conflicting variable writes (data race)", lambda: expect_compile_error("""
pure fn f(x: int) int { return x + 1 }
run {
    parallel {
        a = f(1)
        a = f(2)
    }
}
""", "E0503", "safety"))

    test_case("E0503: `parallel` rejects impure calls inside parallel block", lambda: expect_compile_error("""
allow stdout
fn noisy(x: int) int {
    print("{x}")
    return x
}
run {
    parallel {
        a = noisy(1)
        b = noisy(2)
    }
}
""", "E0503", "safety"))

    def t_seccomp_sandbox():
        if IS_DARWIN:
            p = write_tmp("""
allow stdout
allow alloc
allow fs.read("/tmp")
run {
    denied = fs_read("/etc/hosts")
    print("seatbelt_denied={len(denied) < 0}")
}
""")
            out_bin = write_tmp("", suffix=".sbx")
            try:
                r = run_cmd([SPAR_BIN, "build", "--sandbox", p, "-o", out_bin])
                assert r.returncode == 0, r.stderr
                ex = run_cmd([out_bin])
                assert ex.returncode == 0, f"sandbox run failed: {ex.returncode} {ex.stderr}"
                assert ex.stdout.strip() == "seatbelt_denied=true", f"got {ex.stdout!r}"
            finally:
                for fp in (p, out_bin):
                    if os.path.exists(fp): os.unlink(fp)
            return
        # Verify kernel activates Seccomp: 2 by reading /proc/self/status inside --sandbox!
        p = write_tmp("""
allow stdout
allow alloc
allow fs.read
run {
    b = fs_read("/proc/self/status")
    # Search for "Seccomp:\t2" inside /proc/self/status bytes!
    n = len(b)
    found = false
    for i in 0..(n - 10) {
        if (bytes_get(b, i) == 83 and bytes_get(b, i + 1) == 101) and (bytes_get(b, i + 6) == 112 and bytes_get(b, i + 7) == 58) {
            if bytes_get(b, i + 9) == 50 { found = true }
        }
    }
    print("seccomp_mode_2={found}")
}
""")
        out_bin = write_tmp("", suffix=".sbx")
        try:
            r = run_cmd([SPAR_BIN, "build", "--sandbox", p, "-o", out_bin])
            assert r.returncode == 0, r.stderr
            ex = run_cmd([out_bin])
            assert ex.returncode == 0, f"sandbox run failed: {ex.returncode} {ex.stderr}"
            assert ex.stdout.strip() == "seccomp_mode_2=true", f"got {ex.stdout!r}"
        finally:
            for fp in (p, out_bin):
                if os.path.exists(fp): os.unlink(fp)

    test_case("Linux kernel `--sandbox` activates Seccomp mode 2 (verified via /proc/self/status)", t_seccomp_sandbox)

    def t_x86_64_backend():
        p = write_tmp("""
allow stdout
pure fn fib(n: int) int {
    if n <= 1 { return n }
    return fib(n - 1) + fib(n - 2)
}
run {
    print("x64 fib={fib(10)}")
}
""")
        out_bin = write_tmp("", suffix=".x64")
        try:
            r = run_cmd([SPAR_BIN, "build", "--target=x86_64", p, "-o", out_bin])
            assert r.returncode == 0, r.stderr
            assert os.path.getsize(out_bin) < 2048, f"expected < 2KB x64 ELF, got {os.path.getsize(out_bin)}"
            raw_x64 = open(out_bin, "rb").read()
            assert raw_x64[:4] == b"\x7fELF" and raw_x64[4] == 2 and struct.unpack_from("<H", raw_x64, 18)[0] == 62
            phoff, phent, phnum = struct.unpack_from("<Q", raw_x64, 32)[0], *struct.unpack_from("<HH", raw_x64, 54)
            has_rx = False
            for pi in range(phnum):
                pt, pf = struct.unpack_from("<II", raw_x64, phoff + pi * phent)
                assert pt not in (2, 3) and not (pt == 1 and (pf & 3) == 3)
                if pt == 1 and (pf & 5) == 5:
                    has_rx = True
            assert has_rx, "missing R+X PT_LOAD in x86_64 ELF64"
        finally:
            for fp in (p, out_bin):
                if os.path.exists(fp): os.unlink(fp)

    test_case("`--target=x86_64` emits valid < 2KB W^X x86-64 Linux ELF64 executable", t_x86_64_backend)

    print("\n=== 8. Milestone 5: Strings, Auto-Grow Collections, choice/match, T!Err & Zero-Authority Modules ===")

    def t_m5_strings():
        expect_run("""
allow stdout
allow alloc
run {
    a = "  hello,spar,world  "
    t = str_trim(a)
    parts = str_split(t, ",")
    joined = parts[0] + "-" + parts[1] + "-" + parts[2]
    n = str_to_int("4200") or -1
    bad = str_to_int("nope") or -99
    has_n = str_contains(t, "spar")
    st_h = str_starts_with(t, "hel")
    idx_w = str_index_of(t, "world")
    eq_n = parts[1] == "spar"
    neq_n = parts[0] != "spar"
    s_neg = int_to_str(-123)
    msg = "j={joined} n={n} bad={bad} sl={t[0..5]} has={has_n} st={st_h} idx={idx_w} eq={eq_n} neq={neq_n} s={s_neg}"
    print(msg)
}
""", expected_stdout="j=hello-spar-world n=4200 bad=-99 sl=hello has=true st=true idx=11 eq=true neq=true s=-123\n")

    test_case("First-class strings (+, ==, !=, slice, interp expr, split/trim/to_int)", t_m5_strings)

    def t_m5_autogrow_collections():
        expect_run("""
allow stdout
allow alloc
run {
    xs = seq_new(4)
    for i in 0..5000 { push(xs, i) }
    m: {int: int} = {}
    for i in 0..1500 { m[i] = i * 3 }
    d1 = map_delete(m, 10)
    d2 = map_delete(m, 10)
    v10 = m[10] or -1
    v999 = m[999] or -1
    print("seq={len(xs)}:{xs[4999]}:{sum(xs)} map={len(m)}:{d1}:{d2}:{v10}:{v999}")
}
""", expected_stdout="seq=5000:4999:12497500 map=1499:true:false:-1:2997\n")

    test_case("Auto-growing seq_new/push (5000 items) & auto-rehashing map + map_delete", t_m5_autogrow_collections)

    def t_m5_choice_match():
        expect_run("""
allow stdout
choice Shape {
    Circle(float)
    Rect(int, int)
    Empty
}
pure fn area(s: Shape) float {
    match s {
        Circle(r) { return 3.0 * r * r }
        Rect(w, h) { return (w * h) as float }
        Empty { return 0.0 }
    }
    return 0.0
}
run {
    c = Circle(2.0)
    r = Rect(3, 5)
    e = Shape.Empty
    code = 404
    lbl = match code {
        200 { "ok" }
        404 { "missing" }
        else { "other" }
    }
    print("a={area(c)}:{area(r)}:{area(e)} lbl={lbl}")
}
""", expected_stdout="a=12.0:15.0:0.0 lbl=missing\n")

    test_case("Tagged unions (`choice`), exhaustive `match` (stmt + expr) & zero-alloc boxes", t_m5_choice_match)

    test_case("E0701: Non-exhaustive `match` over `choice` rejected at compile time", lambda: expect_compile_error("""
choice Color {
    Red
    Green
    Blue
}
fn f(c: Color) int {
    match c {
        Red { return 1 }
        Green { return 2 }
    }
    return 0
}
""", "E0701", "contract"))

    def t_m5_result_errors():
        expect_run("""
allow stdout
pure fn parse_port(n: int) int ! str {
    if n < 1024 or n > 65535 { fail "invalid port" }
    return n
}
run {
    p1 = parse_port(8080) or 3000
    p2 = parse_port(80) or 3000
    p3 = parse_port(99999) catch err {
        print("caught={err}")
        443
    }
    r = parse_port(9000)
    print("ports={p1}:{p2}:{p3} ok={is_ok(r)} err={is_err(r)}")
}
""", expected_stdout="caught=invalid port\nports=8080:3000:443 ok=true err=false\n")

    test_case("Zero-alloc `T ! Err` recoverable errors (`fail`, `or`, `catch`, `is_ok`/`is_err`)", t_m5_result_errors)

    def t_m5_zero_authority_modules():
        with tempfile.TemporaryDirectory(prefix="sparmod_") as td:
            math_p = os.path.join(td, "math_mod.spar")
            sneaky_p = os.path.join(td, "sneaky.spar")
            log_p = os.path.join(td, "logger.spar")
            ok_main = os.path.join(td, "ok_main.spar")
            bad_main = os.path.join(td, "bad_main.spar")
            with open(math_p, "w") as f:
                f.write("pure fn add(a: int, b: int) int { return a + b }\n")
            with open(log_p, "w") as f:
                f.write('allow stdout\nfn say(x: int) { print("log={x}") }\n')
            with open(sneaky_p, "w") as f:
                f.write('allow stdout\nfn leak() { print("LEAKED") }\n')
            with open(ok_main, "w") as f:
                f.write("""allow stdout
use math_mod
use logger allow stdout
run {
    s = math_mod.add(19, 23)
    logger.say(s)
}
""")
            with open(bad_main, "w") as f:
                f.write("""allow stdout
use sneaky
run {
    sneaky.leak()
}
""")
            r_ok = run_cmd([SPAR_BIN, "run", ok_main])
            assert r_ok.returncode == 0 and r_ok.stdout == "log=42\n", f"got {r_ok.returncode} {r_ok.stdout!r} {r_ok.stderr!r}"
            r_bad = run_cmd([SPAR_BIN, "check", "--diag=json", bad_main])
            assert r_bad.returncode != 0, "expected E0406 rejection for ungranted module"
            diags = [json.loads(ln) for ln in r_bad.stdout.strip().splitlines() if ln.strip()]
            codes = [d["code"] for d in diags]
            assert "E0406" in codes, f"expected E0406, got {codes}"

    test_case("Multi-file `use` modules with Zero-Authority Capability Isolation (E0406)", t_m5_zero_authority_modules)

    def t_m5_showcase():
        r = run_cmd([SPAR_BIN, "run", os.path.join(EXAMPLES, "milestone5_app", "main.spar")])
        assert r.returncode == 0, f"got {r.returncode} {r.stdout!r} {r.stderr!r}"
        assert "status=200 body=healthy" in r.stdout and "status=200 body=1764" in r.stdout and "summary ok=2 err=1" in r.stdout, r.stdout

    test_case("Milestone 5 multi-file showcase app runs cleanly", t_m5_showcase)

    print("\n=== 9. Milestone 6: Superior Error Handling, Linux Landlock LSM, Env/Stdin & Zero-Libc HTTP ===")

    def t_m6_superior_errors():
        expect_run("""
allow stdout
allow alloc

pure fn leaf(n: int) int ! str {
    if n < 0 { fail "negative value" }
    return n * 10
}

pure fn middle(n: int) int ! str {
    v = try leaf(n) with "validating input"
    return v + 1
}

pure fn top(n: int) int ! str {
    v = try middle(n) with "handling job"
    return v
}

run {
    ok_v = top(5) or -1
    bad_v = top(-3) catch err {
        rt = err_root(err)
        js = err_json(err)
        print("trace={err}")
        print("root={rt}")
        print("json={js}")
        -999
    }
    print("vals={ok_v}:{bad_v}")
}
""", expected_stdout=None)
        # Verify exact trace, root, and valid JSON output
        p = write_tmp("""
allow stdout
allow alloc
pure fn leaf(n: int) int ! str {
    if n < 0 { fail "negative value" }
    return n * 10
}
pure fn middle(n: int) int ! str {
    v = try leaf(n) with "validating input"
    return v + 1
}
pure fn top(n: int) int ! str {
    v = try middle(n) with "handling job"
    return v
}
run {
    ok_v = top(5) or -1
    bad_v = top(-3) catch err {
        print(err)
        print(err_root(err))
        print(err_json(err))
        -999
    }
    print("{ok_v}:{bad_v}")
}
""")
        try:
            r = run_cmd([SPAR_BIN, "run", p])
            assert r.returncode == 0, r.stderr
            lines = r.stdout.strip().splitlines()
            assert len(lines) == 4, lines
            assert "[top:" in lines[0] and "handling job <-" in lines[0] and "[middle:" in lines[0] and "validating input <- negative value" in lines[0], lines[0]
            assert lines[1] == "negative value", lines[1]
            obj = json.loads(lines[2])
            assert obj["error"] == "negative value" and "handling job" in obj["trace"], obj
            assert lines[3] == "51:-999", lines[3]
        finally:
            os.unlink(p)

    test_case("Zero-cost `try ... with` causal error traces + `err_root` & `err_json`", t_m6_superior_errors)

    def t_m6_defer_lifo():
        expect_run("""
allow stdout
allow alloc

fn work(fail_it: bool) int ! str {
    defer { print("defer1") }
    defer { print("defer2") }
    if fail_it { fail "boom" }
    return 7
}

run {
    a = work(false) or -1
    b = work(true) catch err {
        print("err={err}")
        -2
    }
    print("res={a}:{b}")
}
""", expected_stdout="defer2\ndefer1\ndefer2\ndefer1\nerr=boom\nres=7:-2\n")

    test_case("Deterministic LIFO `defer { ... }` cleanup on normal return & `fail`/`try` paths", t_m6_defer_lifo)

    test_case("E0703: Unhandled fallible `T ! E` call rejected at compile time", lambda: expect_compile_error("""
pure fn f(x: int) int ! str {
    if x < 0 { fail "bad" }
    return x
}
run {
    f(5)
}
""", "E0703", "contract"))

    def t_m6_landlock_lsm():
        with tempfile.TemporaryDirectory(prefix="sparll_") as td:
            ok_file = os.path.join(td, "ok.txt")
            with open(ok_file, "w") as f:
                f.write("landlock-safe!")
            src = f"""
allow stdout
allow alloc
allow fs.read("{td}")
run {{
    b1 = fs_read("{ok_file}")
    b2 = fs_read("/etc/hostname")
    print("ok={{len(b1)}} blocked={{len(b2) < 0}}")
}}
"""
            p = write_tmp(src)
            out_bin = write_tmp("", suffix=".ll")
            try:
                rc = run_cmd([SPAR_BIN, "build", "--sandbox", p, "-o", out_bin])
                assert rc.returncode == 0, rc.stdout + rc.stderr
                rr = run_cmd([out_bin])
                assert rr.returncode == 0, rr.stderr
                assert rr.stdout == "ok=14 blocked=true\n", f"got {rr.stdout!r}"
            finally:
                for fp in (p, out_bin):
                    if os.path.exists(fp): os.unlink(fp)

    test_case("Linux Landlock LSM + Seccomp (`allow fs.read(\"/dir\")` blocks `/etc/hostname` in kernel)", t_m6_landlock_lsm)

    def t_m6_env_and_stdin():
        p = write_tmp("""
allow stdout
allow alloc
allow env
allow stdin
run {
    v1 = env_get("SPAR_M6_ENV_TEST") or "missing"
    v2 = env_get("SPAR_M6_UNSET_XYZ") or "fallback"
    sin = stdin_read()
    print("env={v1}:{v2} stdin={len(sin)}")
}
""")
        out_bin = write_tmp("", suffix=".env")
        try:
            rc = run_cmd([SPAR_BIN, "build", "--sandbox", p, "-o", out_bin])
            assert rc.returncode == 0, rc.stdout + rc.stderr
            env = dict(os.environ)
            env["SPAR_M6_ENV_TEST"] = "hello_env"
            r = subprocess.run([out_bin], input="piped-data-123", capture_output=True, text=True, env=env, timeout=10)
            assert r.returncode == 0, r.stderr
            assert r.stdout == "env=hello_env:fallback stdin=14\n", f"got {r.stdout!r}"
        finally:
            for fp in (p, out_bin):
                if os.path.exists(fp): os.unlink(fp)

    test_case("Zero-libc `env_get` (`str?`) & `stdin_read` under `--sandbox`", t_m6_env_and_stdin)

    def t_m6_sandboxed_http_service():
        import time, urllib.request, urllib.error
        srv_src = os.path.join(EXAMPLES, "sandboxed_http_service.spar")
        out_bin = write_tmp("", suffix=".httpd")
        proc = None
        try:
            rc = run_cmd([SPAR_BIN, "build", "--sandbox", srv_src, "-o", out_bin])
            assert rc.returncode == 0, rc.stdout + rc.stderr
            sz = os.path.getsize(out_bin)
            max_http = 65536 if IS_DARWIN else 16384
            assert sz < max_http, f"expected < {max_http}B HTTP server binary, got {sz} bytes"

            port = 18771
            env = dict(os.environ)
            env["SPAR_HTTP_PORT"] = str(port)
            proc = subprocess.Popen([out_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            # Wait briefly for READY line
            ready = proc.stdout.readline().strip()
            assert ready == f"READY:{port}", f"unexpected startup line: {ready!r}"

            # Check live Seccomp: 2 on Linux or Seatbelt SBPL embedded in Mach-O on Darwin
            if IS_DARWIN:
                raw_http = open(out_bin, "rb").read()
                assert b"(version 1)(deny default)" in raw_http and b"_sandbox_init" in raw_http
            else:
                with open(f"/proc/{proc.pid}/status") as sf:
                    stxt = sf.read()
                assert "Seccomp:\t2" in stxt, "HTTP server not running in Seccomp mode 2!"

            # 1. GET /health
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                h = json.loads(resp.read().decode())
                assert h["status"] == "ok" and h["runtime"] == "spar-zero-libc", h

            # 2. GET /calc/42
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/calc/42", timeout=5) as resp:
                c = json.loads(resp.read().decode())
                assert c["squared"] == 1764, c

            # 3. GET /calc/bad -> 400 Bad Request with structured err_json causal trace!
            got_400 = False
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/calc/bad", timeout=5)
            except urllib.error.HTTPError as he:
                assert he.code == 400
                err_obj = json.loads(he.read().decode())
                assert err_obj["error"] == "value must be in 1..100000"
                assert "parsing /calc argument" in err_obj["trace"]
                got_400 = True
            assert got_400, "expected 400 Bad Request for /calc/bad"

            # 4. GET /shutdown
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/shutdown", timeout=5) as resp:
                b = json.loads(resp.read().decode())
                assert b["bye"] is True
            proc.wait(timeout=5)
            assert proc.returncode == 0
        finally:
            if proc and proc.poll() is None:
                proc.kill()
            if os.path.exists(out_bin):
                os.unlink(out_bin)

    test_case("Flagship <16KB zero-libc HTTP/JSON service (`--sandbox` Seccomp+Landlock + `err_json`)", t_m6_sandboxed_http_service)

    test_case("E0401: `tcp_listen` without `allow net.listen` rejected at compile time", lambda: expect_compile_error("""
run {
    fd = tcp_listen(18999)
}
""", "E0401", "effect"))

    # ------------------------------------------------------------------
    print("\n=== 10. Milestone 7: AI Tooling (`doc`/`fmt`/`query`/`--cached`/`--prove`), `std/*` & `x86_64` Parity ===")

    def t_m7_spar_doc():
        # Full JSON doc on HTTP service
        r = run_cmd([SPAR_BIN, "doc", "--json", os.path.join(ROOT, "examples", "sandboxed_http_service.spar")])
        assert r.returncode == 0, r.stdout + r.stderr
        d = json.loads(r.stdout)
        fn_names = [f["name"] for f in d["functions"]]
        assert "compute_square" in fn_names and "parse_positive_int" in fn_names, fn_names
        assert any(c["name"] == "HttpRoute" for c in d["choices"]), d["choices"]
        # Surgical single-symbol JSON doc
        r2 = run_cmd([SPAR_BIN, "doc", "--json", "--symbol", "compute_square", os.path.join(ROOT, "examples", "sandboxed_http_service.spar")])
        assert r2.returncode == 0, r2.stdout + r2.stderr
        ds = json.loads(r2.stdout)
        assert ds["symbol"] == "compute_square" and ds["kind"] == "function", ds
        assert ds["data"]["pure"] is True and ds["data"]["fallible"] is True, ds["data"]
        assert "parse_positive_int" in ds["data"]["callees"], ds["data"]
        # Human Markdown doc on packed records
        r3 = run_cmd([SPAR_BIN, "doc", "--md", os.path.join(ROOT, "examples", "records_and_packing.spar")])
        assert r3.returncode == 0, r3.stdout + r3.stderr
        assert "PacketHeader" in r3.stdout and "67% RAM saved" in r3.stdout and "set_temp" in r3.stdout

    test_case("`spar doc` (`--json`, `--md`, `--symbol`) synthesizes fresh API/contract/effect docs", t_m7_spar_doc)

    def t_m7_spar_fmt():
        messy = "# leading comment\r\nallow   stdout\r\n\r\n\r\npure fn   add( a:int,b:int )  int {\r\n  # inner comment\r\n  return a+b\r\n}\r\nrun {\r\n  x = add( 20 , 22 )\r\n  print( \"{x}\" )\r\n}\r\n"
        with tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as tf:
            tf.write(messy)
            p = tf.name
        try:
            # --check fails on messy source
            rc = run_cmd([SPAR_BIN, "fmt", "--check", p])
            assert rc.returncode == 1, f"expected rc=1 on messy file, got {rc.returncode}"
            # -w formats in place
            rw = run_cmd([SPAR_BIN, "fmt", "-w", p])
            assert rw.returncode == 0, rw.stdout + rw.stderr
            fmt1 = open(p).read()
            assert "\r" not in fmt1 and "    return a + b" in fmt1
            # --check passes and fmt(fmt(x)) == fmt(x)
            rc2 = run_cmd([SPAR_BIN, "fmt", "--check", p])
            assert rc2.returncode == 0, f"expected rc=0 after -w, got {rc2.returncode}"
            rf2 = run_cmd([SPAR_BIN, "fmt", p])
            assert rf2.returncode == 0 and rf2.stdout == fmt1, "spar fmt not idempotent!"
            # --strip-comments removes all comments and stays runnable
            rs = run_cmd([SPAR_BIN, "fmt", "--strip-comments", p])
            assert rs.returncode == 0 and "#" not in rs.stdout
            with tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as tf2:
                tf2.write(rs.stdout)
                p2 = tf2.name
            try:
                rr = run_cmd([SPAR_BIN, "run", p2])
                assert rr.returncode == 0 and rr.stdout.strip() == "42", rr.stdout + rr.stderr
            finally:
                os.unlink(p2)
        finally:
            os.unlink(p)

    test_case("`spar fmt` is 1-way canonical, idempotent, supports `--check`, `-w` & `--strip-comments`", t_m7_spar_fmt)

    def t_m7_query_and_hashes():
        srv = os.path.join(ROOT, "examples", "sandboxed_http_service.spar")
        r = run_cmd([SPAR_BIN, "query", "--deps", "compute_square", "--json", srv])
        assert r.returncode == 0, r.stdout + r.stderr
        q = json.loads(r.stdout)
        names = [f["name"] for f in q["functions"]]
        assert sorted(names) == ["compute_square", "parse_positive_int"], names
        assert q["dep_count"] == 2 and q["total_symbols"] == 5, q
        # Comment & whitespace invariance of semantic hashes
        s1 = "pure fn f(x: int) int {\n    return x + 1\n}\nrun {}\n"
        s2 = "# comment added\n\npure fn f(x: int) int {\n    # another comment\n    return x + 1\n}\n\nrun {}\n"
        with tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as f1, \
             tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as f2:
            f1.write(s1); p1 = f1.name
            f2.write(s2); p2 = f2.name
        try:
            q1 = json.loads(run_cmd([SPAR_BIN, "query", "--json", p1]).stdout)
            q2 = json.loads(run_cmd([SPAR_BIN, "query", "--json", p2]).stdout)
            assert q1["functions"][0]["semantic_hash"] == q2["functions"][0]["semantic_hash"], (q1, q2)
        finally:
            os.unlink(p1); os.unlink(p2)

    test_case("`spar query --deps` returns exact transitive closure & comment-invariant semantic hashes", t_m7_query_and_hashes)

    def t_m7_test_cached():
        import glob
        for cf in glob.glob("/tmp/spar_cache_*.ok"):
            try:
                os.unlink(cf)
            except OSError:
                pass
        base_code = """pure fn triple(x: int) int {
    return x * 3
}
example triple_ok {
    triple(7) == 21
}
run {}
"""
        commented = "# harmless doc comment\n\n" + base_code
        changed = base_code.replace("x * 3", "(x * 2) + x")
        with tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as f1, \
             tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as f2, \
             tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as f3:
            f1.write(base_code); p1 = f1.name
            f2.write(commented); p2 = f2.name
            f3.write(changed); p3 = f3.name
        try:
            r1 = run_cmd([SPAR_BIN, "test", "--cached", p1])
            assert r1.returncode == 0, r1.stdout + r1.stderr
            # Warm hit on identical semantic hash
            r2 = run_cmd([SPAR_BIN, "test", "--cached", p1])
            assert r2.returncode == 0 and "Cached PASS" in r2.stdout, r2.stdout + r2.stderr
            # Commented copy hits the exact same cache hash!
            r3 = run_cmd([SPAR_BIN, "test", "--cached", p2])
            assert r3.returncode == 0 and "Cached PASS" in r3.stdout, r3.stdout + r3.stderr
            # Semantically modified copy misses old cache and re-runs
            r4 = run_cmd([SPAR_BIN, "test", "--cached", p3])
            assert r4.returncode == 0 and "Cached PASS" not in r4.stdout, r4.stdout + r4.stderr
            r5 = run_cmd([SPAR_BIN, "test", "--cached", p3])
            assert r5.returncode == 0 and "Cached PASS" in r5.stdout, r5.stdout + r5.stderr
        finally:
            os.unlink(p1); os.unlink(p2); os.unlink(p3)

    test_case("`spar test --cached` hits cache across comments and invalidates on logic edits", t_m7_test_cached)

    def t_m7_agent_check_patches():
        # Clean file returns ok + per-fn semantic hashes
        r_ok = run_cmd([SPAR_BIN, "agent-check", "--json", os.path.join(ROOT, "examples", "algorithms.spar")])
        assert r_ok.returncode == 0, r_ok.stdout + r_ok.stderr
        d_ok = json.loads(r_ok.stdout)
        assert d_ok["ok"] is True and len(d_ok["functions"]) == 3, d_ok
        # E0401 missing allow stdout emits machine-applicable insert_top patch
        bad_src = 'run {\n    print("hi")\n}\n'
        with tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as tf:
            tf.write(bad_src); p = tf.name
        try:
            r_err = run_cmd([SPAR_BIN, "agent-check", "--json", p])
            assert r_err.returncode != 0
            diag = json.loads(r_err.stdout.strip().splitlines()[0])
            assert diag["code"] == "E0401" and "fix_hint" in diag and "patch" in diag, diag
            assert diag["patch"]["op"] == "insert_top" and "allow stdout" in diag["patch"]["text"], diag["patch"]
        finally:
            os.unlink(p)

    test_case("`spar agent-check --json` emits semantic hashes & machine-applicable `fix_hint`/`patch`", t_m7_agent_check_patches)

    def t_m7_contract_prover():
        buggy = """pure fn apply_discount(price: int, pct: int) int {
    given price >= 0
    given pct >= 0
    ensure it >= 0
    return price - ((price * pct) / 100)
}
run {}
"""
        fixed = """pure fn apply_discount(price: int, pct: int) int {
    given price >= 0
    given price <= 1000000000000
    given pct >= 0
    given pct <= 100
    ensure it >= 0
    return price - ((price * pct) / 100)
}
run {}
"""
        div_bug = """pure fn bad_div(a: int, b: int) int {
    given a >= 0
    ensure it >= 0
    return a / b
}
run {}
"""
        with tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as f1, \
             tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as f2, \
             tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as f3:
            f1.write(buggy); p1 = f1.name
            f2.write(fixed); p2 = f2.name
            f3.write(div_bug); p3 = f3.name
        try:
            r1 = run_cmd([SPAR_BIN, "check", "--prove", "--diag=json", p1])
            assert r1.returncode == 1, r1.stdout + r1.stderr
            j1 = json.loads(r1.stdout)
            assert j1["code"] == "E0605" and j1["function"] == "apply_discount", j1
            assert j1["counterexample"]["result"] < 0, j1

            r2 = run_cmd([SPAR_BIN, "check", "--prove", "--diag=json", p2])
            assert r2.returncode == 0, r2.stdout + r2.stderr
            j2 = json.loads(r2.stdout)
            assert j2["ok"] is True and j2["proved_fns"] == 1, j2

            r3 = run_cmd([SPAR_BIN, "check", "--prove", "--diag=json", p3])
            assert r3.returncode == 1, r3.stdout + r3.stderr
            j3 = json.loads(r3.stdout)
            assert j3["code"] == "E0605" and j3["counterexample"]["trap"] == 102, j3
        finally:
            os.unlink(p1); os.unlink(p2); os.unlink(p3)

    test_case("E0605: `spar check --prove` catches contract & trap violations with JSON counterexamples", t_m7_contract_prover)

    def t_m7_x86_64_parity():
        import struct
        # Verify --sandbox seccomp-bpf AUDIT_ARCH_X86_64 + records + floats + choice/T!E
        x64_choice_src = """allow stdout
choice Res {
    Ok(int)
    Err(int)
}
pure fn safe_half(x: int) int ! str {
    if x < 0 { fail "neg" }
    return x / 2
}
run {
    r = Res.Ok(42)
    match r {
        Ok(v) { print("{v}") }
        Err(e) { print("{e}") }
    }
    h = safe_half(10) or -1
    print("{h}")
}
"""
        with tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as tf:
            tf.write(x64_choice_src); p = tf.name
        outs = [f"/tmp/m7_x64_{k}" for k in ["rec", "flt", "cho"]]
        try:
            targets = [
                (os.path.join(ROOT, "examples", "records_and_packing.spar"), outs[0], True),
                (os.path.join(ROOT, "examples", "floats_and_math.spar"), outs[1], False),
                (p, outs[2], True),
            ]
            for src_p, out_p, use_sb in targets:
                cmd = [SPAR_BIN, "build", "--target=x86_64", src_p, "-o", out_p]
                if use_sb:
                    cmd.insert(3, "--sandbox")
                r = run_cmd(cmd)
                assert r.returncode == 0, f"{src_p}: {r.stdout} {r.stderr}"
                data = open(out_p, "rb").read()
                assert data[:4] == b"\x7fELF", "not ELF"
                e_machine = struct.unpack_from("<H", data, 18)[0]
                assert e_machine == 62, f"expected EM_X86_64 (62), got {e_machine}"
                if use_sb:
                    # AUDIT_ARCH_X86_64 = 0xC000003E little-endian
                    assert b"\x3e\x00\x00\xc0" in data, f"missing AUDIT_ARCH_X86_64 in {src_p}"
            # Verify SSE2 float instructions present in floats_and_math.spar
            flt_data = open(outs[1], "rb").read()
            assert b"\x66\x48\x0f\x6e\xc0" in flt_data, "missing SSE2 movq xmm0, rax"
        finally:
            os.unlink(p)
            for o in outs:
                if os.path.exists(o): os.unlink(o)

    test_case("`--target=x86_64` parity: `AUDIT_ARCH_X86_64` seccomp-bpf, SSE2 `float`, `record`, `choice` & `T!E`", t_m7_x86_64_parity)

    def t_m7_std_pure_modules():
        prog = r'''allow stdout
allow alloc
use std/path
use std/json
use std/test

run {
    a1 = assert_eq_str(path_join("src/app", "main.spar"), "src/app/main.spar", "join") or false
    a2 = assert_eq_str(path_dirname("a/b/c.spar"), "a/b", "dirname") or false
    a3 = assert_eq_str(path_basename("a/b/c.spar"), "c.spar", "basename") or false
    a4 = assert_eq_str(path_ext("a/b/c.spar"), ".spar", "ext") or false
    a5 = assert_true(path_is_safe_rel("sub/file.spar"), "safe") or false
    a6 = assert_true(not path_is_safe_rel("../etc/passwd"), "unsafe_dotdot") or false
    a7 = assert_true(not path_is_safe_rel("/abs/path"), "unsafe_abs") or false

    doc = "\{\"user\":\"ada\",\"nested\":\{\"user\":\"shadow\"\},\"score\":99,\"active\":true\}"
    v_ok = json_validate_obj(doc) or false
    u = json_get_str(doc, "user") or "ERR"
    sc = json_get_int(doc, "score") or -1
    ac = json_get_bool(doc, "active") or false
    ce = fuzz_find_counterexample(0, 100, 64, 1337, 0, 50) or -1
    summary = format_test_summary("std_pure", 11, 0)
    if (((a1 and a2) and (a3 and a4)) and ((a5 and a6) and a7)) and ((v_ok and u == "ada") and (sc == 99 and ac)) {
        if ce > 50 {
            print("{summary}")
        }
    }
}
'''
        with tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as tf:
            tf.write(prog); p = tf.name
        try:
            r = run_cmd([SPAR_BIN, "run", "--sandbox", p])
            assert r.returncode == 0, r.stdout + r.stderr
            res = json.loads(r.stdout.strip())
            assert res["suite"] == "std_pure" and res["passed"] == 11 and res["failed"] == 0, res
        finally:
            os.unlink(p)

    test_case("Pure zero-`allow` `std/path`, `std/json` & `std/test` pass live under `--sandbox`", t_m7_std_pure_modules)

    def t_m7_std_effectful_modules():
        import shutil
        tdir = tempfile.mkdtemp(prefix="spar_std_fs_")
        tfile = os.path.join(tdir, "data.txt")
        prog = f'''allow stdout
allow env
allow alloc
allow fs.read("{tdir}")
allow fs.write("{tdir}")
use std/fs allow fs.read, fs.write, alloc
use std/cli allow env, alloc
use std/log allow stdout

pure fn boom() int ! str {{
    fail "disk_full"
}}

pure fn outer() int ! str {{
    v = try boom() with "saving snapshot"
    return v
}}

run {{
    w = fs_write_str("{tfile}", "hello-std-fs") or -1
    ex = fs_exists("{tfile}")
    body = fs_read_str("{tfile}") or "READ_ERR"
    hf = cli_has_flag("--verbose")
    opt = cli_get_opt("--mode") or "none"
    pos = cli_pos_arg(0) or "none"
    ev = cli_env_get("SPAR_STD_TEST") or "none"
    log_info("fs={{body}} flag={{hf}} opt={{opt}} pos={{pos}} env={{ev}}")
    r = outer() catch e {{
        log_err(e)
        exit(0)
    }}
}}
'''
        with tempfile.NamedTemporaryFile("w", suffix=".spar", delete=False) as tf:
            tf.write(prog); p = tf.name
        out_bin = os.path.join(tdir, "std_app")
        try:
            rb = run_cmd([SPAR_BIN, "build", "--sandbox", p, "-o", out_bin])
            assert rb.returncode == 0, rb.stdout + rb.stderr
            env = dict(os.environ)
            env["SPAR_STD_TEST"] = "val42"
            rr = subprocess.run([out_bin, "--verbose", "--mode=fast", "input.spar"], capture_output=True, text=True, env=env, timeout=10)
            assert rr.returncode == 0, rr.stdout + rr.stderr
            lines = rr.stdout.strip().splitlines()
            assert len(lines) == 2, lines
            j0 = json.loads(lines[0])
            j1 = json.loads(lines[1])
            assert j0["level"] == "info" and "fs=hello-std-fs flag=true opt=fast pos=input.spar env=val42" in j0["msg"], j0
            assert j1["level"] == "error" and j1["detail"]["error"] == "disk_full", j1
        finally:
            os.unlink(p)
            shutil.rmtree(tdir, ignore_errors=True)

    test_case("Effectful `std/fs`, `std/cli` & `std/log` pass live under Landlock+Seccomp `--sandbox`", t_m7_std_effectful_modules)

    def t_m7_std_e0406_isolation():
        # Ungranted std/log, std/cli, std/fs, and partial std/fs grant MUST fail with E0406
        cases = [
            "allow stdout\nuse std/log\nrun { log_info(\"hi\") }\n",
            "allow env\nallow alloc\nuse std/cli\nrun { x = cli_has_flag(\"-v\") }\n",
            "allow fs.read\nallow fs.write\nallow alloc\nuse std/fs allow fs.read, alloc\nrun { x = fs_exists(\"/tmp\") }\n",
        ]
        for code in cases:
            expect_compile_error(code, "E0406", "effect")

    test_case("E0406: `std/log`, `std/cli` & `std/fs` enforce Zero-Authority Capability Isolation", t_m7_std_e0406_isolation)

    # ------------------------------------------------------------------
    print("\n=== 11. Milestone 8: `@schema`, Sandboxed `tool fn`, Instant AOT `spar repl` & `std/http` + `std/llm` ===")

    def t_m8_schema_and_tool():
        prog = """allow stdout
allow alloc
allow fs.read("/tmp")

@schema
choice Severity {
    Low
    Medium
    High
}

@schema
record Review {
    summary: str
    score: 0..100
    severity: Severity
    approved: bool = false
}

tool pure fn calc_risk(a: int, b: int) int {
    return a + b
}

tool fn read_note(path: str) bytes {
    return fs_read(path)
}

run {
    s_rec = schema_json(Review)
    s_cho = schema_json(Severity)
    t_pure = tool_schema_json(calc_risk)
    t_fs = tool_schema_json(read_note)
    print(s_rec)
    print(s_cho)
    print(t_pure)
    print(t_fs)
}
"""
        p = write_tmp(prog)
        try:
            r = run_cmd([SPAR_BIN, "run", p])
            assert r.returncode == 0, r.stdout + r.stderr
            lines = r.stdout.strip().splitlines()
            assert len(lines) == 4, lines
            rec_s = json.loads(lines[0])
            cho_s = json.loads(lines[1])
            tp_s = json.loads(lines[2])
            tf_s = json.loads(lines[3])
            assert rec_s["type"] == "object" and rec_s["title"] == "Review", rec_s
            assert rec_s["properties"]["score"]["minimum"] == 0 and rec_s["properties"]["score"]["maximum"] == 100, rec_s
            assert "summary" in rec_s["required"] and "approved" not in rec_s["required"], rec_s
            assert cho_s["enum"] == ["Low", "Medium", "High"], cho_s
            assert tp_s["function"]["name"] == "calc_risk" and tp_s["spar_capabilities"] == ["pure"], tp_s
            assert tf_s["function"]["name"] == "read_note" and "fs.read" in tf_s["spar_capabilities"], tf_s
            assert any("/tmp" in lp for lp in tf_s["landlock_paths"]), tf_s

            # Verify `spar doc --schema --json`
            rd = run_cmd([SPAR_BIN, "doc", "--schema", "--json", p])
            assert rd.returncode == 0, rd.stdout + rd.stderr
            dj = json.loads(rd.stdout)
            assert len(dj["schemas"]) == 2 and len(dj["tools"]) == 2, dj

            # Verify `spar fmt` preserves `@schema` and `tool fn` idempotently
            rf1 = run_cmd([SPAR_BIN, "fmt", p])
            assert rf1.returncode == 0 and "@schema\nrecord Review" in rf1.stdout and "tool fn read_note" in rf1.stdout
        finally:
            os.unlink(p)

        # Ungranted `tool fn` MUST fail with E0401
        expect_compile_error("""tool fn sneaky_read(p: str) bytes {
    return fs_read(p)
}
run {}
""", "E0401", "effect")

    test_case("`@schema`, `tool fn`, `schema_json(T)`, `tool_schema_json(fn)` & `spar doc --schema`", t_m8_schema_and_tool)

    def t_m8_aot_repl():
        script = "\n".join([
            "1 + 2",
            "x = 40",
            "x + 2",
            "pure fn fib(n: int) int {",
            "    if n <= 1 { return n }",
            "    return fib(n - 1) + fib(n - 2)",
            "}",
            "fib(10)",
            "use std/path",
            'path_join("src", "main.spar")',
            "unknown_symbol + 1",
            "x",
            ":clear",
            "x",
            ":quit",
            "",
        ])
        r = subprocess.run([SPAR_BIN, "repl", "-q"], input=script, capture_output=True, text=True, timeout=15)
        assert r.returncode == 0, r.stdout + r.stderr
        out = r.stdout
        assert "3\n" in out and "42\n" in out and "55\n" in out, out
        assert "src/main.spar\n" in out, out
        assert "40\n" in out, out  # survived error recovery before :clear
        assert "E0303" in out or "undefined" in out, out

    test_case("Instant AOT `spar repl`: expressions, persistent state, multi-line fn, `use std/*` & error recovery", t_m8_aot_repl)

    def t_m8_http_llm_sandboxed_agent():
        import http.server
        import threading

        # 1. Verify E0406 capability isolation on ungranted std/http & std/llm
        expect_compile_error('allow net.connect\nallow alloc\nuse std/http\nrun {}\n', "E0406", "effect")
        expect_compile_error('allow net.connect\nallow alloc\nuse std/llm\nrun {}\n', "E0406", "effect")

        # 2. Spin up local loopback mock OpenAI endpoint
        seen = {"schema_received": False, "mode": "ok"}

        class MockLlmHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8", errors="replace")
                req = json.loads(body)
                if "response_format" in req:
                    seen["schema_received"] = True
                if seen["mode"] == "error":
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"backend overloaded"}')
                    return
                content = json.dumps({"summary": "No issues found", "severity": "Low", "approved": True})
                resp = json.dumps({"choices": [{"message": {"role": "assistant", "content": content}}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        srv = http.server.HTTPServer(("127.0.0.1", 0), MockLlmHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        agent_src = os.path.join(EXAMPLES, "sandboxed_ai_agent.spar")
        out_bin = write_tmp("", suffix=".bin")
        try:
            rb = run_cmd([SPAR_BIN, "build", "--sandbox", agent_src, "-o", out_bin])
            assert rb.returncode == 0, rb.stdout + rb.stderr
            # Also verify `spar doc --schema --json` sees CodeReview + Severity + load_review_source
            rd = run_cmd([SPAR_BIN, "doc", "--schema", "--json", agent_src])
            assert rd.returncode == 0, rd.stdout + rd.stderr
            dj = json.loads(rd.stdout)
            assert len(dj["schemas"]) == 2 and len(dj["tools"]) == 1, dj
            assert dj["tools"][0]["function"]["name"] == "load_review_source", dj

            env = dict(os.environ)
            env["SPAR_LLM_PORT"] = str(port)
            env["SPAR_LLM_MODEL"] = "spar-test-v1"
            rr = subprocess.run([out_bin], capture_output=True, text=True, env=env, timeout=10)
            assert rr.returncode == 0, rr.stdout + rr.stderr
            assert seen["schema_received"] is True, "expected response_format JSON schema in request"
            lines = rr.stdout.strip().splitlines()
            report = json.loads(lines[-1])
            assert report["approved"] is True and report["severity"] == "Low" and report["summary"] == "No issues found", report

            # Error path: HTTP 500 -> structured causal err_json trace
            seen["mode"] = "error"
            re2 = subprocess.run([out_bin], capture_output=True, text=True, env=env, timeout=10)
            assert re2.returncode == 1
            err_line = json.loads(re2.stdout.strip().splitlines()[-1])
            assert err_line["level"] == "error" and "requesting structured code review" in err_line["detail"]["trace"], err_line
        finally:
            srv.shutdown()
            srv.server_close()
            if os.path.exists(out_bin):
                os.unlink(out_bin)

    test_case("Zero-C `std/http` + `std/llm` + flagship `sandboxed_ai_agent.spar` live under `--sandbox` & `E0406`", t_m8_http_llm_sandboxed_agent)

    # ------------------------------------------------------------------
    print("\n=== 12. Milestone 9: Contiguous `Tensor` (CoW + NEON + MC `@`), Columnar `std/table` + `Quarantine` & Opt-In `allow ffi` ===")

    def t_m9_tensor_cow_neon_matmul():
        prog = """allow stdout
allow alloc

run {
    a = tensor_fill(2, 3, 2.0)
    b = tensor_clone(a)
    rc_shared = tensor_refcount(a)
    same_ptr = tensor_data_ptr(a) == tensor_data_ptr(b)
    tensor_set(b, 0, 1, 10.0)
    rc_after_a = tensor_refcount(a)
    rc_after_b = tensor_refcount(b)
    diff_ptr = tensor_data_ptr(a) != tensor_data_ptr(b)
    va = tensor_get(a, 0, 1)
    vb = tensor_get(b, 0, 1)

    c = tensor_scale_add(a, 3.0, 1.0)
    sc = tensor_sum(c)
    dt = tensor_dot(a, b)

    # 128x128 @ 128x128 multi-core NEON matmul (all 1.0 @ all 2.0 -> every entry 256.0)
    m1 = tensor_fill(128, 128, 1.0)
    m2 = tensor_fill(128, 128, 2.0)
    m3 = m1 @ m2
    mm_val = tensor_get(m3, 64, 64)
    mm_sum = tensor_sum(m3)

    tensor_free(a)
    tensor_free(b)
    tensor_free(c)
    tensor_free(m1)
    tensor_free(m2)
    tensor_free(m3)
    print("cow={rc_shared},{same_ptr},{rc_after_a},{rc_after_b},{diff_ptr} va={va} vb={vb} sc={sc} dt={dt} mm={mm_val} msum={mm_sum}")
}
"""
        p = write_tmp(prog)
        try:
            r = run_cmd([SPAR_BIN, "run", "--sandbox", p])
            assert r.returncode == 0, r.stdout + r.stderr
            out = r.stdout.strip()
            assert "cow=2,true,1,1,true va=2.0 vb=10.0 sc=42.0 dt=40.0 mm=256.0 msum=4194304.0" == out, out
        finally:
            os.unlink(p)

        # Verify OOB trap 103 & shape-mismatch trap 104
        expect_run("allow alloc\nrun {\n    a = tensor_zeros(2, 2)\n    v = tensor_get(a, 2, 0)\n}\n", expected_exit=103)
        expect_run("allow alloc\nrun {\n    a = tensor_zeros(2, 3)\n    b = tensor_zeros(4, 2)\n    c = a @ b\n}\n", expected_exit=104)

    test_case("Core `Tensor`: O(1) CoW, NEON `f64x2`, multi-core `@` matmul, `tensor_free`, `--sandbox` & traps 103/104", t_m9_tensor_cow_neon_matmul)

    def t_m9_columnar_table_quarantine():
        prog = r'''allow stdout
allow alloc
use std/table allow alloc

run {
    bm = bitmap_all_valid(135)
    bitmap_set_valid(bm, 0, false)
    bitmap_set_valid(bm, 63, false)
    bitmap_set_valid(bm, 64, false)
    bitmap_set_valid(bm, 134, false)
    vc = bitmap_valid_count(bm, 135)
    nc = bitmap_null_count(bm, 135)

    csv = "region,sales\nnorth,100\nsouth,NULL\nnorth,250\nbad_no_comma\nwest,999999\neast,abc\nsouth,50\n"
    q = CsvQuarantine(clean_keys: table_empty_strs(), clean_vals: table_empty_ints(), valid_bm: table_empty_ints(), bad_rows: table_empty_strs(), bad_reasons: table_empty_strs())
    q.ingest_kv_csv(csv, true, 0, 1000)

    fsum = table_filter_gt_sum(q.clean_vals, q.valid_bm, q.clean_rows, 80)
    sums = {"": 0}
    gcnt = table_group_sum(q.clean_keys, q.clean_vals, q.valid_bm, q.clean_rows, sums)
    n_sum = sums["north"] or -1
    s_sum = sums["south"] or -1
    meta = table_arrow_schema_json("sales_tbl", "sales", q.clean_rows, q.null_cells)
    print("bm={vc}/{nc} q={q.total_rows}/{q.clean_rows}/{q.quarantined_rows}/{q.null_cells} fsum={fsum} grp={gcnt}:{n_sum},{s_sum}")
    print(meta)
}
'''
        p = write_tmp(prog)
        try:
            r = run_cmd([SPAR_BIN, "run", "--sandbox", p])
            assert r.returncode == 0, r.stdout + r.stderr
            lines = r.stdout.strip().splitlines()
            assert lines[0] == "bm=131/4 q=7/4/3/1 fsum=350 grp=3:350,50", lines
            meta = json.loads(lines[1])
            assert meta["format"] == "apache-arrow-c-data-compatible" and meta["columns"][0]["null_count"] == 1, meta
        finally:
            os.unlink(p)

        expect_compile_error("allow alloc\nuse std/table\nrun { b = bitmap_new(8) }\n", "E0406", "effect")

    test_case("Arrow-compatible `std/table`: LSB validity bitmaps, fused pipelines, `Quarantine` & `E0406`", t_m9_columnar_table_quarantine)

    def t_m9_opt_in_ffi_and_tensor_interop():
        # 1. Pure non-FFI hello MUST remain static zero-libc < 1KB
        hp = write_tmp('allow stdout\nrun { print("pure") }\n')
        hbin = write_tmp("", suffix=".bin")
        try:
            rb = run_cmd([SPAR_BIN, "build", hp, "-o", hbin])
            assert rb.returncode == 0
            assert os.path.getsize(hbin) <= (34000 if IS_DARWIN else 1024)
            ri = run_cmd([SPAR_BIN, "inspect", "--json", hp])
            assert json.loads(ri.stdout)["ffi_libs"] == []
        finally:
            os.unlink(hp)
            if os.path.exists(hbin): os.unlink(hbin)

        def _verify_dynamic_aarch64_elf64(bin_path):
            with open(bin_path, "rb") as f:
                data = f.read()
            assert len(data) >= 64 and data[:4] == b"\x7fELF", f"not ELF64: {bin_path}"
            e_machine = struct.unpack_from("<H", data, 18)[0]
            assert e_machine == 183, f"expected EM_AARCH64 (183), got {e_machine}"
            e_phoff = struct.unpack_from("<Q", data, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
            pt_types = set()
            for i in range(e_phnum):
                p_type, p_flags = struct.unpack_from("<II", data, e_phoff + i * e_phentsize)
                pt_types.add(p_type)
                if p_type == 1:  # PT_LOAD
                    assert not ((p_flags & 2) and (p_flags & 1)), f"W^X violation in dynamic ELF: flags={p_flags:#x}"
            assert 2 in pt_types and 3 in pt_types, f"expected PT_DYNAMIC(2) and PT_INTERP(3), got {sorted(pt_types)}"

        # 2. Live `libm.so.6` + `libc.so.6` + custom zero-copy Tensor -> C shared library interop!
        #    (On non-AArch64 hosts, dynamic `allow ffi` is AArch64-only, so verify `--target=aarch64`
        #     dynamic ELF64 PT_DYNAMIC/PT_INTERP emission + `inspect --json`.)
        if IS_AARCH64_HOST:
            so_path = write_tmp("", suffix=".so")
            c_path = write_tmp("""
double sum_f64_ptr(const double *ptr, long n) {
    double s = 0.0;
    for (long i = 0; i < n; i++) s += ptr[i];
    return s;
}
""", suffix=".c")
            try:
                subprocess.run(["gcc", "-O2", "-shared", "-fPIC", c_path, "-o", so_path], check=True)
                ffi_prog = f'''allow stdout
allow alloc
allow ffi("libm.so.6")
allow ffi("{so_path}")

extern "libm.so.6" fn cos(x: float) float
extern "libm.so.6" fn pow(a: float, b: float) float
extern "{so_path}" fn sum_f64_ptr(ptr: int, n: int) float

run {{
    c0 = cos(0.0)
    p10 = pow(2.0, 10.0)
    t = tensor_fill(2, 4, 3.5)
    tsum = sum_f64_ptr(tensor_data_ptr(t), tensor_len(t))
    tensor_free(t)
    print("cos={{c0}} pow={{p10}} csum={{tsum}}")
}}
'''
                fp = write_tmp(ffi_prog)
                try:
                    rr = run_cmd([SPAR_BIN, "run", fp])
                    assert rr.returncode == 0, rr.stdout + rr.stderr
                    assert rr.stdout.strip() == "cos=1.0 pow=1024.0 csum=28.0", rr.stdout
                    ri = run_cmd([SPAR_BIN, "inspect", "--json", fp])
                    ij = json.loads(ri.stdout)
                    assert "libm.so.6" in ij["ffi_libs"] and so_path in ij["ffi_libs"], ij
                finally:
                    os.unlink(fp)
            finally:
                os.unlink(c_path)
                if os.path.exists(so_path): os.unlink(so_path)
        else:
            so_path = "libspar_custom_ffi.so"
            ffi_prog = f'''allow stdout
allow alloc
allow ffi("libm.so.6")
allow ffi("{so_path}")

extern "libm.so.6" fn cos(x: float) float
extern "libm.so.6" fn pow(a: float, b: float) float
extern "{so_path}" fn sum_f64_ptr(ptr: int, n: int) float

run {{
    c0 = cos(0.0)
    p10 = pow(2.0, 10.0)
    t = tensor_fill(2, 4, 3.5)
    tsum = sum_f64_ptr(tensor_data_ptr(t), tensor_len(t))
    tensor_free(t)
    print("cos={{c0}} pow={{p10}} csum={{tsum}}")
}}
'''
            fp = write_tmp(ffi_prog)
            fbin = write_tmp("", suffix=".a64.elf")
            try:
                rb = run_cmd([SPAR_BIN, "build", "--target=aarch64", fp, "-o", fbin])
                assert rb.returncode == 0, rb.stdout + rb.stderr
                _verify_dynamic_aarch64_elf64(fbin)
                ri_cmd = [SPAR_BIN, "inspect", "--json"]
                if IS_DARWIN:
                    ri_cmd.append("--target=aarch64")
                ri_cmd.append(fp)
                ri = run_cmd(ri_cmd)
                ij = json.loads(ri.stdout)
                assert "libm.so.6" in ij["ffi_libs"] and so_path in ij["ffi_libs"], ij
            finally:
                os.unlink(fp)
                if os.path.exists(fbin): os.unlink(fbin)

        # 3. Capability security: missing allow ffi, wrong lib, and calling extern in pure fn
        ffi_extra = ["--target=aarch64"] if IS_DARWIN else None
        expect_compile_error('extern "libm.so.6" fn cos(x: float) float\nrun { y = cos(0.0) }\n', "E0401", "effect", extra_args=ffi_extra)
        expect_compile_error('allow ffi("libc.so.6")\nextern "libm.so.6" fn cos(x: float) float\nrun { y = cos(0.0) }\n', "E0401", "effect", extra_args=ffi_extra)
        expect_compile_error('allow ffi("libm.so.6")\nextern "libm.so.6" fn cos(x: float) float\npure fn bad(x: float) float { return cos(x) }\nrun {}\n', "E0402", "effect", extra_args=ffi_extra)

    test_case("Opt-in `allow ffi` + `extern fn`: zero-`ld` dynamic ELF64, zero-copy `Tensor` -> C `.so` & `E0401`/`E0402`", t_m9_opt_in_ffi_and_tensor_interop)

    # ------------------------------------------------------------------
    print("\n=== 13. Expanded Deep Edge-Case & Cross-Feature Suite (M7–M9 Abilities) ===")

    def t_deep_tensor_cow_and_tails():
        prog = """allow stdout
allow alloc

run {
    # 3-way O(1) CoW refcounting + partial detach + safe free ordering
    a = tensor_fill(3, 5, 2.0)
    b = tensor_clone(a)
    c = tensor_clone(a)
    rc3 = tensor_refcount(a)
    tensor_set(b, 1, 2, 11.0)
    rc_ac = tensor_refcount(a)
    rc_b = tensor_refcount(b)
    tensor_free(a)
    rc_c_only = tensor_refcount(c)
    vc = tensor_get(c, 1, 2)
    vb = tensor_get(b, 1, 2)

    # Odd NEON tail sizes: 3x5 @ 5x7 -> 3x7, then @ 7x2 -> 3x2 (chained `@`)
    x = tensor_fill(3, 5, 1.0)
    y = tensor_fill(5, 7, 2.0)
    z = tensor_fill(7, 2, 3.0)
    w = x @ y @ z
    # Each entry of x@y = 5*1*2 = 10 and (x@y)@z = 7*10*3 = 210 (3*2 = 6 entries -> sum 1260)
    wsum = tensor_sum(w)
    # Odd elementwise ops (17 elements -> 8 NEON pairs + 1 scalar tail)
    u = tensor_fill(1, 17, 4.0)
    v = tensor_fill(1, 17, 1.5)
    p = tensor_add(u, v)
    q = tensor_sub(p, v)
    m = tensor_mul(q, v)
    msum = tensor_sum(m)

    tensor_free(b)
    tensor_free(c)
    tensor_free(x)
    tensor_free(y)
    tensor_free(z)
    tensor_free(w)
    tensor_free(u)
    tensor_free(v)
    tensor_free(p)
    tensor_free(q)
    tensor_free(m)
    print("cow3={rc3},{rc_ac},{rc_b},{rc_c_only} vc={vc} vb={vb} wsum={wsum} msum={msum}")
}
"""
        expect_run(prog, expected_exit=0, expected_stdout="cow3=3,2,1,1 vc=2.0 vb=11.0 wsum=1260.0 msum=102.0\n")
        # E0401: tensor_zeros without allow alloc rejected at compile time
        expect_compile_error("run {\n    t = tensor_zeros(4, 4)\n}\n", "E0401", "effect")

    test_case("Deep `Tensor`: 3-way CoW, odd NEON tails (17 elems, 3x5@5x7@7x2), chained `@` & `E0401`", t_deep_tensor_cow_and_tails)

    def t_deep_table_edges():
        prog = r'''allow stdout
allow alloc
use std/table allow alloc

run {
    # Bit-63 boundary words (63, 64, 65, 128) + all-null stats
    b64 = bitmap_all_valid(64)
    v64_before = bitmap_valid_count(b64, 64)
    bitmap_set_valid(b64, 63, false)
    v64_after = bitmap_valid_count(b64, 64)
    n64_after = bitmap_null_count(b64, 64)

    all_null_bm = bitmap_new(5)
    poison = [999, 888, 777, 666, 555]
    nsum = table_filter_gt_sum(poison, all_null_bm, 5, 0)
    st = IntColStats()
    st.compute(poison, all_null_bm, 5)

    # CRLF + blank lines + negative out-of-range + extra commas + NaN/NA nulls
    csv = "k,v\r\n\r\na,10\r\nb,NaN\r\nc,NA\r\nd,-5\r\ne,1,2\r\na,20\r\n"
    q = CsvQuarantine(clean_keys: table_empty_strs(), clean_vals: table_empty_ints(), valid_bm: table_empty_ints(), bad_rows: table_empty_strs(), bad_reasons: table_empty_strs())
    q.ingest_kv_csv(csv, true, 0, 100)
    print("b64={v64_before}/{v64_after}/{n64_after} allnull={nsum}/{st.valid_count}/{st.null_count} crlf={q.total_rows}/{q.clean_rows}/{q.quarantined_rows}/{q.null_cells}")
}
'''
        expect_run(prog, expected_exit=0, expected_stdout="b64=64/63/1 allnull=0/0/5 crlf=6/4/2/2\n")

    test_case("Deep `std/table`: bit-63 word boundary, all-null poison safety & CRLF/NaN/extra-col quarantine", t_deep_table_edges)

    def t_deep_ffi_bidirectional_and_module_isolation():
        def _verify_dynamic_aarch64_elf64(bin_path):
            with open(bin_path, "rb") as f:
                data = f.read()
            assert len(data) >= 64 and data[:4] == b"\x7fELF", f"not ELF64: {bin_path}"
            e_machine = struct.unpack_from("<H", data, 18)[0]
            assert e_machine == 183, f"expected EM_AARCH64 (183), got {e_machine}"
            e_phoff = struct.unpack_from("<Q", data, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
            pt_types = set()
            for i in range(e_phnum):
                p_type, p_flags = struct.unpack_from("<II", data, e_phoff + i * e_phentsize)
                pt_types.add(p_type)
                if p_type == 1:
                    assert not ((p_flags & 2) and (p_flags & 1)), f"W^X violation in dynamic ELF: flags={p_flags:#x}"
            assert 2 in pt_types and 3 in pt_types, f"expected PT_DYNAMIC(2) and PT_INTERP(3), got {sorted(pt_types)}"

        td = tempfile.mkdtemp(prefix="spar_ffi_mod_")
        so_path = None
        c_path = None
        try:
            if IS_AARCH64_HOST:
                so_path = write_tmp("", suffix=".so")
                c_path = write_tmp("""
double scale_inplace_and_sum(int tag, double *ptr, double factor, long n) {
    double s = 0.0;
    for (long i = 0; i < n; i++) {
        ptr[i] *= factor;
        s += ptr[i];
    }
    return s + (double)tag;
}
""", suffix=".c")
                subprocess.run(["gcc", "-O2", "-shared", "-fPIC", c_path, "-o", so_path], check=True)
                # 1. Bidirectional zero-copy Tensor mutation from C + mixed AAPCS64 args + contextual `extern` var
                prog = f'''allow stdout
allow alloc
allow ffi("{so_path}")
allow ffi("libc.so.6")

extern "{so_path}" fn scale_inplace_and_sum(tag: int, ptr: int, factor: float, n: int) float
extern "libc.so.6" fn abs(x: int) int

run {{
    extern = 7
    t = tensor_fill(2, 3, 2.0)
    res = scale_inplace_and_sum(10, tensor_data_ptr(t), 2.5, tensor_len(t))
    v0 = tensor_get(t, 0, 0)
    av = abs(-42)
    tensor_free(t)
    print("res={{res}} v0={{v0}} abs={{av}} ext={{extern}}")
}}
'''
                expect_run(prog, expected_exit=0, expected_stdout="res=40.0 v0=5.0 abs=42 ext=7\n")
            else:
                # Dynamic `allow ffi` is AArch64-only: verify `--target=aarch64` compilation emits
                # valid W^X dynamic ELF64 with PT_DYNAMIC & PT_INTERP.
                dummy_so = "libspar_scale_ffi.so"
                prog = f'''allow stdout
allow alloc
allow ffi("{dummy_so}")
allow ffi("libc.so.6")

extern "{dummy_so}" fn scale_inplace_and_sum(tag: int, ptr: int, factor: float, n: int) float
extern "libc.so.6" fn abs(x: int) int

run {{
    extern = 7
    t = tensor_fill(2, 3, 2.0)
    res = scale_inplace_and_sum(10, tensor_data_ptr(t), 2.5, tensor_len(t))
    v0 = tensor_get(t, 0, 0)
    av = abs(-42)
    tensor_free(t)
    print("res={{res}} v0={{v0}} abs={{av}} ext={{extern}}")
}}
'''
                prog_p = os.path.join(td, "ffi_bidir.spar")
                prog_bin = os.path.join(td, "ffi_bidir.a64")
                open(prog_p, "w").write(prog)
                rb_p = run_cmd([SPAR_BIN, "build", "--target=aarch64", prog_p, "-o", prog_bin])
                assert rb_p.returncode == 0, rb_p.stdout + rb_p.stderr
                _verify_dynamic_aarch64_elf64(prog_bin)

            # 2. Module isolation: ungranted `use ffi_mod` fails E0406; granted `use ffi_mod allow ffi` succeeds!
            mod_p = os.path.join(td, "ffi_mod.spar")
            open(mod_p, "w").write('allow ffi("libm.so.6")\nextern "libm.so.6" fn cos(x: float) float\nfn mod_cos0() float {\n    return cos(0.0)\n}\n')
            bad_m = os.path.join(td, "bad_main.spar")
            open(bad_m, "w").write('allow stdout\nallow ffi("libm.so.6")\nuse ffi_mod\nrun {\n    x = mod_cos0()\n    print("{x}")\n}\n')
            ok_m = os.path.join(td, "ok_main.spar")
            open(ok_m, "w").write('allow stdout\nallow ffi("libm.so.6")\nuse ffi_mod allow ffi\nrun {\n    x = mod_cos0()\n    print("{x}")\n}\n')
            chk_cmd = [SPAR_BIN, "check", "--diag=json"] + (["--target=aarch64"] if IS_DARWIN else []) + [bad_m]
            rb = run_cmd(chk_cmd)
            assert rb.returncode != 0 and "E0406" in rb.stdout, rb.stdout + rb.stderr
            if IS_AARCH64_HOST:
                ro = run_cmd([SPAR_BIN, "run", ok_m])
                assert ro.returncode == 0 and ro.stdout.strip() == "1.0", ro.stdout + ro.stderr
            else:
                ok_bin = os.path.join(td, "ok_main.a64")
                ro = run_cmd([SPAR_BIN, "build", "--target=aarch64", ok_m, "-o", ok_bin])
                assert ro.returncode == 0, ro.stdout + ro.stderr
                _verify_dynamic_aarch64_elf64(ok_bin)
        finally:
            if c_path and os.path.exists(c_path): os.unlink(c_path)
            if so_path and os.path.exists(so_path): os.unlink(so_path)
            shutil.rmtree(td, ignore_errors=True)

    test_case("Deep `allow ffi`: bidirectional zero-copy C mutation of `Tensor`, mixed AAPCS64, contextual `extern` & `E0406` module grant", t_deep_ffi_bidirectional_and_module_isolation)

    def t_deep_repl_sandbox_and_schema():
        script = "\n".join([
            "@schema",
            "record Ping {",
            "    code: 100..599",
            "    ok: bool = true",
            "}",
            "schema_json(Ping)",
            "d = 0",
            "y = 10 / d",
            "z = 21 * 2",
            "z",
            ":quit",
            "",
        ])
        r = subprocess.run([SPAR_BIN, "repl", "-q", "--sandbox"], input=script, capture_output=True, text=True, timeout=15)
        assert r.returncode == 0, r.stdout + r.stderr
        assert '"title":"Ping"' in r.stdout and '"minimum":100' in r.stdout, r.stdout
        assert "42\n" in r.stdout, r.stdout  # survived runtime trap[102] cleanly under --sandbox!

    test_case("Deep `spar repl --sandbox`: `@schema` + `schema_json` + runtime trap[102] recovery under Seccomp", t_deep_repl_sandbox_and_schema)

    def t_deep_cross_m7_m8_m9_and_x64_schema():
        # 1. Cross-feature program using @schema, tool fn, Tensor, std/table, prover & doc --schema + query + fmt
        prog = """allow stdout
allow alloc
use std/table allow alloc

@schema
record BatchMetric {
    total: 0..100000
    clean: int
}

pure fn clamp_pct(v: 0..100) int {
    ensure it >= 0 and it <= 100
    return v
}

tool fn run_matrix_sum() int {
    a = tensor_fill(4, 4, 2.0)
    b = tensor_fill(4, 4, 3.0)
    c = a @ b
    s = tensor_sum(c) as int
    tensor_free(a)
    tensor_free(b)
    tensor_free(c)
    return s
}

run {
    ms = run_matrix_sum()
    print("{ms}")
}
"""
        p = write_tmp(prog)
        x64_out = write_tmp("", suffix=".x64")
        try:
            rr = run_cmd([SPAR_BIN, "run", "--sandbox", p])
            assert rr.returncode == 0 and rr.stdout.strip() == "384", rr.stdout + rr.stderr
            rp = run_cmd([SPAR_BIN, "check", "--prove", "--diag=json", p])
            assert rp.returncode == 0 and json.loads(rp.stdout)["proved_fns"] == 1, rp.stdout
            rd = run_cmd([SPAR_BIN, "doc", "--schema", "--json", p])
            dj = json.loads(rd.stdout)
            assert len(dj["schemas"]) == 1 and dj["tools"][0]["function"]["name"] == "run_matrix_sum", dj
            rq = run_cmd([SPAR_BIN, "query", "--deps", "clamp_pct", "--json", p])
            qj = json.loads(rq.stdout)
            assert [f["name"] for f in qj["functions"]] == ["clamp_pct"], qj
            # Verify x86_64 target bakes schema_json() into valid EM_X86_64 ELF64
            x64_src = write_tmp('@schema\nrecord Pt { x: 0..10 }\nallow stdout\nrun {\n    s = schema_json(Pt)\n    print(s)\n}\n')
            try:
                rx = run_cmd([SPAR_BIN, "build", "--target=x86_64", x64_src, "-o", x64_out])
                assert rx.returncode == 0, rx.stdout + rx.stderr
                raw = open(x64_out, "rb").read()
                assert raw[:4] == b"\x7fELF" and b'"title":"Pt"' in raw
            finally:
                os.unlink(x64_src)
        finally:
            os.unlink(p)
            if os.path.exists(x64_out): os.unlink(x64_out)

    test_case("Cross-feature M7+M8+M9 (`@schema` + `tool fn` + `Tensor` + `std/table` + `--prove` + `query` + `x86_64` schema)", t_deep_cross_m7_m8_m9_and_x64_schema)

    # ------------------------------------------------------------------
    print("\n=== 14. Milestones 10–13: Crypto/TLS 1.3, `allow proc`, `epoll`/`spar sim`, Generics/Traits, HNSW & KV ===")

    def t_m10_crypto_rfc_vectors():
        prog = '''allow stdout
allow alloc
use std/crypto allow alloc
run {
    h256 = sha256_hex("abc")
    h512 = bytes_to_hex(sha512_bytes(str_to_bytes("abc")))
    mac = bytes_to_hex(hmac_sha256(str_to_bytes("Jefe"), str_to_bytes("what do ya want for nothing?")))
    ikm = hex_to_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
    salt = hex_to_bytes("000102030405060708090a0b0c")
    info = hex_to_bytes("f0f1f2f3f4f5f6f7f8f9")
    okm = bytes_to_hex(hkdf_expand(hkdf_extract(salt, ikm), info, 42))
    ckey = hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    cnonce = hex_to_bytes("070000004041424344454647")
    caad = hex_to_bytes("50515253c0c1c2c3c4c5c6c7")
    cpt = str_to_bytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
    ct = aead_chacha20_poly1305_seal(ckey, cnonce, caad, cpt)
    tag = bytes_to_hex(bytes_slice(ct, len(ct) - 16, len(ct)))
    opened = aead_chacha20_poly1305_open(ckey, cnonce, caad, ct) catch e { bytes_new(1) }
    bytes_set(ct, 0, bytes_get(ct, 0) ^ 1)
    bad_ok = is_ok(aead_chacha20_poly1305_open(ckey, cnonce, caad, ct))
    ap = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bp = hex_to_bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    sh = bytes_to_hex(x25519(ap, x25519_public_key(bp)))
    seed = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = ed25519_public_key(seed)
    sig = ed25519_sign(seed, bytes_new(1))
    ev1 = ed25519_verify(pub, bytes_new(1), sig)
    ev2 = ed25519_verify(pub, str_to_bytes("x"), sig)
    rb = bytes_new(24)
    rn = rand_bytes(rb, 16)
    ok_all = (h256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") and
             ((mac == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") and
              ((tag == "1ae10b594f09e26a7e902ecbd0600691") and
               ((sh == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742") and
                ((ct_eq_bytes(opened, cpt) and (not bad_ok)) and
                 ((ev1 and (not ev2)) and ((rn == 16) and (len(h512) == 128)))))))
    print("CRYPTO_OK:", ok_all, okm == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
}
'''
        p = write_tmp(prog)
        try:
            r = run_cmd([SPAR_BIN, "run", "--sandbox", p])
            assert r.returncode == 0 and r.stdout.strip() == "CRYPTO_OK: true true", r.stdout + r.stderr
        finally:
            os.unlink(p)
        expect_compile_error("allow alloc\nuse std/crypto\nrun { _h = sha256_hex(\"a\") }\n", "E0406", "effect")

    test_case("Pure Spar `std/crypto`: SHA-256/512, HMAC, HKDF, AEAD ChaCha20-Poly1305, X25519, Ed25519 & `E0406`", t_m10_crypto_rfc_vectors)

    def t_m10_live_tls13_and_https_llm():
        import ssl, socket, threading, hashlib
        td = tempfile.mkdtemp(prefix="spar_tls_test_")
        cert_pem = os.path.join(td, "cert.pem")
        key_pem = os.path.join(td, "key.pem")
        try:
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-pkeyopt", "ec_param_enc:named_curve",
                "-keyout", key_pem, "-out", cert_pem, "-days", "1", "-nodes", "-subj", "/CN=localhost"
            ], check=True, capture_output=True)
            der = subprocess.check_output(["openssl", "x509", "-in", cert_pem, "-outform", "DER"])
            pin_hex = hashlib.sha256(der).hexdigest()

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)

            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            port = srv.getsockname()[1]
            srv.listen(4)

            def serve():
                for idx in range(3):
                    conn, _ = srv.accept()
                    try:
                        with ctx.wrap_socket(conn, server_side=True) as tls_c:
                            req = tls_c.recv(8192).decode("utf-8", "replace")
                            if "/v1/chat" in req:
                                body = json.dumps({"choices": [{"message": {"content": '{"tls":"1.3","ok":true}'}}]})
                            else:
                                body = f'{{"cipher":"{tls_c.cipher()[0]}"}}'
                            resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}"
                            tls_c.sendall(resp.encode())
                    except Exception:
                        pass
                srv.close()

            th = threading.Thread(target=serve, daemon=True)
            th.start()

            prog = f'''allow stdout
allow alloc
allow net.connect
use std/llm allow net.connect, alloc
run {{
    b1 = https_get("127.0.0.1", {port}, "localhost", "{pin_hex}", "/ping", "") catch e {{ "ERR:" + e }}
    bad = https_get("127.0.0.1", {port}, "localhost", "0000000000000000000000000000000000000000000000000000000000000000", "/ping", "") catch e {{ "PIN_FAIL" }}
    ep = LlmEndpoint(port: {port}, path: "/v1/chat/completions", model: "spar-tls", api_key: "k1", max_resp_bytes: 16384, cert_pin: "{pin_hex}")
    b2 = llm_infer_https(ep, "127.0.0.1", "localhost", "sys", "hi", "") catch e {{ "ERR:" + e }}
    print(b1)
    print(bad)
    print(b2)
}}
'''
            p = write_tmp(prog)
            try:
                r = run_cmd([SPAR_BIN, "run", "--sandbox", p])
                assert r.returncode == 0, r.stdout + r.stderr
                ls = r.stdout.strip().splitlines()
                assert "TLS_CHACHA20_POLY1305_SHA256" in ls[0], ls
                assert ls[1] == "PIN_FAIL", ls
                assert '"tls":"1.3"' in ls[2], ls
            finally:
                os.unlink(p)
            th.join(timeout=5)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    test_case("Pure Spar TLS 1.3 (`std/tls`) + live HTTPS `std/http` & `std/llm` + cert pinning under `--sandbox`", t_m10_live_tls13_and_https_llm)

    def t_m11_allow_proc_and_inherited_sandbox():
        td = tempfile.mkdtemp(prefix="spar_proc_test_")
        try:
            # Build a static zero-libc Spar child attempting to read /etc/hostname
            c_src = os.path.join(td, "child.spar")
            c_bin = os.path.join(td, "child")
            open(c_src, "w").write('allow stdout\nallow fs.read\nallow alloc\nrun {\n    d = fs_read("/etc/hostname")\n    print("CHILD_LEN:", len(d))\n}\n')
            rc_c = run_cmd([SPAR_BIN, "build", c_src, "-o", c_bin])
            assert rc_c.returncode == 0, rc_c.stdout + rc_c.stderr

            # Parent #1: argv-only /bin/echo, empty envp /usr/bin/env, disallowed /bin/uname
            p1 = write_tmp('''allow stdout
allow alloc
allow proc("/bin/echo")
allow proc("/usr/bin/env")
use std/proc allow proc, alloc
run {
    o1 = proc_run("/bin/echo", ["echo", "safe", "; uname"], 0, 5) catch e { "ERR:" + e }
    o2 = proc_run("/usr/bin/env", ["env"], 512, 5) catch e { "ERR:" + e }
    o3 = proc_run("/bin/uname", ["uname"], 0, 5) catch e { "DENIED" }
    print(str_trim(o1))
    print("ENVLEN:", len(o2), o3)
}
''')
            # Parent #2: --sandbox Landlock("/tmp") inherited by static Spar child!
            p2 = write_tmp(f'''allow stdout
allow alloc
allow fs.read("/tmp")
allow proc("{c_bin}")
use std/proc allow proc, alloc
run {{
    o = proc_run("{c_bin}", ["{c_bin}"], 128, 5) catch e {{ "ERR:" + e }}
    print(str_trim(o))
}}
''')
            try:
                env = dict(os.environ)
                env["SPAR_SECRET_TEST"] = "must_not_leak"
                r1 = subprocess.run([SPAR_BIN, "run", p1], capture_output=True, text=True, env=env, timeout=15)
                assert r1.returncode == 0, r1.stdout + r1.stderr
                ls1 = r1.stdout.strip().splitlines()
                assert ls1[0] == "safe ; uname" and ls1[1] == "ENVLEN: 0 DENIED", ls1

                ri = run_cmd([SPAR_BIN, "inspect", "--json", p1])
                ij = json.loads(ri.stdout)
                assert "/bin/echo" in ij["proc_bins"] and "/usr/bin/env" in ij["proc_bins"], ij

                r2 = run_cmd([SPAR_BIN, "run", "--sandbox", p2])
                assert r2.returncode == 0 and r2.stdout.strip() == "CHILD_LEN: -1", r2.stdout + r2.stderr
            finally:
                os.unlink(p1)
                os.unlink(p2)

            expect_compile_error('allow alloc\nrun { _s = proc_exec("/bin/echo", ["echo"], ints_new(2), ints_new(1)) }\n', "E0401", "effect")
            expect_compile_error('allow proc\nallow alloc\npure fn bad() str { return proc_exec("/bin/echo", ["echo"], ints_new(2), ints_new(1)) }\nrun {}\n', "E0402", "effect")
            expect_compile_error('allow proc\nallow alloc\nuse std/proc\nrun { _s = proc_run("/bin/echo", ["echo"], 0, 5) catch e { "" } }\n', "E0406", "effect")
        finally:
            shutil.rmtree(td, ignore_errors=True)

    test_case("Capability-attenuated `allow proc(...)` + `std/proc`: argv-only, empty envp, inherited Landlock & `E0401`/`E0402`/`E0406`", t_m11_allow_proc_and_inherited_sandbox)

    def t_m12_epoll_scope_and_spar_sim():
        prog = '''allow stdout
allow alloc
allow clock
use std/async allow alloc, clock
run {
    p1 = ints_new(2)
    p2 = ints_new(2)
    _o1 = pipe_open(p1)
    _o2 = pipe_open(p2)
    defer {
        _c1 = fd_close(p1[0])
        _c2 = fd_close(p1[1])
        _c3 = fd_close(p2[0])
        _c4 = fd_close(p2[1])
    }
    _w = fd_write_byte(p2[1], 42)
    sel = epoll_select2(p1[0], p2[0], 500)
    _dr = fd_drain(p2[0])
    scope timeout(100) {
        e0 = scope_expired()
        async_sleep_ms(10)
        e1 = scope_expired()
        print("EP:", sel, e0, e1)
    }
    if sim_is_active() {
        net = SimNet(drop_pct: 0, max_jitter_ms: 0, part_node: -1, sent: 0, dropped: 0, delivered: 0, q_deliver: ints_new(1), q_src: ints_new(1), q_dst: ints_new(1), q_val: ints_new(1), q_active: ints_new(1))
        net.init(25, 50)
        for i in 0..20 { _s = net.send(i % 3, (i + 1) % 3, 100 + i, 10) }
        msg = ints_new(3)
        h = 0
        for net.advance_to_next_event() >= 0 {
            for net.poll_next(msg) {
                h = (((h * 31) + (msg[0] * 1000)) + ((msg[1] * 100) + msg[2] + sim_now_ms())) % 1000000007
            }
        }
        print("SIM:", sim_seed(), net.delivered, net.dropped, sim_now_ms(), clock_ns(), h)
    }
}
'''
        p = write_tmp(prog)
        try:
            r_live = run_cmd([SPAR_BIN, "run", "--sandbox", p])
            assert r_live.returncode == 0 and r_live.stdout.strip() == "EP: 1 false false", r_live.stdout + r_live.stderr

            rs1 = run_cmd([SPAR_BIN, "sim", "--seed=42", "--sandbox", p])
            rs2 = run_cmd([SPAR_BIN, "sim", "--seed=42", "--sandbox", p])
            rs3 = run_cmd([SPAR_BIN, "sim", "--seed=99", "--sandbox", p])
            assert rs1.returncode == 0 and rs1.stdout == rs2.stdout, (rs1.stdout, rs2.stdout)
            assert rs3.returncode == 0 and rs3.stdout != rs1.stdout, (rs1.stdout, rs3.stdout)
            sim_line = rs1.stdout.strip().splitlines()[-1]
            parts = sim_line.split()
            assert parts[0] == "SIM:" and parts[1] == "42" and int(parts[5]) == int(parts[4]) * 1000000, parts
        finally:
            os.unlink(p)

    test_case("Zero-libc `epoll` + `timerfd` + `scope timeout` + deterministic `spar sim --seed` under `--sandbox`", t_m12_epoll_scope_and_spar_sim)

    def t_m13_generics_traits_hnsw_kv():
        td = tempfile.mkdtemp(prefix="spar_m13_test_")
        try:
            prog = f'''allow stdout
allow alloc
allow fs.read("{td}")
allow fs.write("{td}")

use std/vec allow alloc
use std/kv allow fs.read, fs.write, alloc
use std/fs allow fs.read, fs.write, alloc

trait Scorable {{
    pure fn score() int
}}
record Node {{
    pts: int
}}
impl Scorable for Node {{
    pure fn score() int {{ return pts * 4 }}
}}
pure fn clamp_val<T>(x: T, lo: T, hi: T) T {{
    if x < lo {{ return lo }}
    if x > hi {{ return hi }}
    return x
}}
pure fn sum_sc<T: Scorable>(a: T, b: T) int {{
    return a.score() + b.score()
}}
record Pair<K, V> {{
    first: K
    second: V
    pure fn get_first() K {{ return first }}
}}

run {{
    ci = clamp_val<int>(99, 0, 10)
    cf = clamp_val<float>(0.5, 1.0, 4.0)
    sc = sum_sc<Node>(Node(pts: 3), Node(pts: 7))
    pr = Pair<int, str>(first: 77, second: "ok")
    print("GT:", ci, cf, sc, pr.get_first(), pr.second)

    idx = HnswIndex(dim: 0, max_n: 0, m_cap: 0, ef_search: 0, metric: 0, count: 0, entry_node: -1, top_layer: 0, rng_state: 1, vecs: tensor_zeros(1, 1), adj: ints_new(1), deg: ints_new(1), node_lvl: ints_new(1))
    idx.init(8, 128, 8, 24, 0)
    q = tensor_zeros(1, 8)
    for i in 0..64 {{
        for d in 0..8 {{ tensor_set(q, 0, d, (i as float) + ((d as float) * 0.1)) }}
        _nid = idx.insert(q)
    }}
    for d in 0..8 {{ tensor_set(q, 0, d, 37.05 + ((d as float) * 0.1)) }}
    oids = ints_new(4)
    od = tensor_zeros(1, 4)
    gk = idx.search_topk(q, 3, oids, od)
    idx.destroy()
    print("HNSW:", gk, oids[0], oids[1], oids[2])

    kv = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv.init("{td}")
    _r0 = kv.open()
    _p1 = kv.put("zebra", "last")
    _p2 = kv.put("alpha", "v1")
    _p3 = kv.put("alpha", "v2")
    _p4 = kv.put("temp", "delme")
    _d1 = kv.delete("temp")
    cn = kv.compact()
    _p5 = kv.put("beta", "live")
    cw = fs_read_str("{td}/wal.log") catch e {{ "" }}
    _w = fs_write_str("{td}/wal.log", cw + "P|626164|76616c|0000000000000000\\nP|partial") catch e {{ 0 }}

    kv2 = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv2.init("{td}")
    rep = kv2.open()
    print("KV:", cn, rep, kv2.corrupt_frames, kv2.get("alpha") or "X", kv2.get("beta") or "X", kv2.get("zebra") or "X", kv2.get("temp") or "NONE")
}}
'''
            p = write_tmp(prog)
            try:
                r = run_cmd([SPAR_BIN, "run", "--sandbox", p])
                assert r.returncode == 0, r.stdout + r.stderr
                ls = r.stdout.strip().splitlines()
                assert ls[0] == "GT: 10 1.0 40 77 ok", ls
                assert ls[1] == "HNSW: 3 37 38 36", ls
                assert ls[2] == "KV: 2 3 2 v2 live last NONE", ls
            finally:
                os.unlink(p)

            # E0802 missing trait method & E0803 unsatisfied trait bound
            expect_compile_error("trait T {\n    pure fn a() int\n    pure fn b() int\n}\nrecord R { x: int }\nimpl T for R {\n    pure fn a() int { return x }\n}\nrun {}\n", "E0802", "type")
            expect_compile_error("trait T {\n    pure fn a() int\n}\nrecord R { x: int }\npure fn f<U: T>(u: U) int { return u.a() }\nrun {\n    r = R(x: 1)\n    _v = f<R>(r)\n}\n", "E0803", "type")
        finally:
            shutil.rmtree(td, ignore_errors=True)

    test_case("Monomorphized `<T>` & `trait`/`impl` (`E0802`/`E0803`) + `std/vec` HNSW + `std/kv` WAL/SSTable under Landlock", t_m13_generics_traits_hnsw_kv)

    def t_m10_x64_large_module_and_generics():
        x64_bin = write_tmp("", suffix=".x64")
        p_gt = write_tmp('''allow stdout
use std/path
use std/json
trait T {
    pure fn val() int
}
record R { n: int }
impl T for R {
    pure fn val() int { return n * 2 }
}
pure fn id<X>(x: X) X { return x }
run {
    r = R(n: 21)
    print(id<int>(r.val()), path_basename("/a/b/c.spar"), json_kv_int("k", 7))
}
''')
        try:
            r1 = run_cmd([SPAR_BIN, "build", "--target=x86_64", "--sandbox", p_gt, "-o", x64_bin])
            assert r1.returncode == 0, r1.stdout + r1.stderr
            raw = open(x64_bin, "rb").read()
            assert raw[:4] == b"\x7fELF" and raw[18] == 62, "Expected EM_X86_64 ELF64"
            # Large diagnostic buffer (>100 errors) must never trap[103]
            many_errs = "run {\n" + "\n".join(f"    _x{i} = undef_{i}()" for i in range(110)) + "\n}\n"
            pe = write_tmp(many_errs)
            try:
                re = run_cmd([SPAR_BIN, "check", pe])
                assert re.returncode == 1 and "trap[103]" not in re.stderr, (re.returncode, re.stderr)
            finally:
                os.unlink(pe)
        finally:
            os.unlink(p_gt)
            if os.path.exists(x64_bin): os.unlink(x64_bin)

    test_case("`x86_64` parity: multi-module `std/path`+`std/json` + generics/traits + >100-diag buffer safety", t_m10_x64_large_module_and_generics)

    # ------------------------------------------------------------------
    print("\n=== 15. Milestones 14–15: PQC ML-KEM-768/BLAKE3, Secret E0407, CycloneDX CBOM & std/mesh ===")

    def t_m14_pqc_secret_cbom():
        prog = '''allow stdout
allow alloc
allow net.connect
use std/crypto allow alloc
use std/tls allow net.connect, alloc
@ct
pure fn ct_sb0_ok(s: Secret) bool { return secret_byte(s, 0) >= 0 }
run {
    b3_e = blake3_hex("")
    b3_a = blake3_hex("abc")
    # XChaCha20-Poly1305 RFC draft Sec A.3.1
    xk = hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    xn = hex_to_bytes("404142434445464748494a4b4c4d4e4f5051525354555657")
    xa = hex_to_bytes("50515253c0c1c2c3c4c5c6c7")
    xp = str_to_bytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
    xct = aead_xchacha20_poly1305_seal(xk, xn, xa, xp)
    xtag = bytes_to_hex(bytes_slice(xct, len(xct) - 16, len(xct)))
    xopen = aead_xchacha20_poly1305_open(xk, xn, xa, xct) catch e { bytes_new(1) }

    # ML-KEM-768 (FIPS 203) + Hybrid X25519+ML-KEM-768 + Secret zeroization
    d = bytes_new(32)
    z = bytes_new(32)
    m = bytes_new(32)
    xp1 = bytes_new(32)
    xe1 = bytes_new(32)
    for i in 0..32 {
        bytes_push(d, i)
        bytes_push(z, 32 + i)
        bytes_push(m, 64 + i)
        bytes_push(xp1, 96 + i)
        bytes_push(xe1, 128 + i)
    }
    ek = bytes_new(1200)
    dk = bytes_new(2416)
    ct = bytes_new(1104)
    _kg = ml_kem_768_keygen(d, z, ek, dk)
    k1 = ml_kem_768_encaps(ek, m, ct) catch e { bytes_new(1) }
    k2 = ml_kem_768_decaps(dk, ct) catch e { bytes_new(1) }
    bytes_set(ct, 0, bytes_get(ct, 0) ^ 1)
    k_rej = ml_kem_768_decaps(dk, ct) catch e { bytes_new(1) }

    hpk = bytes_new(1232)
    hsk = bytes_new(2448)
    hct = bytes_new(1136)
    _hkg = hybrid_kem_keygen(d, z, xp1, hpk, hsk)
    hss1 = hybrid_kem_encaps(hpk, m, xe1, hct) catch e { bytes_new(1) }
    hss2 = hybrid_kem_decaps(hsk, hct) catch e { bytes_new(1) }

    sec = secret_from_bytes(hss1)
    sb0_ok = ct_sb0_ok(sec)
    sl0 = len(sec)
    _sz = secret_zero(sec)
    sl1 = len(sec)

    ch = tls_build_hybrid_pqc_client_hello("localhost", d, hpk, x25519_public_key(xp1))
    ok = (b3_e == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262") and
         ((b3_a == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85") and
          ((xtag == "c0875924c1c7987947deafd8780acf49") and
           ((ct_eq_bytes(xopen, xp) and ct_eq_bytes(k1, k2)) and
            ((not ct_eq_bytes(k1, k_rej)) and (ct_eq_bytes(hss1, hss2) and ((sl0 == 32) and ((sl1 == 0) and (len(ch) > 1300))))))))
    print("M14_OK:", ok, sb0_ok)
}
'''
        p = write_tmp(prog)
        try:
            # Verify --strict-pqc passes on hybrid PQC & --cbom emits CycloneDX 1.6
            rc_s = run_cmd([SPAR_BIN, "check", "--strict-pqc", p])
            assert rc_s.returncode == 0, rc_s.stdout + rc_s.stderr
            rc_cb = run_cmd([SPAR_BIN, "inspect", "--cbom", p])
            assert rc_cb.returncode == 0, rc_cb.stdout + rc_cb.stderr
            cb = json.loads(rc_cb.stdout)
            names = [c["name"] for c in cb["components"]]
            assert cb["bomFormat"] == "CycloneDX" and cb["pqcReady"] is True and cb["cryptoProfile"] == "hybrid-pqc", cb
            assert "BLAKE3" in names and "ML-KEM-768" in names and "X25519MLKEM768" in names and "XChaCha20-Poly1305" in names, names
            rr = run_cmd([SPAR_BIN, "run", "--sandbox", p])
            assert rr.returncode == 0 and rr.stdout.strip() == "M14_OK: true true", rr.stdout + rr.stderr
        finally:
            os.unlink(p)

        # E0407: printing or interpolating a Secret is a compile-time error
        expect_compile_error('allow stdout\nallow alloc\nrun {\n    s = secret_new(16)\n    print(s)\n}\n', "E0407", "effect")
        expect_compile_error('allow stdout\nallow alloc\nrun {\n    s = secret_new(16)\n    print("leak={s}")\n}\n', "E0407", "effect")
        # E0408: classical-only X25519 rejected under --strict-pqc
        pcl = write_tmp('allow alloc\nuse std/crypto allow alloc\nrun {\n    p = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")\n    _k = x25519_public_key(p)\n}\n')
        try:
            r408 = run_cmd([SPAR_BIN, "check", "--strict-pqc", pcl])
            assert r408.returncode != 0 and "E0408" in (r408.stdout + r408.stderr), r408.stdout + r408.stderr
        finally:
            os.unlink(pcl)

    test_case("M14 PQC (`BLAKE3`, `XChaCha20`, `ML-KEM-768`, Hybrid TLS, `Secret`/`E0407`, CycloneDX `--cbom` & `--strict-pqc` `E0408`)", t_m14_pqc_secret_cbom)

    def t_m15_mesh_wire_and_sim():
        prog = '''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect

use std/mesh allow net.listen, net.connect, alloc, clock

run {
    t = tensor_zeros(2, 2)
    tensor_set(t, 0, 0, 1.25)
    tensor_set(t, 0, 1, -3.5)
    tensor_set(t, 1, 0, 0.0)
    tensor_set(t, 1, 1, 42.125)
    packed = mesh_pack_tensor(t)
    frame = mesh_encode_frame(2, 7, packed)
    meta = ints_new(4)
    dec = mesh_decode_frame(frame, meta) catch e { bytes_new(1) }
    t2 = mesh_unpack_tensor(dec) catch e { tensor_zeros(1, 1) }
    exact = (tensor_get(t2, 0, 1) == -3.5) and (tensor_get(t2, 1, 1) == 42.125)
    bytes_set(frame, len(frame) - 1, bytes_get(frame, len(frame) - 1) ^ 1)
    tamper_rej = not is_ok(mesh_decode_frame(frame, meta))

    if sim_is_active() {
        pipe = MeshSimPipe()
        pipe.init(3, 25, 30)
        pipe.set_partition_window(1, 80, 300)
        deliv = pipe.run(16)
        print("MESH_SIM:", exact and tamper_rej, sim_seed(), deliv, pipe.delivered, pipe.retries, pipe.trace_hash)
    } else {
        print("MESH_LIVE:", exact and tamper_rej, meta[0], meta[1])
    }
    tensor_free(t)
    tensor_free(t2)
}
'''
        p = write_tmp(prog)
        try:
            rl = run_cmd([SPAR_BIN, "run", "--sandbox", p])
            assert rl.returncode == 0 and rl.stdout.strip() == "MESH_LIVE: true 2 7", rl.stdout + rl.stderr
            rs1 = run_cmd([SPAR_BIN, "sim", "--seed=42", "--sandbox", p])
            rs2 = run_cmd([SPAR_BIN, "sim", "--seed=42", "--sandbox", p])
            assert rs1.returncode == 0 and rs1.stdout == rs2.stdout, (rs1.stdout, rs2.stdout)
            parts = rs1.stdout.strip().split()
            assert parts[0] == "MESH_SIM:" and parts[1] == "true" and parts[3] == "16" and parts[4] == "16", parts
        finally:
            os.unlink(p)

    test_case("M15 `std/mesh`: exact IEEE-754 `Tensor` wire framing, tamper rejection & fault-tolerant `MeshSimPipe` under `spar sim`", t_m15_mesh_wire_and_sim)

    # ------------------------------------------------------------------
    print("\n=== 16. Milestone 16: `.spartrace`, `std/trace`, `std/view`, `--strip-view` & Built-in `spar view` ===")

    def t_m16_visual_notebook_and_spar_view():
        td = tempfile.mkdtemp(prefix="spar_m16_test_")
        demo_src = os.path.join(EXAMPLES, "visual_notebook_pipeline.spar")
        trace_path = "/tmp/spar_notebook_demo.spartrace"
        html_path = os.path.join(td, "notebook.html")
        bad_path = os.path.join(td, "bad.spartrace")
        try:
            # 1. Live sandbox run of visual_notebook_pipeline.spar
            r_live = run_cmd([SPAR_BIN, "run", "--sandbox", demo_src])
            assert r_live.returncode == 0 and "OK: wrote 3545 bytes (30 frames, 4 seek-index entries)" in r_live.stdout, r_live.stdout + r_live.stderr

            # 2. Deterministic replay under `spar sim --seed=42 --sandbox`: bit-for-bit identical .spartrace
            rs1 = run_cmd([SPAR_BIN, "sim", "--seed=42", "--sandbox", demo_src])
            assert rs1.returncode == 0, rs1.stdout + rs1.stderr
            h1 = hashlib.sha256(open(trace_path, "rb").read()).hexdigest()
            rs2 = run_cmd([SPAR_BIN, "sim", "--seed=42", "--sandbox", demo_src])
            assert rs2.returncode == 0, rs2.stdout + rs2.stderr
            h2 = hashlib.sha256(open(trace_path, "rb").read()).hexdigest()
            assert h1 == h2, (h1, h2)

            # 3. Built-in `spar view` TUI renderer
            rtui = run_cmd([SPAR_BIN, "view", trace_path])
            assert rtui.returncode == 0, rtui.stdout + rtui.stderr
            for needle in ["[SECTION #1]", "[TENSOR]", "spark=", "[TABLE]", "[DIFF]", "[DAG]", "[INFER]", "Total frames: 30"]:
                assert needle in rtui.stdout, f"Missing {needle!r} in TUI output:\n{rtui.stdout}"

            # 4. Built-in `spar view --json` renderer
            rjs = run_cmd([SPAR_BIN, "view", "--json", trace_path])
            assert rjs.returncode == 0, rjs.stdout + rjs.stderr
            doc = json.loads(rjs.stdout)
            assert doc["format"] == "spartrace" and doc["version"] == 1, doc
            assert len(doc["events"]) == 30 and doc["index_entries"] == 4, (len(doc["events"]), doc["index_entries"])

            # 5. Built-in `spar view --html=<out>` self-contained HTML5 notebook renderer
            rhtml = run_cmd([SPAR_BIN, "view", f"--html={html_path}", trace_path])
            assert rhtml.returncode == 0 and os.path.exists(html_path), rhtml.stdout + rhtml.stderr
            hsrc = open(html_path, "r", encoding="utf-8").read()
            for needle in ["<!doctype html>", "<title>Spar View:", "<details open>", "Tensor:", "Table:", "Diff:", "DAG:"]:
                assert needle in hsrc, f"Missing {needle!r} in HTML output"

            # 6. Bad magic rejection by `spar view` and `trace_verify_header`
            open(bad_path, "wb").write(b"NOPE0123456789abcdef")
            rbad = run_cmd([SPAR_BIN, "view", bad_path])
            assert rbad.returncode != 0, "Expected spar view to reject invalid magic"

            p_chk = write_tmp(f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write
run {{
    b = fs_read("{bad_path}")
    print("BAD_HDR:", trace_verify_header(b))
}}
''')
            try:
                rc = run_cmd([SPAR_BIN, "run", p_chk])
                assert rc.returncode == 0 and rc.stdout.strip() == "BAD_HDR: false", rc.stdout + rc.stderr
            finally:
                os.unlink(p_chk)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    test_case("M16 `.spartrace` + `std/trace` + `std/view` + deterministic `spar sim` + `spar view` (TUI/JSON/HTML)", t_m16_visual_notebook_and_spar_view)

    def t_m16_strip_view_and_capability_isolation():
        td = tempfile.mkdtemp(prefix="spar_m16_strip_")
        demo_src = os.path.join(EXAMPLES, "visual_notebook_pipeline.spar")
        full_bin = os.path.join(td, "nb_full")
        strip_bin = os.path.join(td, "nb_strip")
        try:
            rb1 = run_cmd([SPAR_BIN, "build", "--sandbox", demo_src, "-o", full_bin])
            assert rb1.returncode == 0, rb1.stdout + rb1.stderr
            rb2 = run_cmd([SPAR_BIN, "build", "--sandbox", "--strip-view", demo_src, "-o", strip_bin])
            assert rb2.returncode == 0, rb2.stdout + rb2.stderr
            sz_full = os.path.getsize(full_bin)
            sz_strip = os.path.getsize(strip_bin)
            if IS_DARWIN:
                tx_full = _macho_text_size(full_bin)
                tx_strip = _macho_text_size(strip_bin)
                assert tx_strip < tx_full and sz_strip <= sz_full, (
                    f"Expected --strip-view __text ({tx_strip}) < full ({tx_full})"
                )
            else:
                assert sz_strip < sz_full, f"Expected --strip-view binary ({sz_strip}) < full ({sz_full})"

            rs = run_cmd([strip_bin])
            assert rs.returncode == 0 and "OK: wrote 381 bytes (5 frames, 1 seek-index entries)" in rs.stdout, rs.stdout + rs.stderr

            # Verify E0406 capability isolation for std/trace and std/view
            expect_compile_error('allow alloc\nuse std/trace\nrun { _v = TRACE_VERSION() }\n', "E0406", "effect")
            expect_compile_error('allow alloc\nuse std/view\nrun { _v = VIEW_SUB_MD() }\n', "E0406", "effect")
        finally:
            shutil.rmtree(td, ignore_errors=True)

    test_case("M16 `--strip-view` compile-time dead-code elimination & `std/trace`/`std/view` `E0406` isolation", t_m16_strip_view_and_capability_isolation)

    print(f"\n==========================================")
    print(f"Spar Test Results ({os.path.basename(SPAR_BIN)}): {passed} passed, {failed} failed")
    print(f"==========================================")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
