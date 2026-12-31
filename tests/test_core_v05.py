#!/usr/bin/env python3
"""Comprehensive v0.5 Core Systems & Compiler test suite.

Covers all 5 Track 1 deliverables:
  1. `stdin_read_n(max_n: int) str` (capability gate, pipe non-EOF read, edge cases, sandbox)
  2. `arena_reset()` (O(1) reclaim, nested arenas, zero-fill, flat RSS over 10,000 iters)
  3. `spar check` auditing `example` bodies + `spar test` root-module isolation
  4. Native first-class `[float]` sequence type (literals, indexing, push, mut, for-in, records)
  5. First-class anonymous function literals (`fn(...)` / `pure fn(...)`) & indirect calls
  6. 4-target cross-compilation (aarch64, x86_64, macos-arm64, windows-x86_64) & binary floors
"""

import json
import os
import platform
import re
import select
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def run_cmd(args, cwd=ROOT, stdin_bytes=None, timeout=20):
    return subprocess.run(
        args,
        cwd=cwd,
        input=stdin_bytes,
        capture_output=True,
        timeout=timeout,
    )


def write_file(td: str, name: str, content: str) -> str:
    p = os.path.join(td, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(content)
    return p


def build_and_run(td: str, name: str, src: str, flags=None, stdin_bytes=None):
    sp = write_file(td, f"{name}.spar", src)
    bp = os.path.join(td, name)
    cmd = [SPAR_BIN, "build", sp] + (flags or []) + ["-o", bp]
    rb = run_cmd(cmd)
    assert rb.returncode == 0, f"build failed for {name}:\n{rb.stdout.decode()}\n{rb.stderr.decode()}"
    rr = run_cmd([bp], stdin_bytes=stdin_bytes)
    return rb, rr, bp


def measure_darwin_rss_kb(bin_path: str):
    r = subprocess.run(["/usr/bin/time", "-l", bin_path], capture_output=True, text=True, check=True, timeout=30)
    m = re.search(r"(\d+)\s+maximum resident set size", r.stderr)
    if m:
        return r.stdout, int(m.group(1)) // 1024
    raise AssertionError(f"failed to parse Darwin max RSS from:\n{r.stderr}")


def verify_wx_elf(bin_path: str, expected_machine: str):
    data = open(bin_path, "rb").read()
    assert len(data) >= 64 and data[:4] == b"\x7fELF", f"not an ELF binary: {bin_path}"
    assert data[4] == 2 and data[5] == 1, f"not ELF64 LE: {bin_path}"
    e_machine = struct.unpack_from("<H", data, 18)[0]
    exp_map = {"AArch64": 183, "X86-64": 62}
    assert expected_machine in exp_map, f"unknown expected ELF machine: {expected_machine!r}"
    assert e_machine == exp_map[expected_machine], (
        f"expected {expected_machine} ({exp_map[expected_machine]}), got e_machine={e_machine}"
    )
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    assert e_phnum > 0 and e_phentsize >= 56, f"invalid ELF phdr table: num={e_phnum}, entsize={e_phentsize}"
    assert e_phoff + e_phnum * e_phentsize <= len(data), "ELF phdr table exceeds EOF"
    loads = 0
    for i in range(e_phnum):
        p_type, p_flags = struct.unpack_from("<II", data, e_phoff + i * e_phentsize)
        assert p_type != 3, "unexpected PT_INTERP"
        assert p_type != 2, "unexpected PT_DYNAMIC"
        if p_type == 1:
            loads += 1
            assert (p_flags & 3) != 3, f"W^X violation in PT_LOAD[{i}]: p_flags={p_flags:#x}"
    assert loads >= 1, "missing PT_LOAD segments"


def verify_macho64(bin_path: str):
    data = open(bin_path, "rb").read()
    assert len(data) >= 32, "Mach-O too small"
    magic, cputype = struct.unpack_from("<II", data, 0)
    assert magic == 0xFEEDFACF, f"bad Mach-O magic: {hex(magic)}"
    assert cputype == 0x0100000C, f"expected CPU_TYPE_ARM64, got {hex(cputype)}"
    # Verify LC_CODE_SIGNATURE (0x1D) is present
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    found_cs = False
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x1D:
            found_cs = True
        off += cmdsize
    assert found_cs, "missing LC_CODE_SIGNATURE in Mach-O 64"


def verify_pe64(bin_path: str):
    data = open(bin_path, "rb").read()
    assert data[:2] == b"MZ", "missing DOS MZ header"
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off : pe_off + 4] == b"PE\x00\x00", "missing PE signature"
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    assert machine == 0x8664, f"expected AMD64 (0x8664), got {hex(machine)}"
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    assert opt_magic == 0x020B, f"expected PE32+ (0x020B), got {hex(opt_magic)}"
    dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]
    assert (dll_chars & 0x8160) == 0x8160, f"expected ASLR/DEP 0x8160, got {hex(dll_chars)}"


def run_suite() -> int:
    passed = 0
    failed = 0

    def check(name: str, fn):
        nonlocal passed, failed
        try:
            detail = fn()
            passed += 1
            print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
        except Exception as exc:
            failed += 1
            print(f"  [FAIL] {name}: {exc}")

    print(f"=== SparLang v0.5 Core Systems & Compiler Suite (compiler={SPAR_BIN}) ===")

    with tempfile.TemporaryDirectory(prefix="spar_core_v05_") as td:
        # -----------------------------------------------------------------
        # 1. stdin_read_n(max_n: int) str
        # -----------------------------------------------------------------
        def t_stdin_read_n_basic_and_edges():
            src = """allow stdin
allow stdout

run {
    e0 = stdin_read_n(0)
    eneg = stdin_read_n(-42)
    c1 = stdin_read_n(5)
    c2 = stdin_read_n(100)
    eof = stdin_read_n(10)
    print("{len(e0)}|{len(eneg)}|{c1}|{c2}|{len(eof)}")
}
"""
            _, rr, _ = build_and_run(td, "srn_basic", src, flags=["--sandbox"], stdin_bytes=b"hello world")
            assert rr.returncode == 0, f"rc={rr.returncode} stderr={rr.stderr.decode()}"
            out = rr.stdout.decode("utf-8").strip()
            assert out == "0|0|hello| world|0", f"unexpected output: {out!r}"

            # Binary NUL bytes + huge max_n clamp (> 16 MiB)
            src_bin = """allow stdin
allow stdout

run {
    b = stdin_read_n(1000000000)
    print("{len(b)}:{str_byte(b, 0)}:{str_byte(b, 2)}:{str_byte(b, 4)}")
}
"""
            _, rr2, _ = build_and_run(td, "srn_bin", src_bin, flags=["--sandbox"], stdin_bytes=b"A\x01\x00\x02Z")
            assert rr2.returncode == 0, f"bin rc={rr2.returncode}"
            assert rr2.stdout.decode().strip() == "5:65:0:90", f"bad bin out: {rr2.stdout!r}"
            return "exact chunks, 0/neg->'', NUL-safe, 1e9 clamped, --sandbox"

        check("1a. stdin_read_n exact chunks, edge cases, NUL bytes & --sandbox", t_stdin_read_n_basic_and_edges)

        def t_stdin_read_n_nonblocking_pipe():
            src = """allow stdin
allow stdout

run {
    chunk = stdin_read_n(1024)
    stdout_write(chunk)
}
"""
            sp = write_file(td, "srn_pipe.spar", src)
            bp = os.path.join(td, "srn_pipe")
            rb = run_cmd([SPAR_BIN, "build", sp, "--sandbox", "-o", bp])
            assert rb.returncode == 0, rb.stdout.decode() + rb.stderr.decode()
            p = subprocess.Popen([bp], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                assert p.stdin is not None and p.stdout is not None
                # Write 4 bytes and keep stdin OPEN (no EOF!)
                p.stdin.write(b"PING")
                p.stdin.flush()
                r, _, _ = select.select([p.stdout.fileno()], [], [], 3.0)
                assert r, "stdin_read_n blocked waiting for EOF instead of returning available bytes!"
                got = os.read(p.stdout.fileno(), 16)
                assert got == b"PING", f"expected b'PING', got {got!r}"
            finally:
                if p.stdin:
                    p.stdin.close()
                p.wait(timeout=3)
            return "returned 4 bytes immediately on open pipe without waiting for EOF"

        check("1b. stdin_read_n single non-EOF-blocking read on live pipe", t_stdin_read_n_nonblocking_pipe)

        def t_stdin_read_n_cap_gate():
            # Missing allow stdin -> E0401
            p1 = write_file(td, "srn_no_cap.spar", "allow stdout\nrun {\n    s = stdin_read_n(8)\n    print(s)\n}\n")
            r1 = run_cmd([SPAR_BIN, "check", p1])
            assert r1.returncode != 0 and "E0401" in (r1.stdout.decode() + r1.stderr.decode()), (
                f"expected E0401 without allow stdin: {r1.stdout.decode()}{r1.stderr.decode()}"
            )
            # Inside pure fn -> E0402
            p2 = write_file(
                td,
                "srn_pure.spar",
                "allow stdin\npure fn bad() str {\n    return stdin_read_n(4)\n}\nrun {}\n",
            )
            r2 = run_cmd([SPAR_BIN, "check", p2])
            assert r2.returncode != 0 and "E0402" in (r2.stdout.decode() + r2.stderr.decode()), (
                f"expected E0402 inside pure fn: {r2.stdout.decode()}{r2.stderr.decode()}"
            )
            return "E0401 without allow stdin + E0402 inside pure fn"

        check("1c. stdin_read_n capability gate (E0401 & E0402)", t_stdin_read_n_cap_gate)

        # -----------------------------------------------------------------
        # 2. arena_reset() O(1) reclaim & flat RSS
        # -----------------------------------------------------------------
        def t_arena_reset_semantics_and_rss():
            src = """allow stdout
allow alloc

run {
    # Safe no-op outside arena
    arena_reset()
    u_out = arena_used()

    outer_u1 = 0
    outer_u2 = 0
    inner_after = -1
    zero_ok = 1
    arena 65536 {
        a = bytes_new(1024)
        bytes_push(a, 255)
        outer_u1 = arena_used()
        # Nested arena reset must not corrupt outer arena
        arena 8192 {
            b = bytes_new(512)
            bytes_push(b, 99)
            arena_reset()
            inner_after = arena_used()
        }
        outer_u2 = arena_used()
        arena_reset()
        after_reset = arena_used()
        # Re-allocated memory must be cleanly zeroed
        c = ints_new(16)
        if c[0] != 0 { zero_ok = 0 }
        # 10,000 iterations * 8192 B = 80+ MB logical inside a 64 KiB slab!
        acc = 0
        for i in 0..10000 {
            arena_reset()
            buf = bytes_new(8192)
            bytes_push(buf, i & 127)
            acc += bytes_get(buf, 0)
        }
        arena_reset()
        u_end = arena_used()
        print("{u_out}|{outer_u1 > 0}|{outer_u2 == outer_u1}|{inner_after}|{after_reset}|{zero_ok}|{acc}|{u_end}")
    }
}
"""
            _, rr, bp = build_and_run(td, "arena_reset_test", src)
            assert rr.returncode == 0, f"rc={rr.returncode} stderr={rr.stderr.decode()}"
            out = rr.stdout.decode().strip()
            expected_acc = sum(i & 127 for i in range(10000))
            assert out == f"0|true|true|0|0|1|{expected_acc}|0", f"unexpected output: {out!r}"

            # Verify Peak RSS stays flat across 10,000 iterations of 8 KiB (>80 MB logical)
            if platform.system() == "Darwin":
                src_rss = """allow stdout
allow alloc

run {
    acc = 0
    arena 65536 {
        for i in 0..10000 {
            arena_reset()
            buf = bytes_new(8192)
            bytes_push(buf, i & 127)
            acc += bytes_get(buf, 0)
        }
    }
    print(acc)
}
"""
                sp_rss = write_file(td, "arena_reset_rss.spar", src_rss)
                bp_rss = os.path.join(td, "arena_reset_rss")
                rb_rss = run_cmd([SPAR_BIN, "build", sp_rss, "-o", bp_rss])
                assert rb_rss.returncode == 0, f"build failed: {rb_rss.stderr.decode()}"
                out_rss, vm_hwm_kb = measure_darwin_rss_kb(bp_rss)
                assert out_rss.strip() == str(expected_acc), f"unexpected acc: {out_rss!r}"
                assert 0 < vm_hwm_kb < 8192, f"Darwin MaxRSS too high: {vm_hwm_kb} kB"
                return f"noop outside, nested-safe, zero-filled, 10k*8KB (>80 MB) flat MaxRSS={vm_hwm_kb} kB"
            src_rss = """allow stdout
allow alloc
allow fs.read

run {
    arena 65536 {
        for i in 0..10000 {
            arena_reset()
            buf = bytes_new(8192)
            bytes_push(buf, i & 127)
        }
        st = fs_read("/proc/self/status")
        print(str_slice(st, 0, len(st)))
    }
}
"""
            _, rr_rss, _ = build_and_run(td, "arena_reset_rss", src_rss)
            assert rr_rss.returncode == 0
            vm_hwm_kb = None
            for line in rr_rss.stdout.decode(errors="replace").splitlines():
                if line.startswith("VmHWM:"):
                    vm_hwm_kb = int(line.split()[1])
            assert vm_hwm_kb is not None and vm_hwm_kb < 4096, f"VmHWM too high: {vm_hwm_kb} kB"
            return f"noop outside, nested-safe, zero-filled, 10k*8KB (>80 MB) flat VmHWM={vm_hwm_kb} kB"

        check("2. arena_reset() O(1) reclaim, nesting, zeroing & flat RSS over 10k iters", t_arena_reset_semantics_and_rss)

        # -----------------------------------------------------------------
        # 3. spar check auditing example bodies + spar test root-module isolation
        # -----------------------------------------------------------------
        def t_check_example_audit():
            # 3a. Unauthorized fs_read inside example -> E0401
            p1 = write_file(
                td,
                "ex_unauth.spar",
                'run {}\nexample leak {\n    len(fs_read("/etc/hosts")) > 0\n}\n',
            )
            r1 = run_cmd([SPAR_BIN, "check", p1])
            assert r1.returncode != 0 and "E0401" in (r1.stdout.decode() + r1.stderr.decode()), (
                f"spar check missed E0401 in example: {r1.stdout.decode()}{r1.stderr.decode()}"
            )

            # 3b. Unauthorized transitive call via helper inside example -> E0401
            p2 = write_file(
                td,
                "ex_trans.spar",
                'fn peek() int {\n    return len(fs_read("/etc/hosts"))\n}\nrun {}\nexample leak2 {\n    peek() >= 0\n}\n',
            )
            r2 = run_cmd([SPAR_BIN, "check", p2])
            assert r2.returncode != 0 and "E0401" in (r2.stdout.decode() + r2.stderr.decode()), (
                f"spar check missed transitive E0401 in example: {r2.stdout.decode()}{r2.stderr.decode()}"
            )

            # 3c. Type / arity error inside example -> E0311 / E0301
            p3 = write_file(
                td,
                "ex_type_err.spar",
                'pure fn add2(a: int, b: int) int { return a + b }\nrun {}\nexample bad_arity {\n    add2(1) == 1\n}\n',
            )
            r3 = run_cmd([SPAR_BIN, "check", p3])
            assert r3.returncode != 0 and "E0311" in (r3.stdout.decode() + r3.stderr.decode()), (
                f"spar check missed E0311 in example: {r3.stdout.decode()}{r3.stderr.decode()}"
            )

            # 3d. Undefined function inside example -> E0310
            p4 = write_file(
                td,
                "ex_undef.spar",
                "run {}\nexample bad_call {\n    no_such_fn(1) == 1\n}\n",
            )
            r4 = run_cmd([SPAR_BIN, "check", p4])
            assert r4.returncode != 0 and "E0310" in (r4.stdout.decode() + r4.stderr.decode()), (
                f"spar check missed E0310 in example: {r4.stdout.decode()}{r4.stderr.decode()}"
            )

            # 3e. Valid example with statement binding passes check & test
            p5 = write_file(
                td,
                "ex_valid.spar",
                "pure fn sq(x: int) int { return x * x }\nexample sq_ok {\n    v = sq(6)\n    v == 36\n}\nrun {}\n",
            )
            r5c = run_cmd([SPAR_BIN, "check", p5])
            assert r5c.returncode == 0, r5c.stdout.decode() + r5c.stderr.decode()
            r5t = run_cmd([SPAR_BIN, "test", p5])
            assert r5t.returncode == 0 and "All 1 example block(s) passed." in r5t.stdout.decode(), (
                f"valid example test failed: {r5t.stdout.decode()}{r5t.stderr.decode()}"
            )
            return "caught E0401 direct/transitive, E0311, E0310 in examples; valid passed"

        check("3a. spar check audits example bodies (effects, types, arity, undef)", t_check_example_audit)

        def t_test_root_module_isolation():
            iso_dir = os.path.join(td, "iso_mod")
            dep_p = write_file(
                iso_dir,
                "dep_mod.spar",
                """pure fn add_ten(x: int) int {
    return x + 10
}

example dep_must_not_run_when_imported {
    1 == 2
}
""",
            )
            main_p = write_file(
                iso_dir,
                "main_mod.spar",
                """use dep_mod

example root_only_ok {
    add_ten(5) == 15
}

run {}
""",
            )
            # Testing main_mod MUST pass and report ONLY 1 root example!
            rm = run_cmd([SPAR_BIN, "test", main_p])
            assert rm.returncode == 0, f"imported example leaked into spar test: rc={rm.returncode}\n{rm.stdout.decode()}{rm.stderr.decode()}"
            assert "All 1 example block(s) passed." in rm.stdout.decode(), f"wrong root count: {rm.stdout.decode()}"

            # Testing dep_mod directly MUST run its example and trap with exit 106!
            rd = run_cmd([SPAR_BIN, "test", dep_p])
            assert rd.returncode == 106, f"expected exit 106 testing dep directly, got {rd.returncode}"
            return "imported example skipped in root test (1/1 passed); direct dep test traps 106"

        check("3b. spar test executes ONLY root-module example blocks", t_test_root_module_isolation)

        # -----------------------------------------------------------------
        # 4. Native First-Class `[float]` Sequence Type
        # -----------------------------------------------------------------
        def t_float_sequences():
            src = """allow stdout
allow alloc

record VecHolder {
    vals: [float]
}

pure fn sum_idx(xs: [float]) float {
    s = 0.0
    for i in 0..len(xs) {
        s = s + xs[i]
    }
    return s
}

pure fn sum_for_in(xs: [float]) float {
    s = 0.0
    for x in xs {
        s = s + x
    }
    return s
}

fn make_scaled(xs: [float], factor: float) [float] {
    out: [float] = seq_new(len(xs) + 4)
    for x in xs {
        push(out, x * factor)
    }
    return out
}

run {
    lit = [1.5, 2.25, 3.75]
    s1 = sum_idx(lit)
    s2 = sum_for_in(lit)
    sc = make_scaled(lit, 2.0)
    sc[0] = 10.5
    s3 = sum_idx(sc)
    # Untyped seq_new upgraded via push(ys, float)
    ys = seq_new(4)
    push(ys, 3.5)
    push(ys, 4.5)
    s4 = ys[0] + ys[1]
    # Empty typed [float]
    emp: [float] = []
    # Record holding [float]
    h = VecHolder(vals: sc)
    s5 = h.vals[0] + h.vals[1]
    print("{s1}|{s2}|{s3}|{s4}|{len(emp)}|{s5}")
}
"""
            _, rr, _ = build_and_run(td, "float_seq", src)
            assert rr.returncode == 0, f"rc={rr.returncode} stderr={rr.stderr.decode()}"
            out = rr.stdout.decode().strip()
            # s1=7.5, s2=7.5, sc=[10.5, 4.5, 7.5]->s3=22.5, s4=8.0, len(emp)=0, s5=15.0
            parts = out.split("|")
            assert len(parts) == 6, f"unexpected parts: {out!r}"
            assert abs(float(parts[0]) - 7.5) < 1e-9, out
            assert abs(float(parts[1]) - 7.5) < 1e-9, out
            assert abs(float(parts[2]) - 22.5) < 1e-9, out
            assert abs(float(parts[3]) - 8.0) < 1e-9, out
            assert parts[4] == "0", out
            assert abs(float(parts[5]) - 15.0) < 1e-9, out

            # Type mismatch: passing [str] to [float] -> E0301
            p_bad = write_file(
                td,
                "float_seq_bad.spar",
                'pure fn take_f(xs: [float]) int { return len(xs) }\nrun {\n    _n = take_f(["a", "b"])\n}\n',
            )
            rb = run_cmd([SPAR_BIN, "check", p_bad])
            assert rb.returncode != 0 and "E0301" in (rb.stdout.decode() + rb.stderr.decode()), (
                f"expected E0301 for [str] -> [float]: {rb.stdout.decode()}{rb.stderr.decode()}"
            )
            return f"out={out} + E0301 on [str]->[float]"

        check("4. Native [float] literals, indexing, push, xs[i]=v, for-in, return & record field", t_float_sequences)

        # -----------------------------------------------------------------
        # 5. First-Class Anonymous Function Literals & Indirect Calls
        # -----------------------------------------------------------------
        def t_lambdas_and_higher_order():
            src = """allow stdout
allow alloc

pure fn named_double(x: int) int {
    return x * 2
}

fn apply_int(x: int, f: fn(int) int) int {
    return f(x)
}

fn combine_int(a: int, b: int, op: fn(int, int) int) int {
    return op(a, b)
}

fn apply_float(x: float, f: fn(float) float) float {
    return f(x)
}

fn run_void(x: int, cb: fn(int)) {
    cb(x)
}

fn make_adder() fn(int) int {
    return fn(x: int) int {
        return x + 100
    }
}

run {
    # Inline anonymous fn + named fn
    r1 = apply_int(5, fn(x: int) int { return (x * x) + 1 })
    r2 = apply_int(7, named_double)
    # Multi-parameter pure lambda
    r3 = combine_int(3, 4, pure fn(a: int, b: int) int { return (a * 10) + b })
    # Float lambda
    r4 = apply_float(4.0, pure fn(x: float) float { return x * 2.5 })
    # Local variable holding lambda + nested lambda
    local_f = fn(x: int) int {
        inner = fn(y: int) int { return y + 3 }
        return inner(x) * 2
    }
    r5 = local_f(4)
    # Returned fn value
    adder = make_adder()
    r6 = adder(23)
    # par_map with inline pure lambda
    pm = par_map([1, 2, 3, 4], pure fn(x: int) int { return x * 10 })
    r7 = pm[0] + pm[1] + pm[2] + pm[3]
    # Void lambda
    run_void(99, fn(v: int) { stdout_write("V=" + int_to_str(v) + "|") })
    print("{r1}|{r2}|{r3}|{r4}|{r5}|{r6}|{r7}")
}
"""
            _, rr, _ = build_and_run(td, "lambdas_all", src)
            assert rr.returncode == 0, f"rc={rr.returncode} stderr={rr.stderr.decode()}"
            out = rr.stdout.decode().strip()
            # V=99|26|14|34|10.0|14|123|100
            parts = out.split("|")
            assert parts[0] == "V=99", out
            assert parts[1] == "26", out
            assert parts[2] == "14", out
            assert parts[3] == "34", out
            assert abs(float(parts[4]) - 10.0) < 1e-9, out
            assert parts[5] == "14", out
            assert parts[6] == "123", out
            assert parts[7] == "100", out
            return f"all 8 lambda/HOF/par_map patterns ok ({out})"

        check("5a. Anonymous fn/pure fn literals, HOFs, void, float, nested & par_map", t_lambdas_and_higher_order)

        def t_lambdas_security_and_purity():
            # Non-pure lambda in par_map -> E0405
            p1 = write_file(
                td,
                "lam_par_impure.spar",
                "allow alloc\nrun {\n    _ys = par_map([1, 2], fn(x: int) int { return x * 2 })\n}\n",
            )
            r1 = run_cmd([SPAR_BIN, "check", p1])
            assert r1.returncode != 0 and "E0405" in (r1.stdout.decode() + r1.stderr.decode()), (
                f"expected E0405 on impure par_map lambda: {r1.stdout.decode()}{r1.stderr.decode()}"
            )

            # pure fn referencing impure lambda -> E0402
            p2 = write_file(
                td,
                "lam_pure_leak.spar",
                'allow stdout\nfn call_cb(f: fn(int) int) int { return f(1) }\npure fn bad_pure() int {\n    return call_cb(fn(x: int) int {\n        print("side")\n        return x\n    })\n}\nrun {}\n',
            )
            r2 = run_cmd([SPAR_BIN, "check", p2])
            assert r2.returncode != 0 and "E0402" in (r2.stdout.decode() + r2.stderr.decode()), (
                f"expected E0402 on pure fn using impure lambda: {r2.stdout.decode()}{r2.stderr.decode()}"
            )

            # Lambda calling fs_read without allow fs.read -> E0401
            p3 = write_file(
                td,
                "lam_cap_leak.spar",
                'run {\n    f = fn(p: str) int { return len(fs_read(p)) }\n    _n = f("/etc/hosts")\n}\n',
            )
            r3 = run_cmd([SPAR_BIN, "check", p3])
            assert r3.returncode != 0 and "E0401" in (r3.stdout.decode() + r3.stderr.decode()), (
                f"expected E0401 on unauthorized lambda: {r3.stdout.decode()}{r3.stderr.decode()}"
            )

            # Passing Secret through indirect fn pointer -> E0407
            p4 = write_file(
                td,
                "lam_sec_leak.spar",
                'allow alloc\nfn apply_s(s: Secret, f: fn(int) int) int { return f(s) }\nrun {\n    k = secret_new(8)\n    _r = apply_s(k, fn(x: int) int { return x })\n}\n',
            )
            r4 = run_cmd([SPAR_BIN, "check", p4])
            assert r4.returncode != 0 and "E0407" in (r4.stdout.decode() + r4.stderr.decode()), (
                f"expected E0407 passing Secret to indirect fn: {r4.stdout.decode()}{r4.stderr.decode()}"
            )
            return "E0405 (par_map), E0402 (pure), E0401 (cap), E0407 (Secret indirect)"

        check("5b. Lambda purity & capability enforcement (E0401/E0402/E0405/E0407)", t_lambdas_security_and_purity)

        # -----------------------------------------------------------------
        # 6. 4-Target Cross-Compilation of ALL 5 Features Together
        # -----------------------------------------------------------------
        def t_four_target_cross_compile():
            combo_src = """allow stdin
allow stdout
allow alloc

pure fn sum_floats(xs: [float]) float {
    s = 0.0
    for x in xs {
        s = s + x
    }
    return s
}

fn apply(x: int, f: fn(int) int) int {
    return f(x)
}

example combo_ex {
    sum_floats([1.5, 2.5]) == 4.0
    apply(6, pure fn(v: int) int { return v * 7 }) == 42
}

run {
    chunk = stdin_read_n(32)
    arena 16384 {
        b = bytes_new(256)
        bytes_push(b, 1)
        arena_reset()
    }
    xs: [float] = seq_new(4)
    push(xs, 1.5)
    push(xs, 2.5)
    tot = sum_floats(xs)
    ans = apply(len(chunk) + 6, pure fn(v: int) int { return v * 7 })
    print("{tot}|{ans}")
}
"""
            sp = write_file(td, "combo_v05.spar", combo_src)
            sizes = {}
            for tgt, ext in [
                ("aarch64", ".a64"),
                ("x86_64", ".x64"),
                ("macos-arm64", ".mac"),
                ("windows-x86_64", ".exe"),
            ]:
                out_p = os.path.join(td, f"combo{ext}")
                rb = run_cmd([SPAR_BIN, "build", sp, f"--target={tgt}", "-o", out_p])
                assert rb.returncode == 0, f"--target={tgt} failed:\n{rb.stdout.decode()}{rb.stderr.decode()}"
                sizes[tgt] = os.path.getsize(out_p)
                host_os = platform.system()
                host_arch = platform.machine().lower()
                if tgt == "aarch64":
                    verify_wx_elf(out_p, "AArch64")
                    if host_os == "Linux" and host_arch in ("aarch64", "arm64"):
                        rr = run_cmd([out_p], stdin_bytes=b"ab")
                        assert rr.returncode == 0 and rr.stdout.decode().strip().endswith("|56"), (
                            f"combo aarch64 output: {rr.stdout!r}"
                        )
                elif tgt == "x86_64":
                    verify_wx_elf(out_p, "X86-64")
                    if host_os == "Linux" and host_arch in ("x86_64", "amd64"):
                        rr = run_cmd([out_p], stdin_bytes=b"ab")
                        assert rr.returncode == 0 and rr.stdout.decode().strip().endswith("|56"), (
                            f"combo x86_64 output: {rr.stdout!r}"
                        )
                elif tgt == "macos-arm64":
                    verify_macho64(out_p)
                elif tgt == "windows-x86_64":
                    verify_pe64(out_p)
            return ", ".join(f"{k}={v} B" for k, v in sizes.items())

        check("6. 4-target cross-compile (aarch64/x86_64/macos-arm64/windows-x86_64) of all 5 features", t_four_target_cross_compile)

        # -----------------------------------------------------------------
        # 7. Round-15A P0 Red-Team Regressions (P0-1 .. P0-4)
        # -----------------------------------------------------------------
        def assert_diag_both_arches(name: str, src: str, expected_code: str):
            sp = write_file(td, f"{name}.spar", src)
            for tgt in ("aarch64", "x86_64"):
                out_p = os.path.join(td, f"{name}_{tgt}.bin")
                r = run_cmd([SPAR_BIN, "build", sp, f"--target={tgt}", "-o", out_p])
                combined = r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")
                assert r.returncode != 0 and expected_code in combined, (
                    f"{name} (--target={tgt}) expected {expected_code}, got rc={r.returncode}:\n{combined}"
                )

        def t_p0_1_fn_type_binding_and_jump_guards():
            cases = [
                ("p01_int_to_fn", "run {\n    f: fn(int) int = 123\n    _x = f(1)\n}\n", "E0301"),
                ("p01_str_to_fn", 'run {\n    f: fn(int) int = "abc"\n    _x = f(1)\n}\n', "E0301"),
                ("p01_reassign_int", "run {\n    f = fn(x: int) int { return x }\n    f = 123\n    _x = f(1)\n}\n", "E0301"),
                ("p01_fn_to_int_decl", "run {\n    x: int = fn(a: int) int { return a }\n    _y = x\n}\n", "E0301"),
                ("p01_fn_to_int_reassign", "run {\n    x = 1\n    x = fn(a: int) int { return a }\n    _y = x\n}\n", "E0301"),
                ("p01_cast_to_fn", "run {\n    f: fn(int) int = 123 as fn(int) int\n    _x = f(1)\n}\n", "E0301"),
                ("p01_fn_compound_add", "run {\n    f = fn(x: int) int { return x }\n    f += 1\n    _x = f(1)\n}\n", "E0301"),
                ("p01_fn_arith", "run {\n    f = fn(x: int) int { return x } + 1\n    _x = f\n}\n", "E0301"),
                ("p01_fn_ret_mismatch", "fn make() fn(int) int {\n    return 123\n}\nrun {}\n", "E0301"),
            ]
            for cname, csrc, ccode in cases:
                assert_diag_both_arches(cname, csrc, ccode)
            return f"{len(cases)} arbitrary-jump/fn-assign vectors rejected on aarch64+x86_64"

        check("7a. [P0-1] fn binding, reassign, cast, arith & return validation", t_p0_1_fn_type_binding_and_jump_guards)

        def t_p0_2_pure_fn_soundness():
            # Direct impure indirect call inside pure fn -> E0402
            assert_diag_both_arches(
                "p02_pure_calls_impure",
                "pure fn bad(f: fn(int) int) int {\n    return f(1)\n}\nrun {}\n",
                "E0402",
            )
            # Transitive impure indirect call via helper inside pure fn -> E0402
            assert_diag_both_arches(
                "p02_pure_transitive",
                "fn helper(g: fn(int) int) int {\n    return g(1)\n}\npure fn sneaky(f: fn(int) int) int {\n    return helper(f)\n}\nrun {}\n",
                "E0402",
            )
            # Passing impure fn where pure fn is required -> E0402
            assert_diag_both_arches(
                "p02_impure_to_pure_param",
                "pure fn need_pure(f: pure fn(int) int) int {\n    return f(1)\n}\nrun {\n    _r = need_pure(fn(x: int) int { return x })\n}\n",
                "E0402",
            )
            # Assigning impure fn to pure fn binding -> E0402
            assert_diag_both_arches(
                "p02_impure_to_pure_var",
                "run {\n    f: pure fn(int) int = fn(x: int) int { return x }\n    _r = f(1)\n}\n",
                "E0402",
            )
            # Purity subtyping: pure fn -> impure fn ALLOWED, pure fn calling pure fn ALLOWED
            src_ok = """allow stdout

pure fn run_pure(f: pure fn(int) int, x: int) int {
    return f(x)
}

fn run_any(f: fn(int) int, x: int) int {
    return f(x)
}

pure fn tri(x: int) int {
    return x * 3
}

run {
    a = run_pure(tri, 7)
    b = run_any(tri, 5)
    c = run_any(pure fn(x: int) int { return x + 10 }, 4)
    print("{a}|{b}|{c}")
}
"""
            _, rr, _ = build_and_run(td, "p02_purity_ok", src_ok)
            assert rr.returncode == 0 and rr.stdout.decode().strip() == "21|15|14", rr.stdout
            return "direct/transitive/param/var E0402 + pure->impure subtyping verified"

        check("7b. [P0-2] pure fn soundness on fn values & indirect calls", t_p0_2_pure_fn_soundness)

        def t_p0_3_fn_sig_void_arity_param_safety():
            cases = [
                ("p03_wrong_arity", "run {\n    f = fn(s: str) int { return len(s) }\n    _n = f()\n}\n", "E0311"),
                ("p03_wrong_arg_type", "run {\n    f = fn(s: str) int { return len(s) }\n    _n = f(123)\n}\n", "E0301"),
                ("p03_param_mismatch_inside", "fn apply(f: fn(str) int, x: int) int {\n    return f(x)\n}\nrun {}\n", "E0301"),
                (
                    "p03_param_mismatch_call",
                    "fn apply(f: fn(int) int, x: int) int {\n    return f(x)\n}\nrun {\n    _r = apply(fn(s: str) int { return len(s) }, 1)\n}\n",
                    "E0301",
                ),
                (
                    "p03_void_as_int_fn",
                    "fn apply(f: fn(int) int, x: int) int {\n    return f(x)\n}\nrun {\n    _r = apply(fn(x: int) { }, 1)\n}\n",
                    "E0301",
                ),
                (
                    "p03_void_res_to_int",
                    "run {\n    f: fn(int) = fn(x: int) { }\n    y: int = f(1)\n    _z = y\n}\n",
                    "E0301",
                ),
                (
                    "p03_unsup_ret_rec",
                    "record Pt {\n    x: int\n}\nrun {\n    f: fn(int) Pt = fn(a: int) Pt { return Pt(x: a) }\n    _p = f(1)\n}\n",
                    "E0301",
                ),
                (
                    "p03_unsup_ret_result",
                    'run {\n    f: fn(int) int ! str = fn(a: int) int ! str { return a }\n    _r = f(1)\n}\n',
                    "E0301",
                ),
                (
                    "p03_unsup_ret_nested_fn",
                    "run {\n    f: fn(int) fn(int) int = fn(a: int) fn(int) int { return fn(b: int) int { return b } }\n    _g = f(1)\n}\n",
                    "E0301",
                ),
            ]
            for cname, csrc, ccode in cases:
                assert_diag_both_arches(cname, csrc, ccode)

            # Indirect multi-arg float call works cleanly
            src_flt = """allow stdout

run {
    f = pure fn(a: float, b: float) float { return (a * b) + 1.5 }
    r = f(2.5, 4.0)
    print("{r}")
}
"""
            _, rr, _ = build_and_run(td, "p03_float_ind", src_flt)
            assert rr.returncode == 0 and abs(float(rr.stdout.decode().strip()) - 11.5) < 1e-9, rr.stdout
            return f"{len(cases)} arity/param/void/ret guards + indirect float call ok"

        check("7c. [P0-3] fn void/return/arity/param signature safety & float indirect", t_p0_3_fn_sig_void_arity_param_safety)

        def t_p0_4_arena_reset_cap_gates():
            assert_diag_both_arches("p04_no_alloc", "run {\n    arena_reset()\n}\n", "E0401")
            assert_diag_both_arches("p04_in_pure", "allow alloc\npure fn bad() {\n    arena_reset()\n}\nrun {}\n", "E0402")
            assert_diag_both_arches(
                "p04_in_parallel",
                "allow alloc\nrun {\n    parallel {\n        a = arena_reset()\n        b = 1\n    }\n    _x = a + b\n}\n",
                "E0503",
            )
            return "E0401 (no alloc), E0402 (pure fn), E0503 (parallel) on aarch64+x86_64"

        check("7d. [P0-4] arena_reset() capability, purity & parallel gates", t_p0_4_arena_reset_cap_gates)

        # -----------------------------------------------------------------
        # 8. Round-15A P1 Regressions (P1-1 .. P1-6) + P2-1
        # -----------------------------------------------------------------
        def t_p1_1_and_p2_1_lower_lambdas_methods_and_lines():
            src = """allow stdout

record Factory {
    bias: int

    fn make() pure fn(int) int {
        return pure fn(x: int) int {
            return x * 3
        }
    }

    fn passthrough(f: pure fn(int) int) fn(int) int {
        return f
    }
}

fn apply2(f: fn(int) int, v: int) int {
    return f(v)
}

run {
    fac = Factory(bias: 1)
    f = fac.make()
    g = fac.passthrough(f)
    r1 = g(7)
    r2 = apply2(fn(x: int) int {
        return x * 4
    }, 5)
    print("{r1}|{r2}")
}
"""
            _, rr, _ = build_and_run(td, "p11_method_ret", src)
            assert rr.returncode == 0 and rr.stdout.decode().strip() == "21|20", rr.stdout

            # P2-1: Multi-line lambda preserves exact line number for subsequent diagnostic
            src_ln = """run {
    f = fn(x: int) int {
        a = x + 1
        b = a * 2
        return b
    }
    _bad = nonexistent_symbol_line7
}
"""
            sp_ln = write_file(td, "p21_linenum.spar", src_ln)
            r_ln = run_cmd([SPAR_BIN, "check", sp_ln])
            out_ln = r_ln.stdout.decode() + r_ln.stderr.decode()
            assert r_ln.returncode != 0 and ":7:" in out_ln and "E0303" in out_ln, (
                f"expected exact line :7: E0303 after multi-line lambda, got:\n{out_ln}"
            )
            return "method returning pure fn(...) + multi-line lambda exact line :7:"

        check("8a. [P1-1/P2-1] lower_lambdas method return type & line numbers", t_p1_1_and_p2_1_lower_lambdas_methods_and_lines)

        def t_p1_2_stdin_read_n_arena_and_slab():
            # Arena budget enforcement: stdin_read_n(1024) inside arena 256 -> trap 104!
            src_oom = """allow stdin
allow alloc

run {
    arena 256 {
        _s = stdin_read_n(1024)
    }
}
"""
            _, rr_oom, _ = build_and_run(td, "p12_arena_oom", src_oom, stdin_bytes=b"hello")
            assert rr_oom.returncode == 104, f"expected trap 104 on arena budget overflow, got rc={rr_oom.returncode}"

            # Arena reclaim loop: 2000 * 64 B (> 128 KB) inside 4096 B arena via arena_reset()!
            src_loop = """allow stdin
allow stdout
allow alloc

run {
    tot = 0
    arena 4096 {
        for i in 0..2000 {
            arena_reset()
            s = stdin_read_n(64)
            tot += len(s)
        }
    }
    # Outside arena: 2000 calls via bump-slab (zero mmap churn)
    for i in 0..2000 {
        s2 = stdin_read_n(32)
        tot += len(s2)
    }
    print("{tot}")
}
"""
            _, rr_loop, _ = build_and_run(td, "p12_arena_loop", src_loop, stdin_bytes=b"abcde")
            assert rr_loop.returncode == 0 and rr_loop.stdout.decode().strip() == "5", (
                f"rc={rr_loop.returncode} out={rr_loop.stdout!r} err={rr_loop.stderr!r}"
            )
            return "arena trap 104 enforced + 2000x arena_reset + 2000x bump-slab ok"

        check("8b. [P1-2] stdin_read_n arena budget & bump-slab allocation", t_p1_2_stdin_read_n_arena_and_slab)

        def t_p1_3_example_scope_reset_and_stmts():
            src = """allow alloc

record Counter {
    v: int
}

choice Kind {
    Small
    Large
}

example first_scope {
    x = 10
    x += 5
    x -= 3
    x *= 2
    xs = [1, 2, 3]
    xs[1] = 20
    c = Counter(v: 7)
    c.v = 42
    x == 24
    xs[1] == 20
    c.v == 42
}

example second_scope_and_stmts {
    # Reuse same local name `x` with DIFFERENT type (str instead of int!)
    x = "hello"
    len(x) == 5
    k = Large
    res = 0
    match k {
        Small { res = 1 }
        Large { res = 9 }
    }
    check res == 9
    arena 4096 {
        b = bytes_new(64)
        bytes_push(b, 65)
        check len(b) == 1
    }
    defer { _d = 1 }
    res == 9
}

run {}
"""
            sp = write_file(td, "p13_examples.spar", src)
            rc = run_cmd([SPAR_BIN, "check", sp])
            assert rc.returncode == 0, f"spar check failed:\n{rc.stdout.decode()}{rc.stderr.decode()}"
            rt = run_cmd([SPAR_BIN, "test", sp])
            assert rt.returncode == 0 and "2 example block(s) passed" in rt.stdout.decode(), (
                f"spar test failed:\n{rt.stdout.decode()}{rt.stderr.decode()}"
            )
            return "per-example scope reset + +=/-=/*/xs[i]=/r.f=/match/arena/defer/check"

        check("8c. [P1-3] Per-example scope reset & full statement dispatch", t_p1_3_example_scope_reset_and_stmts)

        def t_p1_4_5_6_opt_float_sum_and_rec_fn():
            src = """allow stdout

pure fn quad(x: int) int {
    return x * 4
}

pure fn inc(x: int) int {
    return x + 1
}

record Handler {
    cb: pure fn(int) int
}

pure fn maybe_vec(flag: bool) [float]? {
    if flag {
        return [3.5, 4.5]
    }
    return none
}

run {
    # P1-4: [float]? optional `or`
    v1 = maybe_vec(false) or [1.5, 2.5]
    v2 = maybe_vec(true) or [0.5, 0.5]
    # P1-5: sum([float]) -> float
    s1 = sum(v1)
    s2 = sum(v2)
    # P1-6: record with fn field
    h = Handler(cb: quad)
    f1 = h.cb
    r1 = f1(6)
    h.cb = inc
    f2 = h.cb
    r2 = f2(6)
    print("{s1}|{s2}|{r1}|{r2}")
}
"""
            _, rr, _ = build_and_run(td, "p1456_all", src)
            assert rr.returncode == 0, f"rc={rr.returncode} err={rr.stderr.decode()}"
            parts = rr.stdout.decode().strip().split("|")
            assert len(parts) == 4 and abs(float(parts[0]) - 4.0) < 1e-9 and abs(float(parts[1]) - 8.0) < 1e-9, parts
            assert parts[2] == "24" and parts[3] == "7", parts

            # Cross-compile check for P1-4/P1-5/P1-6 to x86_64 + macos-arm64 + windows-x86_64
            sp = os.path.join(td, "p1456_all.spar")
            for tgt in ("x86_64", "macos-arm64", "windows-x86_64"):
                rb = run_cmd([SPAR_BIN, "build", sp, f"--target={tgt}", "-o", os.path.join(td, f"p1456_{tgt}")])
                assert rb.returncode == 0, f"{tgt} failed: {rb.stdout.decode()}{rb.stderr.decode()}"

            # P1-5 negative: sum([str]) -> E0301
            assert_diag_both_arches("p15_sum_str", 'run {\n    _s = sum(["a", "b"])\n}\n', "E0301")
            # P1-6 negative: impure fn / int into pure fn record field -> E0402 / E0301
            assert_diag_both_arches(
                "p16_rec_fn_impure",
                "record H {\n    cb: pure fn(int) int\n}\nrun {\n    _h = H(cb: fn(x: int) int { return x })\n}\n",
                "E0402",
            )
            assert_diag_both_arches(
                "p16_rec_fn_int",
                "record H {\n    cb: pure fn(int) int\n}\nrun {\n    _h = H(cb: 42)\n}\n",
                "E0301",
            )
            return "[float]? or + sum([float]) + sum([str])->E0301 + record fn field (4 targets)"

        check("8d. [P1-4/P1-5/P1-6] [float]? or, sum([float]), record fn fields", t_p1_4_5_6_opt_float_sum_and_rec_fn)

        # -----------------------------------------------------------------
        # 9. Round-15A P2 Regressions (P2-2, P2-4, P2-5)
        # -----------------------------------------------------------------
        def t_p2_2_4_5_seq_stdin_parmap():
            # P2-2: push & xs[i]=v element type validation
            p22_cases = [
                ("p22_push_f_int", "allow alloc\nrun {\n    xs = [1.5, 2.5]\n    push(xs, 1)\n}\n", "E0301"),
                ("p22_idx_f_str", 'run {\n    xs = [1.5, 2.5]\n    xs[0] = "bad"\n}\n', "E0301"),
                ("p22_push_s_int", 'allow alloc\nrun {\n    xs = ["a"]\n    push(xs, 123)\n}\n', "E0301"),
                ("p22_idx_s_flt", 'run {\n    xs = ["a"]\n    xs[0] = 3.14\n}\n', "E0301"),
                ("p22_push_i_str", 'allow alloc\nrun {\n    xs = [1, 2]\n    push(xs, "bad")\n}\n', "E0301"),
                ("p22_idx_i_flt", "run {\n    xs = [1, 2]\n    xs[0] = 3.14\n}\n", "E0301"),
                ("p22_push_empty_mixed", 'allow alloc\nrun {\n    xs = []\n    push(xs, 1)\n    push(xs, "bad")\n}\n', "E0301"),
                ("p22_push_typed_empty", 'allow alloc\nrun {\n    xs: [int] = []\n    push(xs, "bad")\n}\n', "E0301"),
            ]
            for cname, csrc, ccode in p22_cases:
                assert_diag_both_arches(cname, csrc, ccode)

            # P2-4: stdin_read_n argument type validation
            assert_diag_both_arches("p24_srn_str", 'allow stdin\nrun {\n    _s = stdin_read_n("bad")\n}\n', "E0301")
            assert_diag_both_arches("p24_srn_flt", "allow stdin\nrun {\n    _s = stdin_read_n(3.14)\n}\n", "E0301")
            assert_diag_both_arches(
                "p24_srn_sec",
                "allow stdin\nallow alloc\nrun {\n    k = secret_new(8)\n    _s = stdin_read_n(k)\n}\n",
                "E0407",
            )

            # P2-5: par_map with [float] works natively + rejects wrong element type
            src_pmf = """allow stdout
allow alloc

pure fn dbl_f(x: float) float {
    return x * 2.0
}

run {
    ys = par_map([1.5, 2.5, 3.5], dbl_f)
    s = sum(ys)
    print("{s}|{ys[0]}|{ys[2]}")
}
"""
            _, rr, _ = build_and_run(td, "p25_parmap_float", src_pmf)
            assert rr.returncode == 0, f"rc={rr.returncode} err={rr.stderr.decode()}"
            parts = rr.stdout.decode().strip().split("|")
            assert abs(float(parts[0]) - 15.0) < 1e-9 and abs(float(parts[1]) - 3.0) < 1e-9 and abs(float(parts[2]) - 7.0) < 1e-9, parts

            assert_diag_both_arches(
                "p25_parmap_mismatch",
                "allow alloc\npure fn dbl_f(x: float) float {\n    return x * 2.0\n}\nrun {\n    _ys = par_map([1, 2], dbl_f)\n}\n",
                "E0301",
            )
            return f"{len(p22_cases)} seq checks + 3 stdin_read_n checks + par_map([float]) ok"

        check("9. [P2-2/P2-4/P2-5] seq elem checks, stdin_read_n arg checks & par_map([float])", t_p2_2_4_5_seq_stdin_parmap)

        # -----------------------------------------------------------------
        # 10. Choice carrying 2-word Result payloads (Ok, Err, multi-field,
        #     >4 fields, leaf record-wrapped match, UAR Record & arena UAF)
        # -----------------------------------------------------------------
        def t_choice_result_payloads():
            src_cr = """allow stdout
allow alloc

record Item {
    x: int
    y: int
}

choice Box {
    Res(int ! str),
    Pair(int, int ! str, int),
    Big(int, int, int, int, int ! str, int),
    Empty
}

record Wrap {
    inner: Box
}

choice Holder {
    GotItem(Item ! str),
    GotStr(str ! str),
    None
}

fn mk_ok(v: int) int ! str {
    if v < 0 { fail "neg" }
    return v * 2
}

fn mk_item(v: int) Item ! str {
    if v < 0 { fail "bad_item" }
    return Item(x: v, y: v * 10)
}

fn make_box(v: int) Box {
    if v == 0 { return Empty }
    return Res(mk_ok(v))
}

fn make_pair(a: int, v: int, b: int) Box {
    return Pair(a, mk_ok(v), b)
}

fn make_big(v: int) Box {
    return Big(1, 2, 3, 4, mk_ok(v), 99)
}

fn make_holder_item(v: int) Holder {
    return GotItem(mk_item(v))
}

fn clobber_stack(n: int) int {
    a = n + 1
    b = a * 3
    c = b + 7
    d = c * 5
    if n <= 0 { return d }
    return clobber_stack(n - 1) + 1
}

pure fn leaf_wrap_match(w: Wrap, a: int, d: int) int {
    return match w.inner {
        Res(r) { a - d }
        Pair(p, r, q) { p + q }
        Big(a1, a2, a3, a4, r, a6) { a1 + a2 + a3 + a4 + a6 }
        Empty { 0 }
    }
}

fn make_arena_holder(v: int) Holder {
    arena 65536 {
        s = "ok_{v}"
        e = "err_{v}"
        r = mk_arena_str(v, s, e)
        return GotStr(r)
    }
}

fn mk_arena_str(v: int, ok_s: str, err_s: str) str ! str {
    if v < 0 { fail err_s }
    return ok_s
}

fn extract_box(b: Box) str {
    match b {
        Res(r) {
            x = r
            v = x catch e { return "err:{e}" }
            return "ok:{v}"
        }
        Pair(a, r, c) {
            v = r catch e { return "perr:{a}:{e}:{c}" }
            return "pok:{a}:{v}:{c}"
        }
        Big(a1, a2, a3, a4, r, a6) {
            v = r catch e { return "berr:{a1}:{a4}:{e}:{a6}" }
            return "bok:{a1}:{a4}:{v}:{a6}"
        }
        Empty { return "empty" }
    }
    return "none"
}

fn extract_holder(h: Holder) str {
    match h {
        GotItem(r) {
            it = r catch e { return "ierr:{e}" }
            return "iok:{it.x}:{it.y}"
        }
        GotStr(r) {
            s = r catch e { return "serr:{e}" }
            return "sok:{s}"
        }
        None { return "none" }
    }
    return "x"
}

run {
    s1 = extract_box(make_box(21))
    s2 = extract_box(make_box(-5))
    s3 = extract_box(make_box(0))
    s4 = extract_box(make_pair(7, 10, 9))
    s5 = extract_box(make_pair(7, -3, 9))
    s6 = extract_box(make_big(11))
    s7 = extract_box(make_big(-2))

    # P1-1: leaf pure fn matching record-wrapped choice with Result + 3 params
    w = Wrap(inner: make_box(5))
    lm = leaf_wrap_match(w, 50, 8)

    # P1-2 (UAR): choice carrying Result<Record, str> returned across fn + stack clobber
    hi_ok = make_holder_item(6)
    hi_err = make_holder_item(-1)
    _cl = clobber_stack(12)
    s8 = extract_holder(hi_ok)
    s9 = extract_holder(hi_err)

    # P1-2 (arena UAF): choice carrying Result<str, str> escaping arena on Ok & Err
    hs_ok = make_arena_holder(77)
    hs_err = make_arena_holder(-9)
    _cl2 = clobber_stack(12)
    s10 = extract_holder(hs_ok)
    s11 = extract_holder(hs_err)

    print("{s1}|{s2}|{s3}|{s4}|{s5}|{s6}|{s7}|{lm}|{s8}|{s9}|{s10}|{s11}")
}
"""
            _, rr, _ = build_and_run(td, "choice_res_payloads", src_cr)
            assert rr.returncode == 0, f"rc={rr.returncode} err={rr.stderr.decode()}"
            out = rr.stdout.decode().strip()
            expected = (
                "ok:42|err:neg|empty|pok:7:20:9|perr:7:neg:9|"
                "bok:1:4:22:99|berr:1:4:neg:99|42|iok:6:60|ierr:bad_item|sok:ok_77|serr:err_-9"
            )
            assert out == expected, f"expected {expected!r}, got {out!r}"

            # Also verify cross-target compilation for x86_64 and aarch64
            sp = write_file(td, "choice_res_xtarget.spar", src_cr)
            for tgt in ("aarch64", "x86_64"):
                ob = os.path.join(td, f"choice_res_{tgt}.bin")
                rb = run_cmd([SPAR_BIN, "build", f"--target={tgt}", sp, "-o", ob])
                assert rb.returncode == 0, f"target={tgt} build failed: {rb.stderr.decode()}"
                assert os.path.getsize(ob) > 0
            return f"Ok/Err/Pair/Big/Leaf/UAR/ArenaUAF verified ({out}) + aarch64/x86_64 emit OK"

        check("10. Choice carrying 2-word Result payloads (Ok/Err/Big/Leaf/UAR/ArenaUAF)", t_choice_result_payloads)

    print(f"\nSUMMARY: {passed} PASS, {failed} FAIL ({passed + failed} total)")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(run_suite())
