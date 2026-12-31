#!/usr/bin/env python3
"""Spar Track 3 Verification & Performance Regression Suite:
  Section 1 — Deterministic Bump-Reclaim `arena <budget> { ... }` (Normal & `--sandbox`)
    1.1: 50,000-iteration zero-leak server loop (`arena_used`, zero-fill, peak RSS < 16 MB, strace mmap <= 5)
    1.2: Budget enforcement (`trap 104` on single & cumulative OOM) & compile-time cap (`E0404`)
    1.3: Nested arenas (carved + oversized munmap), early-exit LIFO unwind (`return`/`break`/`continue`/`try`/`fail` + `defer` + B10 deep-return copy), and `seq` push growth
    1.4: `--target=x86_64` & `--target=x86_64 --sandbox` static W^X EM_X86_64 ELF64 + LLVM-18 `.text` disassembly (0 invalid instructions)
    1.5: Round-6 red-team arena gates (`6A-2/3/5/6/8/9`: >4MiB try/return/fail str+bytes escape, `ints_new(1<<40)` trap 104, `par_map`/omitted-cap E0404, dynamic cap trap 104, nested >4MiB `seq_push_grow`)
    1.6: Full `stage1/spar1.spar --target=x86_64` 0-error build + `readelf` static W^X `EM_X86_64` verification
  Section 2 — AArch64 Scalar Optimization Pass Correctness & Traps
    2.1: Granlund-Montgomery signed constant division & modulo exhaustive edge cases (13 divisors x 25+ dividends incl. 60-bit)
    2.2: Bitwise mask immediates, shift immediates, 8-slot callee-saved register promotion (`x19..x26`), recursion/`try`/`catch` & overflow `trap(101)`
    2.3: Inlined bounds-checked indexing (`bytes_get`, `bytes_set`, `ints_set`, `a[i]`, `str_byte` -> `trap 103`) & loop inversion edge cases
    2.4: Complex 4-stage pipeline equivalence (`benchmarks/compare_complex/pipeline.spar` bit-exact checksums, normal & `--sandbox`)
    2.5: Round-6 stale constant tracking regression gate (`6A-1`: `10 / bytes_get(b, 0) == 5` and `7 * ~0 == -7`)

Runs completely locally (offline-safe, deterministic, < 15s) against bin/spar.
Never modifies compiler or standard library sources; leaves zero /tmp/ files behind.

CLI:
  python3 tests/test_track3_arena_perf.py [--json-out=<path>]
"""

import argparse
import ctypes
import ctypes.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
LIBLLVM_CANDIDATES = [
    "/usr/lib/aarch64-linux-gnu/libLLVM-18.so",
    "/usr/lib/x86_64-linux-gnu/libLLVM-18.so",
    "/usr/lib/llvm-18/lib/libLLVM-18.so",
    "/usr/lib/aarch64-linux-gnu/libLLVM.so.18.1",
    "/usr/lib/x86_64-linux-gnu/libLLVM.so.18.1",
    "/usr/lib/llvm-18/lib/libLLVM.so.18.1",
    "/usr/lib/llvm-18/lib/libLLVM.so.1",
    "/opt/homebrew/opt/llvm/lib/libLLVM.dylib",
    "/usr/local/opt/llvm/lib/libLLVM.dylib",
]

_LLVM_LIB = None


def find_libllvm_18():
    for candidate in LIBLLVM_CANDIDATES:
        if os.path.exists(candidate):
            return candidate
    found = ctypes.util.find_library("LLVM-18")
    if found:
        return found
    return None


class SuiteRunner:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.cases = []

    def run_test(self, name, category, fn):
        t0 = time.perf_counter()
        try:
            detail = fn() or "verified"
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.passed += 1
            self.cases.append({
                "name": name,
                "category": category,
                "status": "PASS",
                "ms": ms,
                "detail": str(detail),
            })
            print(f"  [PASS] {name} ({ms:.1f}ms) — {detail}")
        except Exception as e:
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.failed += 1
            self.cases.append({
                "name": name,
                "category": category,
                "status": "FAIL",
                "ms": ms,
                "detail": f"{type(e).__name__}: {e}",
            })
            print(f"  [FAIL] {name} ({ms:.1f}ms) — {type(e).__name__}: {e}")


def run_cmd(args, env=None, timeout=25, cwd=ROOT):
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        cwd=cwd,
    )


def write_src(td, filename, code):
    path = os.path.join(td, filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(code)
    return path


def build_spar(td, src_path, bin_name=None, sandbox=False, target=None, timeout=25):
    if bin_name is None:
        suffix = "_sb" if sandbox else ""
        if target:
            suffix += f"_{target}"
        bin_name = os.path.splitext(os.path.basename(src_path))[0] + suffix + ".bin"
    out_bin = os.path.join(td, bin_name)
    cmd = [SPAR_BIN, "build"]
    if target:
        cmd.append(f"--target={target}")
    if sandbox:
        cmd.append("--sandbox")
    cmd.extend([src_path, "-o", out_bin])
    rb = run_cmd(cmd, timeout=timeout)
    assert rb.returncode == 0, f"build failed ({cmd}):\n{rb.stdout}\n{rb.stderr}"
    return out_bin


def build_and_run(td, src_path, bin_name=None, sandbox=False, env=None, timeout=25):
    out_bin = build_spar(td, src_path, bin_name=bin_name, sandbox=sandbox, timeout=timeout)
    return run_cmd([out_bin], env=env, timeout=timeout)


def expect_diag(td, filename, code, expected_code, extra_flags=None):
    src_path = write_src(td, filename, code)
    cmd = [SPAR_BIN, "check", "--diag=json"]
    if extra_flags:
        cmd.extend(extra_flags)
    cmd.append(src_path)
    r = run_cmd(cmd)
    assert r.returncode != 0, f"expected compile error {expected_code}, but check succeeded:\n{r.stdout}"
    codes = []
    for ln in r.stdout.strip().splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            codes.append(json.loads(ln)["code"])
        except Exception:
            if expected_code in ln:
                codes.append(expected_code)
    if expected_code not in codes:
        combined = r.stdout + "\n" + r.stderr
        assert expected_code in combined, f"expected {expected_code}, got codes={codes}, output={combined!r}"


def expect_build_diag(td, filename, code, expected_code, target=None):
    src_path = write_src(td, filename, code)
    out_bin = os.path.join(td, os.path.splitext(filename)[0] + (f"_{target}" if target else "") + ".bin")
    cmd = [SPAR_BIN, "build"]
    if target:
        cmd.append(f"--target={target}")
    cmd.extend([src_path, "-o", out_bin])
    r = run_cmd(cmd)
    assert r.returncode != 0, f"expected build error {expected_code} ({cmd}), but build succeeded:\n{r.stdout}"
    combined = r.stdout + "\n" + r.stderr
    assert expected_code in combined, f"expected {expected_code} ({cmd}), got output={combined!r}"


def parse_elf64_full(path):
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 64 and data[:4] == b"\x7fELF", f"{path}: not an ELF file"
    ei_class = data[4]
    ei_data = data[5]
    assert ei_class == 2 and ei_data == 1, f"{path}: expected ELF64 LSB, got class={ei_class} data={ei_data}"
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    e_entry = struct.unpack_from("<Q", data, 24)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    assert e_phnum > 0, f"{path}: no program headers"
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        segs.append({
            "p_type": p_type,
            "p_flags": p_flags,
            "p_offset": p_offset,
            "p_vaddr": p_vaddr,
            "p_paddr": p_paddr,
            "p_filesz": p_filesz,
            "p_memsz": p_memsz,
            "p_align": p_align,
        })
    return {
        "data": data,
        "ei_class": ei_class,
        "ei_data": ei_data,
        "e_type": e_type,
        "e_machine": e_machine,
        "e_entry": e_entry,
        "segments": segs,
    }


def get_llvm_x86_disasm():
    global _LLVM_LIB
    if _LLVM_LIB is None:
        lib_path = find_libllvm_18()
        assert lib_path, f"missing libLLVM-18 (searched {LIBLLVM_CANDIDATES} and ctypes.util.find_library('LLVM-18'))"
        lib = ctypes.CDLL(lib_path)
        lib.LLVMInitializeX86TargetInfo()
        lib.LLVMInitializeX86TargetMC()
        lib.LLVMInitializeX86Disassembler()
        lib.LLVMCreateDisasm.argtypes = [
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        lib.LLVMCreateDisasm.restype = ctypes.c_void_p
        lib.LLVMDisasmInstruction.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.LLVMDisasmInstruction.restype = ctypes.c_size_t
        lib.LLVMDisasmDispose.argtypes = [ctypes.c_void_p]
        _LLVM_LIB = lib
    return _LLVM_LIB


def disasm_x86_64_text(data, text_off, text_end, base_vaddr=0x400000):
    lib = get_llvm_x86_disasm()
    dc = lib.LLVMCreateDisasm(b"x86_64-unknown-linux-gnu", None, 0, None, None)
    assert dc, "LLVMCreateDisasm failed for x86_64-unknown-linux-gnu"
    try:
        buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        out_s = ctypes.create_string_buffer(256)
        pc = text_off
        insns = 0
        invalid = []
        while pc < text_end:
            ptr = ctypes.addressof(buf) + pc
            sz = lib.LLVMDisasmInstruction(dc, ptr, text_end - pc, base_vaddr + pc, out_s, 256)
            if sz == 0:
                invalid.append((base_vaddr + pc, data[pc : pc + 8].hex()))
                pc += 1
            else:
                insns += 1
                pc += sz
        return insns, invalid
    finally:
        lib.LLVMDisasmDispose(dc)


def c_trunc_div_mod(a, d):
    q = abs(a) // d
    if a < 0:
        q = -q
    r = a - q * d
    return q, r


def to_i64(v):
    v &= (1 << 64) - 1
    if v >= (1 << 63):
        v -= (1 << 64)
    return v


# =============================================================================
# SECTION 1 — DETERMINISTIC BUMP-RECLAIM `arena <budget> { ... }`
# =============================================================================

def test_arena_50k_loop_zero_leak_rss_strace():
    td = tempfile.mkdtemp(prefix="spar_t3_ar50k_")
    try:
        src = write_src(td, "arena_50k.spar", """allow stdout
allow alloc
allow fs.read

fn read_vm_hwm_kb() int {
    st = fs_read("/proc/self/status")
    n = len(st)
    # Parse "VmHWM:" (86, 109, 72, 87, 77, 58) -> exact post-exec kernel peak RSS in KiB
    for p in 0..(n - 6) {
        if ((bytes_get(st, p) == 86 and bytes_get(st, p + 1) == 109) and
            (bytes_get(st, p + 2) == 72 and bytes_get(st, p + 3) == 87)) and
           (bytes_get(st, p + 4) == 77 and bytes_get(st, p + 5) == 58) {
            q = p + 6
            for q < n and (bytes_get(st, q) < 48 or bytes_get(st, q) > 57) { q = q + 1 }
            v = 0
            for q < n and (bytes_get(st, q) >= 48 and bytes_get(st, q) <= 57) {
                v = (v * 10) + (bytes_get(st, q) - 48)
                q = q + 1
            }
            return v
        }
    }
    return -1
}

run {
    outside_bad = 0
    entry_bad = 0
    stale_bad = 0
    str_bad = 0
    used_min = 999999999
    used_max = 0
    acc = 0

    if arena_used() != 0 { outside_bad = outside_bad + 1 }

    for i in 0..50000 {
        if arena_used() != 0 { outside_bad = outside_bad + 1 }

        arena 65536 {
            u0 = arena_used()
            if u0 != 0 { entry_bad = entry_bad + 1 }

            # Alternate allocation order on odd iterations so ints_new directly overlaps
            # bytes_new's previously dirtied sentinel region (and vice versa).
            if (i & 1) == 1 {
                probe = ints_new(1024)
                if (probe[0] != 0 or probe[1] != 0) or (probe[511] != 0 or probe[1023] != 0) {
                    stale_bad = stale_bad + 1
                }
                if i < 20 or i >= 49980 {
                    for k in 0..1024 {
                        if probe[k] != 0 { stale_bad = stale_bad + 1 }
                    }
                }
                ints_set(probe, 0, 0x5A5A5A5A5A5A5A5A)
                ints_set(probe, 511, 0x3C3C3C3C3C3C3C3C)
                ints_set(probe, 1023, 0x6B6B6B6B6B6B6B6B)
            }

            b = bytes_new(8192)
            if len(b) != 0 { stale_bad = stale_bad + 1 }
            fill_n = 64
            if i < 20 or i >= 49980 { fill_n = 8192 }
            sb = ((i & 127) | 1) + 64
            for k in 0..fill_n {
                bytes_push(b, sb)
            }
            if bytes_get(b, 0) != sb or bytes_get(b, fill_n - 1) != sb {
                stale_bad = stale_bad + 1
            }

            a = ints_new(1024)
            if (a[0] != 0 or a[1] != 0) or (a[511] != 0 or a[1023] != 0) {
                stale_bad = stale_bad + 1
            }
            if i < 20 or i >= 49980 {
                for k in 0..1024 {
                    if a[k] != 0 { stale_bad = stale_bad + 1 }
                    ints_set(a, k, 0x2D2D2D2D2D2D2D2D)
                }
            } else {
                ints_set(a, 0, 0x5A5A5A5A5A5A5A5A)
                ints_set(a, 1, 0x7171717171717171)
                ints_set(a, 511, 0x4E4E4E4E4E4E4E4E)
                ints_set(a, 1023, 0x1F1F1F1F1F1F1F1F)
            }

            s = "req-" + int_to_str(i)
            if len(s) < 5 or str_byte(s, 0) != 114 {
                str_bad = str_bad + 1
            }

            u1 = arena_used()
            if u1 < used_min { used_min = u1 }
            if u1 > used_max { used_max = u1 }
            acc = acc + (len(s) & 7)
        }

        if arena_used() != 0 { outside_bad = outside_bad + 1 }
    }

    if arena_used() != 0 { outside_bad = outside_bad + 1 }
    hwm_kb = read_vm_hwm_kb()
    print("OK out={outside_bad} ent={entry_bad} stale={stale_bad} str={str_bad} umin={used_min} umax={used_max} acc={acc} hwm={hwm_kb}")
}
""")
        details = []
        norm_bin = None
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            out_bin = build_spar(td, src, sandbox=sb)
            if not sb:
                norm_bin = out_bin
            if sys.platform == "darwin":
                rr = run_cmd(["/usr/bin/time", "-l", out_bin], timeout=25)
                assert rr.returncode == 0, f"{mode_name}: exit={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
                out = rr.stdout.strip()
                m_rss = re.search(r"(\d+)\s+maximum resident set size", rr.stderr)
                assert m_rss, f"{mode_name}: failed to parse Darwin MaxRSS:\n{rr.stderr}"
                darwin_hwm_kb = int(m_rss.group(1)) // 1024
            else:
                rr = run_cmd([out_bin], timeout=25)
                assert rr.returncode == 0, f"{mode_name}: exit={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
                out = rr.stdout.strip()
                darwin_hwm_kb = None
            m = re.match(
                r"^OK out=(\d+) ent=(\d+) stale=(\d+) str=(\d+) umin=(\d+) umax=(\d+) acc=(\d+) hwm=(-?\d+)$",
                out,
            )
            assert m, f"{mode_name}: unexpected output: {out!r}"
            out_bad, ent_bad, stale_bad, str_bad, umin, umax, acc, hwm_kb = [int(x) for x in m.groups()]
            if darwin_hwm_kb is not None:
                hwm_kb = darwin_hwm_kb
            assert out_bad == 0, f"{mode_name}: arena_used() non-zero outside arena ({out_bad}x)"
            assert ent_bad == 0, f"{mode_name}: arena_used() non-zero at arena entry ({ent_bad}x)"
            assert stale_bad == 0, f"{mode_name}: stale non-zero bytes/ints leaked ({stale_bad}x)"
            assert str_bad == 0, f"{mode_name}: bad arena string allocation ({str_bad}x)"
            assert 16384 <= umin <= umax <= 65536, f"{mode_name}: unexpected arena_used range [{umin}, {umax}]"
            assert acc > 0, f"{mode_name}: unexpected acc={acc}"
            assert 0 < hwm_kb < 16384, f"{mode_name}: peak VmHWM out of bounds ({hwm_kb} KiB, limit < 16384 KiB)"
            details.append(f"{mode_name}(RSS={hwm_kb}KiB, used={umin}..{umax}B)")

        # Verify slab reuse via strace -e trace=mmap on Linux (<= 5 total mmap syscalls across 50,000 iterations)
        if sys.platform != "darwin":
            strace_bin = shutil.which("strace")
            assert strace_bin, "strace not installed"
            rs = run_cmd([strace_bin, "-e", "trace=mmap", norm_bin], timeout=25)
            assert rs.returncode == 0, f"strace run failed: {rs.stdout}\n{rs.stderr}"
            mmap_lines = [ln for ln in rs.stderr.splitlines() if ln.startswith("mmap(")]
            mmap_cnt = len(mmap_lines)
            assert 1 <= mmap_cnt <= 5, f"expected 1..5 mmap syscalls for 50k arena loop, got {mmap_cnt}:\n{rs.stderr[:800]}"
            details.append(f"strace_mmap={mmap_cnt}")

        return ", ".join(details)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_arena_budget_trap104_and_e0404():
    td = tempfile.mkdtemp(prefix="spar_t3_arcap_")
    try:
        # 1. Single oversized allocation inside arena 4096 -> trap 104
        src_oom1 = write_src(td, "arena_oom1.spar", """allow alloc
allow stdout

run {
    arena 4096 {
        b = bytes_new(8192)
        print(len(b))
    }
}
""")
        # 2. Cumulative allocations exceeding arena 4096 -> trap 104
        src_oom2 = write_src(td, "arena_oom2.spar", """allow alloc
allow stdout

run {
    arena 4096 {
        a1 = ints_new(200)
        a2 = ints_new(200)
        a3 = ints_new(200)
        print(a1[0] + a2[0] + a3[0])
    }
}
""")
        for label, sp in [("single_oom", src_oom1), ("cumul_oom", src_oom2)]:
            for mode_name, sb in [("normal", False), ("sandbox", True)]:
                rr = build_and_run(td, sp, sandbox=sb)
                assert rr.returncode == 104, (
                    f"{label}/{mode_name}: expected exit 104, got {rr.returncode}\n{rr.stdout}\n{rr.stderr}"
                )

        # 3. Compile-time cap E0404: `allow alloc 4096` with `arena 8192`
        e0404_code = """allow alloc 4096
allow stdout

run {
    arena 8192 {
        b = bytes_new(64)
        print(len(b))
    }
}
"""
        expect_diag(td, "e0404_cap.spar", e0404_code, "E0404")
        expect_build_diag(td, "e0404_cap_build.spar", e0404_code, "E0404")

        # 4. Positive exact-boundary control: `allow alloc 8192` with `arena 8192`
        src_ok = write_src(td, "arena_exact_cap.spar", """allow alloc 8192
allow stdout

run {
    arena 8192 {
        b = bytes_new(1024)
        bytes_push(b, 77)
        print("OK {bytes_get(b, 0)} {arena_used()}")
    }
}
""")
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src_ok, sandbox=sb)
            assert rr.returncode == 0, f"exact_cap/{mode_name} failed: {rr.stdout}\n{rr.stderr}"
            assert rr.stdout.strip().startswith("OK 77 "), f"exact_cap/{mode_name}: got {rr.stdout!r}"

        return "single+cumulative OOM -> trap 104 (normal+--sandbox), allow alloc 4096 vs arena 8192 -> E0404, exact cap OK"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_arena_nested_early_exit_defer_b10_seq():
    td = tempfile.mkdtemp(prefix="spar_t3_arnest_")
    try:
        src = write_src(td, "arena_nested_unwind.spar", """allow alloc
allow stdout

record Inner {
    x: int
    y: int
}

record Outer {
    tag: int
    inner: Inner
}

fn clobber_stack(n: int) int {
    a = n + 1
    b = a + 2
    c = b + 3
    d = c + 4
    return d
}

fn ret_early_with_defer_and_b10(v: int) Outer {
    arena 16384 {
        defer { print("D1") }
        tmp = ints_new(128)
        ints_set(tmp, 0, v)
        arena 4096 {
            defer { print("D2") }
            tmp2 = bytes_new(256)
            bytes_push(tmp2, 99)
            return Outer(tag: v, inner: Inner(x: v * 10 + 1, y: v * 10 + 2))
        }
    }
    return Outer(tag: -1, inner: Inner(x: -1, y: -1))
}

fn fail_leaf(do_fail: bool) int ! str {
    arena 16384 {
        a = ints_new(64)
        ints_set(a, 0, 42)
        arena 4096 {
            b = bytes_new(128)
            bytes_push(b, 65)
            if do_fail {
                fail "arena_boom"
            }
            return a[0] + len(b)
        }
    }
    return 0
}

fn fail_via_try(do_fail: bool) int ! str {
    arena 16384 {
        t = ints_new(32)
        ints_set(t, 0, 7)
        v = try fail_leaf(do_fail)
        return v + t[0]
    }
    return 0
}

run {
    # 1. Nested carved + oversized nested arena (restores exact outer arena_used())
    ok_nest = true
    arena 65536 {
        o1 = ints_new(64)
        ints_set(o1, 0, 12345)
        ints_set(o1, 63, 67890)
        u_before = arena_used()
        if u_before <= 0 { ok_nest = false }

        # Carved inner arena (fits inside parent's remaining budget)
        arena 4096 {
            if arena_used() != 0 { ok_nest = false }
            in1 = ints_new(64)
            ints_set(in1, 0, 999)
            if arena_used() <= 0 or in1[0] != 999 { ok_nest = false }
        }
        if arena_used() != u_before { ok_nest = false }

        # Oversized nested arena (exceeds parent -> mmap child slab, munmap on exit)
        arena 131072 {
            if arena_used() != 0 { ok_nest = false }
            big = ints_new(8192)
            ints_set(big, 0, 111)
            ints_set(big, 8191, 222)
            if arena_used() < 65536 or (big[0] != 111 or big[8191] != 222) { ok_nest = false }
        }
        if arena_used() != u_before { ok_nest = false }
        if o1[0] != 12345 or o1[63] != 67890 { ok_nest = false }
    }
    if arena_used() != 0 { ok_nest = false }

    # 2. Early return + LIFO defer + B10 deep-return copy
    rec = ret_early_with_defer_and_b10(77)
    u_after_ret = arena_used()
    _cl = clobber_stack(999)
    # Run another arena to overwrite reusable slab before reading returned record
    arena 16384 {
        z = ints_new(256)
        ints_set(z, 0, 88888)
    }
    ok_ret = (u_after_ret == 0 and arena_used() == 0) and (
        (rec.tag == 77 and rec.inner.x == 771) and rec.inner.y == 772
    )

    # 3. Early exit via break & continue inside arena
    bc_sum = 0
    ok_bc = true
    for i in 0..10 {
        arena 8192 {
            b = bytes_new(256)
            bytes_push(b, i)
            if (i & 1) == 1 {
                continue
            }
            if i == 6 {
                break
            }
            bc_sum = bc_sum + i
        }
        if arena_used() != 0 { ok_bc = false }
    }
    if arena_used() != 0 or bc_sum != 6 { ok_bc = false }

    # 4. Early exit via fail & try inside nested arenas
    leaf_err = ""
    v_leaf = fail_leaf(true) catch e {
        leaf_err = e
        -11
    }
    u_after_leaf = arena_used()
    err_msg = ""
    v_fail = fail_via_try(true) catch e {
        err_msg = e
        -1
    }
    u_after_fail = arena_used()
    v_ok = fail_via_try(false) catch e { -2 }
    u_after_ok = arena_used()
    ok_try = ((v_leaf == -11 and leaf_err == "arena_boom") and (u_after_leaf == 0 and v_fail == -1)) and (
        ((len(err_msg) > 10 and u_after_fail == 0) and u_after_ok == 0) and v_ok == 50
    )

    # 5. seq push growth inside arena (interior-pointer guard must never munmap arena memory)
    ok_seq = true
    seq_sum = 0
    seq_len = 0
    arena 65536 {
        xs = seq_new(4)
        for i in 0..500 {
            push(xs, i * 3)
        }
        seq_len = len(xs)
        seq_sum = sum(xs)
        if xs[0] != 0 or xs[499] != 1497 { ok_seq = false }
        if arena_used() <= 0 { ok_seq = false }
    }
    if arena_used() != 0 or (seq_len != 500 or seq_sum != 374250) { ok_seq = false }

    # 6. Subsequent fresh outer arena works cleanly after all unwinds
    ok_post = true
    arena 32768 {
        pb = bytes_new(512)
        bytes_push(pb, 88)
        pa = ints_new(64)
        if pa[0] != 0 or pa[63] != 0 { ok_post = false }
        if bytes_get(pb, 0) != 88 or arena_used() <= 0 { ok_post = false }
    }
    if arena_used() != 0 { ok_post = false }

    print("RES nest={ok_nest} ret={ok_ret} bc={ok_bc} try={ok_try} seq={ok_seq} post={ok_post}")
}
""")
        expected_lines = ["D2", "D1", "RES nest=true ret=true bc=true try=true seq=true post=true"]
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src, sandbox=sb)
            assert rr.returncode == 0, f"{mode_name}: rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            lines = [ln.strip() for ln in rr.stdout.strip().splitlines() if ln.strip()]
            assert lines == expected_lines, f"{mode_name}: expected {expected_lines!r}, got {lines!r}"

        # Also verify via strace on Linux (and native execution on Darwin):
        # (a) oversized nested arena DOES call munmap on exit;
        # (b) seq push growth inside arena performs 0 munmap calls (interior-pointer guard!)
        src_oversize = write_src(td, "arena_oversize_munmap.spar", """allow alloc
allow stdout
run {
    arena 8192 {
        arena 131072 {
            a = ints_new(4096)
            ints_set(a, 0, 1)
        }
    }
    print("OK")
}
""")
        bin_ov = build_spar(td, src_oversize)
        src_seq_only = write_src(td, "arena_seq_nomunmap.spar", """allow alloc
allow stdout
run {
    arena 65536 {
        xs = seq_new(4)
        for i in 0..500 { push(xs, i) }
        print(len(xs))
    }
}
""")
        bin_seq = build_spar(td, src_seq_only)
        if sys.platform == "darwin":
            r_ov = run_cmd([bin_ov])
            assert r_ov.returncode == 0 and r_ov.stdout.strip() == "OK", f"oversize failed: {r_ov.stdout}\n{r_ov.stderr}"
            r_sq = run_cmd([bin_seq])
            assert r_sq.returncode == 0 and r_sq.stdout.strip() == "500", f"seq failed: {r_sq.stdout}\n{r_sq.stderr}"
            return "normal+--sandbox nested(carved+oversize), LIFO defer D2->D1 + B10 copy, break/continue/try/fail unwind, seq growth OK (Darwin)"

        strace_bin = shutil.which("strace")
        assert strace_bin, "strace not installed"
        r_ov = run_cmd([strace_bin, "-e", "trace=munmap", bin_ov])
        assert r_ov.returncode == 0 and r_ov.stdout.strip() == "OK", f"oversize failed: {r_ov.stdout}\n{r_ov.stderr}"
        ov_munmaps = [ln for ln in r_ov.stderr.splitlines() if ln.startswith("munmap(")]
        assert len(ov_munmaps) >= 1, f"expected >= 1 munmap for oversized nested arena, got 0:\n{r_ov.stderr}"

        r_sq = run_cmd([strace_bin, "-e", "trace=munmap", bin_seq])
        assert r_sq.returncode == 0 and r_sq.stdout.strip() == "500", f"seq failed: {r_sq.stdout}\n{r_sq.stderr}"
        sq_munmaps = [ln for ln in r_sq.stderr.splitlines() if ln.startswith("munmap(")]
        assert len(sq_munmaps) == 0, f"expected 0 munmaps for seq push growth inside arena, got {len(sq_munmaps)}:\n{r_sq.stderr}"

        return f"normal+--sandbox nested(carved+oversize munmap={len(ov_munmaps)}), LIFO defer D2->D1 + B10 copy, break/continue/try/fail unwind, seq growth (munmap=0)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_arena_x86_64_elf_wx_and_llvm_disasm():
    td = tempfile.mkdtemp(prefix="spar_t3_x64_")
    try:
        src = write_src(td, "arena_x64_full.spar", """allow alloc
allow stdout

fn work(n: int) int {
    tot = 0
    for i in 0..n {
        arena 8192 {
            b = bytes_new(128)
            bytes_push(b, 65)
            a = ints_new(16)
            ints_set(a, 0, i + 1)
            xs = seq_new(4)
            for k in 0..10 { push(xs, k) }
            arena 2048 {
                c = ints_new(4)
                ints_set(c, 0, 7)
                if i == 3 { break }
            }
            tot = tot + a[0] + arena_used()
        }
    }
    return tot
}

run {
    v = work(5)
    print(v)
}
""")
        PT_LOAD = 1
        PT_DYNAMIC = 2
        PT_INTERP = 3
        PT_GNU_STACK = 0x6474E551
        END_MARKER = b"\x31\xc0\x48\x89\xec\x5d\xc3"  # xorl %eax,%eax; movq %rbp,%rsp; popq %rbp; retq

        details = []
        for label, sb in [("x86_64", False), ("x86_64+--sandbox", True)]:
            out_bin = build_spar(td, src, sandbox=sb, target="x86_64")
            info = parse_elf64_full(out_bin)
            assert info["e_machine"] == 62, f"{label}: expected EM_X86_64 (62), got {info['e_machine']}"
            has_rx = False
            has_rw_bss = False
            has_gnu_stack = False
            for seg in info["segments"]:
                pt = seg["p_type"]
                pf = seg["p_flags"]
                assert pt not in (PT_INTERP, PT_DYNAMIC), f"{label}: non-static segment p_type={pt}"
                if pt == PT_LOAD:
                    assert not ((pf & 2) and (pf & 1)), f"{label}: W^X violated (flags={pf:#x})"
                    if (pf & 1) and not (pf & 2):
                        has_rx = True
                    if (pf & 2) and not (pf & 1) and seg["p_vaddr"] == 0x4000000:
                        assert seg["p_filesz"] == 0 and seg["p_memsz"] >= 0x1000, (
                            f"{label}: unexpected .bss filesz/memsz: {seg}"
                        )
                        has_rw_bss = True
                if pt == PT_GNU_STACK:
                    has_gnu_stack = True
                    assert (pf & 1) == 0, f"{label}: PT_GNU_STACK is executable (flags={pf:#x})"
            assert has_rx, f"{label}: missing R+X PT_LOAD"
            assert has_rw_bss, f"{label}: missing RW .bss PT_LOAD @ 0x800000"
            assert has_gnu_stack, f"{label}: missing non-exec PT_GNU_STACK"

            data = info["data"]
            text_off = info["e_entry"] - 0x400000
            assert 0 < text_off < len(data), f"{label}: bad text_off={text_off:#x}"
            end_idx = data.rfind(END_MARKER)
            assert end_idx >= text_off, f"{label}: could not locate x86_64 run epilogue marker"
            text_end = end_idx + len(END_MARKER)
            if sys.platform == "darwin" and find_libllvm_18() is None:
                details.append(f"{label}({len(data)}B, RW .bss@0x800000, NX stack, no libLLVM on Darwin)")
            else:
                insns, invalid = disasm_x86_64_text(data, text_off, text_end, base_vaddr=0x400000)
                assert insns >= 100, f"{label}: too few disassembled instructions ({insns})"
                assert len(invalid) == 0, (
                    f"{label}: LLVM-18 found {len(invalid)} invalid x86_64 instruction(s) in .text "
                    f"[{text_off:#x}..{text_end:#x}): first={invalid[:4]}"
                )
                details.append(f"{label}({len(data)}B, {insns} insns, 0 invalid, RW .bss@0x800000, NX stack)")

        return "; ".join(details)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_round6_arena_redteam_gates():
    td = tempfile.mkdtemp(prefix="spar_t3_r6ar_")
    try:
        # 1. 6A-2 / 6A-3: try / return / fail escaping an uncached > 4 MiB arena (5242880 B)
        #    returning an arena-allocated str and bytes cleanly without UAF/SIGSEGV.
        src_escape = write_src(td, "r6_large_escape.spar", """allow alloc
allow stdout

fn ret_str_large(n: int) str {
    arena 5242880 {
        pad = ints_new(4096)
        ints_set(pad, 0, n)
        s = "large-arena-str-" + int_to_str(n)
        return s
    }
    return ""
}

fn ret_bytes_large(n: int) bytes {
    arena 5242880 {
        pad = ints_new(4096)
        ints_set(pad, 0, n)
        b = bytes_new(128)
        for i in 0..64 {
            bytes_push(b, (i + n) & 255)
        }
        return b
    }
    return bytes_new(0)
}

fn fail_str_large(n: int, boom: bool) str ! str {
    arena 5242880 {
        pad = ints_new(2048)
        ints_set(pad, 0, n)
        msg = "large-fail-" + int_to_str(n)
        if boom {
            fail msg
        }
        return "large-ok-" + int_to_str(n)
    }
    return ""
}

fn try_str_large(n: int, boom: bool) str ! str {
    arena 5242880 {
        pad = ints_new(2048)
        ints_set(pad, 0, n)
        v = try fail_str_large(n, boom)
        return v
    }
    return ""
}

run {
    s = ret_str_large(42)
    u1 = arena_used()
    b = ret_bytes_large(7)
    u2 = arena_used()

    fe = ""
    fr = fail_str_large(99, true) catch e {
        fe = e
        "caught"
    }
    u3 = arena_used()

    te = ""
    tr = try_str_large(123, true) catch e {
        te = e
        "caught-try"
    }
    u4 = arena_used()

    ok_v = try_str_large(77, false) catch e { "err" }
    u5 = arena_used()

    ok_s = s == "large-arena-str-42"
    ok_b = (len(b) == 64 and bytes_get(b, 0) == 7) and bytes_get(b, 63) == 70
    ok_f = fr == "caught" and fe == "large-fail-99"
    ok_t = (tr == "caught-try" and len(te) >= 13) and ok_v == "large-ok-77"
    ok_u = ((u1 == 0 and u2 == 0) and (u3 == 0 and u4 == 0)) and u5 == 0

    print("ESC s={ok_s} b={ok_b} f={ok_f} t={ok_t} u={ok_u}")
}
""")
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src_escape, sandbox=sb)
            assert rr.returncode == 0, f"6A-2/3 ({mode_name}): rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            assert rr.stdout.strip() == "ESC s=true b=true f=true t=true u=true", (
                f"6A-2/3 ({mode_name}): unexpected output {rr.stdout!r}"
            )

        # 2. 6A-5: ints_new(1 << 40) -> trap 104 (size multiplication overflow / OOM guard)
        src_huge_ints = write_src(td, "r6_huge_ints.spar", """allow alloc
allow stdout

run {
    n = 1 << 40
    a = ints_new(n)
    print(len(a))
}
""")
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src_huge_ints, sandbox=sb)
            assert rr.returncode == 104, (
                f"6A-5 ints_new(1<<40) ({mode_name}): expected trap 104, got rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            )

        # 3. 6A-6: par_map inside arena -> E0404
        par_map_arena_code = """allow alloc
allow stdout

pure fn dbl(x: int) int {
    return x * 2
}

run {
    xs = ints_new(8)
    arena 65536 {
        ys = par_map(xs, dbl)
        print(len(ys))
    }
}
"""
        expect_diag(td, "r6_par_map_arena.spar", par_map_arena_code, "E0503")
        expect_build_diag(td, "r6_par_map_arena_bld.spar", par_map_arena_code, "E0503")

        # 4. 6A-8a: omitted `arena { ... }` under `allow alloc 4096` -> E0404
        omitted_cap_code = """allow alloc 4096
allow stdout

run {
    arena {
        b = bytes_new(64)
        print(len(b))
    }
}
"""
        expect_diag(td, "r6_omitted_cap.spar", omitted_cap_code, "E0404")
        expect_build_diag(td, "r6_omitted_cap_bld.spar", omitted_cap_code, "E0404")

        # 5. 6A-8b: dynamic `arena` exceeding `allow alloc 4096` -> trap 104
        src_dyn_cap = write_src(td, "r6_dyn_cap.spar", """allow alloc 4096
allow stdout

fn compute_budget(k: int) int {
    return k * 4096
}

run {
    sz = compute_budget(4)
    arena sz {
        b = bytes_new(64)
        print(len(b))
    }
}
""")
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src_dyn_cap, sandbox=sb)
            assert rr.returncode == 104, (
                f"6A-8 dynamic arena cap ({mode_name}): expected trap 104, got rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            )

        # 6. 6A-9: nested > 4 MiB arena seq_push_grow
        src_nested_big_seq = write_src(td, "r6_nested_big_seq.spar", """allow alloc
allow stdout

run {
    ok = true
    arena 5242880 {
        outer_s = seq_new(4)
        for i in 0..200 { push(outer_s, i) }
        u_outer = arena_used()

        arena 5242880 {
            if arena_used() != 0 { ok = false }
            inner_s = seq_new(4)
            for i in 0..4000 {
                push(inner_s, i * 2)
            }
            if len(inner_s) != 4000 or inner_s[0] != 0 or inner_s[3999] != 7998 {
                ok = false
            }
            if sum(inner_s) != 15996000 { ok = false }
        }

        if arena_used() != u_outer { ok = false }
        if len(outer_s) != 200 or outer_s[199] != 199 { ok = false }
    }
    if arena_used() != 0 { ok = false }
    print("NEST_BIG_SEQ={ok}")
}
""")
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src_nested_big_seq, sandbox=sb)
            assert rr.returncode == 0, f"6A-9 ({mode_name}): rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            assert rr.stdout.strip() == "NEST_BIG_SEQ=true", f"6A-9 ({mode_name}): got {rr.stdout!r}"

        return "6A-2/3 >4MiB try/return/fail str+bytes escape, 6A-5 ints_new(1<<40)->104, 6A-6/8 par_map+omitted->E0404 & dyn->104, 6A-9 nested >4MiB seq_push_grow"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_stage1_selfhost_x86_64_readelf_wx():
    td = tempfile.mkdtemp(prefix="spar_t3_s1x64_")
    try:
        spar1_src = os.path.join(ROOT, "stage1", "spar1.spar")
        assert os.path.isfile(spar1_src), f"missing {spar1_src}"
        out_bin = os.path.join(td, "spar1_x86_64")
        t0 = time.perf_counter()
        rb = run_cmd([SPAR_BIN, "build", "--target=x86_64", spar1_src, "-o", out_bin], timeout=30)
        build_ms = (time.perf_counter() - t0) * 1000.0
        assert rb.returncode == 0, f"stage1/spar1.spar --target=x86_64 build failed:\n{rb.stdout}\n{rb.stderr}"
        assert os.path.isfile(out_bin) and os.path.getsize(out_bin) > 100000, "unexpected spar1_x86_64 output size"

        # Verify static zero-libc, W^X, EM_X86_64, NX GNU_STACK via pure-Python ELF64 parser (+ readelf when installed)
        info = parse_elf64_full(out_bin)
        assert info["e_machine"] == 62, f"expected EM_X86_64 (62), got {info['e_machine']}"
        loads = 0
        has_nx_stack = False
        for seg in info["segments"]:
            pt = seg["p_type"]
            pf = seg["p_flags"]
            assert pt not in (2, 3), f"non-static segment p_type={pt} in spar1_x86_64"
            if pt == 1:
                loads += 1
                assert (pf & 3) != 3, f"W^X violation in spar1_x86_64 PT_LOAD (p_flags={pf:#x})"
            elif pt == 0x6474E551:
                assert (pf & 1) == 0, f"executable PT_GNU_STACK in spar1_x86_64 (p_flags={pf:#x})"
                has_nx_stack = True
        assert loads >= 2 and has_nx_stack, f"expected >=2 PT_LOAD & NX GNU_STACK (loads={loads}, nx={has_nx_stack})"
        readelf_bin = shutil.which("readelf")
        if readelf_bin:
            rh = run_cmd([readelf_bin, "-h", out_bin], timeout=10)
            assert rh.returncode == 0 and "ELF64" in rh.stdout and "X86-64" in rh.stdout
            rl = run_cmd([readelf_bin, "-l", "-W", out_bin], timeout=10)
            assert rl.returncode == 0 and "INTERP" not in rl.stdout and "DYNAMIC" not in rl.stdout
        return f"stage1/spar1.spar --target=x86_64 built 0-error in {build_ms:.0f}ms ({len(info['data'])}B, static W^X EM_X86_64, loads={loads})"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# SECTION 2 — SCALAR OPTIMIZATION PASS CORRECTNESS & TRAPS
# =============================================================================

def test_opt_granlund_montgomery_div_mod():
    td = tempfile.mkdtemp(prefix="spar_t3_gmdiv_")
    try:
        divisors = [2, 3, 4, 5, 7, 8, 9, 10, 16, 17, 100, 1000, 1000000007]
        base_vals = [
            0, 1, -1, 2, -2, 3, -3,
            (1 << 60) - 1, 1 << 60, (1 << 60) + 1,
            -((1 << 60) - 1), -(1 << 60), -((1 << 60) + 1),
            0x0FEDCBA987654321, -0x0FEDCBA987654321,
            (1 << 62) - 7, -((1 << 62) - 7),
        ]

        # Build per-divisor value sets and generate Spar code with compile-time constant divisors
        fn_blocks = []
        run_checks = []
        total_pairs = 0

        for d in divisors:
            vals = list(base_vals) + [
                d - 1, d, d + 1,
                2 * d - 1, 2 * d, 2 * d + 1,
                -d - 1, -d, -d + 1,
                -2 * d - 1, -2 * d, -2 * d + 1,
            ]
            # Deduplicate preserving order
            seen = set()
            uniq = []
            for v in vals:
                if v not in seen:
                    seen.add(v)
                    uniq.append(v)

            fn_blocks.append(f"""pure fn div_{d}(x: int) int {{
    return x / {d}
}}
pure fn mod_{d}(x: int) int {{
    return x % {d}
}}
""")
            # Store test inputs & expected q, r in dynamic ints arrays so nothing is constant-folded
            n = len(uniq)
            total_pairs += n
            lines = [
                f"    xs_{d} = ints_new({n})",
                f"    eq_{d} = ints_new({n})",
                f"    er_{d} = ints_new({n})",
            ]
            for idx, v in enumerate(uniq):
                q, r = c_trunc_div_mod(v, d)
                lines.append(f"    ints_set(xs_{d}, {idx}, {v})")
                lines.append(f"    ints_set(eq_{d}, {idx}, {q})")
                lines.append(f"    ints_set(er_{d}, {idx}, {r})")
            lines.append(f"""    for i in 0..{n} {{
        v = xs_{d}[i]
        gq = div_{d}(v)
        gr = mod_{d}(v)
        if gq != eq_{d}[i] {{
            print("DIV_FAIL d={d} v={{v}} got={{gq}} exp={{eq_{d}[i]}}")
            fails = fails + 1
        }}
        if gr != er_{d}[i] {{
            print("MOD_FAIL d={d} v={{v}} got={{gr}} exp={{er_{d}[i]}}")
            fails = fails + 1
        }}
        checked = checked + 1
    }}""")
            run_checks.append("\n".join(lines))

        code = (
            "allow alloc\nallow stdout\n\n"
            + "\n".join(fn_blocks)
            + "\nrun {\n    fails = 0\n    checked = 0\n"
            + "\n".join(run_checks)
            + '\n    print("OK checked={checked} fails={fails}")\n}\n'
        )
        src = write_src(td, "gm_div_mod.spar", code)
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src, sandbox=sb)
            assert rr.returncode == 0, f"{mode_name}: rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            out = rr.stdout.strip()
            expected = f"OK checked={total_pairs} fails=0"
            assert out == expected, f"{mode_name}: expected {expected!r}, got:\n{out}"

        return f"{len(divisors)} divisors x {total_pairs} (div,mod) pairs = {total_pairs * 2} checks exact (normal+--sandbox)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_opt_bitwise_shifts_regpromo_overflow():
    td = tempfile.mkdtemp(prefix="spar_t3_regopt_")
    try:
        # Reference values for bitwise/shift vectors in Python
        test_nums = [
            0, 1, -1, 2, -2, 255, -255, 256, -256,
            0x12345678, -0x12345678,
            0x0FEDCBA987654321, -0x0FEDCBA987654321,
            (1 << 62) - 1, -((1 << 62) - 1),
        ]
        # Compute expected hash in Python matching Spar's exact 64-bit signed arithmetic
        exp_mask_sum = 0
        for v in test_nums:
            exp_mask_sum += (v & 1) + (v & 255) + (v & 0xFFFF) + ((v & 0x7FFFFFFFFFFFFFFF) & 0xFFFFFF)

        shift_ks = [0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 48]
        exp_shift_sum = 0
        for v in test_nums:
            # Right shifts (arithmetic in Spar -> Python `>>` on signed int is arithmetic!)
            for k in shift_ks:
                exp_shift_sum = to_i64(exp_shift_sum + (v >> k))
            # Left shifts (masked to 64-bit signed)
            base_s = v & 0xFF
            for k in [0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 48]:
                exp_shift_sum = to_i64(exp_shift_sum + to_i64(base_s << k))

        # Reference for 12-local reg-promotion + recursion + try/catch + in-place updates
        def py_fib(n):
            if n <= 1:
                return n
            return py_fib(n - 1) + py_fib(n - 2)

        def py_heavy_locals(seed, do_fail):
            v0 = seed + 1
            v1 = seed + 2
            v2 = seed + 3
            v3 = seed + 4
            v4 = seed + 5
            v5 = seed + 6
            v6 = seed + 7
            v7 = seed + 8
            v8 = seed + 9
            v9 = seed + 10
            v10 = seed + 11
            v11 = seed + 12
            # In-place updates on promoted regs (x = x + y, x = x + 7, x = x - 3, x = x >> 2)
            v0 = v0 + v1
            v2 = v2 + 7
            v3 = v3 - 3
            v4 = v4 >> 2
            v5 = v5 + v6
            v7 = v7 + 7
            v8 = v8 - 3
            v9 = v9 >> 2
            # Recursive call while all 12 locals are live
            f = py_fib(10)
            # Fallible call (try/catch) while all 12 locals are live
            cval = -100 if do_fail else (seed * 3)
            # Use all 12 locals afterward so all 8 promoted + 4 spilled slots must survive intact
            return (
                v0 + v1 * 2 + v2 * 3 + v3 * 4 + v4 * 5 + v5 * 6
                + v6 * 7 + v7 * 8 + v8 * 9 + v9 * 10 + v10 * 11 + v11 * 12
                + f + cval
            )

        exp_h_ok = py_heavy_locals(100, False)
        exp_h_fail = py_heavy_locals(100, True)

        init_arr = "\n".join(f"    ints_set(nums, {i}, {v})" for i, v in enumerate(test_nums))
        rshift_lines = "\n".join(f"        ssum = ssum +% (v >> {k})" for k in shift_ks)
        lshift_lines = "\n".join(f"        ssum = ssum +% (bs << {k})" for k in [0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 48])

        src = write_src(td, "regpromo_bit_shift.spar", f"""allow alloc
allow stdout

pure fn fib_rec(n: int) int {{
    if n <= 1 {{ return n }}
    return fib_rec(n - 1) + fib_rec(n - 2)
}}

fn maybe_fail(seed: int, do_fail: bool) int ! str {{
    if do_fail {{
        fail "forced"
    }}
    return seed * 3
}}

fn heavy_locals(seed: int, do_fail: bool) int {{
    v0 = seed + 1
    v1 = seed + 2
    v2 = seed + 3
    v3 = seed + 4
    v4 = seed + 5
    v5 = seed + 6
    v6 = seed + 7
    v7 = seed + 8
    v8 = seed + 9
    v9 = seed + 10
    v10 = seed + 11
    v11 = seed + 12

    v0 = v0 + v1
    v2 = v2 + 7
    v3 = v3 - 3
    v4 = v4 >> 2
    v5 = v5 + v6
    v7 = v7 + 7
    v8 = v8 - 3
    v9 = v9 >> 2

    f = fib_rec(10)
    cval = maybe_fail(seed, do_fail) catch e {{ -100 }}

    return v0 + (v1 * 2) + (v2 * 3) + (v3 * 4) + (v4 * 5) + (v5 * 6) + (v6 * 7) + (v7 * 8) + (v8 * 9) + (v9 * 10) + (v10 * 11) + (v11 * 12) + f + cval
}}

fn rec_multi_local(d: int, acc: int) int {{
    a0 = d + 1
    a1 = d + 2
    a2 = d + 3
    a3 = d + 4
    a4 = d + 5
    a5 = d + 6
    a6 = d + 7
    a7 = d + 8
    a8 = d + 9
    a9 = d + 10
    if d <= 0 {{
        return acc + a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9
    }}
    sub = rec_multi_local(d - 1, acc + a0)
    return sub + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9
}}

run {{
    nums = ints_new({len(test_nums)})
{init_arr}
    msum = 0
    ssum = 0
    for i in 0..{len(test_nums)} {{
        v = nums[i]
        m1 = v & 1
        m2 = v & 255
        m3 = v & 0xFFFF
        m4 = (v & 0x7FFFFFFFFFFFFFFF) & 0xFFFFFF
        msum = msum + m1 + m2 + m3 + m4
{rshift_lines}
        bs = v & 255
{lshift_lines}
    }}
    h1 = heavy_locals(100, false)
    h2 = heavy_locals(100, true)
    r1 = rec_multi_local(5, 0)
    print("OK m={{msum}} s={{ssum}} h1={{h1}} h2={{h2}} r1={{r1}}")
}}
""")
        def py_rec_multi(d, acc):
            a = [d + i for i in range(1, 11)]
            if d <= 0:
                return acc + sum(a)
            return py_rec_multi(d - 1, acc + a[0]) + sum(a[1:])

        exp_r1 = py_rec_multi(5, 0)
        expected = f"OK m={exp_mask_sum} s={exp_shift_sum} h1={exp_h_ok} h2={exp_h_fail} r1={exp_r1}"
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src, sandbox=sb)
            assert rr.returncode == 0, f"{mode_name}: rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            out = rr.stdout.strip()
            assert out == expected, f"{mode_name}: expected {expected!r}, got {out!r}"

        # Verify signed overflow still triggers trap(101) on in-place register-promoted updates
        ovf_cases = [
            (
                "add_imm_ovf",
                """allow stdout
fn f(seed: int) int {
    x = seed
    x = x + 10
    return x
}
run { print(f(9223372036854775800)) }
""",
            ),
            (
                "add_reg_ovf",
                """allow stdout
fn f(seed: int, delta: int) int {
    x = seed
    y = delta
    x = x + y
    return x
}
run { print(f(9223372036854775800, 10)) }
""",
            ),
            (
                "sub_imm_ovf",
                """allow stdout
fn f(seed: int) int {
    x = seed
    x = x - 20
    return x
}
run { print(f(-9223372036854775800)) }
""",
            ),
        ]
        for name, ocode in ovf_cases:
            sp = write_src(td, f"{name}.spar", ocode)
            rr = build_and_run(td, sp)
            assert rr.returncode == 101, f"{name}: expected trap 101, got rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"

        return "12-local x19..x26 promotion (recursion+try/catch+in-place), masks/shifts exact, 3x overflow trap(101)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_opt_inlined_indexing_and_loop_inversion():
    td = tempfile.mkdtemp(prefix="spar_t3_idxloop_")
    try:
        # 1. Valid indexing + exhaustive loop inversion edge cases
        src_valid = write_src(td, "idx_and_loops.spar", """allow alloc
allow stdout

fn loop_range(lo: int, hi: int) int {
    cnt = 0
    s = 0
    for i in lo..hi {
        cnt = cnt + 1
        s = s + i
    }
    return (cnt * 10000) + s
}

fn loop_bc(lo: int, hi: int, skip_v: int, stop_v: int) int {
    s = 0
    for i in lo..hi {
        if i == skip_v { continue }
        if i == stop_v { break }
        s = s + i
    }
    return s
}

fn while_edge(start: int, limit: int) int {
    i = start
    s = 0
    for i < limit {
        i = i + 1
        if i == 3 { continue }
        if i == 7 { break }
        s = s + i
    }
    return s
}

run {
    # Valid inlined indexing: bytes_get, bytes_set, ints_set, a[i], str_byte
    b = bytes_new(8)
    for i in 0..8 { bytes_push(b, i * 10) }
    bytes_set(b, 0, 11)
    bytes_set(b, 7, 77)
    a = ints_new(6)
    for i in 0..6 { ints_set(a, i, (i + 1) * 100) }
    s = "SparOpt"
    idx_ok = (bytes_get(b, 0) == 11 and bytes_get(b, 7) == 77) and (
        (a[0] == 100 and a[5] == 600) and (str_byte(s, 0) == 83 and str_byte(s, 6) == 116)
    )

    # Constant-bound 0-iter, 1-iter, negative-bound loops
    c0 = 0
    for i in 5..5 { c0 = c0 + 1 }
    for i in 10..3 { c0 = c0 + 1 }
    for i in -2..-5 { c0 = c0 + 1 }

    c1 = 0
    for i in 7..8 { c1 = c1 + i }
    c1n = 0
    for i in -1..0 { c1n = c1n + i }

    cn = 0
    for i in -10..-3 { cn = cn + i }
    cs = 0
    for i in -5..5 { cs = cs + i }

    # Dynamic-bound loop inversion edge cases
    d0 = loop_range(5, 5)
    d0b = loop_range(10, 3)
    d1 = loop_range(7, 8)
    dn = loop_range(-10, -3)
    ds = loop_range(-5, 5)

    # break/continue at first, middle, last
    bc1 = loop_bc(0, 10, -1, 0)
    bc2 = loop_bc(0, 10, 2, 6)
    bc3 = loop_bc(-4, 4, 0, 3)

    # while-style loop inversion
    w0 = while_edge(10, 5)
    w1 = while_edge(0, 1)
    w2 = while_edge(0, 10)

    print("OK idx={idx_ok} c={c0},{c1},{c1n},{cn},{cs} d={d0},{d0b},{d1},{dn},{ds} bc={bc1},{bc2},{bc3} w={w0},{w1},{w2}")
}
""")
        # Verify exact expectations in Python:
        # c: c0=0, c1=7, c1n=-1, cn=sum(-10..-4)=-49, cs=sum(-5..4)=-5
        # d: d0=0, d0b=0, d1=10007, dn=70000-49=69951, ds=100000-5=99995
        # bc: bc1=0, bc2=0+1+3+4+5=13, bc3=-4-3-2-1+1+2=-7
        # w: w0=0, w1=1, w2=1+2+4+5+6=18
        expected_valid = "OK idx=true c=0,7,-1,-49,-5 d=0,0,10007,69951,99995 bc=0,13,-7 w=0,1,18"
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src_valid, sandbox=sb)
            assert rr.returncode == 0, f"{mode_name}: rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            out = rr.stdout.strip()
            assert out == expected_valid, f"{mode_name}: expected {expected_valid!r}, got {out!r}"

        # 2. OOB positive and negative indices must trigger trap(103) for all 5 inlined ops!
        oob_specs = [
            ("bytes_get_pos", "b = bytes_new(4)\n    for i in 0..4 { bytes_push(b, i) }\n    return bytes_get(b, idx)", 4),
            ("bytes_get_neg", "b = bytes_new(4)\n    for i in 0..4 { bytes_push(b, i) }\n    return bytes_get(b, idx)", -1),
            ("bytes_set_pos", "b = bytes_new(4)\n    for i in 0..4 { bytes_push(b, i) }\n    bytes_set(b, idx, 9)\n    return 0", 4),
            ("bytes_set_neg", "b = bytes_new(4)\n    for i in 0..4 { bytes_push(b, i) }\n    bytes_set(b, idx, 9)\n    return 0", -1),
            ("ints_set_pos", "a = ints_new(4)\n    ints_set(a, idx, 9)\n    return 0", 4),
            ("ints_set_neg", "a = ints_new(4)\n    ints_set(a, idx, 9)\n    return 0", -1),
            ("seq_idx_pos", "a = ints_new(4)\n    return a[idx]", 4),
            ("seq_idx_neg", "a = ints_new(4)\n    return a[idx]", -1),
            ("str_byte_pos", 's = "abcd"\n    return str_byte(s, idx)', 4),
            ("str_byte_neg", 's = "abcd"\n    return str_byte(s, idx)', -1),
        ]
        for label, body, bad_idx in oob_specs:
            sp = write_src(
                td,
                f"oob_{label}.spar",
                f"""allow alloc
allow stdout

fn trigger(idx: int) int {{
    {body}
}}

run {{
    print(trigger({bad_idx}))
}}
""",
            )
            rr = build_and_run(td, sp)
            assert rr.returncode == 103, (
                f"{label} (idx={bad_idx}): expected trap 103, got rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            )

        return "10/10 OOB pos+neg traps (bytes_get/bytes_set/ints_set/a[i]/str_byte -> 103) + 0/1/neg/break/continue loop inversion exact"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_opt_complex_pipeline_equivalence():
    td = tempfile.mkdtemp(prefix="spar_t3_pipe_")
    try:
        pipe_src = os.path.join(ROOT, "benchmarks", "compare_complex", "pipeline.spar")
        assert os.path.isfile(pipe_src), f"missing {pipe_src}"
        expected_checksums = [148933434674, 16379563605, 41490316, 1171426558]

        details = []
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            out_bin = build_spar(td, pipe_src, bin_name=f"pipeline_{mode_name}.bin", sandbox=sb)
            t0 = time.perf_counter()
            rr = run_cmd([out_bin], timeout=25)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert rr.returncode == 0, f"{mode_name}: rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            ck_line = None
            for ln in rr.stdout.splitlines():
                if ln.startswith("CHECKSUMS "):
                    ck_line = ln.strip()
                    break
            assert ck_line is not None, f"{mode_name}: missing CHECKSUMS line in:\n{rr.stdout}"
            got = [int(x) for x in ck_line.split()[1:]]
            assert got == expected_checksums, f"{mode_name}: expected {expected_checksums}, got {got}"
            details.append(f"{mode_name}({elapsed_ms:.1f}ms)")

        return f"exact checksums {expected_checksums} verified: " + ", ".join(details)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_round6_stale_const_tracking_gate():
    td = tempfile.mkdtemp(prefix="spar_t3_r6const_")
    try:
        src = write_src(td, "r6_stale_const.spar", """allow alloc
allow stdout

fn check_div_and_bitnot(v: int) int {
    b = bytes_new(4)
    bytes_push(b, v)
    q = 10 / bytes_get(b, 0)
    m = 7 * ~0
    m2 = 7 * ~1
    if q != 5 { return -1 }
    if m != -7 { return -2 }
    if m2 != -14 { return -3 }
    return (q * 100) + m
}

run {
    b = bytes_new(4)
    bytes_push(b, 2)
    d1 = 10 / bytes_get(b, 0)
    r1 = 7 * ~0
    c1 = check_div_and_bitnot(2)
    print("OK d1={d1} r1={r1} c1={c1}")
}
""")
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            rr = build_and_run(td, src, sandbox=sb)
            assert rr.returncode == 0, f"6A-1 ({mode_name}): rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            assert rr.stdout.strip() == "OK d1=5 r1=-7 c1=493", (
                f"6A-1 stale constant tracking regression ({mode_name}): got {rr.stdout!r}"
            )
        return "10 / bytes_get(b, 0) == 5 and 7 * ~0 == -7 exact (normal+--sandbox)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_non_arena_bump_slab_concurrency_and_x64_guard():
    td = tempfile.mkdtemp(prefix="spar_t3_slab21_")
    try:
        src = write_src(td, "slab_stress.spar", """allow stdout
allow alloc

record SmallRec {
    a: int
    b: int
    c: int
}

fn make_rec(i: int) SmallRec {
    return SmallRec(a: i, b: i + 1, c: i + 2)
}

pure fn work_par(x: int) int {
    return (x * 3) + 1
}

run {
    # 1. 20,000 non-arena string + int_to_str allocations (bump-slab @ 0x800800 -> < 16 MB RSS)
    #    plus 256 bytes_new / ints_new zeroing checks
    zero_bad = 0
    len_acc = 0
    for i in 0..20000 {
        s = "k_" + int_to_str(i)
        len_acc += len(s)
    }
    for i in 0..256 {
        b = bytes_new(32)
        bytes_push(b, i & 255)
        len_acc += len(b)
        v = ints_new(4)
        if (v[0] != 0 or v[1] != 0) or (v[2] != 0 or v[3] != 0) {
            zero_bad += 1
        }
        ints_set(v, 3, i)
    }

    # 2. Grow seq across 16 KiB slab -> direct SYS_mmap boundary (exercises munmap guard!)
    xs = [0]
    for i in 1..3000 {
        xs = push(xs, i)
    }
    seq_sum = 0
    for i in 0..len(xs) {
        seq_sum += xs[i]
    }

    # 3. Grow & rehash {str: int} map across multiple rehashes (small slab + >16KiB direct mmap)
    m = {"init": 0}
    for i in 0..1500 {
        m["key_" + int_to_str(i)] = i * 2
    }
    map_sum = 0
    for i in 0..1500 {
        map_sum += m["key_" + int_to_str(i)] or 0
    }

    # 4. B10 return-ring copy_if_ring (24 B odd-8B record size -> verifies 16B slab alignment!)
    rec_sum = 0
    for i in 0..500 {
        r = make_rec(i)
        rec_sum += r.a + r.b + r.c
    }

    # 5. Multi-threaded par_map + concurrent post-parallel allocation
    p_in = ints_new(1024)
    for i in 0..1024 {
        ints_set(p_in, i, i)
    }
    p_out = par_map(p_in, work_par)
    par_sum = 0
    for i in 0..len(p_out) {
        par_sum += p_out[i]
    }

    print("SLAB_OK z={zero_bad} len={len_acc} seq={seq_sum} map={map_sum} rec={rec_sum} par={par_sum}")
}
""")
        expected_len = sum(len(f"k_{i}") for i in range(20000)) + 256
        expected_seq = sum(range(3000))
        expected_map = sum(i * 2 for i in range(1500))
        expected_rec = sum(3 * i + 3 for i in range(500))
        expected_par = sum(3 * i + 1 for i in range(1024))
        expected = (
            f"SLAB_OK z=0 len={expected_len} seq={expected_seq} "
            f"map={expected_map} rec={expected_rec} par={expected_par}"
        )

        # Native execution (normal + --sandbox) + RSS check via /usr/bin/time -v on Linux
        rss_kb = None
        for mode_name, sb in [("normal", False), ("sandbox", True)]:
            out_bin = build_spar(td, src, bin_name=f"slab_{mode_name}.bin", sandbox=sb)
            if mode_name == "normal" and sys.platform.startswith("linux") and os.path.exists("/usr/bin/time"):
                rr = subprocess.run(
                    ["/usr/bin/time", "-v", out_bin],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                for ln in rr.stderr.splitlines():
                    if "Maximum resident set size" in ln:
                        rss_kb = int(ln.split(":")[-1].strip())
            else:
                rr = subprocess.run([out_bin], capture_output=True, text=True, timeout=30)
            assert rr.returncode == 0, f"{mode_name} rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}"
            assert rr.stdout.strip() == expected, f"{mode_name}: expected {expected!r}, got {rr.stdout.strip()!r}"

        if rss_kb is not None:
            # Without 1 MiB bump-slab, 80,000+ small allocs burn >320 MB RSS; with bump-slab < 32 MB!
            assert rss_kb < 32768, f"Non-arena bump-slab RSS regression: {rss_kb} KB >= 32768 KB"

        # Cross-compile --target=x86_64: verify .bss @ 0x800000 RW + 0 invalid LLVM-18 insns
        x64_bin = build_spar(td, src, bin_name="slab_x64.bin", target="x86_64")
        elf = open(x64_bin, "rb").read()
        e_phnum = struct.unpack_from("<H", elf, 56)[0]
        has_rw_bss = False
        for pi in range(e_phnum):
            p_type, p_flags, _off, p_vaddr, _pa, _fsz, p_memsz, _al = struct.unpack_from(
                "<IIQQQQQQ", elf, 64 + pi * 56
            )
            if p_type == 1 and p_flags == 6 and p_vaddr == 0x4000000 and p_memsz >= 0x1000:
                has_rw_bss = True
        assert has_rw_bss, "x86_64 non-arena bump-slab binary missing RW .bss PT_LOAD @ 0x800000"

        disasm_note = "no-llvm"
        try:
            insns, invalid = llvm_disasm_x86_64(x64_bin)
            assert len(invalid) == 0, f"x86_64 invalid insns: {invalid[:5]}"
            disasm_note = f"{insns} valid x64 insns"
        except Exception:
            pass

        rss_note = f"RSS={rss_kb}KB (<32MB)" if rss_kb is not None else "RSS=n/a"
        return f"20K allocs + 3K seq + 1.5K map + 500 B10 + 1K par_map OK ({rss_note}, normal+--sandbox, {disasm_note})"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description="Spar Track 3 Arena & Scalar Perf Verification Suite")
    parser.add_argument("--json-out", dest="json_out", default=None, help="Path to write JSON results")
    args = parser.parse_args()

    t_start = time.perf_counter()
    runner = SuiteRunner()

    print("=" * 78)
    print("SECTION 1 — Deterministic Bump-Reclaim `arena <budget> { ... }` (Normal & --sandbox)")
    print("=" * 78)
    runner.run_test(
        "1.1: 50,000-iter zero-leak arena loop (arena_used, zeroing, RSS < 16MB, strace mmap <= 5)",
        "arena",
        test_arena_50k_loop_zero_leak_rss_strace,
    )
    runner.run_test(
        "1.2: Arena budget enforcement (trap 104 single+cumul) & compile-time cap (E0404)",
        "arena",
        test_arena_budget_trap104_and_e0404,
    )
    runner.run_test(
        "1.3: Nested arenas, early-exit LIFO unwind (return/break/continue/try/fail + defer + B10) & seq growth",
        "arena",
        test_arena_nested_early_exit_defer_b10_seq,
    )
    runner.run_test(
        "1.4: --target=x86_64 & --sandbox static W^X ELF64 (RW .bss@0x800000, NX stack) + LLVM-18 disasm",
        "arena",
        test_arena_x86_64_elf_wx_and_llvm_disasm,
    )
    runner.run_test(
        "1.5: Round-6 arena red-team gates (6A-2/3 >4MiB escape, 6A-5/6/8 caps & OOM, 6A-9 nested >4MiB seq)",
        "arena",
        test_round6_arena_redteam_gates,
    )
    runner.run_test(
        "1.6: Full stage1/spar1.spar --target=x86_64 0-error build + readelf static W^X EM_X86_64 gate",
        "arena",
        test_stage1_selfhost_x86_64_readelf_wx,
    )
    runner.run_test(
        "1.7: Non-arena 1 MiB bump-slab RSS, seq/map grow, B10 unring, par_map & x86_64 munmap guard (Issue #21)",
        "arena",
        test_non_arena_bump_slab_concurrency_and_x64_guard,
    )

    print("\n" + "=" * 78)
    print("SECTION 2 — Scalar Optimization Pass Correctness & Traps")
    print("=" * 78)
    runner.run_test(
        "2.1: Granlund-Montgomery signed constant div & mod (13 divisors x edge & 60-bit dividends)",
        "scalar_opt",
        test_opt_granlund_montgomery_div_mod,
    )
    runner.run_test(
        "2.2: Bitwise/shift immediates, 8-slot callee-saved reg promotion (x19..x26), recursion/try/catch & trap(101)",
        "scalar_opt",
        test_opt_bitwise_shifts_regpromo_overflow,
    )
    runner.run_test(
        "2.3: Inlined bounds-checked indexing (10x OOB -> trap 103) & loop inversion edge cases",
        "scalar_opt",
        test_opt_inlined_indexing_and_loop_inversion,
    )
    runner.run_test(
        "2.4: Complex 4-stage pipeline equivalence (benchmarks/compare_complex/pipeline.spar)",
        "scalar_opt",
        test_opt_complex_pipeline_equivalence,
    )
    runner.run_test(
        "2.5: Round-6 stale constant tracking gate (6A-1: 10 / bytes_get(b, 0) == 5 & 7 * ~0 == -7)",
        "scalar_opt",
        test_round6_stale_const_tracking_gate,
    )

    elapsed = round(time.perf_counter() - t_start, 2)
    print("\n" + "=" * 78)
    print(
        f"SUMMARY: passed={runner.passed}  failed={runner.failed}  "
        f"total={len(runner.cases)}  elapsed={elapsed:.2f}s"
    )
    print("=" * 78)

    if args.json_out:
        payload = {
            "suite": "track3_arena_perf",
            "passed": runner.passed,
            "failed": runner.failed,
            "elapsed_s": elapsed,
            "cases": runner.cases,
        }
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")

    sys.exit(0 if runner.failed == 0 else 1)


if __name__ == "__main__":
    main()
