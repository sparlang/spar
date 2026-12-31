#!/usr/bin/env python3
"""v0.8.0 Wave 1 Permanent Regression Suite (Multi-Arch Safe: aarch64 + x86_64 + wasm32).

Covers all 5 Wave 1 tracks:
  1. Track 1A — Pure Stdlib Foundations (`std/mem`, `std/fixed`, `std/dfa`, `std/table` Quarantine + 0-import wasm32)
  2. L1       — Fallible `record` Methods (`T ! E`, B10 forwarding, defer LIFO, arena promotion, check trap 104, traits, E0702/E0703)
  3. S1       — `W1010` NaN-Safe Safety-Contract Lint & `--strict-safety` + `@suppress(W1010, ...)`
  4. M1       — Native `f32` SIMD Intrinsics (`bytes_dot_f32`, `bytes_axpy_f32`, `bytes_gemm_f32`, traps, diagnostics, perf proof, 5-target W^X)
  5. L2       — Zero-Copy Read-Only `bytes_view(b, lo, hi)` (zero-copy, OOB/RO traps, COW-on-grow, take_str/munmap, arena promo, SIMD interop, 5-target W^X)
"""

import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
NODE = shutil.which("node")
_MACH = platform.machine().lower()
HOST_ARCH = "aarch64" if _MACH in ("aarch64", "arm64") else "x86_64"
ALL_NATIVE_TARGETS = ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64")
CROSS_TARGETS = tuple(t for t in ALL_NATIVE_TARGETS if t != HOST_ARCH)

PASSED = 0
FAILED = 0


def ok(msg):
    global PASSED
    PASSED += 1
    print(f"  [PASS] {msg}")


def fail(msg):
    global FAILED
    FAILED += 1
    print(f"  [FAIL] {msg}")


def _read_uleb128(data, pos):
    val = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    raise ValueError("truncated uleb128")


def validate_binary_wx(path, target, check_zero_imports=False):
    """Validate binary header, target machine, and strict W^X (or 0-import wasm32)."""
    if not os.path.exists(path) or os.path.getsize(path) < 16:
        return False, "missing or too small"
    with open(path, "rb") as f:
        data = f.read()

    if target in ("aarch64", "x86_64"):
        if data[:4] != b"\x7fELF" or data[4] != 2:
            return False, f"not ELF64 ({data[:4]!r})"
        e_machine = struct.unpack_from("<H", data, 18)[0]
        want_mach = 0xB7 if target == "aarch64" else 0x3E
        if e_machine != want_mach:
            return False, f"e_machine=0x{e_machine:x}, expected 0x{want_mach:x}"
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_phentsize = struct.unpack_from("<H", data, 54)[0]
        e_phnum = struct.unpack_from("<H", data, 56)[0]
        loads = 0
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_flags = struct.unpack_from("<II", data, off)
            if p_type == 1:  # PT_LOAD
                loads += 1
                if (p_flags & 3) == 3:  # PF_W | PF_X
                    return False, f"W^X violation in PT_LOAD[{i}] flags=0x{p_flags:x}"
        if loads == 0:
            return False, "no PT_LOAD segments"
        return True, f"ELF64 {target} W^X ({len(data)} B, {loads} PT_LOAD)"

    if target == "macos-arm64":
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic != 0xFEEDFACF:
            return False, f"bad Mach-O magic 0x{magic:x}"
        cputype = struct.unpack_from("<I", data, 4)[0]
        if cputype != 0x0100000C:
            return False, f"bad cputype 0x{cputype:x}"
        ncmds = struct.unpack_from("<I", data, 16)[0]
        off = 32
        segs = 0
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmd == 0x19:  # LC_SEGMENT_64
                segs += 1
                maxprot, initprot = struct.unpack_from("<II", data, off + 56)
                if (initprot & 6) == 6 or (maxprot & 6) == 6:
                    return False, f"Mach-O W^X violation init=0x{initprot:x} max=0x{maxprot:x}"
            off += cmdsize
        if segs == 0:
            return False, "no LC_SEGMENT_64"
        return True, f"Mach-O64 arm64 W^X ({len(data)} B, {segs} segs)"

    if target in ("windows-x86_64", "windows-arm64"):
        if data[:2] != b"MZ":
            return False, "missing MZ header"
        pe_off = struct.unpack_from("<I", data, 60)[0]
        if data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return False, "missing PE signature"
        mach = struct.unpack_from("<H", data, pe_off + 4)[0]
        want = 0x8664 if target == "windows-x86_64" else 0xAA64
        if mach != want:
            return False, f"PE machine=0x{mach:x}, expected 0x{want:x}"
        n_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
        opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
        opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
        if opt_magic != 0x20B:
            return False, f"not PE32+ (magic=0x{opt_magic:x})"
        sec_off = pe_off + 24 + opt_sz
        for i in range(n_sec):
            ch = struct.unpack_from("<I", data, sec_off + i * 40 + 36)[0]
            if (ch & 0xA0000000) == 0xA0000000:
                return False, f"PE W^X violation in section[{i}] ch=0x{ch:x}"
        return True, f"PE32+ {target} W^X ({len(data)} B, {n_sec} secs)"

    if target == "wasm32":
        if data[:8] != b"\x00asm\x01\x00\x00\x00":
            return False, f"bad wasm magic {data[:8]!r}"
        if check_zero_imports:
            pos = 8
            while pos < len(data):
                sec_id = data[pos]
                pos += 1
                sec_len, pos = _read_uleb128(data, pos)
                if sec_id == 2:
                    return False, "unexpected wasm Import section (id=2)"
                pos += sec_len
            return True, f"wasm32 0-import ({len(data)} B)"
        return True, f"wasm32 ({len(data)} B)"

    return False, f"unknown target {target}"


def run_spar_prog(td, name, src, expect_out=None, expect_rc=0, target=None,
                  extra_build_args=None, verify_wx=False, timeout=15):
    sp = os.path.join(td, f"{name}.spar")
    ext = ".exe" if target in ("windows-x86_64", "windows-arm64") else (".wasm" if target == "wasm32" else ".bin")
    bp = os.path.join(td, f"{name}{ext}")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build", sp, "-o", bp]
    if target:
        cmd.append(f"--target={target}")
    if extra_build_args:
        cmd.extend(extra_build_args)
    rb = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    if rb.returncode != 0:
        fail(f"{name}: build failed (rc={rb.returncode}): {(rb.stdout + rb.stderr)[:350]}")
        return None
    eff_target = target or HOST_ARCH
    if verify_wx:
        wx_ok, detail = validate_binary_wx(bp, eff_target)
        if not wx_ok:
            fail(f"{name} ({eff_target}): header/W^X check failed: {detail}")
            return None
    if target and target != HOST_ARCH:
        detail = f"{os.path.getsize(bp)} B"
        if verify_wx:
            _, detail = validate_binary_wx(bp, target)
        ok(f"{name} ({target}): cross-built ({detail})")
        return ""
    rr = subprocess.run([bp], cwd=td, capture_output=True, text=True, timeout=timeout)
    if rr.returncode != expect_rc:
        fail(f"{name}: expected rc={expect_rc}, got rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")
        return None
    if expect_out is not None and rr.stdout.strip() != expect_out.strip():
        fail(f"{name}: expected out={expect_out!r}, got {rr.stdout.strip()!r}")
        return None
    ok(f"{name}: rc={rr.returncode}" + (f" out={rr.stdout.strip()!r}" if rr.stdout.strip() else ""))
    return rr.stdout


def check_diag(td, name, src, want_code, extra_args=None, expect_rc=1, cmd_verb="check", target=None):
    sp = os.path.join(td, f"{name}.spar")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, cmd_verb]
    if extra_args:
        cmd.extend(extra_args)
    if target:
        cmd.append(f"--target={target}")
    cmd.append(sp)
    if cmd_verb == "build":
        cmd.extend(["-o", os.path.join(td, f"{name}.out")])
    t0 = time.perf_counter()
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=15)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    comb = r.stdout + r.stderr
    rc_ok = (r.returncode == expect_rc) if expect_rc is not None else (r.returncode != 0)
    if rc_ok and want_code in comb:
        ok(f"{name}: {want_code} (rc={r.returncode}, {dt_ms:.1f} ms)")
    else:
        fail(f"{name}: expected rc={expect_rc} with {want_code}, got rc={r.returncode} out={comb[:300]!r}")


def check_clean(td, name, src, extra_args=None, forbid_code=None, cmd_verb="check"):
    sp = os.path.join(td, f"{name}.spar")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, cmd_verb]
    if extra_args:
        cmd.extend(extra_args)
    cmd.append(sp)
    if cmd_verb == "build":
        cmd.extend(["-o", os.path.join(td, f"{name}.out")])
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=15)
    comb = r.stdout + r.stderr
    if r.returncode != 0:
        fail(f"{name}: expected rc=0, got rc={r.returncode} out={comb[:300]!r}")
        return
    if forbid_code and forbid_code in comb:
        fail(f"{name}: unexpected {forbid_code} in output: {comb[:300]!r}")
        return
    ok(f"{name}: clean rc=0" + (f" (0 {forbid_code})" if forbid_code else ""))


# =============================================================================
# 1. Track 1A — Pure Stdlib Foundations (std/mem, std/fixed, std/dfa, std/table)
# =============================================================================
def test_track_1a(td):
    print("\n=== 1. Track 1A: Pure Stdlib Foundations (std/mem, std/fixed, std/dfa, std/table Quarantine) ===")

    # 1a. inspect --json purity proof on std/mem, std/fixed, std/dfa
    for mod in ("std/mem.spar", "std/fixed.spar", "std/dfa.spar"):
        r = subprocess.run([SPAR, "inspect", "--json", mod], cwd=ROOT, capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            fail(f"inspect_purity_{mod}: rc={r.returncode} err={r.stderr[:200]!r}")
            continue
        try:
            doc = json.loads(r.stdout)
        except Exception as exc:
            fail(f"inspect_purity_{mod}: invalid JSON: {exc}")
            continue
        all_pure = all(fn.get("pure") is True for fn in doc.get("functions", []))
        if doc.get("allowed") == "pure" and doc.get("alloc_budget") == 0 and all_pure and len(doc.get("functions", [])) > 0:
            ok(f"inspect_purity_{mod}: allowed=pure, alloc_budget=0, {len(doc['functions'])} pure fns")
        else:
            fail(f"inspect_purity_{mod}: allowed={doc.get('allowed')} alloc_budget={doc.get('alloc_budget')} all_pure={all_pure}")

    # 1b. std/mem: LE/BE ints, alignment overflow guards, IEEE-754 F16/BF16/F32/F64 codecs,
    #     overlap-safe mem_copy_range, mem_ct_eq_range, mem_is_zero_range, RingCursor
    mem_src = """allow stdout
allow alloc

use std/mem

run {
    b = bytes_new(64)
    for _ in 0..64 { bytes_push(b, 0) }
    imax = 9223372036854775807

    # 1) LE/BE u8/i8/u16/i16/u32/i32/u64 roundtrips
    ok1 = true
    if not mem_write_u8(b, 0, 200) { ok1 = false }
    if (mem_read_u8(b, 0) != 200) or (mem_read_i8(b, 0) != -56) { ok1 = false }
    if not mem_write_u16_le(b, 2, 0x8005) { ok1 = false }
    if (mem_read_u16_le(b, 2) != 0x8005) or (mem_read_i16_le(b, 2) != -32763) { ok1 = false }
    if not mem_write_u16_be(b, 4, 0x8005) { ok1 = false }
    if (mem_read_u16_be(b, 4) != 0x8005) or (mem_read_i16_be(b, 4) != -32763) { ok1 = false }
    if (bytes_get(b, 2) != 0x05) or (bytes_get(b, 4) != 0x80) { ok1 = false }

    if not mem_write_u32_le(b, 8, 0x80000001) { ok1 = false }
    if (mem_read_u32_le(b, 8) != 0x80000001) or (mem_read_i32_le(b, 8) != -2147483647) { ok1 = false }
    if not mem_write_u32_be(b, 12, 0x80000001) { ok1 = false }
    if (mem_read_u32_be(b, 12) != 0x80000001) or (mem_read_i32_be(b, 12) != -2147483647) { ok1 = false }

    u64v = 0xFEDCBA9876543210
    if not mem_write_u64_le(b, 16, u64v) { ok1 = false }
    if mem_read_u64_le(b, 16) != u64v { ok1 = false }
    if not mem_write_u64_be(b, 24, u64v) { ok1 = false }
    if mem_read_u64_be(b, 24) != u64v { ok1 = false }
    if (bytes_get(b, 16) != 0x10) or (bytes_get(b, 24) != 0xFE) { ok1 = false }
    if mem_write_u64_le(b, 60, 1) { ok1 = false }

    # 2) Alignment & overflow guards
    ok2 = true
    if mem_align_up(17, 16) != 32 { ok2 = false }
    if mem_align_up(16, 16) != 16 { ok2 = false }
    if mem_align_up(imax, 16) != -1 { ok2 = false }
    if mem_align_up(-1, 8) != -1 { ok2 = false }
    if mem_align_up(5, 0) != -1 { ok2 = false }
    if mem_align_down(19, 8) != 16 { ok2 = false }
    if mem_align_down(-1, 8) != -1 { ok2 = false }
    if (not mem_is_aligned(64, 16)) or mem_is_aligned(65, 16) { ok2 = false }
    if (not mem_is_pow2(64)) or (mem_is_pow2(0) or mem_is_pow2(12)) { ok2 = false }
    if mem_has_range(b, imax, 1) or mem_has_range(b, -1, 1) { ok2 = false }
    if (not mem_ranges_overlap(2, 6, 4, 8)) or mem_ranges_overlap(2, 4, 4, 8) { ok2 = false }

    # 3) IEEE-754 F16/BF16/F32/F64 roundtrip & exact special bit patterns
    #    including NaN, -0.0, +Inf, -Inf, subnormals, normals
    nan_v = 0.0 / 0.0
    pinf = 1.0 / 0.0
    ninf = 0.0 - pinf
    nzero = (0.0 - 1.0) * 0.0
    f16_sub = mem_bits_to_f16(1)
    f32_sub = mem_bits_to_f32(1)
    f64_sub = mem_bits_to_f64(1)
    ok3 = true
    if mem_f16_to_bits(1.0) != 0x3C00 { ok3 = false }
    if mem_bf16_to_bits(1.0) != 0x3F80 { ok3 = false }
    if mem_f32_to_bits(1.5) != 0x3FC00000 { ok3 = false }
    if mem_bits_to_f64(mem_f64_to_bits(-3.25)) != -3.25 { ok3 = false }
    if mem_f16_to_bits(f16_sub) != 1 { ok3 = false }
    if mem_f32_to_bits(f32_sub) != 1 { ok3 = false }
    if mem_f64_to_bits(f64_sub) != 1 { ok3 = false }
    # Verify exact special bit patterns and decode parity
    if mem_f16_to_bits(nzero) != 0x8000 { ok3 = false }
    if mem_f32_to_bits(nzero) != 0x80000000 { ok3 = false }
    if mem_f64_to_bits(nzero) != (0x80000000 << 32) { ok3 = false }
    if mem_f16_to_bits(pinf) != 0x7C00 { ok3 = false }
    if mem_f32_to_bits(ninf) != 0xFF800000 { ok3 = false }
    if mem_f16_to_bits(nan_v) != 0x7E00 { ok3 = false }
    if mem_bf16_to_bits(nan_v) != 0x7FC0 { ok3 = false }
    if mem_bits_to_bf16(0x3F80) != 1.0 { ok3 = false }
    if not mem_write_f32_le(b, 32, -3.25) { ok3 = false }
    if mem_read_f32_le(b, 32) != -3.25 { ok3 = false }
    if not mem_write_f32_be(b, 36, 1.5) { ok3 = false }
    if mem_read_f32_be(b, 36) != 1.5 { ok3 = false }
    if not mem_write_f64_le(b, 40, -123.625) { ok3 = false }
    if mem_read_f64_le(b, 40) != -123.625 { ok3 = false }
    if not mem_write_f64_be(b, 48, 987.125) { ok3 = false }
    if mem_read_f64_be(b, 48) != 987.125 { ok3 = false }

    # 4) Overlap-safe mem_copy_range (right overlap AND left overlap), mem_ct_eq_range, mem_is_zero_range
    ok4 = true
    c = bytes_new(16)
    for i in 0..10 { bytes_push(c, 10 + i) }
    # Right overlap: copy c[0..6] -> c[2..8] (10,11,12,13,14,15)
    if not mem_copy_range(c, 2, c, 0, 6) { ok4 = false }
    if (bytes_get(c, 2) != 10) or ((bytes_get(c, 5) != 13) or (bytes_get(c, 7) != 15)) { ok4 = false }
    # Left overlap: copy c[3..9] -> c[1..7] (11,12,13,14,15,18)
    if not mem_copy_range(c, 1, c, 3, 6) { ok4 = false }
    if (bytes_get(c, 1) != 11) or ((bytes_get(c, 4) != 14) or (bytes_get(c, 6) != 18)) { ok4 = false }
    if mem_copy_range(c, 8, c, 0, 4) { ok4 = false }

    d1 = bytes_new(8)
    d2 = bytes_new(8)
    for i in 0..8 {
        bytes_push(d1, 0)
        bytes_push(d2, 0)
    }
    if not mem_is_zero_range(d1, 0, 8) { ok4 = false }
    if not mem_ct_eq_range(d1, 0, d2, 0, 8) { ok4 = false }
    bytes_set(d2, 7, 1)
    if mem_ct_eq_range(d1, 0, d2, 0, 8) { ok4 = false }
    if mem_is_zero_range(d2, 0, 8) { ok4 = false }
    if not mem_fill_range(d2, 0, 8, 0) { ok4 = false }
    if not mem_is_zero_range(d2, 0, 8) { ok4 = false }

    # 5) RingCursor wraparound & clamping
    ok5 = true
    rc_clamp = ring_cursor_new(0)
    if rc_clamp.cap != 1 { ok5 = false }
    rc = ring_cursor_new(3)
    if (not rc.is_empty()) or (rc.peek_index() != -1) { ok5 = false }
    p0 = rc.advance_push()
    p1 = rc.advance_push()
    p2 = rc.advance_push()
    p3 = rc.advance_push()
    if (p0 != 0) or ((p1 != 1) or ((p2 != 2) or (p3 != -1))) { ok5 = false }
    if (not rc.is_full()) or ((rc.size() != 3) or (rc.free() != 0)) { ok5 = false }
    q0 = rc.advance_pop()
    q1 = rc.advance_pop()
    p4 = rc.advance_push()
    p5 = rc.advance_push()
    if (q0 != 0) or ((q1 != 1) or ((p4 != 0) or (p5 != 1))) { ok5 = false }
    if (rc.peek_index() != 2) or (rc.size() != 3) { ok5 = false }
    rc.reset()
    if (not rc.is_empty()) or (rc.free() != 3) { ok5 = false }

    print("{ok1}|{ok2}|{ok3}|{ok4}|{ok5}")
}
"""
    run_spar_prog(td, "track1a_std_mem", mem_src, expect_out="true|true|true|true|true")

    # 1c. std/fixed: Q32.32 & Q48.16 128-bit mul/div/sqrt, INT64_MIN/MAX, saturating, lerp, FixedResult
    fixed_src = """allow stdout

use std/fixed

run {
    imax = 9223372036854775807
    imin = (-9223372036854775807) - 1

    # Q32.32 1000.5 * 1000.5 == 1001000.25
    a = q32_from_int(1000) + FIXED_Q32_HALF()
    prod = q32_mul(a, a)
    want_prod = q32_from_int(1001000) + 1073741824
    quot = q32_div(prod, a)
    ok_q32 = (prod == want_prod) and (quot == a)

    # Exact Q32.32 sqrt(2) == 6074000999
    s2 = q32_sqrt(q32_from_int(2))
    ok_sqrt = (s2 == 6074000999) and (q32_sqrt(0) == 0)

    # Q48.16 128-bit mul/div/sqrt + cross-format conversions
    b16 = q16_from_int(50000) + FIXED_Q16_HALF()
    p16 = q16_mul(b16, q16_from_int(2))
    d16 = q16_div(p16, q16_from_int(2))
    s16 = q16_sqrt(q16_from_int(2))
    ok_q16 = (p16 == q16_from_int(100001)) and ((d16 == b16) and (s16 == 92681))
    ok_conv = (q32_to_q16(q32_from_int(7) + FIXED_Q32_HALF()) == (q16_from_int(7) + FIXED_Q16_HALF())) and
              (q16_to_q32(q16_from_int(-9) + FIXED_Q16_HALF()) == (q32_from_int(-9) + FIXED_Q32_HALF()))

    # INT64_MIN/MAX saturating ops
    ok_sat = (q32_add_sat(imax, 1) == imax) and
             ((q32_add_sat(imin, -1) == imin) and
              ((q32_sub_sat(imin, 1) == imin) and
               ((q32_sub_sat(imax, -1) == imax) and
                ((q32_mul_sat(q32_from_int(100000), q32_from_int(100000)) == imax) and
                 ((q32_mul_sat(q32_from_int(-100000), q32_from_int(100000)) == imin) and
                  (q16_mul_sat(q16_from_int(100000000), q16_from_int(100000000)) == imax))))))

    # lerp across huge opposite signs (must not overflow b - a!)
    hi32 = q32_from_int(2000000000)
    lo32 = 0 - hi32
    mid32 = q32_lerp(lo32, hi32, FIXED_Q32_HALF())
    hi16 = q16_from_int(100000000000000)
    lo16 = 0 - hi16
    mid16 = q16_lerp(lo16, hi16, FIXED_Q16_HALF())
    ok_lerp = (mid32 == 0) and (mid16 == 0)

    # FixedResult rejecting NaN, +Inf, -Inf, OOB, negative sqrt
    nan_v = 0.0 / 0.0
    pinf = 1.0 / 0.0
    ninf = 0.0 - pinf
    r_nan = q32_try_from_float(nan_v)
    r_inf = q32_try_from_float(pinf)
    r_ninf = q32_try_from_float(ninf)
    r_oob = q32_try_from_float(3000000000.0)
    r_neg = q32_try_sqrt(-1)
    r_ok = q32_try_from_float(-2147483648.0)
    r16_nan = q16_try_from_float(nan_v)
    r16_oob = q16_try_from_float(200000000000000.0)
    r16_neg = q16_try_sqrt(-1)
    ok_res = (not r_nan.ok) and ((not r_inf.ok) and ((not r_ninf.ok) and ((not r_oob.ok) and
             ((not r_neg.ok) and (r_ok.ok and ((r_ok.val == imin) and
             ((not r16_nan.ok) and ((not r16_oob.ok) and (not r16_neg.ok)))))))))

    print("{ok_q32}|{ok_sqrt}|{ok_q16}|{ok_conv}|{ok_sat}|{ok_lerp}|{ok_res}")
}
"""
    run_spar_prog(td, "track1a_std_fixed", fixed_src, expect_out="true|true|true|true|true|true|true")

    # 1c-traps: std/fixed traps (101 overflow, 102 div0, 104 q32_sqrt(-1) & q32_from_float(NaN))
    run_spar_prog(td, "track1a_fixed_trap101_mul",
                  "use std/fixed\nrun {\n    _ = q32_mul(q32_from_int(100000), q32_from_int(100000))\n}\n",
                  expect_rc=101)
    run_spar_prog(td, "track1a_fixed_trap102_div0",
                  "use std/fixed\nrun {\n    _ = q32_div(q32_from_int(1), 0)\n}\n",
                  expect_rc=102)
    run_spar_prog(td, "track1a_fixed_trap104_sqrt_neg",
                  "use std/fixed\nrun {\n    _ = q32_sqrt(-1)\n}\n",
                  expect_rc=104)
    run_spar_prog(td, "track1a_fixed_trap104_nan",
                  "use std/fixed\nrun {\n    _ = q32_from_float(0.0 / 0.0)\n}\n",
                  expect_rc=104)

    # 1d. std/dfa: in-place "SDFA" at non-zero offset + bitmask-only mode + header info
    dfa_src = """allow stdout
allow alloc

use std/dfa

run {
    # [a-z][0-9]+ at non-zero offset = 17:
    # state 0 --[a-z]--> state 1 --[0-9]--> state 2 --[0-9]--> state 2
    off = 17
    dlen = sdfa_byte_len(3, 256, true)
    buf = bytes_new(off + dlen + 13)
    for _ in 0..(off + dlen + 13) { bytes_push(buf, 0xAA) }

    ok1 = sdfa_init_buffer(buf, off, 3, 256, 0, true)
    if not sdfa_set_range(buf, off, 0, 97, 122, 1) { ok1 = false }
    if not sdfa_set_range(buf, off, 1, 48, 57, 2) { ok1 = false }
    if not sdfa_set_range(buf, off, 2, 48, 57, 2) { ok1 = false }
    if not sdfa_validate(buf, off, dlen) { ok1 = false }

    # Count, clear_rule, re-set
    c0_full = sdfa_count_allowed(buf, off, dlen, 0)
    _ = sdfa_clear_rule(buf, off, 0, 122)
    c0_cleared = sdfa_count_allowed(buf, off, dlen, 0)
    z_disallowed = not sdfa_allows(buf, off, dlen, 0, 122)
    _ = sdfa_set_rule(buf, off, 0, 122, 1)
    ok2 = (c0_full == 26) and ((c0_cleared == 25) and (z_disallowed and (sdfa_count_allowed(buf, off, dlen, 1) == 10)))

    # Match tests (str, bytes, tokens)
    mb = bytes_new(4)
    bytes_push_str(mb, "m42")
    toks = [97, 48, 57]
    ok3 = sdfa_match_str(buf, off, dlen, "a0", 2) and
          (sdfa_match_str(buf, off, dlen, "z98765", 2) and
           (sdfa_match_bytes(buf, off, dlen, mb, 2) and
            ((sdfa_run_tokens(buf, off, dlen, toks, 3) == 2) and
             ((not sdfa_match_str(buf, off, dlen, "", 2)) and
              ((not sdfa_match_str(buf, off, dlen, "a", 2)) and
               ((not sdfa_match_str(buf, off, dlen, "0a", 2)) and
                ((not sdfa_match_str(buf, off, dlen, "a1b", 2)) and
                 (sdfa_step(buf, off, dlen, 0, 97) == 1))))))))

    # Bitmask-only mode (has_transitions = false)
    blen = sdfa_byte_len(2, 128, false)
    bbuf = bytes_new(blen + 8)
    for _ in 0..(blen + 8) { bytes_push(bbuf, 0) }
    ok4 = sdfa_init_buffer(bbuf, 5, 2, 128, 0, false)
    _ = sdfa_set_rule(bbuf, 5, 0, 65, 1)
    if (sdfa_step(bbuf, 5, blen, 0, 65) != 0) or (sdfa_step(bbuf, 5, blen, 0, 66) != -1) { ok4 = false }
    if sdfa_count_allowed(bbuf, 5, blen, 0) != 1 { ok4 = false }

    # Header info check
    h_dfa = ints_new(6)
    ok5 = sdfa_header_info(buf, off, dlen, h_dfa) and ((h_dfa[0] == 3) and (h_dfa[1] == 256))

    print("{ok1}|{ok2}|{ok3}|{ok4}|{ok5}")
}
"""
    run_spar_prog(td, "track1a_std_dfa_header_info", dfa_src, expect_out="true|true|true|true|true")

    # 1e. std/table QuarantineMask (`SPAR-QUARANTINE-V1`) + std/json validation
    table_src = """allow stdout
allow alloc

use std/table allow alloc
use std/json

run {
    # 7 rows: validate int range on 6-elem column (row 6 truncated!)
    qm1 = quarantine_mask_new(7)
    ivals = [10, 50, -5, 999, 25, 30]
    ibm = bitmap_all_valid(6)
    bitmap_set_valid(ibm, 1, false)  # row 1 -> QERR_NULL
    f1 = quarantine_validate_range_int(ivals, ibm, 0, 100, qm1)
    # Row 1: NULL(1), Row 2: RANGE(3), Row 3: RANGE(3), Row 6: TRUNCATED(5) => 4 flagged
    ok1 = (f1 == 4) and ((qm1.error_code(1) == QERR_NULL()) and
          ((qm1.error_code(2) == QERR_RANGE()) and
           ((qm1.error_code(3) == QERR_RANGE()) and
            ((qm1.error_code(6) == QERR_TRUNCATED()) and qm1.is_clean(0)))))

    # Validate finite float on 7 rows (6 elems: NaN, +Inf, OOB, null, truncated)
    qm2 = quarantine_mask_new(7)
    nan_v = 0.0 / 0.0
    pinf = 1.0 / 0.0
    fvals = [1.5, 2.0, nan_v, pinf, 500.0, 3.5]
    fbm = bitmap_all_valid(6)
    bitmap_set_valid(fbm, 0, false)  # row 0 -> QERR_NULL
    f2 = quarantine_validate_finite_float(fvals, fbm, 0.0, 100.0, qm2)
    # Row 0: NULL(1), Row 2: TYPE(2), Row 3: TYPE(2), Row 4: RANGE(3), Row 6: TRUNCATED(5) => 5 flagged
    ok2 = (f2 == 5) and ((qm2.error_code(0) == QERR_NULL()) and
          ((qm2.error_code(2) == QERR_TYPE()) and
           ((qm2.error_code(3) == QERR_TYPE()) and
            ((qm2.error_code(4) == QERR_RANGE()) and
             ((qm2.error_code(6) == QERR_TRUNCATED()) and qm2.is_clean(5))))))

    # merge_and: only row 5 stays clean across qm1 & qm2!
    qm1.merge_and(qm2)
    svals = ["r0", "r1", "r2", "r3", "r4", "r5"]
    clean_i = quarantine_compact_int(ivals, qm1)
    clean_s = quarantine_compact_str(svals, qm1)
    divert_i = quarantine_divert_int(ivals, qm1)
    ci_idx = qm1.clean_indices()
    qi_idx = qm1.quarantined_indices()
    ok3 = (qm1.clean_count() == 1) and ((qm1.quarantined_count == 6) and
          ((len(clean_i) == 1) and ((clean_i[0] == 30) and
           ((len(clean_s) == 1) and ((clean_s[0] == "r5") and
            ((len(divert_i) == 5) and ((len(ci_idx) == 1) and ((ci_idx[0] == 5) and
             ((len(qi_idx) == 6) and (qm1.quarantine_rate_bps() == 8571))))))))))

    # to_envelope_json validated with std/json
    env = qm1.to_envelope_json("sensor\\"batch\\\\1")
    j_ok = json_validate_obj(env) or false
    j_fmt = json_get_str(env, "format") or ""
    j_nr = json_get_int(env, "nrows") or -1
    j_cl = json_get_int(env, "clean_rows") or -1
    j_qr = json_get_int(env, "quarantined_rows") or -1
    ok4 = j_ok and ((j_fmt == "SPAR-QUARANTINE-V1") and ((j_nr == 7) and ((j_cl == 1) and (j_qr == 6))))

    print("{ok1}|{ok2}|{ok3}|{ok4}")
}
"""
    run_spar_prog(td, "track1a_std_table_quarantine", table_src, expect_out="true|true|true|true")

    # 1f. 0-import --target=wasm32 importing ALL THREE (std/mem, std/fixed, std/dfa) + live Node exec
    wasm_src = """use std/mem
use std/fixed
use std/dfa

pure fn wave1_wasm_smoke() int {
    # std/mem: align + IEEE-754 F32/F16 bit codec
    a = mem_align_up(17, 16)
    b32 = mem_f32_to_bits(1.5)
    f16_rt = mem_f16_to_bits(mem_bits_to_f16(0x3C00))
    # std/fixed: Q32.32 sqrt(2) == 6074000999 & Q48.16 mul
    s2 = q32_sqrt(q32_from_int(2))
    p16 = q16_to_int(q16_mul(q16_from_int(6), q16_from_int(7)))
    # std/dfa: pure layout calculation
    dlen = sdfa_byte_len(3, 256, true)
    if (a != 32) or (b32 != 0x3FC00000) { return -1 }
    if (f16_rt != 0x3C00) or (s2 != 6074000999) { return -2 }
    if (p16 != 42) or (dlen != 1656) { return -3 }
    return 1337
}
"""
    sp_w = os.path.join(td, "track1a_all3.spar")
    wp_w = os.path.join(td, "track1a_all3.wasm")
    with open(sp_w, "w", encoding="utf-8") as f:
        f.write(wasm_src)
    rw = subprocess.run([SPAR, "build", "--target=wasm32", sp_w, "-o", wp_w],
                        cwd=ROOT, capture_output=True, text=True, timeout=20)
    if rw.returncode != 0:
        fail(f"track1a_wasm32_all3: build failed: {(rw.stdout + rw.stderr)[:300]!r}")
    else:
        w_ok, w_det = validate_binary_wx(wp_w, "wasm32", check_zero_imports=True)
        if not w_ok:
            fail(f"track1a_wasm32_all3: {w_det}")
        elif NODE:
            rn = subprocess.run(
                [NODE, "-e",
                 f"const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync({wp_w!r}));"
                 f"const imps=WebAssembly.Module.imports(m);if(imps.length!==0)process.exit(9);"
                 f"const i=new WebAssembly.Instance(m,{{}});console.log(String(i.exports.wave1_wasm_smoke()));"],
                cwd=td, capture_output=True, text=True, timeout=10,
            )
            if rn.returncode == 0 and rn.stdout.strip() == "1337":
                ok(f"track1a_wasm32_all3: 0 imports ({w_det}) + live Node returned 1337")
            else:
                fail(f"track1a_wasm32_all3: Node rc={rn.returncode} out={rn.stdout!r} err={rn.stderr!r}")
        else:
            ok(f"track1a_wasm32_all3: {w_det} (node not installed)")


# =============================================================================
# 2. L1 — Fallible `record` Methods (`T ! E`)
# =============================================================================
def test_l1_fallible_methods(td):
    print("\n=== 2. L1: Fallible `record` Methods (`T ! E`) ===")

    # 2a. int!str, Rec!str + B10 forwarding + stack clobber, defer LIFO, arena promotion, trait impl
    l1_src = """allow stdout
allow alloc

record Item {
    a: int
    b: int
    c: int
    tag: str
}

record Store {
    base: int
    log: [int]

    fn leaf_int(x: int) int ! str {
        if x < 0 { fail "neg_input" }
        return base + x
    }

    fn mid_int(x: int) int ! str {
        v = try leaf_int(x) with "mid_layer"
        return v * 2
    }

    fn make_item(k: int) Item ! str {
        if k == 0 { fail "zero_item" }
        return Item(a: base + k, b: k * 10, c: k * 100, tag: "ok_" + int_to_str(k))
    }

    # Direct forwarding `return other_fallible_method()` (mode == 0, ty >= 3000)
    fn fwd_item(k: int) Item ! str {
        return make_item(k)
    }

    fn defer_on_fail(trigger_try: bool) int ! str {
        defer { push(log, 1) }
        defer { push(log, 2) }
        if trigger_try {
            _ = try leaf_int(-1)
            return 99
        }
        fail "direct_fail"
    }

    fn arena_ret(want_fail: bool) Item ! str {
        arena 8192 {
            s = "arena_val_" + int_to_str(base)
            if want_fail {
                fail "arena_err_" + int_to_str(base)
            }
            return Item(a: 11, b: 22, c: 33, tag: s)
        }
        fail "unreachable"
    }
}

trait Parser {
    fn parse_val(n: int) int ! str
}

record NumParser {
    scale: int
}

impl Parser for NumParser {
    fn parse_val(n: int) int ! str {
        if n < 0 { fail "trait_neg" }
        return n * scale
    }
}

fn clobber_stack(x: int) int {
    r1 = Item(a: x + 1, b: x + 2, c: x + 3, tag: "junk_" + int_to_str(x))
    r2 = Item(a: r1.a * 7, b: r1.b * 7, c: r1.c * 7, tag: "more_junk")
    return r2.a + r2.b + r2.c
}

run {
    st = Store(base: 100, log: seq_new(8))

    # 1) int ! str + try...with + or + catch + err_root + err_json
    v_ok = st.mid_int(5) or -1
    root_s = ""
    has_ctx = false
    v_err = st.mid_int(-3) catch e {
        root_s = err_root(e)
        ej = err_json(e)
        has_ctx = str_contains(ej, "mid_layer") and str_contains(ej, "neg_input")
        -77
    }
    ok1 = (v_ok == 210) and ((v_err == -77) and ((root_s == "neg_input") and has_ctx))

    # 2) Rec ! str + direct forwarding + clobber stack afterward
    it1 = st.fwd_item(4) or Item(a: 0, b: 0, c: 0, tag: "bad")
    _ = clobber_stack(999)
    _ = clobber_stack(12345)
    it2 = st.make_item(0) catch _ { Item(a: -1, b: -2, c: -3, tag: "caught") }
    ok2 = (it1.a == 104) and ((it1.b == 40) and ((it1.c == 400) and ((it1.tag == "ok_4") and (it2.tag == "caught"))))

    # 3) defer LIFO on BOTH fail and try error exits
    _ = st.defer_on_fail(false) or 0
    _ = st.defer_on_fail(true) or 0
    ok3 = (len(st.log) == 4) and ((st.log[0] == 2) and ((st.log[1] == 1) and ((st.log[2] == 2) and (st.log[3] == 1))))

    # 4) arena promotion of both ok Rec and err str
    ar_ok = st.arena_ret(false) or Item(a: 0, b: 0, c: 0, tag: "bad")
    ar_err_s = ""
    _ = st.arena_ret(true) catch e {
        ar_err_s = err_root(e)
        Item(a: 0, b: 0, c: 0, tag: "")
    }
    # Clobber arena memory in a fresh arena block
    arena 8192 {
        junk = "XXXXXXXXXXXX_" + int_to_str(999999)
        _ = len(junk)
    }
    ok4 = (ar_ok.a == 11) and ((ar_ok.c == 33) and ((ar_ok.tag == "arena_val_100") and (ar_err_s == "arena_err_100")))

    # 5) trait + impl Trait for Record with fallible method
    np = NumParser(scale: 3)
    tp1 = np.parse_val(7) or -1
    tp2_err = ""
    tp2 = np.parse_val(-2) catch e {
        tp2_err = err_root(e)
        -9
    }
    ok5 = (tp1 == 21) and ((tp2 == -9) and (tp2_err == "trait_neg"))

    print("{ok1}|{ok2}|{ok3}|{ok4}|{ok5}")
}
"""
    run_spar_prog(td, "l1_fallible_methods", l1_src, expect_out="true|true|true|true|true")

    # 2b. check invariant trap 104 on BOTH `fail` AND `try` error exit (even when caller catches!)
    l1_chk_fail = """allow stdout
record Account {
    bal: int
    check bal >= 0

    fn bad_fail() int ! str {
        bal = -10
        fail "violated"
    }
}
run {
    a = Account(bal: 50)
    _ = a.bad_fail() catch _ { 0 }
    print(a.bal)
}
"""
    run_spar_prog(td, "l1_check_trap104_on_fail", l1_chk_fail, expect_rc=104)

    l1_chk_try = """allow stdout
fn helper_boom() int ! str {
    fail "boom"
}
record Account {
    bal: int
    check bal >= 0

    fn bad_try() int ! str {
        bal = -10
        v = try helper_boom()
        return v
    }
}
run {
    a = Account(bal: 50)
    _ = a.bad_try() catch _ { 0 }
    print(a.bal)
}
"""
    run_spar_prog(td, "l1_check_trap104_on_try", l1_chk_try, expect_rc=104)

    # 2c. Diagnostics: E0702 (fail/try in non-fallible method) & E0703 (unhandled fallible method call)
    check_diag(td, "l1_e0702_fail_in_nonfallible", """record R {
    x: int
    fn bad() int {
        fail "nope"
    }
}
fn main() {}
""", "E0702")

    check_diag(td, "l1_e0702_try_in_nonfallible", """fn f() int ! str { fail "e" }
record R {
    x: int
    fn bad() int {
        v = try f()
        return v
    }
}
fn main() {}
""", "E0702")

    check_diag(td, "l1_e0703_unhandled_method", """record R {
    x: int
    fn fall() int ! str {
        if x < 0 { fail "bad" }
        return x
    }
}
run {
    r = R(x: 1)
    r.fall()
}
""", "E0703")

    # 2d. Cross-compile L1 on all other native targets (W^X verified) + wasm32 fail-closed E0411
    for tgt in CROSS_TARGETS:
        run_spar_prog(td, f"l1_xbuild_{tgt}", l1_src, target=tgt, verify_wx=True)

    l1_wasm_src = """record Box {
    v: int
    fn get() int ! str {
        if v < 0 { fail "neg" }
        return v
    }
}
pure fn run_box() int {
    b = Box(v: 1)
    return b.get() or 0
}
"""
    check_diag(td, "l1_wasm32_e0411", l1_wasm_src, "E0411", cmd_verb="build", target="wasm32")


# =============================================================================
# 3. S1 — `W1010` NaN-Safe Safety-Contract Lint & `--strict-safety`
# =============================================================================
def test_s1_nan_safety_lint(td):
    print("\n=== 3. S1: `W1010` NaN-Safe Safety-Contract Lint & `--strict-safety` ===")

    # 3a. Default `spar check` & `--strict`:
    #     - `given x >= 0.0` produces 0 W1010 (zero false positives)
    pos_bound_src = """pure fn f(x: float) float {
    given x >= 0.0
    return x
}
run { _ = f(1.0) }
"""
    check_clean(td, "s1_default_pos_bound_clean", pos_bound_src, forbid_code="W1010")
    check_clean(td, "s1_strict_pos_bound_clean", pos_bound_src, extra_args=["--strict"], forbid_code="W1010")

    #     - `given x != 0.0` -> W1010
    neq_src = """pure fn f(x: float) float {
    given x != 0.0
    return 1.0 / x
}
fn main() {}
"""
    check_diag(td, "s1_default_neq_w1010", neq_src, "W1010", expect_rc=0)
    check_diag(td, "s1_strict_neq_w1010", neq_src, "W1010", extra_args=["--strict"], expect_rc=1)

    #     - `given not (x < 0.0)` -> W1010
    not_lt_src = """pure fn f(x: float) float {
    given not (x < 0.0)
    return x
}
fn main() {}
"""
    check_diag(td, "s1_not_lt_w1010", not_lt_src, "W1010", extra_args=["--strict"], expect_rc=1)

    #     - `ensure not (it > 1.0)` -> W1010
    ensure_not_src = """pure fn f(x: float) float {
    ensure not (it > 1.0)
    return x
}
fn main() {}
"""
    check_diag(td, "s1_ensure_not_w1010", ensure_not_src, "W1010", extra_args=["--strict"], expect_rc=1)

    #     - `record check not (v < 0.0)` -> W1010
    rec_check_src = """record Sensor {
    v: float
    check not (v < 0.0)
}
run { _ = Sensor(v: 1.0) }
"""
    check_diag(td, "s1_record_check_not_w1010", rec_check_src, "W1010", extra_args=["--strict"], expect_rc=1)

    #     - `given x == x` and `given x != x` produce 0 W1010 (same_ident!)
    same_id_src = """pure fn f1(x: float) float {
    given x == x
    return x
}
pure fn f2(x: float) float {
    given x != x
    return x
}
fn main() {}
"""
    check_clean(td, "s1_same_ident_clean", same_id_src, extra_args=["--strict"], forbid_code="W1010")

    # 3b. Under `--strict-safety`:
    #     - `given x >= 0.0` (without explicit NaN guard) FAILS with W1010
    check_diag(td, "s1_strict_safety_check_rejects_unguarded", pos_bound_src, "W1010",
               extra_args=["--strict-safety"], expect_rc=1, cmd_verb="check")
    check_diag(td, "s1_strict_safety_build_rejects_unguarded", pos_bound_src, "W1010",
               extra_args=["--strict-safety"], expect_rc=1, cmd_verb="build")

    #     - `given (x == x) and (x >= 0.0)` PASSES --strict-safety
    guarded_eq_src = """pure fn f(x: float) float {
    given (x == x) and (x >= 0.0)
    return x
}
run { _ = f(1.0) }
"""
    check_clean(td, "s1_strict_safety_eq_guard_pass", guarded_eq_src,
                extra_args=["--strict-safety"], forbid_code="W1010", cmd_verb="check")
    check_clean(td, "s1_strict_safety_eq_guard_build", guarded_eq_src,
                extra_args=["--strict-safety"], forbid_code="W1010", cmd_verb="build")

    #     - `given ((x - x) == 0.0) and (x >= 0.0)` PASSES --strict-safety
    guarded_fin_src = """pure fn f(x: float) float {
    given ((x - x) == 0.0) and (x >= 0.0)
    return x
}
fn main() {}
"""
    check_clean(td, "s1_strict_safety_finite_guard_pass", guarded_fin_src,
                extra_args=["--strict-safety"], forbid_code="W1010", cmd_verb="check")

    #     - `@suppress(W1010, reason: "verified finite upstream")` suppresses W1010 cleanly
    suppress_src = """@suppress(W1010, reason: "verified finite upstream")
pure fn f(x: float) float {
    given x >= 0.0
    return x
}
fn main() {}
"""
    check_clean(td, "s1_suppress_w1010_strict_safety", suppress_src,
                extra_args=["--strict-safety"], forbid_code="W1010", cmd_verb="check")


# =============================================================================
# 4. M1 — Native `f32` SIMD Intrinsics (`bytes_dot_f32`, `bytes_axpy_f32`, `bytes_gemm_f32`)
# =============================================================================
def test_m1_f32_simd(td):
    print("\n=== 4. M1: Native `f32` SIMD Intrinsics (`bytes_dot_f32`, `bytes_axpy_f32`, `bytes_gemm_f32`) ===")

    # 4a. Exact mathematical verification across edge lengths n = 0,1,3,4,7,8,15,16,17,1024 + non-zero offsets,
    #     exact self-axpy, GEMM 4 transpose modes (NN/NT/TN/TT) x accum=0/1, non-square 5x19@19x11, k=0 zeroing,
    #     and IEEE-754 NaN/+Inf/-Inf/-0.0 propagation.
    m1_math_src = """allow stdout
allow alloc

use std/mem

fn abs_f(x: float) float {
    if x < 0.0 { return 0.0 - x }
    return x
}

fn fill_f32_buf(n: int, off: int, seed: int) bytes {
    tot = off + (n * 4) + 16
    b = bytes_new(tot)
    for _ in 0..tot { bytes_push(b, 0) }
    for i in 0..n {
        # Exact binary fractions (multiples of 0.25) for exact f32 representation
        v = ((((i * 7) + seed) % 19) - 9) as float
        v = v * 0.25
        _ = mem_write_f32_le(b, off + (i * 4), v)
    }
    return b
}

fn ref_gemm(a: bytes, b: bytes, m: int, k: int, n: int, ta: int, tb: int) [float] {
    out: [float] = []
    for i in 0..m {
        for j in 0..n {
            s = 0.0
            for p in 0..k {
                ai = 0
                if ta == 0 { ai = (i * k) + p } else { ai = (p * m) + i }
                bi = 0
                if tb == 0 { bi = (p * n) + j } else { bi = (j * k) + p }
                s = s + (mem_read_f32_le(a, ai * 4) * mem_read_f32_le(b, bi * 4))
            }
            push(out, s)
        }
    }
    return out
}

run {
    # 1) bytes_dot_f32 & bytes_axpy_f32 across edge lengths n = 0,1,3,4,7,8,15,16,17,1024 + non-zero offsets
    lens = [0, 1, 3, 4, 7, 8, 15, 16, 17, 1024]
    ok_dot = true
    ok_axpy = true
    for li in 0..len(lens) {
        n = lens[li]
        a_off = 4 + ((li % 3) * 4)
        b_off = 8 + ((li % 2) * 4)
        ab = fill_f32_buf(n, a_off, 3)
        bb = fill_f32_buf(n, b_off, 11)
        got = bytes_dot_f32(ab, a_off, bb, b_off, n)
        ref = 0.0
        for i in 0..n {
            ref = ref + (mem_read_f32_le(ab, a_off + (i * 4)) * mem_read_f32_le(bb, b_off + (i * 4)))
        }
        if abs_f(got - ref) > 0.0001 { ok_dot = false }

        # AXPY: y[i] += 2.5 * x[i]
        yb = fill_f32_buf(n, b_off, 11)
        _ = bytes_axpy_f32(yb, b_off, ab, a_off, 2.5, n)
        for i in 0..n {
            orig_y = mem_read_f32_le(bb, b_off + (i * 4))
            xv = mem_read_f32_le(ab, a_off + (i * 4))
            got_y = mem_read_f32_le(yb, b_off + (i * 4))
            if abs_f(got_y - (orig_y + (2.5 * xv))) > 0.0001 { ok_axpy = false }
        }
    }

    # Exact self-axpy (y == x && y_off == x_off) MUST succeed: y += 2.0 * y == 3.0 * y
    self_b = fill_f32_buf(17, 4, 5)
    self_orig = fill_f32_buf(17, 4, 5)
    _ = bytes_axpy_f32(self_b, 4, self_b, 4, 2.0, 17)
    for i in 0..17 {
        want = mem_read_f32_le(self_orig, 4 + (i * 4)) * 3.0
        if abs_f(mem_read_f32_le(self_b, 4 + (i * 4)) - want) > 0.0001 { ok_axpy = false }
    }

    # 2) bytes_gemm_f32: all 4 transpose modes (NN/NT/TN/TT) x accum=(0,1), non-square 5x19 @ 19x11
    m = 5
    k = 19
    n = 11
    ok_gemm = true
    ga = fill_f32_buf(m * k, 0, 1)
    gb = fill_f32_buf(k * n, 0, 7)
    gout = bytes_new((m * n) * 4)
    for _ in 0..((m * n) * 4) { bytes_push(gout, 0) }
    for mode in 0..4 {
        ta = mode & 1
        tb = (mode >> 1) & 1
        ref_c = ref_gemm(ga, gb, m, k, n, ta, tb)
        # Pre-poison out with 77.0, then accum=0 must overwrite
        for idx in 0..(m * n) { _ = mem_write_f32_le(gout, idx * 4, 77.0) }
        _ = bytes_gemm_f32(ga, gb, gout, m, k, n, ta, tb, 0)
        for idx in 0..(m * n) {
            if abs_f(mem_read_f32_le(gout, idx * 4) - ref_c[idx]) > 0.01 { ok_gemm = false }
        }
        # Now accum=1 must double every element!
        _ = bytes_gemm_f32(ga, gb, gout, m, k, n, ta, tb, 1)
        for idx in 0..(m * n) {
            if abs_f(mem_read_f32_le(gout, idx * 4) - (ref_c[idx] * 2.0)) > 0.01 { ok_gemm = false }
        }
    }
    # k = 0, accum = 0 must zero out; k = 0, accum = 1 must preserve out
    for idx in 0..(m * n) { _ = mem_write_f32_le(gout, idx * 4, 99.0) }
    _ = bytes_gemm_f32(ga, gb, gout, m, 0, n, 0, 0, 0)
    for idx in 0..(m * n) {
        if mem_read_f32_le(gout, idx * 4) != 0.0 { ok_gemm = false }
    }
    for idx in 0..(m * n) { _ = mem_write_f32_le(gout, idx * 4, 12.5) }
    _ = bytes_gemm_f32(ga, gb, gout, m, 0, n, 0, 0, 1)
    for idx in 0..(m * n) {
        if mem_read_f32_le(gout, idx * 4) != 12.5 { ok_gemm = false }
    }

    # 3) IEEE-754 NaN / +Inf / -Inf / -0.0 propagation
    ok_ieee = true
    sp_a = bytes_new(32)
    sp_b = bytes_new(32)
    for _ in 0..32 {
        bytes_push(sp_a, 0)
        bytes_push(sp_b, 0)
    }
    nan_v = 0.0 / 0.0
    pinf = 1.0 / 0.0
    ninf = 0.0 - pinf
    nzero = (0.0 - 1.0) * 0.0
    _ = mem_write_f32_le(sp_a, 0, nan_v)
    _ = mem_write_f32_le(sp_b, 0, 1.0)
    d_nan = bytes_dot_f32(sp_a, 0, sp_b, 0, 4)
    if d_nan == d_nan { ok_ieee = false }

    _ = mem_write_f32_le(sp_a, 0, pinf)
    _ = mem_write_f32_le(sp_b, 0, 2.0)
    d_pinf = bytes_dot_f32(sp_a, 0, sp_b, 0, 4)
    if (d_pinf - d_pinf) == 0.0 or (d_pinf < 0.0) { ok_ieee = false }

    _ = mem_write_f32_le(sp_a, 0, ninf)
    d_ninf = bytes_dot_f32(sp_a, 0, sp_b, 0, 4)
    if (d_ninf - d_ninf) == 0.0 or (d_ninf > 0.0) { ok_ieee = false }

    _ = mem_write_f32_le(sp_a, 0, nzero)
    _ = mem_write_f32_le(sp_b, 0, 1.0)
    _ = bytes_axpy_f32(sp_a, 0, sp_b, 0, nan_v, 1)
    y0 = mem_read_f32_le(sp_a, 0)
    if y0 == y0 { ok_ieee = false }

    print("{ok_dot}|{ok_axpy}|{ok_gemm}|{ok_ieee}")
}
"""
    run_spar_prog(td, "m1_f32_simd_math_and_ieee", m1_math_src, expect_out="true|true|true|true")

    # 4b. Fail-closed trap 103 checks
    trap_cases = [
        ("m1_trap103_neg_off", "allow alloc\nrun {\n    a = bytes_new(16)\n    for _ in 0..16 { bytes_push(a, 0) }\n    _ = bytes_dot_f32(a, -4, a, 0, 1)\n}\n"),
        ("m1_trap103_off_gt_len", "allow alloc\nrun {\n    a = bytes_new(16)\n    for _ in 0..16 { bytes_push(a, 0) }\n    _ = bytes_dot_f32(a, 32, a, 0, 0)\n}\n"),
        ("m1_trap103_neg_n", "allow alloc\nrun {\n    a = bytes_new(16)\n    for _ in 0..16 { bytes_push(a, 0) }\n    _ = bytes_dot_f32(a, 0, a, 0, -1)\n}\n"),
        ("m1_trap103_wrap_n62", "allow alloc\nrun {\n    a = bytes_new(16)\n    for _ in 0..16 { bytes_push(a, 0) }\n    big = 1 << 62\n    _ = bytes_dot_f32(a, 0, a, 0, big)\n}\n"),
        ("m1_trap103_axpy_partial_overlap", "allow alloc\nrun {\n    a = bytes_new(32)\n    for _ in 0..32 { bytes_push(a, 0) }\n    _ = bytes_axpy_f32(a, 0, a, 4, 1.0, 4)\n}\n"),
        ("m1_trap103_gemm_a_eq_out", "allow alloc\nrun {\n    a = bytes_new(64)\n    b = bytes_new(64)\n    for _ in 0..64 { bytes_push(a, 0)\n bytes_push(b, 0) }\n    _ = bytes_gemm_f32(a, b, a, 2, 2, 2, 0, 0, 0)\n}\n"),
        ("m1_trap103_gemm_b_eq_out", "allow alloc\nrun {\n    a = bytes_new(64)\n    b = bytes_new(64)\n    for _ in 0..64 { bytes_push(a, 0)\n bytes_push(b, 0) }\n    _ = bytes_gemm_f32(a, b, b, 2, 2, 2, 0, 0, 0)\n}\n"),
        ("m1_trap103_axpy_ro_view_n4", "allow alloc\nrun {\n    a = bytes_new(32)\n    for _ in 0..32 { bytes_push(a, 0) }\n    v = bytes_view(a, 0, 16)\n    _ = bytes_axpy_f32(v, 0, a, 0, 1.0, 4)\n}\n"),
        ("m1_trap103_axpy_ro_view_n0", "allow alloc\nrun {\n    a = bytes_new(32)\n    for _ in 0..32 { bytes_push(a, 0) }\n    v = bytes_view(a, 0, 16)\n    _ = bytes_axpy_f32(v, 0, a, 0, 1.0, 0)\n}\n"),
        ("m1_trap103_gemm_ro_view", "allow alloc\nrun {\n    a = bytes_new(64)\n    b = bytes_new(64)\n    c = bytes_new(64)\n    for _ in 0..64 { bytes_push(a, 0)\n bytes_push(b, 0)\n bytes_push(c, 0) }\n    vc = bytes_view(c, 0, 16)\n    _ = bytes_gemm_f32(a, b, vc, 2, 2, 2, 0, 0, 0)\n}\n"),
    ]
    for tname, tsrc in trap_cases:
        run_spar_prog(td, tname, tsrc, expect_rc=103)

    # 4c. Compile-time checks: E0501 (pure fn mutating param), E0503 (parallel), E0407 (Secret), E0411 (wasm32)
    check_diag(td, "m1_e0501_axpy_pure_param",
               "pure fn bad(y: bytes, x: bytes) {\n    _ = bytes_axpy_f32(y, 0, x, 0, 1.0, 1)\n}\nfn main() {}\n",
               "E0501")
    check_diag(td, "m1_e0501_gemm_pure_param",
               "pure fn bad(a: bytes, b: bytes, c: bytes) {\n    _ = bytes_gemm_f32(a, b, c, 1, 1, 1, 0, 0, 0)\n}\nfn main() {}\n",
               "E0501")
    check_diag(td, "m1_e0503_axpy_parallel",
               "allow alloc\nallow thread\nrun {\n    a = bytes_new(16)\n    b = bytes_new(16)\n    parallel {\n        _ = bytes_axpy_f32(a, 0, b, 0, 1.0, 1)\n    }\n}\n",
               "E0503")
    check_diag(td, "m1_e0503_gemm_parallel",
               "allow alloc\nallow thread\nrun {\n    a = bytes_new(16)\n    b = bytes_new(16)\n    c = bytes_new(16)\n    parallel {\n        _ = bytes_gemm_f32(a, b, c, 1, 1, 1, 0, 0, 0)\n    }\n}\n",
               "E0503")
    check_diag(td, "m1_e0407_dot_secret",
               "allow alloc\nfn f(s: Secret, b: bytes) float { return bytes_dot_f32(s, 0, b, 0, 1) }\nfn main() {}\n",
               "E0407")
    check_diag(td, "m1_e0407_axpy_secret",
               "allow alloc\nfn f(y: bytes, s: Secret) { _ = bytes_axpy_f32(y, 0, s, 0, 1.0, 1) }\nfn main() {}\n",
               "E0407")
    check_diag(td, "m1_e0407_gemm_secret",
               "allow alloc\nfn f(s: Secret, b: bytes, c: bytes) { _ = bytes_gemm_f32(s, b, c, 1, 1, 1, 0, 0, 0) }\nfn main() {}\n",
               "E0407")
    # Wave 3 W1 upgraded bytes_{dot,axpy,gemm}_f32 to native Wasm SIMD128 (verify 0-error compile; Q4_K remains E0411)
    for wname, wsrc in (
        ("m1_wasm32_simd_dot", "pure fn f(a: bytes, b: bytes) float { return bytes_dot_f32(a, 0, b, 0, 1) }\n"),
        ("m1_wasm32_simd_axpy", "fn f(y: bytes, x: bytes) { _ = bytes_axpy_f32(y, 0, x, 0, 1.0, 1) }\n"),
        ("m1_wasm32_simd_gemm", "fn f(a: bytes, b: bytes, c: bytes) { _ = bytes_gemm_f32(a, b, c, 1, 1, 1, 0, 0, 0) }\n"),
    ):
        wp = os.path.join(td, f"{wname}.spar")
        wo = os.path.join(td, f"{wname}.wasm")
        with open(wp, "w", encoding="utf-8") as wf:
            wf.write(wsrc)
        rw = subprocess.run([SPAR, "build", "--target=wasm32", wp, "-o", wo], cwd=ROOT, capture_output=True, text=True, timeout=15)
        if rw.returncode == 0 and os.path.isfile(wo) and open(wo, "rb").read(4) == b"\x00asm":
            ok(f"{wname}: compiles natively to Wasm32 SIMD128 ({os.path.getsize(wo)} B)")
        else:
            fail(f"{wname}: rc={rw.returncode} err={(rw.stdout + rw.stderr)[:200]!r}")

    # 4d. Performance proof test: bytes_dot_f32 (4096 elems x 2000 iters) vs f64_dot >= 1.5x faster
    perf_src = """allow stdout
allow alloc
allow clock

use std/mem

run {
    n = 4096
    iters = 2000
    a32 = bytes_new(n * 4)
    b32 = bytes_new(n * 4)
    for _ in 0..(n * 4) {
        bytes_push(a32, 0)
        bytes_push(b32, 0)
    }
    a64: [float] = []
    b64: [float] = []
    for i in 0..n {
        va = (((i % 17) - 8) as float) * 0.125
        vb = (((i % 13) - 6) as float) * 0.125
        _ = mem_write_f32_le(a32, i * 4, va)
        _ = mem_write_f32_le(b32, i * 4, vb)
        push(a64, va)
        push(b64, vb)
    }
    # Warmup
    acc = 0.0
    for _ in 0..50 {
        acc = acc + bytes_dot_f32(a32, 0, b32, 0, n)
        acc = acc + f64_dot(a64, 0, b64, 0, n)
    }

    best_f32 = 9223372036854775807
    best_f64 = 9223372036854775807
    for _ in 0..3 {
        t0 = clock_ns()
        s32 = 0.0
        for _ in 0..iters {
            s32 = s32 + bytes_dot_f32(a32, 0, b32, 0, n)
        }
        dt32 = clock_ns() - t0
        if dt32 < best_f32 { best_f32 = dt32 }

        t1 = clock_ns()
        s64 = 0.0
        for _ in 0..iters {
            s64 = s64 + f64_dot(a64, 0, b64, 0, n)
        }
        dt64 = clock_ns() - t1
        if dt64 < best_f64 { best_f64 = dt64 }
        acc = acc + (s32 - s64)
    }
    print("{best_f32}|{best_f64}|{acc}")
}
"""
    out = run_spar_prog(td, "m1_perf_dot_f32_vs_f64", perf_src, expect_rc=0)
    if out is not None:
        parts = out.strip().split("|")
        try:
            ns32 = int(parts[0])
            ns64 = int(parts[1])
            ratio = (ns64 / ns32) if ns32 > 0 else 0.0
            if ratio >= 1.5:
                ok(f"m1_perf_proof: bytes_dot_f32 {ns32 / 1e6:.2f} ms vs f64_dot {ns64 / 1e6:.2f} ms ({ratio:.2f}x faster >= 1.5x)")
            else:
                fail(f"m1_perf_proof: bytes_dot_f32 {ns32 / 1e6:.2f} ms vs f64_dot {ns64 / 1e6:.2f} ms ({ratio:.2f}x < 1.5x)")
        except Exception as exc:
            fail(f"m1_perf_proof: failed to parse {out!r}: {exc}")

    # 4e. Cross-compile ALL 5 native targets & verify valid ELF64 / Mach-O / PE32+ headers + W^X
    for tgt in ALL_NATIVE_TARGETS:
        sp = os.path.join(td, f"m1_wx_{tgt}.spar")
        ext = ".exe" if tgt.startswith("windows-") else ".bin"
        bp = os.path.join(td, f"m1_wx_{tgt}{ext}")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(m1_math_src)
        rb = subprocess.run([SPAR, "build", f"--target={tgt}", sp, "-o", bp],
                            cwd=ROOT, capture_output=True, text=True, timeout=20)
        if rb.returncode != 0:
            fail(f"m1_5target_wx_{tgt}: build failed: {(rb.stdout + rb.stderr)[:300]!r}")
            continue
        wx_ok, detail = validate_binary_wx(bp, tgt)
        if wx_ok:
            ok(f"m1_5target_wx_{tgt}: {detail}")
        else:
            fail(f"m1_5target_wx_{tgt}: {detail}")


# =============================================================================
# 5. L2 — Zero-Copy Read-Only `bytes_view(b, lo, hi)`
# =============================================================================
def test_l2_bytes_view(td):
    print("\n=== 5. L2: Zero-Copy Read-Only `bytes_view(b, lo, hi)` ===")

    mm_file = os.path.join(td, "view_mm_sample.bin")
    with open(mm_file, "wb") as f:
        f.write(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")

    # 5a. Zero-copy over bytes, str, mmap_readonly, nested views, empty views,
    #     COW-on-grow (small & 128KiB+ heap-grown parent), bytes_take_str, munmap_bytes(view),
    #     arena promotion, and seamless pass into bytes_dot_f32 / bytes_gemm_f32
    l2_src = f"""allow stdout
allow alloc
allow fs.read

use std/mem

fn make_arena_view() bytes {{
    arena 16384 {{
        tmp = bytes_new(32)
        bytes_push_str(tmp, "HEADER_PAYLOAD_TAIL")
        return bytes_view(tmp, 7, 14)
    }}
    return bytes_new(0)
}}

run {{
    # 1) Zero-copy over bytes + nested view + empty view
    parent = bytes_new(32)
    for i in 0..24 {{ bytes_push(parent, 65 + i) }}
    v1 = bytes_view(parent, 4, 20)
    v2 = bytes_view(v1, 2, 10)
    # Zero-copy proof: mutate parent[6] (which is v1[2] and v2[0]) -> visible immediately in v2!
    bytes_set(parent, 6, 90)
    v_empty1 = bytes_view(parent, 5, 5)
    v_empty2 = bytes_view(parent, 24, 24)
    ok1 = (len(v1) == 16) and ((len(v2) == 8) and ((bytes_get(v2, 0) == 90) and ((len(v_empty1) == 0) and (len(v_empty2) == 0))))

    # 2) bytes_view over str & mmap_readonly
    s = "hello_zero_copy_world"
    vs = bytes_view(s, 6, 15)
    mm = mmap_readonly("{mm_file}")
    vmm = bytes_view(mm, 10, 16)
    ok2 = (len(vs) == 9) and ((bytes_get(vs, 0) == 122) and ((len(vmm) == 6) and ((bytes_get(vmm, 0) == 65) and (bytes_get(vmm, 5) == 70))))

    # 3) COW-on-grow: small parent AND 128 KiB+ heap-grown parent must NOT be mutated
    small_p = bytes_new(16)
    bytes_push_str(small_p, "ABCDEFGH")
    vs_cow = bytes_view(small_p, 1, 5)  # "BCDE"
    bytes_push(vs_cow, 42)
    bytes_push_str(vs_cow, "!")
    ok3a = (len(small_p) == 8) and (bytes_starts_with(small_p, "ABCDEFGH") and ((len(vs_cow) == 6) and bytes_starts_with(vs_cow, "BCDE*!")))

    big_n = 140000
    big_p = bytes_new(big_n)
    for i in 0..big_n {{ bytes_push(big_p, 65 + (i % 26)) }}
    orig_b10 = bytes_get(big_p, 10)
    orig_b100000 = bytes_get(big_p, 100000)
    vb_cow = bytes_view(big_p, 10, 100000)
    bytes_push(vb_cow, 42)
    bytes_push_str(vb_cow, "!")
    ok3b = (len(big_p) == big_n) and ((bytes_get(big_p, 10) == orig_b10) and ((bytes_get(big_p, 100000) == orig_b100000) and (len(vb_cow) == 99992)))

    # 4) bytes_take_str(view) does not mutate parent; munmap_bytes(view) does not unmap parent mmap_readonly
    ts_p = bytes_new(16)
    bytes_push_str(ts_p, "0123456789")
    v_ts = bytes_view(ts_p, 2, 7)
    taken = bytes_take_str(v_ts)
    _ = munmap_bytes(vmm)
    # Parent mmap_readonly must STILL be readable after munmap_bytes(view)!
    mm_still_ok = (bytes_get(mm, 10) == 65) and (bytes_get(mm, 35) == 90)
    _ = munmap_bytes(mm)
    ok4 = (taken == "23456") and ((len(ts_p) == 10) and (bytes_starts_with(ts_p, "0123456789") and mm_still_ok))

    # 5) Returning bytes_view out of arena promotes cleanly (0 UAF after arena reclaimed)
    av = make_arena_view()
    arena 16384 {{
        clob = bytes_new(1024)
        for _ in 0..1024 {{ bytes_push(clob, 0x58) }}
    }}
    ok5 = (len(av) == 7) and bytes_starts_with(av, "PAYLOAD")

    # 6) bytes_view passed directly into bytes_dot_f32 and bytes_gemm_f32 (as read-only a/b)
    fa = bytes_new(32)
    fb = bytes_new(32)
    fc = bytes_new(16)
    for _ in 0..32 {{ bytes_push(fa, 0)\n bytes_push(fb, 0) }}
    for _ in 0..16 {{ bytes_push(fc, 0) }}
    _ = mem_write_f32_le(fa, 4, 1.0)
    _ = mem_write_f32_le(fa, 8, 2.0)
    _ = mem_write_f32_le(fa, 12, 3.0)
    _ = mem_write_f32_le(fa, 16, 4.0)
    _ = mem_write_f32_le(fb, 8, 5.0)
    _ = mem_write_f32_le(fb, 12, 6.0)
    _ = mem_write_f32_le(fb, 16, 7.0)
    _ = mem_write_f32_le(fb, 20, 8.0)
    va = bytes_view(fa, 4, 20)
    vb = bytes_view(fb, 8, 24)
    d = bytes_dot_f32(va, 0, vb, 0, 4)
    _ = bytes_gemm_f32(va, vb, fc, 2, 2, 2, 0, 0, 0)
    # [[1,2],[3,4]] @ [[5,6],[7,8]] = [[19,22],[43,50]]
    ok6 = (d == 70.0) and ((mem_read_f32_le(fc, 0) == 19.0) and ((mem_read_f32_le(fc, 4) == 22.0) and ((mem_read_f32_le(fc, 8) == 43.0) and (mem_read_f32_le(fc, 12) == 50.0))))

    print("{{ok1}}|{{ok2}}|{{ok3a}}|{{ok3b}}|{{ok4}}|{{ok5}}|{{ok6}}")
}}
"""
    run_spar_prog(td, "l2_bytes_view_full", l2_src, expect_out="true|true|true|true|true|true|true")

    # 5b. OOB & Read-Only trap 103 checks
    l2_traps = [
        ("l2_trap103_lo_neg", "allow alloc\nrun {\n    b = bytes_new(8)\n    bytes_push_str(b, \"abcd\")\n    _ = bytes_view(b, -1, 2)\n}\n"),
        ("l2_trap103_hi_lt_lo", "allow alloc\nrun {\n    b = bytes_new(8)\n    bytes_push_str(b, \"abcd\")\n    _ = bytes_view(b, 3, 2)\n}\n"),
        ("l2_trap103_hi_gt_len", "allow alloc\nrun {\n    b = bytes_new(8)\n    bytes_push_str(b, \"abcd\")\n    _ = bytes_view(b, 0, 5)\n}\n"),
        ("l2_trap103_set_view", "allow alloc\nrun {\n    b = bytes_new(8)\n    bytes_push_str(b, \"abcd\")\n    v = bytes_view(b, 0, 4)\n    bytes_set(v, 0, 99)\n}\n"),
        ("l2_trap103_set_mmap_ro", f'allow fs.read\nallow alloc\nrun {{\n    mm = mmap_readonly("{mm_file}")\n    bytes_set(mm, 0, 99)\n}}\n'),
        ("l2_trap103_fused_set_view", "allow alloc\nrun {\n    b = bytes_new(8)\n    bytes_push_str(b, \"abcd\")\n    v = bytes_view(b, 0, 4)\n    bytes_set(v, 0, bytes_get(v, 0) + 1)\n}\n"),
    ]
    for tname, tsrc in l2_traps:
        run_spar_prog(td, tname, tsrc, expect_rc=103)

    # 5c. Compile-time checks: E0407 (Secret), E0411 (wasm32), and 0-allow pure fn calling bytes_view
    check_diag(td, "l2_e0407_secret",
               "allow alloc\nfn f(s: Secret) bytes { return bytes_view(s, 0, 1) }\nfn main() {}\n",
               "E0407")
    # Wave 3 W1 upgraded bytes_view to native Wasm32 zero-copy RO slice
    wv_sp = os.path.join(td, "l2_wasm32_view.spar")
    wv_out = os.path.join(td, "l2_wasm32_view.wasm")
    with open(wv_sp, "w", encoding="utf-8") as wf:
        wf.write("pure fn f(b: bytes) bytes { return bytes_view(b, 0, 1) }\n")
    rwv = subprocess.run([SPAR, "build", "--target=wasm32", wv_sp, "-o", wv_out], cwd=ROOT, capture_output=True, text=True, timeout=15)
    if rwv.returncode == 0 and os.path.isfile(wv_out) and open(wv_out, "rb").read(4) == b"\x00asm":
        ok(f"l2_wasm32_view: compiles natively to Wasm32 ({os.path.getsize(wv_out)} B)")
    else:
        fail(f"l2_wasm32_view: rc={rwv.returncode} err={(rwv.stdout + rwv.stderr)[:200]!r}")

    pure_view_sp = os.path.join(td, "l2_pure_view.spar")
    with open(pure_view_sp, "w", encoding="utf-8") as f:
        f.write("pure fn slice_ro(b: bytes) int {\n    v = bytes_view(b, 0, len(b))\n    return len(v)\n}\n")
    ri = subprocess.run([SPAR, "inspect", "--json", pure_view_sp], cwd=ROOT, capture_output=True, text=True, timeout=15)
    if ri.returncode == 0:
        doc = json.loads(ri.stdout)
        if doc.get("allowed") == "pure":
            ok("l2_pure_fn_bytes_view: 0-allow pure fn accepted (allowed=pure)")
        else:
            fail(f"l2_pure_fn_bytes_view: expected allowed=pure, got {doc.get('allowed')!r}")
    else:
        fail(f"l2_pure_fn_bytes_view: inspect failed rc={ri.returncode} err={ri.stderr[:200]!r}")

    # 5d. Cross-compile L2 on all other native targets with header + W^X validation
    for tgt in CROSS_TARGETS:
        run_spar_prog(td, f"l2_xbuild_{tgt}", l2_src, target=tgt, verify_wx=True)


# =============================================================================
# 6. Independent Red-Team Audit Regressions (All 11 Findings: CRITICAL-1..LOW-2)
# =============================================================================
def test_redteam_regressions(td):
    print("\n=== 6. Red-Team Audit Regressions (CRITICAL-1 .. LOW-2) ===")

    # Helper to test W1010 on BOTH host (check) AND --target=x86_64 (build)
    def check_w1010_both_arches(name, src, expect_w1010, extra_args=None):
        sp = os.path.join(td, f"{name}.spar")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(src)
        ea = list(extra_args or [])
        # 1) Host `spar check`
        r_chk = subprocess.run([SPAR, "check"] + ea + [sp], cwd=ROOT, capture_output=True, text=True, timeout=15)
        comb_chk = r_chk.stdout + r_chk.stderr
        if expect_w1010:
            if "W1010" in comb_chk and (("--strict-safety" not in ea and "--strict" not in ea) or r_chk.returncode != 0):
                ok(f"{name}_host: W1010 (rc={r_chk.returncode})")
            else:
                fail(f"{name}_host: expected W1010, got rc={r_chk.returncode} out={comb_chk[:260]!r}")
        else:
            if r_chk.returncode == 0 and "W1010" not in comb_chk:
                ok(f"{name}_host: clean rc=0 (0 W1010)")
            else:
                fail(f"{name}_host: expected clean 0 W1010, got rc={r_chk.returncode} out={comb_chk[:260]!r}")

        # 2) `--target=x86_64` `spar build` (exercises codegen_x64 W1010 path)
        bp_x64 = os.path.join(td, f"{name}.x64")
        # `spar build` surfaces W1010 warnings when `--strict-safety` is enabled.
        if expect_w1010:
            b_args = ["--strict-safety"]
        else:
            b_args = [a for a in ea if a == "--strict-safety"]
        r_x64 = subprocess.run([SPAR, "build", "--target=x86_64"] + b_args + [sp, "-o", bp_x64],
                               cwd=ROOT, capture_output=True, text=True, timeout=15)
        comb_x64 = r_x64.stdout + r_x64.stderr
        if expect_w1010:
            if "W1010" in comb_x64 and r_x64.returncode != 0:
                ok(f"{name}_x86_64: W1010 (rc={r_x64.returncode})")
            else:
                fail(f"{name}_x86_64: expected W1010 rc!=0, got rc={r_x64.returncode} out={comb_x64[:260]!r}")
        else:
            if r_x64.returncode == 0 and "W1010" not in comb_x64:
                ok(f"{name}_x86_64: clean rc=0 (0 W1010)")
            else:
                fail(f"{name}_x86_64: expected clean 0 W1010, got rc={r_x64.returncode} out={comb_x64[:260]!r}")

    # 6.1 CRITICAL-1: Earlier-sibling fallible method & function declared BEFORE record
    crit1_src = """allow stdout
allow alloc

record Pair {
    x: int
    y: int
    tag: str
}

fn clobber(v: int) int {
    p1 = Pair(x: v + 1, y: v + 2, tag: "c_" + int_to_str(v))
    p2 = Pair(x: p1.x * 3, y: p1.y * 5, tag: "d_" + int_to_str(v))
    return p2.x + p2.y
}

# Function declared BEFORE `record Acc` calling `try a.make_rec(k)` returning `Pair ! str`
fn early_call_rec(a: Acc, k: int) Pair ! str {
    r = try a.make_rec(k) with "early_fn"
    return r
}

record Acc {
    base: int

    # Earlier sibling calling LATER-declared fallible sibling `inner`
    fn wrapper(x: int) int ! str {
        v = try inner(x) with "wrapper_ctx"
        return v + 10
    }

    fn inner(x: int) int ! str {
        if x < 0 { fail "late_neg" }
        return base + x
    }

    fn make_rec(k: int) Pair ! str {
        if k == 0 { fail "zero_rec" }
        return Pair(x: base + k, y: k * 7, tag: "rec_" + int_to_str(k))
    }
}

run {
    a = Acc(base: 100)
    w_ok = a.wrapper(5) or -1
    w_err = ""
    w_v = a.wrapper(-2) catch e {
        w_err = err_root(e)
        -99
    }
    p_ok = early_call_rec(a, 6) or Pair(x: 0, y: 0, tag: "bad")
    _ = clobber(777)
    _ = clobber(888)
    p_err = ""
    _ = early_call_rec(a, 0) catch e {
        p_err = err_root(e)
        Pair(x: 0, y: 0, tag: "")
    }
    ok1 = (w_ok == 115) and ((w_v == -99) and (w_err == "late_neg"))
    ok2 = (p_ok.x == 106) and ((p_ok.y == 42) and ((p_ok.tag == "rec_6") and (p_err == "zero_rec")))
    print("{ok1}|{ok2}")
}
"""
    run_spar_prog(td, "rt_crit1_forward_sibling_host", crit1_src, expect_out="true|true")
    run_spar_prog(td, "rt_crit1_forward_sibling_x64", crit1_src, target="x86_64", verify_wx=True)

    crit1_e0703_src = """fn early_unhandled(a: Acc) {
    a.inner(1)
}
record Acc {
    base: int
    fn inner(x: int) int ! str {
        if x < 0 { fail "neg" }
        return base + x
    }
}
run {
    a = Acc(base: 1)
    early_unhandled(a)
}
"""
    check_diag(td, "rt_crit1_forward_e0703_host", crit1_e0703_src, "E0703")
    check_diag(td, "rt_crit1_forward_e0703_x64", crit1_e0703_src, "E0703", cmd_verb="build", target="x86_64")

    # 6.2 HIGH-1: Forwarding `return make_item(k)` (`Item ! str`) inside an `arena` block
    high1_src = """allow stdout
allow alloc

record Item {
    a: int
    b: int
    tag: str
}

record Repo {
    base: int

    fn make_item(k: int) Item ! str {
        if k < 0 { fail "bad_k_" + int_to_str(k) }
        return Item(a: base + k, b: k * 9, tag: "it_" + int_to_str(k))
    }

    fn arena_fwd(k: int) Item ! str {
        arena 8192 {
            return make_item(k)
        }
        fail "unreachable"
    }
}

run {
    rp = Repo(base: 50)
    it = rp.arena_fwd(4) or Item(a: 0, b: 0, tag: "bad")
    err_s = ""
    _ = rp.arena_fwd(-3) catch e {
        err_s = err_root(e)
        Item(a: 0, b: 0, tag: "")
    }
    arena 8192 {
        junk = "ZZZZZZZZZZZZ_" + int_to_str(123456)
        _ = len(junk)
    }
    ok1 = (it.a == 54) and ((it.b == 36) and ((it.tag == "it_4") and (err_s == "bad_k_-3")))
    print("{ok1}")
}
"""
    run_spar_prog(td, "rt_high1_arena_fwd_host", high1_src, expect_out="true")
    run_spar_prog(td, "rt_high1_arena_fwd_x64", high1_src, target="x86_64", verify_wx=True)
    run_spar_prog(td, "rt_high1_arena_fwd_win64", high1_src, target="windows-x86_64", verify_wx=True)

    # 6.3 HIGH-2: x86_64 W1010 parity (`check`, `not (not (...))`, record construction inside contract)
    check_w1010_both_arches(
        "rt_high2_check_neq",
        "record R {\n    x: float\n    check x != 0.0\n}\nrun { _ = R(x: 1.0) }\n",
        expect_w1010=True, extra_args=["--strict"],
    )
    check_w1010_both_arches(
        "rt_high2_check_not_lt",
        "record R {\n    x: float\n    check not (x < 0.0)\n}\nrun { _ = R(x: 1.0) }\n",
        expect_w1010=True, extra_args=["--strict"],
    )
    check_w1010_both_arches(
        "rt_high2_check_strict_safety",
        "record R {\n    x: float\n    check x >= 0.0\n}\nrun { _ = R(x: 1.0) }\n",
        expect_w1010=True, extra_args=["--strict-safety"],
    )
    check_w1010_both_arches(
        "rt_high2_double_not_clean",
        "pure fn f(x: float) float {\n    given not (not (x >= 0.0))\n    return x\n}\nrun { _ = f(1.0) }\n",
        expect_w1010=False,
    )
    check_w1010_both_arches(
        "rt_high2_double_not_strict_clean",
        "pure fn f(x: float) float {\n    given (x == x) and (not (not (x >= 0.0)))\n    return x\n}\nrun { _ = f(1.0) }\n",
        expect_w1010=False, extra_args=["--strict-safety"],
    )
    check_w1010_both_arches(
        "rt_high2_rec_ctor_in_contract",
        "record Point {\n    x: float\n    y: float\n    check (x == x) and (y == y)\n}\npure fn f(a: float, b: float) float {\n    given Point(x: a, y: b).x != 0.0\n    return a\n}\nrun { _ = f(1.0, 2.0) }\n",
        expect_w1010=True, extra_args=["--strict"],
    )

    # 6.4 HIGH-3: --strict-safety fail-open `or`, multi-var masking, and `p.x != p.x` field self-compare
    check_w1010_both_arches(
        "rt_high3_or_neq_bypass",
        "pure fn f(x: float) float {\n    given (x != x) or (x >= 0.0)\n    return x\n}\nrun { _ = f(1.0) }\n",
        expect_w1010=True, extra_args=["--strict-safety"],
    )
    check_w1010_both_arches(
        "rt_high3_or_eq_bypass",
        "pure fn f(x: float) float {\n    given (x == x) or (x >= 0.0)\n    return x\n}\nrun { _ = f(1.0) }\n",
        expect_w1010=True, extra_args=["--strict-safety"],
    )
    check_w1010_both_arches(
        "rt_high3_multivar_masking",
        "pure fn f(a: float, b: float) float {\n    given (a == a) and (b >= 0.0)\n    return a + b\n}\nrun { _ = f(1.0, 2.0) }\n",
        expect_w1010=True, extra_args=["--strict-safety"],
    )
    check_w1010_both_arches(
        "rt_high3_multivar_both_guarded",
        "pure fn f(a: float, b: float) float {\n    given (a == a) and ((b == b) and ((a >= 0.0) and (b >= 0.0)))\n    return a + b\n}\nrun { _ = f(1.0, 2.0) }\n",
        expect_w1010=False, extra_args=["--strict-safety"],
    )
    check_w1010_both_arches(
        "rt_high3_field_self_cmp",
        "record P {\n    x: float\n}\npure fn f1(p: P) float {\n    given not (p.x != p.x)\n    return p.x\n}\npure fn f2(p: P) float {\n    given (p.x == p.x) and (p.x >= 0.0)\n    return p.x\n}\nrun {\n    p = P(x: 1.0)\n    _ = f1(p)\n    _ = f2(p)\n}\n",
        expect_w1010=False, extra_args=["--strict-safety"],
    )

    # 6.5 HIGH-4: munmap_bytes(view) == -1 & preserves len/bytes; munmap_bytes(normal) == -1; double munmap_bytes(mm) -> 0 then -1
    mm_rt_file = os.path.join(td, "rt_high4_mm.bin")
    with open(mm_rt_file, "wb") as f:
        f.write(b"ABCDEFGHIJKLMNOP")
    high4_src = f"""allow stdout
allow alloc
allow fs.read

run {{
    b = bytes_new(16)
    bytes_push_str(b, "hello_world!")
    v = bytes_view(b, 6, 11)
    rv = munmap_bytes(v)
    ok_v = (rv == -1) and ((len(v) == 5) and (bytes_get(v, 0) == 119))
    rb = munmap_bytes(b)
    ok_b = (rb == -1) and ((len(b) == 12) and (bytes_get(b, 0) == 104))

    mm = mmap_readonly("{mm_rt_file}")
    r1 = munmap_bytes(mm)
    r2 = munmap_bytes(mm)
    ok_mm = (r1 == 0) and (r2 == -1)
    print("{{ok_v}}|{{ok_b}}|{{ok_mm}}")
}}
"""
    run_spar_prog(td, "rt_high4_munmap_safety_host", high4_src, expect_out="true|true|true")
    run_spar_prog(td, "rt_high4_munmap_safety_x64", high4_src, target="x86_64", verify_wx=True)

    # 6.6 HIGH-5: bytes_clear(view) preserves v0.6.6 handle-only COW contract without mutating parent
    high5_cow_src = """allow stdout
allow alloc
run {
    b = bytes_new(8)
    bytes_push_str(b, "abcd")
    v = bytes_view(b, 0, 4)
    bytes_clear(v)
    l0 = len(v)
    bytes_push_str(v, "Z!")
    ok_p = (len(b) == 4) and (str_slice(b, 0, 4) == "abcd")
    ok_v = (l0 == 0) and (str_slice(v, 0, len(v)) == "Z!")
    print("{ok_p}|{ok_v}")
}
"""
    run_spar_prog(td, "rt_high5_clear_view_cow_parent_safe", high5_cow_src, expect_out="true|true")
    run_spar_prog(
        td, "rt_high5_clear_view_still_ro_trap103",
        "allow alloc\nrun {\n    b = bytes_new(8)\n    bytes_push_str(b, \"abcd\")\n    v = bytes_view(b, 0, 4)\n    bytes_clear(v)\n    bytes_set(v, 0, 99)\n}\n",
        expect_rc=103,
    )
    run_spar_prog(
        td, "rt_high5_clear_mmap_cow_safe",
        f'allow stdout\nallow fs.read\nallow alloc\nrun {{\n    mm = mmap_readonly("{mm_rt_file}")\n    bytes_clear(mm)\n    bytes_push(mm, 65)\n    print("{{len(mm)}}|{{bytes_get(mm, 0)}}")\n}}\n',
        expect_out="1|65",
    )

    # 6.7 MEDIUM-1: bytes_gemm_f32 m/k/n == 0 alias trap 103 parity
    run_spar_prog(
        td, "rt_med1_gemm_zero_alias_all_trap103",
        "allow alloc\nrun {\n    out = bytes_new(16)\n    for _ in 0..16 { bytes_push(out, 0) }\n    _ = bytes_gemm_f32(out, out, out, 0, 0, 0, 0, 0, 0)\n}\n",
        expect_rc=103,
    )
    run_spar_prog(
        td, "rt_med1_gemm_k0_alias_trap103",
        "allow alloc\nrun {\n    out = bytes_new(16)\n    b = bytes_new(16)\n    for _ in 0..16 { bytes_push(out, 0)\n bytes_push(b, 0) }\n    _ = bytes_gemm_f32(out, b, out, 2, 0, 2, 0, 0, 0)\n}\n",
        expect_rc=103,
    )

    # 6.8 MEDIUM-2: `build --strict-safety --diag=json` + `spar explain W1010`
    sp_m2 = os.path.join(td, "rt_med2_unsafe.spar")
    bp_m2 = os.path.join(td, "rt_med2_unsafe.bin")
    with open(sp_m2, "w", encoding="utf-8") as f:
        f.write("pure fn f(x: float) float {\n    given x >= 0.0\n    return x\n}\nrun { _ = f(1.0) }\n")
    r_m2 = subprocess.run([SPAR, "build", sp_m2, "--strict-safety", "--diag=json", "-o", bp_m2],
                          cwd=ROOT, capture_output=True, text=True, timeout=15)
    comb_m2 = r_m2.stdout.strip()
    json_ok = False
    if r_m2.returncode != 0 and comb_m2:
        for line in comb_m2.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                jobj = json.loads(line)
                if jobj.get("code") == "W1010" or any(
                    isinstance(d, dict) and d.get("code") == "W1010"
                    for d in jobj.get("diagnostics", []) + jobj.get("warnings", [])
                ):
                    json_ok = True
                    break
            except Exception:
                pass
    if json_ok:
        ok(f"rt_med2_build_strict_safety_diag_json: rc={r_m2.returncode} valid JSON with code=W1010")
    else:
        fail(f"rt_med2_build_strict_safety_diag_json: rc={r_m2.returncode} out={comb_m2[:300]!r} err={r_m2.stderr[:200]!r}")

    r_exp = subprocess.run([SPAR, "explain", "W1010"], cwd=ROOT, capture_output=True, text=True, timeout=10)
    if r_exp.returncode == 0 and "W1010" in r_exp.stdout and "NaN" in r_exp.stdout:
        ok("rt_med2_explain_w1010: rc=0 with W1010 + NaN docs")
    else:
        fail(f"rt_med2_explain_w1010: rc={r_exp.returncode} out={r_exp.stdout[:200]!r}")

    # 6.9 MEDIUM-3 & LOW-2: arena-promoted bytes_view stays read-only (cap == 0 -> bytes_set traps 103, COW push works, munmap == -1)
    med3_ok_src = """allow stdout
allow alloc

fn make_av() bytes {
    arena 16384 {
        tmp = bytes_new(32)
        bytes_push_str(tmp, "XXABCDEFYY")
        return bytes_view(tmp, 2, 8)
    }
    return bytes_new(0)
}

run {
    av = make_av()
    arena 16384 {
        clob = bytes_new(1024)
        for _ in 0..1024 { bytes_push(clob, 0x41) }
    }
    ok_read = (len(av) == 6) and ((bytes_get(av, 0) == 65) and (bytes_get(av, 5) == 70))
    ok_munmap = munmap_bytes(av) == -1
    bytes_push(av, 33)
    ok_cow = (len(av) == 7) and (bytes_get(av, 6) == 33)
    print("{ok_read}|{ok_munmap}|{ok_cow}")
}
"""
    run_spar_prog(td, "rt_med3_arena_view_read_cow", med3_ok_src, expect_out="true|true|true")

    med3_trap_src = """allow alloc

fn make_av() bytes {
    arena 16384 {
        tmp = bytes_new(32)
        bytes_push_str(tmp, "XXABCDEFYY")
        return bytes_view(tmp, 2, 8)
    }
    return bytes_new(0)
}

run {
    av = make_av()
    bytes_set(av, 0, 99)
}
"""
    run_spar_prog(td, "rt_med3_arena_view_ro_trap103", med3_trap_src, expect_rc=103)
    for tgt in CROSS_TARGETS:
        run_spar_prog(td, f"rt_low2_arena_view_ro_{tgt}", med3_trap_src, target=tgt, verify_wx=True)

    # 6.10 LOW-1: std/table QuarantineMask.quarantine_rate_bps() huge-row formula (near INT64_MAX/2 -> 5000 bps)
    low1_src = """allow stdout
allow alloc

use std/table allow alloc

run {
    # Normal rate: 2 of 8 = 2500 bps
    qm = quarantine_mask_new(8)
    qm.mark_quarantined(1, QERR_RANGE())
    qm.mark_quarantined(5, QERR_TYPE())
    r_norm = qm.quarantine_rate_bps()

    # Synthetic huge row count near INT64_MAX / 2: must compute 5000 bps (not 0!)
    huge_n = 4611686018427380000
    huge_q = 2305843009213690000
    qm_huge = QuarantineMask(
        nrows: huge_n,
        valid_bm: ints_new(1),
        error_codes: ints_new(1),
        quarantined_count: huge_q
    )
    r_huge = qm_huge.quarantine_rate_bps()

    # Edge: 100% quarantined at huge scale -> 10000 bps
    qm_all = QuarantineMask(
        nrows: huge_n,
        valid_bm: ints_new(1),
        error_codes: ints_new(1),
        quarantined_count: huge_n
    )
    r_all = qm_all.quarantine_rate_bps()

    print("{r_norm}|{r_huge}|{r_all}")
}
"""
    run_spar_prog(td, "rt_low1_quarantine_rate_bps_huge", low1_src, expect_out="2500|5000|10000")


def main():
    print(f"=== SparLang v0.8.0 Wave 1 Comprehensive Test Suite (host={HOST_ARCH}, bin={SPAR}) ===")
    td = tempfile.mkdtemp(prefix="spar_v080_wave1_")
    try:
        test_track_1a(td)
        test_l1_fallible_methods(td)
        test_s1_nan_safety_lint(td)
        test_m1_f32_simd(td)
        test_l2_bytes_view(td)
        test_redteam_regressions(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSUMMARY: {PASSED} passed, {FAILED} failed")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
