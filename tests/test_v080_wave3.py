#!/usr/bin/env python3
"""Suite #55: SparLang v0.8.0 Wave 3 Permanent Regression Suite (Multi-Arch Safe: aarch64 + x86_64 + wasm32).

Covers all v0.8.0 Wave 3 deliverables and P0 fixes:
  1. W1        — `--target=wasm32` Phase 3: Wasm SIMD128 (`v128` `0xFD`) + Zero-Copy Host Slice ABI + `ISSUE-093`
  2. ISSUE-094 — 64-Bit Hex, Binary `0b`/`0B`, and `KB/MB/GB` Overflow Guards (`E0109`/`E0301`, 6-target)
  3. ISSUE-093 — `bytes_push_f64` & `bytes_push_f32` Auto-Grow, `const bytes` `trap 103`, `parallel` `E0503` Parity
  4. ISSUE-095 — Linux Nested `--sandbox` + `allow proc` Monotonic Seccomp-BPF + Landlock Narrowing + 928 B Floor
  5. ISSUE-099 — Linux `--sandbox` + `allow proc` Capability-Scoped Child Syscalls (`pread64`, `getrandom`, `fs.write`, `clock`, `mem.lock`)
  6. R1        — `std/http.spar` `SO_REUSEPORT` Helpers + `examples/reuseport_http.spar` Live `--sandbox` Smoke Test
  7. D1        — Interactive Browser `.wasm` Playground (`playground/host.js` < 40 LOC + `build_playground.spar` 0-import)
"""

import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
NODE = shutil.which("node")
_MACH = platform.machine().lower()
HOST_ARCH = (
    "macos-arm64"
    if (platform.system() == "Darwin" and _MACH in ("aarch64", "arm64"))
    else ("aarch64" if _MACH in ("aarch64", "arm64") else "x86_64")
)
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


def parse_wasm_sections(data):
    """Return list of (sec_id, payload_bytes) for a Wasm binary."""
    if len(data) < 8 or data[:8] != b"\x00asm\x01\x00\x00\x00":
        return None
    secs = []
    pos = 8
    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        sec_len, pos = _read_uleb128(data, pos)
        secs.append((sec_id, data[pos:pos + sec_len]))
        pos += sec_len
    return secs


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
            elif p_type == 2:  # PT_DYNAMIC
                return False, "unexpected PT_DYNAMIC in static ELF64"
        if loads == 0:
            return False, "no PT_LOAD segments"
        return True, f"ELF64 {target} static W^X ({len(data)} B, {loads} PT_LOAD)"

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
        secs = parse_wasm_sections(data)
        if secs is None:
            return False, f"bad wasm magic {data[:8]!r}"
        if check_zero_imports:
            for sid, _ in secs:
                if sid == 2:
                    return False, "unexpected wasm Import section (id=2)"
            return True, f"wasm32 0-import ({len(data)} B)"
        return True, f"wasm32 ({len(data)} B)"

    return False, f"unknown target {target}"


def build_spar(td, name, src, target=None, extra_build_args=None, timeout=20):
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
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    return r, bp, sp


def run_spar_prog(td, name, src, expect_out=None, expect_rc=0, target=None,
                  extra_build_args=None, verify_wx=False, timeout=20,
                  return_size=False):
    rb, bp, _ = build_spar(td, name, src, target=target, extra_build_args=extra_build_args, timeout=timeout)
    if rb.returncode != 0:
        fail(f"{name}: build failed (rc={rb.returncode}): {(rb.stdout + rb.stderr)[:350]}")
        return (None, 0) if return_size else None
    bsize = os.path.getsize(bp)
    eff_target = target or HOST_ARCH
    if verify_wx:
        wx_ok, detail = validate_binary_wx(bp, eff_target)
        if not wx_ok:
            fail(f"{name} ({eff_target}): header/W^X check failed: {detail}")
            return (None, bsize) if return_size else None
    if target and target != HOST_ARCH:
        detail = f"{bsize} B"
        if verify_wx:
            _, detail = validate_binary_wx(bp, target)
        ok(f"{name} ({target}): cross-built ({detail})")
        return ("", bsize) if return_size else ""
    rr = subprocess.run([bp], cwd=td, capture_output=True, text=True, timeout=timeout)
    if rr.returncode != expect_rc:
        fail(f"{name}: expected rc={expect_rc}, got rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")
        return (None, bsize) if return_size else None
    if expect_out is not None and rr.stdout.strip() != expect_out.strip():
        fail(f"{name}: expected out={expect_out!r}, got {rr.stdout.strip()!r}")
        return (None, bsize) if return_size else None
    ok(f"{name}: rc={rr.returncode}" + (f" out={rr.stdout.strip()!r}" if rr.stdout.strip() else ""))
    return (rr.stdout, bsize) if return_size else rr.stdout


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
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=20)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    comb = r.stdout + r.stderr
    rc_ok = (r.returncode == expect_rc) if expect_rc is not None else (r.returncode != 0)
    if r.returncode == 101:
        fail(f"{name}: compiler hit trap 101 instead of clean diagnostic {want_code}! out={comb[:350]!r}")
        return
    if rc_ok and want_code in comb:
        ok(f"{name}: {want_code} (rc={r.returncode}, {dt_ms:.1f} ms)")
    else:
        fail(f"{name}: expected rc={expect_rc} with {want_code}, got rc={r.returncode} out={comb[:350]!r}")


def run_node_script(td, name, js_code, args, timeout=25):
    jp = os.path.join(td, f"{name}.js")
    with open(jp, "w", encoding="utf-8") as f:
        f.write(js_code)
    return subprocess.run([NODE, jp] + args, cwd=td, capture_output=True, text=True, timeout=timeout)


# =============================================================================
# 1. W1 — `--target=wasm32` Phase 3: Wasm SIMD128 `v128` + Zero-Copy Host Slice ABI + ISSUE-093
# =============================================================================
def test_w1_wasm32_simd128_and_host_abi(td):
    print("\n=== 1. W1: --target=wasm32 Phase 3 (SIMD128 v128 + Zero-Copy Host Slice ABI + ISSUE-093) ===")

    # 1a. Binary floors: pure scalar add.wasm (< 64 B, 0 memory, 0 host ABI bloat) & WASI hello.wasm (< 256 B)
    r_add, wp_add, _ = build_spar(
        td, "w1_add_floor",
        "pure fn add(a: int, b: int) int {\n    return a +% b\n}\n",
        target="wasm32",
    )
    if r_add.returncode != 0:
        fail(f"w1_add_floor: build failed: {r_add.stdout + r_add.stderr}")
    else:
        data_add = open(wp_add, "rb").read()
        secs_add = parse_wasm_sections(data_add) or []
        sec_ids = [sid for sid, _ in secs_add]
        no_imp = 2 not in sec_ids
        no_mem = 5 not in sec_ids
        no_abi = b"spar_alloc" not in data_add and b"spar_bytes_wrap" not in data_add
        if 20 <= len(data_add) < 64 and no_imp and no_mem and no_abi:
            ok(f"w1_add_floor: pure scalar add.wasm = {len(data_add)} B (< 64 B, 0 imports, 0 memory, 0 host ABI bloat)")
        else:
            fail(f"w1_add_floor: size={len(data_add)} B sec_ids={sec_ids} no_abi={no_abi}")

    r_hel, wp_hel, _ = build_spar(
        td, "w1_hello_floor",
        'allow stdout\nrun {\n    print("hello")\n}\n',
        target="wasm32",
    )
    if r_hel.returncode != 0:
        fail(f"w1_hello_floor: build failed: {r_hel.stdout + r_hel.stderr}")
    else:
        data_hel = open(wp_hel, "rb").read()
        no_abi_hel = b"spar_alloc" not in data_hel and b"spar_bytes_wrap" not in data_hel
        if 60 <= len(data_hel) < 256 and no_abi_hel:
            ok(f"w1_hello_floor: minimal WASI hello.wasm = {len(data_hel)} B (< 256 B, 0 host ABI bloat)")
        else:
            fail(f"w1_hello_floor: size={len(data_hel)} B no_abi={no_abi_hel}")

    # 1b. Pure 0-allow Wasm SIMD128 module exporting all Phase 3 kernels + read-only const bytes
    simd_src = """const RO_CONST: bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]

pure fn w_find_byte(b: bytes, needle: int, start: int) int {
    return bytes_find_byte(b, needle, start)
}

pure fn w_dot_i8(a: bytes, a_off: int, b: bytes, b_off: int, n: int) int {
    return bytes_dot_i8(a, a_off, b, b_off, n)
}

pure fn w_dot_f32(a: bytes, a_off: int, b: bytes, b_off: int, n: int) float {
    return bytes_dot_f32(a, a_off, b, b_off, n)
}

fn w_axpy_f32(y: bytes, y_off: int, x: bytes, x_off: int, alpha: float, n: int) int {
    return bytes_axpy_f32(y, y_off, x, x_off, alpha, n)
}

fn w_gemm_f32(a: bytes, b: bytes, out: bytes, m: int, k: int, n: int, flags: int) int {
    ta = flags & 1
    tb = (flags >> 1) & 1
    acc = (flags >> 2) & 1
    return bytes_gemm_f32(a, b, out, m, k, n, ta, tb, acc)
}

pure fn w_view(b: bytes, lo: int, hi: int) bytes {
    return bytes_view(b, lo, hi)
}

fn w_set(b: bytes, idx: int, v: int) int {
    bytes_set(b, idx, v)
    return bytes_get(b, idx)
}

pure fn w_ro_const() bytes {
    return RO_CONST
}

fn w_ro_axpy(x: bytes) int {
    r = RO_CONST
    return bytes_axpy_f32(r, 0, x, 0, 1.0, 1)
}

fn w_ro_gemm(a: bytes, b: bytes) int {
    r = RO_CONST
    return bytes_gemm_f32(a, b, r, 1, 1, 1, 0, 0, 0)
}

fn w_ro_set() int {
    r = RO_CONST
    bytes_set(r, 0, 99)
    return 0
}
"""
    r_simd, wp_simd, sp_simd = build_spar(td, "w1_simd_pure", simd_src, target="wasm32")
    if r_simd.returncode != 0:
        fail(f"w1_simd_pure: build failed: {(r_simd.stdout + r_simd.stderr)[:400]}")
        return

    # Confirm 0-allow pure via `spar inspect --json`
    ri = subprocess.run([SPAR, "inspect", "--json", sp_simd], cwd=ROOT, capture_output=True, text=True, timeout=15)
    try:
        ij = json.loads(ri.stdout)
        if ri.returncode == 0 and ij.get("allowed") == "pure":
            ok("w1_simd_pure: spar inspect --json confirms 0-allow pure")
        else:
            fail(f"w1_simd_pure: expected pure authority, got {ri.stdout[:200]}")
    except Exception as e:
        fail(f"w1_simd_pure: inspect JSON parse failed: {e}")

    # Confirm 0 imports + actual 0xFD SIMD128 instructions in Code section (id=10)
    wx_ok, detail = validate_binary_wx(wp_simd, "wasm32", check_zero_imports=True)
    data_simd = open(wp_simd, "rb").read()
    secs_simd = parse_wasm_sections(data_simd) or []
    code_payloads = [pl for sid, pl in secs_simd if sid == 10]
    fd_count = sum(pl.count(0xFD) for pl in code_payloads)
    if wx_ok and fd_count >= 10:
        ok(f"w1_simd_pure: {detail}, Code section contains {fd_count} SIMD128 0xFD prefix bytes")
    else:
        fail(f"w1_simd_pure: wx_ok={wx_ok} detail={detail} fd_count={fd_count}")

    # 1c. Wasm module with `allow alloc` for bytes_push_f32 / bytes_push_f64 auto-grow + read-only traps
    push_wasm_src = """allow alloc

const RO_BYTES: bytes = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

fn w_push_f64_250() bytes {
    b = bytes_new(16)
    for i in 0..250 {
        v = ((i as float) * 1.25) - 50.5
        bytes_push_f64(b, v)
    }
    return b
}

fn w_push_f32_250() bytes {
    b = bytes_new(8)
    for i in 0..250 {
        v = ((i as float) * 0.5) - 25.25
        bytes_push_f32(b, v)
    }
    return b
}

pure fn w_f64_at(b: bytes, off: int) float {
    return bytes_f64_at(b, off)
}

pure fn w_f32_at(b: bytes, off: int) float {
    return bytes_f32_at(b, off)
}

fn w_push_f64_on_view(b: bytes) int {
    v = bytes_view(b, 0, 8)
    bytes_push_f64(v, 3.14)
    return 0
}

fn w_push_f32_on_view(b: bytes) int {
    v = bytes_view(b, 0, 8)
    bytes_push_f32(v, 3.14)
    return 0
}

fn w_push_f64_on_const() int {
    r = RO_BYTES
    bytes_push_f64(r, 3.14)
    return 0
}

fn w_push_f32_on_const() int {
    r = RO_BYTES
    bytes_push_f32(r, 3.14)
    return 0
}
"""
    r_pw, wp_pw, _ = build_spar(td, "w1_push_float", push_wasm_src, target="wasm32")
    if r_pw.returncode != 0:
        fail(f"w1_push_float: build failed: {(r_pw.stdout + r_pw.stderr)[:400]}")
        return
    wx_pw, det_pw = validate_binary_wx(wp_pw, "wasm32", check_zero_imports=True)
    if wx_pw:
        ok(f"w1_push_float: {det_pw}")
    else:
        fail(f"w1_push_float: {det_pw}")

    # 1d. Live Node.js execution: Zero-copy Host Slice ABI + numeric accuracy + NaN + adversarial traps
    if NODE:
        js_driver = r"""
const fs = require("fs");

function assert(cond, msg) {
  if (!cond) {
    console.error("FAIL: " + msg);
    process.exit(1);
  }
}

function assertClose(got, exp, tol, msg) {
  if (Number.isNaN(exp)) {
    assert(Number.isNaN(got), `${msg}: expected NaN, got ${got}`);
    return;
  }
  const diff = Math.abs(got - exp);
  assert(diff <= tol, `${msg}: got=${got} exp=${exp} diff=${diff} > tol=${tol}`);
}

function assertTraps(fn, msg) {
  let trapped = false;
  try {
    fn();
  } catch (err) {
    if (err instanceof WebAssembly.RuntimeError && /unreachable/i.test(String(err.message))) {
      trapped = true;
    } else {
      console.error(`FAIL [${msg}]: unexpected error type/msg: ${err}`);
      process.exit(1);
    }
  }
  assert(trapped, `${msg}: expected WebAssembly.RuntimeError(unreachable)`);
}

async function main() {
  const simdBuf = fs.readFileSync(process.argv[2]);
  const pushBuf = fs.readFileSync(process.argv[3]);

  assert(WebAssembly.validate(simdBuf), "simdBuf WebAssembly.validate");
  assert(WebAssembly.validate(pushBuf), "pushBuf WebAssembly.validate");

  const simdMod = await WebAssembly.compile(simdBuf);
  assert(WebAssembly.Module.imports(simdMod).length === 0, "simdMod must have 0 imports");
  const simdInst = await WebAssembly.instantiate(simdMod);
  const e = simdInst.exports;

  // Verify Host Slice ABI exports
  for (const name of ["memory", "spar_alloc", "spar_bytes_wrap", "spar_bytes_ptr", "spar_bytes_len"]) {
    assert(name in e, `missing export ${name}`);
  }

  function allocWrapU8(arr) {
    const ptr = e.spar_alloc(Math.max(1, arr.length));
    if (arr.length > 0) new Uint8Array(e.memory.buffer, ptr, arr.length).set(arr);
    const h = e.spar_bytes_wrap(ptr, arr.length);
    assert(e.spar_bytes_ptr(h) === ptr, "spar_bytes_ptr mismatch");
    assert(e.spar_bytes_len(h) === arr.length, "spar_bytes_len mismatch");
    return { ptr, h };
  }

  function allocWrapI8(arr) {
    const ptr = e.spar_alloc(Math.max(1, arr.length));
    if (arr.length > 0) new Int8Array(e.memory.buffer, ptr, arr.length).set(arr);
    const h = e.spar_bytes_wrap(ptr, arr.length);
    assert(e.spar_bytes_ptr(h) === ptr, "i8 ptr mismatch");
    assert(e.spar_bytes_len(h) === arr.length, "i8 len mismatch");
    return { ptr, h };
  }

  function allocWrapF32(floats, padBefore = 0, padAfter = 0) {
    const total = padBefore + floats.length * 4 + padAfter;
    const ptr = e.spar_alloc(Math.max(1, total));
    const dv = new DataView(e.memory.buffer, ptr, total);
    for (let i = 0; i < floats.length; i++) {
      dv.setFloat32(padBefore + i * 4, floats[i], true);
    }
    const h = e.spar_bytes_wrap(ptr, total);
    return { ptr, h, total };
  }

  function readF32Slice(h, byteOff, count) {
    const ptr = e.spar_bytes_ptr(h);
    const dv = new DataView(e.memory.buffer, ptr + byteOff, count * 4);
    const out = new Float32Array(count);
    for (let i = 0; i < count; i++) out[i] = dv.getFloat32(i * 4, true);
    return out;
  }

  // 1) bytes_find_byte across sizes: 0, 1..15, 16, 33, 1000 + start offsets + not found
  for (const n of [0, 1, 2, 7, 15, 16, 17, 33, 1000]) {
    const arr = new Uint8Array(n);
    for (let i = 0; i < n; i++) arr[i] = (i * 7 + 13) % 251;
    if (n > 0) {
      const targetPos = n - 1;
      arr[targetPos] = 253;
      const { h } = allocWrapU8(arr);
      assert(e.w_find_byte(h, 253n, 0n) === BigInt(targetPos), `find_byte n=${n} end`);
      assert(e.w_find_byte(h, 254n, 0n) === -1n, `find_byte n=${n} missing`);
      if (n >= 5) {
        arr[3] = 252;
        arr[n - 2] = 252;
        const { h: h2 } = allocWrapU8(arr);
        assert(e.w_find_byte(h2, 252n, 0n) === 3n, `find_byte n=${n} first`);
        assert(e.w_find_byte(h2, 252n, 4n) === BigInt(n - 2), `find_byte n=${n} from 4`);
      }
    } else {
      const { h } = allocWrapU8(arr);
      assert(e.w_find_byte(h, 65n, 0n) === -1n, "find_byte n=0");
    }
  }

  // 2) bytes_dot_i8: sizes 0, 1..15, 16, 33, 1000 + unaligned offsets + (-128 * -128) extremes
  for (const n of [0, 1, 2, 3, 7, 15, 16, 33, 1000]) {
    const aOff = (n % 5) + 1;
    const bOff = (n % 7) + 2;
    const aRaw = new Int8Array(aOff + n + 3);
    const bRaw = new Int8Array(bOff + n + 5);
    let exp = 0n;
    for (let i = 0; i < n; i++) {
      const av = ((i * 29) % 256) - 128;
      const bv = (((i * 43) + 17) % 256) - 128;
      aRaw[aOff + i] = av;
      bRaw[bOff + i] = bv;
      exp += BigInt(av) * BigInt(bv);
    }
    const { h: ha } = allocWrapI8(aRaw);
    const { h: hb } = allocWrapI8(bRaw);
    const got = e.w_dot_i8(ha, BigInt(aOff), hb, BigInt(bOff), BigInt(n));
    assert(got === exp, `dot_i8 n=${n} aOff=${aOff} bOff=${bOff}: got=${got} exp=${exp}`);
  }
  {
    // Extreme signed i8: -128 * -128 = +16384 (1000 elems -> 16384000) & -128 * 127 = -16256
    const n = 1000;
    const neg128 = new Int8Array(n).fill(-128);
    const pos127 = new Int8Array(n).fill(127);
    const { h: h1 } = allocWrapI8(neg128);
    const { h: h2 } = allocWrapI8(neg128);
    const { h: h3 } = allocWrapI8(pos127);
    assert(e.w_dot_i8(h1, 0n, h2, 0n, 1000n) === 16384000n, "dot_i8 -128*-128");
    assert(e.w_dot_i8(h1, 0n, h3, 0n, 1000n) === -16256000n, "dot_i8 -128*127");
  }

  // 3) bytes_dot_f32: sizes 0, 1..15, 16, 33, 1000 + unaligned byte offsets + NaN propagation
  for (const n of [0, 1, 3, 4, 7, 15, 16, 33, 1000]) {
    const aOff = (n % 3) + 1; // unaligned!
    const bOff = ((n + 1) % 3) + 1;
    const af = new Float32Array(n);
    const bf = new Float32Array(n);
    let exp = 0.0;
    for (let i = 0; i < n; i++) {
      af[i] = Math.fround(((i % 19) - 9) * 0.25);
      bf[i] = Math.fround(((i % 13) - 6) * 0.5);
      exp += af[i] * bf[i];
    }
    const { h: ha } = allocWrapF32(af, aOff, 3);
    const { h: hb } = allocWrapF32(bf, bOff, 5);
    const got = e.w_dot_f32(ha, BigInt(aOff), hb, BigInt(bOff), BigInt(n));
    assertClose(got, exp, 1e-3, `dot_f32 n=${n} unaligned`);
  }
  {
    const af = new Float32Array([1.0, 2.0, NaN, 4.0, 5.0]);
    const bf = new Float32Array([1.0, 1.0, 1.0, 1.0, 1.0]);
    const { h: ha } = allocWrapF32(af);
    const { h: hb } = allocWrapF32(bf);
    assert(Number.isNaN(e.w_dot_f32(ha, 0n, hb, 0n, 5n)), "dot_f32 NaN propagation");
  }

  // 4) bytes_axpy_f32: sizes 0, 1..15, 16, 33, 1000 + unaligned + self-axpy + NaN propagation
  for (const n of [0, 1, 3, 4, 7, 15, 16, 33, 1000]) {
    const yOff = (n % 3) + 1;
    const xOff = ((n + 2) % 3) + 1;
    const yf = new Float32Array(n);
    const xf = new Float32Array(n);
    const alpha = Math.fround(-1.75);
    for (let i = 0; i < n; i++) {
      yf[i] = Math.fround((i % 11) * 0.5 - 2.0);
      xf[i] = Math.fround((i % 7) * 0.25 - 0.75);
    }
    const { h: hy } = allocWrapF32(yf, yOff, 2);
    const { h: hx } = allocWrapF32(xf, xOff, 2);
    assert(e.w_axpy_f32(hy, BigInt(yOff), hx, BigInt(xOff), alpha, BigInt(n)) === 0n, `axpy_f32 rc n=${n}`);
    const out = readF32Slice(hy, yOff, n);
    for (let i = 0; i < n; i++) {
      const exp = Math.fround(yf[i] + alpha * xf[i]);
      assertClose(out[i], exp, 1e-4, `axpy_f32 n=${n} i=${i}`);
    }
  }
  {
    // Exact self-axpy (y == x, same offset) MUST succeed
    const yf = new Float32Array([1.0, -2.0, 3.5, 4.25, 5.0]);
    const { h: hy } = allocWrapF32(yf);
    assert(e.w_axpy_f32(hy, 0n, hy, 0n, 2.0, 5n) === 0n, "axpy_f32 self-alias allowed");
    const out = readF32Slice(hy, 0, 5);
    for (let i = 0; i < 5; i++) assertClose(out[i], yf[i] * 3.0, 1e-5, `axpy self i=${i}`);
  }
  {
    // NaN propagation in axpy
    const yf = new Float32Array([1.0, 2.0, 3.0, 4.0, 5.0]);
    const xf = new Float32Array([1.0, NaN, 1.0, 1.0, 1.0]);
    const { h: hy } = allocWrapF32(yf);
    const { h: hx } = allocWrapF32(xf);
    e.w_axpy_f32(hy, 0n, hx, 0n, 2.0, 5n);
    const out = readF32Slice(hy, 0, 5);
    assert(Number.isNaN(out[1]), "axpy_f32 NaN propagation");
  }

  // 5) bytes_gemm_f32: NN/NT/TN/TT x accum=(0,1) on non-square 5x19 @ 19x11 + k=0 + NaN + bytes_view inputs
  {
    const m = 5, k = 19, n = 11;
    function refGemm(A, B, C0, ta, tb, acc) {
      const out = new Float32Array(m * n);
      for (let i = 0; i < m; i++) {
        for (let j = 0; j < n; j++) {
          let s = acc ? C0[i * n + j] : 0.0;
          for (let p = 0; p < k; p++) {
            const av = ta ? A[p * m + i] : A[i * k + p];
            const bv = tb ? B[j * k + p] : B[p * n + j];
            s += av * bv;
          }
          out[i * n + j] = Math.fround(s);
        }
      }
      return out;
    }
    const A = new Float32Array(m * k);
    const B = new Float32Array(k * n);
    const Cinit = new Float32Array(m * n);
    for (let i = 0; i < A.length; i++) A[i] = Math.fround(((i * 7) % 13 - 6) * 0.25);
    for (let i = 0; i < B.length; i++) B[i] = Math.fround(((i * 5) % 11 - 5) * 0.25);
    for (let i = 0; i < Cinit.length; i++) Cinit[i] = Math.fround((i % 9 - 4) * 0.5);

    const { h: ha } = allocWrapF32(A);
    const { h: hb } = allocWrapF32(B);
    const va = e.w_view(ha, 0n, BigInt(A.length * 4));
    const vb = e.w_view(hb, 0n, BigInt(B.length * 4));

    for (const [ta, tb] of [[0, 0], [0, 1], [1, 0], [1, 1]]) {
      for (const acc of [0, 1]) {
        const { h: hc } = allocWrapF32(Cinit);
        const flags = BigInt(ta | (tb << 1) | (acc << 2));
        const rc = e.w_gemm_f32(va, vb, hc, BigInt(m), BigInt(k), BigInt(n), flags);
        assert(rc === 0n, `gemm ta=${ta} tb=${tb} acc=${acc} rc`);
        const got = readF32Slice(hc, 0, m * n);
        const exp = refGemm(A, B, Cinit, ta, tb, acc);
        for (let i = 0; i < m * n; i++) {
          assertClose(got[i], exp[i], 1e-3, `gemm ta=${ta} tb=${tb} acc=${acc} idx=${i}`);
        }
      }
    }

    // k=0 with acc=0 (zeros output) and acc=1 (preserves output)
    const { h: hc0 } = allocWrapF32(Cinit);
    e.w_gemm_f32(ha, hb, hc0, BigInt(m), 0n, BigInt(n), 0n);
    const g0 = readF32Slice(hc0, 0, m * n);
    for (let i = 0; i < m * n; i++) assert(g0[i] === 0.0, `gemm k=0 acc=0 idx=${i}`);

    const { h: hc1 } = allocWrapF32(Cinit);
    e.w_gemm_f32(ha, hb, hc1, BigInt(m), 0n, BigInt(n), 4n);
    const g1 = readF32Slice(hc1, 0, m * n);
    for (let i = 0; i < m * n; i++) assertClose(g1[i], Cinit[i], 1e-6, `gemm k=0 acc=1 idx=${i}`);

    // NaN propagation in gemm
    const Anan = new Float32Array([1.0, NaN, 2.0, 3.0]);
    const B2 = new Float32Array([1.0, 1.0, 1.0, 1.0]);
    const C2 = new Float32Array(4);
    const { h: han } = allocWrapF32(Anan);
    const { h: hb2 } = allocWrapF32(B2);
    const { h: hc2 } = allocWrapF32(C2);
    e.w_gemm_f32(han, hb2, hc2, 2n, 2n, 2n, 0n);
    const gn = readF32Slice(hc2, 0, 4);
    assert(Number.isNaN(gn[0]) && Number.isNaN(gn[1]), "gemm NaN propagation");
  }

  // 6) Adversarial traps (WebAssembly.RuntimeError: unreachable)
  {
    const { ptr: p64, h: h64 } = allocWrapF32(new Float32Array(16));
    const { h: h64b } = allocWrapF32(new Float32Array(16));
    const { h: h64c } = allocWrapF32(new Float32Array(16));
    const roView = e.w_view(h64, 0n, 64n);
    const roConst = e.w_ro_const();

    // Mutating bytes_view (cap <= 0)
    assertTraps(() => e.w_axpy_f32(roView, 0n, h64b, 0n, 1.0, 4n), "axpy on bytes_view n=4");
    assertTraps(() => e.w_axpy_f32(roView, 0n, h64b, 0n, 1.0, 0n), "axpy on bytes_view n=0");
    assertTraps(() => e.w_gemm_f32(h64b, h64c, roView, 2n, 2n, 2n, 0n), "gemm on bytes_view");
    assertTraps(() => e.w_set(roView, 0n, 7n), "bytes_set on bytes_view");

    // Mutating const bytes (cap <= 0)
    assertTraps(() => e.w_ro_axpy(h64b), "axpy on const bytes");
    assertTraps(() => e.w_ro_gemm(h64b, h64c), "gemm on const bytes");
    assertTraps(() => e.w_ro_set(), "bytes_set on const bytes");
    assertTraps(() => e.w_axpy_f32(roConst, 0n, h64b, 0n, 1.0, 1n), "axpy on returned const bytes");

    // Out-of-bounds offsets / lengths
    assertTraps(() => e.w_dot_i8(h64, -1n, h64b, 0n, 1n), "dot_i8 neg off");
    assertTraps(() => e.w_dot_i8(h64, 60n, h64b, 0n, 8n), "dot_i8 oob");
    assertTraps(() => e.w_dot_f32(h64, 0n, h64b, 0n, 17n), "dot_f32 oob");
    assertTraps(() => e.w_dot_f32(h64, -4n, h64b, 0n, 1n), "dot_f32 neg off");
    assertTraps(() => e.w_dot_f32(h64, 0n, h64b, 0n, (1n << 62n)), "dot_f32 count overflow");
    assertTraps(() => e.w_axpy_f32(h64, 0n, h64b, 0n, 1.0, 17n), "axpy_f32 oob");
    assertTraps(() => e.w_axpy_f32(h64, 61n, h64b, 0n, 1.0, 1n), "axpy_f32 unaligned oob");
    assertTraps(() => e.w_gemm_f32(h64, h64b, h64c, 5n, 5n, 5n, 0n), "gemm_f32 oob");
    assertTraps(() => e.w_gemm_f32(h64, h64b, h64c, -1n, 2n, 2n, 0n), "gemm_f32 neg m");
    assertTraps(() => e.w_view(h64, -1n, 4n), "bytes_view neg lo");
    assertTraps(() => e.w_view(h64, 8n, 4n), "bytes_view hi < lo");
    assertTraps(() => e.w_view(h64, 0n, 65n), "bytes_view hi > len");

    // Partial-overlap bytes_axpy_f32
    assertTraps(() => e.w_axpy_f32(h64, 0n, h64, 4n, 1.0, 4n), "axpy_f32 partial overlap forward");
    assertTraps(() => e.w_axpy_f32(h64, 4n, h64, 0n, 1.0, 4n), "axpy_f32 partial overlap backward");
    assertTraps(() => e.w_axpy_f32(h64, 0n, h64, 1n, 1.0, 1n), "axpy_f32 1B partial overlap");

    // Aliasing bytes_gemm_f32 (out == a, out == b, even for m=k=n=0, plus overlapping host slices)
    assertTraps(() => e.w_gemm_f32(h64, h64b, h64, 2n, 2n, 2n, 0n), "gemm_f32 out == a");
    assertTraps(() => e.w_gemm_f32(h64, h64b, h64b, 2n, 2n, 2n, 0n), "gemm_f32 out == b");
    assertTraps(() => e.w_gemm_f32(h64, h64, h64, 0n, 0n, 0n, 0n), "gemm_f32 alias m=k=n=0");
    const hAlias = e.spar_bytes_wrap(p64 + 4, 16);
    assertTraps(() => e.w_gemm_f32(hAlias, h64b, h64, 2n, 2n, 2n, 0n), "gemm_f32 overlapping host slices");

    // Host Slice ABI bounds traps
    assertTraps(() => e.spar_alloc(0), "spar_alloc(0)");
    assertTraps(() => e.spar_alloc(-8), "spar_alloc(-8)");
    assertTraps(() => e.spar_bytes_wrap(p64, -1), "spar_bytes_wrap neg len");
    assertTraps(() => e.spar_bytes_wrap(0, 4), "spar_bytes_wrap null ptr");
    assertTraps(() => e.spar_bytes_wrap(e.memory.buffer.byteLength - 4, 16), "spar_bytes_wrap oob memory");
    assertTraps(() => e.spar_bytes_ptr(0), "spar_bytes_ptr(0)");
    assertTraps(() => e.spar_bytes_len(0), "spar_bytes_len(0)");
  }

  // 7) bytes_push_f64 / bytes_push_f32 auto-grow + read-only traps in Wasm
  {
    const pushMod = await WebAssembly.compile(pushBuf);
    assert(WebAssembly.Module.imports(pushMod).length === 0, "pushMod must have 0 imports");
    const pushInst = await WebAssembly.instantiate(pushMod);
    const pe = pushInst.exports;

    const b64 = pe.w_push_f64_250();
    assert(pe.spar_bytes_len(b64) === 2000, `wasm push_f64 len=${pe.spar_bytes_len(b64)}`);
    const dv64 = new DataView(pe.memory.buffer, pe.spar_bytes_ptr(b64), 2000);
    for (let i = 0; i < 250; i++) {
      const exp = i * 1.25 - 50.5;
      assert(pe.w_f64_at(b64, BigInt(i * 8)) === exp, `wasm f64_at i=${i}`);
      assert(dv64.getFloat64(i * 8, true) === exp, `wasm zero-copy f64 i=${i}`);
    }

    const b32 = pe.w_push_f32_250();
    assert(pe.spar_bytes_len(b32) === 1000, `wasm push_f32 len=${pe.spar_bytes_len(b32)}`);
    const dv32 = new DataView(pe.memory.buffer, pe.spar_bytes_ptr(b32), 1000);
    for (let i = 0; i < 250; i++) {
      const exp = Math.fround(i * 0.5 - 25.25);
      assert(pe.w_f32_at(b32, BigInt(i * 4)) === exp, `wasm f32_at i=${i}`);
      assert(dv32.getFloat32(i * 4, true) === exp, `wasm zero-copy f32 i=${i}`);
    }

    // Read-only traps on bytes_view and const bytes
    assertTraps(() => pe.w_push_f64_on_view(b64), "wasm bytes_push_f64 on bytes_view");
    assertTraps(() => pe.w_push_f32_on_view(b32), "wasm bytes_push_f32 on bytes_view");
    assertTraps(() => pe.w_push_f64_on_const(), "wasm bytes_push_f64 on const bytes");
    assertTraps(() => pe.w_push_f32_on_const(), "wasm bytes_push_f32 on const bytes");
  }

  console.log("W1_WASM_SIMD128_ALL_OK");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        rn = run_node_script(td, "w1_node_driver", js_driver, [wp_simd, wp_pw])
        if rn.returncode == 0 and "W1_WASM_SIMD128_ALL_OK" in rn.stdout:
            ok("w1_live_node_simd128_host_abi_traps: all SIMD128 kernels, zero-copy Host Slice ABI, NaN, auto-grow & adversarial traps PASS")
        else:
            fail(f"w1_live_node_simd128_host_abi_traps: rc={rn.returncode} out={rn.stdout!r} err={rn.stderr!r}")

        # Also verify add.wasm executes cleanly in Node.js
        rn_add = run_node_script(
            td, "w1_add_run",
            """const fs = require("fs");
(async () => {
  const buf = fs.readFileSync(process.argv[2]);
  const mod = await WebAssembly.compile(buf);
  const inst = await WebAssembly.instantiate(mod);
  if (inst.exports.add(19n, 23n) !== 42n) process.exit(2);
  console.log("ADD_OK");
})();
""",
            [wp_add],
        )
        if rn_add.returncode == 0 and "ADD_OK" in rn_add.stdout:
            ok("w1_add_floor_live: add.wasm(19, 23) == 42")
        else:
            fail(f"w1_add_floor_live: rc={rn_add.returncode} err={rn_add.stderr!r}")
    else:
        ok("w1_live_node_skipped: node not installed (binary + section checks passed)")

    # 1e. Compile-time checks on --target=wasm32
    check_diag(
        td, "w1_q4k_e0411",
        "pure fn f(a: bytes, b: bytes) float { return bytes_dot_q4_k_f64(a, 0, b, 0, 256) }\n",
        "E0411", cmd_verb="build", target="wasm32",
    )
    check_diag(
        td, "w1_push_f64_no_alloc_e0401",
        "fn f(b: bytes) { bytes_push_f64(b, 1.5) }\n",
        "E0401", cmd_verb="build", target="wasm32",
    )
    check_diag(
        td, "w1_push_f32_no_alloc_e0401",
        "fn f(b: bytes) { bytes_push_f32(b, 1.5) }\n",
        "E0401", cmd_verb="build", target="wasm32",
    )
    check_diag(
        td, "w1_const_axpy_e0501",
        "const C: bytes = [0, 0, 0, 0]\nfn f(x: bytes) int { return bytes_axpy_f32(C, 0, x, 0, 1.0, 1) }\n",
        "E0501", cmd_verb="build", target="wasm32",
    )
    check_diag(
        td, "w1_const_gemm_e0501",
        "const C: bytes = [0, 0, 0, 0]\nfn f(a: bytes, b: bytes) int { return bytes_gemm_f32(a, b, C, 1, 1, 1, 0, 0, 0) }\n",
        "E0501", cmd_verb="build", target="wasm32",
    )
    check_diag(
        td, "w1_const_push_f64_e0501",
        "allow alloc\nconst C: bytes = [0, 0, 0, 0]\nfn f() { bytes_push_f64(C, 1.0) }\n",
        "E0501", cmd_verb="build", target="wasm32",
    )


# =============================================================================
# 2. ISSUE-094 — 64-Bit Hex, Binary `0b`/`0B`, and `KB/MB/GB` Overflow Guards
# =============================================================================
def test_issue094_literals_and_overflow_guards(td):
    print("\n=== 2. ISSUE-094: 64-Bit Hex, Binary 0b/0B, and KB/MB/GB Overflow Guards ===")

    # 2a. Live native run on full 64-bit hex, binary 0b/0B, leading zeros, and KB/MB/GB
    lit_src = """allow stdout

const C_GOLDEN = 0x9E3779B97F4A7C15
const C_MIN_I64 = 0x8000000000000000
const C_ALL_ONES_HEX = 0xFFFFFFFFFFFFFFFF
const C_BIN_LOW = 0b1010_0101
const C_BIN_ALL_ONES = 0B1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111
const C_LEADING_ZEROS_HEX = 0x0000_0000_0000_0000_0001
const C_LEADING_ZEROS_BIN = 0b00000000_00000000_00000000_00000001
const C_KB = 4KB
const C_MB = 2MB
const C_GB = 1GB

run {
    a = 0x9E3779B97F4A7C15
    b = 0x8000000000000000
    c = 0xFFFFFFFFFFFFFFFF
    d = 0b1010_0101
    e = 0B1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111
    ok_const = (a == C_GOLDEN) and ((b == C_MIN_I64) and ((c == C_ALL_ONES_HEX) and
               ((d == C_BIN_LOW) and ((e == C_BIN_ALL_ONES) and
               ((C_LEADING_ZEROS_HEX == 1) and ((C_LEADING_ZEROS_BIN == 1) and
               ((C_KB == 4096) and ((C_MB == 2097152) and (C_GB == 1073741824)))))))))
    print("{a}|{b}|{c}|{d}|{e}|{ok_const}")
}
"""
    run_spar_prog(
        td, "issue094_live_literals", lit_src,
        expect_out="-7046029254386353131|-9223372036854775808|-1|165|-1|true",
        verify_wx=True,
    )

    # 2b. Compile-time clean diagnostics (NEVER compiler trap 101!)
    diag_cases = [
        ("issue094_bare_0x", "allow stdout\nrun {\n    x = 0x\n    print(x)\n}\n", "E0109"),
        ("issue094_bare_0X", "allow stdout\nrun {\n    x = 0X\n    print(x)\n}\n", "E0109"),
        ("issue094_bare_0b", "allow stdout\nrun {\n    x = 0b\n    print(x)\n}\n", "E0109"),
        ("issue094_bare_0B", "allow stdout\nrun {\n    x = 0B\n    print(x)\n}\n", "E0109"),
        ("issue094_17digit_hex", "allow stdout\nrun {\n    x = 0x10000000000000000\n    print(x)\n}\n", "E0301"),
        ("issue094_65bit_bin", "allow stdout\nrun {\n    x = 0b10000000000000000000000000000000000000000000000000000000000000000\n    print(x)\n}\n", "E0301"),
        ("issue094_oversized_gb", "allow stdout\nrun {\n    x = 9999999999999GB\n    print(x)\n}\n", "E0301"),
        ("issue094_oversized_mb", "allow stdout\nrun {\n    x = 99999999999999MB\n    print(x)\n}\n", "E0301"),
        ("issue094_oversized_kb", "allow stdout\nrun {\n    x = 9999999999999999KB\n    print(x)\n}\n", "E0301"),
    ]
    for name, src, code in diag_cases:
        check_diag(td, name, src, code, cmd_verb="check")

    # 2c. Cross-target compile check across all native targets + wasm32 (with live Node.js check!)
    for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64", "aarch64"):
        if tgt == HOST_ARCH:
            continue
        run_spar_prog(td, f"issue094_xbuild_{tgt}", lit_src, target=tgt, verify_wx=True)

    wasm_lit_src = """pure fn get_golden() int { return 0x9E3779B97F4A7C15 }
pure fn get_min() int { return 0x8000000000000000 }
pure fn get_all1_hex() int { return 0xFFFFFFFFFFFFFFFF }
pure fn get_bin_low() int { return 0b1010_0101 }
pure fn get_bin_all1() int { return 0B1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111 }
"""
    r_wl, wp_wl, _ = build_spar(td, "issue094_wasm32", wasm_lit_src, target="wasm32")
    if r_wl.returncode != 0:
        fail(f"issue094_wasm32: build failed: {r_wl.stdout + r_wl.stderr}")
    else:
        wx_ok, det = validate_binary_wx(wp_wl, "wasm32", check_zero_imports=True)
        if not wx_ok:
            fail(f"issue094_wasm32: {det}")
        elif NODE:
            rn = run_node_script(
                td, "issue094_wasm_node",
                """const fs = require("fs");
(async () => {
  const inst = (await WebAssembly.instantiate(fs.readFileSync(process.argv[2]))).instance;
  const e = inst.exports;
  if (e.get_golden() !== -7046029254386353131n) process.exit(2);
  if (e.get_min() !== -9223372036854775808n) process.exit(3);
  if (e.get_all1_hex() !== -1n) process.exit(4);
  if (e.get_bin_low() !== 165n) process.exit(5);
  if (e.get_bin_all1() !== -1n) process.exit(6);
  console.log("WASM_LIT_OK");
})();
""",
                [wp_wl],
            )
            if rn.returncode == 0 and "WASM_LIT_OK" in rn.stdout:
                ok(f"issue094_wasm32: live Node.js 64-bit hex & binary literals PASS ({det})")
            else:
                fail(f"issue094_wasm32: rc={rn.returncode} err={rn.stderr!r}")
        else:
            ok(f"issue094_wasm32: {det}")


# =============================================================================
# 3. ISSUE-093 — `bytes_push_f64` & `bytes_push_f32` Auto-Grow & Parity
# =============================================================================
def test_issue093_bytes_push_float_autogrow(td):
    print("\n=== 3. ISSUE-093: bytes_push_f64 & bytes_push_f32 Auto-Grow & Parity ===")

    # 3a. Live native run: 250 f64 into bytes_new(16) (len==2000) + 250 f32 into bytes_new(8) (len==1000)
    grow_src = """allow stdout
allow alloc

run {
    b64 = bytes_new(16)
    for i in 0..250 {
        v = ((i as float) * 1.25) - 100.5
        bytes_push_f64(b64, v)
    }
    ok64 = (len(b64) == 2000)
    for i in 0..250 {
        exp = ((i as float) * 1.25) - 100.5
        got = bytes_f64_at(b64, i * 8)
        if got != exp {
            ok64 = false
        }
    }

    b32 = bytes_new(8)
    for i in 0..250 {
        v = ((i as float) * 0.5) - 50.25
        bytes_push_f32(b32, v)
    }
    ok32 = (len(b32) == 1000)
    for i in 0..250 {
        exp = ((i as float) * 0.5) - 50.25
        got = bytes_f32_at(b32, i * 4)
        if got != exp {
            ok32 = false
        }
    }

    print("{len(b64)}|{ok64}|{len(b32)}|{ok32}")
}
"""
    run_spar_prog(td, "issue093_live_autogrow", grow_src, expect_out="2000|true|1000|true", verify_wx=True)

    # 3b. Runtime trap 103 when mutating const bytes alias via bytes_push_f64 / bytes_push_f32
    trap_cases = [
        (
            "issue093_trap103_const_push_f64",
            """allow alloc
const RO: bytes = [1, 2, 3, 4, 5, 6, 7, 8]
fn mut_f64(b: bytes) { bytes_push_f64(b, 1.5) }
run { mut_f64(RO) }
""",
        ),
        (
            "issue093_trap103_const_push_f32",
            """allow alloc
const RO: bytes = [1, 2, 3, 4, 5, 6, 7, 8]
fn mut_f32(b: bytes) { bytes_push_f32(b, 1.5) }
run { mut_f32(RO) }
""",
        ),
    ]
    for name, src in trap_cases:
        run_spar_prog(td, name, src, expect_rc=103)

    # Native COW-on-grow for bytes_view preserves parent bytes immutability
    cow_src = """allow stdout
allow alloc
run {
    b = bytes_new(16)
    for i in 0..16 { bytes_push(b, 42) }
    v = bytes_view(b, 0, 8)
    bytes_push_f64(v, 3.5)
    ok_cow = (len(v) == 16) and ((bytes_f64_at(v, 8) == 3.5) and ((len(b) == 16) and (bytes_get(b, 8) == 42)))
    print("{ok_cow}")
}
"""
    run_spar_prog(td, "issue093_native_view_cow_grow", cow_src, expect_out="true")

    # 3c. Compile-time E0503 inside parallel {} on BOTH host and --target=x86_64 (plus aarch64 if host is x86_64)
    par_f64_src = """allow alloc
allow thread
run {
    b = bytes_new(16)
    parallel {
        bytes_push_f64(b, 1.0)
        x = 1 + 1
    }
}
"""
    par_f32_src = """allow alloc
allow thread
run {
    b = bytes_new(16)
    parallel {
        bytes_push_f32(b, 1.0)
        x = 1 + 1
    }
}
"""
    check_diag(td, f"issue093_par_f64_{HOST_ARCH}", par_f64_src, "E0503", cmd_verb="build")
    check_diag(td, f"issue093_par_f32_{HOST_ARCH}", par_f32_src, "E0503", cmd_verb="build")
    other_linux = "x86_64" if HOST_ARCH == "aarch64" else "aarch64"
    check_diag(td, f"issue093_par_f64_{other_linux}", par_f64_src, "E0503", cmd_verb="build", target=other_linux)
    check_diag(td, f"issue093_par_f32_{other_linux}", par_f32_src, "E0503", cmd_verb="build", target=other_linux)

    # Direct mutation of const bytes rejected at compile time with E0501
    check_diag(
        td, "issue093_const_direct_e0501",
        "allow alloc\nconst RO: bytes = [0, 0, 0, 0]\nrun { bytes_push_f64(RO, 1.0) }\n",
        "E0501", cmd_verb="check",
    )

    # Cross-target W^X build of auto-grow
    for tgt in CROSS_TARGETS:
        run_spar_prog(td, f"issue093_xbuild_{tgt}", grow_src, target=tgt, verify_wx=True)


# =============================================================================
# 4. ISSUE-095 — Linux Nested `--sandbox` + `allow proc` Monotonic Seccomp-BPF
# =============================================================================
def test_issue095_nested_sandbox_monotonic_bpf(td):
    print("\n=== 4. ISSUE-095: Linux Nested --sandbox + allow proc Monotonic Seccomp-BPF ===")

    # 4a. Nested --sandbox parent -> --sandbox child via proc_exec
    child_sbx_src = """allow stdout
run {
    print("NESTED_SBX_OK")
}
"""
    r_c, bp_child, _ = build_spar(td, "issue095_child_sbx", child_sbx_src, extra_build_args=["--sandbox"])
    if r_c.returncode != 0:
        fail(f"issue095_child_sbx: build failed: {r_c.stdout + r_c.stderr}")
        return

    parent_sbx_src = f"""allow stdout
allow alloc 1MB
allow proc

run {{
    limits = ints_new(2)
    out_rc = ints_new(1)
    out = proc_exec("{bp_child}", ["{bp_child}"], limits, out_rc)
    if out_rc[0] != 0 {{
        print("CHILD_FAIL:{{out_rc[0]}}")
        exit(1)
    }}
    print(str_trim(out))
}}
"""
    run_spar_prog(
        td, "issue095_parent_sbx", parent_sbx_src,
        expect_out="NESTED_SBX_OK", expect_rc=0,
        extra_build_args=["--sandbox"], verify_wx=True,
    )

    # 4b. Nested Landlock narrowing: parent allows td, child narrows to td/sub
    ll_dir = os.path.join(td, "ll_root")
    sub_dir = os.path.join(ll_dir, "sub")
    os.makedirs(sub_dir, exist_ok=True)
    inside_f = os.path.join(sub_dir, "inside.txt")
    outside_f = os.path.join(ll_dir, "outside.txt")
    with open(inside_f, "w", encoding="utf-8") as f:
        f.write("INNER_OK")
    with open(outside_f, "w", encoding="utf-8") as f:
        f.write("OUTER_SECRET")

    child_ll_src = f"""allow stdout
allow alloc 1MB
allow fs.read("{sub_dir}")

run {{
    a = fs_read("{inside_f}")
    b = fs_read("{outside_f}")
    c = fs_read("/etc/hostname")
    print("{{str_trim(a)}}|{{len(b)}}|{{len(c)}}")
}}
"""
    # Place child_ll binary inside ll_dir so parent's Landlock fs.read(ll_dir) permits exec
    sp_cll = os.path.join(ll_dir, "child_ll.spar")
    bp_cll = os.path.join(ll_dir, "child_ll.bin")
    with open(sp_cll, "w", encoding="utf-8") as f:
        f.write(child_ll_src)
    r_cll = subprocess.run([SPAR, "build", "--sandbox", sp_cll, "-o", bp_cll], cwd=ROOT, capture_output=True, text=True, timeout=20)
    if r_cll.returncode != 0:
        fail(f"issue095_child_ll: build failed: {r_cll.stdout + r_cll.stderr}")
    else:
        parent_ll_src = f"""allow stdout
allow alloc 1MB
allow fs.read("{ll_dir}")
allow proc

run {{
    limits = ints_new(2)
    out_rc = ints_new(1)
    out = proc_exec("{bp_cll}", ["{bp_cll}"], limits, out_rc)
    if out_rc[0] != 0 {{
        print("LL_CHILD_FAIL:{{out_rc[0]}}")
        exit(1)
    }}
    print(str_trim(out))
}}
"""
        if sys.platform == "darwin":
            # Darwin Seatbelt (ISSUE-144) fails closed with exit 126 when nesting scoped --sandbox children
            run_spar_prog(
                td, "issue095_parent_ll", parent_ll_src,
                expect_out="LL_CHILD_FAIL:126", expect_rc=1,
                extra_build_args=["--sandbox"], verify_wx=True,
            )
        else:
            run_spar_prog(
                td, "issue095_parent_ll", parent_ll_src,
                expect_out="INNER_OK|-1|-1", expect_rc=0,
                extra_build_args=["--sandbox"], verify_wx=True,
            )

    # 4c. Exact 928 B --sandbox floor on aarch64 (0 B BPF bloat for non-proc)
    min_hello = 'allow stdout\nrun {\n    print("hello")\n}\n'
    r_fl, bp_fl, _ = build_spar(td, "issue095_hello_sbx_a64", min_hello, target="aarch64", extra_build_args=["--sandbox"])
    if r_fl.returncode != 0:
        fail(f"issue095_hello_sbx_a64: build failed: {r_fl.stdout + r_fl.stderr}")
    else:
        sz = os.path.getsize(bp_fl)
        wx_ok, det = validate_binary_wx(bp_fl, "aarch64")
        if sz == 928 and wx_ok:
            ok(f"issue095_hello_sbx_a64_floor: exact 928 B ({det})")
        else:
            fail(f"issue095_hello_sbx_a64_floor: expected exact 928 B + W^X, got {sz} B ({det})")

    # 4d. x86_64 --sandbox with allow proc builds cleanly as static W^X ELF64
    r_x64, bp_x64, _ = build_spar(td, "issue095_parent_x64_sbx", parent_sbx_src, target="x86_64", extra_build_args=["--sandbox"])
    if r_x64.returncode != 0:
        fail(f"issue095_parent_x64_sbx: build failed: {r_x64.stdout + r_x64.stderr}")
    else:
        wx_ok, det = validate_binary_wx(bp_x64, "x86_64")
        if wx_ok:
            ok(f"issue095_parent_x64_sbx: {det}")
        else:
            fail(f"issue095_parent_x64_sbx: {det}")


# =============================================================================
# 4b. ISSUE-099 — Linux `--sandbox` + `allow proc` Capability-Scoped Child Syscalls
# =============================================================================
def _extract_linux_seccomp_nrs(elf_path, target):
    """Parse exact syscall allowlist from a SparLang Linux ELF64 --sandbox binary."""
    with open(elf_path, "rb") as f:
        data = f.read()
    audit_arch = 0xC00000B7 if target == "aarch64" else 0xC000003E
    hdr = (
        struct.pack("<HBBI", 0x20, 0, 0, 4)
        + struct.pack("<HBBI", 0x15, 1, 0, audit_arch)
        + struct.pack("<HBBI", 0x06, 0, 0, 0x80000000)
        + struct.pack("<HBBI", 0x20, 0, 0, 0)
    )
    idx = data.find(hdr)
    if idx < 0:
        return None
    pos = idx + len(hdr)
    nrs = []
    allow_insn = struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
    while pos + 16 <= len(data):
        code, jt, jf, k = struct.unpack_from("<HBBI", data, pos)
        if code == 0x15 and jt == 0 and jf == 1 and data[pos + 8:pos + 16] == allow_insn:
            nrs.append(k)
            pos += 16
        else:
            break
    return nrs


def test_issue099_nested_sandbox_child_syscalls(td):
    print("\n=== 4b. ISSUE-099: Linux --sandbox + allow proc Capability-Scoped Child Syscalls ===")

    # 1. Nested --sandbox child calling fs_read_range_nofollow (SYS_pread64) under
    #    --sandbox parent with allow fs.read + allow proc (parent does NOT call fs_read_range_nofollow).
    pread_dir = os.path.join(td, "issue099_pread")
    os.makedirs(pread_dir, exist_ok=True)
    data_f = os.path.join(pread_dir, "payload.bin")
    with open(data_f, "wb") as f:
        f.write(b"0123456789abcdef")

    child_pread_src = f"""allow stdout
allow alloc 1MB
allow fs.read("{pread_dir}")

run {{
    chunk = fs_read_range_nofollow("{data_f}", 2, 5)
    print("CHILD_LEN={{len(chunk)}}")
}}
"""
    sp_cp = os.path.join(pread_dir, "child_pread.spar")
    bp_cp = os.path.join(pread_dir, "child_pread.bin")
    with open(sp_cp, "w", encoding="utf-8") as f:
        f.write(child_pread_src)
    r_cp = subprocess.run(
        [SPAR, "build", "--sandbox", sp_cp, "-o", bp_cp],
        cwd=ROOT, capture_output=True, text=True, timeout=20,
    )
    if r_cp.returncode != 0:
        fail(f"issue099_child_pread_build: rc={r_cp.returncode} out={(r_cp.stdout + r_cp.stderr)[:350]}")
    else:
        parent_pread_src = f"""allow stdout
allow alloc 1MB
allow fs.read("{pread_dir}")
allow proc

run {{
    limits = ints_new(2)
    out_rc = ints_new(1)
    out = proc_exec("{bp_cp}", ["{bp_cp}"], limits, out_rc)
    if out_rc[0] != 0 {{
        print("PREAD_CHILD_FAIL:{{out_rc[0]}}")
        exit(1)
    }}
    print(str_trim(out))
}}
"""
        if sys.platform == "darwin":
            # Darwin Seatbelt (ISSUE-144) fails closed with exit 126 when nesting scoped --sandbox children
            run_spar_prog(
                td, "issue099_parent_pread_sbx", parent_pread_src,
                expect_out="PREAD_CHILD_FAIL:126", expect_rc=1,
                extra_build_args=["--sandbox"], verify_wx=True,
            )
        else:
            run_spar_prog(
                td, "issue099_parent_pread_sbx", parent_pread_src,
                expect_out="CHILD_LEN=5", expect_rc=0,
                extra_build_args=["--sandbox"], verify_wx=True,
            )

    # 2. Nested --sandbox child calling rand_bytes(16) (0-allow SYS_getrandom) under
    #    --sandbox parent with allow stdout, alloc 1MB, proc (parent does NOT call rand_bytes).
    child_rand_src = """allow stdout
allow alloc 1MB

run {
    b = bytes_new(16)
    n = rand_bytes(b, 16)
    print("RAND_LEN={n}")
}
"""
    r_cr, bp_cr, _ = build_spar(td, "issue099_child_rand_sbx", child_rand_src, extra_build_args=["--sandbox"])
    if r_cr.returncode != 0:
        fail(f"issue099_child_rand_build: rc={r_cr.returncode} out={(r_cr.stdout + r_cr.stderr)[:350]}")
    else:
        parent_rand_src = f"""allow stdout
allow alloc 1MB
allow proc

run {{
    limits = ints_new(2)
    out_rc = ints_new(1)
    out = proc_exec("{bp_cr}", ["{bp_cr}"], limits, out_rc)
    if out_rc[0] != 0 {{
        print("RAND_CHILD_FAIL:{{out_rc[0]}}")
        exit(1)
    }}
    print(str_trim(out))
}}
"""
        run_spar_prog(
            td, "issue099_parent_rand_sbx", parent_rand_src,
            expect_out="RAND_LEN=16", expect_rc=0,
            extra_build_args=["--sandbox"], verify_wx=True,
        )

    # 3. x86_64 --sandbox BPF allowlist audit:
    #    - allow proc + allow fs.read (without calling fs_read_range_nofollow) MUST allow SYS_pread64 (17)
    #      and MUST NOT leak undeclared fs.write syscalls (pwrite64=18, ftruncate=77, mkdirat=258, fsync=74).
    #    - non-proc allow fs.read (without calling fs_read_range_nofollow) MUST NOT allow SYS_pread64 (17).
    x64_proc_fsread_src = """allow stdout
allow alloc 1MB
allow fs.read("/tmp")
allow proc

run {
    print("x64_proc_fsread")
}
"""
    x64_noproc_fsread_src = """allow stdout
allow alloc 1MB
allow fs.read("/tmp")

run {
    print("x64_noproc_fsread")
}
"""
    r_xp, bp_xp, _ = build_spar(
        td, "issue099_x64_proc_fsread", x64_proc_fsread_src,
        target="x86_64", extra_build_args=["--sandbox"],
    )
    if r_xp.returncode != 0:
        fail(f"issue099_x64_proc_fsread: build failed: {r_xp.stdout + r_xp.stderr}")
    else:
        wx_ok, det = validate_binary_wx(bp_xp, "x86_64")
        nrs_xp = _extract_linux_seccomp_nrs(bp_xp, "x86_64")
        need_ok = nrs_xp is not None and all(x in nrs_xp for x in (17, 217, 262, 5, 318))
        no_leak = nrs_xp is not None and all(x not in nrs_xp for x in (18, 77, 83, 258, 74, 35, 203, 149))
        if wx_ok and need_ok and no_leak:
            ok(f"issue099_x64_proc_fsread_bpf: static W^X + SYS_pread64(17)/getdents64/newfstatat/fstat/getrandom allowed, 0 undeclared leaks ({len(nrs_xp)} syscalls, {det})")
        else:
            fail(f"issue099_x64_proc_fsread_bpf: wx_ok={wx_ok} need_ok={need_ok} no_leak={no_leak} nrs={nrs_xp}")

    r_xnp, bp_xnp, _ = build_spar(
        td, "issue099_x64_noproc_fsread", x64_noproc_fsread_src,
        target="x86_64", extra_build_args=["--sandbox"],
    )
    if r_xnp.returncode != 0:
        fail(f"issue099_x64_noproc_fsread: build failed: {r_xnp.stdout + r_xnp.stderr}")
    else:
        wx_ok, det = validate_binary_wx(bp_xnp, "x86_64")
        nrs_xnp = _extract_linux_seccomp_nrs(bp_xnp, "x86_64")
        if wx_ok and nrs_xnp is not None and (17 not in nrs_xnp):
            ok(f"issue099_x64_noproc_fsread_bpf: static W^X + SYS_pread64(17) absent without proc/pread ({len(nrs_xnp)} syscalls, {det})")
        else:
            fail(f"issue099_x64_noproc_fsread_bpf: wx_ok={wx_ok} nrs={nrs_xnp}")

    # 4. Exact non-proc binary floors preserved on BOTH Linux targets (0 B bloat!):
    #    aarch64: 680 B hello / 928 B --sandbox hello
    #    x86_64:  568 B hello / 816 B --sandbox hello
    min_hello = 'allow stdout\nrun {\n    print("hello")\n}\n'
    for tgt, want_plain, want_sbx in (("aarch64", 680, 928), ("x86_64", 568, 816)):
        r_p, bp_p, _ = build_spar(td, f"issue099_hello_{tgt}", min_hello, target=tgt)
        r_s, bp_s, _ = build_spar(td, f"issue099_hello_sbx_{tgt}", min_hello, target=tgt, extra_build_args=["--sandbox"])
        if r_p.returncode != 0 or r_s.returncode != 0:
            fail(f"issue099_floors_{tgt}: build failed")
            continue
        sz_p = os.path.getsize(bp_p)
        sz_s = os.path.getsize(bp_s)
        wx_p, _ = validate_binary_wx(bp_p, tgt)
        wx_s, _ = validate_binary_wx(bp_s, tgt)
        if sz_p == want_plain and sz_s == want_sbx and wx_p and wx_s:
            ok(f"issue099_floors_{tgt}: exact {sz_p} B hello & {sz_s} B --sandbox hello (0 B bloat, W^X)")
        else:
            fail(f"issue099_floors_{tgt}: got plain={sz_p} B (want {want_plain}), sbx={sz_s} B (want {want_sbx}), wx=({wx_p},{wx_s})")


# =============================================================================
# 5. R1 — `std/http.spar` `SO_REUSEPORT` Helpers + `examples/reuseport_http.spar`
# =============================================================================
def _find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _http_roundtrip(port, req_bytes, timeout=3.0):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(req_bytes)
        chunks = []
        while True:
            try:
                data = s.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
            joined = b"".join(chunks)
            if b"\r\n\r\n" in joined:
                hdr, body = joined.split(b"\r\n\r\n", 1)
                cl = None
                for line in hdr.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        cl = int(line.split(b":", 1)[1].strip())
                        break
                if cl is not None and len(body) >= cl:
                    break
        return b"".join(chunks).decode("utf-8", errors="replace")


def test_r1_reuseport_http(td):
    print("\n=== 5. R1: std/http.spar SO_REUSEPORT Helpers + examples/reuseport_http.spar ===")

    ex_path = os.path.join(ROOT, "examples", "reuseport_http.spar")
    if not os.path.exists(ex_path):
        fail(f"r1_example_exists: missing {ex_path}")
        return

    # 5a. spar check --strict --strict-fmt examples/reuseport_http.spar
    r_chk = subprocess.run(
        [SPAR, "check", "--strict", "--strict-fmt", ex_path],
        cwd=ROOT, capture_output=True, text=True, timeout=20,
    )
    if r_chk.returncode == 0:
        ok("r1_strict_check_fmt: examples/reuseport_http.spar PASS")
    else:
        fail(f"r1_strict_check_fmt: rc={r_chk.returncode} out={(r_chk.stdout + r_chk.stderr)[:350]!r}")

    # 5b. --sandbox build <= 32 KiB + strict W^X
    bp_srv = os.path.join(td, "reuseport_http.bin")
    r_bld = subprocess.run(
        [SPAR, "build", "--sandbox", ex_path, "-o", bp_srv],
        cwd=ROOT, capture_output=True, text=True, timeout=25,
    )
    if r_bld.returncode != 0:
        fail(f"r1_sandbox_build: rc={r_bld.returncode} out={(r_bld.stdout + r_bld.stderr)[:350]!r}")
        return
    sz_srv = os.path.getsize(bp_srv)
    wx_ok, det = validate_binary_wx(bp_srv, HOST_ARCH)
    max_sz = 65536 if HOST_ARCH == "macos-arm64" else 32768
    if sz_srv <= max_sz and wx_ok:
        ok(f"r1_sandbox_build_floor: {sz_srv} B (<= {max_sz} B), {det}")
    else:
        fail(f"r1_sandbox_build_floor: size={sz_srv} B max={max_sz} B wx_ok={wx_ok} ({det})")

    # 5c. Live unit test of std/http.spar SO_REUSEPORT helpers
    unit_src = """allow stdout
allow alloc
allow net.connect

use std/http allow net.connect, alloc

run {
    # 1. Valid config
    cfg = http_reuseport_config(8080, 4) catch e {
        print("UNEXPECTED_ERR:{e}")
        exit(1)
    }
    ok_cfg = (cfg.port == 8080) and ((cfg.workers == 4) and
             ((cfg.max_events == 128) and ((cfg.read_buf_bytes == 2048) and
             ((cfg.arena_bytes == 262144) and ((cfg.poll_timeout_ms == 1000) and cfg.keep_alive)))))

    # 2. Invalid ports & worker counts rejected
    bad_p0 = false
    _c1 = http_reuseport_config(0, 4) catch e { bad_p0 = true; cfg }
    bad_phi = false
    _c2 = http_reuseport_config(65536, 4) catch e { bad_phi = true; cfg }
    bad_w0 = false
    _c3 = http_reuseport_config(8080, 0) catch e { bad_w0 = true; cfg }
    bad_w65 = false
    _c4 = http_reuseport_config(8080, 65) catch e { bad_w65 = true; cfg }

    # 3. Direct http_validate_reuseport_config valid + invalid fields
    ok_val = http_validate_reuseport_config(cfg) catch e { false }
    bad_ev = false
    c_ev = HttpReuseportConfig(port: 8080, workers: 4, max_events: 0, read_buf_bytes: 2048, arena_bytes: 262144, poll_timeout_ms: 1000, keep_alive: true)
    _v1 = http_validate_reuseport_config(c_ev) catch e { bad_ev = true; false }
    bad_rb = false
    c_rb = HttpReuseportConfig(port: 8080, workers: 4, max_events: 128, read_buf_bytes: 64, arena_bytes: 262144, poll_timeout_ms: 1000, keep_alive: true)
    _v2 = http_validate_reuseport_config(c_rb) catch e { bad_rb = true; false }
    bad_ar = false
    c_ar = HttpReuseportConfig(port: 8080, workers: 4, max_events: 128, read_buf_bytes: 2048, arena_bytes: 512, poll_timeout_ms: 1000, keep_alive: true)
    _v3 = http_validate_reuseport_config(c_ar) catch e { bad_ar = true; false }
    bad_to = false
    c_to = HttpReuseportConfig(port: 8080, workers: 4, max_events: 128, read_buf_bytes: 2048, arena_bytes: 262144, poll_timeout_ms: -1, keep_alive: true)
    _v4 = http_validate_reuseport_config(c_to) catch e { bad_to = true; false }

    # 4. http_format_response_into
    out = bytes_new(256)
    n1 = http_format_response_into(out, 200, "text/plain", "hi!", true)
    s1 = bytes_take_str(out)
    ok_fmt1 = (n1 == len(s1)) and (str_contains(s1, "HTTP/1.1 200 OK\\r\\n") and
              (str_contains(s1, "Content-Length: 3\\r\\n") and
              (str_contains(s1, "Connection: keep-alive\\r\\n\\r\\nhi!"))))

    n2 = http_format_response_into(out, 404, "application/json", "no", false)
    s2 = bytes_take_str(out)
    ok_fmt2 = (n2 == len(s2)) and (str_contains(s2, "HTTP/1.1 404 Not Found\\r\\n") and
              str_contains(s2, "Connection: close\\r\\n\\r\\nno"))

    # 5. http_parse_request_target
    req1 = bytes_new(128)
    bytes_push_str(req1, "GET /health HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n")
    m_buf = bytes_new(32)
    p_buf = bytes_new(64)
    p1 = http_parse_request_target(req1, m_buf, p_buf)
    ok_p1 = p1 and ((bytes_take_str(m_buf) == "GET") and (bytes_take_str(p_buf) == "/health"))

    req2 = bytes_new(128)
    bytes_push_str(req2, "POST /v1/run?k=1 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n")
    p2 = http_parse_request_target(req2, m_buf, p_buf)
    ok_p2 = p2 and ((bytes_take_str(m_buf) == "POST") and (bytes_take_str(p_buf) == "/v1/run?k=1"))

    req_bad = bytes_new(64)
    bytes_push_str(req_bad, "GET /bad FTP/1.0\\r\\n\\r\\n")
    p_bad = http_parse_request_target(req_bad, m_buf, p_buf)

    # 6. http_request_wants_close
    wc_ka = http_request_wants_close(req1)
    req_cl = bytes_new(128)
    bytes_push_str(req_cl, "GET / HTTP/1.1\\r\\nHost: a\\r\\nConnection:   Close\\r\\n\\r\\n")
    wc_cl = http_request_wants_close(req_cl)
    req_10 = bytes_new(128)
    bytes_push_str(req_10, "GET / HTTP/1.0\\r\\nHost: a\\r\\n\\r\\n")
    wc_10 = http_request_wants_close(req_10)

    ok_invalids = bad_p0 and (bad_phi and (bad_w0 and (bad_w65 and (bad_ev and (bad_rb and (bad_ar and bad_to))))))
    ok_parse = ok_p1 and (ok_p2 and (not p_bad))
    ok_wc = (not wc_ka) and (wc_cl and wc_10)
    print("{ok_cfg}|{ok_val}|{ok_invalids}|{ok_fmt1}|{ok_fmt2}|{ok_parse}|{ok_wc}")
}
"""
    run_spar_prog(
        td, "r1_http_helpers_unit", unit_src,
        expect_out="true|true|true|true|true|true|true",
        verify_wx=True,
    )

    # 5d. Live smoke test spawning examples/reuseport_http.spar (--sandbox) on an ephemeral port
    port = _find_free_port()
    env = dict(os.environ)
    env["SPAR_HTTP_PORT"] = str(port)
    proc = subprocess.Popen(
        [bp_srv],
        cwd=td,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        # Wait until server binds and accepts connections (up to 5s)
        ready = False
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < 5.0:
            if proc.poll() is not None:
                break
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)

        if not ready:
            out_s, err_s = "", ""
            try:
                out_s, err_s = proc.communicate(timeout=1.0)
            except Exception:
                pass
            fail(f"r1_live_smoke_ready: server did not listen on port {port} (rc={proc.poll()} out={out_s!r} err={err_s!r})")
            return

        resp_health = _http_roundtrip(
            port, b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        resp_root = _http_roundtrip(
            port, b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        resp_json = _http_roundtrip(
            port, b"GET /json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )

        ok_h = ("HTTP/1.1 200 OK" in resp_health) and ('"so_reuseport"' in resp_health)
        ok_r = ("HTTP/1.1 200 OK" in resp_root) and ("Hello, World!" in resp_root)
        ok_j = ("HTTP/1.1 200 OK" in resp_json) and ('"worker"' in resp_json)
        if ok_h and ok_r and ok_j:
            ok(f"r1_live_reuseport_smoke: --sandbox server port={port} GET /health, GET /, GET /json all 200 OK")
        else:
            fail(f"r1_live_reuseport_smoke: health={resp_health!r} root={resp_root!r} json={resp_json!r}")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


# =============================================================================
# 6. D1 — Interactive Browser `.wasm` Playground
# =============================================================================
def test_d1_browser_wasm_playground(td):
    print("\n=== 6. D1: Interactive Browser .wasm Playground ===")

    pg_dir = os.path.join(ROOT, "playground")
    host_js = os.path.join(pg_dir, "host.js")
    build_spar = os.path.join(pg_dir, "build_playground.spar")
    verify_js = os.path.join(pg_dir, "verify_browser.js")
    index_html = os.path.join(pg_dir, "index.html")
    dist_dir = os.path.join(pg_dir, "dist")

    if not os.path.exists(host_js):
        fail(f"d1_host_js: missing {host_js}")
        return
    with open(host_js, "r", encoding="utf-8") as f:
        host_lines = f.readlines()
    if len(host_lines) < 40:
        ok(f"d1_host_js_loc: playground/host.js = {len(host_lines)} lines (< 40)")
    else:
        fail(f"d1_host_js_loc: playground/host.js has {len(host_lines)} lines (expected < 40)")

    demos_ok = os.path.exists(index_html) and os.path.exists(build_spar) and os.path.exists(verify_js)
    for dname in ("mandelbrot_wasm", "petri_wasm", "vector_simd_wasm"):
        demos_ok = demos_ok and os.path.exists(os.path.join(pg_dir, "demos", f"{dname}.spar"))
    if demos_ok:
        ok("d1_playground_assets: index.html, build_playground.spar, verify_browser.js, and all 3 demos/*.spar present")
    else:
        fail("d1_playground_assets: missing playground asset(s)")
        return

    r_fmt = subprocess.run([SPAR, "fmt", "--check", build_spar], cwd=ROOT, capture_output=True, text=True, timeout=60)
    r_chk = subprocess.run(
        [SPAR, "check", "--strict", "--strict-taint", "--strict-safety", "--strict-fmt", build_spar],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    r_tst = subprocess.run([SPAR, "test", "--sandbox", build_spar], cwd=ROOT, capture_output=True, text=True, timeout=60)
    exe_ext = ".exe" if os.name == "nt" else ""
    pg_bin = os.path.join(td, f"build_playground{exe_ext}")
    pg_sb_bin = os.path.join(td, f"build_playground_sb{exe_ext}")
    # Build without --sandbox for live Node.js execution (Linux Seccomp-BPF blocks V8/glibc syscalls in child `node`),
    # and ALSO build with --sandbox to verify sandboxed pure-SparLang `--demos --check --no-node`.
    r_bld = subprocess.run([SPAR, "build", build_spar, "-o", pg_bin], cwd=ROOT, capture_output=True, text=True, timeout=60)
    r_sb = subprocess.run([SPAR, "build", "--sandbox", build_spar, "-o", pg_sb_bin], cwd=ROOT, capture_output=True, text=True, timeout=60)
    gate_errs = []
    for label, res in (("fmt", r_fmt), ("check", r_chk), ("test", r_tst), ("build", r_bld), ("build_sandbox", r_sb)):
        if res.returncode != 0:
            gate_errs.append(f"{label}(rc={res.returncode}): {(res.stderr or res.stdout).strip()!r}")
    if gate_errs:
        fail("d1_build_playground_spar_gates: " + "; ".join(gate_errs))
        return
    if os.name != "nt":
        os.chmod(pg_bin, 0o755)
        os.chmod(pg_sb_bin, 0o755)

    had_dist = os.path.exists(dist_dir)
    backup_dist = os.path.join(td, "dist_backup")
    if had_dist:
        shutil.copytree(dist_dir, backup_dist)
    env = dict(os.environ)
    env["SPAR_BIN"] = SPAR
    try:
        r_pg = subprocess.run(
            [pg_bin, "--demos"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
        )
        if r_pg.returncode != 0:
            fail(f"d1_build_playground_demos: rc={r_pg.returncode} out={r_pg.stdout!r} err={r_pg.stderr!r}")
        else:
            all_zero_imp = True
            sizes = []
            for dname in ("mandelbrot_wasm", "petri_wasm", "vector_simd_wasm"):
                wp = os.path.join(dist_dir, f"{dname}.wasm")
                wx_ok, det = validate_binary_wx(wp, "wasm32", check_zero_imports=True)
                if not wx_ok:
                    all_zero_imp = False
                    fail(f"d1_demo_{dname}: {det}")
                else:
                    sizes.append(f"{dname}={os.path.getsize(wp)}B")
            node_ok = (not NODE) or ("All 3 playground .wasm demos verified live (0 imports)." in r_pg.stdout)
            r_chk_mode = subprocess.run(
                [pg_sb_bin, "--demos", "--check", "--no-node"],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
            )
            chk_ok = (r_chk_mode.returncode == 0) and ("match byte-for-byte" in r_chk_mode.stdout)
            if all_zero_imp and node_ok and chk_ok:
                ok(f"d1_build_playground_demos: rc=0, pure-SparLang + --sandbox --check + 0-import live Node.js PASS ({', '.join(sizes)})")
            else:
                fail(
                    f"d1_build_playground_demos: all_zero_imp={all_zero_imp} node_ok={node_ok} "
                    f"chk_ok={chk_ok} out={r_pg.stdout!r} chk_out={r_chk_mode.stdout!r} chk_err={r_chk_mode.stderr!r}"
                )
    finally:
        if had_dist:
            shutil.rmtree(dist_dir, ignore_errors=True)
            shutil.copytree(backup_dist, dist_dir)
        else:
            shutil.rmtree(dist_dir, ignore_errors=True)


# =============================================================================
# 7. Wave 3 Red-Team Regressions (HIGH-1/2, MEDIUM-1..4, LOW-1..3)
# =============================================================================
def test_wave3_redteam_regressions(td):
    print("\n=== 7. Wave 3 Red-Team Regressions (9/9 Findings) ===")

    # 7.1 HIGH-1, HIGH-2, MEDIUM-1: std/http.spar CRLF injection, RFC 9110 Connection tokens, strict HTTP/1.x
    http_rt_src = """allow stdout
allow alloc
allow net.connect

use std/http allow net.connect, alloc

run {
    out = bytes_new(128)
    # HIGH-1: CRLF / NUL / invalid status_code must fail closed (-1, empty out)
    r_crlf = http_format_response_into(out, 200, "text/plain\\r\\nSet-Cookie: evil=1", "ok", true)
    r_bad_st = http_format_response_into(out, 99, "text/plain", "ok", true)
    r_bad_st2 = http_format_response_into(out, 600, "text/plain", "ok", true)
    r_empty_ct = http_format_response_into(out, 200, "", "ok", true)
    ok_h1 = (r_crlf == -1) and ((r_bad_st == -1) and ((r_bad_st2 == -1) and ((r_empty_ct == -1) and (len(out) == 0))))

    # HIGH-2: RFC 9110 comma-separated Connection token list
    req_multi = bytes_new(64)
    bytes_push_str(req_multi, "GET / HTTP/1.1\\r\\nConnection: keep-alive, close\\r\\n\\r\\n")
    req_prefix = bytes_new(64)
    bytes_push_str(req_prefix, "GET / HTTP/1.1\\r\\nConnection: close-notify\\r\\n\\r\\n")
    req_closed = bytes_new(64)
    bytes_push_str(req_closed, "GET / HTTP/1.1\\r\\nConnection: closed\\r\\n\\r\\n")
    ok_h2 = http_request_wants_close(req_multi) and ((not http_request_wants_close(req_prefix)) and (not http_request_wants_close(req_closed)))

    # MEDIUM-1: strict HTTP/1.0|1.1 only + out_method cleared on invalid method byte
    m = bytes_new(16)
    p = bytes_new(32)
    r_junk = bytes_new(64)
    bytes_push_str(r_junk, "GET / HTTP/1.1 extra\\r\\n\\r\\n")
    r_v9 = bytes_new(64)
    bytes_push_str(r_v9, "GET / HTTP/1999\\r\\n\\r\\n")
    r_badm = bytes_new(64)
    bytes_push_str(r_badm, "GE")
    bytes_push(r_badm, 0)
    bytes_push_str(r_badm, " / HTTP/1.1\\r\\n\\r\\n")
    ok_junk = not http_parse_request_target(r_junk, m, p)
    ok_v9 = not http_parse_request_target(r_v9, m, p)
    ok_badm = (not http_parse_request_target(r_badm, m, p)) and (len(m) == 0)
    ok_m1 = ok_junk and (ok_v9 and ok_badm)

    print("{ok_h1}|{ok_h2}|{ok_m1}")
}
"""
    run_spar_prog(td, "rt_w3_http_h1_h2_m1", http_rt_src, expect_out="true|true|true")

    # 7.2 MEDIUM-2: wasm32 pure fn E0501, contract E0503, bool gemm flags, arity/type diagnostics
    check_diag(
        td, "rt_w3_m2_wasm_pure_axpy_e0501",
        "pure fn f(y: bytes, x: bytes) int { return bytes_axpy_f32(y, 0, x, 0, 1.0, 1) }\n",
        "E0501", cmd_verb="build", target="wasm32",
    )
    check_diag(
        td, "rt_w3_m2_wasm_pure_gemm_e0501",
        "pure fn f(a: bytes, b: bytes, c: bytes) int { return bytes_gemm_f32(a, b, c, 1, 1, 1, 0, 0, 0) }\n",
        "E0501", cmd_verb="build", target="wasm32",
    )
    check_diag(
        td, "rt_w3_m2_wasm_contract_mut_e0503",
        "allow alloc\nfn f(b: bytes) int {\n    given bytes_axpy_f32(b, 0, b, 0, 1.0, 0) == 0\n    return 0\n}\n",
        "E0503", cmd_verb="build", target="wasm32",
    )
    check_diag(
        td, "rt_w3_m2_wasm_push_f64_type_e0301",
        "allow alloc\nfn f(b: bytes) { bytes_push_f64(b, 1) }\n",
        "E0301", cmd_verb="build", target="wasm32",
    )
    # bool flags on bytes_gemm_f32 must emit valid Wasm32 (no i64.ne on i32 stack mismatch)
    r_bg, wp_bg, _ = build_spar(
        td, "rt_w3_m2_wasm_gemm_bool_flags",
        "fn g(a: bytes, b: bytes, c: bytes) int { return bytes_gemm_f32(a, b, c, 1, 1, 1, true, false, true) }\n",
        target="wasm32",
    )
    if r_bg.returncode == 0 and NODE:
        rn_bg = run_node_script(
            td, "rt_w3_m2_wasm_gemm_bool_val",
            'const fs = require("fs"); if (!WebAssembly.validate(fs.readFileSync(process.argv[2]))) process.exit(2); console.log("VALID");',
            [wp_bg],
        )
        if rn_bg.returncode == 0 and "VALID" in rn_bg.stdout:
            ok("rt_w3_m2_wasm_gemm_bool_flags: bool flags emit valid Wasm32")
        else:
            fail(f"rt_w3_m2_wasm_gemm_bool_flags: WebAssembly.validate failed: {rn_bg.stderr!r}")
    elif r_bg.returncode == 0:
        ok("rt_w3_m2_wasm_gemm_bool_flags: compiled cleanly")
    else:
        fail(f"rt_w3_m2_wasm_gemm_bool_flags: build failed: {r_bg.stdout + r_bg.stderr}")

    # 7.3 MEDIUM-3: spar_bytes_wrap rejects .rodata / WASI scratch pointers (< heap_init)
    ro_wrap_src = """const MAGIC: bytes = [83, 80, 65, 82]
pure fn read_first(b: bytes) int { return bytes_get(b, 0) }
pure fn magic_len() int { return len(MAGIC) }
"""
    r_rw, wp_rw, _ = build_spar(td, "rt_w3_m3_wasm_wrap_rodata", ro_wrap_src, target="wasm32")
    if r_rw.returncode == 0 and NODE:
        rn_rw = run_node_script(
            td, "rt_w3_m3_wasm_wrap_rodata_node",
            """const fs = require("fs");
(async () => {
  const { instance } = await WebAssembly.instantiate(fs.readFileSync(process.argv[2]));
  const e = instance.exports;
  let trapped1 = false, trapped2 = false;
  try { e.spar_bytes_wrap(8, 4); } catch (err) { trapped1 = err instanceof WebAssembly.RuntimeError; }
  try { e.spar_bytes_wrap(64, 4); } catch (err) { trapped2 = err instanceof WebAssembly.RuntimeError; }
  if (!trapped1 || !trapped2) process.exit(2);
  const p = e.spar_alloc(8);
  new Uint8Array(e.memory.buffer, p, 4).set([99, 1, 2, 3]);
  const h = e.spar_bytes_wrap(p, 4);
  if (e.read_first(h) !== 99n) process.exit(3);
  console.log("M3_WRAP_OK");
})();
""",
            [wp_rw],
        )
        if rn_rw.returncode == 0 and "M3_WRAP_OK" in rn_rw.stdout:
            ok("rt_w3_m3_spar_bytes_wrap_rodata_guard: WASI scratch & .rodata rejected, heap accepted")
        else:
            fail(f"rt_w3_m3_spar_bytes_wrap_rodata_guard: rc={rn_rw.returncode} err={rn_rw.stderr!r}")
    elif r_rw.returncode == 0:
        ok("rt_w3_m3_spar_bytes_wrap_rodata_guard: compiled cleanly")
    else:
        fail(f"rt_w3_m3_spar_bytes_wrap_rodata_guard: build failed: {r_rw.stdout + r_rw.stderr}")

    # 7.4 LOW-3: playground/index.html uses dynamic imports.length (not hardcoded "0 imports")
    with open(os.path.join(ROOT, "playground", "index.html"), "r", encoding="utf-8") as f:
        pg_html = f.read()
    if "imports.length" in pg_html and "· 0 imports" not in pg_html:
        ok("rt_w3_l3_playground_dynamic_imports: playground/index.html uses dynamic imports.length")
    else:
        fail("rt_w3_l3_playground_dynamic_imports: hardcoded '· 0 imports' still present")


def main():
    t0 = time.perf_counter()
    print(f"=== Suite #55: SparLang v0.8.0 Wave 3 Comprehensive Test Suite (host={HOST_ARCH}, bin={SPAR}) ===")
    td = tempfile.mkdtemp(prefix="spar_v080_wave3_")
    try:
        test_w1_wasm32_simd128_and_host_abi(td)
        test_issue094_literals_and_overflow_guards(td)
        test_issue093_bytes_push_float_autogrow(td)
        test_issue095_nested_sandbox_monotonic_bpf(td)
        test_issue099_nested_sandbox_child_syscalls(td)
        test_r1_reuseport_http(td)
        test_d1_browser_wasm_playground(td)
        test_wave3_redteam_regressions(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)

    dt = time.perf_counter() - t0
    print(f"\nSUMMARY: {PASSED} passed, {FAILED} failed ({dt:.2f}s)")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
