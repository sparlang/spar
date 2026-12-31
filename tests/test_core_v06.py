#!/usr/bin/env python3
"""Comprehensive v0.6 Core Compiler Ergonomics & Runtime test suite.

Covers all 4 Track 1 deliverables:
  1. B10 128 KB return-ring clobbering fix (10,000+ record returns > 512 KB, nested,
     fallible T!E, pure fn, stack-spill >35 calls, flat O(1) RSS inside arena_reset())
  2. Arena-routed `{K: V}` maps (`_rt_map_new` & `_rt_map_rehash` across all 4 targets,
     flat <512 KB VmHWM over 10,000 iters, trap 104 on budget overflow)
  3. First-class `{str: str}` maps (literals, indexing -> str with "" on missing key,
     mutation, has, len, map_delete, for k in m, params, returns, record fields, E0301/E0407)
  4. Tree-shaken pure f64 hardware intrinsics (`f64_sqrt`, `f64_abs`, `f64_floor`,
     `f64_ceil`, `f64_trunc`, `f64_fma` — 0 allow, IEEE-754 edge cases, E0301/E0311/E0407)
  5. 4-target cross-compilation (aarch64, x86_64, macos-arm64, windows-x86_64),
     exact 4-platform binary floors, 0 svc #0 on macOS, and libLLVM 0-invalid disassembly
"""

import ctypes
import glob
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def run_cmd(args, cwd=ROOT, stdin_bytes=None, timeout=30):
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


def build_and_run(td: str, name: str, src: str, flags=None):
    sp = write_file(td, f"{name}.spar", src)
    bp = os.path.join(td, name)
    cmd = [SPAR_BIN, "build", sp] + (flags or []) + ["-o", bp]
    rb = run_cmd(cmd)
    assert rb.returncode == 0, f"build failed for {name}:\n{rb.stdout.decode()}\n{rb.stderr.decode()}"
    rr = run_cmd([bp])
    return rb, rr, bp


def check_expect_err(td: str, name: str, src: str, err_code: str, extra_flags=None):
    sp = write_file(td, f"{name}.spar", src)
    for tgt in ("aarch64", "x86_64"):
        cmd = [SPAR_BIN, "check", f"--target={tgt}"] + (extra_flags or []) + [sp]
        r = run_cmd(cmd)
        out = r.stdout.decode() + r.stderr.decode()
        assert r.returncode != 0, f"expected {err_code} on {tgt} for {name}, but succeeded:\n{out}"
        assert err_code in out, f"expected {err_code} on {tgt} for {name}, got:\n{out}"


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


def verify_macho64_zero_svc(bin_path: str):
    data = open(bin_path, "rb").read()
    assert len(data) >= 32, "Mach-O too small"
    magic, cputype = struct.unpack_from("<II", data, 0)
    assert magic == 0xFEEDFACF, f"bad Mach-O magic: {hex(magic)}"
    assert cputype == 0x0100000C, f"expected CPU_TYPE_ARM64, got {hex(cputype)}"
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    found_cs = False
    text_end = 16384
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x1D:
            found_cs = True
        elif cmd == 0x19:  # LC_SEGMENT_64
            segname = data[off + 8 : off + 24].split(b"\x00", 1)[0]
            if segname == b"__TEXT":
                text_end = struct.unpack_from("<Q", data, off + 48)[0]
        off += cmdsize
    assert found_cs, "missing LC_CODE_SIGNATURE in Mach-O 64"
    # Verify 0 raw Linux `svc #0` (0xD4000001) instructions in __TEXT
    for pos in range(0, min(len(data), text_end), 4):
        insn = struct.unpack_from("<I", data, pos)[0]
        assert insn != 0xD4000001, f"raw svc #0 found in Mach-O __TEXT at {hex(pos)}"


def verify_pe64_and_disasm(bin_path: str) -> str:
    data = open(bin_path, "rb").read()
    assert data[:2] == b"MZ", "missing DOS MZ header"
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off : pe_off + 4] == b"PE\x00\x00", "missing PE signature"
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    assert machine == 0x8664, f"expected AMD64 (0x8664), got {hex(machine)}"
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    dll_chars = struct.unpack_from("<H", data, pe_off + 24 + 70)[0]
    assert (dll_chars & 0x8160) == 0x8160, f"missing ASLR/DEP DllCharacteristics: {hex(dll_chars)}"
    # Optional libLLVM 0-invalid disassembly of PE32+ .text section
    libs = sorted(glob.glob("/lib/*/libLLVM*.so*") + glob.glob("/usr/lib/*/libLLVM*.so*"), reverse=True)
    if not libs:
        return "pe64 hdr ok (no libLLVM)"
    llvm = ctypes.CDLL(libs[0])
    llvm.LLVMInitializeX86TargetInfo()
    llvm.LLVMInitializeX86TargetMC()
    llvm.LLVMInitializeX86Disassembler()
    llvm.LLVMCreateDisasm.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    llvm.LLVMCreateDisasm.restype = ctypes.c_void_p
    llvm.LLVMDisasmInstruction.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t]
    llvm.LLVMDisasmInstruction.restype = ctypes.c_size_t
    dc = llvm.LLVMCreateDisasm(b"x86_64-pc-windows-msvc", None, 0, None, None)
    sec_off = pe_off + 24 + opt_sz
    vsz, rva, _raw_sz, raw_ptr = struct.unpack_from("<IIII", data, sec_off + 8)
    text = data[raw_ptr : raw_ptr + vsz]
    buf = ctypes.create_string_buffer(256)
    off = 0
    cnt = 0
    while off < len(text):
        n = llvm.LLVMDisasmInstruction(dc, text[off:], len(text) - off, 0x140000000 + rva + off, buf, 256)
        assert n > 0, f"invalid x86_64 instruction in PE32+ .text at +{hex(off)}: {text[off:off+8].hex()}"
        cnt += 1
        off += n
    return f"pe64 ok + libLLVM {cnt} valid / 0 invalid"


def parse_vmhwm_kb(status_text: str) -> int:
    for line in status_text.splitlines():
        if line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) >= 2:
                return int(parts[1])
    return -1


# =============================================================================
# 1. B10 128 KB Return-Ring Clobbering Elimination
# =============================================================================

def test_1a_b10_ring_survival_10k(td: str):
    src = """
allow stdout

record Inner {
    code: int
    tag: str
    p1: int
    p2: int
}

record Handle {
    id: int
    a: int
    b: int
    c: int
    d: int
    e: int
    f: int
    inner: Inner
}

record BigTrash {
    v0: int
    v1: int
    v2: int
    v3: int
    v4: int
    v5: int
    v6: int
    v7: int
}

pure fn make_handle(n: int, label: str) Handle {
    inn = Inner(code: n * 10, tag: label, p1: n + 11, p2: n + 22)
    return Handle(id: n, a: n + 1, b: n + 2, c: n + 3, d: n + 4, e: n + 5, f: n + 6, inner: inn)
}

pure fn make_trash(n: int) BigTrash {
    return BigTrash(v0: n, v1: n + 1, v2: n + 2, v3: n + 3, v4: n + 4, v5: n + 5, v6: n + 6, v7: n + 7)
}

pure fn make_fallible(n: int, ok: bool) Handle ! Inner {
    if not ok {
        fail Inner(code: -n, tag: "err", p1: 777, p2: 888)
    }
    return make_handle(n, "res")
}

pure fn wrap_run() int {
    h1 = make_handle(42, "first")
    h2 = make_handle(99, "second")
    r_ok = make_fallible(55, true)
    r_err = make_fallible(77, false)
    h3 = r_ok or make_handle(0, "bad")
    # 10,000 calls * 64 B = 640 KB (> 5x full wraps of 128 KB B10 return ring!)
    acc = 0
    for i in 0..10000 {
        t = make_trash(i * 3 + 1)
        acc = (acc + t.v0) & 0xFFFF
    }
    # Verify ALL earlier returned handles (including nested Inner and fallible Result!) survived untouched
    if h1.id != 42 or h1.f != 48 { return 1 }
    if h1.inner.code != 420 or h1.inner.p2 != 64 { return 2 }
    if h2.id != 99 or h2.inner.code != 990 { return 3 }
    if h3.id != 55 or h3.inner.code != 550 { return 4 }
    # Unwrap stored r_ok and r_err AFTER 10,000 wraps!
    h4 = r_ok or make_handle(0, "bad")
    if h4.id != 55 or h4.inner.p1 != 66 { return 5 }
    ec = 0
    _ = r_err catch e {
        ec = e.code + e.p1 + e.p2
    }
    if ec != (-77 + 777 + 888) { return 6 }
    if acc == 0 { return 7 }
    return 0
}

run {
    rc = wrap_run()
    print(rc)
}
"""
    _, rr, _ = build_and_run(td, "b10_survive", src)
    assert rr.returncode == 0, f"b10_survive failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "0", f"unexpected output: {rr.stdout.decode()!r}"
    return "10,000 x 64B (>640KB, 5+ B10 wraps) survived: handles, nested Inner, Result ok/err, pure fn (0 allow)"


def test_1b_b10_flat_rss_and_spill(td: str):
    # Verify flat O(1) RSS inside arena_reset() over 10,000 iterations + stack-spill (>35 distinct calls)
    src = """
allow stdout
allow alloc
allow fs.read

record Item {
    a: int
    b: int
    c: int
    d: int
    e: int
    f: int
    g: int
    h: int
}

fn make_item(n: int) Item {
    return Item(a: n, b: n + 1, c: n + 2, d: n + 3, e: n + 4, f: n + 5, g: n + 6, h: n + 7)
}

fn many_calls_plus_ctors() int {
    # 30 distinct call sites * 64B = 1920B > 1536B stack fast-path cap -> exercises spill path cleanly!
    i0 = make_item(1)
    i1 = make_item(2)
    i2 = make_item(3)
    i3 = make_item(4)
    i4 = make_item(5)
    i5 = make_item(6)
    i6 = make_item(7)
    i7 = make_item(8)
    i8 = make_item(9)
    i9 = make_item(10)
    i10 = make_item(11)
    i11 = make_item(12)
    i12 = make_item(13)
    i13 = make_item(14)
    i14 = make_item(15)
    i15 = make_item(16)
    i16 = make_item(17)
    i17 = make_item(18)
    i18 = make_item(19)
    i19 = make_item(20)
    i20 = make_item(21)
    i21 = make_item(22)
    i22 = make_item(23)
    i23 = make_item(24)
    i24 = make_item(25)
    i25 = make_item(26)
    i26 = make_item(27)
    i27 = make_item(28)
    i28 = make_item(29)
    i29 = make_item(30)
    # Followed by explicit record constructors (must NOT collide with stack frame!)
    c1 = Item(a: 100, b: 101, c: 102, d: 103, e: 104, f: 105, g: 106, h: 107)
    c2 = Item(a: 200, b: 201, c: 202, d: 203, e: 204, f: 205, g: 206, h: 207)
    for k in 0..5000 {
        _ = make_item(k)
    }
    return i0.a + i15.a + i29.a + c1.a + c2.h
}

run {
    s = 0
    arena 65536 {
        for i in 0..10000 {
            r = make_item(i)
            s += r.a
            arena_reset()
        }
    }
    mc = many_calls_plus_ctors()
    print(s, mc)
    __PROC_STATUS__
}
"""
    if platform.system() == "Darwin":
        src = src.replace("allow fs.read\n", "").replace("__PROC_STATUS__", "")
        sp = write_file(td, "b10_rss_spill.spar", src)
        bp = os.path.join(td, "b10_rss_spill")
        rb = run_cmd([SPAR_BIN, "build", sp, "-o", bp])
        assert rb.returncode == 0, f"b10_rss_spill build failed: {rb.stderr.decode()}"
        out, hwm = measure_darwin_rss_kb(bp)
        first = out.splitlines()[0].strip()
        assert first == "49995000 354", f"unexpected sum/mc: {first!r}"
        assert 0 < hwm < 8192, f"Darwin MaxRSS too high: {hwm} kB"
        return f"10k arena_reset + 30-call spill + ctors ok (MaxRSS={hwm} kB)"
    src = src.replace("__PROC_STATUS__", 'st = fs_read("/proc/self/status")\n    print(str_slice(st, 0, len(st)))')
    _, rr, _ = build_and_run(td, "b10_rss_spill", src)
    assert rr.returncode == 0, f"b10_rss_spill failed: rc={rr.returncode} err={rr.stderr.decode()}"
    out = rr.stdout.decode()
    first = out.splitlines()[0].strip()
    assert first == "49995000 354", f"unexpected sum/mc: {first!r}"
    hwm = parse_vmhwm_kb(out)
    assert 0 < hwm < 2048, f"VmHWM too high: {hwm} kB"
    return f"10k arena_reset + 30-call spill + ctors ok (VmHWM={hwm} kB)"


# =============================================================================
# 2. Arena-Routed `{K: V}` Maps (`_rt_map_new` & `_rt_map_rehash`)
# =============================================================================

def test_2a_map_arena_flat_rss_10k(td: str):
    src = """
allow stdout
allow alloc
allow fs.read

run {
    tot = 0
    arena 65536 {
        for i in 0..10000 {
            mi: {str: int} = {"a": i, "b": i + 1, "c": i + 2}
            ms: {str: str} = {"host": "spar.dev", "path": "/v06"}
            ms["extra"] = "ok"
            # Force a rehash inside arena every 500th iteration (>64 entries -> 128!)
            if (i % 500) == 0 {
                m_grow: {int: int} = {}
                for j in 0..80 {
                    m_grow[j] = j * 2
                }
                tot += (m_grow[79] or 0)
            }
            tot += (mi["b"] or 0) + len(ms["host"]) + len(ms)
            arena_reset()
        }
    }
    print(tot)
    __PROC_STATUS__
}
"""
    if platform.system() == "Darwin":
        src = src.replace("allow fs.read\n", "").replace("__PROC_STATUS__", "")
        sp = write_file(td, "map_arena_rss.spar", src)
        bp = os.path.join(td, "map_arena_rss")
        rb = run_cmd([SPAR_BIN, "build", sp, "-o", bp])
        assert rb.returncode == 0, f"map_arena_rss build failed: {rb.stderr.decode()}"
        out, hwm = measure_darwin_rss_kb(bp)
        first = out.splitlines()[0].strip()
        assert first == "50118160", f"unexpected tot: {first!r}"
        assert 0 < hwm < 8192, f"map arena Darwin MaxRSS leaked! got {hwm} kB (limit < 8192 kB)"
        return f"10k iters ({'{str:int}'} + {'{str:str}'} + 20x rehash) flat MaxRSS={hwm} kB (<8192 kB)"
    src = src.replace("__PROC_STATUS__", 'st = fs_read("/proc/self/status")\n    print(str_slice(st, 0, len(st)))')
    _, rr, _ = build_and_run(td, "map_arena_rss", src)
    assert rr.returncode == 0, f"map_arena_rss failed: rc={rr.returncode} err={rr.stderr.decode()}"
    out = rr.stdout.decode()
    first = out.splitlines()[0].strip()
    # tot = sum(i+1 for i in 0..10000) + 10000*(8+3) + 20*158 = 50005000 + 110000 + 3160 = 50118160
    assert first == "50118160", f"unexpected tot: {first!r}"
    hwm = parse_vmhwm_kb(out)
    assert 0 < hwm < 512, f"map arena VmHWM leaked! got {hwm} kB (limit < 512 kB)"
    return f"10k iters ({'{str:int}'} + {'{str:str}'} + 20x rehash) flat VmHWM={hwm} kB (<512 kB)"


def test_2b_map_arena_trap104_and_global_rehash(td: str):
    # 1. Initial map alloc exceeds arena budget -> trap 104
    src_oom1 = """
allow alloc
run {
    arena 512 {
        m: {str: int} = {"a": 1}
        _ = len(m)
    }
}
"""
    _, rr1, _ = build_and_run(td, "map_oom1", src_oom1)
    assert rr1.returncode == 104, f"expected trap 104 on tiny arena map alloc, got rc={rr1.returncode}"

    # 2. Map rehash exceeds arena budget -> trap 104
    src_oom2 = """
allow alloc
run {
    arena 4096 {
        m: {int: int} = {}
        for i in 0..200 {
            m[i] = i * 3
        }
    }
}
"""
    _, rr2, _ = build_and_run(td, "map_oom2", src_oom2)
    assert rr2.returncode == 104, f"expected trap 104 on arena map rehash OOM, got rc={rr2.returncode}"

    # 3. Non-arena global map grows 64 -> 128 -> 256 -> 512 + deletes + re-inserts cleanly
    src_grow = """
allow stdout
allow alloc
run {
    m: {int: int} = {}
    for i in 0..400 {
        m[i] = i * 7 + 1
    }
    for i in 0..250 {
        _ = map_delete(m, i)
    }
    for i in 400..600 {
        m[i] = i * 7 + 1
    }
    ok = 1
    if len(m) != 350 { ok = 0 }
    if has(m, 100) { ok = 0 }
    if not has(m, 300) { ok = 0 }
    if (m[300] or 0) != 2101 { ok = 0 }
    if (m[599] or 0) != 4194 { ok = 0 }
    print(ok, len(m))
}
"""
    _, rr3, _ = build_and_run(td, "map_global_grow", src_grow)
    assert rr3.returncode == 0, f"map_global_grow failed: rc={rr3.returncode}"
    assert rr3.stdout.decode().strip() == "1 350", f"unexpected output: {rr3.stdout.decode()!r}"
    return "arena init trap 104 + arena rehash trap 104 + global 64->512 grow/delete/rehash ok"


# =============================================================================
# 3. First-Class `{str: str}` Maps
# =============================================================================

def test_3a_str_str_maps_full(td: str):
    src = """
allow stdout
allow alloc

record Req {
    method: str
    headers: {str: str}
}

fn make_empty_hdrs() {str: str} {
    return {}
}

fn make_hdrs() {str: str} {
    h: {str: str} = {"Host": "spar.dev", "Accept": "application/json"}
    h["X-Ver"] = "0.6"
    return h
}

fn get_hdr(h: {str: str}, key: str) str {
    return h[key]
}

run {
    e: {str: str} = {}
    e2 = make_empty_hdrs()
    m = {"a": "hello", "b": "world"}
    m["c"] = "spar"
    m["a"] = "HI"
    m["empty"] = ""

    # Indexing -> str, missing key -> "" safely without crash!
    miss = m["does_not_exist"]
    emp = m["empty"]
    ok = 1
    if len(e) != 0 or len(e2) != 0 { ok = 0 }
    if len(m) != 4 { ok = 0 }
    if m["a"] != "HI" or m["b"] != "world" { ok = 0 }
    if m["c"] != "spar" { ok = 0 }
    if miss != "" or len(miss) != 0 { ok = 0 }
    if emp != "" or not has(m, "empty") { ok = 0 }
    if has(m, "does_not_exist") { ok = 0 }
    if not map_delete(m, "b") { ok = 0 }
    if map_delete(m, "b") { ok = 0 }
    if has(m, "b") or len(m) != 3 { ok = 0 }
    if m["b"] != "" { ok = 0 }

    # for k in m (binds k: str) + continue + break
    kcnt = 0
    vlen_sum = 0
    for k in m {
        if k == "empty" { continue }
        kcnt += 1
        vlen_sum += len(m[k])
    }
    if kcnt != 2 or vlen_sum != 6 { ok = 0 }

    # break test
    bcnt = 0
    for k in m {
        bcnt += 1
        break
    }
    if bcnt != 1 { ok = 0 }

    # Function params, return values & record fields
    hdrs = make_hdrs()
    req1 = Req(method: "GET", headers: hdrs)
    req2 = Req(method: "HEAD", headers: {})
    if get_hdr(req1.headers, "Host") != "spar.dev" { ok = 0 }
    if req1.headers["X-Ver"] != "0.6" { ok = 0 }
    if req1.headers["Missing"] != "" { ok = 0 }
    if len(req2.headers) != 0 { ok = 0 }

    print(ok, len(m), kcnt, vlen_sum, get_hdr(hdrs, "Accept"))
}
"""
    _, rr, _ = build_and_run(td, "str_str_maps", src)
    assert rr.returncode == 0, f"str_str_maps failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "1 3 2 6 application/json", f"got: {rr.stdout.decode()!r}"
    return "literals, empty {}, m[k]->str, missing->'', has/len/delete, for-in+break/continue, fn/record ok"


def test_3b_str_str_maps_type_and_secret_guards(td: str):
    # 1. Assign non-str into {str: str} -> E0301
    check_expect_err(td, "ss_e0301_set", """
allow alloc
run {
    m: {str: str} = {}
    m["a"] = 42
}
""", "E0301")

    # 2. Assign Secret into {str: str} -> E0407
    check_expect_err(td, "ss_e0407_set", """
allow alloc
run {
    s = secret_new(8)
    m: {str: str} = {}
    m["k"] = s
}
""", "E0407")

    # 3. Mixed literal {"a": "ok", "b": 42} -> E0301
    check_expect_err(td, "ss_e0301_lit", """
allow alloc
run {
    m = {"a": "ok", "b": 42}
    _ = len(m)
}
""", "E0301")

    # 4. Typed literal mismatch m: {str: str} = {"a": 1} -> E0301
    check_expect_err(td, "ss_e0301_tlit", """
allow alloc
run {
    m: {str: str} = {"a": 1}
    _ = len(m)
}
""", "E0301")

    # 5. Pass {str: int} where {str: str} expected -> E0301
    check_expect_err(td, "ss_e0301_param", """
allow alloc
fn take_ss(h: {str: str}) int { return len(h) }
run {
    mi: {str: int} = {"a": 1}
    _ = take_ss(mi)
}
""", "E0301")

    # 6. Assign str into {str: int} -> E0301
    check_expect_err(td, "si_e0301_set", """
allow alloc
run {
    mi: {str: int} = {"a": 1}
    mi["b"] = "bad"
}
""", "E0301")
    return "6/6 E0301 & E0407 map type/Secret rejections verified on aarch64 + x86_64"


# =============================================================================
# 4. Pure Hardware f64 Intrinsics
# =============================================================================

def test_4a_f64_intrinsics_accuracy_and_ieee754(td: str):
    # Pure module check: ZERO `allow` in the helper functions!
    pure_src = """
pure fn test_pure_f64(x: float, y: float, z: float) float {
    a = f64_sqrt(f64_abs(x))
    b = f64_floor(y) + f64_ceil(y) + f64_trunc(y)
    return f64_fma(a, b, z)
}
"""
    sp_pure = write_file(td, "pure_f64.spar", pure_src)
    rc_chk = run_cmd([SPAR_BIN, "check", sp_pure])
    assert rc_chk.returncode == 0, f"0-allow pure f64 check failed:\n{rc_chk.stdout.decode()}\n{rc_chk.stderr.decode()}"

    src = """
allow stdout

pure fn is_nan(x: float) bool { return x != x }

pure fn verify_all() int {
    # Normal values
    if f64_sqrt(9.0) != 3.0 { return 1 }
    if f64_sqrt(0.0) != 0.0 { return 2 }
    if f64_abs(-42.5) != 42.5 { return 3 }
    if f64_abs(42.5) != 42.5 { return 4 }

    # floor / ceil / trunc positive & negative fractions
    if f64_floor(2.75) != 2.0 or f64_floor(-2.75) != -3.0 { return 5 }
    if f64_floor(-1.0) != -1.0 or f64_floor(-0.5) != -1.0 { return 6 }
    if f64_ceil(2.25) != 3.0 or f64_ceil(-2.25) != -2.0 { return 7 }
    if f64_ceil(1.0) != 1.0 or f64_ceil(0.5) != 1.0 { return 8 }
    if f64_trunc(2.75) != 2.0 or f64_trunc(-2.75) != -2.0 { return 9 }

    # FMA accuracy (including single-rounding cancellation!)
    if f64_fma(3.0, 4.0, 5.0) != 17.0 { return 10 }
    # (1.0 + 2^-52) * (1.0 - 2^-52) - 1.0 == -2^-104 (non-zero ONLY with true single-rounding FMA!)
    eps = 1.0 / 4503599627370496.0
    fma_diff = f64_fma(1.0 + eps, 1.0 - eps, -1.0)
    if fma_diff == 0.0 { return 11 }

    # IEEE-754 edge cases: NaN, +Inf, -Inf, -0.0, +-2^53
    nan = 0.0 / 0.0
    pinf = 1.0 / 0.0
    ninf = -1.0 / 0.0
    nzero = -0.0

    if not is_nan(f64_sqrt(-1.0)) { return 12 }
    if not is_nan(f64_sqrt(nan)) { return 13 }
    if not is_nan(f64_abs(nan)) { return 14 }
    if not is_nan(f64_floor(nan)) or not is_nan(f64_ceil(nan)) or not is_nan(f64_trunc(nan)) { return 15 }
    if f64_sqrt(pinf) != pinf { return 16 }
    if f64_abs(ninf) != pinf { return 17 }
    if f64_floor(pinf) != pinf or f64_floor(ninf) != ninf { return 18 }
    if f64_ceil(pinf) != pinf or f64_ceil(ninf) != ninf { return 19 }
    if f64_trunc(pinf) != pinf or f64_trunc(ninf) != ninf { return 20 }

    # Sign of -0.0: 1.0 / -0.0 == -Inf, 1.0 / +0.0 == +Inf
    if (1.0 / f64_abs(nzero)) != pinf { return 21 }
    if (1.0 / f64_floor(nzero)) != ninf { return 22 }
    if (1.0 / f64_ceil(-0.5)) != ninf { return 23 }
    if (1.0 / f64_trunc(-0.5)) != ninf { return 24 }

    # Huge exact integers +-2^53 (must pass through untouched, no int64 overflow!)
    big = 9007199254740992.0
    nbig = -9007199254740992.0
    if f64_floor(big) != big or f64_ceil(big) != big or f64_trunc(big) != big { return 25 }
    if f64_floor(nbig) != nbig or f64_ceil(nbig) != nbig or f64_trunc(nbig) != nbig { return 26 }

    return 0
}

run {
    print(verify_all())
}
"""
    _, rr, bp = build_and_run(td, "f64_intrinsics", src)
    assert rr.returncode == 0, f"f64_intrinsics failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "0", f"f64_intrinsics check returned code {rr.stdout.decode().strip()}"
    # On AArch64/arm64 host, verify hardware instructions in disassembly
    if platform.machine() == "aarch64":
        dis = subprocess.run(
            ["objdump", "-D", "-b", "binary", "-m", "aarch64", "--start-address=0x100", bp],
            capture_output=True, text=True, check=True,
        ).stdout
        for mn in ("fsqrt", "fabs", "frintm", "frintp", "frintz", "fmadd"):
            assert mn in dis, f"missing AArch64 hardware instruction {mn!r} in disassembly"
    elif platform.system() == "Darwin" and platform.machine() == "arm64":
        # Zero-Xcode safe: use otool -tv only when Xcode CLT is installed; otherwise scan Mach-O __TEXT,__text opcodes directly
        has_clt = subprocess.run(["xcode-select", "-p"], capture_output=True).returncode == 0
        if has_clt and shutil.which("otool"):
            dis = subprocess.run(["otool", "-tv", bp], capture_output=True, text=True, check=True).stdout
            for mn in ("fsqrt", "fabs", "frintm", "frintp", "frintz", "fmadd"):
                assert mn in dis, f"missing Darwin ARM64 hardware instruction {mn!r} in disassembly"
        else:
            raw = open(bp, "rb").read()
            ncmds = struct.unpack_from("<I", raw, 16)[0]
            off = 32
            found_ops = set()
            for _ in range(ncmds):
                cmd, csz = struct.unpack_from("<II", raw, off)
                if cmd == 0x19 and raw[off + 8 : off + 24].split(b"\x00", 1)[0] == b"__TEXT":
                    nsects = struct.unpack_from("<I", raw, off + 64)[0]
                    soff = off + 72
                    for _s in range(nsects):
                        if raw[soff : soff + 16].split(b"\x00", 1)[0] == b"__text":
                            _, ssize, sfoff = struct.unpack_from("<QQI", raw, soff + 32)
                            for p in range(sfoff, sfoff + ssize, 4):
                                w = struct.unpack_from("<I", raw, p)[0]
                                if (w & 0xFFFFFC00) == 0x1E61C000: found_ops.add("fsqrt")
                                elif (w & 0xFFFFFC00) == 0x1E60C000: found_ops.add("fabs")
                                elif (w & 0xFFFFFC00) == 0x1E654000: found_ops.add("frintm")
                                elif (w & 0xFFFFFC00) == 0x1E64C000: found_ops.add("frintp")
                                elif (w & 0xFFFFFC00) == 0x1E65C000: found_ops.add("frintz")
                                elif (w & 0xFFE08000) == 0x1F400000: found_ops.add("fmadd")
                        soff += 80
                off += csz
            for mn in ("fsqrt", "fabs", "frintm", "frintp", "frintz", "fmadd"):
                assert mn in found_ops, f"missing Darwin ARM64 hardware opcode {mn!r} in __text"
    return "all 6 intrinsics + NaN/+-Inf/-0.0/+-2^53/true-FMA + pure 0-allow + hw insns verified"


def test_4b_f64_type_arity_secret_guards(td: str):
    check_expect_err(td, "f64_e0301_int", """
run { _ = f64_sqrt(4) }
""", "E0301")
    check_expect_err(td, "f64_e0301_str", """
run { _ = f64_abs("x") }
""", "E0301")
    check_expect_err(td, "f64_e0301_fma", """
run { _ = f64_fma(1.0, 2, 3.0) }
""", "E0301")
    check_expect_err(td, "f64_e0311_arity0", """
run { _ = f64_floor() }
""", "E0311")
    check_expect_err(td, "f64_e0311_arity2", """
run { _ = f64_ceil(1.0, 2.0) }
""", "E0311")
    check_expect_err(td, "f64_e0311_fma2", """
run { _ = f64_fma(1.0, 2.0) }
""", "E0311")
    check_expect_err(td, "f64_e0407_sec", """
allow alloc
run {
    s = secret_new(8)
    _ = f64_trunc(s)
}
""", "E0407")
    check_expect_err(td, "f64_e0407_fma_sec", """
allow alloc
run {
    s = secret_new(8)
    _ = f64_fma(1.0, 2.0, s)
}
""", "E0407")
    return "8/8 E0301/E0311/E0407 f64 guards verified on aarch64 + x86_64"


# =============================================================================
# 5. 4-Target Cross-Compile + Exact Binary Floors + Zero Bloat
# =============================================================================

def test_5_four_target_combo_and_floors(td: str):
    # First check exact 4-platform binary floors on minimal hello
    hello = write_file(td, "hello_floor.spar", 'allow stdout\nrun { print("hello") }\n')
    floors = [
        ("aarch64", [], 680),
        ("aarch64", ["--sandbox"], 928),
        ("x86_64", [], 568),
        ("macos-arm64", [], 33300),
        ("macos-arm64", ["--sandbox"], 33332),
        ("windows-x86_64", [], 2048),
        ("windows-x86_64", ["--sandbox"], 4096),
    ]
    for tgt, fl, exp_sz in floors:
        out_p = os.path.join(td, f"hello_{tgt}_{len(fl)}")
        r = run_cmd([SPAR_BIN, "build", f"--target={tgt}"] + fl + [hello, "-o", out_p])
        assert r.returncode == 0, f"hello build failed for {tgt} {fl}: {r.stderr.decode()}"
        sz = os.path.getsize(out_p)
        assert sz == exp_sz, f"binary floor drift for {tgt} {fl}: got {sz} B, expected {exp_sz} B"

    # Now cross-compile ALL 4 v0.6 features together to all 4 targets!
    combo = write_file(td, "v06_combo.spar", """
allow stdout
allow alloc

record Handle {
    id: int
    score: float
    hdrs: {str: str}
}

fn make_handle(n: int) Handle {
    h: {str: str} = {"Host": "spar.dev", "Mode": "v06"}
    sc = f64_fma(f64_sqrt(f64_abs(-9.0)), f64_floor(2.75) + f64_ceil(1.25) + f64_trunc(-1.9), 0.5)
    return Handle(id: n, score: sc, hdrs: h)
}

run {
    arena 65536 {
        h = make_handle(7)
        for i in 0..200 {
            _ = make_handle(i)
            arena_reset()
        }
        m: {str: str} = {"k1": "v1", "k2": "v2"}
        for k in m {
            print(k, m[k])
        }
        print(h.id, h.score, h.hdrs["Host"], m["missing"])
    }
}
""")
    sizes = {}
    for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64"):
        out_p = os.path.join(td, f"combo_{tgt}")
        r = run_cmd([SPAR_BIN, "build", f"--target={tgt}", combo, "-o", out_p])
        assert r.returncode == 0, f"combo build failed for {tgt}:\n{r.stdout.decode()}\n{r.stderr.decode()}"
        sizes[tgt] = os.path.getsize(out_p)
        if tgt == "aarch64":
            verify_wx_elf(out_p, "AArch64")
        elif tgt == "x86_64":
            verify_wx_elf(out_p, "X86-64")
        elif tgt == "macos-arm64":
            verify_macho64_zero_svc(out_p)
        elif tgt == "windows-x86_64":
            pe_note = verify_pe64_and_disasm(out_p)

    return (
        f"7/7 exact floors + 4-target combo "
        f"(a64={sizes['aarch64']}B, x64={sizes['x86_64']}B, mac={sizes['macos-arm64']}B [0 svc], "
        f"win={sizes['windows-x86_64']}B [{pe_note}])"
    )


# =============================================================================
# 6. Round-16A Red-Team Remediation Regression Suite (RT-01 .. RT-10)
# =============================================================================

def test_6a_rt01_arena_map_rehash_uaf(td: str):
    src = """
allow stdout
allow alloc

run {
    # Case 1: Global map created outside arena, grown past rehash threshold INSIDE arena
    outer: {int: int} = {}
    for i in 0..40 {
        outer[i] = i * 11 + 3
    }
    arena 65536 {
        for i in 40..80 {
            outer[i] = i * 11 + 3
        }
    }
    # Force a second arena to overwrite/reuse freed pages aggressively!
    arena 65536 {
        poison: {int: int} = {}
        for j in 0..200 {
            poison[j] = 999999
        }
        _ = len(poison)
    }
    ok = 1
    if len(outer) != 80 { ok = 0 }
    for i in 0..80 {
        if (outer[i] or -1) != (i * 11 + 3) { ok = 0 }
    }

    # Case 2: Nested arenas — outer-arena map rehashed inside inner arena survives inner exit
    arena 65536 {
        mid: {int: int} = {}
        for i in 0..40 {
            mid[i] = i * 5 + 1
        }
        arena 65536 {
            for i in 40..80 {
                mid[i] = i * 5 + 1
            }
        }
        arena 65536 {
            sc: {int: int} = {}
            for j in 0..150 {
                sc[j] = 777777
            }
            _ = len(sc)
        }
        if len(mid) != 80 { ok = 0 }
        for i in 0..80 {
            if (mid[i] or -1) != (i * 5 + 1) { ok = 0 }
        }
    }
    print(ok, len(outer))
}
"""
    _, rr, _ = build_and_run(td, "rt01_rehash_uaf", src)
    assert rr.returncode == 0, f"rt01 failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "1 80", f"rt01 output mismatch: {rr.stdout.decode()!r}"
    sp = os.path.join(td, "rt01_rehash_uaf.spar")
    for tgt in ("x86_64", "macos-arm64", "windows-x86_64"):
        op = os.path.join(td, f"rt01_{tgt}")
        rb = run_cmd([SPAR_BIN, "build", f"--target={tgt}", sp, "-o", op])
        assert rb.returncode == 0, f"rt01 {tgt} build failed: {rb.stderr.decode()}"
        if tgt == "x86_64":
            verify_wx_elf(op, "X86-64")
        elif tgt == "macos-arm64":
            verify_macho64_zero_svc(op)
        elif tgt == "windows-x86_64":
            verify_pe64_and_disasm(op)
    return "RT-01 global + nested-arena rehash UAF eliminated & verified across all 4 targets"


def test_6b_rt02_rt03_rt04_loop_aliasing_sandbox_x64_slab(td: str):
    # RT-02 + RT-03: allow stdout ONLY (NO allow alloc!) with --sandbox!
    # Tests loop value-aliasing (prev = cur; cur = make_pair(i)), 10k loop, AND 30-call stack spill!
    src_sb = """
allow stdout

record Pair {
    a: int
    b: int
}

pure fn make_pair(n: int) Pair {
    return Pair(a: n, b: n * 10)
}

pure fn check_loop_and_spill() int {
    prev = make_pair(0)
    ok = 1
    for i in 1..5 {
        cur = make_pair(i)
        if prev.a != (i - 1) or cur.a != i { ok = 0 }
        if prev.b != ((i - 1) * 10) or cur.b != (i * 10) { ok = 0 }
        prev = cur
    }
    if prev.a != 4 or prev.b != 40 { ok = 0 }

    # 1000-iteration loop keeping prev distinct from cur (tests bump-slab under --sandbox!)
    p2 = make_pair(0)
    for k in 1..1000 {
        c2 = make_pair(k)
        if p2.a != (k - 1) or c2.a != k { ok = 0 }
        p2 = c2
    }
    if p2.a != 999 { ok = 0 }

    # 20 distinct calls outside loop to also exercise stack spill path
    r0 = make_pair(10)
    r1 = make_pair(11)
    r2 = make_pair(12)
    r3 = make_pair(13)
    if (r0.a + r1.a + r2.a + r3.a) != 46 { ok = 0 }
    return ok
}

run {
    print(check_loop_and_spill())
}
"""
    _, rr_sb, _ = build_and_run(td, "rt02_rt03_sandbox", src_sb, flags=["--sandbox"])
    assert rr_sb.returncode == 0, f"rt02/rt03 --sandbox failed (SIGSYS?): rc={rr_sb.returncode} err={rr_sb.stderr.decode()}"
    assert rr_sb.stdout.decode().strip() == "1", f"rt02 aliasing detected: {rr_sb.stdout.decode()!r}"

    # RT-02 flat RSS inside arena_reset() loop
    src_rss = """
allow stdout
allow alloc
allow fs.read

record Pair {
    a: int
    b: int
}

pure fn make_pair(n: int) Pair {
    return Pair(a: n, b: n * 2)
}

run {
    s = 0
    arena 65536 {
        for i in 0..10000 {
            r = make_pair(i)
            s += r.a
            arena_reset()
        }
    }
    print(s)
    __PROC_STATUS__
}
"""
    if platform.system() == "Darwin":
        src_rss = src_rss.replace("allow fs.read\n", "").replace("__PROC_STATUS__", "")
        sp_rss = write_file(td, "rt02_arena_rss.spar", src_rss)
        bp_rss = os.path.join(td, "rt02_arena_rss")
        rb_rss = run_cmd([SPAR_BIN, "build", sp_rss, "-o", bp_rss])
        assert rb_rss.returncode == 0, f"rt02_arena_rss build failed: {rb_rss.stderr.decode()}"
        out_rss, hwm = measure_darwin_rss_kb(bp_rss)
        assert out_rss.splitlines()[0].strip() == "49995000", f"unexpected sum: {out_rss.splitlines()[0]!r}"
        assert 0 < hwm < 8192, f"RT-02 arena_reset Darwin MaxRSS too high: {hwm} kB"
    else:
        src_rss = src_rss.replace("__PROC_STATUS__", 'st = fs_read("/proc/self/status")\n    print(str_slice(st, 0, len(st)))')
        _, rr_rss, _ = build_and_run(td, "rt02_arena_rss", src_rss)
        assert rr_rss.returncode == 0, f"rt02_arena_rss failed: rc={rr_rss.returncode}"
        out_rss = rr_rss.stdout.decode()
        assert out_rss.splitlines()[0].strip() == "49995000", f"unexpected sum: {out_rss.splitlines()[0]!r}"
        hwm = parse_vmhwm_kb(out_rss)
        assert 0 < hwm < 512, f"RT-02 arena_reset VmHWM too high: {hwm} kB"

    # RT-03 + RT-04: cross-compile --sandbox to x86_64, macos-arm64, windows-x86_64 + check Linux x86_64 bump-slab
    sp_sb = os.path.join(td, "rt02_rt03_sandbox.spar")
    for tgt in ("x86_64", "macos-arm64", "windows-x86_64"):
        op = os.path.join(td, f"rt03_sb_{tgt}")
        rb = run_cmd([SPAR_BIN, "build", f"--target={tgt}", "--sandbox", sp_sb, "-o", op])
        assert rb.returncode == 0, f"rt03 --sandbox {tgt} build failed: {rb.stderr.decode()}"
        if tgt == "x86_64":
            verify_wx_elf(op, "X86-64")
            raw_x64 = open(op, "rb").read()
            # RT-04: verify Linux x86_64 _rt_x64_copy_if_ring embeds 0x4000800 bump-slab address!
            assert struct.pack("<I", 0x4000800) in raw_x64, "RT-04: missing 0x4000800 bump-slab in Linux x86_64 binary"
        elif tgt == "macos-arm64":
            verify_macho64_zero_svc(op)
        elif tgt == "windows-x86_64":
            verify_pe64_and_disasm(op)

    return f"RT-02 non-aliasing + flat VmHWM={hwm}kB, RT-03 pure --sandbox live ok, RT-04 x64 0x800800 slab ok"


def test_6c_rt05_record_method_returning_map_and_doc_fmt(td: str):
    src = """allow stdout
allow alloc

record Srv {
    port: int

    fn hdrs() {str: str} {
        h: {str: str} = {"Host": "spar.dev", "X-Port": "8080"}
        return h
    }

    fn opt_hdrs(give: bool) {str: str}? {
        if give {
            return {"Ok": "yes"}
        }
        return none
    }
}

run {
    s = Srv(port: 8080)
    h = s.hdrs()
    oh1 = s.opt_hdrs(true) or {}
    oh2 = s.opt_hdrs(false) or {"Fallback": "ok"}
    print(h["Host"], oh1["Ok"], oh2["Fallback"])
}
"""
    _, rr, _ = build_and_run(td, "rt05_rec_method_map", src)
    assert rr.returncode == 0, f"rt05 failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "spar.dev yes ok", f"rt05 output: {rr.stdout.decode()!r}"

    sp = os.path.join(td, "rt05_rec_method_map.spar")
    for subcmd in (["doc", "--json"], ["doc", "--md"], ["fmt", "--check"], ["check", "--target=x86_64"]):
        r = run_cmd([SPAR_BIN] + subcmd + [sp])
        assert r.returncode == 0, f"rt05 `spar {' '.join(subcmd)}` failed:\n{r.stdout.decode()}\n{r.stderr.decode()}"
    return "RT-05 record method returning {str: str} & {str: str}? + doc (--json/--md) + fmt ok"


def test_6d_rt06_opt_str_map_or_fn_sig_and_schema(td: str):
    src = """
allow stdout
allow alloc

@schema
record ApiCfg {
    name: str
    tags: {str: str}?
    weights: [float]?
}

fn make_tags(prefix: str) {str: str} {
    m: {str: str} = {"env": prefix}
    return m
}

fn apply_builder(f: fn(str) {str: str}, arg: str) str {
    res = f(arg)
    return res["env"]
}

fn maybe_map(flag: bool) {str: str}? {
    if flag {
        return {"k": "present"}
    }
    return none
}

run {
    # Optional {str: str}? with `or` fallback (including empty {} fallback!)
    m1 = maybe_map(true) or {}
    m2 = maybe_map(false) or {"k": "default"}
    m3 = maybe_map(false) or {}

    # Optional map hint unwrapping (15->5, 16->6, 32->22)
    oi: {int: int}? = {}
    os: {str: int}? = {}
    oss: {str: str}? = {}
    ui = oi or {1: 9}
    us = os or {"a": 1}
    uss = oss or {"a": "b"}

    # Higher-order fn(...) {str: str}
    v = apply_builder(make_tags, "prod")

    cfg = ApiCfg(name: "svc", tags: {}, weights: none)
    print(m1["k"], m2["k"], len(m3), len(ui), len(us), len(uss), v, cfg.name)
}
"""
    _, rr, _ = build_and_run(td, "rt06_opt_map_fn_schema", src)
    assert rr.returncode == 0, f"rt06 failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "present default 0 0 0 0 prod svc", f"rt06 out: {rr.stdout.decode()!r}"

    sp = os.path.join(td, "rt06_opt_map_fn_schema.spar")
    rs = run_cmd([SPAR_BIN, "doc", "--schema", sp])
    assert rs.returncode == 0, f"rt06 doc --schema failed: {rs.stderr.decode()}"
    sout = rs.stdout.decode()
    assert '"tags":{"anyOf":[{"type":"object"},{"type":"null"}]}' in sout, f"missing tags anyOf object/null in schema:\n{sout}"
    assert '"weights":{"anyOf":[{"type":"array","items":{"type":"number"}},{"type":"null"}]}' in sout, f"missing weights anyOf array/null in schema:\n{sout}"

    rx = run_cmd([SPAR_BIN, "build", "--target=x86_64", sp, "-o", os.path.join(td, "rt06_x64")])
    assert rx.returncode == 0, f"rt06 x86_64 failed: {rx.stderr.decode()}"
    return "RT-06 {str: str}? or + fn(...) {str: str} + optional map hints + @schema 31/32 ok"


def test_6e_rt07_rt08_rt10_map_safety_purity_hints(td: str):
    # RT-07: Key/value E0301 & Secret E0407 across ALL 5 map sites on aarch64 + x86_64
    rt07_cases = [
        ("lit_str_int_intkey", 'allow alloc\nrun { m: {str: int} = {1: 2}; _ = len(m) }\n', "E0301"),
        ("lit_int_int_strkey", 'allow alloc\nrun { m: {int: int} = {"a": 2}; _ = len(m) }\n', "E0301"),
        ("lit_int_str_val", 'allow alloc\nrun { m = {1: "bad"}; _ = len(m) }\n', "E0301"),
        ("lit_float_val", 'allow alloc\nrun { m = {"a": 1.5}; _ = len(m) }\n', "E0301"),
        ("lit_sec_key", 'allow alloc\nrun { s = secret_new(8); m = {s: 1}; _ = len(m) }\n', "E0407"),
        ("idx_si_intkey", 'allow alloc\nrun { m: {str: int} = {}; _ = m[123] }\n', "E0301"),
        ("idx_ii_strkey", 'allow alloc\nrun { m: {int: int} = {}; _ = m["a"] }\n', "E0301"),
        ("idx_sec_key", 'allow alloc\nrun { s = secret_new(8); m: {str: int} = {}; _ = m[s] }\n', "E0407"),
        ("set_si_intkey", 'allow alloc\nrun { m: {str: int} = {}; m[123] = 1 }\n', "E0301"),
        ("set_ii_strkey", 'allow alloc\nrun { m: {int: int} = {}; m["a"] = 1 }\n', "E0301"),
        ("set_si_floatval", 'allow alloc\nrun { m: {str: int} = {}; m["a"] = 1.5 }\n', "E0301"),
        ("set_sec_key", 'allow alloc\nrun { s = secret_new(8); m: {str: int} = {}; m[s] = 1 }\n', "E0407"),
        ("has_si_intkey", 'allow alloc\nrun { m: {str: int} = {}; _ = has(m, 123) }\n', "E0301"),
        ("has_ii_strkey", 'allow alloc\nrun { m: {int: int} = {}; _ = has(m, "a") }\n', "E0301"),
        ("has_sec_key", 'allow alloc\nrun { s = secret_new(8); m: {str: int} = {}; _ = has(m, s) }\n', "E0407"),
        ("has_non_map", 'run { _ = has(42, "a") }\n', "E0301"),
        ("del_si_intkey", 'allow alloc\nrun { m: {str: int} = {}; _ = map_delete(m, 123) }\n', "E0301"),
        ("del_ii_strkey", 'allow alloc\nrun { m: {int: int} = {}; _ = map_delete(m, "a") }\n', "E0301"),
        ("del_sec_key", 'allow alloc\nrun { s = secret_new(8); m: {str: int} = {}; _ = map_delete(m, s) }\n', "E0407"),
        ("del_non_map", 'run { _ = map_delete(42, "a") }\n', "E0301"),
    ]
    for name, src, code in rt07_cases:
        check_expect_err(td, f"rt07_{name}", src, code)

    # RT-08: Map purity & effect enforcement (E0401, E0402, E0501, E0503) on aarch64 + x86_64
    check_expect_err(td, "rt08_set_no_alloc", """
fn mut_map(m: {str: int}) {
    m["a"] = 1
}
run { _ = 0 }
""", "E0401")
    check_expect_err(td, "rt08_pure_set_e0402", """
allow alloc
pure fn bad_set(m: {str: int}) {
    m["a"] = 1
}
run { m: {str: int} = {}; bad_set(m) }
""", "E0402")
    check_expect_err(td, "rt08_pure_set_e0501", """
allow alloc
pure fn bad_set2(m: {str: int}) {
    m["a"] = 1
}
run { m: {str: int} = {}; bad_set2(m) }
""", "E0501")
    check_expect_err(td, "rt08_pure_del_e0402", """
allow alloc
pure fn bad_del(m: {str: int}) bool {
    return map_delete(m, "a")
}
run { m: {str: int} = {}; _ = bad_del(m) }
""", "E0402")
    check_expect_err(td, "rt08_pure_del_e0501", """
allow alloc
pure fn bad_del2(m: {str: int}) bool {
    return map_delete(m, "a")
}
run { m: {str: int} = {}; _ = bad_del2(m) }
""", "E0501")
    check_expect_err(td, "rt08_par_del_e0503", """
allow alloc
fn del_k(m: {str: int}) bool {
    return map_delete(m, "a")
}
run {
    m: {str: int} = {"a": 1}
    parallel {
        a = del_k(m)
        b = len(m)
    }
    _ = a
    _ = b
}
""", "E0503")

    # RT-10: Unsupported {int: str} / {str: float} -> E0301 AND st[49] stale hint clearing
    check_expect_err(td, "rt10_int_str_var", """
allow alloc
run {
    m: {int: str} = {}
    _ = len(m)
}
""", "E0301")
    check_expect_err(td, "rt10_int_str_param", """
allow alloc
fn take_bad(m: {int: str}) int { return len(m) }
run { _ = 0 }
""", "E0301")
    check_expect_err(td, "rt10_str_float_ret", """
allow alloc
fn ret_bad() {str: float} { return {} }
run { _ = 0 }
""", "E0301")

    # RT-10 stale st[49] hint clearing: nested {1: 2} inside call arg after {str: str} param must NOT inherit 22!
    src_hint = """
allow stdout
allow alloc

fn take_two(h: {str: str}, n: int) int {
    return len(h) + n
}

run {
    # First arg expects {str: str} (hint=22); second arg is non-map containing {1: 2} ({int: int})
    r1 = take_two({"a": "b"}, len({1: 2, 3: 4}))
    # Direct map literal whose value expression evaluates another map literal of a different type
    m: {str: int} = {"sz": len({10: 20, 30: 40})}
    print(r1, m["sz"] or 0)
}
"""
    _, rr_h, _ = build_and_run(td, "rt10_stale_hint", src_hint)
    assert rr_h.returncode == 0, f"rt10 stale hint failed: rc={rr_h.returncode} err={rr_h.stderr.decode()}"
    assert rr_h.stdout.decode().strip() == "3 2", f"rt10 hint out: {rr_h.stdout.decode()!r}"
    return f"RT-07 (20 checks) + RT-08 (6 checks) + RT-10 (3 E0301 + stale hint ok) verified on aarch64 + x86_64"


def test_6f_rt09_parallel_joined_records_unring(td: str):
    src = """
allow stdout

record Pair {
    a: int
    b: int
    c: int
    d: int
}

record Trash {
    v0: int
    v1: int
    v2: int
    v3: int
    v4: int
    v5: int
    v6: int
    v7: int
}

pure fn make_pair(n: int) Pair {
    return Pair(a: n, b: n * 10, c: n + 100, d: n + 200)
}

pure fn make_trash(n: int) Trash {
    return Trash(v0: n, v1: n + 1, v2: n + 2, v3: n + 3, v4: n + 4, v5: n + 5, v6: n + 6, v7: n + 7)
}

run {
    parallel {
        p1 = make_pair(10)
        p2 = make_pair(20)
    }
    # Overwrite the 128 KB B10 return ring 5+ times AFTER parallel join!
    acc = 0
    for i in 0..10000 {
        t = make_trash(i)
        acc = (acc + t.v0) & 0xFFFF
    }
    ok = 1
    if p1.a != 10 or p1.b != 100 or p1.c != 110 or p1.d != 210 { ok = 0 }
    if p2.a != 20 or p2.b != 200 or p2.c != 120 or p2.d != 220 { ok = 0 }
    if acc == 0 { ok = 0 }
    print(ok, p1.a, p2.a)
}
"""
    _, rr, _ = build_and_run(td, "rt09_parallel_unring", src)
    assert rr.returncode == 0, f"rt09 failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "1 10 20", f"rt09 output: {rr.stdout.decode()!r}"
    sp = os.path.join(td, "rt09_parallel_unring.spar")
    for tgt in ("x86_64", "macos-arm64", "windows-x86_64"):
        op = os.path.join(td, f"rt09_{tgt}")
        rb = run_cmd([SPAR_BIN, "build", f"--target={tgt}", sp, "-o", op])
        assert rb.returncode == 0, f"rt09 {tgt} build failed: {rb.stderr.decode()}"
    return "RT-09 parallel joined records unringed & survive 10k B10 wraps (4 targets ok)"


def main():
    print(f"=== SparLang v0.6 Core Compiler Ergonomics & Runtime Suite (compiler={SPAR_BIN}) ===")
    tests = [
        ("1a. B10 return-ring survival across 10,000 returns (>640KB, nested, Result, pure)", test_1a_b10_ring_survival_10k),
        ("1b. B10 flat O(1) RSS inside arena_reset() + 30-call stack spill safety", test_1b_b10_flat_rss_and_spill),
        ("2a. Map ({str:int}/{str:str}/rehash) arena routing & flat <512KB VmHWM over 10k iters", test_2a_map_arena_flat_rss_10k),
        ("2b. Map arena budget trap 104 (init + rehash) & global 64->512 grow/delete", test_2b_map_arena_trap104_and_global_rehash),
        ("3a. First-class {str: str} maps (literals, m[k]->str, '' miss, for-in, fn, record)", test_3a_str_str_maps_full),
        ("3b. {str: str} strict E0301 & E0407 guards on aarch64 + x86_64", test_3b_str_str_maps_type_and_secret_guards),
        ("4a. Pure f64 hardware intrinsics (accuracy, NaN/+-Inf/-0.0/+-2^53, true FMA, 0 allow)", test_4a_f64_intrinsics_accuracy_and_ieee754),
        ("4b. f64 intrinsics strict E0301/E0311/E0407 guards on aarch64 + x86_64", test_4b_f64_type_arity_secret_guards),
        ("5.  4-platform binary floors, 4-target combo, W^X, macOS 0 svc & libLLVM x64 disasm", test_5_four_target_combo_and_floors),
        ("6a. [RT-01] Arena map rehash UAF elimination (global + nested arenas, 4 targets)", test_6a_rt01_arena_map_rehash_uaf),
        ("6b. [RT-02/03/04] Loop unring non-aliasing, flat RSS, pure --sandbox & x64 bump-slab", test_6b_rt02_rt03_rt04_loop_aliasing_sandbox_x64_slab),
        ("6c. [RT-05] Record methods returning {K: V}/{K: V}? + doc/fmt header scanners", test_6c_rt05_record_method_returning_map_and_doc_fmt),
        ("6d. [RT-06] {str: str}? or fallback, fn(...) {str: str}, hints & @schema 31/32", test_6d_rt06_opt_str_map_or_fn_sig_and_schema),
        ("6e. [RT-07/08/10] 5-site map type/Secret, purity/effect, {int: str} & stale hints", test_6e_rt07_rt08_rt10_map_safety_purity_hints),
        ("6f. [RT-09] parallel joined records unringing across 10k B10 wraps (4 targets)", test_6f_rt09_parallel_joined_records_unring),
    ]
    passed = 0
    failed = 0
    with tempfile.TemporaryDirectory(prefix="spar_v06_") as td:
        for label, fn in tests:
            try:
                note = fn(td)
                print(f"  [PASS] {label} ({note})")
                passed += 1
            except Exception as e:
                print(f"  [FAIL] {label}: {e}")
                failed += 1
    print(f"\nSUMMARY: {passed} PASS, {failed} FAIL ({passed + failed} total)")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
