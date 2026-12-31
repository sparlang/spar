#!/usr/bin/env python3
"""Spar Native Windows ARM64 PE32+ (--target=windows-arm64) Structural & Security Verifier.

Validates zero-MSVC / zero-MinGW / zero-CRT Windows ARM64 PE32+ executables emitted by `stage1/pe64_a64.spar`:
  - DOS header ("MZ", e_lfanew), PE signature ("PE\\0\\0"), COFF header (Machine=0xAA64, TimeDateStamp=0)
  - PE32+ Optional Header (Magic=0x020B, ImageBase=0x140000000, Subsystem=3 CUI,
    DllCharacteristics=0x8160 HIGH_ENTROPY_VA|DYNAMIC_BASE|NX_COMPAT|TERMINAL_SERVER_AWARE)
  - Strict W^X across all sections (0 RWE sections; .text R-X, .rdata R--, .bss RW-, .reloc R--)
  - Import Directory Table (DataDirectory[1]), ILT == IAT (DataDirectory[12]), DLL names,
    and 2B-aligned IMAGE_IMPORT_BY_NAME function tables (0 msvcrt/ucrtbase/vcruntime140!)
  - Base Relocation Table (.reloc, DataDirectory[5]): every IMAGE_REL_BASED_DIR64 (10) entry
    verified inside .rdata (0 .text base relocations!) pointing to an 8B-aligned string descriptor
  - Raw AArch64 opcode + libLLVM-18.so AArch64 disassembly across the entire .text VirtualSize verifying:
      * 0 invalid AArch64 instructions
      * 0 raw `svc` (Linux syscall) instructions
      * x18 / w18 (Windows ARM64 TEB register) NEVER clobbered or referenced in .text
      * Every `adrp x16; ldr x16, [x16, #off]; blr x16` IAT call targets a real IAT slot
  - Minimal hello.exe <= 4,096 B (2,048 B target) importing ONLY kernel32.dll:[ExitProcess, GetStdHandle, WriteFile]
  - Tree-shaken bcrypt.dll, ws2_32.dll, advapi32.dll, crypt32.dll, iphlpapi.dll
  - Native 3-layer Windows ARM64 --sandbox (Job Objects + Mitigations + Low IL) + E0410 fail-closed path guards
  - Deterministic bit-for-bit reproducibility (identical SHA-256 across rebuilds)

CLI:
  python3 tests/test_windows_arm64.py [--json-out=<path>] [--verify-pe=<path>] [--unit-only]
"""

import argparse
import ctypes
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

# PE32+ constants
IMAGE_DOS_SIGNATURE = 0x5A4D
IMAGE_NT_SIGNATURE = 0x00004550
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020B
IMAGE_SUBSYSTEM_WINDOWS_CUI = 3
EXPECTED_IMAGE_BASE = 0x140000000

# DllCharacteristics flags
DLLCHAR_HIGH_ENTROPY_VA = 0x0020
DLLCHAR_DYNAMIC_BASE = 0x0040
DLLCHAR_NX_COMPAT = 0x0100
DLLCHAR_TERMINAL_SERVER_AWARE = 0x8000
EXPECTED_DLL_CHAR = (
    DLLCHAR_HIGH_ENTROPY_VA
    | DLLCHAR_DYNAMIC_BASE
    | DLLCHAR_NX_COMPAT
    | DLLCHAR_TERMINAL_SERVER_AWARE
)

# Section Characteristics flags
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

# Base Relocation types
IMAGE_REL_BASED_ABSOLUTE = 0
IMAGE_REL_BASED_DIR64 = 10

# Forbidden C runtime DLLs (Principle 1: Zero-C / Zero-MSVC / Zero-MinGW)
FORBIDDEN_CRT_DLLS = {
    "msvcrt.dll",
    "ucrtbase.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
    "api-ms-win-crt-runtime-l1-1-0.dll",
    "libgcc_s_seh-1.dll",
    "libwinpthread-1.dll",
}

ALLOWED_WIN32_DLLS = {
    "kernel32.dll",
    "bcrypt.dll",
    "ws2_32.dll",
    "advapi32.dll",
    "crypt32.dll",
    "iphlpapi.dll",
}

MINIMAL_HELLO_SRC = 'allow stdout\nrun { print("hello") }\n'

_X18_RE = re.compile(r"\b[xw]18\b", re.IGNORECASE)
_LLVM_CACHE = {"loaded": False, "lib": None, "path": None}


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


def run_cmd(args, env=None, timeout=45, cwd=ROOT):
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
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(code)
    return path


def load_libllvm_aarch64_disasm():
    if _LLVM_CACHE["loaded"]:
        return _LLVM_CACHE["lib"], _LLVM_CACHE["path"]
    _LLVM_CACHE["loaded"] = True
    candidates = [
        "/usr/lib/aarch64-linux-gnu/libLLVM-18.so",
        "/usr/lib/aarch64-linux-gnu/libLLVM.so.18.1",
        "/usr/lib/x86_64-linux-gnu/libLLVM-18.so",
        "/usr/lib/x86_64-linux-gnu/libLLVM.so.18.1",
        "/usr/lib/llvm-18/lib/libLLVM.so.1",
        "libLLVM-18.so",
        "libLLVM.so.18.1",
        "/usr/lib/aarch64-linux-gnu/libLLVM-20.so",
        "/usr/lib/x86_64-linux-gnu/libLLVM-20.so",
    ]
    for cand in candidates:
        if os.path.isabs(cand) and not os.path.exists(cand):
            continue
        try:
            lib = ctypes.CDLL(cand)
            lib.LLVMInitializeAArch64TargetInfo()
            lib.LLVMInitializeAArch64TargetMC()
            lib.LLVMInitializeAArch64Disassembler()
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
            _LLVM_CACHE["lib"] = lib
            _LLVM_CACHE["path"] = cand
            return lib, cand
        except OSError:
            continue
    return None, None


def rva_to_offset(sections, rva):
    for s in sections:
        vstart = s["virtual_address"]
        vend = vstart + max(s["virtual_size"], s["raw_size"])
        if vstart <= rva < vend:
            delta = rva - vstart
            if delta >= s["raw_size"]:
                return None
            return s["raw_ptr"] + delta
    return None


def read_cstr(data, off, max_len=512):
    assert off is not None and 0 <= off < len(data), f"cstr offset out of bounds: {off}"
    end = data.find(b"\x00", off, min(len(data), off + max_len))
    assert end != -1, f"unterminated cstr at offset {off:#x}"
    return data[off:end].decode("ascii")


def parse_pe64(data):
    """Parse a PE32+ image from bytes into a validated structural dictionary."""
    assert len(data) >= 64, f"PE too small for DOS header ({len(data)} B)"
    e_magic = struct.unpack_from("<H", data, 0)[0]
    assert e_magic == IMAGE_DOS_SIGNATURE, f"invalid DOS magic {e_magic:#x} (expected MZ 0x5A4D)"
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert e_lfanew >= 0x40 and e_lfanew + 24 <= len(data), f"invalid e_lfanew={e_lfanew:#x}"

    pe_sig = struct.unpack_from("<I", data, e_lfanew)[0]
    assert pe_sig == IMAGE_NT_SIGNATURE, f"invalid PE signature {pe_sig:#x}"

    coff_off = e_lfanew + 4
    (
        machine,
        num_sections,
        timestamp,
        sym_ptr,
        num_syms,
        opt_hdr_size,
        characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, coff_off)

    opt_off = coff_off + 20
    assert opt_hdr_size >= 240 and opt_off + opt_hdr_size <= len(data), (
        f"invalid SizeOfOptionalHeader={opt_hdr_size}"
    )

    magic = struct.unpack_from("<H", data, opt_off)[0]
    assert magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC, (
        f"expected PE32+ optional magic 0x020B, got {magic:#x}"
    )

    (
        major_linker,
        minor_linker,
        size_of_code,
        size_of_init_data,
        size_of_uninit_data,
        entry_rva,
        base_of_code,
    ) = struct.unpack_from("<BBIIIII", data, opt_off + 2)

    (
        image_base,
        sect_align,
        file_align,
        maj_os,
        min_os,
        maj_img,
        min_img,
        maj_sub,
        min_sub,
        win32_ver,
        size_of_image,
        size_of_headers,
        checksum,
        subsystem,
        dll_chars,
        stack_reserve,
        stack_commit,
        heap_reserve,
        heap_commit,
        loader_flags,
        num_rva_sizes,
    ) = struct.unpack_from("<QIIHHHHHHIIIIHHQQQQII", data, opt_off + 24)

    assert num_rva_sizes == 16, f"expected 16 data directories, got {num_rva_sizes}"
    dd_off = opt_off + 112
    data_dirs = []
    for i in range(num_rva_sizes):
        rva, sz = struct.unpack_from("<II", data, dd_off + i * 8)
        data_dirs.append({"rva": rva, "size": sz})

    sect_off = opt_off + opt_hdr_size
    assert sect_off + num_sections * 40 <= len(data), "section table truncated"
    sections = []
    for i in range(num_sections):
        so = sect_off + i * 40
        raw_name = data[so : so + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        (
            vsize,
            vaddr,
            raw_size,
            raw_ptr,
            reloc_ptr,
            line_ptr,
            num_relocs,
            num_lines,
            s_chars,
        ) = struct.unpack_from("<IIIIIIHHI", data, so + 8)
        sections.append({
            "name": name,
            "virtual_size": vsize,
            "virtual_address": vaddr,
            "raw_size": raw_size,
            "raw_ptr": raw_ptr,
            "characteristics": s_chars,
        })

    # Parse Import Directory Table (DataDirectory[1])
    imports = {}
    iat_rvas = {}
    idt_dir = data_dirs[1]
    if idt_dir["rva"] != 0 and idt_dir["size"] > 0:
        idt_off = rva_to_offset(sections, idt_dir["rva"])
        assert idt_off is not None, f"IDT RVA {idt_dir['rva']:#x} unmapped"
        idx = 0
        while True:
            entry_off = idt_off + idx * 20
            assert entry_off + 20 <= len(data), "IDT entry out of bounds"
            orig_ft, ts, fwd, name_rva, first_thunk = struct.unpack_from("<IIIII", data, entry_off)
            if orig_ft == 0 and name_rva == 0 and first_thunk == 0:
                break
            dll_name = read_cstr(data, rva_to_offset(sections, name_rva))
            assert dll_name not in imports, f"duplicate import descriptor for {dll_name}"
            ilt_rva = orig_ft if orig_ft != 0 else first_thunk
            ilt_off = rva_to_offset(sections, ilt_rva)
            iat_off = rva_to_offset(sections, first_thunk)
            assert ilt_off is not None and iat_off is not None, f"unmapped ILT/IAT for {dll_name}"
            funcs = []
            slot = 0
            while True:
                ilt_val = struct.unpack_from("<Q", data, ilt_off + slot * 8)[0]
                iat_val = struct.unpack_from("<Q", data, iat_off + slot * 8)[0]
                assert ilt_val == iat_val, (
                    f"{dll_name} slot {slot}: ILT ({ilt_val:#x}) != IAT ({iat_val:#x})"
                )
                if ilt_val == 0:
                    break
                assert (ilt_val & (1 << 63)) == 0, f"{dll_name} slot {slot}: ordinal imports disallowed"
                hn_rva = ilt_val & 0x7FFFFFFF
                assert (hn_rva & 1) == 0, f"{dll_name} Hint/Name RVA {hn_rva:#x} not 2B aligned"
                hn_off = rva_to_offset(sections, hn_rva)
                assert hn_off is not None, f"unmapped Hint/Name RVA {hn_rva:#x}"
                fname = read_cstr(data, hn_off + 2)
                funcs.append(fname)
                iat_rvas[first_thunk + slot * 8] = (dll_name, fname)
                slot += 1
            imports[dll_name] = funcs
            idx += 1

    # Parse Base Relocation Table (DataDirectory[5])
    relocs = []
    reloc_dir = data_dirs[5]
    if reloc_dir["rva"] != 0 and reloc_dir["size"] > 0:
        r_base = rva_to_offset(sections, reloc_dir["rva"])
        assert r_base is not None, f".reloc RVA {reloc_dir['rva']:#x} unmapped"
        pos = 0
        while pos < reloc_dir["size"]:
            assert pos + 8 <= reloc_dir["size"], "truncated .reloc block header"
            page_rva, blk_sz = struct.unpack_from("<II", data, r_base + pos)
            assert blk_sz >= 8 and (blk_sz % 4) == 0, f"invalid .reloc SizeOfBlock={blk_sz}"
            assert pos + blk_sz <= reloc_dir["size"], "reloc block overflows directory size"
            n_entries = (blk_sz - 8) // 2
            for ei in range(n_entries):
                raw_e = struct.unpack_from("<H", data, r_base + pos + 8 + ei * 2)[0]
                rtype = (raw_e >> 12) & 0xF
                roff = raw_e & 0xFFF
                if rtype == IMAGE_REL_BASED_ABSOLUTE:
                    assert roff == 0, f"non-zero ABSOLUTE padding entry {raw_e:#x}"
                else:
                    relocs.append((page_rva, rtype, page_rva + roff))
            pos += blk_sz

    return {
        "size": len(data),
        "e_lfanew": e_lfanew,
        "machine": machine,
        "num_sections": num_sections,
        "timestamp": timestamp,
        "characteristics": characteristics,
        "magic": magic,
        "entry_rva": entry_rva,
        "base_of_code": base_of_code,
        "image_base": image_base,
        "section_alignment": sect_align,
        "file_alignment": file_align,
        "size_of_image": size_of_image,
        "size_of_headers": size_of_headers,
        "subsystem": subsystem,
        "dll_characteristics": dll_chars,
        "stack_reserve": stack_reserve,
        "stack_commit": stack_commit,
        "data_dirs": data_dirs,
        "sections": sections,
        "imports": imports,
        "iat_rvas": iat_rvas,
        "relocs": relocs,
    }


def decode_adrp_page_delta(word):
    """Decode signed 21-bit page delta from an AArch64 ADRP instruction word."""
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm21 = (immhi << 2) | immlo
    if imm21 & (1 << 20):
        imm21 -= (1 << 21)
    return imm21


def scan_and_disasm_arm64_text(pe, data):
    """Scan raw AArch64 .text words AND disassemble via libLLVM-18.so.

    Always verifies (even without libLLVM):
      - .text VirtualSize is a multiple of 4 bytes
      - 0 raw `svc` instructions ((word & 0xFFE0001F) == 0xD4000001)
      - Every `adrp x16; ldr x16, [x16, #off]; blr x16` IAT call targets a valid IAT slot
    When libLLVM-18.so is available, additionally verifies:
      - 0 invalid AArch64 instructions across the entire .text VirtualSize
      - 0 `svc` instructions in disassembly
      - 0 references to Windows reserved TEB register `x18` / `w18`
    """
    text_sec = next((s for s in pe["sections"] if s["name"] == ".text"), None)
    assert text_sec is not None, "missing .text section"
    raw_ptr = text_sec["raw_ptr"]
    vsize = text_sec["virtual_size"]
    assert (vsize % 4) == 0, f".text VirtualSize {vsize} is not 4-byte aligned for ARM64"
    text_rva = text_sec["virtual_address"]
    vaddr = pe["image_base"] + text_rva
    code_bytes = data[raw_ptr : raw_ptr + vsize]
    assert len(code_bytes) == vsize, "truncated .text raw data"

    n_words = vsize // 4
    words = [struct.unpack_from("<I", code_bytes, i * 4)[0] for i in range(n_words)]

    raw_svcs = 0
    iat_calls = 0
    bad_samples = []
    for idx, w in enumerate(words):
        # SVC #imm16: 1101 0100 000 <imm16> 00001
        if (w & 0xFFE0001F) == 0xD4000001:
            raw_svcs += 1
            if len(bad_samples) < 5:
                bad_samples.append(f"raw_svc@off={idx*4:#x} word={w:#010x}")
        # Verify every ADRP x16 + LDR x16, [x16, #uoff] + BLR x16 targets a real IAT slot!
        if (
            idx + 2 < n_words
            and (w & 0x9F00001F) == 0x90000010
            and (words[idx + 1] & 0xFFC003FF) == 0xF9400210
            and words[idx + 2] == 0xD63F0200
        ):
            pc_page = (text_rva + idx * 4) & ~0xFFF
            pdelta = decode_adrp_page_delta(w)
            uoff = ((words[idx + 1] >> 10) & 0xFFF) * 8
            target_rva = pc_page + (pdelta << 12) + uoff
            assert target_rva in pe["iat_rvas"], (
                f"ARM64 IAT call at .text+{idx*4:#x} targets {target_rva:#x}, not a valid IAT slot"
            )
            iat_calls += 1

    lib, lib_path = load_libllvm_aarch64_disasm()
    if lib is None:
        return {
            "skipped": True,
            "insns": n_words,
            "invalid": 0,
            "syscalls": raw_svcs,
            "x18_refs": 0,
            "iat_calls": iat_calls,
            "bad_samples": bad_samples,
        }

    dc = None
    if hasattr(lib, "LLVMCreateDisasmCPUFeatures"):
        lib.LLVMCreateDisasmCPUFeatures.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
            ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
        ]
        lib.LLVMCreateDisasmCPUFeatures.restype = ctypes.c_void_p
        dc = lib.LLVMCreateDisasmCPUFeatures(
            b"aarch64-pc-windows-msvc", b"generic", b"+crc,+sha2", None, 0, None, None
        )
    if not dc:
        dc = lib.LLVMCreateDisasm(b"aarch64-pc-windows-msvc", None, 0, None, None)
    if not dc:
        dc = lib.LLVMCreateDisasm(b"aarch64-unknown-linux-gnu", None, 0, None, None)
    assert dc, "LLVMCreateDisasm failed for aarch64"

    buf = (ctypes.c_ubyte * len(code_bytes)).from_buffer_copy(code_bytes)
    out = ctypes.create_string_buffer(256)
    base_ptr = ctypes.addressof(buf)
    insns = 0
    invalid = 0
    syscalls = raw_svcs
    x18_refs = 0
    try:
        for off in range(0, len(code_bytes), 4):
            sz = lib.LLVMDisasmInstruction(
                dc,
                ctypes.c_void_p(base_ptr + off),
                len(code_bytes) - off,
                vaddr + off,
                out,
                256,
            )
            if sz != 4:
                invalid += 1
                if len(bad_samples) < 5:
                    w = struct.unpack_from("<I", code_bytes, off)[0]
                    bad_samples.append(f"invalid@off={off:#x} word={w:#010x}")
                continue
            txt = out.value.decode("utf-8", errors="replace").strip()
            insns += 1
            if txt.startswith("svc") or "\tsvc" in txt:
                syscalls += 1
                if len(bad_samples) < 5:
                    bad_samples.append(f"svc@off={off:#x} ({txt})")
            if _X18_RE.search(txt):
                x18_refs += 1
                if len(bad_samples) < 5:
                    bad_samples.append(f"x18@off={off:#x} ({txt})")
    finally:
        lib.LLVMDisasmDispose(dc)

    return {
        "skipped": False,
        "lib": lib_path,
        "insns": insns,
        "invalid": invalid,
        "syscalls": syscalls,
        "x18_refs": x18_refs,
        "iat_calls": iat_calls,
        "bad_samples": bad_samples,
    }


def verify_pe64_arm64_binary(
    path_or_bytes,
    expected_imports=None,
    max_bytes=None,
    require_bss=None,
    require_relocs=None,
    check_disasm=True,
    is_dll=False,
):
    """Full structural, W^X, ASLR/DEP, zero-CRT, relocation, export, ARM64 disasm & x18 safety audit."""
    if isinstance(path_or_bytes, (bytes, bytearray)):
        data = bytes(path_or_bytes)
        label = "<memory-pe64-arm64>"
    else:
        with open(path_or_bytes, "rb") as f:
            data = f.read()
        label = path_or_bytes

    pe = parse_pe64(data)

    # 1. Machine = 0xAA64 (ARM64), deterministic timestamp, PE32+ optional header, ASLR + DEP
    assert pe["machine"] == IMAGE_FILE_MACHINE_ARM64, (
        f"{label}: expected Machine=0xAA64 (ARM64), got {pe['machine']:#x}"
    )
    assert pe["timestamp"] == 0, f"{label}: non-deterministic TimeDateStamp={pe['timestamp']}"
    exp_base = 0x180000000 if is_dll else EXPECTED_IMAGE_BASE
    assert pe["image_base"] == exp_base, (
        f"{label}: expected ImageBase={exp_base:#x}, got {pe['image_base']:#x}"
    )
    exp_chars = 0x2022 if is_dll else 0x0022
    assert pe["characteristics"] == exp_chars, (
        f"{label}: expected Characteristics={exp_chars:#x}, got {pe['characteristics']:#x}"
    )
    assert pe["subsystem"] == IMAGE_SUBSYSTEM_WINDOWS_CUI, (
        f"{label}: expected Subsystem=3 (CUI), got {pe['subsystem']}"
    )
    assert pe["dll_characteristics"] == EXPECTED_DLL_CHAR, (
        f"{label}: expected DllCharacteristics=0x8160, got {pe['dll_characteristics']:#x}"
    )
    pe["exports"] = []
    if is_dll:
        exp_dd = pe["data_dirs"][0]
        assert exp_dd["rva"] != 0 and exp_dd["size"] >= 40, (
            f"{label}: ARM64 DLL missing Export Directory (DataDirectory[0]={exp_dd})"
        )
        eo = rva_to_offset(pe["sections"], exp_dd["rva"])
        assert eo is not None and eo + 40 <= len(data)
        _, _, _, _, dll_nm_rva, ord_base, n_funcs, n_names, eat_rva, npt_rva, ord_rva = struct.unpack_from(
            "<IIHHIIIIIII", data, eo
        )
        assert ord_base == 1 and n_funcs == n_names and n_names > 0, (
            f"{label}: bad ARM64 Export Directory counts base={ord_base} funcs={n_funcs} names={n_names}"
        )
        _ = read_cstr(data, rva_to_offset(pe["sections"], dll_nm_rva))
        npt_off = rva_to_offset(pe["sections"], npt_rva)
        eat_off = rva_to_offset(pe["sections"], eat_rva)
        ord_off = rva_to_offset(pe["sections"], ord_rva)
        names = []
        for ei in range(n_names):
            nm_rva = struct.unpack_from("<I", data, npt_off + ei * 4)[0]
            fn_rva = struct.unpack_from("<I", data, eat_off + ei * 4)[0]
            ord_v = struct.unpack_from("<H", data, ord_off + ei * 2)[0]
            assert ord_v == ei, f"{label}: export ordinal[{ei}]={ord_v} != {ei}"
            assert fn_rva >= 0x1000 and (fn_rva % 4) == 0, f"{label}: bad ARM64 export RVA {fn_rva:#x}"
            names.append(read_cstr(data, rva_to_offset(pe["sections"], nm_rva)))
        for ei in range(1, len(names)):
            assert names[ei - 1] < names[ei], f"{label}: ARM64 Export Directory not ASCII-sorted: {names}"
        pe["exports"] = names
    assert pe["section_alignment"] == 0x1000, f"{label}: SectionAlignment != 4096"
    assert pe["file_alignment"] == 0x200, f"{label}: FileAlignment != 512"
    assert (pe["size_of_image"] % 0x1000) == 0, f"{label}: SizeOfImage not 4KB aligned"

    if max_bytes is not None:
        assert pe["size"] <= max_bytes, (
            f"{label}: size {pe['size']} B exceeds binary floor {max_bytes} B"
        )

    # 2. Strict W^X across every section
    sec_by_name = {s["name"]: s for s in pe["sections"]}
    assert ".text" in sec_by_name and ".rdata" in sec_by_name, f"{label}: missing .text or .rdata"
    for s in pe["sections"]:
        ch = s["characteristics"]
        is_w = (ch & IMAGE_SCN_MEM_WRITE) != 0
        is_x = (ch & IMAGE_SCN_MEM_EXECUTE) != 0
        assert not (is_w and is_x), (
            f"{label}: W^X violation in section {s['name']} (characteristics={ch:#x})"
        )
        assert (s["virtual_address"] % 0x1000) == 0, f"{label}: {s['name']} VA not 4KB aligned"
        assert (s["raw_size"] % 0x200) == 0, f"{label}: {s['name']} RawSize not 512B aligned"
        if s["name"] == ".bss":
            assert s["raw_size"] == 0 and s["raw_ptr"] == 0, f"{label}: .bss must be 0 B on disk"

    if require_bss is True:
        assert ".bss" in sec_by_name, f"{label}: expected .bss section"
    elif require_bss is False:
        assert ".bss" not in sec_by_name, f"{label}: unexpected .bss section"

    # Entry point must reside inside .text and be 4-byte aligned
    tsec = sec_by_name[".text"]
    assert tsec["virtual_address"] <= pe["entry_rva"] < tsec["virtual_address"] + tsec["virtual_size"], (
        f"{label}: EntryPoint {pe['entry_rva']:#x} outside .text"
    )
    assert (pe["entry_rva"] % 4) == 0, f"{label}: ARM64 EntryPoint {pe['entry_rva']:#x} not 4B aligned"

    # 3. Zero-CRT / OS-only DLL imports
    assert len(pe["imports"]) >= 1, f"{label}: empty import table"
    for dll in pe["imports"]:
        low = dll.lower()
        assert low not in FORBIDDEN_CRT_DLLS, f"{label}: forbidden CRT DLL imported: {dll}"
        assert low in ALLOWED_WIN32_DLLS, f"{label}: unexpected DLL imported: {dll}"

    if expected_imports is not None:
        got_norm = {k.lower(): sorted(v) for k, v in pe["imports"].items()}
        exp_norm = {k.lower(): sorted(v) for k, v in expected_imports.items()}
        assert got_norm == exp_norm, f"{label}: imports mismatch: got {got_norm}, expected {exp_norm}"

    # 4. Base Relocations (.reloc): ONLY IMAGE_REL_BASED_DIR64 inside .rdata (0 .text relocs!)
    rsec = sec_by_name[".rdata"]
    r_lo = rsec["virtual_address"]
    r_hi = r_lo + rsec["virtual_size"]
    if require_relocs is True:
        assert len(pe["relocs"]) > 0, f"{label}: expected DIR64 relocations for string descriptors"
    for _, rtype, target_rva in pe["relocs"]:
        assert rtype == IMAGE_REL_BASED_DIR64, f"{label}: unexpected reloc type {rtype}"
        assert r_lo <= target_rva < r_hi, (
            f"{label}: relocation at {target_rva:#x} outside .rdata [{r_lo:#x}..{r_hi:#x}) — .text must have 0 relocs!"
        )
        assert (target_rva % 8) == 0, f"{label}: DIR64 reloc target {target_rva:#x} not 8B aligned"
        foff = rva_to_offset(pe["sections"], target_rva)
        assert foff is not None and foff + 16 <= len(data)
        ptr_va, slen = struct.unpack_from("<QQ", data, foff)
        cstr_rva = ptr_va - pe["image_base"]
        assert r_lo <= cstr_rva < r_hi, f"{label}: descriptor ptr {ptr_va:#x} outside .rdata"
        cstr_off = rva_to_offset(pe["sections"], cstr_rva)
        assert cstr_off is not None and cstr_off + slen < len(data)
        assert data[cstr_off + slen] == 0, f"{label}: string at {cstr_rva:#x} not NUL-terminated"

    # 5. AArch64 opcode scan & libLLVM-18.so disassembly
    if check_disasm:
        dis = scan_and_disasm_arm64_text(pe, data)
        assert dis["invalid"] == 0, f"{label}: {dis['invalid']} invalid ARM64 insns: {dis['bad_samples']}"
        assert dis["syscalls"] == 0, f"{label}: {dis['syscalls']} raw svc insns: {dis['bad_samples']}"
        assert dis["x18_refs"] == 0, f"{label}: {dis['x18_refs']} x18 TEB clobbers: {dis['bad_samples']}"
        assert dis["iat_calls"] > 0, f"{label}: expected >= 1 ARM64 ADRP+LDR+BLR IAT calls"
        pe["disasm"] = dis
    else:
        pe["disasm"] = {"skipped": True}

    return pe


def build_synthetic_bad_pe(bad_mode):
    """Build a tiny synthetic PE32+ ARM64 blob with a deliberate defect for unit-testing the verifier."""
    buf = bytearray(0x600)
    struct.pack_into("<H", buf, 0, IMAGE_DOS_SIGNATURE)
    struct.pack_into("<I", buf, 0x3C, 0x40)
    struct.pack_into("<I", buf, 0x40, IMAGE_NT_SIGNATURE)
    mach = IMAGE_FILE_MACHINE_ARM64 if bad_mode != "wrong_machine" else 0x8664
    struct.pack_into("<HHIIIHH", buf, 0x44, mach, 2, 0, 0, 0, 0xF0, 0x0022)
    struct.pack_into("<H", buf, 0x58, IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    struct.pack_into("<BBIIIII", buf, 0x5A, 0, 5, 0x200, 0x200, 0, 0x1000, 0x1000)
    struct.pack_into(
        "<QIIHHHHHHIIIIHHQQQQII",
        buf,
        0x70,
        EXPECTED_IMAGE_BASE,
        0x1000,
        0x200,
        10,
        0,
        0,
        5,
        10,
        0,
        0,
        0x3000,
        0x200,
        0,
        IMAGE_SUBSYSTEM_WINDOWS_CUI,
        EXPECTED_DLL_CHAR,
        0x800000,
        0x10000,
        0x100000,
        0x1000,
        0,
        16,
    )
    # DataDirectory[1] (IDT) at rdata+0x10, size 40; [12] (IAT) at rdata+0, size 16
    dd_off = 0x58 + 112
    struct.pack_into("<II", buf, dd_off + 1 * 8, 0x2010, 40)
    struct.pack_into("<II", buf, dd_off + 12 * 8, 0x2000, 16)
    # Sections at 0x148
    sec_off = 0x58 + 0xF0
    text_ch = 0xE0000020 if bad_mode == "rwe" else 0x60000020
    buf[sec_off : sec_off + 5] = b".text"
    struct.pack_into("<IIIIIIHHI", buf, sec_off + 8, 16, 0x1000, 0x200, 0x200, 0, 0, 0, 0, text_ch)
    buf[sec_off + 40 : sec_off + 46] = b".rdata"
    struct.pack_into("<IIIIIIHHI", buf, sec_off + 48, 0x100, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
    # .text: adrp x16, #0x1000 (0xB0000010); ldr x16, [x16, #0] (0xF9400210); blr x16 (0xD63F0200); nop/svc
    w3 = 0xD4000001 if bad_mode == "svc" else 0xD503201F
    struct.pack_into("<IIII", buf, 0x200, 0xB0000010, 0xF9400210, 0xD63F0200, w3)
    # .rdata: IAT[0]=0x2050, IDT[0], ILT[0]=0x2050, dll_name at 0x2040, Hint/Name at 0x2050
    struct.pack_into("<QQ", buf, 0x400, 0x2050, 0)
    struct.pack_into("<IIIII", buf, 0x410, 0x2038, 0, 0, 0x2060, 0x2000)
    struct.pack_into("<QQ", buf, 0x438, 0x2050, 0)
    struct.pack_into("<H", buf, 0x450, 0)
    buf[0x452 : 0x45E] = b"ExitProcess\x00"
    dll = b"msvcrt.dll\x00" if bad_mode == "crt" else b"kernel32.dll\x00"
    buf[0x460 : 0x460 + len(dll)] = dll
    return bytes(buf)


def run_unit_tests(runner):
    def t_reject_rwe():
        bad = build_synthetic_bad_pe("rwe")
        try:
            verify_pe64_arm64_binary(bad, check_disasm=False)
        except AssertionError as e:
            assert "W^X" in str(e)
            return "correctly rejected RWE section"
        raise AssertionError("verifier failed to reject RWE section")

    def t_reject_crt():
        bad = build_synthetic_bad_pe("crt")
        try:
            verify_pe64_arm64_binary(bad, check_disasm=False)
        except AssertionError as e:
            assert "CRT" in str(e)
            return "correctly rejected msvcrt.dll"
        raise AssertionError("verifier failed to reject forbidden CRT DLL")

    def t_reject_wrong_machine():
        bad = build_synthetic_bad_pe("wrong_machine")
        try:
            verify_pe64_arm64_binary(bad, check_disasm=False)
        except AssertionError as e:
            assert "0xAA64" in str(e)
            return "correctly rejected non-ARM64 machine 0x8664"
        raise AssertionError("verifier failed to reject non-ARM64 Machine")

    def t_reject_raw_svc():
        bad = build_synthetic_bad_pe("svc")
        try:
            verify_pe64_arm64_binary(bad, check_disasm=True)
        except AssertionError as e:
            assert "svc" in str(e).lower()
            return "correctly rejected raw ARM64 svc #0"
        raise AssertionError("verifier failed to reject raw ARM64 svc #0")

    def t_accept_valid_synthetic():
        good = build_synthetic_bad_pe("ok")
        pe = verify_pe64_arm64_binary(
            good,
            expected_imports={"kernel32.dll": ["ExitProcess"]},
            check_disasm=True,
        )
        return f"valid synthetic PE32+ 0xAA64 ({pe['disasm']['insns']} insns, {pe['disasm']['iat_calls']} IAT call)"

    runner.run_test("Unit: verifier rejects W^X RWE section", "unit", t_reject_rwe)
    runner.run_test("Unit: verifier rejects forbidden CRT DLL (msvcrt.dll)", "unit", t_reject_crt)
    runner.run_test("Unit: verifier rejects wrong COFF Machine (0x8664 != 0xAA64)", "unit", t_reject_wrong_machine)
    runner.run_test("Unit: verifier rejects raw ARM64 svc #0 syscall", "unit", t_reject_raw_svc)
    runner.run_test("Unit: verifier accepts valid synthetic ARM64 PE32+", "unit", t_accept_valid_synthetic)


def run_compiler_tests(runner):
    with tempfile.TemporaryDirectory(prefix="spar_win_arm64_") as td:

        def t_minimal_hello():
            src = write_src(td, "hello.spar", MINIMAL_HELLO_SRC)
            out1 = os.path.join(td, "hello1.exe")
            out2 = os.path.join(td, "hello2.exe")
            r1 = run_cmd([SPAR_BIN, "build", src, "--target=windows-arm64", "-o", out1])
            assert r1.returncode == 0, f"build 1 failed: {r1.stdout}{r1.stderr}"
            r2 = run_cmd([SPAR_BIN, "build", src, "--target=windows-arm64", "-o", out2])
            assert r2.returncode == 0, f"build 2 failed: {r2.stdout}{r2.stderr}"
            with open(out1, "rb") as f:
                b1 = f.read()
            with open(out2, "rb") as f:
                b2 = f.read()
            h1 = hashlib.sha256(b1).hexdigest()
            h2 = hashlib.sha256(b2).hexdigest()
            assert h1 == h2, f"non-deterministic PE32+ build: {h1} != {h2}"
            pe = verify_pe64_arm64_binary(
                out1,
                expected_imports={"kernel32.dll": ["ExitProcess", "GetStdHandle", "WriteFile"]},
                max_bytes=4096,
                require_bss=False,
                require_relocs=True,
                check_disasm=True,
            )
            return (
                f"{pe['size']} B (<=4096 B), sha256={h1[:12]}, "
                f"{pe['disasm']['insns']} ARM64 insns, {pe['disasm']['iat_calls']} IAT calls, 0 svc, 0 x18"
            )

        def t_rand_bcrypt_treeshake():
            src = write_src(
                td,
                "rand_a64.spar",
                'allow stdout\nallow alloc\nallow rand\n'
                'run {\n'
                '    b = bytes_new(32)\n'
                '    n = rand_bytes(b, 32)\n'
                '    print(n)\n'
                '}\n',
            )
            out = os.path.join(td, "rand_a64.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-arm64", "-o", out])
            assert r.returncode == 0, f"rand build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_arm64_binary(out, require_relocs=False, check_disasm=True)
            assert "bcrypt.dll" not in pe["imports"], f"F2-01: bcrypt.dll must NOT be statically imported: {pe['imports']}"
            k32_r = set(pe["imports"].get("kernel32.dll", []))
            assert "LoadLibraryExW" in k32_r and "GetProcAddress" in k32_r, f"missing System32 loader: {sorted(k32_r)}"
            assert set(pe["imports"].keys()) == {"kernel32.dll"}, f"expected KnownDLLs-only kernel32.dll: {pe['imports']}"
            assert "ws2_32.dll" not in pe["imports"], "unexpected ws2_32.dll"
            assert "advapi32.dll" not in pe["imports"], "unexpected advapi32.dll"
            return f"{pe['size']} B, dynamic System32 bcrypt.dll:[BCryptGenRandom] (KnownDLLs-only), {pe['disasm']['insns']} ARM64 insns"

        def t_net_ws2_32_treeshake():
            src = write_src(
                td,
                "net_a64.spar",
                'allow stdout\nallow alloc\nallow net.listen\nallow net.connect\n'
                'run {\n'
                '    s = tcp_listen(0)\n'
                '    if s >= 0 { _c = tcp_close(s) }\n'
                '    print(s)\n'
                '}\n',
            )
            out = os.path.join(td, "net_a64.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-arm64", "-o", out])
            assert r.returncode == 0, f"net build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_arm64_binary(out, require_bss=True, check_disasm=True)
            ws = set(pe["imports"].get("ws2_32.dll", []))
            for req in ("WSAStartup", "socket", "bind", "listen", "setsockopt", "closesocket", "WSAGetLastError"):
                assert req in ws, f"missing ws2_32.{req}: {sorted(ws)}"
            return f"{pe['size']} B, ws2_32.dll ({len(ws)} syms), {pe['disasm']['insns']} ARM64 insns"

        def t_full_runtime_matrix():
            src = write_src(
                td,
                "matrix_a64.spar",
                'allow stdout\nallow stdin\nallow alloc\nallow fs.read\nallow fs.write\n'
                'allow clock\nallow env\nallow rand\n'
                'record Pair { a: int, b: int }\n'
                'fn mk(x: int) Pair { return Pair(a: x, b: x + 1) }\n'
                'run {\n'
                '    t0 = clock_ns()\n'
                '    u0 = clock_unix_sec()\n'
                '    p = mk(41)\n'
                '    v = env_get("PATH") or ""\n'
                '    b = bytes_new(16)\n'
                '    _rn = rand_bytes(b, 8)\n'
                '    s = secret_from_bytes(b)\n'
                '    secret_zero(s)\n'
                '    arena 4096 {\n'
                '        xs = ints_new(8)\n'
                '        ints_set(xs, 0, p.a + p.b)\n'
                '        print(xs[0], len(v), t0, u0, 3.14)\n'
                '    }\n'
                '    print(sys_cores(), sys_ram_mb(), sys_getpid(), arg_count())\n'
                '}\n',
            )
            out = os.path.join(td, "matrix_a64.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-arm64", "-o", out])
            assert r.returncode == 0, f"matrix build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_arm64_binary(out, require_bss=True, require_relocs=True, check_disasm=True)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            for req in (
                "ExitProcess", "GetStdHandle", "WriteFile", "VirtualAlloc",
                "QueryPerformanceCounter", "QueryPerformanceFrequency",
                "GetSystemTimeAsFileTime", "GetEnvironmentVariableA",
                "GetCurrentProcessId", "GetSystemInfo", "GlobalMemoryStatusEx",
                "VirtualLock", "VirtualUnlock", "GetCommandLineW", "WideCharToMultiByte",
            ):
                assert req in k32, f"matrix missing kernel32.{req}: {sorted(k32)}"
            return f"{pe['size']} B, {len(k32)} kernel32 syms, {pe['disasm']['insns']} ARM64 insns, 0 svc, 0 x18"

        def t_sandbox_and_e0410():
            # 1. Valid --sandbox with scoped Windows drive path
            sb_src = write_src(
                td,
                "sb_a64.spar",
                'allow stdout\nallow alloc\nallow fs.read("C:\\\\Windows\\\\Temp")\n'
                'run {\n'
                '    d = fs_read("C:\\\\Windows\\\\Temp\\\\missing.txt")\n'
                '    print(len(d))\n'
                '}\n',
            )
            sb_out = os.path.join(td, "sb_a64.exe")
            r = run_cmd([SPAR_BIN, "build", sb_src, "--target=windows-arm64", "--sandbox", "-o", sb_out])
            assert r.returncode == 0, f"sandbox build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_arm64_binary(sb_out, require_relocs=True, check_disasm=True)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            adv = set(pe["imports"].get("advapi32.dll", []))
            for req in (
                "CreateJobObjectA", "SetInformationJobObject", "AssignProcessToJobObject",
                "SetProcessMitigationPolicy", "GetFinalPathNameByHandleA",
            ):
                assert req in k32, f"sandbox missing kernel32.{req}: {sorted(k32)}"
            for req in (
                "OpenProcessToken", "GetTokenInformation", "AdjustTokenPrivileges", "SetTokenInformation",
            ):
                assert req in adv, f"sandbox missing advapi32.{req}: {sorted(adv)}"

            # 2. Fail-closed E0410 rejection on invalid scoped Windows paths
            bad_paths = [
                "/etc/passwd",
                "../escape",
                "C:\\\\foo\\\\..\\\\bar",
                "C:\\\\temp\\\\file.txt:ads",
                "C:\\\\temp\\\\wild*",
            ]
            for idx, bp in enumerate(bad_paths):
                bsrc = write_src(
                    td,
                    f"bad_path_{idx}.spar",
                    f'allow stdout\nallow fs.read("{bp}")\nrun {{ print("x") }}\n',
                )
                bout = os.path.join(td, f"bad_path_{idx}.exe")
                rb = run_cmd([SPAR_BIN, "build", bsrc, "--target=windows-arm64", "--sandbox", "-o", bout])
                assert rb.returncode != 0, f"E0410 failed to reject invalid path {bp!r}"
                assert "E0410" in (rb.stdout + rb.stderr), (
                    f"expected E0410 diagnostic for {bp!r}, got: {rb.stdout}{rb.stderr}"
                )
            return (
                f"3-layer --sandbox ({pe['size']} B, {pe['disasm']['insns']} insns, "
                f"JobObj+Mitigations+LowIL+FinalPath) + {len(bad_paths)}/5 E0410 rejections"
            )

        def t_proc_exec_allowlist():
            psrc = write_src(
                td,
                "proc_a64.spar",
                'allow stdout\nallow alloc\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'run {\n'
                '    lim = [0, 0]\n'
                '    rc = [0]\n'
                '    out = proc_exec("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "echo", "hi"], lim, rc)\n'
                '    print(rc[0], len(out))\n'
                '}\n',
            )
            pout = os.path.join(td, "proc_a64.exe")
            r = run_cmd([SPAR_BIN, "build", psrc, "--target=windows-arm64", "--sandbox", "-o", pout])
            assert r.returncode == 0, f"proc build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_arm64_binary(pout, require_relocs=True, check_disasm=True)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            for req in ("CreateProcessA", "CreatePipe", "SetHandleInformation", "WaitForSingleObject", "GetExitCodeProcess"):
                assert req in k32, f"proc missing kernel32.{req}: {sorted(k32)}"
            return f"{pe['size']} B, CreateProcessA + scoped allowlist, {pe['disasm']['insns']} ARM64 insns"

        def t_parallel_async_ca_dns():
            # 1. Parallel CreateThread + par_map
            psrc = write_src(
                td,
                "par_a64.spar",
                'allow stdout\nallow alloc\n'
                'pure fn sq1(x: int) int { return (x * x) + 1 }\n'
                'run {\n'
                '    xs = ints_new(64)\n'
                '    for i in 0..64 { ints_set(xs, i, i) }\n'
                '    ys = par_map(xs, sq1)\n'
                '    parallel {\n'
                '        a = sq1(7)\n'
                '        b = sq1(9)\n'
                '    }\n'
                '    print(ys[10], a + b)\n'
                '}\n',
            )
            pout = os.path.join(td, "par_a64.exe")
            rp = run_cmd([SPAR_BIN, "build", psrc, "--target=windows-arm64", "-o", pout])
            assert rp.returncode == 0, f"par build failed: {rp.stdout}{rp.stderr}"
            pe_p = verify_pe64_arm64_binary(pout, check_disasm=True)
            k32_p = set(pe_p["imports"].get("kernel32.dll", []))
            for req in ("CreateThread", "WaitForSingleObject", "CloseHandle"):
                assert req in k32_p, f"par missing kernel32.{req}: {sorted(k32_p)}"

            # 2. Native kernel32 async reactor + --sandbox
            asrc = write_src(
                td,
                "async_a64.spar",
                'allow stdout\nallow alloc\nallow clock\n'
                'use std/async allow alloc, clock\n'
                'run {\n'
                '    p1 = ints_new(2)\n'
                '    _r1 = pipe_open(p1)\n'
                '    _w = fd_write_byte(p1[1], 42)\n'
                '    dr = fd_drain(p1[0])\n'
                '    _c1 = fd_close(p1[0])\n'
                '    _c2 = fd_close(p1[1])\n'
                '    print(dr)\n'
                '}\n',
            )
            aout = os.path.join(td, "async_a64.exe")
            ra = run_cmd([SPAR_BIN, "build", asrc, "--target=windows-arm64", "--sandbox", "-o", aout])
            assert ra.returncode == 0, f"async build failed: {ra.stdout}{ra.stderr}"
            pe_a = verify_pe64_arm64_binary(aout, check_disasm=True)
            k32_a = set(pe_a["imports"].get("kernel32.dll", []))
            for req in ("CreatePipe", "CreateWaitableTimerA", "SetWaitableTimer", "WaitForMultipleObjects", "PeekNamedPipe"):
                assert req in k32_a, f"async missing kernel32.{req}: {sorted(k32_a)}"
            assert "ws2_32.dll" not in pe_a["imports"], "std/async must stay kernel32-only"

            # 3. Tree-shaken crypt32.dll CA + iphlpapi.dll DNS + GetSystemDirectoryA hosts
            nsrc = write_src(
                td,
                "sys_net_a64.spar",
                'allow stdout\nallow alloc\nallow fs.read\n'
                'run {\n'
                '    ca = sys_ca_certs_pem()\n'
                '    dn = sys_dns_servers()\n'
                '    hp = sys_hosts_path()\n'
                '    print(len(ca), len(dn), len(hp))\n'
                '}\n',
            )
            nout = os.path.join(td, "sys_net_a64.exe")
            rn = run_cmd([SPAR_BIN, "build", nsrc, "--target=windows-arm64", "-o", nout])
            assert rn.returncode == 0, f"sys_net build failed: {rn.stdout}{rn.stderr}"
            pe_n = verify_pe64_arm64_binary(nout, check_disasm=True)
            assert "crypt32.dll" not in pe_n["imports"], f"F2-01: crypt32.dll must NOT be statically imported: {pe_n['imports']}"
            assert "iphlpapi.dll" not in pe_n["imports"], f"F2-01: iphlpapi.dll must NOT be statically imported: {pe_n['imports']}"
            k32_n = set(pe_n["imports"].get("kernel32.dll", []))
            assert "LoadLibraryExW" in k32_n and "GetProcAddress" in k32_n, f"missing System32 loader: {sorted(k32_n)}"
            assert "GetSystemDirectoryA" in k32_n, f"missing kernel32.GetSystemDirectoryA: {sorted(k32_n)}"
            # ISSUE-039 + F2-01: verify --sandbox variant also resolves crypt32/iphlpapi dynamically from System32 (KnownDLLs-only)
            nout_sb = os.path.join(td, "sys_net_a64_sb.exe")
            rns = run_cmd([SPAR_BIN, "build", nsrc, "--target=windows-arm64", "--sandbox", "-o", nout_sb])
            assert rns.returncode == 0, f"sys_net --sandbox build failed: {rns.stdout}{rns.stderr}"
            pe_ns = verify_pe64_arm64_binary(nout_sb, check_disasm=True)
            assert "crypt32.dll" not in pe_ns["imports"] and "iphlpapi.dll" not in pe_ns["imports"]
            k32_ns = set(pe_ns["imports"].get("kernel32.dll", []))
            assert "LoadLibraryExW" in k32_ns and "GetProcAddress" in k32_ns and "SetDefaultDllDirectories" in k32_ns
            return (
                f"CreateThread ({pe_p['disasm']['insns']} insns), "
                f"async+sandbox ({pe_a['disasm']['insns']} insns), "
                f"crypt32+iphlpapi ({pe_n['disasm']['insns']} insns)"
            )

        def t_default_a_exe_and_host_is_windows():
            sub_td = os.path.join(td, "def_a_exe")
            os.makedirs(sub_td, exist_ok=True)
            src = write_src(
                sub_td,
                "wcheck.spar",
                'allow stdout\nrun { print(host_is_windows()) }\n',
            )
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-arm64"], cwd=sub_td)
            assert r.returncode == 0, f"default a.exe build failed: {r.stdout}{r.stderr}"
            a_exe = os.path.join(sub_td, "a.exe")
            a_out = os.path.join(sub_td, "a.out")
            assert os.path.isfile(a_exe), "expected default output a.exe for --target=windows-arm64"
            assert not os.path.exists(a_out), "a.out must not be created for Windows ARM64 target"
            pe = verify_pe64_arm64_binary(a_exe, check_disasm=True)
            # Verify `host_is_windows()` emitted `movz x0, #1` (0xD2800020) in .text
            with open(a_exe, "rb") as f:
                raw = f.read()
            tsec = next(s for s in pe["sections"] if s["name"] == ".text")
            code_bytes = raw[tsec["raw_ptr"] : tsec["raw_ptr"] + tsec["virtual_size"]]
            words = [struct.unpack_from("<I", code_bytes, i)[0] for i in range(0, len(code_bytes), 4)]
            assert 0xD2800020 in words, "expected host_is_windows() to emit movz x0, #1 (0xD2800020)"
            return f"default a.exe ({pe['size']} B) emitted (no a.out); host_is_windows()=1 (0xD2800020)"

        def t_v06_simd_ml_arm64():
            src = write_src(
                td,
                "v06_simd_ml_a64.spar",
                'allow stdout\nallow alloc\n'
                'use std/ml allow alloc\n'
                'record A64In {\n    a: int\n    b: int\n}\n'
                'record A64Out {\n    tag: int\n    inner: A64In\n}\n'
                'fn mk_out(t: int) A64Out { return A64Out(tag: t, inner: A64In(a: t, b: t + 1)) }\n'
                'pure fn hw_f64(x: float) float {\n'
                '    return f64_fma(f64_sqrt(f64_abs(x)), f64_floor(2.7) + f64_ceil(1.2), f64_trunc(-1.9))\n'
                '}\n'
                'run {\n'
                '    o = mk_out(7)\n'
                '    arena 65536 {\n'
                '        hdrs: {str: str} = {"Host": "spar.dev"}\n'
                '        hdrs["Arch"] = "win-arm64"\n'
                '        arena_reset()\n'
                '    }\n'
                '    xs = [1.0, 2.0, 3.0, 4.0]\n'
                '    push(xs, 5.0)\n'
                '    ys = [2.0, 2.0, 2.0, 2.0, 2.0]\n'
                '    d = f64_dot(xs, 0, ys, 0, 5)\n'
                '    l2 = f64_l2_sq(xs, 0, ys, 0, 5)\n'
                '    f64_axpy(ys, 0, xs, 0, 0.5, 5)\n'
                '    c = [0.0, 0.0, 0.0, 0.0]\n'
                '    f64_gemm([1.0, 2.0, 3.0, 4.0], [1.0, 0.0, 0.0, 1.0], c, 2, 2, 2, 0, 0, 0)\n'
                '    ta = tensor_zeros(2, 4)\n'
                '    tb = tensor_zeros(2, 4)\n'
                '    td_r = tensor_dot_row(ta, 0, tb, 0)\n'
                '    tl_r = tensor_l2_sq_row(ta, 0, tb, 0)\n'
                '    _fa = tensor_free(ta)\n'
                '    _fb = tensor_free(tb)\n'
                '    ar = ml_allreduce_mean([1.0, 2.0, 3.0, 4.0], 2, 2) catch _e { [0.0] }\n'
                '    print(o.inner.a, hw_f64(-9.0), d, l2, td_r, tl_r, len(ar))\n'
                '}\n',
            )
            out = os.path.join(td, "v06_simd_ml_a64.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-arm64", "-o", out])
            assert r.returncode == 0, f"v06_simd_ml_a64 build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_arm64_binary(out, require_bss=True, require_relocs=True, check_disasm=True)
            # Confirm NEON fmla.2d (0x4E60CC00 mask 0xFFE0FC00) is emitted in .text
            with open(out, "rb") as f:
                raw = f.read()
            tsec = next(s for s in pe["sections"] if s["name"] == ".text")
            code_bytes = raw[tsec["raw_ptr"] : tsec["raw_ptr"] + tsec["virtual_size"]]
            fmla_cnt = sum(
                1
                for i in range(0, len(code_bytes), 4)
                if (struct.unpack_from("<I", code_bytes, i)[0] & 0xFFE0FC00) == 0x4E60CC00
            )
            assert fmla_cnt >= 2, f"expected NEON fmla.2d SIMD insns in Windows ARM64 .text, found {fmla_cnt}"
            return f"{pe['size']} B, {pe['disasm']['insns']} ARM64 insns, {fmla_cnt} NEON fmla.2d, 0 invalid, 0 svc, 0 x18"

        def t_v06_fs_dir_stat_stderr_arm64():
            src = write_src(
                td,
                "v06_fs_dir_a64.spar",
                'allow stdout\nallow stderr\nallow alloc\nallow fs.read\n'
                'run {\n'
                '    stderr_write("e")\n'
                '    eprint("ok")\n'
                '    d = fs_is_dir(".")\n'
                '    sz = fs_stat_size("README.md")\n'
                '    es = fs_list_dir(".")\n'
                '    print(d, sz, len(es))\n'
                '}\n',
            )
            out = os.path.join(td, "v06_fs_dir_a64.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-arm64", "-o", out])
            assert r.returncode == 0, f"v06_fs_dir_a64 build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_arm64_binary(out, check_disasm=True)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            for req in ("GetFileAttributesExW", "FindFirstFileW", "FindNextFileW", "FindClose", "MultiByteToWideChar", "WideCharToMultiByte"):
                assert req in k32, f"v06_fs_dir_a64 missing kernel32.{req}: {sorted(k32)}"
            src_sb = write_src(
                td,
                "v06_fs_dir_a64_sb.spar",
                'allow stdout\nallow stderr\nallow alloc\nallow fs.read("C:\\\\spar_sandbox_test")\n'
                'run {\n'
                '    eprint("sb")\n'
                '    d = fs_is_dir("C:\\\\spar_sandbox_test")\n'
                '    sz = fs_stat_size("C:\\\\spar_sandbox_test\\\\a.txt")\n'
                '    es = fs_list_dir("C:\\\\spar_sandbox_test")\n'
                '    print(d, sz, len(es))\n'
                '}\n',
            )
            out_sb = os.path.join(td, "v06_fs_dir_a64_sb.exe")
            rs = run_cmd([SPAR_BIN, "build", src_sb, "--target=windows-arm64", "--sandbox", "-o", out_sb])
            assert rs.returncode == 0, f"v06_fs_dir_a64_sb build failed: {rs.stdout}{rs.stderr}"
            pe_sb = verify_pe64_arm64_binary(out_sb, check_disasm=True)
            k32_sb = set(pe_sb["imports"].get("kernel32.dll", []))
            for req in ("GetFileAttributesExW", "FindFirstFileW", "FindNextFileW", "FindClose", "CreateFileW", "GetFinalPathNameByHandleA"):
                assert req in k32_sb, f"v06_fs_dir_a64_sb missing kernel32.{req}: {sorted(k32_sb)}"
            return f"def {pe['size']} B ({pe['disasm']['insns']} insns), sb {pe_sb['size']} B ({pe_sb['disasm']['insns']} insns), 0 svc, 0 x18"

        def t_issue092_nested_sandbox_arm64():
            # ISSUE-092 Windows ARM64 parity:
            # 1. Sandboxed hello_sandbox.exe stays <= 4,096 B (3,584 B), 0xAA64, 0 raw svc #0, 0 x18,
            #    and embeds the fail-closed nested kernel confinement probe:
            #    TokenIsAppContainer(29) = mov x1, #29 (0xD28003A1), TokenIntegrityLevel(25) = mov x1, #25 (0xD2800321),
            #    LowIL RID compare = cmp x10, #1, lsl #12 (0xF140055F), and ExitProcess(126) = mov x0, #126 (0xD2800FC0).
            h_src = write_src(td, "i92_hello_sb_a64.spar", 'allow stdout\nrun { print("hello") }\n')
            h_out = os.path.join(td, "i92_hello_sb_a64.exe")
            rh = run_cmd([SPAR_BIN, "build", h_src, "--target=windows-arm64", "--sandbox", "-o", h_out])
            assert rh.returncode == 0, f"i92 hello_sb_a64 build failed: {rh.stdout}{rh.stderr}"
            pe_h = verify_pe64_arm64_binary(h_out, max_bytes=4096, require_bss=False, check_disasm=True)
            with open(h_out, "rb") as f:
                h_raw = f.read()
            tsec = next(s for s in pe_h["sections"] if s["name"] == ".text")
            tcode = h_raw[tsec["raw_ptr"] : tsec["raw_ptr"] + tsec["virtual_size"]]
            words = set(struct.unpack_from(f"<{len(tcode) // 4}I", tcode, 0))
            assert 0xD28003A1 in words, "missing TokenIsAppContainer(29) nested sandbox probe (mov x1, #29)"
            assert 0xD2800321 in words, "missing TokenIntegrityLevel(25) nested sandbox probe (mov x1, #25)"
            assert 0xF140055F in words, "missing LowIL RID <= 0x1000 check (cmp x10, #1, lsl #12)"
            assert 0xD2800FC0 in words, "missing fail-closed ExitProcess(126) guard (mov x0, #126)"

            # 2. FS-read + proc --sandbox (no fs.write): drops to Low IL (SetTokenInformation) + strips privs + allowlist
            ro_src = write_src(
                td,
                "i92_fs_read_proc_a64.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'run {\n'
                '    rc = ints_new(1)\n'
                '    lim = ints_new(2)\n'
                '    o = proc_exec("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "echo", "ok"], lim, rc)\n'
                '    print(rc[0], len(o))\n'
                '}\n',
            )
            ro_out = os.path.join(td, "i92_fs_read_proc_a64.exe")
            rro = run_cmd([SPAR_BIN, "build", ro_src, "--target=windows-arm64", "--sandbox", "-o", ro_out])
            assert rro.returncode == 0, f"i92 fs_read+proc_a64 build failed: {rro.stdout}{rro.stderr}"
            pe_ro = verify_pe64_arm64_binary(ro_out, check_disasm=True)
            adv_ro = set(pe_ro["imports"].get("advapi32.dll", []))
            assert "SetTokenInformation" in adv_ro and "AdjustTokenPrivileges" in adv_ro and "GetTokenInformation" in adv_ro

            # 3. FS-write + proc --sandbox: stays Medium IL (no SetTokenInformation) while keeping priv stripping + Job + allowlist
            rw_src = write_src(
                td,
                "i92_fs_rw_proc_a64.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow fs.write\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'run {\n'
                '    rc = ints_new(1)\n'
                '    lim = ints_new(2)\n'
                '    o = proc_exec("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "echo", "ok"], lim, rc)\n'
                '    print(rc[0], len(o))\n'
                '}\n',
            )
            rw_out = os.path.join(td, "i92_fs_rw_proc_a64.exe")
            rrw = run_cmd([SPAR_BIN, "build", rw_src, "--target=windows-arm64", "--sandbox", "-o", rw_out])
            assert rrw.returncode == 0, f"i92 fs_rw+proc_a64 build failed: {rrw.stdout}{rrw.stderr}"
            pe_rw = verify_pe64_arm64_binary(rw_out, check_disasm=True)
            adv_rw = set(pe_rw["imports"].get("advapi32.dll", []))
            assert "SetTokenInformation" not in adv_rw and "AdjustTokenPrivileges" in adv_rw and "GetTokenInformation" in adv_rw
            return (
                f"hello_sb {pe_h['size']} B (TokenIsAppContainer+LowIL probe, 0 svc, 0 x18), "
                f"fs.read+proc LowIL ({pe_ro['size']} B), fs.write+proc ({pe_rw['size']} B)"
            )

        def t_issue097_nested_sandbox_job_and_mitigation_arm64():
            # ISSUE-097 / HIGH-1 & MEDIUM-1 Windows ARM64 parity: hello_sandbox.exe stays <= 4,096 B, 0xAA64,
            # 0 svc, 0 x18, and imports kernel32!QueryInformationJobObject + GetProcessMitigationPolicy.
            h_src = write_src(td, "i97_hello_sb_a64.spar", 'allow stdout\nrun { print("hello") }\n')
            h_out = os.path.join(td, "i97_hello_sb_a64.exe")
            rh = run_cmd([SPAR_BIN, "build", h_src, "--target=windows-arm64", "--sandbox", "-o", h_out])
            assert rh.returncode == 0, f"i97 hello_sb_a64 build failed: {rh.stdout}{rh.stderr}"
            pe_h = verify_pe64_arm64_binary(h_out, max_bytes=4096, require_bss=False, check_disasm=True)
            k32 = set(pe_h["imports"].get("kernel32.dll", []))
            assert "QueryInformationJobObject" in k32, (
                f"ISSUE-097 ARM64: missing kernel32.QueryInformationJobObject: {sorted(k32)}"
            )
            assert "IsProcessInJob" not in k32, (
                f"HIGH-1 ARM64: must use QueryInformationJobObject, not fail-open IsProcessInJob: {sorted(k32)}"
            )
            assert "GetProcessMitigationPolicy" in k32, (
                f"ISSUE-097 ARM64: missing kernel32.GetProcessMitigationPolicy: {sorted(k32)}"
            )
            return f"hello_sb {pe_h['size']} B (<=4096 B), QueryInformationJobObject+GetProcessMitigationPolicy, {pe_h['disasm']['insns']} insns, 0 svc, 0 x18"

        def t_issue098_ints_new_c1_header_and_crypto_arm64():
            # ISSUE-098 Windows ARM64 parity: _rt_ints_new MUST allocate (max(n,1)+2)*8 bytes,
            # store (1<<63)|cap at [base+0], store n at [base+8], and return base+8 (0 svc, 0 x18).
            repro_src = write_src(
                td,
                "i98_ints_new_repro_a64.spar",
                'allow stdout\nallow alloc\n'
                'const PI: [int] = [3, 1, 4, 1, 5, 9, 2, 6]\n'
                'pure fn dbl(x: int) int { return x * 2 }\n'
                'run {\n'
                '    z = ints_new(0)\n'
                '    a = ints_new(8)\n'
                '    for i in 0..8 { ints_set(a, i, PI[i]) }\n'
                '    m = par_map(a, dbl)\n'
                '    b = ints_new(4096)\n'
                '    ints_set(b, 0, m[0] + len(z))\n'
                '    print(b[0])\n'
                '}\n',
            )
            repro_out = os.path.join(td, "i98_ints_new_repro_a64.exe")
            rr = run_cmd([SPAR_BIN, "build", repro_src, "--target=windows-arm64", "-o", repro_out])
            assert rr.returncode == 0, f"i98 ARM64 repro build failed: {rr.stdout}{rr.stderr}"
            pe_r = verify_pe64_arm64_binary(repro_out, check_disasm=True)
            with open(repro_out, "rb") as f:
                raw_r = f.read()
            tsec = next(s for s in pe_r["sections"] if s["name"] == ".text")
            tcode = raw_r[tsec["raw_ptr"] : tsec["raw_ptr"] + tsec["virtual_size"]]
            words = list(struct.unpack_from(f"<{len(tcode) // 4}I", tcode, 0))
            # Verify exact C1 header sequence inside _rt_ints_new:
            #   add x1, x20, #2 (0x91000A81), lsl x1, x1, #3 (0xD37DF021)
            #   movz x10, #0x8000, lsl #48 (0xD2F0000A), orr x9, x20, x10 (0xAA0A0289),
            #   str x9, [x0] (0xF9000009), str x19, [x0, #8] (0xF9000413), add x0, x0, #8 (0x91002000)
            seq_alloc = [0x91000A81, 0xD37DF021]
            seq_hdr = [0xD2F0000A, 0xAA0A0289, 0xF9000009, 0xF9000413, 0x91002000]
            has_alloc = any(words[i : i + 2] == seq_alloc for i in range(len(words) - 1))
            has_hdr = any(words[i : i + 5] == seq_hdr for i in range(len(words) - 4))
            assert has_alloc, "ISSUE-098 ARM64: missing (cap+2)*8 allocation in _rt_ints_new"
            assert has_hdr, "ISSUE-098 ARM64: missing (1<<63)|cap header + base+8 return in _rt_ints_new"

            # Verify std/crypto sha3_512_bytes + ml_dsa_65_keygen compile & disassemble cleanly (0 svc, 0 x18)
            cr_src = write_src(
                td,
                "i98_crypto_pqc_a64.spar",
                'allow stdout\nallow alloc\nallow rand\n'
                'use std/crypto allow alloc, rand\n'
                'run {\n'
                '    msg = bytes_new(8)\n'
                '    bytes_push(msg, 65)\n'
                '    h = sha3_512_bytes(msg)\n'
                '    xi = bytes_new(32)\n'
                '    for i in 0..32 { bytes_push(xi, i) }\n'
                '    pk = bytes_new(2000)\n'
                '    sk = bytes_new(4100)\n'
                '    rc = ml_dsa_65_keygen(xi, pk, sk)\n'
                '    print(len(h) + rc)\n'
                '}\n',
            )
            cr_out = os.path.join(td, "i98_crypto_pqc_a64.exe")
            rcr = run_cmd([SPAR_BIN, "build", cr_src, "--target=windows-arm64", "-o", cr_out])
            assert rcr.returncode == 0, f"i98 ARM64 crypto build failed: {rcr.stdout}{rcr.stderr}"
            pe_c = verify_pe64_arm64_binary(cr_out, check_disasm=True)
            return (
                f"repro {pe_r['size']} B (C1 [-8] header + par_map verified), "
                f"sha3_512+ml_dsa_65 {pe_c['size']} B ({pe_c['disasm']['insns']} insns, 0 svc, 0 x18)"
            )

        def t_v082_phase_a_windows_arm64():
            # Phase A (v0.8.2) Windows ARM64 parity: fs_mkdir, proc_exec_env, tcp_listen_ipv4/local,
            # udp_bind_ipv4/udp_send_to/udp_recv_from, sock_set_nonblock/sock_set_buf_sizes/sock_local_port, std/net_wire.
            # 1. fs_mkdir (default + scoped --sandbox)
            mk_src = write_src(
                td,
                "v082_mkdir_a64.spar",
                'allow stdout\nallow alloc\nallow fs.write("C:\\\\spar_v082_mk")\n'
                'run {\n'
                '    rc = fs_mkdir("C:\\\\spar_v082_mk\\\\sub")\n'
                '    print(rc)\n'
                '}\n',
            )
            mk_out = os.path.join(td, "v082_mkdir_a64.exe")
            rmk = run_cmd([SPAR_BIN, "build", mk_src, "--target=windows-arm64", "--sandbox", "-o", mk_out])
            assert rmk.returncode == 0, f"v082_mkdir_a64 build failed: {rmk.stdout}{rmk.stderr}"
            pe_mk = verify_pe64_arm64_binary(mk_out, check_disasm=True)
            k32_mk = set(pe_mk["imports"].get("kernel32.dll", []))
            for req in ("CreateDirectoryW", "GetFileAttributesExW", "GetFinalPathNameByHandleA"):
                assert req in k32_mk, f"v082_mkdir_a64 missing kernel32.{req}: {sorted(k32_mk)}"

            # 2. proc_exec_env (default + --sandbox)
            pe_src = write_src(
                td,
                "v082_proc_env_a64.spar",
                'allow stdout\nallow alloc\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'run {\n'
                '    rc = [0]\n'
                '    o = proc_exec_env("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "set"], ["Z=2", "A=1"], [67108864, 10], rc)\n'
                '    print(rc[0], len(o))\n'
                '}\n',
            )
            pe_out = os.path.join(td, "v082_proc_env_a64.exe")
            rpe = run_cmd([SPAR_BIN, "build", pe_src, "--target=windows-arm64", "--sandbox", "-o", pe_out])
            assert rpe.returncode == 0, f"v082_proc_env_a64 build failed: {rpe.stdout}{rpe.stderr}"
            pe_p = verify_pe64_arm64_binary(pe_out, check_disasm=True)
            k32_p = set(pe_p["imports"].get("kernel32.dll", []))
            for req in ("CreateProcessW", "GetEnvironmentVariableW", "CreateJobObjectA", "CreatePipe", "SetHandleInformation"):
                assert req in k32_p, f"v082_proc_env_a64 missing kernel32.{req}: {sorted(k32_p)}"

            # 3. TCP + UDP + socket options + std/net_wire
            net_src = write_src(
                td,
                "v082_net_a64.spar",
                'allow stdout\nallow alloc\nallow net.listen\nallow net.connect\n'
                'use std/net_wire\n'
                'run {\n'
                '    ip = ipv4_pack(127, 0, 0, 1)\n'
                '    l1 = tcp_listen_local(0)\n'
                '    l2 = tcp_listen_ipv4(ip, 0)\n'
                '    p1 = sock_local_port(l1)\n'
                '    _nb1 = sock_set_nonblock(l1, 1)\n'
                '    _bs1 = sock_set_buf_sizes(l1, 65536, 65536)\n'
                '    u = udp_bind_ipv4(ip, 0)\n'
                '    up = sock_local_port(u)\n'
                '    msg = bytes_new(8)\n'
                '    _w = put_be_u16(msg, 0x1234)\n'
                '    sn = udp_send_to(u, ip, up, msg)\n'
                '    peer = [0, 0]\n'
                '    rv = udp_recv_from(u, 64, peer)\n'
                '    _c1 = tcp_close(l1)\n'
                '    _c2 = tcp_close(l2)\n'
                '    _c3 = tcp_close(u)\n'
                '    print(p1, up, sn, len(rv), peer[0], peer[1])\n'
                '}\n',
            )
            net_out = os.path.join(td, "v082_net_a64.exe")
            rnet = run_cmd([SPAR_BIN, "build", net_src, "--target=windows-arm64", "--sandbox", "-o", net_out])
            assert rnet.returncode == 0, f"v082_net_a64 build failed: {rnet.stdout}{rnet.stderr}"
            pe_n = verify_pe64_arm64_binary(net_out, require_bss=True, check_disasm=True)
            ws_n = set(pe_n["imports"].get("ws2_32.dll", []))
            for req in ("WSAStartup", "socket", "bind", "listen", "setsockopt", "sendto", "recvfrom", "ioctlsocket", "getsockname", "closesocket", "WSAGetLastError"):
                assert req in ws_n, f"v082_net_a64 missing ws2_32.{req}: {sorted(ws_n)}"
            return (
                f"fs_mkdir ({pe_mk['size']} B), proc_exec_env ({pe_p['size']} B), "
                f"TCP/UDP/sock ({pe_n['size']} B, {pe_n['disasm']['insns']} insns, 0 svc, 0 x18)"
            )

        def t_v090_i1_dll_and_i2_ffi_arm64():
            # 1. I1: Canonical SparLang ARM64 PE32+ .dll (--shared --header) with sorted EAT, DllMain, 0 svc, 0 x18
            interop_src = os.path.join(ROOT, "tests", "interop_i1", "spar_interop_lib.spar")
            dll_out = os.path.join(td, "spar_interop_a64.dll")
            r_dll = run_cmd([SPAR_BIN, "build", interop_src, "--target=windows-arm64", "--shared", "--header", "-o", dll_out])
            assert r_dll.returncode == 0, f"I1 arm64 .dll build failed: {r_dll.stdout}{r_dll.stderr}"
            pe_dll = verify_pe64_arm64_binary(dll_out, require_bss=True, require_relocs=True, check_disasm=True, is_dll=True)
            assert len(pe_dll["exports"]) == 10, f"expected 10 ARM64 exports, got {pe_dll['exports']}"
            hdr_path = os.path.splitext(dll_out)[0] + ".h"
            assert os.path.isfile(hdr_path), f"missing generated C header ({hdr_path})"
            with open(hdr_path, "r", encoding="utf-8") as hf:
                hdr_txt = hf.read()
            assert "SPAR_API" in hdr_txt and "spar_slice_t" in hdr_txt, "ARM64 header missing SPAR_API / spar_slice_t"
            assert "GetCurrentThreadId" in set(pe_dll["imports"].get("kernel32.dll", [])), (
                f"ARM64 .dll with arena missing kernel32.GetCurrentThreadId for MT-safe arena: {pe_dll['imports']}"
            )
            with open(dll_out, "rb") as f:
                raw_dll = f.read()
            ep_off = rva_to_offset(pe_dll["sections"], pe_dll["entry_rva"])
            w0, w1 = struct.unpack_from("<II", raw_dll, ep_off)
            assert w0 == 0xD2800020 and w1 == 0xD65F03C0, f"ARM64 DllMain mismatch: {w0:#x}, {w1:#x}"

            # 2. I2: Native Windows ARM64 allow ffi (LoadLibraryW + GetProcAddress + MultiByteToWideChar, 0 svc, 0 x18)
            ffi_src = write_src(
                td,
                "v090_i2_ffi_a64.spar",
                'allow stdout\nallow alloc\nallow ffi("kernel32.dll")\n'
                'extern "kernel32.dll" fn GetCurrentProcessId() int\n'
                'extern "kernel32.dll" fn MulDiv(a: int, b: int, c: int) int\n'
                'run {\n'
                '    pid = GetCurrentProcessId()\n'
                '    md = MulDiv(100, 7, 4)\n'
                '    s = "ok"\n'
                '    p = ffi_ptr(s)\n'
                '    print(pid, md, p)\n'
                '}\n',
            )
            ffi_out = os.path.join(td, "v090_i2_ffi_a64.exe")
            r_ffi = run_cmd([SPAR_BIN, "build", ffi_src, "--target=windows-arm64", "-o", ffi_out])
            assert r_ffi.returncode == 0, f"I2 arm64 ffi build failed: {r_ffi.stdout}{r_ffi.stderr}"
            pe_ffi = verify_pe64_arm64_binary(ffi_out, require_bss=True, require_relocs=True, check_disasm=True)
            k32_f = set(pe_ffi["imports"].get("kernel32.dll", []))
            for req in ("LoadLibraryW", "GetProcAddress", "MultiByteToWideChar"):
                assert req in k32_f, f"I2 ARM64 missing kernel32.{req}: {sorted(k32_f)}"

            # 3. Fail-closed E0411 under --sandbox and --shared
            r_sb = run_cmd([SPAR_BIN, "build", ffi_src, "--target=windows-arm64", "--sandbox", "-o", os.path.join(td, "bad_a64_sb.exe")])
            assert r_sb.returncode != 0 and "E0411" in (r_sb.stdout + r_sb.stderr), f"expected E0411 for ARM64 --sandbox + ffi: {r_sb.stdout}{r_sb.stderr}"
            bad_sh = write_src(
                td,
                "v090_i2_bad_sh_a64.spar",
                'allow ffi("kernel32.dll")\nextern "kernel32.dll" fn GetCurrentProcessId() int\n@export\npure fn f(x: int) int { return x }\n',
            )
            r_sh = run_cmd([SPAR_BIN, "build", bad_sh, "--target=windows-arm64", "--shared", "-o", os.path.join(td, "bad_a64_sh.dll")])
            assert r_sh.returncode != 0 and "E0411" in (r_sh.stdout + r_sh.stderr), f"expected E0411 for ARM64 --shared + ffi: {r_sh.stdout}{r_sh.stderr}"
            return (
                f"I1 .dll {pe_dll['size']} B (10 sorted exports, DllMain OK, 0 svc, 0 x18) | "
                f"I2 ffi {pe_ffi['size']} B (LoadLibraryW+GetProcAddress, E0411 OK)"
            )

        def t_issue129_130_stdout_err_and_argv16k_arm64():
            # ISSUE-129 ARM64 parity: _rt_wina64_write_fd returns -1 (0x92800000) on WriteFile==FALSE / written==0 / bad handle,
            # and orig_len (mov x0, x22 = 0xAA1603E0) on success.
            # ISSUE-130 + ISSUE-132 ARM64 parity: _rt_wina64_argv_init uses GetCommandLineW + CP_UTF8 (640 KiB, 16,383 args).
            src = write_src(
                td,
                "i129_130_a64.spar",
                'allow stdout\nallow alloc\n'
                'run {\n'
                '    w = stdout_write("hello world")\n'
                '    print(w, arg_count())\n'
                '}\n',
            )
            out = os.path.join(td, "i129_130_a64.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-arm64", "--sandbox", "-o", out])
            assert r.returncode == 0, f"i129/130 arm64 build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_arm64_binary(out, check_disasm=True)
            with open(out, "rb") as f:
                raw = f.read()
            tsec = next(s for s in pe["sections"] if s["name"] == ".text")
            tcode = raw[tsec["raw_ptr"] : tsec["raw_ptr"] + tsec["virtual_size"]]
            words = set(struct.unpack_from(f"<{len(tcode) // 4}I", tcode, 0))
            assert 0xAA0203F6 in words, "ISSUE-129 ARM64: missing mov x22, x2 orig_len save in _rt_wina64_write_fd"
            assert 0xAA1603E0 in words, "ISSUE-129 ARM64: missing mov x0, x22 orig_len return in _rt_wina64_write_fd"
            assert 0x92800000 in words, "ISSUE-129 ARM64: missing mov x0, #-1 error return in _rt_wina64_write_fd"
            # ISSUE-130 + ISSUE-132 ARM64 parity: GetCommandLineW + WideCharToMultiByte(CP_UTF8=65001) + 640 KiB (0xF2A00141) + 16,383 cap
            k32 = set(pe["imports"].get("kernel32.dll", []))
            assert "GetCommandLineW" in k32, f"ISSUE-132 ARM64: missing GetCommandLineW import: {sorted(k32)}"
            assert "WideCharToMultiByte" in k32, f"ISSUE-132 ARM64: missing WideCharToMultiByte import: {sorted(k32)}"
            assert "GetCommandLineA" not in k32, f"ISSUE-132 ARM64: stale GetCommandLineA still imported: {sorted(k32)}"
            assert 0xF2A00141 in words, "ISSUE-132 ARM64: missing 640 KiB (0xA0000) UTF-8 argv scratch allocation"
            assert 0xD29FBD20 in words, "ISSUE-132 ARM64: missing CP_UTF8 (65001) movz x0 in _rt_wina64_argv_init"
            assert 0xEB0902BF in words, "ISSUE-130 ARM64: missing cmp x21, x9 (16,383 cap) in _rt_wina64_argv_init"
            assert 0xF107FABF not in words, "ISSUE-130 ARM64: stale 511 argc cap still present"
            return f"{pe['size']} B, _rt_wina64_write_fd -1/orig_len + GetCommandLineW CP_UTF8 16,383-arg 640KiB table ({pe['disasm']['insns']} insns, 0 svc, 0 x18)"

        runner.run_test("Minimal hello.exe (<=4KB, 0xAA64, W^X, ASLR/DEP, kernel32-only, 0 svc, 0 x18)", "pe64_arm64", t_minimal_hello)
        runner.run_test("CSPRNG rand_bytes tree-shakes bcrypt.dll (BCryptGenRandom)", "pe64_arm64", t_rand_bcrypt_treeshake)
        runner.run_test("Networking tree-shakes ws2_32.dll + ASLR .bss", "pe64_arm64", t_net_ws2_32_treeshake)
        runner.run_test("Full Win32 ARM64 runtime matrix + disasm & x18 audit", "pe64_arm64", t_full_runtime_matrix)
        runner.run_test("Native 3-layer Windows ARM64 --sandbox & E0410 path guards", "security", t_sandbox_and_e0410)
        runner.run_test("Native Windows ARM64 proc_exec + scoped allowlist", "pe64_arm64", t_proc_exec_allowlist)
        runner.run_test("Parity: CreateThread parallel, kernel32 async, crypt32 CA & iphlpapi DNS", "pe64_arm64", t_parallel_async_ca_dns)
        runner.run_test("host_is_windows()=1 (0xD2800020) & default a.exe output", "pe64_arm64", t_default_a_exe_and_host_is_windows)
        runner.run_test("v0.6 Parity: B10 unring, arena {str:str}, hw f64, NEON SIMD f64_* & std/ml", "pe64_arm64", t_v06_simd_ml_arm64)
        runner.run_test("v0.6 Step 4 Parity: native *W fs_list_dir, fs_is_dir, fs_stat_size & stderr_write/eprint", "pe64_arm64", t_v06_fs_dir_stat_stderr_arm64)
        runner.run_test("ISSUE-092: nested --sandbox probe (AppContainer/LowIL) & FS-enabled allow proc parity", "security", t_issue092_nested_sandbox_arm64)
        runner.run_test("ISSUE-097: nested --sandbox QueryInformationJobObject + GetProcessMitigationPolicy (<=4KB, 0 svc, 0 x18)", "security", t_issue097_nested_sandbox_job_and_mitigation_arm64)
        runner.run_test("ISSUE-098: _rt_ints_new C1 [-8] cap header + sha3_512/ml_dsa_65_keygen (0 svc, 0 x18)", "pe64_arm64", t_issue098_ints_new_c1_header_and_crypto_arm64)
        runner.run_test("v0.8.2 Phase A: fs_mkdir, proc_exec_env, TCP/UDP/sock opts + std/net_wire (0xAA64, 0 svc, 0 x18)", "pe64_arm64", t_v082_phase_a_windows_arm64)
        runner.run_test("v0.9.0 I1/I2: native ARM64 PE32+ .dll (sorted EAT+DllMain) & allow ffi (0 svc, 0 x18, E0411)", "pe64_arm64", t_v090_i1_dll_and_i2_ffi_arm64)
        runner.run_test("ISSUE-129, 130 & 132: _rt_wina64_write_fd -1/orig_len & GetCommandLineW CP_UTF8 16,383-arg 640KiB argv", "pe64_arm64", t_issue129_130_stdout_err_and_argv16k_arm64)


def main():
    ap = argparse.ArgumentParser(description="Spar Windows ARM64 PE32+ structural & security test suite")
    ap.add_argument("--json-out", default="")
    ap.add_argument("--verify-pe", default="", help="Verify a single Windows ARM64 PE32+ executable and exit")
    ap.add_argument("--unit-only", action="store_true", help="Run only PE32+ ARM64 parser unit tests")
    args = ap.parse_args()

    if args.verify_pe:
        pe = verify_pe64_arm64_binary(args.verify_pe, check_disasm=True)
        print(json.dumps({
            "path": args.verify_pe,
            "machine": hex(pe["machine"]),
            "size": pe["size"],
            "sections": [s["name"] for s in pe["sections"]],
            "imports": pe["imports"],
            "reloc_count": len(pe["relocs"]),
            "disasm": pe["disasm"],
        }, indent=2))
        return 0

    print("=== Spar Windows ARM64 PE32+ (0xAA64) Verification Suite ===")
    runner = SuiteRunner()
    run_unit_tests(runner)
    if not args.unit_only:
        run_compiler_tests(runner)

    print(f"\nSummary: {runner.passed} PASS / {runner.failed} FAIL")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump({
                "suite": "windows_arm64",
                "passed": runner.passed,
                "failed": runner.failed,
                "cases": runner.cases,
            }, f, indent=2)
    return 0 if runner.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
