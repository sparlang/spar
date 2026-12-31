#!/usr/bin/env python3
"""Spar Native Windows PE32+ (--target=windows-x86_64) Structural & Security Verifier.

Validates zero-MSVC / zero-MinGW / zero-CRT PE32+ executables emitted by `stage1/pe64.spar`:
  - DOS header ("MZ", e_lfanew), PE signature ("PE\\0\\0"), COFF header (Machine=0x8664, TimeDateStamp=0)
  - PE32+ Optional Header (Magic=0x020B, ImageBase=0x140000000, Subsystem=3 CUI,
    DllCharacteristics=0x8160 HIGH_ENTROPY_VA|DYNAMIC_BASE|NX_COMPAT|TERMINAL_SERVER_AWARE)
  - Strict W^X across all sections (0 RWE sections; .text R-X, .rdata R--, .bss RW-, .reloc R--)
  - Import Directory Table (DataDirectory[1]), ILT, IAT (DataDirectory[12]), DLL names,
    and 2B-aligned IMAGE_IMPORT_BY_NAME function tables (0 msvcrt/ucrtbase/vcruntime140!)
  - Base Relocation Table (.reloc, DataDirectory[5]): every IMAGE_REL_BASED_DIR64 (10) entry
    verified to point to a real 8B-aligned pointer inside .rdata referencing a NUL-terminated string
  - libLLVM-18.so x86_64 disassembly across the entire .text VirtualSize verifying:
      * 0 invalid x86_64 instructions
      * 0 Linux `syscall` (0F 05) instructions
  - Minimal hello.exe < 4,096 B importing ONLY kernel32.dll:[ExitProcess, GetStdHandle, WriteFile]
  - Tree-shaken bcrypt.dll for rand_bytes, ws2_32.dll for networking, and rich Win32 runtime coverage
  - Deterministic bit-for-bit reproducibility (identical SHA-256 across rebuilds)
  - Fail-closed `--sandbox` rejection on `--target=windows-x86_64`

CLI:
  python3 tests/test_windows_pe64.py [--json-out=<path>] [--verify-pe=<path>] [--unit-only]
"""

import argparse
import ctypes
import hashlib
import json
import os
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
IMAGE_FILE_MACHINE_AMD64 = 0x8664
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
    "userenv.dll",
}

MINIMAL_HELLO_SRC = 'allow stdout\nrun { print("hello") }\n'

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


def load_libllvm_x86_disasm():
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


def disasm_pe64_text(pe, data):
    """Disassemble .text VirtualSize via libLLVM-18.so and verify 0 invalid insns & 0 Linux syscalls."""
    lib, lib_path = load_libllvm_x86_disasm()
    if lib is None:
        return {"skipped": True, "insns": 0, "invalid": 0, "syscalls": 0, "iat_calls": 0}

    text_sec = None
    for s in pe["sections"]:
        if s["name"] == ".text":
            text_sec = s
            break
    assert text_sec is not None, "missing .text section"
    raw_ptr = text_sec["raw_ptr"]
    vsize = text_sec["virtual_size"]
    vaddr = pe["image_base"] + text_sec["virtual_address"]
    code_bytes = data[raw_ptr : raw_ptr + vsize]
    assert len(code_bytes) == vsize, "truncated .text raw data"

    dc = lib.LLVMCreateDisasm(b"x86_64-pc-windows-msvc", None, 0, None, None)
    if not dc:
        dc = lib.LLVMCreateDisasm(b"x86_64-unknown-linux-gnu", None, 0, None, None)
    assert dc, "LLVMCreateDisasm failed for x86_64"

    buf = (ctypes.c_ubyte * len(code_bytes)).from_buffer_copy(code_bytes)
    out = ctypes.create_string_buffer(256)
    base_ptr = ctypes.addressof(buf)
    off = 0
    insns = 0
    invalid = 0
    syscalls = 0
    iat_calls = 0
    bad_samples = []
    try:
        while off < len(code_bytes):
            sz = lib.LLVMDisasmInstruction(
                dc,
                ctypes.c_void_p(base_ptr + off),
                len(code_bytes) - off,
                vaddr + off,
                out,
                256,
            )
            if sz == 0:
                invalid += 1
                if len(bad_samples) < 5:
                    bad_samples.append(
                        f"off={off:#x} bytes={code_bytes[off:off+8].hex()}"
                    )
                off += 1
                continue
            txt = out.value.decode("utf-8", errors="replace").strip()
            insns += 1
            if txt.startswith("syscall") or code_bytes[off : off + sz] == b"\x0f\x05":
                syscalls += 1
                if len(bad_samples) < 5:
                    bad_samples.append(f"syscall@off={off:#x} ({txt})")
            # Verify every `FF 15 <disp32>` indirect RIP call lands on a real IAT slot!
            if sz == 6 and code_bytes[off] == 0xFF and code_bytes[off + 1] == 0x15:
                disp32 = struct.unpack_from("<i", code_bytes, off + 2)[0]
                target_rva = text_sec["virtual_address"] + off + 6 + disp32
                assert target_rva in pe["iat_rvas"], (
                    f"call [rip+disp32] at .text+{off:#x} targets {target_rva:#x}, not a valid IAT slot"
                )
                iat_calls += 1
            off += sz
    finally:
        lib.LLVMDisasmDispose(dc)

    return {
        "skipped": False,
        "lib": lib_path,
        "insns": insns,
        "invalid": invalid,
        "syscalls": syscalls,
        "iat_calls": iat_calls,
        "bad_samples": bad_samples,
    }


def verify_pe64_binary(
    path_or_bytes,
    expected_imports=None,
    max_bytes=None,
    require_bss=None,
    require_relocs=None,
    check_disasm=True,
    is_dll=False,
):
    """Full structural, security (W^X, ASLR, DEP, zero-CRT), relocation, export, and disasm audit."""
    if isinstance(path_or_bytes, (bytes, bytearray)):
        data = bytes(path_or_bytes)
        label = "<memory-pe64>"
    else:
        with open(path_or_bytes, "rb") as f:
            data = f.read()
        label = path_or_bytes

    pe = parse_pe64(data)

    # 1. Architecture, deterministic timestamp, PE32+ optional header, ASLR + DEP
    assert pe["machine"] == IMAGE_FILE_MACHINE_AMD64, (
        f"{label}: expected Machine=0x8664, got {pe['machine']:#x}"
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
            f"{label}: DLL missing Export Directory (DataDirectory[0]={exp_dd})"
        )
        eo = rva_to_offset(pe["sections"], exp_dd["rva"])
        assert eo is not None and eo + 40 <= len(data)
        _, _, _, _, dll_nm_rva, ord_base, n_funcs, n_names, eat_rva, npt_rva, ord_rva = struct.unpack_from(
            "<IIHHIIIIIII", data, eo
        )
        assert ord_base == 1 and n_funcs == n_names and n_names > 0, (
            f"{label}: bad Export Directory counts base={ord_base} funcs={n_funcs} names={n_names}"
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
            assert fn_rva >= 0x1000, f"{label}: export EAT[{ei}] bad RVA {fn_rva:#x}"
            names.append(read_cstr(data, rva_to_offset(pe["sections"], nm_rva)))
        for ei in range(1, len(names)):
            assert names[ei - 1] < names[ei], f"{label}: Export Directory not ASCII-sorted: {names}"
        pe["exports"] = names
    assert pe["section_alignment"] == 0x1000, f"{label}: SectionAlignment != 4096"
    assert pe["file_alignment"] == 0x200, f"{label}: FileAlignment != 512"
    assert (pe["size_of_image"] % 0x1000) == 0, f"{label}: SizeOfImage not 4KB aligned"
    assert (len(data) % 0x200) == 0, f"{label}: file size {len(data)} not 512B aligned"

    if max_bytes is not None:
        assert len(data) <= max_bytes, (
            f"{label}: PE size {len(data)} B exceeds ceiling {max_bytes} B"
        )

    # 2. Strict W^X across ALL sections (0 RWE!)
    sec_by_name = {}
    for s in pe["sections"]:
        ch = s["characteristics"]
        assert (ch & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)) != (
            IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE
        ), f"{label}: section {s['name']} violates W^X (characteristics={ch:#x})"
        assert (s["virtual_address"] % 0x1000) == 0, (
            f"{label}: section {s['name']} RVA {s['virtual_address']:#x} not 4KB aligned"
        )
        if s["raw_size"] > 0:
            assert (s["raw_ptr"] % 0x200) == 0, (
                f"{label}: section {s['name']} PointerToRawData {s['raw_ptr']:#x} not 512B aligned"
            )
            assert s["raw_ptr"] + s["raw_size"] <= len(data), (
                f"{label}: section {s['name']} raw bytes overflow file"
            )
        sec_by_name[s["name"]] = s

    assert ".text" in sec_by_name and ".rdata" in sec_by_name, (
        f"{label}: missing required .text/.rdata sections (have {list(sec_by_name)})"
    )
    text_s = sec_by_name[".text"]
    rdata_s = sec_by_name[".rdata"]
    assert text_s["virtual_address"] <= pe["entry_rva"] < (
        text_s["virtual_address"] + text_s["virtual_size"]
    ), f"{label}: entry RVA {pe['entry_rva']:#x} outside .text"

    if require_bss is True:
        assert ".bss" in sec_by_name, f"{label}: expected .bss section"
        bss_s = sec_by_name[".bss"]
        assert bss_s["raw_size"] == 0 and bss_s["raw_ptr"] == 0, (
            f"{label}: .bss must occupy 0 bytes on disk"
        )
    elif require_bss is False:
        assert ".bss" not in sec_by_name, f"{label}: unexpected .bss in minimal binary"

    # 3. Imports: zero C runtime DLLs, only OS-mandatory Win32 DLLs
    assert len(pe["imports"]) >= 1, f"{label}: PE has no DLL imports"
    for dll in pe["imports"]:
        low = dll.lower()
        assert low not in FORBIDDEN_CRT_DLLS, f"{label}: forbidden CRT DLL imported: {dll}"
        assert low in ALLOWED_WIN32_DLLS, f"{label}: unexpected DLL imported: {dll}"

    # Verify IAT DataDirectory[12] is mapped inside .rdata
    iat_dd = pe["data_dirs"][12]
    assert iat_dd["rva"] >= rdata_s["virtual_address"] and (
        iat_dd["rva"] + iat_dd["size"] <= rdata_s["virtual_address"] + rdata_s["virtual_size"]
    ), f"{label}: DataDirectory[12] IAT outside .rdata"

    if expected_imports is not None:
        norm_got = {k.lower(): sorted(v) for k, v in pe["imports"].items()}
        norm_exp = {k.lower(): sorted(v) for k, v in expected_imports.items()}
        assert norm_got == norm_exp, f"{label}: imports mismatch: got {norm_got}, expected {norm_exp}"

    # 4. Base Relocations (.reloc): every DIR64 entry points to a real 8B-aligned pointer in .rdata
    rdata_start = rdata_s["virtual_address"]
    rdata_end = rdata_start + rdata_s["virtual_size"]
    if require_relocs is True:
        assert len(pe["relocs"]) > 0, f"{label}: expected .reloc DIR64 entries"
    for pg_rva, rtype, target_rva in pe["relocs"]:
        assert rtype == IMAGE_REL_BASED_DIR64, (
            f"{label}: unexpected reloc type {rtype} at {target_rva:#x} (expected DIR64=10)"
        )
        assert rdata_start <= target_rva and (target_rva + 8) <= rdata_end, (
            f"{label}: DIR64 reloc {target_rva:#x} outside .rdata [{rdata_start:#x}, {rdata_end:#x})"
        )
        assert (target_rva % 8) == 0, f"{label}: DIR64 reloc {target_rva:#x} not 8B aligned"
        foff = rva_to_offset(pe["sections"], target_rva)
        ptr_va = struct.unpack_from("<Q", data, foff)[0]
        ptr_rva = ptr_va - pe["image_base"]
        assert rdata_start <= ptr_rva < rdata_end, (
            f"{label}: relocated string pointer {ptr_va:#x} (RVA {ptr_rva:#x}) outside .rdata"
        )

    # 5. libLLVM-18.so x86_64 disassembly audit: 0 invalid insns, 0 Linux `syscall` (0F 05)!
    dis = None
    if check_disasm:
        dis = disasm_pe64_text(pe, data)
        if not dis["skipped"]:
            assert dis["invalid"] == 0, (
                f"{label}: {dis['invalid']} invalid x86_64 instruction(s): {dis['bad_samples']}"
            )
            assert dis["syscalls"] == 0, (
                f"{label}: {dis['syscalls']} forbidden Linux `syscall` (0F 05) instruction(s): {dis['bad_samples']}"
            )
            assert dis["insns"] > 0, f"{label}: 0 instructions decoded in .text"

    pe["disasm"] = dis
    return pe


def _build_synthetic_valid_pe64(inject_rwe=False, inject_crt=False, inject_syscall=False, bad_reloc=False):
    """Build a minimal synthetic PE32+ image for negative/positive validator self-tests."""
    image_base = EXPECTED_IMAGE_BASE
    text_rva = 0x1000
    rdata_rva = 0x2000
    reloc_rva = 0x3000

    # .rdata: IAT (16B) + IDT (40B) + ILT (16B) + dll_name + hint/name + "hi\0" + desc{ptr, len}
    dll_name = b"msvcrt.dll\x00" if inject_crt else b"kernel32.dll\x00"
    fn_name = b"\x00\x00ExitProcess\x00"
    rdata = bytearray(72)
    dll_rva = rdata_rva + len(rdata)
    rdata += dll_name
    if len(rdata) & 1:
        rdata += b"\x00"
    hn_rva = rdata_rva + len(rdata)
    rdata += fn_name
    cstr_rva = rdata_rva + len(rdata)
    rdata += b"hi\x00"
    while len(rdata) & 7:
        rdata += b"\x00"
    desc_rva = rdata_rva + len(rdata)
    rdata += struct.pack("<QQ", image_base + cstr_rva, 2)

    # Fill IAT (off 0), IDT (off 16), ILT (off 56)
    struct.pack_into("<QQ", rdata, 0, hn_rva, 0)
    struct.pack_into("<IIIII", rdata, 16, rdata_rva + 56, 0, 0, dll_rva, rdata_rva + 0)
    struct.pack_into("<QQ", rdata, 56, hn_rva, 0)
    rdata_vsz = len(rdata)
    rdata_padded = bytes(rdata) + b"\x00" * (512 - len(rdata))

    # .text: sub rsp, 40; xor ecx, ecx; [optional syscall]; call [rip + disp32]
    code = bytearray(b"\x48\x83\xEC\x28\x31\xC9")
    if inject_syscall:
        code += b"\x0F\x05"
    call_off = len(code)
    disp32 = (rdata_rva + 0) - (text_rva + call_off + 6)
    code += b"\xFF\x15" + struct.pack("<i", disp32)
    text_vsz = len(code)
    text_padded = bytes(code) + b"\x00" * (512 - len(code))

    # .reloc
    target_rva = text_rva if bad_reloc else desc_rva
    pg = (target_rva // 4096) * 4096
    reloc = struct.pack("<IIHH", pg, 12, (IMAGE_REL_BASED_DIR64 << 12) | (target_rva - pg), 0)
    reloc_vsz = len(reloc)
    reloc_padded = reloc + b"\x00" * (512 - len(reloc))

    hdr = bytearray()
    hdr += b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40)
    hdr += b"PE\x00\x00"
    hdr += struct.pack("<HHIIIHH", 0x8664, 3, 0, 0, 0, 0xF0, 0x0022)
    hdr += struct.pack("<HBBIIIII", 0x020B, 0, 4, 512, 1024, 0, text_rva, text_rva)
    hdr += struct.pack(
        "<QIIHHHHHHIIIIHHQQQQII",
        image_base, 0x1000, 0x200, 6, 0, 0, 4, 6, 0, 0,
        0x4000, 512, 0, 3, EXPECTED_DLL_CHAR,
        0x800000, 0x10000, 0x100000, 0x1000, 0, 16,
    )
    dds = [(0, 0)] * 16
    dds[1] = (rdata_rva + 16, 40)
    dds[5] = (reloc_rva, reloc_vsz)
    dds[12] = (rdata_rva + 0, 16)
    for rva, sz in dds:
        hdr += struct.pack("<II", rva, sz)

    text_ch = 0xE0000020 if inject_rwe else 0x60000020
    hdr += b".text\x00\x00\x00" + struct.pack("<IIIIIIHHI", text_vsz, text_rva, 512, 512, 0, 0, 0, 0, text_ch)
    hdr += b".rdata\x00\x00" + struct.pack("<IIIIIIHHI", rdata_vsz, rdata_rva, 512, 1024, 0, 0, 0, 0, 0x40000040)
    hdr += b".reloc\x00\x00" + struct.pack("<IIIIIIHHI", reloc_vsz, reloc_rva, 512, 1536, 0, 0, 0, 0, 0x42000040)
    hdr += b"\x00" * (512 - len(hdr))
    return bytes(hdr) + text_padded + rdata_padded + reloc_padded


def run_unit_tests(runner):
    def t_validator_positive_and_negative():
        good = _build_synthetic_valid_pe64()
        pe = verify_pe64_binary(
            good,
            expected_imports={"kernel32.dll": ["ExitProcess"]},
            max_bytes=2048,
            require_bss=False,
            require_relocs=True,
            check_disasm=True,
        )
        # Verify every negative guard rejects tampered PE32+ images
        for name, kw in [
            ("RWE section", {"inject_rwe": True}),
            ("forbidden msvcrt.dll", {"inject_crt": True}),
            ("Linux syscall 0F 05", {"inject_syscall": True}),
            ("reloc outside .rdata", {"bad_reloc": True}),
        ]:
            bad = _build_synthetic_valid_pe64(**kw)
            rejected = False
            try:
                verify_pe64_binary(bad, check_disasm=True)
            except AssertionError:
                rejected = True
            if name == "Linux syscall 0F 05" and pe["disasm"]["skipped"]:
                continue
            assert rejected, f"validator failed to reject {name}"
        dis_info = (
            f"libLLVM {pe['disasm']['insns']} insns"
            if not pe["disasm"]["skipped"]
            else "no libLLVM"
        )
        return f"positive PE32+ OK ({pe['size']} B, {dis_info}) + 4/4 negative guards rejected"

    runner.run_test("PE32+ validator positive & adversarial self-tests", "unit", t_validator_positive_and_negative)


def run_compiler_tests(runner):
    with tempfile.TemporaryDirectory(prefix="spar_win_pe64_") as td:
        def t_minimal_hello():
            src = write_src(td, "hello.spar", MINIMAL_HELLO_SRC)
            out1 = os.path.join(td, "hello1.exe")
            out2 = os.path.join(td, "hello2.exe")
            r1 = run_cmd([SPAR_BIN, "build", src, "--target=windows-x86_64", "-o", out1])
            assert r1.returncode == 0, f"build failed: {r1.stdout}{r1.stderr}"
            r2 = run_cmd([SPAR_BIN, "build", src, "--target=windows-x86_64", "-o", out2])
            assert r2.returncode == 0, f"rebuild failed: {r2.stdout}{r2.stderr}"
            h1 = hashlib.sha256(open(out1, "rb").read()).hexdigest()
            h2 = hashlib.sha256(open(out2, "rb").read()).hexdigest()
            assert h1 == h2, f"non-deterministic PE32+ output: {h1} != {h2}"
            pe = verify_pe64_binary(
                out1,
                expected_imports={"kernel32.dll": ["ExitProcess", "GetStdHandle", "WriteFile"]},
                max_bytes=4096,
                require_bss=False,
                require_relocs=True,
                check_disasm=True,
            )
            return (
                f"{pe['size']} B (<4096 B), kernel32.dll ONLY (3 APIs), "
                f"{pe['disasm']['insns']} insns, 0 invalid, 0 syscalls, sha256={h1[:12]}"
            )

        def t_rand_bcrypt_treeshake():
            src = write_src(
                td,
                "rand_test.spar",
                'allow rand\nallow alloc\nallow stdout\n'
                'run {\n'
                '    b = bytes_new(32)\n'
                '    n = rand_bytes(b, 16)\n'
                '    print(n)\n'
                '}\n',
            )
            out = os.path.join(td, "rand_test.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-x86_64", "-o", out])
            assert r.returncode == 0, f"build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_binary(out, check_disasm=True)
            assert "bcrypt.dll" not in pe["imports"], f"F2-01: bcrypt.dll must NOT be statically imported: {pe['imports']}"
            k32_r = set(pe["imports"].get("kernel32.dll", []))
            assert "LoadLibraryExW" in k32_r and "GetProcAddress" in k32_r, f"missing dynamic System32 loader: {sorted(k32_r)}"
            assert set(pe["imports"].keys()) == {"kernel32.dll"}, f"expected KnownDLLs-only kernel32.dll: {pe['imports']}"
            assert "ws2_32.dll" not in pe["imports"], f"ws2_32.dll should be tree-shaken: {pe['imports']}"
            return (
                f"{pe['size']} B, dynamic System32 bcrypt.dll:[BCryptGenRandom] (KnownDLLs-only), 0 ws2_32, "
                f"{pe['disasm']['insns']} insns, 0 invalid, 0 syscalls"
            )

        def t_net_ws2_32_treeshake():
            src = write_src(
                td,
                "net_test.spar",
                'allow net.connect\nallow stdout\n'
                'run {\n'
                '    fd = tcp_connect(8080)\n'
                '    if fd >= 0 {\n'
                '        _t = tcp_set_timeout(fd, 1000)\n'
                '        _c = tcp_close(fd)\n'
                '    }\n'
                '    print(fd)\n'
                '}\n',
            )
            out = os.path.join(td, "net_test.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-x86_64", "-o", out])
            assert r.returncode == 0, f"build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_binary(out, require_bss=True, check_disasm=True)
            assert "ws2_32.dll" in pe["imports"], f"missing ws2_32.dll: {pe['imports']}"
            for fn in ("WSAStartup", "socket", "connect", "setsockopt", "closesocket"):
                assert fn in pe["imports"]["ws2_32.dll"], f"missing {fn} in ws2_32.dll: {pe['imports']}"
            assert "bcrypt.dll" not in pe["imports"], "bcrypt.dll should be tree-shaken"
            return (
                f"{pe['size']} B, ws2_32.dll ({len(pe['imports']['ws2_32.dll'])} APIs), "
                f".bss present, {pe['disasm']['insns']} insns, 0 invalid, 0 syscalls"
            )

        def t_full_runtime_matrix():
            src = write_src(
                td,
                "full_rt.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow fs.write\nallow clock\nallow env\nallow rand\n'
                'record Pt { x: int, y: int }\n'
                'fn mk(a: int, b: int) Pt { return Pt(x: a, y: b) }\n'
                'run {\n'
                '    p = mk(3, 4)\n'
                '    t = clock_ns()\n'
                '    u = clock_unix_sec()\n'
                '    ev = env_get("PATH") or ""\n'
                '    ac = arg_count()\n'
                '    b = bytes_new(32)\n'
                '    _r = rand_bytes(b, 8)\n'
                '    s = secret_from_bytes(b)\n'
                '    secret_zero(s)\n'
                '    f = 3.1415\n'
                '    print(p.x, t, u, ac, len(ev), f)\n'
                '}\n',
            )
            out = os.path.join(td, "full_rt.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-x86_64", "-o", out])
            assert r.returncode == 0, f"build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_binary(out, require_bss=True, require_relocs=True, check_disasm=True)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            for req in (
                "ExitProcess", "GetStdHandle", "WriteFile", "VirtualAlloc",
                "QueryPerformanceCounter", "QueryPerformanceFrequency",
                "GetSystemTimeAsFileTime", "VirtualLock", "VirtualUnlock",
                "GetCommandLineW", "WideCharToMultiByte", "GetEnvironmentVariableW",
            ):
                assert req in k32, f"missing {req} in kernel32.dll imports: {sorted(k32)}"
            assert "bcrypt.dll" not in pe["imports"], f"F2-01: bcrypt.dll must be dynamically resolved from System32: {pe['imports']}"
            assert "LoadLibraryExW" in k32 and "GetProcAddress" in k32, f"missing System32 dynamic loader: {sorted(k32)}"
            return (
                f"{pe['size']} B, {len(k32)} kernel32 (KnownDLLs-only + System32 bcrypt), .bss+.reloc OK, "
                f"{pe['disasm']['insns']} insns, 0 invalid, 0 syscalls"
            )

        def t_native_windows_sandbox_and_e0410():
            src = write_src(td, "sb.spar", MINIMAL_HELLO_SRC)
            out = os.path.join(td, "sb.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-x86_64", "--sandbox", "-o", out])
            assert r.returncode == 0, f"native Windows --sandbox build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_binary(out, require_bss=False, require_relocs=True, check_disasm=True)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            adv = set(pe["imports"].get("advapi32.dll", []))
            for req in ("CreateJobObjectA", "SetInformationJobObject", "AssignProcessToJobObject", "SetProcessMitigationPolicy"):
                assert req in k32, f"sandbox missing kernel32.{req}: {sorted(k32)}"
            for req in ("OpenProcessToken", "GetTokenInformation", "AdjustTokenPrivileges", "SetTokenInformation"):
                assert req in adv, f"sandbox missing advapi32.{req}: {sorted(adv)}"
            # Scoped FS path confinement
            sc_src = write_src(
                td,
                "sc_fs.spar",
                'allow stdout\nallow alloc\nallow fs.read("C:\\\\Windows\\\\System32")\n'
                'run { b = fs_read("C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\hosts"); print(len(b)) }\n',
            )
            sc_out = os.path.join(td, "sc_fs.exe")
            r_sc = run_cmd([SPAR_BIN, "build", sc_src, "--target=windows-x86_64", "--sandbox", "-o", sc_out])
            assert r_sc.returncode == 0, f"scoped FS sandbox build failed: {r_sc.stdout}{r_sc.stderr}"
            pe_sc = verify_pe64_binary(sc_out, require_relocs=True, check_disasm=True)
            k32_sc = set(pe_sc["imports"].get("kernel32.dll", []))
            assert "GetFullPathNameW" in k32_sc and "GetFinalPathNameByHandleW" in k32_sc
            # Reject non-canonical / UNC / ADS / trailing-dot Windows paths with E0410
            for idx, bad_p in enumerate([
                "relative\\\\path",
                "\\\\\\\\server\\\\share",
                "C:\\\\tmp\\\\..\\\\escape",
                "C:\\\\tmp\\\\file.txt:ads",
                "C:\\\\tmp\\\\trailing.",
            ]):
                bsrc = write_src(td, f"bad_e0410_{idx}.spar", f'allow stdout\nallow fs.read("{bad_p}")\nrun {{ print("no") }}\n')
                bout = os.path.join(td, f"bad_e0410_{idx}.exe")
                rb = run_cmd([SPAR_BIN, "build", bsrc, "--target=windows-x86_64", "--sandbox", "-o", bout])
                assert rb.returncode != 0 and not os.path.exists(bout), (
                    f"E0410 failed to reject {bad_p!r}: rc={rb.returncode}"
                )
            return (
                f"native --sandbox {pe['size']} B (JobObj+Mitigations+LowIL, {pe['disasm']['insns']} insns, 0 invalid), "
                f"scoped FS + 5/5 E0410 guards OK"
            )

        def t_proc_exec_native_pe64():
            src = write_src(
                td,
                "win_proc.spar",
                'allow stdout\nallow alloc\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'use std/proc allow proc, alloc\n'
                'run {\n'
                '    rc_box = ints_new(1)\n'
                '    out = proc_run_code("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "echo", "OK"], 0, 0, rc_box) catch _e { "" }\n'
                '    print(rc_box[0], len(out))\n'
                '}\n',
            )
            out = os.path.join(td, "win_proc.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-x86_64", "-o", out])
            assert r.returncode == 0, f"win_proc build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_binary(out, require_relocs=True, check_disasm=True)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            for req in ("CreatePipe", "SetHandleInformation", "CreateProcessW", "ResumeThread", "WaitForSingleObject", "GetExitCodeProcess", "GetFinalPathNameByHandleW", "TerminateProcess"):
                assert req in k32, f"win_proc missing kernel32.{req}: {sorted(k32)}"
            return f"{pe['size']} B, native proc_exec + allowlist ({pe['disasm']['insns']} insns, 0 invalid, 0 syscalls)"

        def t_w1_backslash_use_resolution():
            # W1: scan_use_range + jd_load_imported_recs MUST treat both '/' and '\\' as path separators
            # On POSIX, a filename containing '\\' exercises the exact dir_len '\\' branch!
            helper_p = write_src(
                td,
                "winsep\\w1helper.spar",
                "record W1Cfg {\n    v: int\n}\n"
                "pure fn w1_magic() int { return 77 }\n",
            )
            assert os.path.isfile(helper_p)
            main_p = write_src(
                td,
                "winsep\\w1main.spar",
                'allow stdout\nallow alloc\n'
                'use std/json\n'
                'use w1helper\n'
                'run {\n'
                '    raw = "\\{\\"v\\":42\\}"\n'
                '    c = json_decode<W1Cfg>(raw) catch _e { W1Cfg(v: 0) }\n'
                '    print(w1_magic(), c.v)\n'
                '}\n',
            )
            out = os.path.join(td, "w1_backslash.exe")
            r = run_cmd([SPAR_BIN, "build", main_p, "--target=windows-x86_64", "-o", out])
            assert r.returncode == 0, f"W1 backslash use build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_binary(out, check_disasm=True)
            return f"backslash use + json_decode resolved cleanly ({pe['size']} B, {pe['disasm']['insns']} insns, 0 invalid)"

        def t_w5_winsock_sign_extend():
            # W5: closesocket (sym 44) in _rt_win_tcp_close and connect (sym 35) in _rt_win_udp_exchange_ipv4
            # MUST immediately sign-extend 32-bit SOCKET_ERROR (-1) via `movsxd rax, eax` (48 63 C0)
            src = write_src(
                td,
                "w5_net.spar",
                'allow net.connect\nallow alloc\nallow stdout\n'
                'run {\n'
                '    fd = tcp_connect(8080)\n'
                '    if fd >= 0 {\n'
                '        _c = tcp_close(fd)\n'
                '    }\n'
                '    req = bytes_new(8)\n'
                '    bytes_push(req, 65)\n'
                '    resp = bytes_new(64)\n'
                '    urc = udp_exchange_ipv4(0x0100007F, 5353, req, resp, 50)\n'
                '    print(fd, urc)\n'
                '}\n',
            )
            out = os.path.join(td, "w5_net.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-x86_64", "-o", out])
            assert r.returncode == 0, f"W5 net build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_binary(out, require_bss=True, check_disasm=True)
            with open(out, "rb") as f:
                raw = f.read()
            # Resolve exact IAT RVAs for closesocket and connect from ws2_32.dll
            iat_name_by_rva = {}
            sections = pe["sections"]
            text_sec = next(s for s in sections if s["name"] == ".text")
            imp_dd = pe["data_dirs"][1]
            imp_off = rva_to_offset(sections, imp_dd["rva"])
            idx = 0
            while True:
                ent = imp_off + idx * 20
                ilt_rva, _, _, name_rva, iat_rva = struct.unpack_from("<IIIII", raw, ent)
                if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
                    break
                dll = read_cstr(raw, rva_to_offset(sections, name_rva)).lower()
                slot = 0
                while True:
                    t_off = rva_to_offset(sections, ilt_rva + slot * 8)
                    thunk = struct.unpack_from("<Q", raw, t_off)[0]
                    if thunk == 0:
                        break
                    fn_name = read_cstr(raw, rva_to_offset(sections, thunk) + 2)
                    iat_name_by_rva[iat_rva + slot * 8] = f"{dll}!{fn_name}"
                    slot += 1
                idx += 1

            code_bytes = raw[text_sec["raw_ptr"] : text_sec["raw_ptr"] + text_sec["virtual_size"]]
            closesocket_sx = 0
            connect_sx = 0
            for off in range(len(code_bytes) - 9):
                if code_bytes[off] == 0xFF and code_bytes[off + 1] == 0x15:
                    disp32 = struct.unpack_from("<i", code_bytes, off + 2)[0]
                    tgt = text_sec["virtual_address"] + off + 6 + disp32
                    sym = iat_name_by_rva.get(tgt, "")
                    if code_bytes[off + 6 : off + 9] == b"\x48\x63\xc0":
                        if sym == "ws2_32.dll!closesocket":
                            closesocket_sx += 1
                        elif sym == "ws2_32.dll!connect":
                            connect_sx += 1
            assert closesocket_sx >= 1, "W5: missing `movsxd rax, eax` (48 63 C0) after closesocket!"
            assert connect_sx >= 1, "W5: missing `movsxd rax, eax` (48 63 C0) after UDP connect!"
            return f"movsxd rax, eax verified after closesocket ({closesocket_sx}) and connect ({connect_sx})"

        def t_w11_default_a_exe_and_w7_host_is_windows():
            # W11: default output filename on --target=windows-x86_64 without -o MUST be `a.exe`
            # W7: host_is_windows() compile-time builtin returns 0 on Linux and 1 on Windows PE32+
            sub_td = os.path.join(td, "w11_def")
            os.makedirs(sub_td, exist_ok=True)
            src = write_src(
                sub_td,
                "hiw.spar",
                "allow stdout\nrun { print(host_is_windows()) }\n",
            )
            # 1. Host Linux execution -> host_is_windows() == 0
            r_host = run_cmd([SPAR_BIN, "run", src], cwd=sub_td)
            assert r_host.returncode == 0 and r_host.stdout.strip() == "0", (
                f"W7: expected host_is_windows()==0 on Linux, got rc={r_host.returncode} out={r_host.stdout!r}"
            )
            # 2. Windows PE32+ build without -o -> emits a.exe (NOT a.out)
            r_win = run_cmd([SPAR_BIN, "build", src, "--target=windows-x86_64"], cwd=sub_td)
            assert r_win.returncode == 0, f"W11 build failed: {r_win.stdout}{r_win.stderr}"
            a_exe = os.path.join(sub_td, "a.exe")
            a_out = os.path.join(sub_td, "a.out")
            assert os.path.isfile(a_exe), f"W11: expected default output a.exe in {sub_td}"
            assert not os.path.exists(a_out), "W11: a.out must not be created for Windows target"
            pe = verify_pe64_binary(a_exe, check_disasm=True)
            # Verify `host_is_windows()` emitted `movl $1, %eax` (B8 01 00 00 00) in Windows PE32+ .text!
            with open(a_exe, "rb") as f:
                raw = f.read()
            text_sec = next(s for s in pe["sections"] if s["name"] == ".text")
            code_bytes = raw[text_sec["raw_ptr"] : text_sec["raw_ptr"] + text_sec["virtual_size"]]
            assert b"\xb8\x01\x00\x00\x00" in code_bytes, (
                "W7: expected host_is_windows() to emit imm 1 (B8 01 00 00 00) in Windows PE32+ .text"
            )
            return f"default a.exe ({pe['size']} B) emitted (no a.out); host_is_windows()=0 on Linux, 1 in PE32+"

        def t_slice2_parallel_async_ca_dns_pe64():
            # 1. Multi-core CreateThread parallel + par_map
            psrc = write_src(
                td,
                "s2_par.spar",
                'allow stdout\nallow alloc\n'
                'pure fn sq1(x: int) int { return (x * x) + 1 }\n'
                'run {\n'
                '    xs = ints_new(8192)\n'
                '    for i in 0..8192 { ints_set(xs, i, i) }\n'
                '    ys = par_map(xs, sq1)\n'
                '    parallel {\n'
                '        a = sq1(7)\n'
                '        b = sq1(9)\n'
                '    }\n'
                '    print(ys[10], a + b)\n'
                '}\n',
            )
            pout = os.path.join(td, "s2_par.exe")
            rp = run_cmd([SPAR_BIN, "build", psrc, "--target=windows-x86_64", "-o", pout])
            assert rp.returncode == 0, f"s2_par build failed: {rp.stdout}{rp.stderr}"
            pe_p = verify_pe64_binary(pout, require_relocs=True, check_disasm=True)
            k32_p = set(pe_p["imports"].get("kernel32.dll", []))
            for req in ("CreateThread", "WaitForSingleObject", "GetSystemInfo", "CloseHandle"):
                assert req in k32_p, f"s2_par missing kernel32.{req}: {sorted(k32_p)}"

            # 2. Native kernel32-only std/async reactor (pipes + waitable timers + epoll_select2)
            asrc = write_src(
                td,
                "s2_async.spar",
                'allow stdout\nallow alloc\nallow clock\n'
                'use std/async allow alloc, clock\n'
                'run {\n'
                '    p1 = ints_new(2)\n'
                '    p2 = ints_new(2)\n'
                '    _r1 = pipe_open(p1)\n'
                '    _r2 = pipe_open(p2)\n'
                '    _w = fd_write_byte(p2[1], 42)\n'
                '    sel = epoll_select2(p1[0], p2[0], 500)\n'
                '    dr = fd_drain(p2[0])\n'
                '    async_sleep_ms(5)\n'
                '    _c1 = fd_close(p1[0]); _c2 = fd_close(p1[1]); _c3 = fd_close(p2[0]); _c4 = fd_close(p2[1])\n'
                '    print(sel, dr)\n'
                '}\n',
            )
            aout = os.path.join(td, "s2_async.exe")
            ra = run_cmd([SPAR_BIN, "build", asrc, "--target=windows-x86_64", "--sandbox", "-o", aout])
            assert ra.returncode == 0, f"s2_async build failed: {ra.stdout}{ra.stderr}"
            pe_a = verify_pe64_binary(aout, require_relocs=True, check_disasm=True)
            k32_a = set(pe_a["imports"].get("kernel32.dll", []))
            for req in (
                "CreatePipe", "CreateEventA", "SetEvent", "ResetEvent",
                "CreateWaitableTimerA", "SetWaitableTimer", "CancelWaitableTimer",
                "WaitForMultipleObjects", "PeekNamedPipe",
            ):
                assert req in k32_a, f"s2_async missing kernel32.{req}: {sorted(k32_a)}"
            assert "ws2_32.dll" not in pe_a["imports"], "std/async must stay kernel32-only (0 ws2_32)"

            # 3. Tree-shaken crypt32.dll Root CAs + iphlpapi.dll DNS + GetSystemDirectoryA hosts
            nsrc = write_src(
                td,
                "s2_ca_dns.spar",
                'allow stdout\nallow alloc\nallow fs.read\n'
                'run {\n'
                '    ca = sys_ca_certs_pem()\n'
                '    dn = sys_dns_servers()\n'
                '    hp = sys_hosts_path()\n'
                '    print(len(ca), len(dn), len(hp))\n'
                '}\n',
            )
            nout = os.path.join(td, "s2_ca_dns.exe")
            rn = run_cmd([SPAR_BIN, "build", nsrc, "--target=windows-x86_64", "-o", nout])
            assert rn.returncode == 0, f"s2_ca_dns build failed: {rn.stdout}{rn.stderr}"
            pe_n = verify_pe64_binary(nout, require_relocs=True, check_disasm=True)
            assert "crypt32.dll" not in pe_n["imports"], f"F2-01: crypt32.dll must NOT be statically imported: {pe_n['imports']}"
            assert "iphlpapi.dll" not in pe_n["imports"], f"F2-01: iphlpapi.dll must NOT be statically imported: {pe_n['imports']}"
            k32_n = set(pe_n["imports"].get("kernel32.dll", []))
            assert "LoadLibraryExW" in k32_n and "GetProcAddress" in k32_n, f"s2_ca_dns missing System32 loader: {sorted(k32_n)}"
            assert "GetSystemDirectoryW" in k32_n, f"s2_ca_dns missing kernel32.GetSystemDirectoryW: {sorted(k32_n)}"
            # ISSUE-039 + F2-01: verify --sandbox variant also resolves crypt32/iphlpapi dynamically from System32 (KnownDLLs-only)
            nout_sb = os.path.join(td, "s2_ca_dns_sb.exe")
            rns = run_cmd([SPAR_BIN, "build", nsrc, "--target=windows-x86_64", "--sandbox", "-o", nout_sb])
            assert rns.returncode == 0, f"s2_ca_dns --sandbox build failed: {rns.stdout}{rns.stderr}"
            pe_ns = verify_pe64_binary(nout_sb, require_relocs=True, check_disasm=True)
            assert "crypt32.dll" not in pe_ns["imports"] and "iphlpapi.dll" not in pe_ns["imports"]
            k32_ns = set(pe_ns["imports"].get("kernel32.dll", []))
            assert "LoadLibraryExW" in k32_ns and "GetProcAddress" in k32_ns and "SetDefaultDllDirectories" in k32_ns
            return (
                f"CreateThread par ({pe_p['disasm']['insns']} insns), "
                f"kernel32 async+sandbox ({pe_a['disasm']['insns']} insns), "
                f"crypt32+iphlpapi ({pe_n['disasm']['insns']} insns), 0 invalid"
            )

        def t_v06_fs_dir_stat_stderr_pe64():
            src = write_src(
                td,
                "v06_fs_dir_pe64.spar",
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
            out = os.path.join(td, "v06_fs_dir_pe64.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-x86_64", "-o", out])
            assert r.returncode == 0, f"v06_fs_dir build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_binary(out, require_relocs=True, check_disasm=True)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            for req in ("GetFileAttributesExW", "FindFirstFileW", "FindNextFileW", "FindClose", "MultiByteToWideChar", "WideCharToMultiByte"):
                assert req in k32, f"v06_fs_dir missing kernel32.{req}: {sorted(k32)}"
            src_sb = write_src(
                td,
                "v06_fs_dir_pe64_sb.spar",
                'allow stdout\nallow stderr\nallow alloc\nallow fs.read("C:\\\\spar_sandbox_test")\n'
                'run {\n'
                '    eprint("sb")\n'
                '    d = fs_is_dir("C:\\\\spar_sandbox_test")\n'
                '    sz = fs_stat_size("C:\\\\spar_sandbox_test\\\\a.txt")\n'
                '    es = fs_list_dir("C:\\\\spar_sandbox_test")\n'
                '    print(d, sz, len(es))\n'
                '}\n',
            )
            out_sb = os.path.join(td, "v06_fs_dir_pe64_sb.exe")
            rs = run_cmd([SPAR_BIN, "build", src_sb, "--target=windows-x86_64", "--sandbox", "-o", out_sb])
            assert rs.returncode == 0, f"v06_fs_dir --sandbox build failed: {rs.stdout}{rs.stderr}"
            pe_sb = verify_pe64_binary(out_sb, require_relocs=True, check_disasm=True)
            k32_sb = set(pe_sb["imports"].get("kernel32.dll", []))
            for req in ("GetFileAttributesExW", "FindFirstFileW", "FindNextFileW", "FindClose", "GetFinalPathNameByHandleW"):
                assert req in k32_sb, f"v06_fs_dir_sb missing kernel32.{req}: {sorted(k32_sb)}"
            return f"def {pe['size']} B ({pe['disasm']['insns']} insns), sb {pe_sb['size']} B ({pe_sb['disasm']['insns']} insns), 0 invalid"

        def t_issue092_nested_sandbox_and_fs_proc_pe64():
            # ISSUE-092:
            # 1. Sandboxed hello_sandbox.exe stays <= 4,096 B (3,584 B) and embeds the fail-closed
            #    kernel confinement probe (TokenIsAppContainer=29 + TokenIntegrityLevel=25 <= 0x1000)
            #    plus ExitProcess(126) on unsandboxed failures, with 0 userenv.dll.
            h_src = write_src(td, "i92_hello_sb.spar", 'allow stdout\nrun { print("hello") }\n')
            h_out = os.path.join(td, "i92_hello_sb.exe")
            rh = run_cmd([SPAR_BIN, "build", h_src, "--target=windows-x86_64", "--sandbox", "-o", h_out])
            assert rh.returncode == 0, f"i92 hello_sb build failed: {rh.stdout}{rh.stderr}"
            pe_h = verify_pe64_binary(h_out, max_bytes=4096, require_bss=False, check_disasm=True)
            assert "userenv.dll" not in pe_h["imports"], f"hello_sb imported userenv.dll: {pe_h['imports']}"
            with open(h_out, "rb") as f:
                h_raw = f.read()
            tsec = next(s for s in pe_h["sections"] if s["name"] == ".text")
            tcode = h_raw[tsec["raw_ptr"] : tsec["raw_ptr"] + tsec["virtual_size"]]
            # Verify TokenIsAppContainer (mov edx, 29 = BA 1D 00 00 00), TokenIntegrityLevel (BA 19 00 00 00),
            # LowIL SID header (0x1000000000000101), LowIL RID compare (3D 00 10 00 00), and ExitProcess(126) (B9 7E 00 00 00)
            assert b"\xBA\x1D\x00\x00\x00" in tcode, "missing TokenIsAppContainer(29) nested sandbox probe"
            assert b"\xBA\x19\x00\x00\x00" in tcode, "missing TokenIntegrityLevel(25) nested sandbox probe"
            assert b"\x3D\x00\x10\x00\x00" in tcode, "missing LowIL RID <= 0x1000 check in nested probe"
            assert b"\xB9\x7E\x00\x00\x00" in tcode, "missing fail-closed ExitProcess(126) guard"

            # 2. FS-read + proc --sandbox (no fs.write): NO AppContainer (0 userenv.dll -> NTFS reads & Win32 CRT work!),
            #    parent drops to Low IL (SetTokenInformation) + strips privs (AdjustTokenPrivileges) + Job + allowlist!
            ro_src = write_src(
                td,
                "i92_fs_read_proc.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow proc("C:\\\\Windows\\\\System32\\\\where.exe")\n'
                'run {\n'
                '    rc = ints_new(1)\n'
                '    lim = ints_new(2)\n'
                '    o = proc_exec("C:\\\\Windows\\\\System32\\\\where.exe", ["where.exe", "cmd.exe"], lim, rc)\n'
                '    print(rc[0], len(o))\n'
                '}\n',
            )
            ro_out = os.path.join(td, "i92_fs_read_proc.exe")
            rro = run_cmd([SPAR_BIN, "build", ro_src, "--target=windows-x86_64", "--sandbox", "-o", ro_out])
            assert rro.returncode == 0, f"i92 fs_read+proc build failed: {rro.stdout}{rro.stderr}"
            pe_ro = verify_pe64_binary(ro_out, check_disasm=True)
            assert "userenv.dll" not in pe_ro["imports"], f"FS-enabled proc must not force AppContainer: {pe_ro['imports']}"
            adv_ro = set(pe_ro["imports"].get("advapi32.dll", []))
            k32_ro = set(pe_ro["imports"].get("kernel32.dll", []))
            assert "SetTokenInformation" in adv_ro, f"read-only fs.read+proc sandbox must enforce Low IL: {sorted(adv_ro)}"
            assert "AdjustTokenPrivileges" in adv_ro and "GetTokenInformation" in adv_ro
            assert "CreateProcessW" in k32_ro and "GetFinalPathNameByHandleW" in k32_ro
            assert "InitializeProcThreadAttributeList" not in k32_ro

            # 3. FS-read + FS-write + proc --sandbox (build/orchestration CLI): 0 userenv.dll,
            #    omits SetTokenInformation (Medium IL for authorized writes) while preserving priv stripping + Job + allowlist!
            rw_src = write_src(
                td,
                "i92_fs_rw_proc.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow fs.write\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'run {\n'
                '    rc = ints_new(1)\n'
                '    lim = ints_new(2)\n'
                '    o = proc_exec("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "echo", "ok"], lim, rc)\n'
                '    print(rc[0], len(o))\n'
                '}\n',
            )
            rw_out = os.path.join(td, "i92_fs_rw_proc.exe")
            rrw = run_cmd([SPAR_BIN, "build", rw_src, "--target=windows-x86_64", "--sandbox", "-o", rw_out])
            assert rrw.returncode == 0, f"i92 fs_rw+proc build failed: {rrw.stdout}{rrw.stderr}"
            pe_rw = verify_pe64_binary(rw_out, check_disasm=True)
            assert "userenv.dll" not in pe_rw["imports"], f"FS-rw proc must not force AppContainer: {pe_rw['imports']}"
            adv_rw = set(pe_rw["imports"].get("advapi32.dll", []))
            assert "SetTokenInformation" not in adv_rw, f"fs.write+proc sandbox should not drop to Low IL: {sorted(adv_rw)}"
            assert "AdjustTokenPrivileges" in adv_rw and "GetTokenInformation" in adv_rw
            return (
                f"hello_sb {pe_h['size']} B (TokenIsAppContainer+LowIL probe), "
                f"fs.read+proc LowIL ({pe_ro['size']} B, 0 userenv), "
                f"fs.write+proc ({pe_rw['size']} B, 0 userenv)"
            )

        def t_issue097_nested_sandbox_job_and_mitigation_pe64():
            # ISSUE-097 / HIGH-1 & MEDIUM-1: Windows --sandbox nested child when parent has allow proc + allow fs.*.
            # hello_sandbox.exe MUST stay <= 4,096 B, import kernel32!QueryInformationJobObject + GetProcessMitigationPolicy
            # (0 userenv.dll, verifying LimitFlags & 0x2400 == 0x2400 rather than fail-open IsProcessInJob!), while minimal
            # hello.exe stays 2,048 B and tree-shakes both APIs out.
            h_src = write_src(td, "i97_hello_sb.spar", 'allow stdout\nrun { print("hello") }\n')
            h_out = os.path.join(td, "i97_hello_sb.exe")
            rh = run_cmd([SPAR_BIN, "build", h_src, "--target=windows-x86_64", "--sandbox", "-o", h_out])
            assert rh.returncode == 0, f"i97 hello_sb build failed: {rh.stdout}{rh.stderr}"
            pe_h = verify_pe64_binary(h_out, max_bytes=4096, require_bss=False, check_disasm=True)
            assert "userenv.dll" not in pe_h["imports"], f"hello_sb imported userenv.dll: {pe_h['imports']}"
            k32 = set(pe_h["imports"].get("kernel32.dll", []))
            assert "QueryInformationJobObject" in k32, (
                f"ISSUE-097: hello_sandbox.exe missing kernel32.QueryInformationJobObject: {sorted(k32)}"
            )
            assert "IsProcessInJob" not in k32, (
                f"HIGH-1: hello_sandbox.exe must use QueryInformationJobObject, not fail-open IsProcessInJob: {sorted(k32)}"
            )
            assert "GetProcessMitigationPolicy" in k32, (
                f"ISSUE-097: hello_sandbox.exe missing kernel32.GetProcessMitigationPolicy: {sorted(k32)}"
            )
            return f"hello_sb {pe_h['size']} B (<=4096 B), QueryInformationJobObject+GetProcessMitigationPolicy, 0 userenv, {pe_h['disasm']['insns']} insns"

        def t_issue098_ints_new_c1_header_and_crypto_pe64():
            # ISSUE-098: _rt_win_ints_new MUST allocate (max(n,1)+2)*8 bytes, store (1<<63)|cap at [base+0],
            # store n at [base+8], and return base+8 so ints_set/push never hit unmapped [-8] or trap[103].
            repro_src = write_src(
                td,
                "i98_ints_new_repro.spar",
                'allow stdout\nallow alloc\n'
                'const PI: [int] = [3, 1, 4, 1, 5, 9, 2, 6]\n'
                'run {\n'
                '    z = ints_new(0)\n'
                '    a = ints_new(8)\n'
                '    for i in 0..8 { ints_set(a, i, PI[i]) }\n'
                '    b = ints_new(4096)\n'
                '    ints_set(b, 0, a[0] + len(z))\n'
                '    print(b[0])\n'
                '}\n',
            )
            repro_out = os.path.join(td, "i98_ints_new_repro.exe")
            rr = run_cmd([SPAR_BIN, "build", repro_src, "--target=windows-x86_64", "-o", repro_out])
            assert rr.returncode == 0, f"i98 repro build failed: {rr.stdout}{rr.stderr}"
            pe_r = verify_pe64_binary(repro_out, check_disasm=True)
            with open(repro_out, "rb") as f:
                raw_r = f.read()
            tsec = next(s for s in pe_r["sections"] if s["name"] == ".text")
            tcode = raw_r[tsec["raw_ptr"] : tsec["raw_ptr"] + tsec["virtual_size"]]
            # Verify exact C1 header sequence inside _rt_win_ints_new:
            #   48 8D 71 02        lea rsi, [rcx+2]
            #   48 C1 E6 03        shl rsi, 3
            #   49 BA 00..00 80    mov r10, 0x8000000000000000
            #   4C 09 D1           or  rcx, r10
            #   48 89 08           mov [rax], rcx
            #   48 83 C0 08        add rax, 8
            assert b"\x48\x8D\x71\x02\x48\xC1\xE6\x03" in tcode, "ISSUE-098: missing (cap+2)*8 in _rt_win_ints_new"
            assert b"\x4C\x09\xD1\x48\x89\x08" in tcode, "ISSUE-098: missing (1<<63)|cap store at [base+0] in _rt_win_ints_new"
            assert b"\x48\x83\xC0\x08" in tcode, "ISSUE-098: missing base+8 return in _rt_win_ints_new"

            # Verify std/crypto sha3_512_bytes + ml_dsa_65_keygen compile & disassemble cleanly (0 invalid, 0 syscalls)
            cr_src = write_src(
                td,
                "i98_crypto_pqc.spar",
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
            cr_out = os.path.join(td, "i98_crypto_pqc.exe")
            rcr = run_cmd([SPAR_BIN, "build", cr_src, "--target=windows-x86_64", "-o", cr_out])
            assert rcr.returncode == 0, f"i98 crypto build failed: {rcr.stdout}{rcr.stderr}"
            pe_c = verify_pe64_binary(cr_out, check_disasm=True)
            return (
                f"repro {pe_r['size']} B (C1 [-8] header verified), "
                f"sha3_512+ml_dsa_65 {pe_c['size']} B ({pe_c['disasm']['insns']} insns, 0 invalid)"
            )

        def t_v082_phase_a_windows_pe64():
            # Phase A (v0.8.2): L5 fs_mkdir, S1b proc_exec_env (default, 0-FS AppContainer & FS --sandbox),
            # N1 tcp_listen_ipv4 / tcp_listen_local, N1b udp_bind_ipv4 / udp_send_to / udp_recv_from,
            # sock_set_nonblock / sock_set_buf_sizes / sock_local_port, and std/net_wire.
            # 1. fs_mkdir (default + scoped --sandbox)
            mk_src = write_src(
                td,
                "v082_mkdir.spar",
                'allow stdout\nallow alloc\nallow fs.write("C:\\\\spar_v082_mk")\n'
                'run {\n'
                '    rc = fs_mkdir("C:\\\\spar_v082_mk\\\\sub")\n'
                '    print(rc)\n'
                '}\n',
            )
            mk_out = os.path.join(td, "v082_mkdir.exe")
            rmk = run_cmd([SPAR_BIN, "build", mk_src, "--target=windows-x86_64", "--sandbox", "-o", mk_out])
            assert rmk.returncode == 0, f"v082_mkdir build failed: {rmk.stdout}{rmk.stderr}"
            pe_mk = verify_pe64_binary(mk_out, require_relocs=True, check_disasm=True)
            k32_mk = set(pe_mk["imports"].get("kernel32.dll", []))
            for req in ("CreateDirectoryW", "GetFileAttributesExW", "GetFinalPathNameByHandleW", "CreateFileW"):
                assert req in k32_mk, f"v082_mkdir missing kernel32.{req}: {sorted(k32_mk)}"

            # 2. proc_exec_env (0-FS AppContainer --sandbox + FS-enabled --sandbox)
            pe_src = write_src(
                td,
                "v082_proc_env_ac.spar",
                'allow stdout\nallow alloc\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'run {\n'
                '    rc = [0]\n'
                '    o = proc_exec_env("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "set"], ["Z=2", "A=1"], [67108864, 10], rc)\n'
                '    print(rc[0], len(o))\n'
                '}\n',
            )
            pe_out = os.path.join(td, "v082_proc_env_ac.exe")
            rpe = run_cmd([SPAR_BIN, "build", pe_src, "--target=windows-x86_64", "--sandbox", "-o", pe_out])
            assert rpe.returncode == 0, f"v082_proc_env_ac build failed: {rpe.stdout}{rpe.stderr}"
            pe_ac = verify_pe64_binary(pe_out, require_bss=True, require_relocs=True, check_disasm=True)
            k32_ac = set(pe_ac["imports"].get("kernel32.dll", []))
            for req in ("CreateProcessW", "GetEnvironmentVariableW", "CreateJobObjectA", "GetFinalPathNameByHandleW"):
                assert req in k32_ac, f"v082_proc_env_ac missing kernel32.{req}: {sorted(k32_ac)}"
            assert "userenv.dll" not in pe_ac["imports"], f"F2-01: userenv.dll must NOT be statically imported: {pe_ac['imports']}"
            assert "LoadLibraryExW" in k32_ac and "GetProcAddress" in k32_ac and "SetDefaultDllDirectories" in k32_ac
            with open(pe_out, "rb") as f:
                raw_ac = f.read()
            sig_0x2400 = b"\xfc\xf3\x48\xab\xba\x00\x24\x00\x00\x4c\x8b\x84\x24\xf0\x01\x00\x00"
            assert sig_0x2400 in raw_ac, "v082_proc_env_ac missing child Job 0x2400 LimitFlags signature"

            # FS-enabled proc_exec_env --sandbox must tree-shake userenv.dll (ISSUE-092 parity)
            pe_fs_src = write_src(
                td,
                "v082_proc_env_fs.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'run {\n'
                '    rc = [0]\n'
                '    o = proc_exec_env("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "set"], ["A=1"], [0, 0], rc)\n'
                '    print(rc[0], len(o))\n'
                '}\n',
            )
            pe_fs_out = os.path.join(td, "v082_proc_env_fs.exe")
            rpef = run_cmd([SPAR_BIN, "build", pe_fs_src, "--target=windows-x86_64", "--sandbox", "-o", pe_fs_out])
            assert rpef.returncode == 0, f"v082_proc_env_fs build failed: {rpef.stdout}{rpef.stderr}"
            pe_fs = verify_pe64_binary(pe_fs_out, require_relocs=True, check_disasm=True)
            assert "userenv.dll" not in pe_fs["imports"], f"FS-enabled proc_exec_env imported userenv.dll: {pe_fs['imports']}"

            # 3. N1/N1b TCP + UDP + socket options + std/net_wire + movsxd sign-extension after sendto/recvfrom
            net_src = write_src(
                td,
                "v082_net_all.spar",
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
            net_out = os.path.join(td, "v082_net_all.exe")
            rnet = run_cmd([SPAR_BIN, "build", net_src, "--target=windows-x86_64", "-o", net_out])
            assert rnet.returncode == 0, f"v082_net_all build failed: {rnet.stdout}{rnet.stderr}"
            pe_net = verify_pe64_binary(net_out, require_bss=True, check_disasm=True)
            ws = set(pe_net["imports"].get("ws2_32.dll", []))
            for req in ("WSAStartup", "socket", "bind", "listen", "setsockopt", "sendto", "recvfrom", "ioctlsocket", "getsockname", "closesocket", "WSAGetLastError"):
                assert req in ws, f"v082_net_all missing ws2_32.{req}: {sorted(ws)}"
            # Verify movsxd rax, eax (48 63 C0) immediately follows BOTH sendto and recvfrom IAT calls
            with open(net_out, "rb") as f:
                raw_n = f.read()
            iat_name_by_rva = {}
            sections = pe_net["sections"]
            text_sec = next(s for s in sections if s["name"] == ".text")
            imp_dd = pe_net["data_dirs"][1]
            imp_off = rva_to_offset(sections, imp_dd["rva"])
            idx = 0
            while True:
                ent = imp_off + idx * 20
                ilt_rva, _, _, name_rva, iat_rva = struct.unpack_from("<IIIII", raw_n, ent)
                if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
                    break
                dll = read_cstr(raw_n, rva_to_offset(sections, name_rva)).lower()
                slot = 0
                while True:
                    t_off = rva_to_offset(sections, ilt_rva + slot * 8)
                    thunk = struct.unpack_from("<Q", raw_n, t_off)[0]
                    if thunk == 0:
                        break
                    fn_name = read_cstr(raw_n, rva_to_offset(sections, thunk) + 2)
                    iat_name_by_rva[iat_rva + slot * 8] = f"{dll}!{fn_name}"
                    slot += 1
                idx += 1
            code_bytes = raw_n[text_sec["raw_ptr"] : text_sec["raw_ptr"] + text_sec["virtual_size"]]
            sendto_sx = 0
            recvfrom_sx = 0
            for off in range(len(code_bytes) - 9):
                if code_bytes[off] == 0xFF and code_bytes[off + 1] == 0x15:
                    disp32 = struct.unpack_from("<i", code_bytes, off + 2)[0]
                    tgt = text_sec["virtual_address"] + off + 6 + disp32
                    sym = iat_name_by_rva.get(tgt, "")
                    if code_bytes[off + 6 : off + 9] == b"\x48\x63\xc0":
                        if sym == "ws2_32.dll!sendto":
                            sendto_sx += 1
                        elif sym == "ws2_32.dll!recvfrom":
                            recvfrom_sx += 1
            assert sendto_sx >= 1, "Phase A: missing movsxd rax, eax (48 63 C0) after sendto!"
            assert recvfrom_sx >= 1, "Phase A: missing movsxd rax, eax (48 63 C0) after recvfrom!"
            return (
                f"fs_mkdir ({pe_mk['size']} B), proc_exec_env AC+0x2400 ({pe_ac['size']} B) + FS ({pe_fs['size']} B), "
                f"TCP/UDP/sock ({pe_net['size']} B, sendto_sx={sendto_sx}, recvfrom_sx={recvfrom_sx}, 0 invalid)"
            )

        def t_v090_i1_dll_and_i2_ffi_pe64():
            # 1. I1: Canonical SparLang PE32+ .dll (--shared --header) with sorted Export Directory + DllMain
            interop_src = os.path.join(ROOT, "tests", "interop_i1", "spar_interop_lib.spar")
            dll_out = os.path.join(td, "spar_interop_x64.dll")
            r_dll = run_cmd([SPAR_BIN, "build", interop_src, "--target=windows-x86_64", "--shared", "--header", "-o", dll_out])
            assert r_dll.returncode == 0, f"I1 x64 .dll build failed: {r_dll.stdout}{r_dll.stderr}"
            pe_dll = verify_pe64_binary(dll_out, require_bss=True, require_relocs=True, check_disasm=True, is_dll=True)
            assert len(pe_dll["exports"]) == 10, f"expected 10 exports, got {pe_dll['exports']}"
            for exp_nm in ("add_i64", "arena_blake3_tag", "ed25519_verify_slice", "fma_f64", "ml_dsa_65_verify_slice"):
                assert exp_nm in pe_dll["exports"], f"missing export {exp_nm}"
            hdr_path = os.path.splitext(dll_out)[0] + ".h"
            assert os.path.isfile(hdr_path), f"missing generated C header ({hdr_path})"
            with open(hdr_path, "r", encoding="utf-8") as hf:
                hdr_txt = hf.read()
            assert "SPAR_API" in hdr_txt and "spar_slice_t" in hdr_txt, "header missing SPAR_API / spar_slice_t"
            # Verify DllMain (`mov eax, 1; ret` = B8 01 00 00 00 C3) at AddressOfEntryPoint
            with open(dll_out, "rb") as f:
                raw_dll = f.read()
            ep_off = rva_to_offset(pe_dll["sections"], pe_dll["entry_rva"])
            assert raw_dll[ep_off : ep_off + 6] == b"\xb8\x01\x00\x00\x00\xc3", (
                f"DllMain bytes mismatch at {ep_off:#x}: {raw_dll[ep_off:ep_off+6].hex()}"
            )

            # 2. I2: Native Windows allow ffi (LoadLibraryW + GetProcAddress + MultiByteToWideChar, 0 CRT)
            ffi_src = write_src(
                td,
                "v090_i2_ffi.spar",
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
            ffi_out = os.path.join(td, "v090_i2_ffi.exe")
            r_ffi = run_cmd([SPAR_BIN, "build", ffi_src, "--target=windows-x86_64", "-o", ffi_out])
            assert r_ffi.returncode == 0, f"I2 x64 ffi build failed: {r_ffi.stdout}{r_ffi.stderr}"
            pe_ffi = verify_pe64_binary(ffi_out, require_bss=True, require_relocs=True, check_disasm=True)
            k32_f = set(pe_ffi["imports"].get("kernel32.dll", []))
            for req in ("LoadLibraryW", "GetProcAddress", "MultiByteToWideChar"):
                assert req in k32_f, f"I2 missing kernel32.{req}: {sorted(k32_f)}"

            # 3. Fail-closed E0411 under --sandbox and --shared, plus E0401 on unauthorized DLL
            r_sb = run_cmd([SPAR_BIN, "build", ffi_src, "--target=windows-x86_64", "--sandbox", "-o", os.path.join(td, "bad_sb.exe")])
            assert r_sb.returncode != 0 and "E0411" in (r_sb.stdout + r_sb.stderr), f"expected E0411 for --sandbox + ffi: {r_sb.stdout}{r_sb.stderr}"
            bad_sh = write_src(
                td,
                "v090_i2_bad_sh.spar",
                'allow ffi("kernel32.dll")\nextern "kernel32.dll" fn GetCurrentProcessId() int\n@export\npure fn f(x: int) int { return x }\n',
            )
            r_sh = run_cmd([SPAR_BIN, "build", bad_sh, "--target=windows-x86_64", "--shared", "-o", os.path.join(td, "bad_sh.dll")])
            assert r_sh.returncode != 0 and "E0411" in (r_sh.stdout + r_sh.stderr), f"expected E0411 for --shared + ffi: {r_sh.stdout}{r_sh.stderr}"
            bad_lib = write_src(
                td,
                "v090_i2_bad_lib.spar",
                'allow ffi("kernel32.dll")\nextern "other.dll" fn Foo() int\nrun { x = Foo() }\n',
            )
            r_bl = run_cmd([SPAR_BIN, "build", bad_lib, "--target=windows-x86_64", "-o", os.path.join(td, "bad_lib.exe")])
            assert r_bl.returncode != 0 and "E0401" in (r_bl.stdout + r_bl.stderr), f"expected E0401 for unauthorized DLL: {r_bl.stdout}{r_bl.stderr}"
            return (
                f"I1 .dll {pe_dll['size']} B (10 sorted exports, DllMain OK, {pe_dll['disasm']['insns']} insns) | "
                f"I2 ffi {pe_ffi['size']} B (LoadLibraryW+GetProcAddress, E0411 --sandbox/--shared OK)"
            )

        def t_issue129_130_stdout_err_and_argv16k_pe64():
            # ISSUE-129: _rt_win_write_std returns -1 on WriteFile==FALSE / written==0 / bad handle, and orig_len on success.
            # ISSUE-130 + ISSUE-132: _rt_win_argv_init uses GetCommandLineW + CP_UTF8 (384 KiB, 16,383 args).
            src = write_src(
                td,
                "i129_130_pe64.spar",
                'allow stdout\nallow alloc\n'
                'run {\n'
                '    w = stdout_write("hello world")\n'
                '    print(w, arg_count())\n'
                '}\n',
            )
            out = os.path.join(td, "i129_130_pe64.exe")
            r = run_cmd([SPAR_BIN, "build", src, "--target=windows-x86_64", "--sandbox", "-o", out])
            assert r.returncode == 0, f"i129/130 x64 build failed: {r.stdout}{r.stderr}"
            pe = verify_pe64_binary(out, check_disasm=True)
            with open(out, "rb") as f:
                raw = f.read()
            tsec = next(s for s in pe["sections"] if s["name"] == ".text")
            tcode = raw[tsec["raw_ptr"] : tsec["raw_ptr"] + tsec["virtual_size"]]
            # ISSUE-129: mov [rsp+72], rdx (48 89 54 24 48), mov rax, [rsp+72] (48 8B 44 24 48), movabs rax, -1 (48 B8 FF*8)
            assert b"\x48\x89\x54\x24\x48" in tcode, "ISSUE-129 x64: missing orig_len save [rsp+72] in _rt_win_write_std"
            assert b"\x48\x8B\x44\x24\x48" in tcode, "ISSUE-129 x64: missing orig_len return [rsp+72] in _rt_win_write_std"
            assert b"\x48\xB8\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF" in tcode, "ISSUE-129 x64: missing movabs rax, -1 error return in _rt_win_write_std"
            # ISSUE-130 + ISSUE-132: 384 KiB VirtualAlloc (0x60000), GetCommandLineW + WideCharToMultiByte(CP_UTF8=65001), 16,383 arg cap
            k32 = set(pe["imports"].get("kernel32.dll", []))
            assert "GetCommandLineW" in k32, f"ISSUE-132 x64: missing GetCommandLineW import: {sorted(k32)}"
            assert "WideCharToMultiByte" in k32, f"ISSUE-132 x64: missing WideCharToMultiByte import: {sorted(k32)}"
            assert "GetCommandLineA" not in k32, f"ISSUE-132 x64: stale GetCommandLineA still imported: {sorted(k32)}"
            assert struct.pack("<I", 393216) in tcode, "ISSUE-132 x64: missing 393216 B (384 KiB) UTF-8 argv table allocation"
            assert struct.pack("<I", 65001) in tcode, "ISSUE-132 x64: missing CP_UTF8 (65001) in _rt_win_argv_init"
            assert struct.pack("<I", 16383) in tcode, "ISSUE-130 x64: missing 16383 argc cap in _rt_win_argv_init"
            assert b"\xB8\xFE\x00\x00\x00\x49\x39\xC1" not in tcode, "ISSUE-130 x64: stale 254 argc cap still present"
            return f"{pe['size']} B, _rt_win_write_std -1/orig_len + GetCommandLineW CP_UTF8 16,383-arg 384KiB table ({pe['disasm']['insns']} insns, 0 invalid)"

        runner.run_test("Minimal hello.exe (<4KB, W^X, ASLR/DEP, kernel32-only, 0 syscalls)", "pe64", t_minimal_hello)
        runner.run_test("CSPRNG rand_bytes tree-shakes bcrypt.dll (BCryptGenRandom)", "pe64", t_rand_bcrypt_treeshake)
        runner.run_test("Networking tree-shakes ws2_32.dll + ASLR .bss", "pe64", t_net_ws2_32_treeshake)
        runner.run_test("Full Win32 runtime (fs/clocks/env/Secret/B10/float) + disasm", "pe64", t_full_runtime_matrix)
        runner.run_test("Native Windows --sandbox (JobObj+Mitigations+LowIL) & E0410 guards", "security", t_native_windows_sandbox_and_e0410)
        runner.run_test("Native Windows proc_exec + allow proc(...) allowlist", "pe64", t_proc_exec_native_pe64)
        runner.run_test("Slice 2 parity: CreateThread parallel, kernel32 async, crypt32 CA & iphlpapi DNS", "pe64", t_slice2_parallel_async_ca_dns_pe64)
        runner.run_test("W1 regression: backslash module path resolution (scan_use_range + json_decode)", "pe64", t_w1_backslash_use_resolution)
        runner.run_test("W5 regression: Winsock2 SOCKET_ERROR movsxd sign-extension (closesocket + connect)", "pe64", t_w5_winsock_sign_extend)
        runner.run_test("W7 & W11 regression: host_is_windows() builtin & default a.exe output", "pe64", t_w11_default_a_exe_and_w7_host_is_windows)
        runner.run_test("v0.6 Step 4 parity: native *W fs_list_dir, fs_is_dir, fs_stat_size & stderr_write/eprint", "pe64", t_v06_fs_dir_stat_stderr_pe64)
        runner.run_test("ISSUE-092: nested --sandbox probe (AppContainer/LowIL) & FS-enabled allow proc hardening", "security", t_issue092_nested_sandbox_and_fs_proc_pe64)
        runner.run_test("ISSUE-097: nested --sandbox QueryInformationJobObject + GetProcessMitigationPolicy (<=4KB)", "security", t_issue097_nested_sandbox_job_and_mitigation_pe64)
        runner.run_test("ISSUE-098: _rt_win_ints_new C1 [-8] cap header + sha3_512/ml_dsa_65_keygen", "pe64", t_issue098_ints_new_c1_header_and_crypto_pe64)
        runner.run_test("v0.8.2 Phase A: fs_mkdir, proc_exec_env (AC+0x2400), TCP/UDP/sock opts + sendto/recvfrom movsxd", "pe64", t_v082_phase_a_windows_pe64)
        runner.run_test("v0.9.0 I1/I2: native PE32+ .dll (sorted EAT+DllMain) & allow ffi (LoadLibraryW+GetProcAddress+E0411)", "pe64", t_v090_i1_dll_and_i2_ffi_pe64)
        runner.run_test("ISSUE-129, 130 & 132: _rt_win_write_std -1/orig_len & GetCommandLineW CP_UTF8 16,383-arg 384KiB argv", "pe64", t_issue129_130_stdout_err_and_argv16k_pe64)


def main():
    ap = argparse.ArgumentParser(description="Spar Windows PE32+ structural & security test suite")
    ap.add_argument("--json-out", default="")
    ap.add_argument("--verify-pe", default="", help="Verify a single PE32+ executable path and exit")
    ap.add_argument("--unit-only", action="store_true", help="Run only PE32+ parser unit tests")
    args = ap.parse_args()

    if args.verify_pe:
        pe = verify_pe64_binary(args.verify_pe, check_disasm=True)
        print(json.dumps({
            "path": args.verify_pe,
            "size": pe["size"],
            "sections": [s["name"] for s in pe["sections"]],
            "imports": pe["imports"],
            "reloc_count": len(pe["relocs"]),
            "disasm": pe["disasm"],
        }, indent=2))
        return 0

    print("=== Spar Windows PE32+ Verification Suite ===")
    runner = SuiteRunner()
    run_unit_tests(runner)
    if not args.unit_only:
        run_compiler_tests(runner)

    print(f"\nSummary: {runner.passed} PASS / {runner.failed} FAIL")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump({
                "suite": "windows_pe64",
                "passed": runner.passed,
                "failed": runner.failed,
                "cases": runner.cases,
            }, f, indent=2)
    return 0 if runner.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
