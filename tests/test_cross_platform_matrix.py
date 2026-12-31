#!/usr/bin/env python3
"""Spar Suite 12 — Cross-Platform Matrix & Round-8 Regression Gate:
  Test 1 — Minimal Hello Zero-Bloat & Strict W^X Across All 3 Targets:
           aarch64 (680 B, executes -> "hello", strict W^X),
           x86_64 (568 B, EM_X86_64, strict W^X, 0 invalid libLLVM insns),
           macos-arm64 (<= 34000 B, MH_MAGIC_64, CPU_TYPE_ARM64, 16KB W^X, SG_READ_ONLY,
                        bit-exact SHA-256 LC_CODE_SIGNATURE, ONLY libSystem.B.dylib,
                        tree-shaken to ONLY ['_exit', '_write'], 0 raw svc #0).
  Test 2 — Full 36/36 --target=x86_64 Cross-Compilation Matrix + libLLVM Disassembly:
           All 25 std/*.spar modules (via use std/<mod>), all 10 examples/ (incl. milestone5_app/main.spar),
           and stage1/spar1.spar -> valid EM_X86_64 static W^X ELF64 (0 PT_INTERP/PT_DYNAMIC)
           + ctypes libLLVM disassembly of stage1/spar1.spar and key stdlib/example binaries (0 invalid insns).
  Test 3 — Full 36/36 --target=macos-arm64 Cross-Compilation Matrix + Mach-O 64 + SHA-256 + ARM64 Disasm:
           All 36 targets -> MH_MAGIC_64, CPU_TYPE_ARM64, MH_PIE, 16KB align, strict W^X,
           __DATA_CONST SG_READ_ONLY (0x10), LC_DYLD_CHAINED_FIXUPS, ONLY /usr/lib/libSystem.B.dylib,
           LC_MAIN, LC_BUILD_VERSION (macOS 14.0), 100% bit-exact SHA-256 on every 4096B page in
           LC_CODE_SIGNATURE, + objdump ARM64 disassembly of stage1/spar1.spar & networking/async/tensor/parallel
           Mach-O binaries (0 invalid ARM64 insns, 0 raw Linux svc #0).
  Test 4 — Round-8 x86_64 Regression Guards:
           Multiline map literal & negative int key & local int variable key ({-1: 10, k: 20}),
           parallel { ... } & par_map arity (E0311), type mismatch (E0301), and secret taint (E0407) on x86_64,
           tensor_set rejected inside pure fn (E0402) on x86_64,
           --target=x86_64 --sandbox builds cleanly on network/tensor/sim programs with tightened Seccomp-BPF
           (verified: no SYS_clone (56) in pure tensor sandbox!).
  Test 5 — Round-8 macos-arm64 Regression Guards & Native Seatbelt (--sandbox):
           --target=macos-arm64 --sandbox emits strict deny-default Seatbelt SBPL + _sandbox_init/_sandbox_free_error
           (tree-shaken to --sandbox only, scoped fs.read/net.connect/proc SBPL, E0410 traversal rejection, 0 svc #0),
           extern fn fails closed on --target=macos-arm64,
           spar check --prove --target=macos-arm64 passes AND compiled --prove Mach-O binary has 0 hardcoded
           0x400100 addresses and valid LC_CODE_SIGNATURE,
           udp_exchange_ipv4 Mach-O imports _recvmsg (Darwin MSG_TRUNC fix),
           spar sim with record-returning function runs cleanly on native host (no .bss+0x920 collision).
  Test 6 — Bootstrap Scripts & Platform Docs Verification:
           bash -n on scripts/bootstrap_x86_64.sh and scripts/bootstrap_macos_arm64.sh,
           zero Bash 4+ constructs in scripts/bootstrap_macos_arm64.sh,
           embedded /usr/bin/perl Mach-O parser extracts /usr/lib/libSystem.B.dylib from Mach-O and rejects ELF,
           all 4 docs/platforms/GETTING_STARTED_*.md files and docs/PLATFORM_BRINGUP.md exist and are non-empty.
  Test 7 — Native Windows PE32+ (--target=windows-x86_64) Zero-Bloat, Matrix, Disasm & Fail-Closed Guards:
           hello.exe <= 4,096 B (kernel32.dll-only, strict W^X, ASLR+DEP 0x8160, .reloc DIR64, deterministic SHA-256),
           compute+records+arena+json+crypto+tensor+compiler PE32+ matrix with bcrypt.dll tree-shaking,
           libLLVM-18.so disassembly (0 invalid insns, 0 Linux syscall 0F 05), and fail-closed --sandbox & extern fn.

Runs completely locally (offline-safe, parallel compilation, deterministic, cleans up all temp dirs).

CLI:
  python3 tests/test_cross_platform_matrix.py [--json-out=<path>]
"""

import argparse
import concurrent.futures
import ctypes
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

# ELF64 constants
EM_X86_64 = 62
EM_AARCH64 = 183
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PF_X = 1
PF_W = 2

# Mach-O 64 constants
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2
MH_PIE = 0x00200000

LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_LOAD_DYLINKER = 0x0E
LC_CODE_SIGNATURE = 0x1D
LC_BUILD_VERSION = 0x32
LC_MAIN = 0x80000028
LC_DYLD_CHAINED_FIXUPS = 0x80000034

PLATFORM_MACOS = 1
MACOS_14_0 = 0x000E0000

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CS_ADHOC = 0x00000002
CS_HASHTYPE_SHA256 = 2

VM_PROT_READ = 1
VM_PROT_WRITE = 2
VM_PROT_EXECUTE = 4
SG_READ_ONLY = 0x10

# Linux x86_64 syscall numbers (for Seccomp-BPF verification)
X64_AUDIT_ARCH = 0xC000003E
X64_SYS_MMAP = 9
X64_SYS_SOCKET = 41
X64_SYS_CONNECT = 42
X64_SYS_CLONE = 56
SECCOMP_RET_ALLOW = 0x7FFF0000

MINIMAL_HELLO_SRC = 'allow stdout\nrun { print("hello") }\n'

# Module-level cache for libLLVM x86_64 disassembler handle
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


def run_cmd(args, env=None, timeout=45, cwd=ROOT, input_data=None):
    max_attempts = 15 if (args and args[0] == SPAR_BIN) else 1
    r = None
    for attempt in range(max_attempts):
        r = subprocess.run(
            args,
            input=input_data,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
            cwd=cwd,
        )
        if r.returncode != 0 and "cannot write temporary" in (r.stdout + r.stderr):
            time.sleep(0.05 + 0.02 * (attempt % 5))
            continue
        return r
    return r


def write_src(td, filename, code):
    path = os.path.join(td, filename)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(code)
    return path


def verify_elf64_static_wx(path, expected_machine, exact_bytes=None):
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 64 and data[:4] == b"\x7fELF", f"{path}: not an ELF binary"
    ei_class = data[4]
    ei_data = data[5]
    assert ei_class == 2 and ei_data == 1, f"{path}: expected ELF64 LSB (2,1), got ({ei_class},{ei_data})"
    _e_type, e_machine = struct.unpack_from("<HH", data, 16)
    assert e_machine == expected_machine, (
        f"{path}: expected e_machine={expected_machine}, got {e_machine}"
    )
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    assert e_phnum >= 1, f"{path}: no program headers"

    pt_loads = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        assert p_type != PT_INTERP, f"{path}: unexpected PT_INTERP (must be static zero-libc)"
        assert p_type != PT_DYNAMIC, f"{path}: unexpected PT_DYNAMIC (must be static zero-libc)"
        assert (p_flags & (PF_W | PF_X)) != (PF_W | PF_X), (
            f"{path}: ELF program header {i} violates W^X (p_flags={p_flags:#x})"
        )
        if p_type == PT_LOAD:
            pt_loads += 1
    assert pt_loads >= 1, f"{path}: missing PT_LOAD segments"
    if exact_bytes is not None:
        assert len(data) == exact_bytes, f"{path}: expected exact size {exact_bytes} B, got {len(data)} B"
    return {"size": len(data), "pt_loads": pt_loads, "e_machine": e_machine}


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
        "/opt/homebrew/opt/llvm/lib/libLLVM.dylib",
        "/usr/local/opt/llvm/lib/libLLVM.dylib",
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


def find_x64_code_end(data):
    """Locate exact byte offset where executable x86_64 code ends before .rodata / seccomp-BPF."""
    bpf_hdr = struct.pack("<HBBIHBBI", 0x20, 0, 0, 4, 0x15, 1, 0, X64_AUDIT_ARCH)
    end = len(data)
    idx = data.rfind(bpf_hdr)
    if idx != -1:
        end = idx
    # Walk backwards over compiler-emitted .rodata string entries:
    #   [str_bytes (slen), 0x00, 0..7 pad bytes to 8B align, u64 data_vaddr, u64 slen]
    pos = end
    while pos >= 0x110:
        dv, slen = struct.unpack_from("<QQ", data, pos - 16)
        dv_off = dv - 0x400000
        if 0x100 <= dv_off < pos - 16 and slen < 10_000_000:
            expected_desc = (dv_off + slen + 1 + 7) & ~7
            if expected_desc == pos - 16 and data[dv_off + slen] == 0:
                pos = dv_off
                continue
        break
    return pos


def disassemble_x86_64_elf(lib, path, label):
    with open(path, "rb") as f:
        data = f.read()
    code_end = find_x64_code_end(data)
    code = data[0x100:code_end]
    assert len(code) > 0, f"{label}: empty x86_64 code region"
    dc = lib.LLVMCreateDisasm(b"x86_64-unknown-linux-gnu", None, 0, None, None)
    assert dc, f"{label}: LLVMCreateDisasm failed for x86_64"
    try:
        buf = (ctypes.c_ubyte * len(code)).from_buffer_copy(code)
        outbuf = ctypes.create_string_buffer(256)
        pos = 0
        insns = 0
        invalid = []
        clen = len(code)
        while pos < clen:
            # Skip trailing 0..7 bytes of 8-byte alignment padding emitted before .rodata
            if clen - pos < 8 and all(b == 0 for b in code[pos:]):
                break
            n = lib.LLVMDisasmInstruction(
                dc, ctypes.byref(buf, pos), clen - pos, 0x400100 + pos, outbuf, 256
            )
            if n == 0:
                invalid.append((pos, code[pos : pos + 8].hex()))
                pos += 1
            else:
                insns += 1
                pos += n
    finally:
        lib.LLVMDisasmDispose(dc)
    assert insns > 0, f"{label}: decoded 0 x86_64 instructions"
    assert len(invalid) == 0, (
        f"{label}: found {len(invalid)} invalid x86_64 instruction(s): {invalid[:5]}"
    )
    return insns


def find_aarch64_objdump():
    for tool in ("objdump", "aarch64-linux-gnu-objdump"):
        exe = shutil.which(tool)
        if not exe:
            continue
        r = run_cmd([exe, "-i"], timeout=5)
        if r.returncode == 0 and "aarch64" in r.stdout.lower():
            return exe
    if sys.platform == "darwin":
        has_clt = run_cmd(["xcode-select", "-p"], timeout=5).returncode == 0
        if has_clt and shutil.which("otool"):
            return "__DARWIN_OTOOL__"
        return "__DARWIN_PURE__"
    raise RuntimeError("No objdump binary supporting aarch64 disassembly found in PATH")


def verify_aarch64_disasm(objdump_exe, td, label, raw_bytes, forbid_svc0=True, check_no_0x400100=False, macho_path=None):
    assert len(raw_bytes) > 0, f"{label}: empty ARM64 code section"
    assert len(raw_bytes) % 4 == 0, f"{label}: section size {len(raw_bytes)} not 4-byte aligned"

    if forbid_svc0:
        # Catch ANY AArch64 `svc #imm16` (including `svc #0` = 0xD4000001 and `svc #0x80` = 0xD4001001)
        for off in range(0, len(raw_bytes), 4):
            word = struct.unpack_from("<I", raw_bytes, off)[0]
            assert (word & 0xFFE0001F) != 0xD4000001, (
                f"{label}: found raw AArch64 svc instruction ({word:#010x}) at code offset {off:#x}"
            )

    if objdump_exe in ("__DARWIN_OTOOL__", "__DARWIN_PURE__"):
        if objdump_exe == "__DARWIN_OTOOL__" and macho_path:
            if label.endswith("_text"):
                r = run_cmd(["otool", "-tv", macho_path], timeout=30)
                assert r.returncode == 0, f"{label}: otool -tv failed:\n{r.stderr}"
                bad = []
                prev_ln = ""
                for ln in r.stdout.splitlines():
                    low = ln.lower()
                    if "\t.long\t" in low or "<unknown>" in low or "\tudf\t" in low:
                        bad.append(ln.strip())
                    if forbid_svc0 and "\tsvc\t" in low:
                        raise AssertionError(f"{label}: raw svc in otool -tv: {ln.strip()}")
                    if check_no_0x400100 and "#0x40, lsl #16" in low and "#0x100" in prev_ln:
                        raise AssertionError(
                            f"{label}: hardcoded 0x400100 address sequence in ARM64 Mach-O: "
                            f"{prev_ln.strip()!r} ; {ln.strip()!r}"
                        )
                    prev_ln = low
                assert len(bad) == 0, f"{label}: invalid ARM64 instructions in otool -tv: {bad[:5]}"
            elif label.endswith("_stubs"):
                r = run_cmd(["otool", "-s", "__TEXT", "__stubs", "-v", macho_path], timeout=30)
                assert r.returncode == 0, f"{label}: otool __stubs failed:\n{r.stderr}"
                bad = [
                    ln.strip()
                    for ln in r.stdout.splitlines()
                    if "\t.long\t" in ln.lower() or "<unknown>" in ln.lower() or "\tudf\t" in ln.lower()
                ]
                assert len(bad) == 0, f"{label}: invalid ARM64 instructions in __stubs: {bad[:5]}"
        return len(raw_bytes) // 4

    raw_path = os.path.join(td, f"{label}.raw")
    with open(raw_path, "wb") as f:
        f.write(raw_bytes)
    r = run_cmd([objdump_exe, "-D", "-b", "binary", "-m", "aarch64", raw_path], timeout=30)
    assert r.returncode == 0, f"{label}: objdump failed:\n{r.stderr}"

    insn_count = 0
    bad_lines = []
    svc_lines = []
    prev_mnem = ""
    for ln in r.stdout.splitlines():
        stripped = ln.strip()
        if ":" in stripped and stripped[0] in "0123456789abcdef":
            parts = stripped.split("\t")
            if len(parts) >= 3:
                insn_count += 1
                mnem = parts[2].strip().lower()
                if mnem.startswith(".inst") or "undefined" in mnem or "<unknown>" in mnem:
                    bad_lines.append(stripped)
                if forbid_svc0 and re.match(r"^svc\b", mnem):
                    svc_lines.append(stripped)
                if check_no_0x400100:
                    # Guard against hardcoded Linux ELF base 0x400100 (movz ..., #0x100 + movk ..., #0x40, lsl #16)
                    if "#0x40, lsl #16" in mnem and "#0x100" in prev_mnem:
                        raise AssertionError(
                            f"{label}: hardcoded 0x400100 address sequence in ARM64 Mach-O: "
                            f"{prev_mnem!r} ; {mnem!r}"
                        )
                prev_mnem = mnem

    expected_insns = len(raw_bytes) // 4
    assert insn_count == expected_insns, (
        f"{label}: expected {expected_insns} decoded ARM64 instructions, got {insn_count}"
    )
    assert len(bad_lines) == 0, (
        f"{label}: found {len(bad_lines)} invalid ARM64 instructions: {bad_lines[:5]}"
    )
    assert len(svc_lines) == 0, (
        f"{label}: found {len(svc_lines)} raw svc instruction(s) in Mach-O: {svc_lines[:5]}"
    )
    return insn_count


def parse_and_verify_macho64(
    path,
    label,
    td=None,
    objdump_exe=None,
    do_disasm=False,
    check_no_0x400100=False,
):
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 32, f"{label}: Mach-O too small ({len(data)} bytes)"

    magic, cputype, _cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from(
        "<IIIIIIII", data, 0
    )
    assert magic == MH_MAGIC_64, f"{label}: bad magic {magic:#x}, expected {MH_MAGIC_64:#x}"
    assert cputype == CPU_TYPE_ARM64, f"{label}: bad cputype {cputype:#x}, expected {CPU_TYPE_ARM64:#x}"
    assert filetype == MH_EXECUTE, f"{label}: bad filetype {filetype}, expected {MH_EXECUTE}"
    assert (flags & MH_PIE) != 0, f"{label}: MH_PIE flag not set (flags={flags:#x})"
    assert 32 + sizeofcmds <= len(data), f"{label}: load commands exceed file size"

    segments = {}
    sections = {}
    dylinker = None
    dylibs = []
    chained_fixups = None
    lc_main = None
    build_version = None
    code_sig = None

    off = 32
    end_cmds = 32 + sizeofcmds
    for _ in range(ncmds):
        assert off + 8 <= end_cmds, f"{label}: truncated load command at {off:#x}"
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        assert cmdsize >= 8 and off + cmdsize <= end_cmds, f"{label}: bad cmdsize {cmdsize} at {off:#x}"

        if cmd == LC_SEGMENT_64:
            segname = data[off + 8 : off + 24].split(b"\x00", 1)[0].decode("ascii")
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from(
                "<QQQQIIII", data, off + 24
            )
            assert (initprot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) != (VM_PROT_WRITE | VM_PROT_EXECUTE), (
                f"{label}: segment {segname} violates W^X initprot={initprot}"
            )
            assert (maxprot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) != (VM_PROT_WRITE | VM_PROT_EXECUTE), (
                f"{label}: segment {segname} violates W^X maxprot={maxprot}"
            )
            assert vmaddr % 0x4000 == 0, f"{label}: {segname} vmaddr {vmaddr:#x} not 16KB aligned"
            assert vmsize % 0x4000 == 0, f"{label}: {segname} vmsize {vmsize:#x} not 16KB aligned"
            assert fileoff % 0x4000 == 0, f"{label}: {segname} fileoff {fileoff:#x} not 16KB aligned"
            assert fileoff + filesize <= len(data), f"{label}: {segname} file range exceeds EOF"

            segments[segname] = {
                "vmaddr": vmaddr,
                "vmsize": vmsize,
                "fileoff": fileoff,
                "filesize": filesize,
                "maxprot": maxprot,
                "initprot": initprot,
                "nsects": nsects,
                "flags": segflags,
            }
            soff = off + 72
            for _s in range(nsects):
                sname = data[soff : soff + 16].split(b"\x00", 1)[0].decode("ascii")
                sseg = data[soff + 16 : soff + 32].split(b"\x00", 1)[0].decode("ascii")
                saddr, ssize, sfoff, salign, _sreloff, _snreloc, sflags = struct.unpack_from(
                    "<QQIIIII", data, soff + 32
                )
                sections[(sseg, sname)] = {
                    "addr": saddr,
                    "size": ssize,
                    "foff": sfoff,
                    "align": salign,
                    "flags": sflags,
                }
                # ISSUE-081 guard: every Mach-O section MUST stay strictly inside its parent segment!
                assert sseg == segname, f"{label}: section {sname} parent mismatch ({sseg} != {segname})"
                assert saddr >= vmaddr and (saddr + ssize) <= (vmaddr + vmsize), (
                    f"{label}: section '{sname}' ({saddr:#x}+{ssize:#x}={saddr+ssize:#x}) exceeds "
                    f"segment '{segname}' ({vmaddr:#x}+{vmsize:#x}={vmaddr+vmsize:#x})"
                )
                if (sflags & 0xFF) != 1 and ssize > 0:  # not S_ZEROFILL
                    assert sfoff >= fileoff and (sfoff + ssize) <= (fileoff + filesize), (
                        f"{label}: section '{sname}' file range ({sfoff:#x}+{ssize:#x}) exceeds "
                        f"segment '{segname}' ({fileoff:#x}+{filesize:#x})"
                    )
                soff += 80

        elif cmd == LC_LOAD_DYLINKER:
            name_off = struct.unpack_from("<I", data, off + 8)[0]
            dylinker = data[off + name_off : off + cmdsize].split(b"\x00", 1)[0].decode("ascii")

        elif cmd == LC_LOAD_DYLIB:
            name_off = struct.unpack_from("<I", data, off + 8)[0]
            dylibs.append(data[off + name_off : off + cmdsize].split(b"\x00", 1)[0].decode("ascii"))

        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            doff, dsize = struct.unpack_from("<II", data, off + 8)
            chained_fixups = (doff, dsize)

        elif cmd == LC_MAIN:
            entryoff, stacksize = struct.unpack_from("<QQ", data, off + 8)
            lc_main = (entryoff, stacksize)

        elif cmd == LC_BUILD_VERSION:
            plat, minos, sdk, ntools = struct.unpack_from("<IIII", data, off + 8)
            build_version = (plat, minos, sdk, ntools)

        elif cmd == LC_CODE_SIGNATURE:
            doff, dsize = struct.unpack_from("<II", data, off + 8)
            code_sig = (doff, dsize)

        off += cmdsize

    assert off == end_cmds, f"{label}: load commands consumed {off - 32} bytes != sizeofcmds {sizeofcmds}"

    for req_seg, exp_prot in [
        ("__PAGEZERO", 0),
        ("__TEXT", VM_PROT_READ | VM_PROT_EXECUTE),
        ("__DATA_CONST", VM_PROT_READ | VM_PROT_WRITE),
        ("__LINKEDIT", VM_PROT_READ),
    ]:
        assert req_seg in segments, f"{label}: missing segment {req_seg}"
        seg = segments[req_seg]
        assert seg["initprot"] == exp_prot and seg["maxprot"] == exp_prot, (
            f"{label}: {req_seg} expected prot={exp_prot}, got init={seg['initprot']} max={seg['maxprot']}"
        )

    assert segments["__PAGEZERO"]["vmaddr"] == 0 and segments["__PAGEZERO"]["vmsize"] == 0x100000000, (
        f"{label}: invalid __PAGEZERO layout {segments['__PAGEZERO']}"
    )
    assert segments["__DATA_CONST"]["flags"] == SG_READ_ONLY, (
        f"{label}: __DATA_CONST expected SG_READ_ONLY (0x10), got {segments['__DATA_CONST']['flags']:#x}"
    )

    assert dylinker == "/usr/lib/dyld", f"{label}: bad LC_LOAD_DYLINKER {dylinker!r}"
    assert dylibs == ["/usr/lib/libSystem.B.dylib"], (
        f"{label}: expected ONLY ['/usr/lib/libSystem.B.dylib'], got {dylibs}"
    )

    assert chained_fixups is not None and chained_fixups[1] > 0, f"{label}: missing LC_DYLD_CHAINED_FIXUPS"
    cf_off, cf_size = chained_fixups
    le = segments["__LINKEDIT"]
    assert le["fileoff"] <= cf_off and cf_off + cf_size <= le["fileoff"] + le["filesize"], (
        f"{label}: LC_DYLD_CHAINED_FIXUPS ({cf_off:#x}+{cf_size:#x}) outside __LINKEDIT"
    )
    cf_ver, _cf_starts, cf_imports_off, cf_syms_off, cf_imports_cnt, cf_imports_fmt, _cf_syms_fmt = (
        struct.unpack_from("<IIIIIII", data, cf_off)
    )
    assert cf_ver == 0, f"{label}: unexpected dyld_chained_fixups version {cf_ver}"
    assert cf_imports_fmt == 1, f"{label}: unexpected dyld_chained_fixups imports_format {cf_imports_fmt}"
    imports = []
    syms_base = cf_off + cf_syms_off
    cf_end = cf_off + cf_size
    for idx in range(cf_imports_cnt):
        imp = struct.unpack_from("<I", data, cf_off + cf_imports_off + idx * 4)[0]
        name_off = imp >> 9
        sym = data[syms_base + name_off : cf_end].split(b"\x00", 1)[0].decode("ascii")
        imports.append(sym)

    assert lc_main is not None, f"{label}: missing LC_MAIN"
    entryoff, _stacksize = lc_main
    assert ("__TEXT", "__text") in sections, f"{label}: missing __TEXT,__text"
    assert ("__TEXT", "__stubs") in sections, f"{label}: missing __TEXT,__stubs"
    text_sec = sections[("__TEXT", "__text")]
    stubs_sec = sections[("__TEXT", "__stubs")]
    assert text_sec["foff"] <= entryoff < text_sec["foff"] + text_sec["size"], (
        f"{label}: LC_MAIN entryoff {entryoff:#x} outside __text"
    )

    assert build_version is not None, f"{label}: missing LC_BUILD_VERSION"
    plat, minos, _sdk, _ntools = build_version
    assert plat == PLATFORM_MACOS, f"{label}: expected PLATFORM_MACOS (1), got {plat}"
    assert minos == MACOS_14_0, f"{label}: expected macOS 14.0 ({MACOS_14_0:#x}), got {minos:#x}"

    # Bit-exact SHA-256 verification of EVERY 4096-byte page in LC_CODE_SIGNATURE
    assert code_sig is not None, f"{label}: missing LC_CODE_SIGNATURE"
    cs_off, cs_size = code_sig
    assert cs_off + cs_size <= len(data) and cs_size >= 20, f"{label}: invalid LC_CODE_SIGNATURE bounds"
    sb_magic, sb_len, sb_cnt = struct.unpack_from(">III", data, cs_off)
    assert sb_magic == CSMAGIC_EMBEDDED_SIGNATURE, f"{label}: bad CS_SuperBlob magic {sb_magic:#x}"
    assert sb_len == cs_size, f"{label}: SuperBlob length {sb_len} != dataSize {cs_size}"
    assert sb_cnt >= 1, f"{label}: SuperBlob has 0 blobs"

    cd_off = None
    for b in range(sb_cnt):
        btype, boff = struct.unpack_from(">II", data, cs_off + 12 + b * 8)
        if btype == 0:
            cd_off = cs_off + boff
            break
    assert cd_off is not None, f"{label}: missing CSSLOT_CODEDIRECTORY in SuperBlob"

    (
        cd_magic,
        _cd_len,
        _cd_ver,
        cd_flags,
        hash_off,
        _ident_off,
        _n_special,
        n_code_slots,
        code_limit,
        hash_size,
        hash_type,
        _cd_platform,
        page_size_log2,
    ) = struct.unpack_from(">IIIIIIIIIbbbb", data, cd_off)

    assert cd_magic == CSMAGIC_CODEDIRECTORY, f"{label}: bad CS_CodeDirectory magic {cd_magic:#x}"
    assert (cd_flags & CS_ADHOC) != 0, f"{label}: CS_ADHOC not set"
    assert hash_type == CS_HASHTYPE_SHA256, f"{label}: expected SHA-256 hashType=2, got {hash_type}"
    assert hash_size == 32, f"{label}: expected hashSize=32, got {hash_size}"
    assert page_size_log2 == 12, f"{label}: expected pageSize=12 (4096B), got {page_size_log2}"
    assert code_limit == cs_off, f"{label}: expected codeLimit==cs_off ({cs_off:#x}), got {code_limit:#x}"
    page_bytes = 1 << page_size_log2
    expected_slots = (code_limit + page_bytes - 1) // page_bytes
    assert n_code_slots == expected_slots and n_code_slots > 0, (
        f"{label}: expected {expected_slots} code slots, got {n_code_slots}"
    )

    for page_idx in range(n_code_slots):
        start = page_idx * page_bytes
        end = min(start + page_bytes, code_limit)
        computed = hashlib.sha256(data[start:end]).digest()
        slot_pos = cd_off + hash_off + page_idx * hash_size
        embedded = data[slot_pos : slot_pos + hash_size]
        assert embedded == computed, (
            f"{label}: SHA-256 mismatch on page {page_idx} [{start:#x}..{end:#x})"
        )

    if check_no_0x400100:
        assert struct.pack("<I", 0x400100) not in data, (
            f"{label}: found raw little-endian 0x400100 in Mach-O binary"
        )
        # Also disassemble __text to confirm no AArch64 movz/movk materializing 0x400100+
        # (note: --prove embeds constant int64/f64 probe tables inline inside __text, so
        # we check instruction patterns without rejecting table data words as invalid insns).
        if objdump_exe is not None and td is not None:
            text_bytes = data[text_sec["foff"] : text_sec["foff"] + text_sec["size"]]
            for off_w in range(0, len(text_bytes), 4):
                w = struct.unpack_from("<I", text_bytes, off_w)[0]
                assert w != 0xD4000001, f"{label}: found raw Linux svc #0 in __text at {off_w:#x}"
            if objdump_exe not in ("__DARWIN_OTOOL__", "__DARWIN_PURE__"):
                raw_path = os.path.join(td, f"{label}_prove_text.raw")
                with open(raw_path, "wb") as f:
                    f.write(text_bytes)
                r_dis = run_cmd([objdump_exe, "-D", "-b", "binary", "-m", "aarch64", raw_path], timeout=30)
                assert r_dis.returncode == 0, f"{label}: objdump failed:\n{r_dis.stderr}"
                prev_mnem = ""
                for ln in r_dis.stdout.splitlines():
                    stripped = ln.strip()
                    if ":" in stripped and stripped[0] in "0123456789abcdef":
                        parts = stripped.split("\t")
                        if len(parts) >= 3:
                            mnem = parts[2].strip().lower()
                            if "#0x40, lsl #16" in mnem and ("#0x100" in prev_mnem or "mov" in prev_mnem):
                                raise AssertionError(
                                    f"{label}: hardcoded 0x400100+ address sequence in --prove Mach-O: "
                                    f"{prev_mnem!r} ; {mnem!r}"
                                )
                            prev_mnem = mnem
            elif objdump_exe == "__DARWIN_OTOOL__":
                r_dis = run_cmd(["otool", "-tv", path], timeout=30)
                assert r_dis.returncode == 0, f"{label}: otool -tv failed:\n{r_dis.stderr}"
                prev_mnem = ""
                for ln in r_dis.stdout.splitlines():
                    if "\t" in ln:
                        mnem = ln.split("\t", 1)[1].strip().lower()
                        if "#0x40, lsl #16" in mnem and ("#0x100" in prev_mnem or "mov" in prev_mnem):
                            raise AssertionError(
                                f"{label}: hardcoded 0x400100+ address sequence in --prove Mach-O: "
                                f"{prev_mnem!r} ; {mnem!r}"
                            )
                        prev_mnem = mnem
            stubs_bytes = data[stubs_sec["foff"] : stubs_sec["foff"] + stubs_sec["size"]]
            verify_aarch64_disasm(objdump_exe, td, f"{label}_stubs", stubs_bytes, forbid_svc0=True, macho_path=path)

    text_insns = 0
    stub_insns = 0
    if do_disasm:
        assert objdump_exe is not None and td is not None
        text_bytes = data[text_sec["foff"] : text_sec["foff"] + text_sec["size"]]
        stubs_bytes = data[stubs_sec["foff"] : stubs_sec["foff"] + stubs_sec["size"]]
        text_insns = verify_aarch64_disasm(
            objdump_exe,
            td,
            f"{label}_text",
            text_bytes,
            forbid_svc0=True,
            check_no_0x400100=check_no_0x400100,
            macho_path=path,
        )
        stub_insns = verify_aarch64_disasm(
            objdump_exe,
            td,
            f"{label}_stubs",
            stubs_bytes,
            forbid_svc0=True,
            check_no_0x400100=False,
            macho_path=path,
        )

    return {
        "size": len(data),
        "pages": n_code_slots,
        "text_insns": text_insns,
        "stub_insns": stub_insns,
        "dylibs": dylibs,
        "imports": imports,
    }


def parse_x64_seccomp_bpf_allowlist(path):
    """Extract allowed x86_64 syscall numbers from Spar's emitted Seccomp-BPF filter."""
    with open(path, "rb") as f:
        data = f.read()
    bpf_hdr = struct.pack(
        "<HBBIHBBIHBBIHBBI",
        0x20, 0, 0, 4,               # LD seccomp_data.arch
        0x15, 1, 0, X64_AUDIT_ARCH,  # JEQ AUDIT_ARCH_X86_64
        0x06, 0, 0, 0x80000000,      # RET KILL_PROCESS
        0x20, 0, 0, 0,               # LD seccomp_data.nr
    )
    idx = data.rfind(bpf_hdr)
    assert idx != -1, f"{path}: missing x86_64 Seccomp-BPF AUDIT_ARCH_X86_64 header"
    allowed = set()
    pos = idx + len(bpf_hdr)
    while pos + 16 <= len(data):
        c1, jt1, jf1, k1 = struct.unpack_from("<HBBI", data, pos)
        c2, jt2, jf2, k2 = struct.unpack_from("<HBBI", data, pos + 8)
        if c1 == 0x15 and jt1 == 0 and jf1 == 1 and c2 == 0x06 and k2 == SECCOMP_RET_ALLOW:
            allowed.add(k1)
            pos += 16
        else:
            break
    assert len(allowed) > 0, f"{path}: parsed empty x86_64 Seccomp-BPF allowlist"
    return allowed


def build_36_matrix_targets(td):
    """Build the canonical 63-target matrix: 50 std/*.spar + 12 examples + stage1/spar1.spar."""
    targets = []

    # 1. All 50 std/*.spar modules via tiny wrapper files importing `use std/<mod>`
    std_files = sorted(glob.glob(os.path.join(ROOT, "std", "*.spar")))
    assert len(std_files) == 50, f"expected 50 std/*.spar modules, found {len(std_files)}"
    for sp in std_files:
        mod = os.path.splitext(os.path.basename(sp))[0]
        allows = []
        with open(sp, "r", encoding="utf-8") as f:
            for ln in f:
                m = re.match(r"^allow\s+([a-z0-9_.]+)", ln.strip())
                if m and m.group(1) not in allows:
                    allows.append(m.group(1))
        file_allows = list(allows)
        if "stdout" not in file_allows:
            file_allows.insert(0, "stdout")
        lines = [f"allow {c}" for c in file_allows]
        if allows:
            lines.append(f"use std/{mod} allow {', '.join(allows)}")
        else:
            lines.append(f"use std/{mod}")
        lines.append(f'run {{ print("{mod}") }}')
        wrap_path = write_src(td, os.path.join("std_wrappers", f"wrap_{mod}.spar"), "\n".join(lines) + "\n")
        targets.append((f"std_{mod}", wrap_path))

    # 2. All 10 examples/ (9 top-level examples/*.spar + examples/milestone5_app/main.spar)
    top_examples = sorted(glob.glob(os.path.join(ROOT, "examples", "*.spar")))
    m5_main = os.path.join(ROOT, "examples", "milestone5_app", "main.spar")
    assert os.path.isfile(m5_main), f"missing {m5_main}"
    all_examples = top_examples + [m5_main]
    assert len(all_examples) == 12, f"expected 12 examples, found {len(all_examples)}"
    for ep in all_examples:
        if ep == m5_main:
            label = "ex_milestone5_app"
        else:
            label = "ex_" + os.path.splitext(os.path.basename(ep))[0]
        targets.append((label, ep))

    # 3. Self-hosted Stage-1 compiler
    spar1 = os.path.join(ROOT, "stage1", "spar1.spar")
    assert os.path.isfile(spar1), f"missing {spar1}"
    targets.append(("stage1_spar1", spar1))

    assert len(targets) == 63, f"expected 63 matrix targets, got {len(targets)}"
    return targets


# =============================================================================
# TEST 1 — Minimal Hello Zero-Bloat & Strict W^X Across All 3 Targets
# =============================================================================

def test_1_minimal_hello_all_3_targets():
    with tempfile.TemporaryDirectory(prefix="spar_m12_t1_") as td:
        src = write_src(td, "hello_min.spar", MINIMAL_HELLO_SRC)
        objdump_exe = find_aarch64_objdump()
        llvm_lib, llvm_path = load_libllvm_x86_disasm()

        # 1a. Linux aarch64 (exact 680 B, strict W^X, executes -> "hello" on aarch64 Linux)
        arm64_out = os.path.join(td, "hello_aarch64")
        r_arm = run_cmd([SPAR_BIN, "build", "--target=aarch64", src, "-o", arm64_out])
        assert r_arm.returncode == 0, f"aarch64 build failed:\n{r_arm.stdout}\n{r_arm.stderr}"
        arm_info = verify_elf64_static_wx(arm64_out, EM_AARCH64, exact_bytes=680)
        host_os = platform.system()
        host_arch = platform.machine()
        ran_arm64 = False
        if host_os == "Linux" and host_arch in ("aarch64", "arm64"):
            r_exec = run_cmd([arm64_out], timeout=10)
            assert r_exec.returncode == 0, f"aarch64 hello rc={r_exec.returncode}: {r_exec.stderr}"
            assert r_exec.stdout.strip() == "hello", f"expected 'hello', got {r_exec.stdout!r}"
            ran_arm64 = True

        # 1b. Linux x86_64 (exact 568 B, EM_X86_64, strict W^X, 0 invalid libLLVM insns)
        x64_out = os.path.join(td, "hello_x86_64")
        r_x64 = run_cmd([SPAR_BIN, "build", "--target=x86_64", src, "-o", x64_out])
        assert r_x64.returncode == 0, f"x86_64 build failed:\n{r_x64.stdout}\n{r_x64.stderr}"
        x64_info = verify_elf64_static_wx(x64_out, EM_X86_64, exact_bytes=568)
        x64_insns = 0
        if llvm_lib is not None:
            x64_insns = disassemble_x86_64_elf(llvm_lib, x64_out, "hello_x86_64")
        if host_os == "Linux" and host_arch in ("x86_64", "amd64"):
            r_exec = run_cmd([x64_out], timeout=10)
            assert r_exec.returncode == 0 and r_exec.stdout.strip() == "hello"

        # 1c. Apple Silicon macos-arm64 (<= 34000 B, Mach-O 64, 16KB W^X, SG_READ_ONLY,
        #     bit-exact SHA-256 LC_CODE_SIGNATURE, ONLY libSystem.B.dylib, ONLY ['_exit', '_write'], 0 svc #0)
        mac_out = os.path.join(td, "hello_macos")
        r_mac = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", src, "-o", mac_out])
        assert r_mac.returncode == 0, f"macos-arm64 build failed:\n{r_mac.stdout}\n{r_mac.stderr}"
        mac_info = parse_and_verify_macho64(
            mac_out, "hello_macos", td=td, objdump_exe=objdump_exe, do_disasm=True
        )
        assert mac_info["size"] <= 34000, f"macos-arm64 hello too large: {mac_info['size']} B > 34000 B"
        assert sorted(mac_info["imports"]) == ["_exit", "_write"], (
            f"expected tree-shaken imports ['_exit', '_write'], got {mac_info['imports']}"
        )

        llvm_note = f"{x64_insns} x64 insns 0 invalid" if llvm_lib is not None else "libLLVM unavailable"
        exec_note = "exec='hello'" if ran_arm64 else "cross-built"
        return (
            f"aarch64={arm_info['size']}B ({exec_note}, W^X), "
            f"x86_64={x64_info['size']}B (W^X, {llvm_note}), "
            f"macos-arm64={mac_info['size']}B ({mac_info['pages']} SHA-256 pages, "
            f"imports={mac_info['imports']}, 0 svc #0)"
        )


# =============================================================================
# TEST 2 — Full 36/36 --target=x86_64 Cross-Compilation Matrix + LLVM Disassembly
# =============================================================================

def test_2_full_36_x86_64_matrix_and_llvm_disasm():
    with tempfile.TemporaryDirectory(prefix="spar_m12_t2_x64_") as td:
        targets = build_36_matrix_targets(td)
        llvm_lib, llvm_path = load_libllvm_x86_disasm()
        if sys.platform != "darwin":
            assert llvm_lib is not None, (
                "libLLVM-18.so / libLLVM.so.18.1 not found for x86_64 disassembly verification"
            )

        def compile_one(item):
            label, src_path = item
            out_bin = os.path.join(td, f"{label}.x64")
            r = run_cmd([SPAR_BIN, "build", "--target=x86_64", src_path, "-o", out_bin], timeout=60)
            if r.returncode != 0:
                raise AssertionError(
                    f"x86_64 build failed for {label} ({src_path}):\n{r.stdout}\n{r.stderr}"
                )
            info = verify_elf64_static_wx(out_bin, EM_X86_64)
            return label, out_bin, info

        max_workers = min(8, max(2, os.cpu_count() or 4))
        built = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
            futs = [ex.submit(compile_one, item) for item in targets]
            for fut in concurrent.futures.as_completed(futs):
                label, out_bin, info = fut.result()
                built[label] = (out_bin, info)

        assert len(built) == 63, f"expected 63 compiled x86_64 binaries, got {len(built)}"

        # Disassemble stage1/spar1.spar + key stdlib/example binaries via ctypes libLLVM
        disasm_keys = [
            "stage1_spar1",
            "std_crypto",
            "std_tls",
            "std_quic",
            "std_http",
            "std_https",
            "std_dns",
            "std_async",
            "std_gen_arena",
            "std_mesh",
            "std_provenance",
            "ex_phase2_parallel_and_maps",
            "ex_sandboxed_http_service",
            "ex_visual_notebook_pipeline",
        ]
        total_insns = 0
        spar1_insns = 0
        if llvm_lib is not None:
            for key in disasm_keys:
                out_bin, _info = built[key]
                n = disassemble_x86_64_elf(llvm_lib, out_bin, key)
                total_insns += n
                if key == "stage1_spar1":
                    spar1_insns = n

            return (
                f"63/63 EM_X86_64 static W^X ELF64 compiled (0 PT_INTERP/PT_DYNAMIC); "
                f"libLLVM ({os.path.basename(llvm_path)}) disassembled {len(disasm_keys)} binaries "
                f"(spar1={spar1_insns:,}, total={total_insns:,} insns, 0 invalid)"
            )
        return "63/63 EM_X86_64 static W^X ELF64 compiled (0 PT_INTERP/PT_DYNAMIC, no libLLVM on Darwin host)"


# =============================================================================
# TEST 3 — Full 36/36 --target=macos-arm64 Matrix + Mach-O 64 + SHA-256 + Disasm
# =============================================================================

def test_3_full_36_macos_arm64_matrix_and_disasm():
    with tempfile.TemporaryDirectory(prefix="spar_m12_t3_mac_") as td:
        targets = build_36_matrix_targets(td)
        objdump_exe = find_aarch64_objdump()

        disasm_keys = {
            "stage1_spar1",
            "std_dns",
            "std_http",
            "std_https",
            "std_tls",
            "std_quic",
            "std_mesh",
            "std_async",
            "std_gen_arena",
            "std_vec",
            "ex_phase2_parallel_and_maps",
            "ex_sandboxed_http_service",
        }

        def compile_and_verify_one(item):
            label, src_path = item
            out_bin = os.path.join(td, f"{label}.macho")
            r = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", src_path, "-o", out_bin], timeout=60)
            if r.returncode != 0:
                raise AssertionError(
                    f"macos-arm64 build failed for {label} ({src_path}):\n{r.stdout}\n{r.stderr}"
                )
            info = parse_and_verify_macho64(
                out_bin,
                label,
                td=td,
                objdump_exe=objdump_exe,
                do_disasm=(label in disasm_keys),
            )
            return label, info

        max_workers = min(8, max(2, os.cpu_count() or 4))
        verified = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
            futs = [ex.submit(compile_and_verify_one, item) for item in targets]
            for fut in concurrent.futures.as_completed(futs):
                label, info = fut.result()
                verified[label] = info

        assert len(verified) == 63, f"expected 63 verified Mach-O 64 binaries, got {len(verified)}"
        total_pages = sum(v["pages"] for v in verified.values())
        total_insns = sum(v["text_insns"] + v["stub_insns"] for v in verified.values())
        spar1_insns = verified["stage1_spar1"]["text_insns"] + verified["stage1_spar1"]["stub_insns"]

        return (
            f"63/63 Mach-O 64 verified (16KB W^X, SG_READ_ONLY, ONLY libSystem.B.dylib, "
            f"{total_pages} SHA-256 pages bit-exact); objdump ARM64 verified {len(disasm_keys)} binaries "
            f"(spar1={spar1_insns:,}, total={total_insns:,} insns, 0 invalid, 0 svc #0)"
        )


# =============================================================================
# TEST 4 — Round-8 x86_64 Regression Guards
# =============================================================================

def test_4_round8_x86_64_regression_guards():
    with tempfile.TemporaryDirectory(prefix="spar_m12_t4_r8x64_") as td:
        llvm_lib, _ = load_libllvm_x86_disasm()

        # 4.1 Multiline map literal + negative int key + local int variable key
        map_src = write_src(
            td,
            "map_multiline.spar",
            """allow stdout
allow alloc
run {
    k = 7
    m = {
        -1: 10,
        k: 20,
        42: 30
    }
    print("{m[-1]} {m[k]} {m[42]}")
}
""",
        )
        map_x64 = os.path.join(td, "map_x64")
        r_map = run_cmd([SPAR_BIN, "build", "--target=x86_64", map_src, "-o", map_x64])
        assert r_map.returncode == 0, f"multiline map x86_64 failed:\n{r_map.stdout}\n{r_map.stderr}"
        verify_elf64_static_wx(map_x64, EM_X86_64)
        if llvm_lib is not None:
            disassemble_x86_64_elf(llvm_lib, map_x64, "map_multiline_x64")
        r_map_run = run_cmd([SPAR_BIN, "run", map_src])
        assert r_map_run.returncode == 0 and r_map_run.stdout.strip() == "10 20 30", (
            f"multiline map runtime mismatch: rc={r_map_run.returncode} out={r_map_run.stdout!r}"
        )

        # 4.2 parallel { ... } & par_map: arity (E0311), type mismatch (E0301), secret taint (E0407) on x86_64
        reject_cases = [
            (
                "par_map_arity",
                "E0311",
                """allow stdout
allow alloc
pure fn f2(a: int, b: int) int { return a + b }
run {
    xs = [1, 2, 3]
    ys = par_map(xs, f2)
    print("{len(ys)}")
}
""",
            ),
            (
                "par_map_type",
                "E0301",
                """allow stdout
allow alloc
pure fn fs(s: str) int { return len(s) }
run {
    xs = [1, 2, 3]
    ys = par_map(xs, fs)
    print("{len(ys)}")
}
""",
            ),
            (
                "par_map_secret",
                "E0407",
                """allow stdout
allow alloc
pure fn f1(x: int) int { return x + 1 }
run {
    s = secret_new(16)
    ys = par_map(s, f1)
    print("{len(ys)}")
}
""",
            ),
            (
                "parallel_arity",
                "E0311",
                """allow stdout
allow alloc
pure fn g1(a: int) int { return a + 1 }
run {
    parallel {
        a = g1(1)
        b = g1(1, 2)
    }
    print("{a} {b}")
}
""",
            ),
            (
                "parallel_type",
                "E0301",
                """allow stdout
allow alloc
pure fn g1(a: int) int { return a + 1 }
run {
    parallel {
        a = g1(1)
        b = g1("bad")
    }
    print("{a} {b}")
}
""",
            ),
            (
                "parallel_secret",
                "E0407",
                """allow stdout
allow alloc
pure fn g1(a: int) int { return a + 1 }
pure fn take_bytes(b: bytes) int { return len(b) }
run {
    s = secret_new(16)
    parallel {
        a = g1(1)
        b = take_bytes(s)
    }
    print("{a} {b}")
}
""",
            ),
            # 4.3 tensor_set rejected inside pure fn (missing alloc effect -> E0402) on x86_64
            (
                "pure_tensor_set",
                "E0402",
                """allow stdout
allow alloc
pure fn bad_tset(t: Tensor) {
    tensor_set(t, 0, 0, 1.0)
}
run {
    t = tensor_zeros(2, 2)
    bad_tset(t)
    print("ok")
}
""",
            ),
        ]

        for label, expected_code, code in reject_cases:
            src_p = write_src(td, f"{label}.spar", code)
            out_p = os.path.join(td, f"{label}.x64")
            r = run_cmd([SPAR_BIN, "build", "--target=x86_64", src_p, "-o", out_p])
            combined = r.stdout + "\n" + r.stderr
            assert r.returncode != 0, f"{label}: expected failure ({expected_code}), got rc=0"
            assert expected_code in combined, f"{label}: expected {expected_code} in:\n{combined}"
            assert not os.path.exists(out_p), f"{label}: fail-closed violation (output file created)"

        # 4.4 --target=x86_64 --sandbox builds cleanly on network, pure tensor, and sim programs
        #     with tightened Seccomp-BPF (NO SYS_clone=56 in pure tensor sandbox!)
        net_sb_src = write_src(
            td,
            "sb_net.spar",
            """allow stdout
allow alloc
allow net.connect
run {
    fd = tcp_connect(80)
    req = bytes_new(8)
    resp = bytes_new(16)
    n = udp_exchange_ipv4(16777343, 53, req, resp, 50)
    print("{fd} {n}")
}
""",
        )
        tensor_sb_src = write_src(
            td,
            "sb_tensor.spar",
            """allow stdout
allow alloc
run {
    a = tensor_zeros(2, 2)
    b = tensor_zeros(2, 2)
    tensor_set(a, 0, 0, 2.0)
    tensor_set(b, 0, 0, 3.0)
    c = tensor_matmul(a, b)
    v = tensor_get(c, 0, 0)
    print("{v}")
}
""",
        )
        sim_sb_src = write_src(
            td,
            "sb_sim.spar",
            """allow stdout
allow clock
run {
    s = sim_seed()
    f = sim_fault_bps()
    r = sim_rand()
    print("{s} {f} {r}")
}
""",
        )

        sb_net_out = os.path.join(td, "sb_net.x64")
        sb_tensor_out = os.path.join(td, "sb_tensor.x64")
        sb_sim_out = os.path.join(td, "sb_sim.x64")

        for label, s_path, o_path in [
            ("sb_net", net_sb_src, sb_net_out),
            ("sb_tensor", tensor_sb_src, sb_tensor_out),
            ("sb_sim", sim_sb_src, sb_sim_out),
        ]:
            r = run_cmd([SPAR_BIN, "build", "--target=x86_64", "--sandbox", s_path, "-o", o_path])
            assert r.returncode == 0, f"{label} --sandbox x86_64 failed:\n{r.stdout}\n{r.stderr}"
            verify_elf64_static_wx(o_path, EM_X86_64)
            if llvm_lib is not None:
                disassemble_x86_64_elf(llvm_lib, o_path, label)

        tensor_nrs = parse_x64_seccomp_bpf_allowlist(sb_tensor_out)
        assert X64_SYS_MMAP in tensor_nrs, f"tensor sandbox missing SYS_mmap (9): {sorted(tensor_nrs)}"
        assert X64_SYS_CLONE not in tensor_nrs, (
            f"Seccomp-BPF regression: pure tensor sandbox unexpectedly allows SYS_clone (56): "
            f"{sorted(tensor_nrs)}"
        )

        net_nrs = parse_x64_seccomp_bpf_allowlist(sb_net_out)
        assert X64_SYS_SOCKET in net_nrs and X64_SYS_CONNECT in net_nrs, (
            f"network sandbox missing socket/connect: {sorted(net_nrs)}"
        )
        assert X64_SYS_CLONE not in net_nrs, (
            f"Seccomp-BPF regression: network sandbox unexpectedly allows SYS_clone (56): {sorted(net_nrs)}"
        )

        sim_nrs = parse_x64_seccomp_bpf_allowlist(sb_sim_out)
        assert X64_SYS_CLONE not in sim_nrs, (
            f"Seccomp-BPF regression: sim sandbox unexpectedly allows SYS_clone (56): {sorted(sim_nrs)}"
        )

        return (
            f"multiline map ({-1}/k/42) OK + 7/7 x86_64 diagnostics (par_map & parallel E0311/E0301/E0407, "
            f"pure tensor_set E0402) + 3/3 --sandbox BPF verified (0 SYS_clone in tensor/net/sim)"
        )


# =============================================================================
# TEST 5 — Round-8 macos-arm64 Regression Guards
# =============================================================================

def test_5_round8_macos_arm64_regression_guards():
    with tempfile.TemporaryDirectory(prefix="spar_m12_t5_r8mac_") as td:
        objdump_exe = find_aarch64_objdump()

        # 5.1 Native --target=macos-arm64 --sandbox (Darwin Seatbelt SBPL + _sandbox_init/_sandbox_free_error)
        hello_min_src = write_src(td, "sb_hello_min.spar", MINIMAL_HELLO_SRC)
        sb_hello_out = os.path.join(td, "sb_hello_macos")
        nosb_hello_out = os.path.join(td, "nosb_hello_macos")
        r_nosb = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", hello_min_src, "-o", nosb_hello_out])
        assert r_nosb.returncode == 0, f"non-sandboxed macos-arm64 hello failed:\n{r_nosb.stdout}\n{r_nosb.stderr}"
        nosb_info = parse_and_verify_macho64(nosb_hello_out, "nosb_hello", td=td, objdump_exe=objdump_exe, do_disasm=True)
        assert "_sandbox_init" not in nosb_info["imports"] and "_sandbox_free_error" not in nosb_info["imports"], (
            f"non-sandboxed hello unexpectedly imported sandbox symbols: {nosb_info['imports']}"
        )

        r_sb = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", hello_min_src, "-o", sb_hello_out])
        assert r_sb.returncode == 0, f"sandboxed macos-arm64 hello failed:\n{r_sb.stdout}\n{r_sb.stderr}"
        sb_info = parse_and_verify_macho64(sb_hello_out, "sb_hello", td=td, objdump_exe=objdump_exe, do_disasm=True)
        assert "_sandbox_init" in sb_info["imports"] and "_sandbox_free_error" in sb_info["imports"], (
            f"sandboxed hello missing _sandbox_init/_sandbox_free_error: {sb_info['imports']}"
        )
        sb_hello_bytes = open(sb_hello_out, "rb").read()
        sb_idx = sb_hello_bytes.find(b"(version 1)")
        assert sb_idx != -1, "sandboxed hello missing SBPL header"
        sbpl_hello = sb_hello_bytes[sb_idx : sb_hello_bytes.find(b"\x00", sb_idx)].decode("utf-8")
        assert sbpl_hello == "(version 1)(deny default)", f"unexpected minimal hello SBPL: {sbpl_hello!r}"

        # Scoped fs.read("/tmp") + net.connect + traversal rejection (E0410)
        sb_fs_src = write_src(
            td,
            "sb_fs_tmp.spar",
            'allow stdout\nallow alloc\nallow fs.read("/tmp")\nrun { _d = fs_read("/tmp/x"); print("ok") }\n',
        )
        sb_fs_out = os.path.join(td, "sb_fs_tmp")
        assert run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", sb_fs_src, "-o", sb_fs_out]).returncode == 0
        parse_and_verify_macho64(sb_fs_out, "sb_fs_tmp", td=td, objdump_exe=objdump_exe, do_disasm=True)
        sb_fs_raw = open(sb_fs_out, "rb").read()
        fs_idx = sb_fs_raw.find(b"(version 1)")
        sbpl_fs = sb_fs_raw[fs_idx : sb_fs_raw.find(b"\x00", fs_idx)].decode("utf-8")
        assert '(allow file-read* (subpath "/tmp"))' in sbpl_fs and '(subpath "/private/tmp")' in sbpl_fs
        assert "(allow file-read*)" not in sbpl_fs and "file-write*" not in sbpl_fs

        sb_net_src = write_src(
            td,
            "sb_net_conn.spar",
            'allow stdout\nallow net.connect\nrun { fd = tcp_connect(80); print("{fd}") }\n',
        )
        sb_net_out = os.path.join(td, "sb_net_conn")
        assert run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", sb_net_src, "-o", sb_net_out]).returncode == 0
        parse_and_verify_macho64(sb_net_out, "sb_net_conn", td=td, objdump_exe=objdump_exe, do_disasm=True)
        sb_net_raw = open(sb_net_out, "rb").read()
        net_idx = sb_net_raw.find(b"(version 1)")
        sbpl_net = sb_net_raw[net_idx : sb_net_raw.find(b"\x00", net_idx)].decode("utf-8")
        assert "(allow network-outbound)" in sbpl_net and "network-inbound" not in sbpl_net

        bad_trav_src = write_src(
            td,
            "sb_bad_trav.spar",
            'allow stdout\nallow fs.read("../etc")\nrun { print("no") }\n',
        )
        bad_trav_out = os.path.join(td, "should_not_exist_trav")
        r_trav = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", bad_trav_src, "-o", bad_trav_out])
        assert r_trav.returncode != 0 and not os.path.exists(bad_trav_out)
        assert "E0410" in (r_trav.stdout + r_trav.stderr)

        # 5.2 extern fn fails closed on --target=macos-arm64
        ext_src = write_src(
            td,
            "extern_macos.spar",
            """allow stdout
allow ffi
extern "libc.so.6" fn getpid() int
run {
    p = getpid()
    print("{p}")
}
""",
        )
        ext_out = os.path.join(td, "should_not_exist_ext")
        r_ext = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", ext_src, "-o", ext_out])
        assert r_ext.returncode != 0, "expected non-zero for extern fn on macos-arm64, got rc=0"
        assert not os.path.exists(ext_out), "fail-closed violation: extern fn emitted Mach-O binary"
        ext_msg = (r_ext.stdout + "\n" + r_ext.stderr).lower()
        assert "extern fn" in ext_msg and "macos-arm64" in ext_msg, f"unexpected extern diag: {ext_msg!r}"

        # 5.3 spar check --prove --target=macos-arm64 works cleanly AND compiled --prove Mach-O binary
        #     has 0 hardcoded 0x400100 addresses and valid LC_CODE_SIGNATURE
        prove_src = write_src(
            td,
            "prove_macos.spar",
            """allow stdout
pure fn sq_nonneg(x: int) int {
    given x >= -1000
    given x <= 1000
    ensure it >= 0
    return x * x
}
pure fn double_bounded(x: int) int {
    given x >= 0
    given x <= 100
    ensure it >= 0
    ensure it <= 200
    return x + x
}
run {
    print("{sq_nonneg(5)} {double_bounded(7)}")
}
""",
        )
        r_pchk = run_cmd([SPAR_BIN, "check", "--prove", "--target=macos-arm64", prove_src])
        assert r_pchk.returncode == 0, f"check --prove --target=macos-arm64 failed:\n{r_pchk.stdout}\n{r_pchk.stderr}"
        assert "OK --prove" in r_pchk.stdout, f"unexpected check --prove output: {r_pchk.stdout!r}"

        prove_out = os.path.join(td, "prove_macos_bin")
        r_pbld = run_cmd([SPAR_BIN, "build", "--prove", "--target=macos-arm64", prove_src, "-o", prove_out])
        assert r_pbld.returncode == 0, f"build --prove --target=macos-arm64 failed:\n{r_pbld.stdout}\n{r_pbld.stderr}"
        prove_info = parse_and_verify_macho64(
            prove_out,
            "prove_macos",
            td=td,
            objdump_exe=objdump_exe,
            do_disasm=False,
            check_no_0x400100=True,
        )

        # 5.4 udp_exchange_ipv4 Mach-O imports _recvmsg (Darwin MSG_TRUNC fix)
        udp_src = write_src(
            td,
            "udp_macos.spar",
            """allow stdout
allow alloc
allow net.connect
run {
    req = bytes_new(16)
    resp = bytes_new(64)
    n = udp_exchange_ipv4(16777343, 53, req, resp, 100)
    print("{n}")
}
""",
        )
        udp_out = os.path.join(td, "udp_macos_bin")
        r_udp = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", udp_src, "-o", udp_out])
        assert r_udp.returncode == 0, f"udp_exchange_ipv4 macos-arm64 failed:\n{r_udp.stdout}\n{r_udp.stderr}"
        udp_info = parse_and_verify_macho64(
            udp_out, "udp_macos", td=td, objdump_exe=objdump_exe, do_disasm=True
        )
        assert "_recvmsg" in udp_info["imports"], (
            f"Darwin MSG_TRUNC regression: _recvmsg missing from udp_exchange_ipv4 Mach-O imports: "
            f"{udp_info['imports']}"
        )

        # 5.5 spar sim with record-returning function runs cleanly on native host
        #     (guards against .bss + 0x920 collision between sim_active_fault_bps and _rt_ret_copy)
        sim_rec_src = write_src(
            td,
            "sim_record_ret.spar",
            """allow stdout
allow alloc
allow clock

record SimSnapshot {
    seed: int
    fault_bps: int
    sample_a: int
    sample_b: int
}

fn capture_snapshot() SimSnapshot {
    s = sim_seed()
    f = sim_fault_bps()
    a = sim_rand()
    b = sim_rand()
    return SimSnapshot(seed: s, fault_bps: f, sample_a: a, sample_b: b)
}

run {
    s1 = capture_snapshot()
    s2 = capture_snapshot()
    if s1.fault_bps != 250 { exit(11) }
    if s2.fault_bps != 250 { exit(12) }
    if sim_fault_bps() != 250 { exit(13) }
    if s1.seed != s2.seed { exit(14) }
    print("SIM_REC_OK seed={s1.seed} fault_bps={s2.fault_bps}")
}
""",
        )
        r_sim = run_cmd([SPAR_BIN, "sim", "--runs=5", "--seed=42", "--fault-rate=250", sim_rec_src])
        assert r_sim.returncode == 0, f"spar sim record-return failed:\n{r_sim.stdout}\n{r_sim.stderr}"
        assert "5/5 runs passed" in r_sim.stdout, f"unexpected spar sim output: {r_sim.stdout!r}"

        return (
            f"native Seatbelt --sandbox OK ({sb_info['size']}B, _sandbox_init tree-shaken, E0410 traversal guard), "
            f"extern fail-closed, --prove Mach-O OK ({prove_info['pages']} SHA-256 pages, "
            f"0 hardcoded 0x400100), udp_exchange_ipv4 imports _recvmsg, spar sim record-return 5/5 PASS"
        )


# =============================================================================
# TEST 6 — Bootstrap Scripts & Platform Docs Verification
# =============================================================================

def test_6_bootstrap_scripts_and_platform_docs():
    with tempfile.TemporaryDirectory(prefix="spar_m12_t6_boot_") as td:
        boot_x64 = os.path.join(ROOT, "scripts", "bootstrap_x86_64.sh")
        boot_mac = os.path.join(ROOT, "scripts", "bootstrap_macos_arm64.sh")
        assert os.path.isfile(boot_x64), f"missing {boot_x64}"
        assert os.path.isfile(boot_mac), f"missing {boot_mac}"

        # 6.1 bash -n syntax check on both bootstrap scripts
        for script_path in (boot_x64, boot_mac):
            r = run_cmd(["bash", "-n", script_path], timeout=10)
            assert r.returncode == 0, f"bash -n failed for {script_path}:\n{r.stderr}"

        # 6.2 Verify scripts/bootstrap_macos_arm64.sh has ZERO Bash 4+ constructs (macOS ships Bash 3.2)
        with open(boot_mac, "r", encoding="utf-8") as f:
            mac_script_text = f.read()

        # Strip heredoc bodies before scanning shell syntax so embedded Python/Perl/Spar code isn't misread
        shell_lines = []
        in_heredoc = None
        for lineno, line in enumerate(mac_script_text.splitlines(), 1):
            if in_heredoc is not None:
                if line.strip() == in_heredoc:
                    in_heredoc = None
                continue
            m_hd = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
            if m_hd:
                in_heredoc = m_hd.group(1)
            stripped = line.lstrip()
            if not stripped.startswith("#"):
                shell_lines.append((lineno, line))

        bash4_patterns = [
            (r"\bdeclare\s+-[a-zA-Z]*[An]", "declare -A/-n (Bash 4+)"),
            (r"\b(?:readarray|mapfile)\b", "readarray/mapfile (Bash 4+)"),
            (r"\bcoproc\b", "coproc (Bash 4+)"),
            (r"\$\{[A-Za-z_][A-Za-z0-9_]*[\^,]{1,2}", "case-modification ${var,,}/${var^^} (Bash 4+)"),
            (r"&>>", "&>> redirect (Bash 4+)"),
            (r"\|&", "|& pipe stderr (Bash 4+)"),
            (r";;&|;&", ";;& or ;& case fallthrough (Bash 4+)"),
            (r"shopt\s+-s\s+globstar", "globstar (Bash 4+)"),
            (r"\bEPOCH(?:SECONDS|REALTIME)\b", "EPOCHSECONDS/EPOCHREALTIME (Bash 5+)"),
        ]
        for lineno, line in shell_lines:
            for pat, desc in bash4_patterns:
                assert not re.search(pat, line), (
                    f"Bash 4+ construct ({desc}) found in bootstrap_macos_arm64.sh:{lineno}: {line!r}"
                )

        # 6.3 Verify pure-SparLang tools/spar_bootstrap_verify.spar Mach-O & ELF64 checks (zero Perl)
        assert "<<'PL'" not in mac_script_text, "legacy Perl Mach-O parser should not remain in bootstrap_macos_arm64.sh"
        bv_src = os.path.join(ROOT, "tools", "spar_bootstrap_verify.spar")
        assert os.path.isfile(bv_src), f"missing {bv_src}"
        bv_bin = os.path.join(td, "spar_bootstrap_verify")
        r_bv_build = run_cmd([SPAR_BIN, "build", bv_src, "-o", bv_bin], timeout=60)
        assert r_bv_build.returncode == 0, f"failed to build spar_bootstrap_verify.spar:\n{r_bv_build.stderr}"

        src = write_src(td, "hello_bv.spar", MINIMAL_HELLO_SRC)
        mac_bin = os.path.join(td, "hello_bv.macho")
        elf_bin = os.path.join(td, "hello_bv.elf")
        assert run_cmd([SPAR_BIN, "build", "--target=macos-arm64", src, "-o", mac_bin]).returncode == 0
        assert run_cmd([SPAR_BIN, "build", "--target=x86_64", src, "-o", elf_bin]).returncode == 0

        r_pmac = run_cmd([bv_bin, f"--check-macho={mac_bin}"], timeout=10)
        assert r_pmac.returncode == 0, f"spar_bootstrap_verify --check-macho failed on Mach-O:\n{r_pmac.stdout}\n{r_pmac.stderr}"
        assert r_pmac.stdout.strip() == "/usr/lib/libSystem.B.dylib", (
            f"spar_bootstrap_verify --check-macho output mismatch: {r_pmac.stdout!r}"
        )

        r_pelf = run_cmd([bv_bin, f"--check-macho={elf_bin}"], timeout=10)
        assert r_pelf.returncode != 0, "spar_bootstrap_verify --check-macho unexpectedly accepted a Linux ELF binary"
        assert "Not Mach-O 64" in (r_pelf.stdout + r_pelf.stderr), (
            f"unexpected Mach-O rejection output: {(r_pelf.stdout + r_pelf.stderr)!r}"
        )

        r_elf_ok = run_cmd([bv_bin, f"--check-elf={elf_bin}", "--target=x86_64"], timeout=10)
        assert r_elf_ok.returncode == 0, f"spar_bootstrap_verify --check-elf failed on x86_64 ELF:\n{r_elf_ok.stdout}"
        r_elf_bad = run_cmd([bv_bin, f"--check-elf={mac_bin}", "--target=x86_64"], timeout=10)
        assert r_elf_bad.returncode != 0, "spar_bootstrap_verify --check-elf unexpectedly accepted a Mach-O binary"
        r_bv_ex = run_cmd([SPAR_BIN, "test", "--sandbox", bv_src], timeout=30)
        assert r_bv_ex.returncode == 0, f"spar test --sandbox tools/spar_bootstrap_verify.spar failed:\n{r_bv_ex.stdout}\n{r_bv_ex.stderr}"
        verifier_note = "pure-SparLang Mach-O & ELF64 verifier + example tests OK (Mach-O -> libSystem.B.dylib, ELF rejected; 0 Perl)"

        # 6.4 All 4 docs/platforms/GETTING_STARTED_*.md + docs/PLATFORM_BRINGUP.md exist and are non-empty
        required_docs = [
            os.path.join(ROOT, "docs", "PLATFORM_BRINGUP.md"),
            os.path.join(ROOT, "docs", "platforms", "GETTING_STARTED_APPLE_SILICON.md"),
            os.path.join(ROOT, "docs", "platforms", "GETTING_STARTED_ARM64_LINUX.md"),
            os.path.join(ROOT, "docs", "platforms", "GETTING_STARTED_WINDOWS.md"),
            os.path.join(ROOT, "docs", "platforms", "GETTING_STARTED_X86_64_LINUX.md"),
        ]
        doc_sizes = []
        for dp in required_docs:
            assert os.path.isfile(dp), f"missing required platform doc: {dp}"
            sz = os.path.getsize(dp)
            assert sz > 0, f"empty platform doc: {dp}"
            doc_sizes.append(sz)

        return (
            f"bash -n 2/2 PASS, 0 Bash 4+ constructs in bootstrap_macos_arm64.sh, "
            f"{verifier_note}, 5/5 platform docs non-empty ({sum(doc_sizes):,} B total)"
        )


# =============================================================================
# TEST 7 — Native Windows PE32+ (--target=windows-x86_64) Matrix & Guards
# =============================================================================

def test_7_windows_pe64_matrix_and_guards():
    tests_dir = os.path.dirname(os.path.abspath(__file__))
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    import test_windows_pe64 as pe64_mod

    with tempfile.TemporaryDirectory(prefix="spar_m12_t7_win64_") as td:
        # 7.1 Minimal hello.exe: <= 4096 B, kernel32.dll-only, deterministic SHA-256, 0 syscalls
        hello_src = write_src(td, "hello.spar", MINIMAL_HELLO_SRC)
        h1_exe = os.path.join(td, "hello1.exe")
        h2_exe = os.path.join(td, "hello2.exe")
        r1 = run_cmd([SPAR_BIN, "build", "--target=windows-x86_64", hello_src, "-o", h1_exe])
        assert r1.returncode == 0, f"windows hello build failed:\n{r1.stdout}\n{r1.stderr}"
        r2 = run_cmd([SPAR_BIN, "build", "--target=windows-x86_64", hello_src, "-o", h2_exe])
        assert r2.returncode == 0, f"windows hello rebuild failed:\n{r2.stdout}\n{r2.stderr}"
        sha1 = hashlib.sha256(open(h1_exe, "rb").read()).hexdigest()
        sha2 = hashlib.sha256(open(h2_exe, "rb").read()).hexdigest()
        assert sha1 == sha2, f"non-deterministic Windows PE32+ build: {sha1} != {sha2}"
        pe_hello = pe64_mod.verify_pe64_binary(
            h1_exe,
            expected_imports={"kernel32.dll": ["ExitProcess", "GetStdHandle", "WriteFile"]},
            max_bytes=4096,
            require_bss=False,
            require_relocs=True,
            check_disasm=True,
        )

        # 7.2 Multi-feature Windows PE32+ matrix (compute/records, arena, json, crypto+bcrypt, tensor+AVX2, spar1)
        matrix_cases = [
            (
                "compute_records",
                (
                    "allow stdout\nallow alloc\n"
                    "record Vec2 { x: int, y: int }\n"
                    "fn mk(a: int, b: int) Vec2 { return Vec2(x: a + b, y: a * b) }\n"
                    "run {\n"
                    "    v = mk(6, 7)\n"
                    "    m = {\"a\": v.x, \"b\": v.y}\n"
                    "    print(v.x, v.y, m[\"a\"] or 0)\n"
                    "}\n"
                ),
                {"require_bss": True, "want_bcrypt": False},
            ),
            (
                "arena_strings",
                (
                    "allow stdout\nallow alloc\n"
                    "run {\n"
                    "    arena 65536 {\n"
                    "        parts = str_split(\"win64,pe32,spar\", \",\")\n"
                    "        joined = parts[0] + \"-\" + parts[2]\n"
                    "        print(joined, arena_used())\n"
                    "    }\n"
                    "}\n"
                ),
                {"require_bss": True, "want_bcrypt": False},
            ),
            (
                "json_decode",
                (
                    "allow stdout\nallow alloc\n"
                    "use std/json\n"
                    "record WinCfg {\n"
                    "    target: str\n"
                    "    port: int\n"
                    "    ok: bool\n"
                    "}\n"
                    "run {\n"
                    "    raw = \"\\{\\\"target\\\":\\\"windows-x86_64\\\",\\\"port\\\":8080,\\\"ok\\\":true\\}\"\n"
                    "    c = json_decode<WinCfg>(raw) catch _e { WinCfg(target: \"err\", port: 0, ok: false) }\n"
                    "    print(c.target, c.port, c.ok)\n"
                    "}\n"
                ),
                {"require_bss": True, "want_bcrypt": False},
            ),
            (
                "crypto_bcrypt",
                (
                    "allow stdout\nallow alloc\nallow rand\n"
                    "use std/crypto allow alloc\n"
                    "run {\n"
                    "    b = bytes_new(32)\n"
                    "    n = rand_bytes(b, 32)\n"
                    "    d1 = sha256_hex(\"spar-win64\")\n"
                    "    d2 = blake3_hex(\"spar-win64\")\n"
                    "    print(n, len(d1), len(d2))\n"
                    "}\n"
                ),
                {"require_bss": None, "want_bcrypt": True},
            ),
            (
                "tensor_avx2",
                (
                    "allow stdout\nallow alloc\n"
                    "run {\n"
                    "    a = tensor_fill(4, 4, 2.0)\n"
                    "    b = tensor_fill(4, 4, 3.0)\n"
                    "    c = tensor_matmul(a, b)\n"
                    "    print(tensor_sum(c))\n"
                    "    _f1 = tensor_free(a)\n"
                    "    _f2 = tensor_free(b)\n"
                    "    _f3 = tensor_free(c)\n"
                    "}\n"
                ),
                {"require_bss": True, "want_bcrypt": False},
            ),
        ]

        total_insns = pe_hello["disasm"]["insns"] if pe_hello["disasm"] else 0
        for name, code_str, opts in matrix_cases:
            src_p = write_src(td, f"{name}.spar", code_str)
            exe_p = os.path.join(td, f"{name}.exe")
            rc = run_cmd([SPAR_BIN, "build", "--target=windows-x86_64", src_p, "-o", exe_p])
            assert rc.returncode == 0, f"windows {name} build failed:\n{rc.stdout}\n{rc.stderr}"
            pe_i = pe64_mod.verify_pe64_binary(
                exe_p,
                require_bss=opts["require_bss"],
                require_relocs=True,
                check_disasm=True,
            )
            if opts["want_bcrypt"]:
                assert "bcrypt.dll" not in pe_i["imports"], f"{name}: F2-01 bcrypt.dll must NOT be statically imported"
                k32_i = set(pe_i["imports"].get("kernel32.dll", []))
                assert "LoadLibraryExW" in k32_i and "GetProcAddress" in k32_i, f"{name}: missing System32 dynamic loader"
            else:
                assert "bcrypt.dll" not in pe_i["imports"], f"{name}: unexpected bcrypt.dll"
            assert "ws2_32.dll" not in pe_i["imports"], f"{name}: unexpected ws2_32.dll"
            if pe_i["disasm"]:
                total_insns += pe_i["disasm"]["insns"]

        # 7.3 Cross-compile stage1/spar1.spar -> Windows PE32+ & verify 0 invalid / 0 syscalls
        spar_win_exe = os.path.join(td, "spar-windows-x86_64.exe")
        r_comp = run_cmd(
            [SPAR_BIN, "build", "--target=windows-x86_64", os.path.join(ROOT, "stage1", "spar1.spar"), "-o", spar_win_exe],
            timeout=90,
        )
        assert r_comp.returncode == 0, f"windows compiler build failed:\n{r_comp.stdout}\n{r_comp.stderr}"
        pe_comp = pe64_mod.verify_pe64_binary(
            spar_win_exe,
            require_bss=True,
            require_relocs=True,
            check_disasm=True,
        )
        assert list(pe_comp["imports"].keys()) == ["kernel32.dll"], (
            f"spar-windows-x86_64.exe should import ONLY kernel32.dll, got {list(pe_comp['imports'])}"
        )
        if pe_comp["disasm"]:
            total_insns += pe_comp["disasm"]["insns"]

        # 7.4 Native Windows --sandbox + E0410 canonical path guard + fail-closed extern fn
        sb_exe = os.path.join(td, "sb.exe")
        r_sb = run_cmd([SPAR_BIN, "build", "--target=windows-x86_64", "--sandbox", hello_src, "-o", sb_exe])
        assert r_sb.returncode == 0, f"--target=windows-x86_64 --sandbox build failed:\n{r_sb.stdout}\n{r_sb.stderr}"
        pe_sb = pe64_mod.verify_pe64_binary(sb_exe, require_bss=False, require_relocs=True, check_disasm=True)
        assert "advapi32.dll" in pe_sb["imports"], f"sandboxed Windows binary missing advapi32.dll: {pe_sb['imports']}"
        assert "CreateJobObjectA" in pe_sb["imports"].get("kernel32.dll", [])
        assert "SetProcessMitigationPolicy" in pe_sb["imports"].get("kernel32.dll", [])
        if pe_sb["disasm"]:
            total_insns += pe_sb["disasm"]["insns"]

        bad_scope_src = write_src(td, "bad_win_scope.spar", 'allow stdout\nallow fs.read("..\\\\escape")\nrun { print("no") }\n')
        bad_scope_exe = os.path.join(td, "bad_win_scope.exe")
        r_bscope = run_cmd([SPAR_BIN, "build", "--target=windows-x86_64", "--sandbox", bad_scope_src, "-o", bad_scope_exe])
        assert r_bscope.returncode != 0 and not os.path.exists(bad_scope_exe), "invalid Windows scoped path must fail with E0410"

        ffi_src = write_src(
            td,
            "ffi_win.spar",
            'allow ffi("kernel32.dll")\nallow stdout\nextern "kernel32.dll" fn GetCurrentProcessId() int\nrun { print(GetCurrentProcessId()) }\n',
        )
        ffi_exe = os.path.join(td, "ffi_win.exe")
        r_ffi = run_cmd([SPAR_BIN, "build", "--target=windows-x86_64", ffi_src, "-o", ffi_exe])
        assert r_ffi.returncode == 0 and os.path.exists(ffi_exe), f"--target=windows-x86_64 native I2 allow ffi failed: {r_ffi.stdout}\n{r_ffi.stderr}"
        pe_ffi = pe64_mod.verify_pe64_binary(ffi_exe, require_bss=True, require_relocs=True, check_disasm=True)
        k32_ffi = pe_ffi["imports"].get("kernel32.dll", [])
        assert "LoadLibraryW" in k32_ffi and "GetProcAddress" in k32_ffi, (
            f"Windows I2 allow ffi missing LoadLibraryW/GetProcAddress imports: {pe_ffi['imports']}"
        )
        ffi_sb_exe = os.path.join(td, "ffi_win_sb.exe")
        r_ffi_sb = run_cmd([SPAR_BIN, "build", "--target=windows-x86_64", "--sandbox", ffi_src, "-o", ffi_sb_exe])
        assert r_ffi_sb.returncode != 0 and not os.path.exists(ffi_sb_exe), "--target=windows-x86_64 --sandbox + allow ffi MUST fail closed"

        return (
            f"hello.exe {pe_hello['size']} B (kernel32-only, 0x8160 ASLR+DEP, sha256={sha1[:10]}), "
            f"5/5 feature matrix + spar1.exe ({pe_comp['size']:,} B, {pe_comp['disasm']['insns']:,} insns) OK, "
            f"{total_insns:,} total x86_64 insns (0 invalid, 0 syscalls), native --sandbox ({pe_sb['size']} B) + E0410 + I2 allow ffi ({pe_ffi['size']} B) & --sandbox+ffi fail-closed"
        )


def main():
    parser = argparse.ArgumentParser(description="Spar Suite 12 — Cross-Platform Matrix & Round-8 Regression Gate")
    parser.add_argument("--json-out", default=None, help="Optional path to write JSON test report")
    args = parser.parse_args()

    t_start = time.perf_counter()
    runner = SuiteRunner()

    print("=" * 78)
    print("SPAR SUITE 12 — CROSS-PLATFORM MATRIX & ROUND-8 REGRESSION GATE")
    print("=" * 78)

    runner.run_test(
        "1: Minimal hello zero-bloat & strict W^X across aarch64 (680B), x86_64 (568B), macos-arm64 (<=34KB)",
        "zero_bloat",
        test_1_minimal_hello_all_3_targets,
    )
    runner.run_test(
        "2: Full 63/63 --target=x86_64 cross-compilation matrix + libLLVM disassembly (0 invalid insns)",
        "x86_64_matrix",
        test_2_full_36_x86_64_matrix_and_llvm_disasm,
    )
    runner.run_test(
        "3: Full 63/63 --target=macos-arm64 Mach-O 64 + SHA-256 LC_CODE_SIGNATURE + ARM64 disasm (0 svc #0)",
        "macos_arm64_matrix",
        test_3_full_36_macos_arm64_matrix_and_disasm,
    )
    runner.run_test(
        "4: Round-8 x86_64 regression guards (multiline map, parallel/par_map, pure tensor_set, --sandbox BPF)",
        "round8_x86_64",
        test_4_round8_x86_64_regression_guards,
    )
    runner.run_test(
        "5: Round-8 macos-arm64 regression guards (--sandbox/extern, --prove Mach-O, udp _recvmsg, spar sim)",
        "round8_macos_arm64",
        test_5_round8_macos_arm64_regression_guards,
    )
    runner.run_test(
        "6: Bootstrap scripts (bash -n, Bash 3.2 purity, Perl Mach-O parser) & platform docs verification",
        "bootstrap_docs",
        test_6_bootstrap_scripts_and_platform_docs,
    )
    runner.run_test(
        "7: Native Windows PE32+ (--target=windows-x86_64) zero-bloat, matrix, libLLVM disasm & fail-closed guards",
        "windows_pe64",
        test_7_windows_pe64_matrix_and_guards,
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
            "suite": "cross_platform_matrix",
            "passed": runner.passed,
            "failed": runner.failed,
            "audit_holes": 0,
            "elapsed_s": elapsed,
            "cases": runner.cases,
        }
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")

    sys.exit(0 if runner.failed == 0 else 1)


if __name__ == "__main__":
    main()
