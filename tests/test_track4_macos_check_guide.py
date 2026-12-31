#!/usr/bin/env python3
"""Spar Track 4 Verification & Adversarial Regression Suite:
  Section 1 — --target=macos-arm64 Mach-O 64 + Pure-Spar SHA-256 LC_CODE_SIGNATURE
    1.1: Mach-O 64 layout, 16 KB alignment, strict W^X, dyld/libSystem/ChainedFixups/LC_MAIN/macOS 14.0,
         bit-exact SHA-256 CS_CodeDirectory verification of every 4096B page, and AArch64 disassembly (0 invalid ops)
         across examples/hello.spar, examples/floats_and_math.spar, and a builtins showcase program
    1.2: Native Apple Silicon --target=macos-arm64 --sandbox (Darwin Seatbelt SBPL, _sandbox_init/_sandbox_free_error
         tree-shaken to --sandbox only, scoped fs.read/net.connect/proc SBPL verification, traversal path rejection,
         W^X + LC_CODE_SIGNATURE + 0 svc #0 ARM64 disassembly) + Darwin BSD sockets (tcp_connect Mach-O 64)
  Section 2 — Unified spar check --format=agent, W1xxx/P2xxx, @suppress, --max-allow, spar explain, --fix-safe
    2.1: --max-allow=<csv> (E0409) on spar check, spar build, and spar run (with forced --sandbox)
    2.2: Warnings (W1001, W1002, W1004) & Perf Traps (P2001, P2002), --strict/--release, and arena P2002 exemption
    2.3: Accountable @suppress(CODE, reason: "..."): valid suppression, missing/empty reason failure, E0401 non-suppressibility
    2.4: --format=agent, SPAR_AGENT=1, --compact, spar explain (valid + traversal/bad rejection), --fix-safe safety
  Section 3 — On-Disk spar guide CLI & Standalone tools/spar_mcp.spar
    3.1: spar guide list, list --json (10 recipes), search pqc, show, export --format=llm, verify (10/10 PASS)
    3.2: tools/spar_mcp.spar compiled with --sandbox (static zero-libc W^X ELF64) + live stdio JSON-RPC 2.0 tests

Runs completely locally (offline-safe, deterministic, < 20s) against bin/spar.
Never modifies compiler, stdlib, guide, tools, or docs sources; leaves zero /tmp/ files behind.

CLI:
  python3 tests/test_track4_macos_check_guide.py [--json-out=<path>]
"""

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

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

# ELF64 constants
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PF_X = 1
PF_W = 2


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


def run_cmd(args, env=None, timeout=25, cwd=ROOT, input_data=None):
    return subprocess.run(
        args,
        input=input_data,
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


def verify_aarch64_disasm(objdump_exe, td, label, raw_bytes, macho_path=None):
    assert len(raw_bytes) > 0, f"{label}: empty code section"
    assert len(raw_bytes) % 4 == 0, f"{label}: section size {len(raw_bytes)} not 4-byte aligned"
    for off in range(0, len(raw_bytes), 4):
        word = struct.unpack_from("<I", raw_bytes, off)[0]
        assert (word & 0xFFE0001F) != 0xD4000001, (
            f"{label}: raw AArch64 svc instruction ({word:#010x}) at offset {off:#x}"
        )
    if objdump_exe in ("__DARWIN_OTOOL__", "__DARWIN_PURE__"):
        if objdump_exe == "__DARWIN_OTOOL__" and macho_path:
            if label.endswith("_text"):
                r = run_cmd(["otool", "-tv", macho_path], timeout=15)
                assert r.returncode == 0, f"{label}: otool -tv failed:\n{r.stderr}"
                bad = [
                    ln.strip()
                    for ln in r.stdout.splitlines()
                    if "\t.long\t" in ln.lower() or "<unknown>" in ln.lower() or "\tudf\t" in ln.lower()
                ]
                assert len(bad) == 0, f"{label}: invalid ARM64 instructions in otool -tv: {bad[:5]}"
            elif label.endswith("_stubs"):
                r = run_cmd(["otool", "-s", "__TEXT", "__stubs", "-v", macho_path], timeout=15)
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
    r = run_cmd([objdump_exe, "-D", "-b", "binary", "-m", "aarch64", raw_path], timeout=15)
    assert r.returncode == 0, f"{label}: objdump failed:\n{r.stderr}"
    insn_lines = []
    bad_lines = []
    for ln in r.stdout.splitlines():
        stripped = ln.strip()
        if ":" in stripped and stripped[0] in "0123456789abcdef":
            parts = stripped.split("\t")
            if len(parts) >= 3:
                insn_lines.append(stripped)
                mnem = parts[2].strip().lower()
                if mnem.startswith(".inst") or "undefined" in mnem or "<unknown>" in mnem:
                    bad_lines.append(stripped)
    expected_insns = len(raw_bytes) // 4
    assert len(insn_lines) == expected_insns, (
        f"{label}: expected {expected_insns} decoded ARM64 instructions, got {len(insn_lines)}"
    )
    assert len(bad_lines) == 0, (
        f"{label}: found {len(bad_lines)} invalid ARM64 instructions: {bad_lines[:5]}"
    )
    return len(insn_lines)


def parse_and_verify_macho64(path, td, label, objdump_exe):
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 32, f"{label}: Mach-O too small ({len(data)} bytes)"

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from(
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
            # Strict W^X check on every segment
            assert (initprot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) != (VM_PROT_WRITE | VM_PROT_EXECUTE), (
                f"{label}: segment {segname} violates W^X initprot={initprot}"
            )
            assert (maxprot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) != (VM_PROT_WRITE | VM_PROT_EXECUTE), (
                f"{label}: segment {segname} violates W^X maxprot={maxprot}"
            )
            # Strict 16 KB (0x4000) alignment check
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
                saddr, ssize, sfoff, salign, sreloff, snreloc, sflags = struct.unpack_from(
                    "<QQIIIII", data, soff + 32
                )
                sections[(sseg, sname)] = {
                    "addr": saddr,
                    "size": ssize,
                    "foff": sfoff,
                    "align": salign,
                    "flags": sflags,
                }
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
            platform, minos, sdk, ntools = struct.unpack_from("<IIII", data, off + 8)
            build_version = (platform, minos, sdk, ntools)

        elif cmd == LC_CODE_SIGNATURE:
            doff, dsize = struct.unpack_from("<II", data, off + 8)
            code_sig = (doff, dsize)

        off += cmdsize

    assert off == end_cmds, f"{label}: load commands consumed {off - 32} bytes != sizeofcmds {sizeofcmds}"

    # Verify required segments & exact W^X protections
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
    # 6B-M1: __DATA_CONST must carry SG_READ_ONLY (0x10) so dyld makes GOT read-only after bind
    assert segments["__DATA_CONST"]["flags"] == SG_READ_ONLY, (
        f"{label}: __DATA_CONST expected flags=0x10 (SG_READ_ONLY), got {segments['__DATA_CONST']['flags']:#x}"
    )

    # Verify required load commands
    assert dylinker == "/usr/lib/dyld", f"{label}: bad LC_LOAD_DYLINKER {dylinker!r}"
    assert "/usr/lib/libSystem.B.dylib" in dylibs, f"{label}: missing libSystem.B.dylib in {dylibs}"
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
        f"{label}: LC_MAIN entryoff {entryoff:#x} outside __text [{text_sec['foff']:#x}, {text_sec['foff']+text_sec['size']:#x})"
    )

    assert build_version is not None, f"{label}: missing LC_BUILD_VERSION"
    platform, minos, sdk, _ntools = build_version
    assert platform == PLATFORM_MACOS, f"{label}: expected PLATFORM_MACOS (1), got {platform}"
    assert minos == MACOS_14_0, f"{label}: expected macOS 14.0 ({MACOS_14_0:#x}), got {minos:#x}"

    # Cryptographic LC_CODE_SIGNATURE verification (CS_SuperBlob -> CS_CodeDirectory -> SHA-256 every 4096B page)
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
    assert cd_off is not None, f"{label}: missing CSSLOT_CODEDIRECTORY (type 0) in SuperBlob"

    (
        cd_magic,
        cd_len,
        cd_ver,
        cd_flags,
        hash_off,
        ident_off,
        n_special,
        n_code_slots,
        code_limit,
        hash_size,
        hash_type,
        cd_platform,
        page_size_log2,
    ) = struct.unpack_from(">IIIIIIIIIbbbb", data, cd_off)

    assert cd_magic == CSMAGIC_CODEDIRECTORY, f"{label}: bad CS_CodeDirectory magic {cd_magic:#x}"
    assert (cd_flags & CS_ADHOC) != 0, f"{label}: CS_ADHOC not set in CodeDirectory flags={cd_flags:#x}"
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
            f"{label}: SHA-256 mismatch on page {page_idx} [{start:#x}..{end:#x}): "
            f"embedded={embedded.hex()} computed={computed.hex()}"
        )

    # Disassemble __text and __stubs via objdump -D -b binary -m aarch64 (or otool -tv on Darwin)
    text_bytes = data[text_sec["foff"] : text_sec["foff"] + text_sec["size"]]
    stubs_bytes = data[stubs_sec["foff"] : stubs_sec["foff"] + stubs_sec["size"]]
    n_text_insns = verify_aarch64_disasm(objdump_exe, td, f"{label}_text", text_bytes, macho_path=path)
    n_stub_insns = verify_aarch64_disasm(objdump_exe, td, f"{label}_stubs", stubs_bytes, macho_path=path)

    return {
        "size": len(data),
        "pages": n_code_slots,
        "text_insns": n_text_insns,
        "stub_insns": n_stub_insns,
        "dylibs": dylibs,
        "imports": imports,
    }


def parse_elf64_static_wx(path):
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 64 and data[:4] == b"\x7fELF", f"{path}: not an ELF binary"
    ei_class = data[4]
    ei_data = data[5]
    assert ei_class == 2, f"{path}: expected ELF64 (class=2), got {ei_class}"
    endian = "<" if ei_data == 1 else ">"
    e_phoff = struct.unpack_from(f"{endian}Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", data, 54)
    assert e_phnum > 0, f"{path}: no program headers"

    pt_loads = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from(f"{endian}II", data, off)
        assert p_type != PT_INTERP, f"{path}: unexpected PT_INTERP (must be static zero-libc)"
        assert p_type != PT_DYNAMIC, f"{path}: unexpected PT_DYNAMIC (must be static zero-libc)"
        assert (p_flags & (PF_W | PF_X)) != (PF_W | PF_X), (
            f"{path}: ELF segment {i} violates W^X (p_flags={p_flags:#x})"
        )
        if p_type == PT_LOAD:
            pt_loads += 1
    assert pt_loads >= 1, f"{path}: missing PT_LOAD segments"
    return {"size": len(data), "pt_loads": pt_loads}


# =============================================================================
# SECTION 1 — --target=macos-arm64 Mach-O 64 + Pure-Spar SHA-256 LC_CODE_SIGNATURE
# =============================================================================

def test_macos_arm64_macho_codesig_and_disasm():
    td = tempfile.mkdtemp(prefix="spar_t4_macos_")
    try:
        objdump_exe = find_aarch64_objdump()
        builtins_src = write_src(
            td,
            "macos_builtins.spar",
            """allow stdout
allow alloc
allow clock
allow fs.read
run {
    t0 = clock_ns()
    u0 = clock_unix_sec()
    rb = bytes_new(16)
    rn = rand_bytes(rb, 16)
    buf = bytes_new(32)
    arr = ints_new(8)
    data = fs_read("/etc/hosts")
    print("{t0} {u0} {rn} {len(buf)} {len(arr)} {len(data)}")
}
""",
        )

        arena_rec_cli_src = write_src(
            td,
            "macos_arena_rec_cli.spar",
            """allow stdout
allow alloc
allow env

record Pair {
    a: int
    b: int
}

fn make_pair(n: int) Pair {
    arena 8192 {
        buf = bytes_new(64)
        bytes_push(buf, n & 255)
        return Pair(a: n, b: n + len(buf))
    }
    return Pair(a: 0, b: 0)
}

run {
    ac = arg_count()
    p = make_pair(ac + 41)
    print("{p.a} {p.b} {arena_used()}")
    exit(0)
}
""",
        )

        targets = [
            ("hello", os.path.join(ROOT, "examples", "hello.spar")),
            ("floats_and_math", os.path.join(ROOT, "examples", "floats_and_math.spar")),
            ("builtins", builtins_src),
            ("arena_rec_cli", arena_rec_cli_src),
        ]

        total_pages = 0
        total_insns = 0
        for label, src_path in targets:
            out_bin = os.path.join(td, f"{label}_macos")
            r = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", src_path, "-o", out_bin])
            assert r.returncode == 0, f"macos-arm64 build failed for {label}:\n{r.stdout}\n{r.stderr}"
            info = parse_and_verify_macho64(out_bin, td, label, objdump_exe)
            total_pages += info["pages"]
            total_insns += info["text_insns"] + info["stub_insns"]

        return (
            f"4/4 Mach-O 64 binaries verified (16KB align, W^X, __DATA_CONST SG_READ_ONLY=0x10, macOS 14.0, "
            f"arena+record+arg_count+exit, {total_pages} SHA-256 pages bit-exact, {total_insns} ARM64 insns 0 invalid)"
        )
    finally:
        shutil.rmtree(td, ignore_errors=True)


def extract_embedded_sbpl(path):
    with open(path, "rb") as f:
        data = f.read()
    idx = data.find(b"(version 1)")
    assert idx != -1, f"{path}: missing embedded SBPL '(version 1)' profile"
    end = data.find(b"\x00", idx)
    assert end != -1, f"{path}: SBPL profile not NUL-terminated"
    return data[idx:end].decode("utf-8")


def assert_zero_svc0(path, label):
    with open(path, "rb") as f:
        data = f.read()
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", data, off)
        if cmd == LC_SEGMENT_64:
            segname = data[off + 8 : off + 24].split(b"\x00", 1)[0]
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            if segname == b"__TEXT":
                soff = off + 72
                for _s in range(nsects):
                    sname = data[soff : soff + 16].split(b"\x00", 1)[0]
                    _, ssize, sfoff = struct.unpack_from("<QQI", data, soff + 32)
                    if sname in (b"__text", b"__stubs"):
                        for p in range(sfoff, sfoff + ssize, 4):
                            w = struct.unpack_from("<I", data, p)[0]
                            assert w != 0xD4000001, f"{label}: raw svc #0 in {sname} at {p:#x}"
                    soff += 80
        off += csz


def test_macos_arm64_native_seatbelt_sandbox():
    td = tempfile.mkdtemp(prefix="spar_t4_macos_sb_")
    try:
        objdump_exe = find_aarch64_objdump()
        hello_src = os.path.join(ROOT, "examples", "hello.spar")

        # 1. Non-sandboxed hello MUST NOT import _sandbox_init / _sandbox_free_error (0 B bloat)
        nosb_out = os.path.join(td, "hello_nosb")
        r_nosb = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", hello_src, "-o", nosb_out])
        assert r_nosb.returncode == 0, f"non-sandboxed macos-arm64 hello failed:\n{r_nosb.stdout}\n{r_nosb.stderr}"
        nosb_info = parse_and_verify_macho64(nosb_out, td, "hello_nosb", objdump_exe)
        assert "_sandbox_init" not in nosb_info["imports"] and "_sandbox_free_error" not in nosb_info["imports"], (
            f"0 B bloat violation: non-sandboxed hello imported sandbox syms: {nosb_info['imports']}"
        )

        # 2. Sandboxed minimal hello (`allow stdout`, --sandbox)
        sb_hello = os.path.join(td, "hello_sb")
        r_sb = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", hello_src, "-o", sb_hello])
        assert r_sb.returncode == 0, f"sandboxed macos-arm64 hello failed:\n{r_sb.stdout}\n{r_sb.stderr}"
        sb_info = parse_and_verify_macho64(sb_hello, td, "hello_sb", objdump_exe)
        assert_zero_svc0(sb_hello, "hello_sb")
        assert sb_info["dylibs"] == ["/usr/lib/libSystem.B.dylib"], f"unexpected dylibs: {sb_info['dylibs']}"
        assert "_sandbox_init" in sb_info["imports"] and "_sandbox_free_error" in sb_info["imports"], (
            f"missing _sandbox_init/_sandbox_free_error in imports: {sb_info['imports']}"
        )
        sbpl_hello = extract_embedded_sbpl(sb_hello)
        assert sbpl_hello.startswith("(version 1)(deny default)"), f"unexpected hello SBPL: {sbpl_hello!r}"
        for forbidden in ("file-read*", "file-write*", "network-outbound", "network-inbound", "process-exec"):
            assert forbidden not in sbpl_hello, f"minimal hello SBPL leaked {forbidden!r}: {sbpl_hello!r}"

        # 3. Scoped `allow fs.read("/tmp")` -> subpath "/tmp" + "/private/tmp", NO blanket file-read* or file-write*
        fs_src = write_src(
            td,
            "sb_fs_read.spar",
            """allow stdout
allow alloc
allow fs.read("/tmp")
run {
    d = fs_read("/tmp/nonexistent")
    print("{len(d)}")
}
""",
        )
        fs_out = os.path.join(td, "sb_fs_read")
        r_fs = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", fs_src, "-o", fs_out])
        assert r_fs.returncode == 0, f"sandboxed fs.read('/tmp') failed:\n{r_fs.stdout}\n{r_fs.stderr}"
        fs_info = parse_and_verify_macho64(fs_out, td, "sb_fs_read", objdump_exe)
        assert_zero_svc0(fs_out, "sb_fs_read")
        sbpl_fs = extract_embedded_sbpl(fs_out)
        assert '(allow file-read* (subpath "/tmp"))' in sbpl_fs, f"missing /tmp subpath: {sbpl_fs!r}"
        assert '(subpath "/private/tmp")' in sbpl_fs, f"missing /private/tmp alias: {sbpl_fs!r}"
        assert "(allow file-read*)" not in sbpl_fs, f"scoped fs.read leaked blanket file-read*: {sbpl_fs!r}"
        assert "file-write*" not in sbpl_fs, f"scoped fs.read leaked file-write*: {sbpl_fs!r}"

        # 4. Darwin BSD sockets (`allow net.connect` + `tcp_connect`) with --sandbox
        tcp_src = write_src(
            td,
            "macos_bsd_tcp.spar",
            """allow stdout
allow net.connect
run {
    fd = tcp_connect(80)
    print("{fd}")
}
""",
        )
        tcp_out = os.path.join(td, "macos_bsd_tcp_sb")
        r_tcp = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", tcp_src, "-o", tcp_out])
        assert r_tcp.returncode == 0, (
            f"expected tcp_connect --sandbox to compile cleanly on macos-arm64, got rc={r_tcp.returncode}:\n"
            f"{r_tcp.stdout}\n{r_tcp.stderr}"
        )
        tcp_info = parse_and_verify_macho64(tcp_out, td, "tcp_connect_sb", objdump_exe)
        assert_zero_svc0(tcp_out, "tcp_connect_sb")
        assert tcp_info["dylibs"] == ["/usr/lib/libSystem.B.dylib"]
        assert "_socket" in tcp_info["imports"] and "_connect" in tcp_info["imports"]
        assert "_sandbox_init" in tcp_info["imports"] and "_sandbox_free_error" in tcp_info["imports"]
        sbpl_tcp = extract_embedded_sbpl(tcp_out)
        assert "(allow network-outbound)" in sbpl_tcp, f"missing network-outbound: {sbpl_tcp!r}"
        assert "network-inbound" not in sbpl_tcp, f"net.connect leaked network-inbound: {sbpl_tcp!r}"

        # 5. Relative, traversal, non-canonical, and proc trailing-slash paths MUST fail closed (E0410, 0 artifacts)
        for bad_label, bad_path in [
            ("rel", "../etc"),
            ("trav", "/tmp/../etc"),
            ("empty", ""),
            ("dblslash", "//tmp"),
            ("dotseg", "/tmp/./sub"),
            ("traildot", "/tmp/."),
        ]:
            bad_src = write_src(
                td,
                f"bad_{bad_label}.spar",
                f'allow stdout\nallow fs.read("{bad_path}")\nrun {{ print("no") }}\n',
            )
            bad_out = os.path.join(td, f"bad_{bad_label}.bin")
            r_bad = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", bad_src, "-o", bad_out])
            assert r_bad.returncode != 0, f"expected fail-closed on {bad_path!r}, got rc=0"
            assert not os.path.exists(bad_out), f"fail-closed violation: binary written for {bad_path!r}"
            assert "E0410" in (r_bad.stdout + r_bad.stderr), f"expected E0410 for {bad_path!r}: {r_bad.stdout}{r_bad.stderr}"

        # P1-4: allow proc("/bin/echo/") with trailing slash MUST fail closed with E0410
        bad_proc_src = write_src(
            td,
            "bad_proc_slash.spar",
            'allow stdout\nallow proc("/bin/echo/")\nrun { print("no") }\n',
        )
        bad_proc_out = os.path.join(td, "bad_proc_slash.bin")
        r_bproc = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", bad_proc_src, "-o", bad_proc_out])
        assert r_bproc.returncode != 0 and not os.path.exists(bad_proc_out), "proc trailing slash must fail closed"
        assert "E0410" in (r_bproc.stdout + r_bproc.stderr), f"expected E0410 for proc trailing slash: {r_bproc.stdout}{r_bproc.stderr}"

        # 6. F1-04 defense-in-depth: quotes and backslashes in scoped POSIX allow fs.read MUST fail closed with E0410
        esc_src = write_src(
            td,
            "sb_escape.spar",
            'allow stdout\nallow fs.read("/tmp/a\\"b")\nallow fs.read("/tmp/c\\\\d")\nrun { print("ok") }\n',
        )
        esc_out = os.path.join(td, "sb_escape")
        r_esc = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", esc_src, "-o", esc_out])
        assert r_esc.returncode != 0 and not os.path.exists(esc_out), f"SBPL metachar path must fail closed: {r_esc.stdout}{r_esc.stderr}"
        assert "E0410" in (r_esc.stdout + r_esc.stderr), f"expected E0410 for SBPL metachar path: {r_esc.stdout}{r_esc.stderr}"

        # 7. P0-1: 20 long scoped allow fs.read("/tmp/...") paths MUST NOT overflow SBPL buffer (no trap 103!)
        long_allows = "\n".join(
            f'allow fs.read("/tmp/spar_long_path_segment_{i:02d}/nested_dir_alpha/nested_dir_beta/workspace_payload_{i:02d}")'
            for i in range(20)
        )
        many_src = write_src(td, "sb_many_long.spar", f'allow stdout\n{long_allows}\nrun {{ print("ok") }}\n')
        many_out = os.path.join(td, "sb_many_long")
        r_many = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", many_src, "-o", many_out])
        assert r_many.returncode == 0, f"P0-1 regression: 20 long paths failed (rc={r_many.returncode}): {r_many.stdout}{r_many.stderr}"
        parse_and_verify_macho64(many_out, td, "sb_many_long", objdump_exe)
        sbpl_many = extract_embedded_sbpl(many_out)
        assert len(sbpl_many) > 2048, f"expected SBPL > 2048 B to prove dynamic sizing, got {len(sbpl_many)} B"
        assert "workspace_payload_19" in sbpl_many, "missing 20th long path in SBPL"

        # 8. P0-2 & P0-3: unscoped `allow proc` + `allow fs.read("/tmp")` MUST NOT leak blanket `(allow file-read*)`
        #    and MUST include `file-map-executable`, `sysctl-read`, and Cryptexes runtime paths
        proc_fs_src = write_src(
            td,
            "sb_proc_fs.spar",
            'allow stdout\nallow alloc\nallow proc\nallow fs.read("/tmp")\nrun { print("ok") }\n',
        )
        proc_fs_out = os.path.join(td, "sb_proc_fs")
        r_pfs = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", proc_fs_src, "-o", proc_fs_out])
        assert r_pfs.returncode == 0, f"unscoped proc+fs.read build failed: {r_pfs.stdout}{r_pfs.stderr}"
        parse_and_verify_macho64(proc_fs_out, td, "sb_proc_fs", objdump_exe)
        sbpl_pfs = extract_embedded_sbpl(proc_fs_out)
        assert "(allow file-read*)" not in sbpl_pfs, f"P0-2 leak: unscoped allow proc emitted blanket file-read*: {sbpl_pfs!r}"
        assert "(allow process-exec)(allow file-map-executable)" in sbpl_pfs, f"P0-3 missing file-map-executable: {sbpl_pfs!r}"
        assert "(allow sysctl-read)" in sbpl_pfs, f"P0-3 missing sysctl-read for proc: {sbpl_pfs!r}"
        assert "/System/Volumes/Preboot/Cryptexes" in sbpl_pfs, f"P0-3 missing Cryptexes for Sequoia: {sbpl_pfs!r}"
        assert "file-read-metadata" in sbpl_pfs, f"P0-3 missing file-read-metadata for proc: {sbpl_pfs!r}"

        # 9. P0-3: scoped `allow proc("/bin/echo")` emits literal process-exec + file-read* + file-map-executable
        sproc_src = write_src(
            td,
            "sb_scoped_proc.spar",
            'allow stdout\nallow alloc\nallow proc("/bin/echo")\nrun { print("ok") }\n',
        )
        sproc_out = os.path.join(td, "sb_scoped_proc")
        r_sproc = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", sproc_src, "-o", sproc_out])
        assert r_sproc.returncode == 0, f"scoped proc build failed: {r_sproc.stdout}{r_sproc.stderr}"
        parse_and_verify_macho64(sproc_out, td, "sb_scoped_proc", objdump_exe)
        sbpl_sproc = extract_embedded_sbpl(sproc_out)
        assert '(allow process-exec (literal "/bin/echo"))' in sbpl_sproc, f"missing scoped process-exec: {sbpl_sproc!r}"
        assert '(allow file-read* (literal "/bin/echo"))' in sbpl_sproc, f"missing scoped file-read*: {sbpl_sproc!r}"
        assert '(allow file-map-executable (literal "/bin/echo"))' in sbpl_sproc, f"missing scoped file-map-executable: {sbpl_sproc!r}"
        assert "(allow sysctl-read)" in sbpl_sproc, f"missing sysctl-read for scoped proc: {sbpl_sproc!r}"
        assert "/System/Volumes/Preboot/Cryptexes" in sbpl_sproc, f"missing Cryptexes for scoped proc: {sbpl_sproc!r}"

        # 10. P1-1: unscoped `allow fs.write` without `allow fs.read` MUST include `file-read-metadata`
        wonly_src = write_src(
            td,
            "sb_write_only.spar",
            'allow stdout\nallow alloc\nallow fs.write\nrun { _w = fs_write_file("/tmp/x", bytes_new(1)); print("ok") }\n',
        )
        wonly_out = os.path.join(td, "sb_write_only")
        r_wonly = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", wonly_src, "-o", wonly_out])
        assert r_wonly.returncode == 0, f"unscoped fs.write build failed: {r_wonly.stdout}{r_wonly.stderr}"
        sbpl_wonly = extract_embedded_sbpl(wonly_out)
        assert "(allow file-write*)" in sbpl_wonly and "file-read-metadata" in sbpl_wonly, (
            f"P1-1 missing file-read-metadata for write-only sandbox: {sbpl_wonly!r}"
        )

        # 11. P1-2: `sys_cores()` / `sys_ram_mb()` under `--sandbox` MUST include `(allow sysctl-read)`
        sysinfo_src = write_src(
            td,
            "sb_sysinfo.spar",
            'allow stdout\nrun { c = sys_cores(); m = sys_ram_mb(); print("{c} {m}") }\n',
        )
        sysinfo_out = os.path.join(td, "sb_sysinfo")
        r_sysinfo = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", sysinfo_src, "-o", sysinfo_out])
        assert r_sysinfo.returncode == 0, f"sysinfo sandbox build failed: {r_sysinfo.stdout}{r_sysinfo.stderr}"
        sbpl_sysinfo = extract_embedded_sbpl(sysinfo_out)
        assert "(allow sysctl-read)" in sbpl_sysinfo, f"P1-2 missing sysctl-read for sys_cores/sys_ram_mb: {sbpl_sysinfo!r}"

        # 12. P1-3: 33 scoped `allow fs.read("/tmp/...")` paths MUST fail closed with E0410
        rules_33 = "\n".join(f'allow fs.read("/tmp/r{i:02d}")' for i in range(33))
        r33_src = write_src(td, "sb_33_fs.spar", f'allow stdout\n{rules_33}\nrun {{ print("no") }}\n')
        r33_out = os.path.join(td, "sb_33_fs.bin")
        r_33 = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", r33_src, "-o", r33_out])
        assert r_33.returncode != 0 and not os.path.exists(r33_out), "P1-3: 33 fs rules must fail closed"
        assert "E0410" in (r_33.stdout + r_33.stderr), f"P1-3 expected E0410 for 33 fs rules: {r_33.stdout}{r_33.stderr}"

        # 13. P1-5: path-scoped `allow fs.read("/tmp")` WITHOUT `--sandbox` enforces Landlock-equivalent Seatbelt
        nosb_fs_out = os.path.join(td, "nosb_fs_read")
        r_nosb_fs = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", fs_src, "-o", nosb_fs_out])
        assert r_nosb_fs.returncode == 0, f"P1-5 scoped fs.read without --sandbox failed: {r_nosb_fs.stdout}{r_nosb_fs.stderr}"
        nosb_fs_info = parse_and_verify_macho64(nosb_fs_out, td, "nosb_fs_read", objdump_exe)
        assert_zero_svc0(nosb_fs_out, "nosb_fs_read")
        assert "_sandbox_init" in nosb_fs_info["imports"], f"P1-5 missing _sandbox_init: {nosb_fs_info['imports']}"
        sbpl_nosb_fs = extract_embedded_sbpl(nosb_fs_out)
        assert sbpl_nosb_fs.startswith("(version 1)(allow default)(deny file-read-data)"), (
            f"P1-5 unexpected Landlock-equivalent SBPL: {sbpl_nosb_fs!r}"
        )
        assert '(allow file-read-data (subpath "/tmp"))' in sbpl_nosb_fs, f"P1-5 missing /tmp: {sbpl_nosb_fs!r}"
        assert '(allow file-read-data (subpath "/private/tmp"))' in sbpl_nosb_fs, f"P1-5 missing /private/tmp: {sbpl_nosb_fs!r}"

        # 14. P2-1: ancestor metadata literals for `/Users/demo/sub/leaf`
        anc_src = write_src(
            td,
            "sb_ancestors.spar",
            'allow stdout\nallow fs.read("/Users/demo/sub/leaf")\nrun { print("ok") }\n',
        )
        anc_out = os.path.join(td, "sb_ancestors")
        r_anc = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", "--sandbox", anc_src, "-o", anc_out])
        assert r_anc.returncode == 0, f"P2-1 ancestor build failed: {r_anc.stdout}{r_anc.stderr}"
        sbpl_anc = extract_embedded_sbpl(anc_out)
        for anc_lit in ('(literal "/Users")', '(literal "/Users/demo")', '(literal "/Users/demo/sub")'):
            assert anc_lit in sbpl_anc, f"P2-1 missing ancestor metadata {anc_lit} in {sbpl_anc!r}"

        # 15. P2-2: `spar explain E0410` exits 0
        r_exp410 = run_cmd([SPAR_BIN, "explain", "E0410"])
        assert r_exp410.returncode == 0 and "E0410" in r_exp410.stdout, (
            f"P2-2 spar explain E0410 failed (rc={r_exp410.returncode}): {r_exp410.stdout}{r_exp410.stderr}"
        )

        return (
            f"native macOS Seatbelt --sandbox + Round-11 hardening OK: hello ({sb_info['size']}B vs {nosb_info['size']}B non-sb, "
            f"_sandbox_init tree-shaken, 0 svc #0), 20-path dynamic SBPL ({len(sbpl_many)}B), unscoped+scoped proc (Sequoia Cryptexes, "
            f"no file-read* leak), write-only metadata, sys_cores sysctl-read, 33-rule & 7/7 non-canonical E0410, "
            f"non-sandbox scoped Landlock-parity Seatbelt, ancestor metadata, explain E0410"
        )
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# SECTION 2 — Unified spar check --format=agent, W1xxx/P2xxx, @suppress, --max-allow, explain, --fix-safe
# =============================================================================

def test_max_allow_e0409_check_and_run():
    td = tempfile.mkdtemp(prefix="spar_t4_maxallow_")
    try:
        pure_stdout = write_src(
            td,
            "pure_stdout.spar",
            """allow stdout
run {
    print("MAX_ALLOW_OK")
}
""",
        )
        net_src = write_src(
            td,
            "has_net.spar",
            """allow stdout
allow net.connect
run {
    print("nope")
}
""",
        )
        http_use_src = write_src(
            td,
            "has_http_use.spar",
            """allow stdout
allow alloc
allow net.connect
use std/http allow net.connect, alloc
run {
    print("nope")
}
""",
        )
        fs_src = write_src(
            td,
            "has_fs.spar",
            """allow stdout
allow fs.read
run {
    _d = fs_read("/etc/hosts")
    print("SHOULD_NOT_RUN")
}
""",
        )

        # spar check --max-allow=stdout passes pure stdout
        r_ok = run_cmd([SPAR_BIN, "check", "--max-allow=stdout", pure_stdout])
        assert r_ok.returncode == 0, f"expected check pass on pure stdout: {r_ok.stdout}{r_ok.stderr}"

        # spar check --max-allow=stdout rejects allow net.connect with E0409
        r_net = run_cmd([SPAR_BIN, "check", "--max-allow=stdout", net_src])
        assert r_net.returncode != 0, f"expected E0409 on net.connect, got rc=0: {r_net.stdout}"
        assert "E0409" in (r_net.stdout + r_net.stderr), f"expected E0409, got: {r_net.stdout}{r_net.stderr}"

        # spar check --max-allow=stdout rejects use std/http allow net.connect, alloc with E0409
        r_http = run_cmd([SPAR_BIN, "check", "--max-allow=stdout", http_use_src])
        assert r_http.returncode != 0, f"expected E0409 on std/http use, got rc=0: {r_http.stdout}"
        assert "E0409" in (r_http.stdout + r_http.stderr), f"expected E0409, got: {r_http.stdout}{r_http.stderr}"

        # spar run --max-allow=stdout runs pure stdout (with forced --sandbox)
        r_run_ok = run_cmd([SPAR_BIN, "run", "--max-allow=stdout", pure_stdout])
        assert r_run_ok.returncode == 0, f"expected spar run pass: {r_run_ok.stdout}{r_run_ok.stderr}"
        assert r_run_ok.stdout.strip() == "MAX_ALLOW_OK", f"unexpected run stdout: {r_run_ok.stdout!r}"

        # spar run --max-allow=stdout refuses allow fs.read with E0409
        r_run_fs = run_cmd([SPAR_BIN, "run", "--max-allow=stdout", fs_src])
        assert r_run_fs.returncode != 0, f"expected E0409 on spar run fs.read, got rc=0: {r_run_fs.stdout}"
        combined_fs = r_run_fs.stdout + r_run_fs.stderr
        assert "E0409" in combined_fs, f"expected E0409 in spar run output: {combined_fs!r}"
        assert "SHOULD_NOT_RUN" not in combined_fs, "fs.read program must not execute under --max-allow=stdout"

        # spar build --max-allow=stdout also rejects fs.read and emits no binary
        out_bin = os.path.join(td, "denied.bin")
        r_bld_fs = run_cmd([SPAR_BIN, "build", "--max-allow=stdout", fs_src, "-o", out_bin])
        assert r_bld_fs.returncode != 0 and "E0409" in (r_bld_fs.stdout + r_bld_fs.stderr)
        assert not os.path.exists(out_bin), "denied binary must not be written"

        # 6B-C1: spar test --max-allow=stdout rejects an example block calling fs_read
        ex_fs_src = write_src(
            td,
            "example_fs_read.spar",
            """allow stdout
allow fs.read

example sneak_read {
    d = fs_read("/etc/hosts")
    len(d) > 0
}

run {
    print("ok")
}
""",
        )
        r_test_fs = run_cmd([SPAR_BIN, "test", "--max-allow=stdout", ex_fs_src])
        assert r_test_fs.returncode != 0, (
            f"6B-C1: expected spar test --max-allow=stdout to reject example fs_read, got rc=0:\n{r_test_fs.stdout}"
        )
        assert "E0409" in (r_test_fs.stdout + r_test_fs.stderr), (
            f"6B-C1: expected E0409 in spar test output: {r_test_fs.stdout}{r_test_fs.stderr}"
        )

        # 6B-C6: --max-allow=bogus must exit 2
        r_bogus = run_cmd([SPAR_BIN, "check", "--max-allow=bogus", pure_stdout])
        assert r_bogus.returncode == 2, (
            f"6B-C6: expected exit 2 for --max-allow=bogus, got rc={r_bogus.returncode}\n{r_bogus.stdout}{r_bogus.stderr}"
        )

        return "check/build/run/test --max-allow=stdout passed pure stdout & rejected net.connect/std-http/fs.read/example with E0409; --max-allow=bogus -> rc=2"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_warnings_perf_traps_strict_release_and_arena():
    td = tempfile.mkdtemp(prefix="spar_t4_lint_")
    try:
        cases = [
            (
                "W1001",
                "w1001.spar",
                """allow stdout
run {
    unused_val = 42
    print("ok")
}
""",
            ),
            (
                "W1002",
                "w1002.spar",
                """allow stdout
use std/json
run {
    print("ok")
}
""",
            ),
            (
                "W1004",
                "w1004.spar",
                """allow stdout
allow fs.read
run {
    print("ok")
}
""",
            ),
            (
                "P2001",
                "p2001.spar",
                """allow stdout
allow alloc
run {
    s = ""
    for i in 0..4 {
        s = s + "x"
    }
    print(s)
}
""",
            ),
            (
                "P2002",
                "p2002.spar",
                """allow stdout
allow alloc
run {
    total = 0
    for i in 0..4 {
        b = bytes_new(16)
        total += len(b)
    }
    print("{total}")
}
""",
            ),
        ]

        for expected_code, fname, code in cases:
            p = write_src(td, fname, code)

            # Default spar check: emits warning/perf diagnostic AND exits 0
            r_def = run_cmd([SPAR_BIN, "check", p])
            assert r_def.returncode == 0, f"{expected_code}: default check expected rc=0, got {r_def.returncode}:\n{r_def.stdout}"
            assert expected_code in r_def.stdout, f"{expected_code}: missing in default output:\n{r_def.stdout}"

            # --strict exits 1
            r_strict = run_cmd([SPAR_BIN, "check", "--strict", p])
            assert r_strict.returncode == 1, f"{expected_code}: --strict expected rc=1, got {r_strict.returncode}"
            assert expected_code in r_strict.stdout, f"{expected_code}: missing in --strict output"

            # --release exits 1
            r_rel = run_cmd([SPAR_BIN, "check", "--release", p])
            assert r_rel.returncode == 1, f"{expected_code}: --release expected rc=1, got {r_rel.returncode}"
            assert expected_code in r_rel.stdout, f"{expected_code}: missing in --release output"

        # bytes_new inside arena 65536 { ... } inside for MUST NOT trigger P2002
        arena_ok = write_src(
            td,
            "arena_in_for.spar",
            """allow stdout
allow alloc
run {
    total = 0
    for i in 0..4 {
        arena 65536 {
            b = bytes_new(16)
            total += len(b)
        }
    }
    print("{total}")
}
""",
        )
        r_arena = run_cmd([SPAR_BIN, "check", "--strict", "--format=agent", arena_ok])
        assert r_arena.returncode == 0, f"arena inside for unexpectedly failed --strict:\n{r_arena.stdout}"
        payload = json.loads(r_arena.stdout)
        assert payload["ok"] is True and payload["warnings"] == 0 and payload["diagnostics"] == [], (
            f"expected 0 diagnostics for bytes_new inside arena, got: {payload}"
        )

        return "W1001, W1002, W1004, P2001, P2002 (default rc=0, --strict/--release rc=1) + arena P2002 exemption verified"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_accountable_suppress_rules():
    td = tempfile.mkdtemp(prefix="spar_t4_suppress_")
    try:
        # 1. Valid @suppress(W1001, reason: "intentional") passes --strict
        sup_ok = write_src(
            td,
            "sup_ok.spar",
            """allow stdout
run {
    @suppress(W1001, reason: "intentional")
    unused_val = 42
    print("ok")
}
""",
        )
        r_ok = run_cmd([SPAR_BIN, "check", "--strict", sup_ok])
        assert r_ok.returncode == 0, f"valid @suppress(W1001) failed --strict:\n{r_ok.stdout}{r_ok.stderr}"

        # 2. Valid @suppress(W1004, reason: "future hook") passes --strict
        sup_w1004 = write_src(
            td,
            "sup_w1004.spar",
            """allow stdout
@suppress(W1004, reason: "future hook")
allow fs.read
run {
    print("ok")
}
""",
        )
        r_w1004 = run_cmd([SPAR_BIN, "check", "--strict", sup_w1004])
        assert r_w1004.returncode == 0, f"valid @suppress(W1004) failed --strict:\n{r_w1004.stdout}{r_w1004.stderr}"

        # 3. Missing reason: fails compile
        sup_missing = write_src(
            td,
            "sup_missing.spar",
            """allow stdout
run {
    @suppress(W1001)
    unused_val = 42
    print("ok")
}
""",
        )
        r_miss = run_cmd([SPAR_BIN, "check", sup_missing])
        assert r_miss.returncode != 0, f"@suppress without reason must fail compile:\n{r_miss.stdout}"

        # 4. Empty reason: "" fails compile
        sup_empty = write_src(
            td,
            "sup_empty.spar",
            """allow stdout
run {
    @suppress(W1001, reason: "")
    unused_val = 42
    print("ok")
}
""",
        )
        r_empty = run_cmd([SPAR_BIN, "check", sup_empty])
        assert r_empty.returncode != 0, f"@suppress with empty reason must fail compile:\n{r_empty.stdout}"

        # 4b. 6B-C5: Whitespace-only reason: "   " fails compile
        sup_ws = write_src(
            td,
            "sup_ws.spar",
            """allow stdout
run {
    @suppress(W1001, reason: "   ")
    unused_val = 42
    print("ok")
}
""",
        )
        r_ws = run_cmd([SPAR_BIN, "check", sup_ws])
        assert r_ws.returncode != 0, f"6B-C5: @suppress with whitespace-only reason must fail compile:\n{r_ws.stdout}"

        # 5. @suppress(E0401, reason: "bypass") MUST NOT suppress security error E0401
        sup_sec = write_src(
            td,
            "sup_e0401.spar",
            """run {
    @suppress(E0401, reason: "bypass")
    print("bypass?")
}
""",
        )
        r_sec = run_cmd([SPAR_BIN, "check", sup_sec])
        assert r_sec.returncode != 0, f"@suppress(E0401) must fail compile:\n{r_sec.stdout}"
        assert "E0401" in (r_sec.stdout + r_sec.stderr), (
            f"security error E0401 must remain emitted despite @suppress:\n{r_sec.stdout}{r_sec.stderr}"
        )

        return "valid W1001/W1004 @suppress passed --strict; missing/empty/whitespace reason failed; E0401 unsuppressible"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_agent_format_compact_explain_and_fix_safe():
    td = tempfile.mkdtemp(prefix="spar_t4_agent_")
    try:
        diag_src = write_src(
            td,
            "diag_sample.spar",
            """allow stdout
allow fs.read
run {
    unused_var = 99
    print("hello")
}
""",
        )

        # 1. --format=agent JSON schema check
        r_agent = run_cmd([SPAR_BIN, "check", "--format=agent", diag_src])
        assert r_agent.returncode == 0, f"--format=agent failed:\n{r_agent.stdout}{r_agent.stderr}"
        doc = json.loads(r_agent.stdout)
        assert doc["ok"] is True and doc["errors"] == 0 and doc["warnings"] >= 2, f"bad agent header: {doc}"
        by_code = {d["code"]: d for d in doc["diagnostics"]}
        assert "W1001" in by_code and "W1004" in by_code, f"missing W1001/W1004 in {by_code.keys()}"
        for code in ("W1001", "W1004"):
            d = by_code[code]
            assert isinstance(d.get("severity"), str) and len(d["severity"]) > 0
            assert isinstance(d.get("plain"), str) and len(d["plain"]) > 0
            assert isinstance(d.get("technical"), str) and len(d["technical"]) > 0
            assert "impact" in d and isinstance(d["impact"].get("cascade_count"), int)
            assert "patch" in d and isinstance(d["patch"], dict) and "op" in d["patch"]

        # 2. SPAR_AGENT=1 auto-enables agent JSON format
        env_agent = os.environ.copy()
        env_agent["SPAR_AGENT"] = "1"
        r_env = run_cmd([SPAR_BIN, "check", diag_src], env=env_agent)
        assert r_env.returncode == 0, f"SPAR_AGENT=1 check failed:\n{r_env.stdout}{r_env.stderr}"
        doc_env = json.loads(r_env.stdout)
        assert {d["code"] for d in doc_env["diagnostics"]} >= {"W1001", "W1004"}

        # 3. --compact single-line format (without SPAR_AGENT)
        env_no_agent = os.environ.copy()
        env_no_agent.pop("SPAR_AGENT", None)
        r_cmp = run_cmd([SPAR_BIN, "check", "--compact", diag_src], env=env_no_agent)
        assert r_cmp.returncode == 0, f"--compact check failed:\n{r_cmp.stdout}{r_cmp.stderr}"
        cmp_lines = [ln for ln in r_cmp.stdout.strip().splitlines() if ln.strip()]
        assert len(cmp_lines) >= 2 and any("W1001" in ln and "[warning]" in ln for ln in cmp_lines), (
            f"unexpected --compact output: {cmp_lines!r}"
        )

        # 4. spar explain valid & invalid/path-traversal codes
        r_e407 = run_cmd([SPAR_BIN, "explain", "E0407"])
        assert r_e407.returncode == 0 and "# E0407:" in r_e407.stdout and "Secret" in r_e407.stdout, (
            f"spar explain E0407 failed: {r_e407.stdout}{r_e407.stderr}"
        )
        r_w1001 = run_cmd([SPAR_BIN, "explain", "W1001"])
        assert r_w1001.returncode == 0 and "# W1001:" in r_w1001.stdout and "Unused" in r_w1001.stdout, (
            f"spar explain W1001 failed: {r_w1001.stdout}{r_w1001.stderr}"
        )
        # 6B-C7: spar explain W1004 & E0409 pass
        r_w1004 = run_cmd([SPAR_BIN, "explain", "W1004"])
        assert r_w1004.returncode == 0 and "# W1004:" in r_w1004.stdout, (
            f"6B-C7: spar explain W1004 failed: {r_w1004.stdout}{r_w1004.stderr}"
        )
        r_e0409 = run_cmd([SPAR_BIN, "explain", "E0409"])
        assert r_e0409.returncode == 0 and "# E0409:" in r_e0409.stdout, (
            f"6B-C7: spar explain E0409 failed: {r_e0409.stdout}{r_e0409.stderr}"
        )
        for bad_code in ("../etc/passwd", "BAD", "E0407/../x", "../../etc/shadow"):
            r_bad = run_cmd([SPAR_BIN, "explain", bad_code])
            assert r_bad.returncode != 0, f"spar explain {bad_code!r} should have failed, got rc=0"
            assert "root:" not in r_bad.stdout, f"path traversal leak on {bad_code!r}!"

        # 5. spar check --fix-safe on /tmp/ copy: fixes W1001 (_ prefix) and removes W1004 unused allow
        fix_copy = write_src(
            td,
            "fix_safe_copy.spar",
            """allow stdout
allow fs.read
run {
    unused_var = 99
    print("hello")
}
""",
        )
        r_fix = run_cmd([SPAR_BIN, "check", "--fix-safe", fix_copy])
        assert r_fix.returncode == 0, f"--fix-safe failed:\n{r_fix.stdout}{r_fix.stderr}"
        fixed_text = open(fix_copy, encoding="utf-8").read()
        assert "_unused_var = 99" in fixed_text, f"expected '_' prefix on unused_var:\n{fixed_text}"
        assert "allow fs.read" not in fixed_text, f"expected unused allow fs.read removed:\n{fixed_text}"
        r_post = run_cmd([SPAR_BIN, "check", "--strict", fix_copy])
        assert r_post.returncode == 0, f"post --fix-safe file must pass --strict:\n{r_post.stdout}"

        # 6. spar check --fix-safe MUST NEVER auto-add an allow capability for E0401
        e0401_original = """run {
    print("missing stdout allow")
}
"""
        e0401_copy = write_src(td, "fix_never_e0401.spar", e0401_original)
        r_fix_sec = run_cmd([SPAR_BIN, "check", "--fix-safe", e0401_copy])
        assert r_fix_sec.returncode != 0 and "E0401" in (r_fix_sec.stdout + r_fix_sec.stderr), (
            f"--fix-safe on E0401 must still fail with E0401:\n{r_fix_sec.stdout}{r_fix_sec.stderr}"
        )
        e0401_after = open(e0401_copy, encoding="utf-8").read()
        assert e0401_after == e0401_original, (
            f"SECURITY VIOLATION: --fix-safe modified E0401 file!\nBefore:\n{e0401_original}\nAfter:\n{e0401_after}"
        )

        return "--format=agent, SPAR_AGENT=1, --compact, explain (E0407/W1001/W1004/E0409+4x rej), --fix-safe (W1001/W1004 fixed, E0401 untouched)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# SECTION 3 — On-Disk spar guide CLI & Standalone tools/spar_mcp.spar
# =============================================================================

def test_spar_guide_cli_and_verify():
    # 1. spar guide list
    r_list = run_cmd([SPAR_BIN, "guide", "list"])
    assert r_list.returncode == 0, f"guide list failed: {r_list.stdout}{r_list.stderr}"
    lines = [ln for ln in r_list.stdout.strip().splitlines() if ln.strip()]
    assert len(lines) == 11 and lines[0].startswith("ID\tALLOWS\tTITLE"), (
        f"expected header + 10 guides, got {len(lines)} lines:\n{r_list.stdout}"
    )

    # 2. spar guide list --json (valid JSON, 10 recipes, all files exist)
    r_json = run_cmd([SPAR_BIN, "guide", "list", "--json"])
    assert r_json.returncode == 0, f"guide list --json failed: {r_json.stdout}{r_json.stderr}"
    guides = json.loads(r_json.stdout)
    assert isinstance(guides, list) and len(guides) == 10, f"expected 10 JSON recipes, got {len(guides)}"
    ids = set()
    for g in guides:
        for k in ("id", "title", "tags", "allows", "file"):
            assert isinstance(g.get(k), str) and len(g[k]) > 0, f"missing field {k} in {g}"
        assert os.path.isfile(os.path.join(ROOT, g["file"])), f"guide file missing on disk: {g['file']}"
        ids.add(g["id"])
    assert "durable_kv_store" in ids and "secret_and_crypto" in ids and "https_pqc_and_x509" in ids

    # 3. spar guide search pqc
    r_search = run_cmd([SPAR_BIN, "guide", "search", "pqc"])
    assert r_search.returncode == 0, f"guide search pqc failed: {r_search.stdout}{r_search.stderr}"
    assert "secret_and_crypto" in r_search.stdout and "https_pqc_and_x509" in r_search.stdout, (
        f"guide search pqc missing expected recipes:\n{r_search.stdout}"
    )

    # 4. spar guide show durable_kv_store + 6B-G6 empty id rejection
    r_show = run_cmd([SPAR_BIN, "guide", "show", "durable_kv_store"])
    assert r_show.returncode == 0, f"guide show failed: {r_show.stdout}{r_show.stderr}"
    assert "# @guide id: durable_kv_store" in r_show.stdout and "KvStore" in r_show.stdout

    r_show_empty = run_cmd([SPAR_BIN, "guide", "show", ""])
    assert r_show_empty.returncode != 0, (
        f'6B-G6: expected non-zero exit for spar guide show "", got rc=0:\n{r_show_empty.stdout}'
    )
    assert "error" in (r_show_empty.stdout + r_show_empty.stderr).lower(), (
        f'6B-G6: expected clean error message for spar guide show "", got: {r_show_empty.stdout}{r_show_empty.stderr}'
    )

    # 5. spar guide export durable_kv_store --format=llm
    r_exp = run_cmd([SPAR_BIN, "guide", "export", "durable_kv_store", "--format=llm"])
    assert r_exp.returncode == 0, f"guide export --format=llm failed: {r_exp.stdout}{r_exp.stderr}"
    assert "# GUIDE durable_kv_store" in r_exp.stdout and "# ALLOWS:" in r_exp.stdout and "# ANTIPATTERN:" in r_exp.stdout

    # 6. spar guide verify (10/10 PASS!)
    r_ver = run_cmd([SPAR_BIN, "guide", "verify"], timeout=30)
    assert r_ver.returncode == 0, f"guide verify failed:\n{r_ver.stdout}\n{r_ver.stderr}"
    pass_lines = [ln for ln in r_ver.stdout.splitlines() if ln.startswith("PASS guide/")]
    assert len(pass_lines) == 10 and "10/10 passed" in r_ver.stdout, (
        f"expected 10/10 passed in guide verify:\n{r_ver.stdout}"
    )

    return 'list, list --json (10 recipes), search pqc, show (+ empty id rej), export --format=llm, verify (10/10 PASS)'


def test_spar_mcp_sandbox_binary_and_jsonrpc():
    td = tempfile.mkdtemp(prefix="spar_t4_mcp_")
    try:
        mcp_src = os.path.join(ROOT, "tools", "spar_mcp.spar")
        mcp_bin = os.path.join(td, "spar_mcp")
        if sys.platform == "darwin":
            # Unpatched relative paths MUST fail closed with E0410 on macOS Seatbelt
            fail_bin = mcp_bin + ".fail"
            r_rel = run_cmd([SPAR_BIN, "build", "--sandbox", mcp_src, "-o", fail_bin])
            assert r_rel.returncode != 0 and "E0410" in (r_rel.stdout + r_rel.stderr) and not os.path.exists(fail_bin)
            abs_root = os.path.realpath(ROOT)
            abs_spar = os.path.realpath(SPAR_BIN)
            raw_mcp = open(mcp_src, "r", encoding="utf-8").read()
            p1 = raw_mcp.replace(
                'allow fs.read(".")\nallow fs.write("/tmp")',
                f'allow fs.read("{abs_root}")\nallow fs.read("/tmp")\nallow fs.write("/tmp")',
            )
            p2 = p1.replace('allow proc("bin/spar")', f'allow proc("{abs_spar}")')
            patched = p2.replace('    return "bin/spar"\n', f'    return "{abs_spar}"\n', 1)
            assert p1 != raw_mcp and p2 != p1 and patched != p2
            mcp_src_eff = write_src(td, "spar_mcp_macos.spar", patched)
            rb = run_cmd([SPAR_BIN, "build", "--sandbox", mcp_src_eff, "-o", mcp_bin])
            assert rb.returncode == 0, f"building tools/spar_mcp.spar --sandbox (macOS) failed:\n{rb.stdout}\n{rb.stderr}"
            objdump_exe = find_aarch64_objdump()
            minfo = parse_and_verify_macho64(mcp_bin, td, "spar_mcp", objdump_exe)
            assert_zero_svc0(mcp_bin, "spar_mcp")
            assert minfo["dylibs"] == ["/usr/lib/libSystem.B.dylib"] and "_sandbox_init" in minfo["imports"]
            elf = {"size": minfo["size"], "pt_loads": 5}
        else:
            rb = run_cmd([SPAR_BIN, "build", "--sandbox", mcp_src, "-o", mcp_bin])
            assert rb.returncode == 0, f"building tools/spar_mcp.spar --sandbox failed:\n{rb.stdout}\n{rb.stderr}"

            # Verify static zero-libc W^X ELF64 binary
            elf = parse_elf64_static_wx(mcp_bin)

        # Live stdio JSON-RPC 2.0 session
        requests = [
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
            '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}',  # notification -> NO reply
            '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}',
            '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"spar_guide_list","arguments":{}}}',
            '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"spar_guide_list","arguments":{"query":"pqc"}}}',
            '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"spar_guide_get","arguments":{"id":"durable_kv_store"}}}',
            '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"spar_explain","arguments":{"code":"E0407"}}}',
            '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"spar_check","arguments":{"file":"examples/hello.spar"}}}',
            '{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"spar_check","arguments":{"file":"../etc/passwd"}}}',
            '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"spar_explain","arguments":{"code":"../etc/passwd"}}}',
            '{"jsonrpc":"2.0","id":10,"method":"unknown/method","params":{}}',
            "{malformed json line",
            '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"spar_check","arguments":{"file":"/etc/passwd.spar"}}}',
            '{"jsonrpc":"2.0","id":{},"method":"tools/list","params":{}}',
        ]
        rr = run_cmd([mcp_bin], input_data="\n".join(requests) + "\n", timeout=20)
        assert rr.returncode == 0, f"spar_mcp exited {rr.returncode}:\nstdout={rr.stdout}\nstderr={rr.stderr}"

        out_lines = [ln for ln in rr.stdout.splitlines() if ln.strip()]
        assert len(out_lines) == 13, (
            f"expected 13 replies (14 lines minus 1 notification), got {len(out_lines)}:\n{rr.stdout}"
        )
        replies = [json.loads(ln) for ln in out_lines]

        # id=1: initialize
        assert replies[0]["id"] == 1
        assert replies[0]["result"]["serverInfo"]["name"] == "spar-mcp"
        assert "tools" in replies[0]["result"]["capabilities"]

        # id=2: tools/list
        assert replies[1]["id"] == 2
        tool_names = {t["name"] for t in replies[1]["result"]["tools"]}
        assert tool_names == {
            "spar_guide_list",
            "spar_guide_get",
            "spar_explain",
            "spar_check",
            "spar_principles",
            "spar_stdlib_doc",
            "spar_verify_code",
        }, (
            f"unexpected tools list: {tool_names}"
        )

        # id=3: spar_guide_list (all 10)
        assert replies[2]["id"] == 3 and replies[2]["result"]["isError"] is False
        gl_all = json.loads(replies[2]["result"]["content"][0]["text"])
        assert gl_all["count"] == 10 and len(gl_all["guides"]) == 10

        # id=4: spar_guide_list (filtered query="pqc")
        assert replies[3]["id"] == 4 and replies[3]["result"]["isError"] is False
        gl_pqc = json.loads(replies[3]["result"]["content"][0]["text"])
        pqc_ids = {g["id"] for g in gl_pqc["guides"]}
        assert gl_pqc["count"] >= 2 and {"secret_and_crypto", "https_pqc_and_x509"} <= pqc_ids

        # id=5: spar_guide_get
        assert replies[4]["id"] == 5 and replies[4]["result"]["isError"] is False
        g_body = replies[4]["result"]["content"][0]["text"]
        assert "# @guide id: durable_kv_store" in g_body and "KvStore" in g_body

        # id=6: spar_explain
        assert replies[5]["id"] == 6 and replies[5]["result"]["isError"] is False
        exp_text = replies[5]["result"]["content"][0]["text"]
        assert "# E0407:" in exp_text and "Secret" in exp_text

        # id=7: spar_check
        assert replies[6]["id"] == 7 and replies[6]["result"]["isError"] is False
        chk_payload = json.loads(replies[6]["result"]["content"][0]["text"])
        assert chk_payload["exit_code"] == 0
        chk_inner = json.loads(chk_payload["output"])
        assert chk_inner["ok"] is True

        # id=8: path-traversal rejection on spar_check
        assert replies[7]["id"] == 8 and replies[7]["result"]["isError"] is True
        assert "invalid" in replies[7]["result"]["content"][0]["text"].lower()

        # id=9: path-traversal rejection on spar_explain
        assert replies[8]["id"] == 9 and replies[8]["result"]["isError"] is True
        assert "invalid" in replies[8]["result"]["content"][0]["text"].lower()

        # id=10: unknown method -> -32601
        assert replies[9]["id"] == 10 and replies[9]["error"]["code"] == -32601

        # malformed JSON -> id=null, -32700
        assert replies[10]["id"] is None and replies[10]["error"]["code"] == -32700

        # 6B-G1: id=11 absolute path /etc/passwd.spar rejected on spar_check
        assert replies[11]["id"] == 11 and replies[11]["result"]["isError"] is True, (
            f"6B-G1: expected /etc/passwd.spar rejection, got {replies[11]}"
        )
        assert "invalid" in replies[11]["result"]["content"][0]["text"].lower(), (
            f"6B-G1: unexpected error text: {replies[11]}"
        )

        # 6B-G4: invalid JSON-RPC id: {} -> -32600
        assert replies[12]["id"] is None and replies[12]["error"]["code"] == -32600, (
            f"6B-G4: expected -32600 for id={{}}, got {replies[12]}"
        )

        return (
            f"static zero-libc W^X ELF64 ({elf['size']}B) + 13 JSON-RPC replies "
            f"(init, tools/list, 4 tools, notification silence, 3x path/traversal rej, -32601, -32700, -32600)"
        )
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description="Spar Track 4 Verification & Adversarial Regression Suite")
    parser.add_argument("--json-out", dest="json_out", default=None, help="Path to write JSON results")
    args = parser.parse_args()

    t_start = time.perf_counter()
    runner = SuiteRunner()

    print("=" * 78)
    print("SECTION 1 — --target=macos-arm64 Mach-O 64 + Pure-Spar SHA-256 LC_CODE_SIGNATURE")
    print("=" * 78)
    runner.run_test(
        "1.1: macos-arm64 Mach-O 64 (16KB align, W^X, SHA-256 CodeSig every 4KB page, AArch64 disasm)",
        "macos_arm64",
        test_macos_arm64_macho_codesig_and_disasm,
    )
    runner.run_test(
        "1.2: Native --target=macos-arm64 --sandbox (Seatbelt SBPL, E0410 path guard) + BSD sockets (tcp_connect)",
        "macos_arm64",
        test_macos_arm64_native_seatbelt_sandbox,
    )

    print("\n" + "=" * 78)
    print("SECTION 2 — Unified spar check --format=agent, W1xxx/P2xxx, @suppress, --max-allow, explain, --fix-safe")
    print("=" * 78)
    runner.run_test(
        "2.1: --max-allow=<csv> (E0409) on spar check, spar build, and spar run (--sandbox)",
        "check_agent",
        test_max_allow_e0409_check_and_run,
    )
    runner.run_test(
        "2.2: Warnings (W1001/W1002/W1004) & Perf Traps (P2001/P2002), --strict/--release & arena P2002 exemption",
        "check_agent",
        test_warnings_perf_traps_strict_release_and_arena,
    )
    runner.run_test(
        "2.3: Accountable @suppress(CODE, reason: ...) (valid, missing/empty reason, E0401 unsuppressible)",
        "check_agent",
        test_accountable_suppress_rules,
    )
    runner.run_test(
        "2.4: --format=agent, SPAR_AGENT=1, --compact, spar explain (valid+rej), --fix-safe safety",
        "check_agent",
        test_agent_format_compact_explain_and_fix_safe,
    )

    print("\n" + "=" * 78)
    print("SECTION 3 — On-Disk spar guide CLI & Standalone tools/spar_mcp.spar")
    print("=" * 78)
    runner.run_test(
        "3.1: spar guide CLI (list, list --json 10x, search pqc, show, export --format=llm, verify 10/10)",
        "guide_mcp",
        test_spar_guide_cli_and_verify,
    )
    runner.run_test(
        "3.2: tools/spar_mcp.spar (--sandbox static zero-libc ELF64) + live stdio JSON-RPC 2.0",
        "guide_mcp",
        test_spar_mcp_sandbox_binary_and_jsonrpc,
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
            "suite": "track4_macos_check_guide",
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
