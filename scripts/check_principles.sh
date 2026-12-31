#!/usr/bin/env bash
# Spar Automated Principles & Invariant Verification Gate
# Compatible with Bash 3.2+ (ARM64 Linux, x86_64 Linux, Apple Silicon macOS)
#
# Verifies:
#   1. Compiler binary purity (static zero-libc + strict W^X on Linux;
#      codesign + single libSystem.B.dylib on macOS)
#   2. Zero-bloat binary floors across all 4 targets:
#        - aarch64 Linux:  exact 680 B, EM_AARCH64, strict W^X, zero dynamic libs
#        - x86_64 Linux:   exact 568 B, EM_X86_64,  strict W^X, zero dynamic libs
#        - macos-arm64:    <= 34000 B, MH_MAGIC_64, CPU_TYPE_ARM64,
#                          ONLY /usr/lib/libSystem.B.dylib, valid LC_CODE_SIGNATURE
#        - windows-x86_64: <= 4096 B, PE32+ (MZ/PE\0\0/0x8664/0x020B),
#                          DllCharacteristics=0x8160, strict W^X, kernel32.dll-only,
#                          and fail-closed --sandbox
#   3. Zero-ambient-authority pure stdlib guard (std/{path,json,test,math,time,mem,fixed,dfa,net_wire,codec}.spar)
#   4. Native macOS Seatbelt (--sandbox) & fail-closed FFI on --target=macos-arm64
#   5. Docs hygiene guard (zero file:///home/ links, zero legacy pre-Spar names)

set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ORIG_PWD="$(pwd)"
if [[ -n "${SPAR_BIN:-}" ]]; then
    if [[ "$SPAR_BIN" != /* ]]; then
        SPAR_BIN="${ORIG_PWD}/${SPAR_BIN}"
    fi
else
    SPAR_BIN="${ROOT}/bin/spar"
fi
cd "$ROOT" || exit 1

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/spar_principles_XXXXXX")"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

START_SEC="$(date +%s)"

CHECK_NAMES=()
CHECK_STATUS=()
CHECK_DETAIL=()
FAIL_COUNT=0
PASS_COUNT=0

record_pass() {
    CHECK_NAMES+=("$1")
    CHECK_STATUS+=("PASS")
    CHECK_DETAIL+=("$2")
    PASS_COUNT=$((PASS_COUNT + 1))
}

record_fail() {
    CHECK_NAMES+=("$1")
    CHECK_STATUS+=("FAIL")
    CHECK_DETAIL+=("$2")
    FAIL_COUNT=$((FAIL_COUNT + 1))
}

file_size() {
    local p="$1"
    if [[ "$HOST_OS" == "Darwin" ]]; then
        stat -f%z "$p"
    else
        stat -c%s "$p"
    fi
}

# Pick a safe Mach-O / ELF binary parser without triggering macOS Xcode CLT GUI shims.
# Prints: "python3" or "perl" or ""
pick_parser() {
    if [[ "$HOST_OS" == "Darwin" ]]; then
        if command -v python3 >/dev/null 2>&1; then
            local py_path
            py_path="$(command -v python3)"
            if [[ "$py_path" != "/usr/bin/python3" ]] || xcode-select -p >/dev/null 2>&1; then
                printf 'python3\n'
                return 0
            fi
        fi
        if [[ -x "/usr/bin/perl" ]] || command -v perl >/dev/null 2>&1; then
            printf 'perl\n'
            return 0
        fi
    else
        if command -v python3 >/dev/null 2>&1; then
            printf 'python3\n'
            return 0
        fi
        if command -v perl >/dev/null 2>&1; then
            printf 'perl\n'
            return 0
        fi
    fi
    printf '\n'
    return 1
}

PARSER_BIN="$(pick_parser || true)"

# Verify ELF64 executable: magic, e_machine, strict W^X (no PF_W|PF_X), no PT_INTERP, no PT_DYNAMIC.
# Also checks ldd + readelf -l when running on Linux.
verify_elf64() {
    local bin_path="$1"
    local expected_mach="$2" # 183 = EM_AARCH64, 62 = EM_X86_64
    local check_ldd="$3"     # "yes" or "no"
    local err=""

    if [[ ! -f "$bin_path" ]]; then
        printf 'file not found: %s' "$bin_path"
        return 1
    fi

    if [[ "$HOST_OS" == "Linux" && "$check_ldd" == "yes" ]]; then
        if command -v ldd >/dev/null 2>&1; then
            local ldd_out
            ldd_out="$(ldd "$bin_path" 2>&1 || true)"
            if [[ "$ldd_out" != *"not a dynamic executable"* && "$ldd_out" != *"statically linked"* ]]; then
                printf 'ldd indicates dynamic linking: %s' "$ldd_out"
                return 1
            fi
        fi
    fi

    if [[ "$HOST_OS" == "Linux" ]] && command -v readelf >/dev/null 2>&1; then
        local phdrs
        phdrs="$(readelf -l "$bin_path" 2>&1 || true)"
        if printf '%s\n' "$phdrs" | grep -q "RWE"; then
            printf 'readelf -l found RWE segment (W^X violation)'
            return 1
        fi
        if printf '%s\n' "$phdrs" | grep -qE 'INTERP|DYNAMIC'; then
            printf 'readelf -l found INTERP or DYNAMIC segment'
            return 1
        fi
    fi

    if [[ "$PARSER_BIN" == "python3" ]]; then
        err="$(python3 - "$bin_path" "$expected_mach" <<'PY' 2>&1
import struct, sys
path, exp_mach = sys.argv[1], int(sys.argv[2])
data = open(path, "rb").read()
if len(data) < 64 or data[:4] != b"\x7fELF":
    sys.exit("not an ELF file")
if data[4] != 2 or data[5] != 1:
    sys.exit(f"not ELF64 little-endian (class={data[4]}, data={data[5]})")
e_machine = struct.unpack_from("<H", data, 18)[0]
if exp_mach != 0 and e_machine != exp_mach:
    sys.exit(f"e_machine mismatch: expected {exp_mach}, got {e_machine}")
e_phoff = struct.unpack_from("<Q", data, 32)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
if e_phnum == 0 or e_phentsize < 56 or e_phoff + e_phnum * e_phentsize > len(data):
    sys.exit("invalid ELF64 program header table")
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    p_type, p_flags = struct.unpack_from("<II", data, off)
    if p_type == 3:
        sys.exit("found PT_INTERP segment")
    if p_type == 2:
        sys.exit("found PT_DYNAMIC segment")
    # PF_X = 1, PF_W = 2 -> W^X violated if both set
    if (p_flags & 3) == 3:
        sys.exit(f"program header {i} violates W^X (p_flags=0x{p_flags:x})")
PY
)" || { printf '%s' "$err"; return 1; }
    elif [[ "$PARSER_BIN" == "perl" ]]; then
        local perl_cmd="perl"
        [[ -x "/usr/bin/perl" ]] && perl_cmd="/usr/bin/perl"
        err="$("$perl_cmd" - "$bin_path" "$expected_mach" <<'PL' 2>&1
use strict;
use warnings;
my ($path, $exp_mach) = @ARGV;
open my $fh, '<:raw', $path or die "open failed: $!\n";
local $/;
my $data = <$fh>;
close $fh;
die "not an ELF file\n" if length($data) < 64 || substr($data, 0, 4) ne "\x7fELF";
my ($cls, $endi) = unpack("CC", substr($data, 4, 2));
die "not ELF64 LE\n" if $cls != 2 || $endi != 1;
my ($e_mach) = unpack("v", substr($data, 18, 2));
die "e_machine mismatch: expected $exp_mach, got $e_mach\n" if $exp_mach != 0 && $e_mach != $exp_mach;
my ($e_phoff) = unpack("Q<", substr($data, 32, 8));
my ($e_phentsize, $e_phnum) = unpack("vv", substr($data, 54, 4));
die "invalid phdr table\n" if $e_phnum == 0 || $e_phentsize < 56 || $e_phoff + $e_phnum * $e_phentsize > length($data);
for (my $i = 0; $i < $e_phnum; $i++) {
    my $off = $e_phoff + $i * $e_phentsize;
    my ($p_type, $p_flags) = unpack("VV", substr($data, $off, 8));
    die "found PT_INTERP segment\n" if $p_type == 3;
    die "found PT_DYNAMIC segment\n" if $p_type == 2;
    die "W^X violation in phdr $i\n" if ($p_flags & 3) == 3;
}
PL
)" || { printf '%s' "$err"; return 1; }
    else
        # Fallback using od (coreutils / BSD)
        local magic mach
        magic="$(od -An -tx1 -N4 "$bin_path" | tr -d ' \n')"
        mach="$(od -An -tu2 -j18 -N2 "$bin_path" | tr -d ' \n')"
        if [[ "$magic" != "7f454c46" ]]; then
            printf 'not ELF (magic=%s)' "$magic"
            return 1
        fi
        if [[ "$expected_mach" != "0" && "$mach" != "$expected_mach" ]]; then
            printf 'e_machine mismatch: expected %s, got %s' "$expected_mach" "$mach"
            return 1
        fi
    fi

    return 0
}

# Verify Mach-O 64 ARM64 executable:
#   - MH_MAGIC_64 (0xFEEDFACF)
#   - CPU_TYPE_ARM64 (0x0100000C)
#   - LC_LOAD_DYLIB: ONLY /usr/lib/libSystem.B.dylib (count == 1)
#   - LC_CODE_SIGNATURE (0x1D): present, SuperBlob 0xFADE0CC0, CodeDirectory 0xFADE0C02
#   - On Darwin: codesign --verify --verbose
verify_macho_arm64() {
    local bin_path="$1"
    local err=""

    if [[ ! -f "$bin_path" ]]; then
        printf 'file not found: %s' "$bin_path"
        return 1
    fi

    if [[ "$PARSER_BIN" == "python3" ]]; then
        err="$(python3 - "$bin_path" <<'PY' 2>&1
import struct, sys
data = open(sys.argv[1], "rb").read()
if len(data) < 32:
    sys.exit("Mach-O too small")
magic, cputype, cpusub, ftype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IIIIIIII", data, 0)
if magic != 0xFEEDFACF:
    sys.exit(f"not MH_MAGIC_64: 0x{magic:08x}")
if cputype != 0x0100000C:
    sys.exit(f"not CPU_TYPE_ARM64: 0x{cputype:08x}")
end = 32 + sizeofcmds
if end > len(data):
    sys.exit("truncated Mach-O load commands")
off = 32
dylibs = []
cs = None
for _ in range(ncmds):
    if off + 8 > end:
        sys.exit("load command out of bounds")
    cmd, cmdsize = struct.unpack_from("<II", data, off)
    if cmdsize < 8 or off + cmdsize > end:
        sys.exit("invalid load command size")
    if cmd == 0x0C:  # LC_LOAD_DYLIB
        name_off = struct.unpack_from("<I", data, off + 8)[0]
        if name_off >= cmdsize:
            sys.exit("invalid LC_LOAD_DYLIB name_off")
        raw = data[off + name_off : off + cmdsize]
        dylibs.append(raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace"))
    elif cmd == 0x1D:  # LC_CODE_SIGNATURE
        dataoff, datasize = struct.unpack_from("<II", data, off + 8)
        cs = (dataoff, datasize)
    off += cmdsize

if dylibs != ["/usr/lib/libSystem.B.dylib"]:
    sys.exit(f"unexpected dylibs: {dylibs} (expected ONLY ['/usr/lib/libSystem.B.dylib'])")
if cs is None:
    sys.exit("missing LC_CODE_SIGNATURE")
dataoff, datasize = cs
if datasize < 12 or dataoff + datasize > len(data):
    sys.exit(f"invalid LC_CODE_SIGNATURE bounds: off={dataoff} size={datasize} file={len(data)}")
sb_magic, sb_len, sb_count = struct.unpack_from(">III", data, dataoff)
if sb_magic != 0xFADE0CC0 or sb_len > datasize or sb_count < 1:
    sys.exit(f"invalid CodeSignature SuperBlob: magic=0x{sb_magic:08x} len={sb_len} count={sb_count}")
has_cd = False
for i in range(sb_count):
    idx_off = dataoff + 12 + i * 8
    if idx_off + 8 > dataoff + datasize:
        sys.exit("truncated SuperBlob index")
    stype, soff = struct.unpack_from(">II", data, idx_off)
    if soff + 8 > datasize:
        sys.exit("CodeSignature blob offset out of bounds")
    bmagic, blen = struct.unpack_from(">II", data, dataoff + soff)
    if stype == 0 and bmagic == 0xFADE0C02 and blen >= 44:
        has_cd = True
if not has_cd:
    sys.exit("LC_CODE_SIGNATURE missing valid CSSLOT_CODEDIRECTORY (0xFADE0C02)")
PY
)" || { printf '%s' "$err"; return 1; }
    elif [[ "$PARSER_BIN" == "perl" ]]; then
        local perl_cmd="perl"
        [[ -x "/usr/bin/perl" ]] && perl_cmd="/usr/bin/perl"
        err="$("$perl_cmd" - "$bin_path" <<'PL' 2>&1
use strict;
use warnings;
open my $fh, '<:raw', $ARGV[0] or die "open failed: $!\n";
local $/;
my $data = <$fh>;
close $fh;
die "Mach-O too small\n" if length($data) < 32;
my ($magic, $cputype, $cpusub, $ftype, $ncmds, $sizeofcmds, $flags, $res) = unpack("V8", substr($data, 0, 32));
die sprintf("not MH_MAGIC_64: 0x%08x\n", $magic) if $magic != 0xFEEDFACF;
die sprintf("not CPU_TYPE_ARM64: 0x%08x\n", $cputype) if $cputype != 0x0100000C;
my $end = 32 + $sizeofcmds;
die "truncated load commands\n" if $end > length($data);
my $off = 32;
my @dylibs = ();
my ($cs_off, $cs_sz) = (0, 0);
my $has_cs = 0;
for (my $i = 0; $i < $ncmds; $i++) {
    die "load command out of bounds\n" if $off + 8 > $end;
    my ($cmd, $cmdsize) = unpack("V2", substr($data, $off, 8));
    die "invalid cmdsize\n" if $cmdsize < 8 || $off + $cmdsize > $end;
    if ($cmd == 0x0C) {
        my ($name_off) = unpack("V", substr($data, $off + 8, 4));
        die "invalid name_off\n" if $name_off >= $cmdsize;
        my $raw = substr($data, $off + $name_off, $cmdsize - $name_off);
        $raw =~ s/\0.*//s;
        push @dylibs, $raw;
    } elsif ($cmd == 0x1D) {
        ($cs_off, $cs_sz) = unpack("V2", substr($data, $off + 8, 8));
        $has_cs = 1;
    }
    $off += $cmdsize;
}
die "unexpected dylibs: @dylibs\n" if scalar(@dylibs) != 1 || $dylibs[0] ne "/usr/lib/libSystem.B.dylib";
die "missing LC_CODE_SIGNATURE\n" if !$has_cs;
die "invalid LC_CODE_SIGNATURE bounds\n" if $cs_sz < 12 || $cs_off + $cs_sz > length($data);
my ($sb_magic, $sb_len, $sb_count) = unpack("N3", substr($data, $cs_off, 12));
die sprintf("invalid SuperBlob magic 0x%08x\n", $sb_magic) if $sb_magic != 0xFADE0CC0 || $sb_len > $cs_sz || $sb_count < 1;
my $has_cd = 0;
for (my $i = 0; $i < $sb_count; $i++) {
    my $idx = $cs_off + 12 + $i * 8;
    die "truncated SuperBlob index\n" if $idx + 8 > $cs_off + $cs_sz;
    my ($stype, $soff) = unpack("N2", substr($data, $idx, 8));
    die "blob offset out of bounds\n" if $soff + 8 > $cs_sz;
    my ($bmagic, $blen) = unpack("N2", substr($data, $cs_off + $soff, 8));
    if ($stype == 0 && $bmagic == 0xFADE0C02 && $blen >= 44) {
        $has_cd = 1;
    }
}
die "missing CSSLOT_CODEDIRECTORY\n" if !$has_cd;
PL
)" || { printf '%s' "$err"; return 1; }
    else
        printf 'no python3 or perl available to parse Mach-O'
        return 1
    fi

    if [[ "$HOST_OS" == "Darwin" ]]; then
        if ! codesign --verify --verbose "$bin_path" >/dev/null 2>&1; then
            printf 'codesign --verify failed'
            return 1
        fi
    fi

    return 0
}

# Verify Windows x86_64 PE32+ executable:
#   - DOS header "MZ" (0x5A4D), PE signature "PE\0\0" (0x00004550)
#   - COFF Machine=0x8664 (AMD64), PE32+ Optional Magic=0x020B, Subsystem=3 (CUI)
#   - DllCharacteristics=0x8160 (HIGH_ENTROPY_VA|DYNAMIC_BASE|NX_COMPAT|TERMINAL_SERVER_AWARE)
#   - Strict W^X across all sections (0 RWE sections: never both MEM_EXECUTE and MEM_WRITE)
#   - Import Directory Table: ONLY kernel32.dll (0 CRT DLLs: no msvcrt/ucrtbase/vcruntime140)
verify_pe64() {
    local bin_path="$1"
    local expected_mach="${2:-0x8664}"
    local err=""

    if [[ ! -f "$bin_path" ]]; then
        printf 'file not found: %s' "$bin_path"
        return 1
    fi

    if [[ "$PARSER_BIN" == "python3" ]]; then
        err="$(python3 - "$bin_path" "$expected_mach" <<'PY' 2>&1
import struct, sys
data = open(sys.argv[1], "rb").read()
exp_mach = int(sys.argv[2], 0)
if len(data) < 64:
    sys.exit("PE file too small")
if data[:2] != b"MZ":
    sys.exit("missing DOS MZ signature")
e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
if e_lfanew < 0x40 or e_lfanew + 24 > len(data):
    sys.exit(f"invalid e_lfanew=0x{e_lfanew:x}")
if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
    sys.exit("missing PE\\0\\0 signature")
coff_off = e_lfanew + 4
machine, num_sections, _, _, _, opt_hdr_size, _ = struct.unpack_from("<HHIIIHH", data, coff_off)
if machine != exp_mach:
    sys.exit(f"COFF Machine mismatch: expected 0x{exp_mach:04x}, got 0x{machine:04x}")
opt_off = coff_off + 20
if opt_hdr_size < 240 or opt_off + opt_hdr_size > len(data):
    sys.exit(f"invalid OptionalHeader size: {opt_hdr_size}")
magic = struct.unpack_from("<H", data, opt_off)[0]
if magic != 0x020B:
    sys.exit(f"OptionalHeader Magic mismatch: expected 0x020B, got 0x{magic:04x}")
subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
if subsystem != 3:
    sys.exit(f"Subsystem mismatch: expected 3 (CUI), got {subsystem}")
if dll_chars != 0x8160:
    sys.exit(f"DllCharacteristics mismatch: expected 0x8160, got 0x{dll_chars:04x}")
num_rva_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]
if num_rva_sizes != 16:
    sys.exit(f"expected 16 data directories, got {num_rva_sizes}")
idt_rva, idt_size = struct.unpack_from("<II", data, opt_off + 120)

sect_off = opt_off + opt_hdr_size
if num_sections == 0 or sect_off + num_sections * 40 > len(data):
    sys.exit("invalid section header table")
sections = []
for i in range(num_sections):
    so = sect_off + i * 40
    sname = data[so : so + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    vsize, vaddr, raw_size, raw_ptr, _, _, _, _, s_chars = struct.unpack_from("<IIIIIIHHI", data, so + 8)
    if (s_chars & 0xA0000000) == 0xA0000000:
        sys.exit(f"section {sname} violates W^X (characteristics=0x{s_chars:08x})")
    sections.append((vaddr, vsize, raw_size, raw_ptr))

def rva_to_off(rva):
    for vaddr, vsize, raw_size, raw_ptr in sections:
        span = vsize if vsize > raw_size else raw_size
        if vaddr <= rva < vaddr + span:
            delta = rva - vaddr
            if delta < raw_size:
                return raw_ptr + delta
    return None

if idt_rva == 0 or idt_size == 0:
    sys.exit("missing Import Directory Table")
idt_off = rva_to_off(idt_rva)
if idt_off is None:
    sys.exit(f"unmapped IDT RVA 0x{idt_rva:x}")
dlls = []
idx = 0
while True:
    eo = idt_off + idx * 20
    if eo + 20 > len(data):
        sys.exit("IDT entry out of bounds")
    orig_ft, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", data, eo)
    if orig_ft == 0 and name_rva == 0 and first_thunk == 0:
        break
    noff = rva_to_off(name_rva)
    if noff is None:
        sys.exit(f"unmapped DLL name RVA 0x{name_rva:x}")
    end = data.find(b"\x00", noff, min(len(data), noff + 256))
    if end == -1:
        sys.exit("unterminated imported DLL name")
    dlls.append(data[noff:end].decode("ascii", errors="replace").lower())
    idx += 1

if dlls != ["kernel32.dll"]:
    sys.exit(f"unexpected imported DLLs: {dlls} (expected ONLY ['kernel32.dll'])")
PY
)" || { printf '%s' "$err"; return 1; }
    elif [[ "$PARSER_BIN" == "perl" ]]; then
        local perl_cmd="perl"
        [[ -x "/usr/bin/perl" ]] && perl_cmd="/usr/bin/perl"
        err="$("$perl_cmd" - "$bin_path" "$expected_mach" <<'PL' 2>&1
use strict;
use warnings;
open my $fh, '<:raw', $ARGV[0] or die "open failed: $!\n";
my $exp_mach = oct($ARGV[1]);
local $/;
my $data = <$fh>;
close $fh;
die "PE file too small\n" if length($data) < 64;
die "missing DOS MZ signature\n" if substr($data, 0, 2) ne "MZ";
my ($e_lfanew) = unpack("V", substr($data, 0x3C, 4));
die sprintf("invalid e_lfanew=0x%x\n", $e_lfanew) if $e_lfanew < 0x40 || $e_lfanew + 24 > length($data);
die "missing PE\\0\\0 signature\n" if substr($data, $e_lfanew, 4) ne "PE\0\0";
my $coff_off = $e_lfanew + 4;
my ($machine, $num_sections, $ts, $symp, $nsyms, $opt_hdr_size, $chars) = unpack("vvVVVvv", substr($data, $coff_off, 20));
die sprintf("COFF Machine mismatch: 0x%04x\n", $machine) if $machine != $exp_mach;
my $opt_off = $coff_off + 20;
die "invalid OptionalHeader size\n" if $opt_hdr_size < 240 || $opt_off + $opt_hdr_size > length($data);
my ($magic) = unpack("v", substr($data, $opt_off, 2));
die sprintf("OptionalHeader Magic mismatch: 0x%04x\n", $magic) if $magic != 0x020B;
my ($subsystem, $dll_chars) = unpack("vv", substr($data, $opt_off + 68, 4));
die "Subsystem mismatch: $subsystem\n" if $subsystem != 3;
die sprintf("DllCharacteristics mismatch: 0x%04x\n", $dll_chars) if $dll_chars != 0x8160;
my ($num_rva_sizes) = unpack("V", substr($data, $opt_off + 108, 4));
die "expected 16 data directories\n" if $num_rva_sizes != 16;
my ($idt_rva, $idt_size) = unpack("VV", substr($data, $opt_off + 120, 8));

my $sect_off = $opt_off + $opt_hdr_size;
die "invalid section table\n" if $num_sections == 0 || $sect_off + $num_sections * 40 > length($data);
my @sections = ();
for (my $i = 0; $i < $num_sections; $i++) {
    my $so = $sect_off + $i * 40;
    my $sname = substr($data, $so, 8);
    $sname =~ s/\0.*//s;
    my ($vsize, $vaddr, $raw_size, $raw_ptr, $rp, $lp, $nr, $nl, $s_chars) = unpack("VVVVVVvvV", substr($data, $so + 8, 32));
    die sprintf("section %s violates W^X (0x%08x)\n", $sname, $s_chars) if ($s_chars & 0xA0000000) == 0xA0000000;
    push @sections, [$vaddr, $vsize, $raw_size, $raw_ptr];
}

sub rva_to_off {
    my ($rva) = @_;
    for my $s (@sections) {
        my ($va, $vs, $rs, $rp) = @$s;
        my $span = $vs > $rs ? $vs : $rs;
        if ($rva >= $va && $rva < $va + $span) {
            my $delta = $rva - $va;
            return $rp + $delta if $delta < $rs;
        }
    }
    return undef;
}

die "missing Import Directory Table\n" if $idt_rva == 0 || $idt_size == 0;
my $idt_off = rva_to_off($idt_rva);
die "unmapped IDT RVA\n" if !defined($idt_off);
my @dlls = ();
my $idx = 0;
while (1) {
    my $eo = $idt_off + $idx * 20;
    die "IDT entry out of bounds\n" if $eo + 20 > length($data);
    my ($orig_ft, $dts, $fwd, $name_rva, $first_thunk) = unpack("V5", substr($data, $eo, 20));
    last if $orig_ft == 0 && $name_rva == 0 && $first_thunk == 0;
    my $noff = rva_to_off($name_rva);
    die "unmapped DLL name RVA\n" if !defined($noff);
    my $nul = index($data, "\0", $noff);
    die "unterminated imported DLL name\n" if $nul < 0 || $nul - $noff > 256;
    push @dlls, lc(substr($data, $noff, $nul - $noff));
    $idx++;
}
die "unexpected imported DLLs: @dlls\n" if scalar(@dlls) != 1 || $dlls[0] ne "kernel32.dll";
PL
)" || { printf '%s' "$err"; return 1; }
    else
        printf 'no python3 or perl available to parse PE32+'
        return 1
    fi

    return 0
}

# ============================================================================
# 1. Compiler Binary Purity
# ============================================================================
check_compiler_purity() {
    local name="1. Compiler Binary Purity"
    if [[ ! -x "$SPAR_BIN" ]]; then
        record_fail "$name" "$SPAR_BIN missing or not executable"
        return
    fi

    local sz
    sz="$(file_size "$SPAR_BIN")"

    if [[ "$HOST_OS" == "Linux" ]]; then
        local exp_mach=0
        if [[ "$HOST_ARCH" == "aarch64" || "$HOST_ARCH" == "arm64" ]]; then
            exp_mach=183
        elif [[ "$HOST_ARCH" == "x86_64" ]]; then
            exp_mach=62
        fi
        local err=""
        if err="$(verify_elf64 "$SPAR_BIN" "$exp_mach" "yes")"; then
            record_pass "$name" "${SPAR_BIN} (${sz} B, static zero-libc, strict W^X, no INTERP/DYNAMIC)"
        else
            record_fail "$name" "$err"
        fi
    elif [[ "$HOST_OS" == "Darwin" ]]; then
        local err=""
        if err="$(verify_macho_arm64 "$SPAR_BIN")"; then
            record_pass "$name" "${SPAR_BIN} (${sz} B, codesign OK, ONLY /usr/lib/libSystem.B.dylib)"
        else
            record_fail "$name" "$err"
        fi
    else
        record_fail "$name" "unsupported host OS: ${HOST_OS} ${HOST_ARCH}"
    fi
}

# ============================================================================
# 2. Zero-Bloat Binary Floors (all 4 targets)
# ============================================================================
HELLO_SRC="benchmarks/site_bench/hello_bench/hello.spar"
if [[ ! -f "$HELLO_SRC" ]]; then
    HELLO_SRC="${TMP_DIR}/hello.spar"
    printf 'allow stdout\n\nrun {\n    print("hello")\n}\n' > "$HELLO_SRC"
fi

check_hello_aarch64() {
    local name="2a. Floor: aarch64 Linux"
    local out_bin="${TMP_DIR}/hello_aarch64"
    local build_out=""
    if ! build_out="$("$SPAR_BIN" build "$HELLO_SRC" --target=aarch64 -o "$out_bin" 2>&1)"; then
        record_fail "$name" "build failed: ${build_out}"
        return
    fi
    chmod +x "$out_bin"
    local sz
    sz="$(file_size "$out_bin")"
    if [[ "$sz" -ne 680 ]]; then
        record_fail "$name" "expected exact 680 B, got ${sz} B"
        return
    fi
    local err=""
    if ! err="$(verify_elf64 "$out_bin" 183 "yes")"; then
        record_fail "$name" "$err"
        return
    fi
    local run_note="cross-verified"
    if [[ "$HOST_OS" == "Linux" && ( "$HOST_ARCH" == "aarch64" || "$HOST_ARCH" == "arm64" ) ]]; then
        local got=""
        got="$("$out_bin" 2>&1 || true)"
        if [[ "$got" != "hello" ]]; then
            record_fail "$name" "runtime output mismatch: expected 'hello', got '${got}'"
            return
        fi
        run_note="exec='hello'"
    fi
    record_pass "$name" "680 B exact, EM_AARCH64, strict W^X, zero-libc (${run_note})"
}

check_hello_x86_64() {
    local name="2b. Floor: x86_64 Linux"
    local out_bin="${TMP_DIR}/hello_x86_64"
    local build_out=""
    if ! build_out="$("$SPAR_BIN" build "$HELLO_SRC" --target=x86_64 -o "$out_bin" 2>&1)"; then
        record_fail "$name" "build failed: ${build_out}"
        return
    fi
    chmod +x "$out_bin"
    local sz
    sz="$(file_size "$out_bin")"
    if [[ "$sz" -ne 568 ]]; then
        record_fail "$name" "expected exact 568 B, got ${sz} B"
        return
    fi
    local err=""
    if ! err="$(verify_elf64 "$out_bin" 62 "yes")"; then
        record_fail "$name" "$err"
        return
    fi
    local run_note="cross-verified"
    if [[ "$HOST_OS" == "Linux" && "$HOST_ARCH" == "x86_64" ]]; then
        local got=""
        got="$("$out_bin" 2>&1 || true)"
        if [[ "$got" != "hello" ]]; then
            record_fail "$name" "runtime output mismatch: expected 'hello', got '${got}'"
            return
        fi
        run_note="exec='hello'"
    fi
    record_pass "$name" "568 B exact, EM_X86_64, strict W^X, zero-libc (${run_note})"
}

check_hello_macos_arm64() {
    local name="2c. Floor: macos-arm64"
    local out_bin="${TMP_DIR}/hello_macos_arm64"
    local build_out=""
    if ! build_out="$("$SPAR_BIN" build "$HELLO_SRC" --target=macos-arm64 -o "$out_bin" 2>&1)"; then
        record_fail "$name" "build failed: ${build_out}"
        return
    fi
    chmod +x "$out_bin"
    local sz
    sz="$(file_size "$out_bin")"
    if [[ "$sz" -gt 34000 ]]; then
        record_fail "$name" "expected <= 34000 B, got ${sz} B"
        return
    fi
    local err=""
    if ! err="$(verify_macho_arm64 "$out_bin")"; then
        record_fail "$name" "$err"
        return
    fi
    local run_note="Mach-O + LC_CODE_SIGNATURE verified"
    if [[ "$HOST_OS" == "Darwin" && "$HOST_ARCH" == "arm64" ]]; then
        local got=""
        got="$("$out_bin" 2>&1 || true)"
        if [[ "$got" != "hello" ]]; then
            record_fail "$name" "runtime output mismatch: expected 'hello', got '${got}'"
            return
        fi
        run_note="codesign OK, exec='hello'"
    fi
    record_pass "$name" "${sz} B (<= 34000 B), MH_MAGIC_64, libSystem-only (${run_note})"
}

check_hello_windows_x86_64() {
    local name="2d. Floor: windows-x86_64"
    local out_bin="${TMP_DIR}/hello_windows_x86_64.exe"
    local build_out=""
    if ! build_out="$("$SPAR_BIN" build "$HELLO_SRC" --target=windows-x86_64 -o "$out_bin" 2>&1)"; then
        record_fail "$name" "build failed: ${build_out}"
        return
    fi
    local sz
    sz="$(file_size "$out_bin")"
    if [[ "$sz" -gt 4096 ]]; then
        record_fail "$name" "expected <= 4096 B, got ${sz} B"
        return
    fi
    local err=""
    if ! err="$(verify_pe64 "$out_bin")"; then
        record_fail "$name" "$err"
        return
    fi

    # Verify native Windows --sandbox produces valid W^X PE32+ with Job Objects + Mitigations + advapi32 token hardening,
    # while non-sandboxed hello.exe stays kernel32.dll-only with zero sandbox bloat!
    local sb_out="${TMP_DIR}/hello_win_sb.exe"
    local sb_build=""
    if ! sb_build="$("$SPAR_BIN" build "$HELLO_SRC" --target=windows-x86_64 --sandbox -o "$sb_out" 2>&1)"; then
        record_fail "$name" "sandboxed windows-x86_64 build failed: ${sb_build}"
        return
    fi
    if [[ "$PARSER_BIN" == "python3" ]]; then
        err="$(python3 - "$sb_out" "$out_bin" <<'PY' 2>&1
import struct, sys
sb = open(sys.argv[1], "rb").read()
nosb = open(sys.argv[2], "rb").read()
if b"advapi32.dll" in nosb or b"CreateJobObjectA" in nosb:
    sys.exit("non-sandboxed hello.exe unexpectedly imports sandbox APIs (bloat)")
for sym in (
    b"CreateJobObjectA", b"SetInformationJobObject", b"AssignProcessToJobObject",
    b"SetProcessMitigationPolicy", b"OpenProcessToken", b"GetTokenInformation",
    b"AdjustTokenPrivileges", b"SetTokenInformation", b"advapi32.dll",
):
    if sym not in sb:
        sys.exit(f"sandboxed windows-x86_64 binary missing {sym.decode()}")
e_lfanew = struct.unpack_from("<I", sb, 0x3C)[0]
coff_off = e_lfanew + 4
machine, nsects, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", sb, coff_off)
opt_off = coff_off + 20
subsys, dll_chars = struct.unpack_from("<HH", sb, opt_off + 68)
if machine != 0x8664 or subsys != 3 or dll_chars != 0x8160:
    sys.exit(f"bad sandboxed PE32+ header: machine=0x{machine:x} subsys={subsys} dll_chars=0x{dll_chars:x}")
sect_off = opt_off + opt_sz
for i in range(nsects):
    so = sect_off + i * 40
    s_chars = struct.unpack_from("<I", sb, so + 36)[0]
    if (s_chars & 0xA0000000) == 0xA0000000:
        sys.exit(f"sandboxed PE32+ section {i} violates W^X")
PY
)" || { record_fail "$name" "$err"; return; }
    fi

    # Verify invalid Windows scoped path fails closed with E0410 and 0 output binary
    local bad_src="${TMP_DIR}/bad_win_scope.spar"
    local bad_out="${TMP_DIR}/bad_win_scope.exe"
    printf 'allow stdout\nallow fs.read("..\\\\escape")\nrun { print("no") }\n' > "$bad_src"
    local bad_rc=0
    "$SPAR_BIN" build "$bad_src" --target=windows-x86_64 --sandbox -o "$bad_out" >/dev/null 2>&1 || bad_rc=$?
    if [[ "$bad_rc" -eq 0 || -e "$bad_out" ]]; then
        record_fail "$name" "invalid Windows scoped path did not fail closed with E0410 (rc=${bad_rc})"
        return
    fi

    local sb_sz
    sb_sz="$(file_size "$sb_out")"
    record_pass "$name" "${sz} B (<= 4096 B) kernel32-only; --sandbox ${sb_sz} B (JobObj+Mitigations+LowIL+E0410, W^X 0x8160)"
}

check_hello_windows_arm64() {
    local name="2e. Floor: windows-arm64"
    local out_bin="${TMP_DIR}/hello_windows_arm64.exe"
    local build_out=""
    if ! build_out="$("$SPAR_BIN" build "$HELLO_SRC" --target=windows-arm64 -o "$out_bin" 2>&1)"; then
        record_fail "$name" "build failed: ${build_out}"
        return
    fi
    local sz
    sz="$(file_size "$out_bin")"
    if [[ "$sz" -gt 4096 ]]; then
        record_fail "$name" "expected <= 4096 B, got ${sz} B"
        return
    fi
    local err=""
    if ! err="$(verify_pe64 "$out_bin" "0xAA64")"; then
        record_fail "$name" "$err"
        return
    fi

    local sb_out="${TMP_DIR}/hello_win_arm64_sb.exe"
    local sb_build=""
    if ! sb_build="$("$SPAR_BIN" build "$HELLO_SRC" --target=windows-arm64 --sandbox -o "$sb_out" 2>&1)"; then
        record_fail "$name" "sandboxed windows-arm64 build failed: ${sb_build}"
        return
    fi
    if [[ "$PARSER_BIN" == "python3" ]]; then
        err="$(python3 - "$sb_out" "$out_bin" <<'PY' 2>&1
import struct, sys
sb = open(sys.argv[1], "rb").read()
nosb = open(sys.argv[2], "rb").read()
if b"advapi32.dll" in nosb or b"CreateJobObjectA" in nosb:
    sys.exit("non-sandboxed windows-arm64 hello.exe unexpectedly imports sandbox APIs (bloat)")
for sym in (
    b"CreateJobObjectA", b"SetInformationJobObject", b"AssignProcessToJobObject",
    b"SetProcessMitigationPolicy", b"OpenProcessToken", b"GetTokenInformation",
    b"AdjustTokenPrivileges", b"SetTokenInformation", b"advapi32.dll",
):
    if sym not in sb:
        sys.exit(f"sandboxed windows-arm64 binary missing {sym.decode()}")
e_lfanew = struct.unpack_from("<I", sb, 0x3C)[0]
coff_off = e_lfanew + 4
machine, nsects, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", sb, coff_off)
opt_off = coff_off + 20
subsys, dll_chars = struct.unpack_from("<HH", sb, opt_off + 68)
if machine != 0xAA64 or subsys != 3 or dll_chars != 0x8160:
    sys.exit(f"bad sandboxed ARM64 PE32+ header: machine=0x{machine:x} subsys={subsys} dll_chars=0x{dll_chars:x}")
sect_off = opt_off + opt_sz
for i in range(nsects):
    so = sect_off + i * 40
    sname = sb[so : so + 8].split(b"\x00", 1)[0]
    vsz, _, rsz, rptr, _, _, _, _, s_chars = struct.unpack_from("<IIIIIIHHI", sb, so + 8)
    if (s_chars & 0xA0000000) == 0xA0000000:
        sys.exit(f"sandboxed ARM64 PE32+ section {i} violates W^X")
    if sname == b".text":
        for p in range(rptr, rptr + min(vsz, rsz), 4):
            if struct.unpack_from("<I", sb, p)[0] == 0xD4000001:
                sys.exit(f"found raw svc #0 in windows-arm64 .text at {p:#x}")
PY
)" || { record_fail "$name" "$err"; return; }
    fi

    local bad_src="${TMP_DIR}/bad_win_arm64_scope.spar"
    local bad_out="${TMP_DIR}/bad_win_arm64_scope.exe"
    printf 'allow stdout\nallow fs.read("..\\\\escape")\nrun { print("no") }\n' > "$bad_src"
    local bad_rc=0
    "$SPAR_BIN" build "$bad_src" --target=windows-arm64 --sandbox -o "$bad_out" >/dev/null 2>&1 || bad_rc=$?
    if [[ "$bad_rc" -eq 0 || -e "$bad_out" ]]; then
        record_fail "$name" "invalid Windows ARM64 scoped path did not fail closed with E0410 (rc=${bad_rc})"
        return
    fi

    local sb_sz
    sb_sz="$(file_size "$sb_out")"
    record_pass "$name" "${sz} B (<= 4096 B) 0xAA64 kernel32-only; --sandbox ${sb_sz} B (0 svc #0, JobObj+Mitigations+LowIL+E0410)"
}

# ============================================================================
# 3. Zero-Ambient-Authority Pure Stdlib Guard
# ============================================================================
check_pure_stdlib() {
    local name="3. Pure Stdlib Authority"
    local failed_mods=""
    local mod=""
    for mod in std/path.spar std/path_safe.spar std/json.spar std/test.spar std/math.spar std/time.spar std/mem.spar std/fixed.spar std/dfa.spar std/net_wire.spar std/codec.spar; do
        if [[ ! -f "$mod" ]]; then
            failed_mods="${failed_mods} ${mod}(missing)"
            continue
        fi
        local out=""
        if ! out="$("$SPAR_BIN" inspect --json "$mod" 2>&1)"; then
            failed_mods="${failed_mods} ${mod}(inspect-err)"
            continue
        fi
        if ! printf '%s\n' "$out" | grep -qE '"allowed"[[:space:]]*:[[:space:]]*"pure"'; then
            failed_mods="${failed_mods} ${mod}(not-pure)"
            continue
        fi
        if ! printf '%s\n' "$out" | grep -qE '"alloc_budget"[[:space:]]*:[[:space:]]*0([^0-9]|$)'; then
            failed_mods="${failed_mods} ${mod}(alloc_budget!=0)"
            continue
        fi
    done

    if [[ -z "$failed_mods" ]]; then
        record_pass "$name" 'std/{path,json,test,math,time,mem,fixed,dfa,net_wire,codec}.spar -> "allowed":"pure", "alloc_budget":0'
    else
        record_fail "$name" "violations:${failed_mods}"
    fi
}

# ============================================================================
# 4. Native macOS Seatbelt (--sandbox) & Fail-Closed FFI on macos-arm64
# ============================================================================
check_macos_seatbelt_sandbox() {
    local name="4. macOS Seatbelt Sandbox"
    if [[ ! -x "$SPAR_BIN" ]]; then
        record_fail "$name" "$SPAR_BIN missing or not executable"
        return
    fi

    local sb_bin="${TMP_DIR}/hello_macos_seatbelt"
    local nosb_bin="${TMP_DIR}/hello_macos_arm64"
    local build_out=""
    if ! build_out="$("$SPAR_BIN" build "$HELLO_SRC" --target=macos-arm64 --sandbox -o "$sb_bin" 2>&1)"; then
        record_fail "$name" "sandboxed macos-arm64 build failed: ${build_out}"
        return
    fi
    chmod +x "$sb_bin"

    local err=""
    if ! err="$(verify_macho_arm64 "$sb_bin")"; then
        record_fail "$name" "sandboxed Mach-O invalid: ${err}"
        return
    fi

    if [[ ! -f "$nosb_bin" ]]; then
        if ! build_out="$("$SPAR_BIN" build "$HELLO_SRC" --target=macos-arm64 -o "$nosb_bin" 2>&1)"; then
            record_fail "$name" "non-sandboxed macos-arm64 build failed: ${build_out}"
            return
        fi
    fi

    if [[ "$PARSER_BIN" == "python3" ]]; then
        err="$(python3 - "$sb_bin" "$nosb_bin" <<'PY' 2>&1
import struct, sys
sb = open(sys.argv[1], "rb").read()
nosb = open(sys.argv[2], "rb").read()
if b"_sandbox_init" in nosb:
    sys.exit("non-sandboxed macos-arm64 hello unexpectedly imports _sandbox_init (bloat)")
if b"_sandbox_init" not in sb or b"_sandbox_free_error" not in sb:
    sys.exit("sandboxed macos-arm64 binary missing _sandbox_init/_sandbox_free_error")
if b"(version 1)(deny default)" not in sb:
    sys.exit("sandboxed macos-arm64 binary missing SBPL '(version 1)(deny default)'")
magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<IIIIIIII", sb, 0)
off = 32
for _ in range(ncmds):
    cmd, csz = struct.unpack_from("<II", sb, off)
    if cmd == 0x19:
        segname = sb[off+8:off+24].split(b"\x00", 1)[0]
        _, _, _, _, maxp, initp, nsects, _ = struct.unpack_from("<QQQQIIII", sb, off + 24)
        if (initp & 6) == 6 or (maxp & 6) == 6:
            sys.exit(f"W^X violation in segment {segname}")
        if segname == b"__TEXT":
            soff = off + 72
            for _s in range(nsects):
                sname = sb[soff:soff+16].split(b"\x00", 1)[0]
                _, ssize, sfoff = struct.unpack_from("<QQI", sb, soff + 32)
                if sname == b"__text":
                    for p in range(sfoff, sfoff + ssize, 4):
                        if struct.unpack_from("<I", sb, p)[0] == 0xD4000001:
                            sys.exit(f"found raw svc #0 in sandboxed Mach-O __text at {p:#x}")
                soff += 80
    off += csz
PY
)" || { record_fail "$name" "$err"; return; }
    elif [[ "$PARSER_BIN" == "perl" ]]; then
        local perl_cmd="perl"
        [[ -x "/usr/bin/perl" ]] && perl_cmd="/usr/bin/perl"
        err="$("$perl_cmd" - "$sb_bin" "$nosb_bin" <<'PL' 2>&1
use strict;
use warnings;
open my $f1, '<:raw', $ARGV[0] or die "open sb: $!\n";
local $/;
my $sb = <$f1>;
close $f1;
open my $f2, '<:raw', $ARGV[1] or die "open nosb: $!\n";
my $nosb = <$f2>;
close $f2;
die "non-sandboxed macos-arm64 hello unexpectedly contains _sandbox_init\n" if index($nosb, "_sandbox_init") >= 0;
die "sandboxed macos-arm64 missing _sandbox_init\n" if index($sb, "_sandbox_init") < 0;
die "sandboxed macos-arm64 missing _sandbox_free_error\n" if index($sb, "_sandbox_free_error") < 0;
die "sandboxed macos-arm64 missing SBPL header\n" if index($sb, "(version 1)(deny default)") < 0;
my ($magic, $cpu, $sub, $ft, $ncmds, $szcmds, $fl, $r) = unpack("V8", substr($sb, 0, 32));
my $off = 32;
for (my $i = 0; $i < $ncmds; $i++) {
    my ($cmd, $csz) = unpack("V2", substr($sb, $off, 8));
    if ($cmd == 0x19) {
        my $segname = substr($sb, $off + 8, 16);
        $segname =~ s/\0.*//s;
        my ($maxp, $initp, $nsects) = unpack("V3", substr($sb, $off + 56, 12));
        die "W^X violation in $segname\n" if (($initp & 6) == 6) || (($maxp & 6) == 6);
        if ($segname eq "__TEXT") {
            my $soff = $off + 72;
            for (my $s = 0; $s < $nsects; $s++) {
                my $sname = substr($sb, $soff, 16);
                $sname =~ s/\0.*//s;
                my ($saddr, $ssize, $sfoff) = unpack("Q<2V", substr($sb, $soff + 32, 20));
                if ($sname eq "__text") {
                    for (my $p = $sfoff; $p + 4 <= $sfoff + $ssize; $p += 4) {
                        my ($w) = unpack("V", substr($sb, $p, 4));
                        die "found raw svc #0 in Mach-O __text\n" if $w == 0xD4000001;
                    }
                }
                $soff += 80;
            }
        }
    }
    $off += $csz;
}
PL
)" || { record_fail "$name" "$err"; return; }
    fi

    # Verify allow ffi / extern fn still fails closed on --target=macos-arm64
    local ffi_src="${TMP_DIR}/ffi_macos.spar"
    local ffi_out="${TMP_DIR}/ffi_should_not_exist"
    printf 'allow stdout\nallow ffi\nextern "libc.so.6" fn getpid() int\nrun { print("{getpid()}") }\n' > "$ffi_src"
    local ffi_rc=0
    "$SPAR_BIN" build "$ffi_src" --target=macos-arm64 -o "$ffi_out" >/dev/null 2>&1 || ffi_rc=$?
    if [[ "$ffi_rc" -eq 0 || -e "$ffi_out" ]]; then
        record_fail "$name" "extern fn on --target=macos-arm64 did not fail closed (rc=${ffi_rc})"
        return
    fi

    local sb_sz
    sb_sz="$(file_size "$sb_bin")"
    local run_note="Seatbelt SBPL + _sandbox_init verified, 0 svc #0, extern fail-closed"
    if [[ "$HOST_OS" == "Darwin" && "$HOST_ARCH" == "arm64" ]]; then
        local got=""
        local run_rc=0
        got="$("$sb_bin" 2>&1)" || run_rc=$?
        if [[ "$run_rc" -ne 0 || "$got" != "hello" ]]; then
            record_fail "$name" "live macOS Seatbelt exec failed (rc=${run_rc}, got='${got}')"
            return
        fi
        run_note="live Darwin Seatbelt exec='hello' (rc=0), 0 svc #0, extern fail-closed"
    fi
    record_pass "$name" "${sb_sz} B W^X Mach-O, libSystem-only (${run_note})"
}

# ============================================================================
# 5. Docs Hygiene Guard
# ============================================================================
check_docs_hygiene() {
    local name="5. Docs Hygiene Guard"
    if ! command -v git >/dev/null 2>&1 || ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        record_fail "$name" "git repository required to enumerate tracked *.md files"
        return
    fi

    local md_count=0
    local hits=""
    local md_file=""
    while IFS= read -r md_file; do
        [[ -z "$md_file" ]] && continue
        [[ -f "$md_file" ]] || continue
        md_count=$((md_count + 1))
        local match=""
        match="$(grep -nE 'file:///home/|neo0|neo1|neo2|neolang|NeoVM' "$md_file" 2>/dev/null | head -n 3 || true)"
        if [[ -n "$match" ]]; then
            hits="${hits}${md_file}: ${match}; "
        fi
    done < <(git ls-files '*.md')

    if [[ -z "$hits" ]]; then
        record_pass "$name" "${md_count} tracked *.md files clean (0 local paths, 0 legacy names)"
    else
        record_fail "$name" "forbidden references found: ${hits}"
    fi
}

# ============================================================================
# Run all checks
# ============================================================================
check_compiler_purity
check_hello_aarch64
check_hello_x86_64
check_hello_macos_arm64
check_hello_windows_x86_64
check_hello_windows_arm64
check_pure_stdlib
check_macos_seatbelt_sandbox
check_docs_hygiene

END_SEC="$(date +%s)"
ELAPSED=$((END_SEC - START_SEC))

echo "================================================================================"
printf "SPAR PRINCIPLES GATE  |  Host: %s %s  |  Elapsed: %ss\n" "$HOST_OS" "$HOST_ARCH" "$ELAPSED"
echo "================================================================================"
i=0
total="${#CHECK_NAMES[@]}"
while [[ "$i" -lt "$total" ]]; do
    printf "  [%-4s] %-28s  %s\n" "${CHECK_STATUS[$i]}" "${CHECK_NAMES[$i]}" "${CHECK_DETAIL[$i]}"
    i=$((i + 1))
done
echo "================================================================================"
printf "SUMMARY: %d passed, %d failed (total %d checks)\n" "$PASS_COUNT" "$FAIL_COUNT" "$total"
echo "================================================================================"

if [[ "$FAIL_COUNT" -ne 0 ]]; then
    exit 1
fi
exit 0
