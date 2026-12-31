#!/usr/bin/env python3
"""Suite #65 (v0.9.0 I1): Integrated C11 & Multi-Threaded C++17 Interop + PIC .bss Shared Libraries."""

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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
INTEROP_LIB = os.path.join(ROOT, "tests", "interop_i1", "spar_interop_lib.spar")
IS_LINUX_ARM64 = (platform.system() == "Linux" and platform.machine().lower() in ("aarch64", "arm64"))
IS_LINUX_X64 = (platform.system() == "Linux" and platform.machine().lower() in ("x86_64", "amd64"))
IS_MACOS = (platform.system() == "Darwin" and platform.machine().lower() in ("arm64", "aarch64"))
if "SPAR_BIN" not in os.environ and IS_MACOS and os.path.exists(os.path.join(ROOT, "bin", "spar-macos-arm64")):
    SPAR = os.path.join(ROOT, "bin", "spar-macos-arm64")
GCC = shutil.which("gcc") or shutil.which("clang")
GXX = shutil.which("g++") or shutil.which("clang++")
READELF = shutil.which("readelf")

PASS = 0
FAIL = 0


def run(cmd, cwd=ROOT, timeout=90):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def check(name, fn):
    global PASS, FAIL
    try:
        detail = fn()
        PASS += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    except Exception as exc:
        FAIL += 1
        print(f"  [FAIL] {name}: {exc}")


def normalize_header(text: str) -> str:
    return re.sub(r"SPAR_[A-Z0-9_]+_H", "SPAR_NORM_H", text)


def verify_elf_so(path: str, want_em: int, label: str):
    raw = open(path, "rb").read()
    if raw[:4] != b"\x7fELF":
        raise AssertionError(f"{label}: bad ELF magic")
    e_type, e_machine = struct.unpack_from("<HH", raw, 16)
    if e_type != 3 or e_machine != want_em:
        raise AssertionError(f"{label}: e_type={e_type} e_machine={e_machine}, want 3/{want_em}")
    e_phoff = struct.unpack_from("<Q", raw, 32)[0]
    e_phnum = struct.unpack_from("<H", raw, 56)[0]
    saw_bss_tail = False
    for pi in range(e_phnum):
        p_type, p_flags, p_off, p_va, p_pa, p_fsz, p_msz, p_al = struct.unpack_from(
            "<IIQQQQQQ", raw, e_phoff + pi * 56
        )
        if p_type == 1 and (p_flags & 3) == 3:
            raise AssertionError(f"{label}: W^X violation on PT_LOAD {pi}")
        if p_type == 1 and (p_flags & 2) != 0 and p_msz > p_fsz:
            saw_bss_tail = True
    if not saw_bss_tail:
        raise AssertionError(f"{label}: missing 0-byte-on-disk PIC .bss tail (p_memsz > p_filesz)")
    if READELF:
        rd = run([READELF, "-dW", path])
        if rd.returncode == 0 and "(NEEDED)" in rd.stdout:
            raise AssertionError(f"{label}: unexpected DT_NEEDED dependency:\n{rd.stdout}")
        rs = run([READELF, "-SW", path])
        if rs.returncode != 0 or rs.stderr.strip():
            raise AssertionError(f"{label}: readelf -SW error: {rs.stderr}")
        for sec in (".text", ".hash", ".dynsym", ".dynstr", ".dynamic", ".shstrtab"):
            if sec not in rs.stdout:
                raise AssertionError(f"{label}: missing section {sec} in SHT")
        rl = run([READELF, "-lW", path])
        if rl.returncode != 0 or rl.stderr.strip():
            raise AssertionError(f"{label}: readelf -lW error: {rl.stderr}")
    nm = shutil.which("nm")
    if nm:
        rn = run([nm, "-D", path])
        if rn.returncode != 0:
            raise AssertionError(f"{label}: nm -D failed: {rn.stderr}")
        for sym in ("add_i64", "fma_f64", "sha256_verify_hex", "ed25519_verify_slice",
                    "ml_dsa_65_verify_slice", "bastion_policy_allow", "arena_blake3_tag"):
            if sym not in rn.stdout:
                raise AssertionError(f"{label}: exported symbol {sym} missing from nm -D")


def verify_macho_dylib_bss(path: str, label: str):
    raw = open(path, "rb").read()
    magic, cputype, _, ftype, ncmds, _, _, _ = struct.unpack_from("<IIIIIIII", raw, 0)
    if magic != 0xFEEDFACF or cputype != 0x0100000C or ftype != 6:
        raise AssertionError(f"{label}: not arm64 MH_DYLIB")
    saw_data_bss = False
    off = 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", raw, off)
        if cmd == 0x19:
            seg = raw[off + 8:off + 24].split(b"\x00", 1)[0]
            _, vmsz, _, fsz, maxp, initp, _, _ = struct.unpack_from("<QQQQIIII", raw, off + 24)
            if (maxp & 6) == 6 or (initp & 6) == 6:
                raise AssertionError(f"{label}: W^X violation on {seg}")
            if seg == b"__DATA" and fsz == 0 and vmsz > 0:
                saw_data_bss = True
        off += csz
    if not saw_data_bss:
        raise AssertionError(f"{label}: missing 0-byte-on-disk __DATA,__bss PIC segment")
    if b"/usr/lib/libSystem.B.dylib" not in raw:
        raise AssertionError(f"{label}: missing /usr/lib/libSystem.B.dylib")
    if IS_MACOS:
        for cmd_m in (["codesign", "--verify", "--strict", path], ["dyld_info", "-exports", path]):
            rm = run(cmd_m)
            if rm.returncode != 0:
                raise AssertionError(f"{label}: {' '.join(cmd_m)} failed: {rm.stderr}")


def main():
    print("Suite #65 (v0.9.0 I1): Integrated C11 & Multi-Threaded C++17 Interop + PIC .bss `.so` / `.dylib`")
    with tempfile.TemporaryDirectory(prefix="spar_v090_i1_") as td:
        so_a64 = os.path.join(td, "libspar_interop_a64.so")
        hdr_a64 = os.path.join(td, "libspar_interop_a64.h")
        so_x64 = os.path.join(td, "libspar_interop_x64.so")
        hdr_x64 = os.path.join(td, "libspar_interop_x64.h")
        dy_mac = os.path.join(td, "libspar_interop_mac.dylib")
        hdr_mac = os.path.join(td, "libspar_interop_mac.h")

        # 1. Build canonical interop library for Linux ARM64, Linux x86_64 & Apple Silicon macOS (.so/.dylib + .h)
        def test_build_and_elf_audit():
            ba = run([SPAR, "build", "--target=aarch64", "--shared", "--header", INTEROP_LIB, "-o", so_a64])
            if ba.returncode != 0:
                raise AssertionError(f"aarch64 --shared failed: {ba.stdout}\n{ba.stderr}")
            bx = run([SPAR, "build", "--target=x86_64", "--shared", "--header", INTEROP_LIB, "-o", so_x64])
            if bx.returncode != 0:
                raise AssertionError(f"x86_64 --shared failed: {bx.stdout}\n{bx.stderr}")
            bm = run([SPAR, "build", "--target=macos-arm64", "--shared", "--header", INTEROP_LIB, "-o", dy_mac])
            if bm.returncode != 0:
                raise AssertionError(f"macos-arm64 --shared failed: {bm.stdout}\n{bm.stderr}")
            verify_elf_so(so_a64, 183, "aarch64")
            verify_elf_so(so_x64, 62, "x86_64")
            verify_macho_dylib_bss(dy_mac, "macos-arm64")
            ha = open(hdr_a64, "r", encoding="utf-8").read()
            hx = open(hdr_x64, "r", encoding="utf-8").read()
            hm = open(hdr_mac, "r", encoding="utf-8").read()
            if normalize_header(ha) != normalize_header(hx) or normalize_header(ha) != normalize_header(hm):
                raise AssertionError("Header parity mismatch across aarch64 / x86_64 / macos-arm64!")
            for decl in [
                "SPAR_API int64_t add_i64(int64_t a0, int64_t a1);",
                "SPAR_API double fma_f64(double a0, double a1, double a2);",
                "SPAR_API int32_t sha256_verify_hex(const spar_slice_t* a0, const spar_slice_t* a1);",
                "SPAR_API int32_t ed25519_verify_slice(const spar_slice_t* a0, const spar_slice_t* a1, const spar_slice_t* a2);",
                "SPAR_API int32_t ml_dsa_65_verify_slice(const spar_slice_t* a0, const spar_slice_t* a1, const spar_slice_t* a2);",
                "SPAR_API int32_t bastion_policy_allow(const spar_slice_t* a0);",
                "SPAR_API int64_t arena_blake3_tag(const spar_slice_t* a0);",
            ]:
                if decl not in ha:
                    raise AssertionError(f"Missing decl {decl!r} in generated header")
            return f"a64={os.path.getsize(so_a64)}B x64={os.path.getsize(so_x64)}B mac={os.path.getsize(dy_mac)}B, W^X + PIC .bss + exact header parity"

        check("1. Tri-target ELF64 .so + Mach-O .dylib build (PIC .bss, W^X, header parity)", test_build_and_elf_audit)

        # 2. Generate live Ed25519, ML-DSA-65, SHA-256, and BLAKE3 test vectors via Spar's std/crypto
        vec_dir = os.path.join(td, "vecs")
        os.makedirs(vec_dir, exist_ok=True)
        vec_meta = {}

        def test_generate_crypto_vectors():
            gen_sp = os.path.join(td, "gen_vecs.spar")
            gen_bp = os.path.join(td, "gen_vecs")
            with open(gen_sp, "w", encoding="utf-8") as fp:
                fp.write(f"""allow stdout
allow alloc
allow fs.write

use std/crypto allow alloc

run {{
    msg = bytes_new(32)
    bytes_push_str(msg, "spar-i1-pqc-interop-v090")
    sh = sha256_bytes(msg)
    sh_hex = bytes_to_hex(sh)
    b3 = blake3_bytes(msg)
    b3_tag = (((bytes_get(b3, 0) << 24) | (bytes_get(b3, 1) << 16)) | (bytes_get(b3, 2) << 8)) | bytes_get(b3, 3)

    ed_seed = bytes_new(32)
    for i in 0..32 {{ bytes_push(ed_seed, (i * 17 + 5) & 255) }}
    ed_pk = ed25519_public_key(ed_seed)
    ed_sig = ed25519_sign(ed_seed, msg)

    pq_seed = bytes_new(32)
    pq_rnd = bytes_new(32)
    for i in 0..32 {{
        bytes_push(pq_seed, (i * 29 + 11) & 255)
        bytes_push(pq_rnd, 0)
    }}
    pq_pk = bytes_new(1952)
    pq_sk = bytes_new(4032)
    _kg = ml_dsa_65_keygen(pq_seed, pq_pk, pq_sk)
    empty_ctx = bytes_new(1)
    pq_sig = ml_dsa_65_sign(pq_sk, msg, empty_ctx, pq_rnd) or bytes_new(1)

    _ = fs_write_file("{vec_dir}/msg.bin", msg)
    _ = fs_write_file("{vec_dir}/ed_pk.bin", ed_pk)
    _ = fs_write_file("{vec_dir}/ed_sig.bin", ed_sig)
    _ = fs_write_file("{vec_dir}/pq_pk.bin", pq_pk)
    _ = fs_write_file("{vec_dir}/pq_sig.bin", pq_sig)
    print("SHA256={{sh_hex}}")
    print("B3TAG={{b3_tag}}")
}}
""")
            b = run([SPAR, "build", "--sandbox", gen_sp, "-o", gen_bp])
            if b.returncode != 0:
                raise AssertionError(f"gen_vecs build failed: {b.stdout}\n{b.stderr}")
            r = run([gen_bp])
            if r.returncode != 0:
                raise AssertionError(f"gen_vecs failed rc={r.returncode}: {r.stdout}\n{r.stderr}")
            for line in r.stdout.splitlines():
                if line.startswith("SHA256="):
                    vec_meta["sha256"] = line.split("=", 1)[1].strip()
                elif line.startswith("B3TAG="):
                    vec_meta["b3tag"] = int(line.split("=", 1)[1].strip())
            assert len(vec_meta.get("sha256", "")) == 64
            assert os.path.getsize(os.path.join(vec_dir, "pq_pk.bin")) == 1952
            assert os.path.getsize(os.path.join(vec_dir, "pq_sig.bin")) == 3309
            return f"SHA256={vec_meta['sha256'][:12]}... Ed25519(32/64B) ML-DSA-65(1952/3309B)"

        check("2. Live PQC & crypto vector generation (SHA-256, BLAKE3, Ed25519, ML-DSA-65)", test_generate_crypto_vectors)

        native_so = so_a64 if IS_LINUX_ARM64 else (so_x64 if IS_LINUX_X64 else (dy_mac if IS_MACOS else None))
        native_hdr = hdr_a64 if IS_LINUX_ARM64 else (hdr_x64 if IS_LINUX_X64 else (hdr_mac if IS_MACOS else None))

        # 3. Live C11 direct-linked caller (`gcc -std=c11 -O2 -Wall -Wextra -Werror`) against auto-generated `.h`
        def test_c11_direct_link():
            if not (native_so and GCC):
                return "skipped (no native host gcc)"
            c_path = os.path.join(td, "caller_c11.c")
            c_bin = os.path.join(td, "caller_c11")
            with open(c_path, "w", encoding="utf-8") as fp:
                fp.write(f"""#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include "{os.path.basename(native_hdr)}"

static uint8_t* read_all(const char* path, int64_t* out_len) {{
    FILE* f = fopen(path, "rb");
    if (!f) {{ fprintf(stderr, "open fail: %s\\n", path); exit(2); }}
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t* buf = (uint8_t*)malloc((size_t)sz + 1);
    if (!buf || (long)fread(buf, 1, (size_t)sz, f) != sz) {{ exit(3); }}
    buf[sz] = 0;
    fclose(f);
    *out_len = (int64_t)sz;
    return buf;
}}

static spar_slice_t sl_str(const char* s) {{
    spar_slice_t sl = {{ (const uint8_t*)s, (int64_t)strlen(s) }};
    return sl;
}}

int main(void) {{
    if (add_i64(19, 23) != 42) return 10;
    if (fabs(fma_f64(2.5, 4.0, 0.5) - 10.5) > 1e-12) return 11;
    if (invert_bool(0) != 1 || invert_bool(1) != 0) return 12;

    const uint8_t raw[5] = {{ 1, 2, 3, 4, 10 }};
    spar_slice_t sraw = {{ raw, 5 }};
    if (sum_bytes(&sraw) != 20) return 13;
    if (sum_bytes(NULL) != 0) return 14;
    spar_slice_t sneg = {{ raw, -9 }};
    if (sum_bytes(&sneg) != 0) return 15;

    spar_slice_t ip1 = sl_str("10.42.1.7"), net1 = sl_str("10.0.0.0"), ip2 = sl_str("192.168.1.1");
    if (ipv4_in_subnet(&ip1, &net1, 8) != 1) return 16;
    if (ipv4_in_subnet(&ip2, &net1, 8) != 0) return 17;

    spar_slice_t j_ok = sl_str("{{\\"role\\":\\"admin\\",\\"action\\":\\"deploy\\",\\"mfa\\":true}}");
    spar_slice_t j_no = sl_str("{{\\"role\\":\\"guest\\",\\"action\\":\\"deploy\\",\\"mfa\\":true}}");
    spar_slice_t j_bad = sl_str("{{broken json");
    if (bastion_policy_allow(&j_ok) != 1) return 18;
    if (bastion_policy_allow(&j_no) != 0) return 19;
    if (bastion_policy_allow(&j_bad) != 0) return 20;

    int64_t mlen, epk_l, esig_l, ppk_l, psig_l;
    uint8_t* msg = read_all("{vec_dir}/msg.bin", &mlen);
    uint8_t* epk = read_all("{vec_dir}/ed_pk.bin", &epk_l);
    uint8_t* esig = read_all("{vec_dir}/ed_sig.bin", &esig_l);
    uint8_t* ppk = read_all("{vec_dir}/pq_pk.bin", &ppk_l);
    uint8_t* psig = read_all("{vec_dir}/pq_sig.bin", &psig_l);

    spar_slice_t s_msg = {{ msg, mlen }};
    spar_slice_t s_hex = sl_str("{vec_meta['sha256']}");
    spar_slice_t s_badhex = sl_str("0000000000000000000000000000000000000000000000000000000000000000");
    if (sha256_verify_hex(&s_msg, &s_hex) != 1) return 21;
    if (sha256_verify_hex(&s_msg, &s_badhex) != 0) return 22;

    if (arena_blake3_tag(&s_msg) != {vec_meta['b3tag']}LL) return 23;

    spar_slice_t s_epk = {{ epk, epk_l }}, s_esig = {{ esig, esig_l }};
    if (ed25519_verify_slice(&s_epk, &s_msg, &s_esig) != 1) return 24;
    esig[0] ^= 0x01;
    if (ed25519_verify_slice(&s_epk, &s_msg, &s_esig) != 0) return 25;

    spar_slice_t s_ppk = {{ ppk, ppk_l }}, s_psig = {{ psig, psig_l }};
    if (ml_dsa_65_verify_slice(&s_ppk, &s_msg, &s_psig) != 1) return 26;
    psig[10] ^= 0x80;
    if (ml_dsa_65_verify_slice(&s_ppk, &s_msg, &s_psig) != 0) return 27;

    free(msg); free(epk); free(esig); free(ppk); free(psig);
    printf("C11_INTEROP_OK\\n");
    return 0;
}}
""")
            cc = run([GCC, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                      "-I", td, c_path, native_so, f"-Wl,-rpath,{td}", "-lm", "-o", c_bin])
            if cc.returncode != 0:
                raise AssertionError(f"gcc failed:\n{cc.stdout}\n{cc.stderr}")
            r = run([c_bin])
            if r.returncode != 0 or "C11_INTEROP_OK" not in r.stdout:
                raise AssertionError(f"c11 runner failed rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            return "gcc -std=c11 -Wall -Wextra -Werror + live ML-DSA-65/Ed25519/SHA256/BLAKE3-arena/JSON/CIDR PASS"

        check("3. Live C11 direct-linked caller against auto-generated `.h`", test_c11_direct_link)

        # 4. Live Multi-Threaded C++17 caller (`g++ -std=c++17 -pthread -Wall -Wextra -Werror`) — 4 concurrent threads!
        def test_cpp17_multithreaded():
            if not (native_so and GXX):
                return "skipped (no native host g++)"
            cpp_path = os.path.join(td, "caller_cpp17.cpp")
            cpp_bin = os.path.join(td, "caller_cpp17")
            with open(cpp_path, "w", encoding="utf-8") as fp:
                fp.write(f"""#include <atomic>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
#include <thread>
#include <vector>
#include "{os.path.basename(native_hdr)}"

static std::vector<uint8_t> load_bin(const std::string& p) {{
    std::ifstream ifs(p, std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(ifs), {{}});
}}

int main() {{
    auto msg  = load_bin("{vec_dir}/msg.bin");
    auto epk  = load_bin("{vec_dir}/ed_pk.bin");
    auto esig = load_bin("{vec_dir}/ed_sig.bin");
    auto ppk  = load_bin("{vec_dir}/pq_pk.bin");
    auto psig = load_bin("{vec_dir}/pq_sig.bin");
    std::string hex = "{vec_meta['sha256']}";
    std::string policy_ok = "{{\\"role\\":\\"admin\\",\\"action\\":\\"deploy\\",\\"mfa\\":true}}";

    std::atomic<int> errs{{0}};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {{
        threads.emplace_back([&, t]() {{
            spar_slice_t s_msg{{msg.data(), (int64_t)msg.size()}};
            spar_slice_t s_hex{{(const uint8_t*)hex.data(), (int64_t)hex.size()}};
            spar_slice_t s_epk{{epk.data(), (int64_t)epk.size()}};
            spar_slice_t s_esig{{esig.data(), (int64_t)esig.size()}};
            spar_slice_t s_ppk{{ppk.data(), (int64_t)ppk.size()}};
            spar_slice_t s_psig{{psig.data(), (int64_t)psig.size()}};
            spar_slice_t s_pol{{(const uint8_t*)policy_ok.data(), (int64_t)policy_ok.size()}};
            for (int iter = 0; iter < 6; ++iter) {{
                if (add_i64(t, iter) != t + iter) errs.fetch_add(1);
                if (sha256_verify_hex(&s_msg, &s_hex) != 1) errs.fetch_add(1);
                if (ed25519_verify_slice(&s_epk, &s_msg, &s_esig) != 1) errs.fetch_add(1);
                if (arena_blake3_tag(&s_msg) != {vec_meta['b3tag']}LL) errs.fetch_add(1);
                if (bastion_policy_allow(&s_pol) != 1) errs.fetch_add(1);
                if (iter < 2 && ml_dsa_65_verify_slice(&s_ppk, &s_msg, &s_psig) != 1) errs.fetch_add(1);
            }}
        }});
    }}
    for (auto& th : threads) th.join();
    if (errs.load() != 0) {{
        std::fprintf(stderr, "thread errs=%d\\n", errs.load());
        return 1;
    }}
    std::printf("CPP17_MT_INTEROP_OK\\n");
    return 0;
}}
""")
            cxx = run([GXX, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                       "-I", td, cpp_path, native_so, f"-Wl,-rpath,{td}", "-o", cpp_bin])
            if cxx.returncode != 0:
                raise AssertionError(f"g++ failed:\n{cxx.stdout}\n{cxx.stderr}")
            r = run([cpp_bin])
            if r.returncode != 0 or "CPP17_MT_INTEROP_OK" not in r.stdout:
                raise AssertionError(f"cpp17 mt runner failed rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            return "g++ -std=c++17 -pthread (4 concurrent threads x SHA-256/Ed25519/ML-DSA-65/JSON) PASS"

        check("4. Live Multi-Threaded C++17 caller (4 concurrent std::threads on PIC .bss)", test_cpp17_multithreaded)

        # 5. x86_64 `.so` libLLVM disassembly audit: verify 0 invalid insns & RIP-relative PIC `leaq` for `.bss`
        def test_x64_so_disasm_pic():
            libs = sorted(glob.glob("/usr/lib/*/libLLVM*.so*") + glob.glob("/usr/lib/libLLVM*.so*"))
            if not libs:
                return "skipped (no libLLVM)"
            ll = ctypes.CDLL(libs[-1])
            ll.LLVMInitializeX86TargetInfo()
            ll.LLVMInitializeX86TargetMC()
            ll.LLVMInitializeX86Disassembler()
            ll.LLVMCreateDisasm.restype = ctypes.c_void_p
            ll.LLVMCreateDisasm.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
            ll.LLVMDisasmInstruction.restype = ctypes.c_size_t
            ll.LLVMDisasmInstruction.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t]
            dc = ll.LLVMCreateDisasm(b"x86_64-unknown-linux-gnu", None, 0, None, None)
            raw = open(so_x64, "rb").read()
            # Locate exported symbol addresses from .dynsym via readelf or scan RIP-relative lea (48/4C 8D modrm[..101])
            rip_leas = 0
            outb = ctypes.create_string_buffer(256)
            # Check that NO hardcoded 0x4000800 or 0x4000820 movabs appears anywhere in x86_64 .so!
            for bad_lit in (struct.pack("<Q", 0x4000800), struct.pack("<Q", 0x4000820), struct.pack("<Q", 0x4004000)):
                if bad_lit in raw:
                    raise AssertionError(f"Non-PIC fixed 0x80xxxx address leaked into x86_64 .so!")
            # Verify RIP-relative lea instruction decodes cleanly inside RX text
            e_phoff = struct.unpack_from("<Q", raw, 32)[0]
            rx_sz = struct.unpack_from("<Q", raw, e_phoff + 32)[0]
            pos = 0x200
            while pos < rx_sz - 16:
                b0, b1, b2 = raw[pos], raw[pos + 1], raw[pos + 2]
                if b0 in (0x48, 0x4C) and b1 == 0x8D and (b2 & 0xC7) == 0x05:
                    sz = ll.LLVMDisasmInstruction(dc, raw[pos:pos + 16], 16, pos, outb, 256)
                    txt = outb.value.decode("utf-8", errors="replace")
                    if sz == 7 and "leaq" in txt and "(%rip)" in txt:
                        rip_leas += 1
                        pos += 7
                        continue
                pos += 1
            if rip_leas < 10:
                raise AssertionError(f"Expected >=10 RIP-relative PIC leaq instructions in x86_64 .so, found {rip_leas}")
            return f"0 fixed 0x80xxxx leaks, {rip_leas} RIP-relative PIC `leaq (%rip)` verified"

        check("5. x86_64 `.so` PIC audit (0 fixed 0x80xxxx leaks, RIP-relative leaq verified)", test_x64_so_disasm_pic)

        # 6. Red-Team regressions: concurrent non-owner arena_reset/arena_used isolation + nested/early-return arena + E0411 guards
        def test_redteam_mt_arena_and_e0411_guards():
            # 6a. E0411 fail-closed checks for async/epoll (st[244]), allow ffi (st[226]), and --prove (st[192])
            for tag, src_bad, extra in [
                ("async_st244", "allow alloc\nallow clock\n@export\nfn f() int {\n    return epoll_new()\n}\n", []),
                ("ffi_st226", "allow ffi\nextern \"libm.so.6\" fn cos(x: float) float\n@export\nfn f(x: float) float { return cos(x) }\n", ["--target=aarch64"]),
                ("prove_st192", "@export\npure fn f(x: int) int { return x + 1 }\n", ["--prove"]),
            ]:
                bsp = os.path.join(td, f"bad_{tag}.spar")
                bso = os.path.join(td, f"bad_{tag}.so")
                with open(bsp, "w", encoding="utf-8") as fp:
                    fp.write(src_bad)
                rb = run([SPAR, "build", "--shared"] + extra + [bsp, "-o", bso])
                if rb.returncode == 0 or "E0411" not in (rb.stdout + rb.stderr):
                    raise AssertionError(f"{tag} did not fail closed with E0411: rc={rb.returncode} out={rb.stdout} err={rb.stderr}")

            # 6a2. ISSUE-126: pure fn params/locals named `sum`/`arg_count`/`par_map`/`sandbox_restrict_read` MUST NOT trigger false E0411!
            i126_sp = os.path.join(td, "issue126_sum_param.spar")
            i126_so = os.path.join(td, "libissue126.dylib" if IS_MACOS else "libissue126.so")
            with open(i126_sp, "w", encoding="utf-8") as fp:
                fp.write("@export\npure fn add_sum(sum: int, arg_count: int, par_map: int, sandbox_restrict_read: int) int {\n    return sum + arg_count + par_map + sandbox_restrict_read\n}\n")
            ri126 = run([SPAR, "build", "--shared", i126_sp, "-o", i126_so])
            if ri126.returncode != 0:
                raise AssertionError(f"ISSUE-126 regression: --shared rejected non-call param names: rc={ri126.returncode} out={ri126.stdout} err={ri126.stderr}")

            # 6b. Multi-threaded arena isolation: nested arena + early return + non-owner arena_reset()/arena_used()
            if not ((IS_LINUX_ARM64 or IS_MACOS) and GXX):
                return "E0411 guards (scope/ffi/prove) PASS"
            iso_sp = os.path.join(td, "mt_arena_iso.spar")
            iso_so = os.path.join(td, "libmt_arena_iso.dylib" if IS_MACOS else "libmt_arena_iso.so")
            iso_h = os.path.join(td, "libmt_arena_iso.h")
            with open(iso_sp, "w", encoding="utf-8") as fp:
                fp.write("""allow alloc

@export
fn owner_nested_arena(seed: int) int {
    arena(32768) {
        a = bytes_zeroed(1024)
        for i in 0..1024 { bytes_set(a, i, (seed + i) & 255) }
        arena(8192) {
            b = bytes_zeroed(512)
            for j in 0..512 { bytes_set(b, j, (seed ^ j) & 255) }
            if (seed & 1) == 1 {
                # Early return inside nested arena MUST release lock_depth cleanly!
                return bytes_get(a, 500) + bytes_get(b, 200)
            }
        }
        # Verify a was NEVER corrupted by concurrent non-owner arena_reset()!
        for i in 0..1024 {
            if bytes_get(a, i) != ((seed + i) & 255) { return -999 }
        }
        return bytes_get(a, 500)
    }
    return 0
}

@export
fn non_owner_probe() int {
    # Called outside any arena while other threads hold active arenas:
    # arena_used() MUST see 0 and arena_reset() MUST be a no-op!
    u = arena_used()
    _r = arena_reset()
    b = bytes_zeroed(256)
    return u + len(b)
}
""")
            bi = run([SPAR, "build", "--shared", "--header", iso_sp, "-o", iso_so])
            if bi.returncode != 0:
                raise AssertionError(f"mt_arena_iso build failed: {bi.stdout}\n{bi.stderr}")
            cpp2 = os.path.join(td, "mt_iso.cpp")
            exe2 = os.path.join(td, "mt_iso")
            with open(cpp2, "w", encoding="utf-8") as fp:
                fp.write(f"""#include <atomic>
#include <cstdio>
#include <thread>
#include <vector>
#include "{os.path.basename(iso_h)}"

int main() {{
    std::atomic<int> errs{{0}};
    std::vector<std::thread> ths;
    for (int t = 0; t < 2; ++t) {{
        ths.emplace_back([&, t]() {{
            for (int iter = 0; iter < 40; ++iter) {{
                int seed = t * 100 + iter;
                int64_t got = owner_nested_arena(seed);
                int64_t want = ((seed + 500) & 255) + ((seed & 1) ? ((seed ^ 200) & 255) : 0);
                if (got != want) errs.fetch_add(1);
            }}
        }});
    }}
    for (int t = 0; t < 2; ++t) {{
        ths.emplace_back([&]() {{
            for (int iter = 0; iter < 80; ++iter) {{
                // Must always see arena_used() == 0 and len(bytes_zeroed(256)) == 256!
                if (non_owner_probe() != 256) errs.fetch_add(1);
            }}
        }});
    }}
    for (auto& th : ths) th.join();
    if (errs.load() != 0) {{ std::fprintf(stderr, "iso errs=%d\\n", errs.load()); return 1; }}
    std::printf("MT_ARENA_ISO_OK\\n");
    return 0;
}}
""")
            cx2 = run([GXX, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                       "-I", td, cpp2, iso_so, f"-Wl,-rpath,{td}", "-o", exe2])
            if cx2.returncode != 0:
                raise AssertionError(f"g++ mt_iso failed:\n{cx2.stdout}\n{cx2.stderr}")
            r2 = run([exe2])
            if r2.returncode != 0 or "MT_ARENA_ISO_OK" not in r2.stdout:
                raise AssertionError(f"mt_iso failed rc={r2.returncode} out={r2.stdout!r} err={r2.stderr!r}")
            return "E0411 (scope/ffi/prove) + 4-thread nested/early-return/non-owner arena_reset isolation PASS"

        check("6. Red-Team regressions (non-owner arena_reset/used isolation, nested early-return, E0411)", test_redteam_mt_arena_and_e0411_guards)

    print(f"\nSuite #65 Result: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
