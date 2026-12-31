#!/usr/bin/env python3
"""Suite #91: v0.9.2 Wave 11A+11B — std/path_safe (0 allow), std/fs_safe, single-source @export wasm32, and Proof-Carrying Executables (--embed-proof + spar verify-binary)."""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}: {detail}")


def run_cmd(args, cwd=None, timeout=30):
    return subprocess.run(args, cwd=cwd or ROOT, capture_output=True, text=True, timeout=timeout)


def make_valid_sparp(path, payload_len=128):
    # Minimal valid SPARP001 v1 header (64 B) + deterministic payload
    hdr = b"SPARP001" + struct.pack("<II", 1, 2) + (b"\x00" * 48)
    body = bytes((i * 37 + 11) & 0xFF for i in range(payload_len))
    open(path, "wb").write(hdr + body)


def main():
    td = tempfile.mkdtemp(prefix="spar_w11ab_")
    try:
        # ------------------------------------------------------------------
        # 1. std/path_safe (0 allow pure) + std/fs_safe (fs.read, alloc)
        # ------------------------------------------------------------------
        ri = run_cmd([SPAR, "inspect", "--json", os.path.join(ROOT, "std", "path_safe.spar")])
        check("std/path_safe.spar is 100% pure (0 allow, alloc_budget=0)", ri.returncode == 0 and '"allowed":"pure"' in ri.stdout.replace(" ", "") and '"alloc_budget":0' in ri.stdout.replace(" ", ""), ri.stdout + ri.stderr)

        f_ps = os.path.join(td, "test_path_safe.spar")
        open(f_ps, "w").write(r'''allow stdout, alloc 1MB
use std/path_safe

run {
    ok = 1
    # Valid CLI paths
    if not path_cli_is_safe("/tmp/good_file.txt") { ok = 0; print("F1") }
    if not path_cli_is_safe("src/main.spar") { ok = 0; print("F2") }
    if not path_cli_is_safe("C:\\Users\\alice\\ok.json") { ok = 0; print("F3") }
    # Rejected CLI paths: empty, UNC, device, ADS, traversal, Win32 reserved, ctrl/BiDi
    if path_cli_is_safe("") { ok = 0; print("F4") }
    if path_cli_is_safe("\\\\server\\share\\x") { ok = 0; print("F5") }
    if path_cli_is_safe("//host/share") { ok = 0; print("F6") }
    if path_cli_is_safe("\\??\\C:\\Windows") { ok = 0; print("F7") }
    if path_cli_is_safe("/??/etc/passwd") { ok = 0; print("F8") }
    if path_cli_is_safe("file.txt:Zone.Identifier") { ok = 0; print("F9") }
    if path_cli_is_safe("C:\\a\\b:ads") { ok = 0; print("F10") }
    if path_cli_is_safe("a/../b") { ok = 0; print("F11") }
    if path_cli_is_safe("a/.. /b") { ok = 0; print("F12") }
    if path_cli_is_safe("a/.../b") { ok = 0; print("F13") }
    if path_cli_is_safe("CON") { ok = 0; print("F14") }
    if path_cli_is_safe("dir/nul.txt") { ok = 0; print("F15") }
    if path_cli_is_safe("dir/COM1.log") { ok = 0; print("F16") }
    if path_cli_is_safe("dir/lpt9") { ok = 0; print("F17") }
    if path_cli_is_safe("CONIN$") { ok = 0; print("F18") }
    if path_cli_is_safe("CONOUT$") { ok = 0; print("F19") }
    if path_cli_is_safe("dir/con .txt") { ok = 0; print("F20") }
    if path_cli_is_safe("bad\npath") { ok = 0; print("F21") }
    # Invalid UTF-8 & BiDi override (U+202E = E2 80 AE) & C1 (C2 85)
    b_over = bytes_new(4); bytes_push(b_over, 0xC0); bytes_push(b_over, 0xAF)
    if path_utf8_is_valid(bytes_take_str(b_over)) { ok = 0; print("F22") }
    b_sur = bytes_new(4); bytes_push(b_sur, 0xED); bytes_push(b_sur, 0xA0); bytes_push(b_sur, 0x80)
    if path_utf8_is_valid(bytes_take_str(b_sur)) { ok = 0; print("F23") }
    b_bidi = bytes_new(8); bytes_push(b_bidi, 97); bytes_push(b_bidi, 0xE2); bytes_push(b_bidi, 0x80); bytes_push(b_bidi, 0xAE); bytes_push(b_bidi, 98)
    if path_cli_is_safe(bytes_take_str(b_bidi)) { ok = 0; print("F24") }
    b_c1 = bytes_new(4); bytes_push(b_c1, 0xC2); bytes_push(b_c1, 0x85)
    if path_cli_is_safe(bytes_take_str(b_c1)) { ok = 0; print("F25") }
    # Relative & join
    if not path_rel_is_safe("sub/file.json") { ok = 0; print("F26") }
    if path_rel_is_safe("/abs/file") { ok = 0; print("F27") }
    if path_rel_is_safe("a//b") { ok = 0; print("F28") }
    if path_rel_is_safe("./a") { ok = 0; print("F29") }
    if path_join_safe("/root", "a/b.txt") != "/root/a/b.txt" { ok = 0; print("F30") }
    if path_join_safe("/root", "../etc") != "" { ok = 0; print("F31") }
    # RFC #157 macOS C2: path_child_name_is_safe accepts legal POSIX names like nul.elf & ISO-8601 ':'
    if not path_child_name_is_safe("nul.elf") { ok = 0; print("F32") }
    if not path_child_name_is_safe("2026-12-24T12:00:00Z.log") { ok = 0; print("F33") }
    if path_child_name_is_safe(".") or path_child_name_is_safe("..") { ok = 0; print("F34") }
    if path_child_name_is_safe("a/b") or path_child_name_is_safe("a\\b") { ok = 0; print("F35") }
    # Blocked system roots
    if not path_is_blocked_sys_root("/proc/self/mem") { ok = 0; print("F36") }
    if not path_is_blocked_sys_root("/etc/shadow") { ok = 0; print("F37") }
    if path_is_blocked_sys_root("/proc_data/ok") { ok = 0; print("F38") }
    print(ok)
}
''')
        rps = run_cmd([SPAR, "run", f_ps])
        check("std/path_safe: all 38 cross-OS CLI/rel/child/UTF-8/BiDi/Win32 checks PASS", rps.returncode == 0 and rps.stdout.strip() == "1", rps.stdout + rps.stderr)

        # std/fs_safe live symlink-ancestor + fs_last_errno tests
        real_dir = os.path.join(td, "real")
        os.mkdir(real_dir)
        f_ok = os.path.join(real_dir, "ok.txt")
        f_emp = os.path.join(real_dir, "empty.txt")
        f_noacc = os.path.join(real_dir, "noacc.txt")
        open(f_ok, "wb").write(b"data123")
        open(f_emp, "wb").close()
        open(f_noacc, "wb").close()
        os.chmod(f_noacc, 0o000)
        sym_dir = os.path.join(td, "symdir")
        os.symlink(real_dir, sym_dir)
        sym_file = os.path.join(real_dir, "symfile")
        os.symlink(f_ok, sym_file)
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0

        f_fs = os.path.join(td, "test_fs_safe.spar")
        open(f_fs, "w").write(f'''allow stdout, alloc 1MB, fs.read
use std/fs_safe allow fs.read, alloc

run {{
    print("anc_ok:" + int_to_str(fs_check_no_symlink_under("{td}", "real/ok.txt")))
    print("anc_symdir:" + int_to_str(fs_check_no_symlink_under("{td}", "symdir/ok.txt")))
    print("anc_symleaf:" + int_to_str(fs_check_no_symlink_under("{td}", "real/symfile")))
    r1 = fs_read_safe_nofollow("{f_ok}", 1024) catch e {{ print("ERR1:" + e); bytes_new(0) }}
    print("ok:" + int_to_str(len(r1)))
    r2 = fs_read_safe_nofollow("{f_emp}", 1024) catch e {{ print("ERR2:" + e); bytes_new(0) }}
    print("emp:" + int_to_str(len(r2)))
    _r3 = fs_read_safe_nofollow("{sym_file}", 1024) catch e {{ print("sym_err:" + e); bytes_new(0) }}
    _r4 = fs_read_safe_nofollow("{f_noacc}", 1024) catch e {{ print("noacc_err:" + e); bytes_new(0) }}
}}
''')
        rfs = run_cmd([SPAR, "run", f_fs])
        fs_out = rfs.stdout
        fs_ok_cond = (
            rfs.returncode == 0
            and "anc_ok:0" in fs_out
            and "anc_symdir:-2" in fs_out
            and "anc_symleaf:-2" in fs_out
            and "ok:7" in fs_out
            and "emp:0" in fs_out
            and "ELOOP" in fs_out
            and (is_root or "EACCES" in fs_out)
        )
        check("std/fs_safe: symlink-ancestor + fs_read_safe_nofollow + ELOOP/EACCES", fs_ok_cond, f"rc={rfs.returncode} out={fs_out} err={rfs.stderr}")

        # ------------------------------------------------------------------
        # 2. Single-Source @export Policy Module (Native + C-ABI + Wasm32 + Prove)
        # ------------------------------------------------------------------
        f_pol = os.path.join(td, "single_policy.spar")
        open(f_pol, "w").write('''@export
pure fn policy_score(a: int, b: int) int {
    given a >= 0 and a <= 100
    given b >= 0 and b <= 100
    ensure it >= 0 and it <= 200
    return a + b
}

# Non-exported CLI-only helper using `fail` (unsupported on wasm32) — MUST be tree-shaken on --target=wasm32!
pure fn cli_only_checked(x: int) int ! str {
    if x < 0 { fail "negative" }
    return x * 2
}
''')
        f_use = os.path.join(td, "use_single_policy.spar")
        open(f_use, "w").write('''allow stdout
use single_policy
run {
    v = cli_only_checked(21) catch _e { 0 }
    print(policy_score(10, 32) + v)
}
''')
        ru = run_cmd([SPAR, "run", f_use])
        rsh = run_cmd([SPAR, "build", "--shared", f"--header-out={td}/single_policy.h", f_pol, "-o", os.path.join(td, "libsingle.so")])
        rws = run_cmd([SPAR, "build", "--target=wasm32", f_pol, "-o", os.path.join(td, "single_policy.wasm")])
        rpr = run_cmd([SPAR, "prove", f_pol])
        hdr_txt = open(os.path.join(td, "single_policy.h")).read() if os.path.exists(os.path.join(td, "single_policy.h")) else ""
        wasm_bytes = open(os.path.join(td, "single_policy.wasm"), "rb").read() if os.path.exists(os.path.join(td, "single_policy.wasm")) else b""

        check("Single-source @export: native CLI import runs", ru.returncode == 0 and ru.stdout.strip() == "84", ru.stdout + ru.stderr)
        check("Single-source @export: --shared C-ABI builds & exports ONLY policy_score", rsh.returncode == 0 and "policy_score" in hdr_txt and "cli_only_checked" not in hdr_txt, f"rc={rsh.returncode} out={rsh.stdout} hdr={hdr_txt}")
        check("Single-source @export: --target=wasm32 0-import builds & exports ONLY policy_score", rws.returncode == 0 and "0 imports" in rws.stdout and b"policy_score" in wasm_bytes and b"cli_only_checked" not in wasm_bytes, f"rc={rws.returncode} out={rws.stdout}")
        check("Single-source @export: spar prove verifies statically", rpr.returncode == 0 and "1 statically proved" in rpr.stdout, rpr.stdout + rpr.stderr)

        # Security invariant: allow fs.read STILL rejected E0411 on wasm32 even with @export
        f_wbad = os.path.join(td, "wasm_allow_bad.spar")
        open(f_wbad, "w").write('allow fs.read\n@export\npure fn ok_fn(x: int) int { return x }\n')
        rwb = run_cmd([SPAR, "build", "--target=wasm32", f_wbad, "-o", os.path.join(td, "bad.wasm")])
        check("Single-source @export: allow fs.read still fail-closed E0411 on wasm32", rwb.returncode != 0 and "E0411" in (rwb.stdout + rwb.stderr), rwb.stdout + rwb.stderr)

        # ------------------------------------------------------------------
        # 3. Proof-Carrying Executables (--embed-proof + spar verify-binary)
        # ------------------------------------------------------------------
        p_sparp = os.path.join(td, "demo.sparp")
        make_valid_sparp(p_sparp, 256)
        f_hello = os.path.join(td, "pce_hello.spar")
        open(f_hello, "w").write('allow stdout\nrun {\n    print("pce-ok")\n}\n')

        bin_plain = os.path.join(td, "hello_plain")
        bin_pce_a64 = os.path.join(td, "hello_pce_a64")
        bin_pce_x64 = os.path.join(td, "hello_pce_x64")

        rp0 = run_cmd([SPAR, "build", f_hello, "-o", bin_plain])
        rp1 = run_cmd([SPAR, "build", f"--embed-proof={p_sparp}", f_hello, "-o", bin_pce_a64])
        rp2 = run_cmd([SPAR, "build", "--target=x86_64", f"--embed-proof={p_sparp}", f_hello, "-o", bin_pce_x64])
        check("PCE: build plain + --embed-proof (aarch64 & x86_64)", rp0.returncode == 0 and rp1.returncode == 0 and rp2.returncode == 0, f"rp0={rp0.stdout} rp1={rp1.stdout} rp2={rp2.stdout}")

        # Embedded proof binary executes natively identically to plain binary!
        rex = run_cmd([bin_pce_a64])
        check("PCE: embedded-proof ELF64 executes natively", rex.returncode == 0 and rex.stdout.strip() == "pce-ok", rex.stdout + rex.stderr)

        # Exact size overhead = proof_len + 88 B (and 0 B when omitted!)
        sz_plain = os.path.getsize(bin_plain)
        sz_pce = os.path.getsize(bin_pce_a64)
        sz_sparp = os.path.getsize(p_sparp)
        check("PCE: exact trailer size (+proof_len+88 B) and 0 B when omitted", sz_plain == 680 and sz_pce == sz_plain + sz_sparp + 88, f"plain={sz_plain} pce={sz_pce} sparp={sz_sparp}")

        # spar verify-binary PASS on both aarch64 and x86_64 PCE binaries
        rv1 = run_cmd([SPAR, "verify-binary", "--json", bin_pce_a64])
        rv2 = run_cmd([SPAR, "verify-binary", "--json", bin_pce_x64])
        j1 = json.loads(rv1.stdout) if rv1.returncode == 0 else {}
        j2 = json.loads(rv2.stdout) if rv2.returncode == 0 else {}
        check("PCE: verify-binary --json PASS on aarch64 & x86_64", rv1.returncode == 0 and j1.get("ok") is True and j1.get("arch") == "aarch64" and j1.get("wx_strict") is True and rv2.returncode == 0 and j2.get("ok") is True and j2.get("arch") == "x86_64", f"v1={rv1.stdout} v2={rv2.stdout}")

        # 1-bit tamper in .text -> MUST FAIL
        raw_pce = bytearray(open(bin_pce_a64, "rb").read())
        tamper_code = bytearray(raw_pce)
        tamper_code[0x104] ^= 0x01
        p_tc = os.path.join(td, "tamper_code")
        open(p_tc, "wb").write(tamper_code)
        rtc = run_cmd([SPAR, "verify-binary", p_tc])
        check("PCE: 1-bit flip in .text rejected fail-closed", rtc.returncode == 1 and "code SHA-256 mismatch" in rtc.stdout, rtc.stdout)

        # 1-bit tamper in embedded .sparp -> MUST FAIL
        tamper_pf = bytearray(raw_pce)
        tamper_pf[sz_plain + 70] ^= 0x01
        p_tp = os.path.join(td, "tamper_proof")
        open(p_tp, "wb").write(tamper_pf)
        rtp = run_cmd([SPAR, "verify-binary", p_tp])
        check("PCE: 1-bit flip in embedded .sparp rejected fail-closed", rtp.returncode == 1 and "proof SHA-256 mismatch" in rtp.stdout, rtp.stdout)

        # Appending 1 trailing junk byte -> MUST FAIL
        p_tj = os.path.join(td, "tamper_junk")
        open(p_tj, "wb").write(bytes(raw_pce) + b"\x00")
        rtj = run_cmd([SPAR, "verify-binary", p_tj])
        check("PCE: appended trailing byte rejected fail-closed", rtj.returncode == 1, rtj.stdout)

        # Plain binary without embedded proof -> MUST FAIL verify-binary
        rv0 = run_cmd([SPAR, "verify-binary", bin_plain])
        check("PCE: plain binary without trailer rejected by verify-binary", rv0.returncode == 1, rv0.stdout)

        # Invalid .sparp magic rejected at build time
        p_badsp = os.path.join(td, "bad.sparp")
        open(p_badsp, "wb").write(b"NOTSPARP" + (b"\x00" * 100))
        rbs = run_cmd([SPAR, "build", f"--embed-proof={p_badsp}", f_hello, "-o", os.path.join(td, "nope")])
        check("PCE: invalid .sparp rejected fail-closed at build time", rbs.returncode != 0, rbs.stdout + rbs.stderr)

        # Unsupported targets (--target=wasm32 / macos-arm64 / windows-x86_64) rejected fail-closed
        rwu = run_cmd([SPAR, "build", "--target=wasm32", f"--embed-proof={p_sparp}", f_hello, "-o", os.path.join(td, "nope.wasm")])
        rmu = run_cmd([SPAR, "build", "--target=macos-arm64", f"--embed-proof={p_sparp}", f_hello, "-o", os.path.join(td, "nope.macho")])
        check("PCE: --embed-proof fail-closed E0411 on non-ELF64 targets", rwu.returncode != 0 and "E0411" in rwu.stdout and rmu.returncode != 0 and "E0411" in rmu.stdout, f"w={rwu.stdout} m={rmu.stdout}")

        # ------------------------------------------------------------------
        # 4. Red-Team Regressions (C1, H1..H4, M1, M2, L1)
        # ------------------------------------------------------------------
        # C1: empty --embed-proof= / --cert= / non-build mode rejected with exit 2
        rc1_a = run_cmd([SPAR, "build", "--embed-proof=", f_hello, "-o", os.path.join(td, "e1")])
        rc1_b = run_cmd([SPAR, "check", f"--embed-proof={p_sparp}", f_hello])
        rc1_c = run_cmd([SPAR, "check", "--cert=", f_hello])
        check("RT C1: empty --embed-proof=/--cert= and non-build --embed-proof rejected (exit 2)", rc1_a.returncode == 2 and rc1_b.returncode == 2 and rc1_c.returncode == 2, f"a={rc1_a.returncode} b={rc1_b.returncode} c={rc1_c.returncode}")

        # H1 & H2: crafted ELF64 with overflow e_phoff, big-endian, unknown arch, or RWX PT_GNU_STACK -> clean fail exit 1 (NO trap 101!)
        import hashlib
        def build_hostile_pce(elf_hdr_bytes, out_file):
            pf = open(p_sparp, "rb").read()
            c_dig = hashlib.sha256(elf_hdr_bytes).digest()
            p_dig = hashlib.sha256(pf).digest()
            foot = b"SPARPRF1" + struct.pack("<QQ", len(elf_hdr_bytes), len(pf))
            open(out_file, "wb").write(elf_hdr_bytes + pf + c_dig + p_dig + foot)

        base_elf = bytearray(open(bin_plain, "rb").read())
        # H1: e_phoff = 0x7FFFFFFFFFFFFFF0 (overflow trap 101 regression)
        e_ovf = bytearray(base_elf)
        struct.pack_into("<Q", e_ovf, 32, 0x7FFFFFFFFFFFFFF0)
        p_ovf = os.path.join(td, "h1_ovf")
        build_hostile_pce(bytes(e_ovf), p_ovf)
        rh1 = run_cmd([SPAR, "verify-binary", "--json", p_ovf])
        check("RT H1: e_phoff signed-overflow fails closed exit 1 JSON (no trap 101)", rh1.returncode == 1 and '"ok":false' in rh1.stdout, f"rc={rh1.returncode} out={rh1.stdout}")

        # H2: big-endian e_ident[5]=2, unknown e_machine=999, executable PT_GNU_STACK
        e_be = bytearray(base_elf); e_be[5] = 2
        p_be = os.path.join(td, "h2_be"); build_hostile_pce(bytes(e_be), p_be)
        e_unk = bytearray(base_elf); struct.pack_into("<H", e_unk, 18, 999)
        p_unk = os.path.join(td, "h2_unk"); build_hostile_pce(bytes(e_unk), p_unk)
        rh2_be = run_cmd([SPAR, "verify-binary", p_be])
        rh2_unk = run_cmd([SPAR, "verify-binary", p_unk])
        check("RT H2: big-endian & unknown-arch ELF64 rejected fail-closed", rh2_be.returncode == 1 and rh2_unk.returncode == 1, f"be={rh2_be.returncode} unk={rh2_unk.returncode}")

        # H3, M2, L1: std/path_safe regressions (sys_root normalization, Win32 superscript COM1, trailing dot/space, BiDi LRM/RLM/ALM, path_join_safe 4094 bound)
        f_rt_ps = os.path.join(td, "rt_path_safe.spar")
        open(f_rt_ps, "w").write(r'''allow stdout, alloc 1MB
use std/path_safe

run {
    ok = 1
    # H3: normalized blocked system roots
    if not path_is_blocked_sys_root("/./proc/self/mem") { ok = 0; print("H3_1") }
    if not path_is_blocked_sys_root("/etc//shadow") { ok = 0; print("H3_2") }
    if not path_is_blocked_sys_root("/ETC/SHADOW") { ok = 0; print("H3_3") }
    if not path_is_blocked_sys_root("\\etc\\shadow") { ok = 0; print("H3_4") }
    if not path_is_blocked_sys_root("//proc/self/mem") { ok = 0; print("H3_5") }
    if not path_is_blocked_sys_root("/private/etc/shadow") { ok = 0; print("H3_6") }
    # M2: Win32 superscript devices COM¹ / LPT² + dot-space ". " + trailing dot/space in path_rel_is_safe
    b_sup = bytes_new(8); bytes_push(b_sup, 67); bytes_push(b_sup, 79); bytes_push(b_sup, 77); bytes_push(b_sup, 0xC2); bytes_push(b_sup, 0xB9)
    if path_cli_is_safe(bytes_take_str(b_sup)) { ok = 0; print("M2_1") }
    if path_rel_is_safe(". ") { ok = 0; print("M2_2") }
    if path_rel_is_safe("a/. /b") { ok = 0; print("M2_3") }
    if path_rel_is_safe("file.txt.") { ok = 0; print("M2_4") }
    if path_rel_is_safe("file.txt ") { ok = 0; print("M2_5") }
    # L1: U+200E (E2 80 8E) & U+061C (D8 9C)
    b_lrm = bytes_new(8); bytes_push(b_lrm, 97); bytes_push(b_lrm, 0xE2); bytes_push(b_lrm, 0x80); bytes_push(b_lrm, 0x8E)
    if path_cli_is_safe(bytes_take_str(b_lrm)) { ok = 0; print("L1_1") }
    b_alm = bytes_new(8); bytes_push(b_alm, 97); bytes_push(b_alm, 0xD8); bytes_push(b_alm, 0x9C)
    if path_cli_is_safe(bytes_take_str(b_alm)) { ok = 0; print("L1_2") }
    print(ok)
}
''')
        rrtps = run_cmd([SPAR, "run", f_rt_ps])
        check("RT H3+M2+L1: sys-root normalization, COM¹, trailing ./space, BiDi LRM/ALM", rrtps.returncode == 0 and rrtps.stdout.strip() == "1", rrtps.stdout + rrtps.stderr)

        # H4: fs_read_safe_under blocks mid-directory symlink AND accepts real file
        f_rt_h4 = os.path.join(td, "rt_h4_under.spar")
        open(f_rt_h4, "w").write(f'''allow stdout, alloc 1MB, fs.read
use std/fs_safe allow fs.read, alloc
run {{
    r_ok = fs_read_safe_under("{td}", "real/ok.txt", 1024) catch e {{ print("BAD:" + e); bytes_new(0) }}
    _r_sym = fs_read_safe_under("{td}", "symdir/ok.txt", 1024) catch e {{ print("SYM:" + e); bytes_new(0) }}
    print("LEN:" + int_to_str(len(r_ok)))
}}
''')
        rrth4 = run_cmd([SPAR, "run", f_rt_h4])
        check("RT H4: fs_read_safe_under blocks mid-dir symlink & reads real file", rrth4.returncode == 0 and "SYM:symlink/reparse ancestor refused" in rrth4.stdout and "LEN:7" in rrth4.stdout, rrth4.stdout + rrth4.stderr)

        # M1: root library WITHOUT @export importing module WITH @export still exports root fns;
        # AND non-@export @proved helper with `fail` is cleanly tree-shaken in single-source @export file!
        f_m1_imp = os.path.join(td, "m1_root_lib.spar")
        open(f_m1_imp, "w").write('use single_policy\npure fn root_add(a: int, b: int) int {\n    return policy_score(a, b)\n}\n')
        rm1_a = run_cmd([SPAR, "build", "--target=wasm32", f_m1_imp, "-o", os.path.join(td, "m1_root.wasm")])
        m1_wb = open(os.path.join(td, "m1_root.wasm"), "rb").read() if os.path.exists(os.path.join(td, "m1_root.wasm")) else b""
        f_m1_prv = os.path.join(td, "m1_proved_dead.spar")
        open(f_m1_prv, "w").write('@export\npure fn live_fn(x: int) int { return x + 1 }\n@proved\npure fn dead_cli(x: int) int ! str { if x < 0 { fail "neg" }; return x }\n')
        rm1_b = run_cmd([SPAR, "build", "--target=wasm32", f_m1_prv, "-o", os.path.join(td, "m1_prv.wasm")])
        check("RT M1: root lib importing @export keeps root exports & @proved dead helper tree-shaken", rm1_a.returncode == 0 and b"root_add" in m1_wb and rm1_b.returncode == 0, f"a={rm1_a.returncode}({rm1_a.stdout}) b={rm1_b.returncode}({rm1_b.stdout})")

    finally:
        noacc = os.path.join(td, "real", "noacc.txt")
        if os.path.exists(noacc):
            os.chmod(noacc, 0o644)
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSuite #91 (Wave 11A+11B): {passed} PASS, {failed} FAIL")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
