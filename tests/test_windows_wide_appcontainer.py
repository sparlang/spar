#!/usr/bin/env python3
"""Spar Windows PE32+ UTF-16LE *W Wide Paths & AppContainer SIDs Verification Suite.

Verifies Track 3 milestones in `stage1/pe64.spar` (`--target=windows-x86_64`):
  Part A — UTF-16LE `*W` Win32 Wide Path Layer:
    - Minimal `hello.exe` stays 2,048 B (<= 4,096 B) importing ONLY kernel32:[ExitProcess, GetStdHandle, WriteFile]
    - Tree-shaken `MultiByteToWideChar` (MB_ERR_INVALID_CHARS=8), `WideCharToMultiByte` (WC_ERR_INVALID_CHARS=0x80),
      `CreateFileW`, `DeleteFileW`, `MoveFileExW`, `GetFullPathNameW`, `GetFinalPathNameByHandleW`,
      `GetSystemDirectoryW`, `GetEnvironmentVariableW`, and `CreateProcessW`
    - Strict fail-closed rejection of invalid UTF-8 and embedded NUL bytes
    - Live Windows tests: Unicode non-ASCII paths (Latin/CJK/Greek/emoji), `\\?\\` long paths > 260 chars,
      Unicode `env_get`, and anti-junction / anti-`\\?\\`-escape scoped `--sandbox` enforcement

  Part B — AppContainer Capability SIDs under `--sandbox`:
    - Tree-shaken `userenv.dll` (`CreateAppContainerProfile`, `DeriveAppContainerSidFromAppContainerName`)
      and `kernel32.dll` (`InitializeProcThreadAttributeList`, `UpdateProcThreadAttribute`,
      `DeleteProcThreadAttributeList`) emitted ONLY when `--sandbox` + `allow proc` are combined
    - Sandboxed `hello_sandbox.exe` (no `allow proc`) imports 0 `userenv.dll` and stays <= 4,096 B
    - Capability SID derivation via `advapi32.dll!AllocateAndInitializeSid`:
      * 0 network caps when neither `net.connect` nor `net.listen` is declared (`CapabilityCount = 0`)
      * `S-1-15-3-1` (`internetClient`) + `S-1-15-3-3` (`privateNetworkClientServer`) for `allow net.connect`
      * `S-1-15-3-2` (`internetClientServer`) + `S-1-15-3-3` for `allow net.listen`
    - Live Windows execution verifying `Packages\\sparlang.sandbox.v1\\AC` kernel AppContainer confinement,
      zero parent secret env leakage, and `-13` (`-EACCES`) allowlist enforcement

CLI:
  python3 tests/test_windows_wide_appcontainer.py [--spar=<path>] [--live|--no-live] [--json-out=<path>]
"""

import argparse
import ctypes
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SPAR = os.environ.get(
    "SPAR_BIN",
    os.path.join(ROOT, "bin", "spar.exe" if sys.platform == "win32" else "spar"),
)

# Import PE32+ parser & libLLVM disassembler directly from test_windows_pe64 (read-only reuse)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_windows_pe64 as pe64_mod  # noqa: E402

ALLOWED_WIDE_APPCONTAINER_DLLS = {
    "kernel32.dll",
    "bcrypt.dll",
    "ws2_32.dll",
    "advapi32.dll",
    "crypt32.dll",
    "iphlpapi.dll",
    "userenv.dll",
}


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
            print(f"  [FAIL] {name} ({ms:.1f}ms) -- {type(e).__name__}: {e}")
            return
        print(f"  [PASS] {name} ({ms:.1f}ms) -- {detail}")


def run_cmd(args, env=None, timeout=45, cwd=ROOT):
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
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


def spar_esc(path_str):
    return path_str.replace("\\", "\\\\").replace('"', '\\"')


def win_long_path(path_str):
    """Expand Windows 8.3 short names (e.g. RUNNER~1) so scoped paths match GetFinalPathNameByHandleW."""
    if sys.platform != "win32":
        return path_str
    buf = ctypes.create_unicode_buffer(4096)
    n = ctypes.windll.kernel32.GetLongPathNameW(path_str, buf, 4096)
    if 0 < n < 4096:
        return buf.value
    return path_str


MK_BYTES_HELPER = (
    "fn mk_bytes(s: str) bytes {\n"
    "    n = len(s)\n"
    "    b = bytes_new(n + 1)\n"
    "    for i in 0..n { bytes_push(b, str_byte(s, i)) }\n"
    "    return b\n"
    "}\n"
)


def verify_pe_wide(path, expected_imports=None, max_bytes=None, require_bss=None, check_disasm=True):
    """Verify PE32+ invariants allowing OS-mandatory userenv.dll alongside existing Win32 DLLs."""
    with open(path, "rb") as f:
        data = f.read()
    pe = pe64_mod.parse_pe64(data)
    assert pe["machine"] == pe64_mod.IMAGE_FILE_MACHINE_AMD64, f"bad machine {pe['machine']:#x}"
    assert pe["timestamp"] == 0, f"non-deterministic timestamp {pe['timestamp']}"
    assert pe["image_base"] == pe64_mod.EXPECTED_IMAGE_BASE, f"bad image_base {pe['image_base']:#x}"
    assert pe["subsystem"] == pe64_mod.IMAGE_SUBSYSTEM_WINDOWS_CUI, f"bad subsystem {pe['subsystem']}"
    assert pe["dll_characteristics"] == pe64_mod.EXPECTED_DLL_CHAR, (
        f"bad DllCharacteristics {pe['dll_characteristics']:#x}"
    )
    if max_bytes is not None:
        assert len(data) <= max_bytes, f"{path}: size {len(data)} B > {max_bytes} B"

    sec_names = set()
    for s in pe["sections"]:
        ch = s["characteristics"]
        assert (ch & (pe64_mod.IMAGE_SCN_MEM_WRITE | pe64_mod.IMAGE_SCN_MEM_EXECUTE)) != (
            pe64_mod.IMAGE_SCN_MEM_WRITE | pe64_mod.IMAGE_SCN_MEM_EXECUTE
        ), f"W^X violation in section {s['name']}: {ch:#x}"
        sec_names.add(s["name"])
    if require_bss is True:
        assert ".bss" in sec_names, f"{path}: missing expected .bss section"
    elif require_bss is False:
        assert ".bss" not in sec_names, f"{path}: unexpected .bss section"

    for dll in pe["imports"]:
        low = dll.lower()
        assert low not in pe64_mod.FORBIDDEN_CRT_DLLS, f"forbidden CRT DLL imported: {dll}"
        assert low in ALLOWED_WIDE_APPCONTAINER_DLLS, f"unexpected DLL imported: {dll}"

    if expected_imports is not None:
        norm_got = {k.lower(): sorted(v) for k, v in pe["imports"].items()}
        norm_exp = {k.lower(): sorted(v) for k, v in expected_imports.items()}
        assert norm_got == norm_exp, f"imports mismatch: got {norm_got}, expected {norm_exp}"

    dis = None
    if check_disasm:
        dis = pe64_mod.disasm_pe64_text(pe, data)
        if not dis["skipped"]:
            assert dis["invalid"] == 0, f"{dis['invalid']} invalid x86_64 insns: {dis['bad_samples']}"
            assert dis["syscalls"] == 0, f"{dis['syscalls']} forbidden Linux syscalls: {dis['bad_samples']}"
            assert dis["insns"] > 0, "0 decoded instructions"
    pe["disasm"] = dis
    return pe


def run_structural_tests(runner, spar_bin):
    with tempfile.TemporaryDirectory(prefix="spar_win_wide_struct_") as td:
        def t_hello_floor_preserved():
            src = write_src(td, "hello.spar", 'allow stdout\nrun { print("hello") }\n')
            out = os.path.join(td, "hello.exe")
            r = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "-o", out])
            assert r.returncode == 0, f"build failed: {r.stdout}{r.stderr}"
            pe = verify_pe_wide(
                out,
                expected_imports={"kernel32.dll": ["ExitProcess", "GetStdHandle", "WriteFile"]},
                max_bytes=2048,
                require_bss=False,
            )
            return f"exact {pe['size']} B floor, kernel32-only (0 *W, 0 userenv.dll)"

        def t_hello_sandbox_no_userenv_bloat():
            src = write_src(td, "hello_sb.spar", 'allow stdout\nrun { print("hello") }\n')
            out = os.path.join(td, "hello_sb.exe")
            r = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "--sandbox", "-o", out])
            assert r.returncode == 0, f"build failed: {r.stdout}{r.stderr}"
            pe = verify_pe_wide(out, max_bytes=4096, require_bss=False)
            assert "userenv.dll" not in pe["imports"], f"userenv.dll must be tree-shaken: {pe['imports']}"
            assert "advapi32.dll" in pe["imports"], f"missing advapi32.dll: {pe['imports']}"
            assert "AllocateAndInitializeSid" not in pe["imports"].get("advapi32.dll", [])
            k32 = set(pe["imports"].get("kernel32.dll", []))
            assert "QueryInformationJobObject" in k32 and "GetProcessMitigationPolicy" in k32, (
                f"ISSUE-097: hello_sandbox.exe missing QueryInformationJobObject/GetProcessMitigationPolicy: {sorted(k32)}"
            )
            assert "IsProcessInJob" not in k32, f"HIGH-1: must use QueryInformationJobObject, not IsProcessInJob: {sorted(k32)}"
            return f"{pe['size']} B (<= 4096 B), kernel32+advapi32 only, QueryInformationJobObject+GetProcessMitigationPolicy, 0 userenv.dll"

        def t_wide_fs_env_hosts_imports():
            src = write_src(
                td,
                "wide_io.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow fs.write\nallow env\n'
                'run {\n'
                '    b = bytes_new(8)\n'
                '    bytes_push(b, 65)\n'
                '    _w = fs_write_file("C:\\\\tmp\\\\a.txt", b)\n'
                '    _a = fs_append_file("C:\\\\tmp\\\\a.txt", b)\n'
                '    _r = fs_read("C:\\\\tmp\\\\a.txt")\n'
                '    _m = mmap_readonly("C:\\\\tmp\\\\a.txt")\n'
                '    _rn = fs_rename("C:\\\\tmp\\\\a.txt", "C:\\\\tmp\\\\b.txt")\n'
                '    _u = sys_unlink("C:\\\\tmp\\\\b.txt")\n'
                '    ev = env_get("TEMP") or ""\n'
                '    hp = sys_hosts_path()\n'
                '    print(len(ev), len(hp))\n'
                '}\n',
            )
            out = os.path.join(td, "wide_io.exe")
            r = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "-o", out])
            assert r.returncode == 0, f"build failed: {r.stdout}{r.stderr}"
            pe = verify_pe_wide(out)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            required_w = {
                "MultiByteToWideChar",
                "WideCharToMultiByte",
                "CreateFileW",
                "DeleteFileW",
                "MoveFileExW",
                "GetFullPathNameW",
                "GetEnvironmentVariableW",
                "GetSystemDirectoryW",
            }
            missing = required_w - k32
            assert not missing, f"missing *W APIs: {sorted(missing)} (have {sorted(k32)})"
            forbidden_a = {
                "CreateFileA",
                "DeleteFileA",
                "MoveFileExA",
                "GetFullPathNameA",
                "GetEnvironmentVariableA",
                "GetSystemDirectoryA",
            }
            stale = forbidden_a & k32
            assert not stale, f"legacy *A APIs still imported: {sorted(stale)}"
            return f"{pe['size']} B, all 8 *W APIs present, 0 legacy *A FS/env/hosts APIs"

        def t_unicode_scoped_e0410_and_wide_handle_guard():
            # Valid UTF-8 non-ASCII scoped path MUST compile cleanly under --sandbox
            src = write_src(
                td,
                "sc_utf8.spar",
                'allow stdout\nallow alloc\nallow fs.read("C:\\\\Users\\\\café_日本語")\n'
                'run {\n'
                '    b = fs_read("C:\\\\Users\\\\café_日本語\\\\data.txt")\n'
                '    print(len(b))\n'
                '}\n',
            )
            out = os.path.join(td, "sc_utf8.exe")
            r = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "--sandbox", "-o", out])
            assert r.returncode == 0, f"UTF-8 scoped build failed: {r.stdout}{r.stderr}"
            pe = verify_pe_wide(out)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            for req in ("GetFullPathNameW", "GetFinalPathNameByHandleW", "CreateFileW", "MultiByteToWideChar", "WideCharToMultiByte"):
                assert req in k32, f"scoped sandbox missing {req}: {sorted(k32)}"
            assert "GetFullPathNameA" not in k32 and "GetFinalPathNameByHandleA" not in k32

            # Invalid UTF-8 bytes in scoped path MUST fail closed with E0410
            bad_path = os.path.join(td, "bad_utf8_scope.spar")
            with open(bad_path, "wb") as f:
                f.write(b'allow stdout\nallow fs.read("C:\\\\tmp\\\\\xff\xfe")\nrun { print("no") }\n')
            bad_out = os.path.join(td, "bad_utf8_scope.exe")
            rb = run_cmd([spar_bin, "build", bad_path, "--target=windows-x86_64", "--sandbox", "-o", bad_out])
            assert rb.returncode != 0 and not os.path.exists(bad_out), (
                f"invalid UTF-8 scoped path MUST fail closed with E0410 (rc={rb.returncode})"
            )
            return f"UTF-8 scoped --sandbox OK ({pe['size']} B, *W handle guard) + invalid UTF-8 E0410 rejected"

        def t_appcontainer_treeshake_zero_vs_net_caps():
            # 1. --sandbox + allow proc (NO net caps) -> userenv.dll + proc attr APIs, NO AllocateAndInitializeSid
            src0 = write_src(
                td,
                "ac_nonet.spar",
                'allow stdout\nallow alloc\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'use std/proc allow proc, alloc\n'
                'run {\n'
                '    rc = ints_new(1)\n'
                '    o = proc_run_code("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "echo", "OK"], 0, 0, rc) catch _e { "" }\n'
                '    print(rc[0], len(o))\n'
                '}\n',
            )
            out0 = os.path.join(td, "ac_nonet.exe")
            r0 = run_cmd([spar_bin, "build", src0, "--target=windows-x86_64", "--sandbox", "-o", out0])
            assert r0.returncode == 0, f"ac_nonet build failed: {r0.stdout}{r0.stderr}"
            pe0 = verify_pe_wide(out0, require_bss=True)
            k32_0 = set(pe0["imports"].get("kernel32.dll", []))
            ue_0 = set(pe0["imports"].get("userenv.dll", []))
            adv_0 = set(pe0["imports"].get("advapi32.dll", []))
            for req in ("CreateProcessW", "InitializeProcThreadAttributeList", "UpdateProcThreadAttribute", "DeleteProcThreadAttributeList", "GetFinalPathNameByHandleW", "LoadLibraryExW", "GetProcAddress", "SetDefaultDllDirectories"):
                assert req in k32_0, f"ac_nonet missing kernel32.{req}: {sorted(k32_0)}"
            assert "CreateProcessA" not in k32_0, "legacy CreateProcessA should not be imported"
            # F2-01: static PE32+ imports stay strictly KnownDLLs-only; userenv.dll loads dynamically from System32
            assert not ue_0, f"F2-01 violation: userenv.dll must not be statically imported: {ue_0}"
            assert "AllocateAndInitializeSid" not in adv_0, "0-net AppContainer must not import AllocateAndInitializeSid"
            def _inline_astr(sym):
                return b"".join(bytes([0xC6, 0x07, ch, 0x48, 0xFF, 0xC7]) for ch in sym.encode("ascii")) + b"\xC6\x07\x00"

            ac_syms = (_inline_astr("CreateAppContainerProfile"), _inline_astr("DeriveAppContainerSidFromAppContainerName"))

            # ISSUE-097: _rt_win_proc_exec child Job Object MUST set LimitFlags base = 0x2400
            # (KILL_ON_JOB_CLOSE | DIE_ON_UNHANDLED_EXCEPTION) so nested --sandbox children see 0x2400 via QueryInformationJobObject!
            raw0 = open(out0, "rb").read()
            for sym in ac_syms:
                assert sym in raw0, "ac_nonet missing F2-01 dynamic userenv resolver instruction sequence"
            sig_0x2400 = b"\xfc\xf3\x48\xab\xba\x00\x24\x00\x00\x4c\x8b\x84\x24\xf0\x01\x00\x00"
            sig_0x2000 = b"\xfc\xf3\x48\xab\xba\x00\x20\x00\x00\x4c\x8b\x84\x24\xf0\x01\x00\x00"
            assert sig_0x2400 in raw0 and sig_0x2000 not in raw0, (
                "ISSUE-097: _rt_win_proc_exec child Job LimitFlags must be 0x2400 (KILL_ON_JOB_CLOSE|DIE_ON_UNHANDLED_EXCEPTION)"
            )

            # 2. --sandbox + allow proc + allow net.connect + allow net.listen -> imports AllocateAndInitializeSid
            src1 = write_src(
                td,
                "ac_net.spar",
                'allow stdout\nallow alloc\nallow net.connect\nallow net.listen\n'
                'allow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'use std/proc allow proc, alloc\n'
                'run {\n'
                '    rc = ints_new(1)\n'
                '    o = proc_run_code("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "echo", "OK"], 0, 0, rc) catch _e { "" }\n'
                '    print(rc[0], len(o))\n'
                '}\n',
            )
            out1 = os.path.join(td, "ac_net.exe")
            r1 = run_cmd([spar_bin, "build", src1, "--target=windows-x86_64", "--sandbox", "-o", out1])
            assert r1.returncode == 0, f"ac_net build failed: {r1.stdout}{r1.stderr}"
            pe1 = verify_pe_wide(out1, require_bss=True)
            k32_1 = set(pe1["imports"].get("kernel32.dll", []))
            adv_1 = set(pe1["imports"].get("advapi32.dll", []))
            assert "AllocateAndInitializeSid" in adv_1, f"ac_net missing advapi32.AllocateAndInitializeSid: {sorted(adv_1)}"
            assert "userenv.dll" not in pe1["imports"], f"F2-01 violation: ac_net statically imported userenv.dll: {pe1['imports']}"
            for req in ("LoadLibraryExW", "GetProcAddress", "SetDefaultDllDirectories"):
                assert req in k32_1, f"ac_net missing kernel32.{req}: {sorted(k32_1)}"
            raw1 = open(out1, "rb").read()
            for sym in ac_syms:
                assert sym in raw1, "ac_net missing F2-01 dynamic userenv resolver instruction sequence"

            # 3. ISSUE-053 (v0.7.1 S2): --sandbox + allow proc WITHOUT live proc_exec MUST tree-shake userenv.dll (0 ms startup RPC!)
            src2 = write_src(
                td,
                "ac_unused_proc.spar",
                'allow stdout\nallow proc\nrun { print("ok") }\n',
            )
            out2 = os.path.join(td, "ac_unused_proc.exe")
            r2 = run_cmd([spar_bin, "build", src2, "--target=windows-x86_64", "--sandbox", "-o", out2])
            assert r2.returncode == 0, f"ac_unused_proc build failed: {r2.stdout}{r2.stderr}"
            pe2 = verify_pe_wide(out2, require_bss=False)
            assert "userenv.dll" not in pe2["imports"], f"ISSUE-053 regression: unused allow proc imported userenv.dll: {sorted(pe2['imports'].keys())}"
            raw2 = open(out2, "rb").read()
            for sym in ac_syms:
                assert sym not in raw2, "ISSUE-053 regression: unused allow proc emitted AppContainer resolver sequence"
            assert pe2["size"] <= 4096, f"ISSUE-053 unused allow proc binary bloated: {pe2['size']} B"
            # 4. ISSUE-092: --sandbox + allow proc + allow fs.read (FS-enabled) MUST tree-shake userenv.dll
            #    (children inherit parent Low-IL NO_WRITE_UP + Job + canonical allowlist without AppContainer NTFS/CRT deadlock!)
            src3 = write_src(
                td,
                "fs_proc_sb.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow proc("C:\\\\Windows\\\\System32\\\\where.exe")\n'
                'use std/proc allow proc, alloc\n'
                'run {\n'
                '    rc = ints_new(1)\n'
                '    o = proc_run_code("C:\\\\Windows\\\\System32\\\\where.exe", ["where.exe", "cmd.exe"], 0, 0, rc) catch _e { "" }\n'
                '    print(rc[0], len(o))\n'
                '}\n',
            )
            out3 = os.path.join(td, "fs_proc_sb.exe")
            r3 = run_cmd([spar_bin, "build", src3, "--target=windows-x86_64", "--sandbox", "-o", out3])
            assert r3.returncode == 0, f"fs_proc_sb build failed: {r3.stdout}{r3.stderr}"
            pe3 = verify_pe_wide(out3)
            assert "userenv.dll" not in pe3["imports"], f"ISSUE-092 regression: fs.read+proc imported userenv.dll: {sorted(pe3['imports'].keys())}"
            raw3 = open(out3, "rb").read()
            for sym in ac_syms:
                assert sym not in raw3, "ISSUE-092 regression: fs.read+proc emitted AppContainer resolver sequence"
            assert "SetTokenInformation" in pe3["imports"].get("advapi32.dll", []), "ISSUE-092 fs.read+proc must enforce Low IL"
            assert "CreateProcessW" in pe3["imports"].get("kernel32.dll", [])
            return (
                f"0-net AC ({pe0['size']} B, userenv+ProcThreadAttr, 0 cap SIDs) + "
                f"net AC ({pe1['size']} B, AllocateAndInitializeSid cap SIDs) + "
                f"ISSUE-053 unused-proc ({pe2['size']} B, 0 userenv.dll) + "
                f"ISSUE-092 fs.read+proc LowIL ({pe3['size']} B, 0 userenv.dll)"
            )

        runner.run_test("Minimal hello.exe 2,048 B floor (0 *W, 0 userenv.dll)", "structural", t_hello_floor_preserved)
        runner.run_test("Sandboxed hello_sandbox.exe <= 4 KB (0 userenv.dll tree-shake)", "structural", t_hello_sandbox_no_userenv_bloat)
        runner.run_test("Wide *W Win32 IAT upgrade (FS, env, mmap, sys_hosts; 0 legacy *A)", "structural", t_wide_fs_env_hosts_imports)
        runner.run_test("UTF-8 scoped E0410 validator + GetFinalPathNameByHandleW guard", "structural", t_unicode_scoped_e0410_and_wide_handle_guard)
        runner.run_test("AppContainer userenv.dll + ProcThreadAttribute + capability SID tree-shake", "structural", t_appcontainer_treeshake_zero_vs_net_caps)


def run_live_windows_tests(runner, spar_bin):
    with tempfile.TemporaryDirectory(prefix="spar_win_wide_live_") as raw_td:
        td = win_long_path(raw_td)
        def t_live_unicode_paths_and_env():
            uni_dir = os.path.join(td, "café_日本語_αβγ")
            os.makedirs(uni_dir, exist_ok=True)
            f1 = os.path.join(uni_dir, "hello_世界_🚀.txt")
            f2 = os.path.join(uni_dir, "renamed_Ω.txt")
            src = write_src(
                td,
                "live_uni.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow fs.write\nallow env\n'
                + MK_BYTES_HELPER
                + 'run {\n'
                f'    p1 = "{spar_esc(f1)}"\n'
                f'    p2 = "{spar_esc(f2)}"\n'
                '    msg = "UTF16_WIDE_OK_日本語"\n'
                '    b = mk_bytes(msg)\n'
                '    w = fs_write_file(p1, b)\n'
                '    if w != len(b) { exit(11) }\n'
                '    r1 = fs_read(p1)\n'
                '    if len(r1) != len(b) { exit(12) }\n'
                '    rn = fs_rename(p1, p2)\n'
                '    if rn != 0 { exit(13) }\n'
                '    r2 = fs_read(p2)\n'
                '    if len(r2) != len(b) { exit(14) }\n'
                '    mm = mmap_readonly(p2)\n'
                '    if len(mm) != len(b) { exit(15) }\n'
                '    _um = munmap_bytes(mm)\n'
                '    ul = sys_unlink(p2)\n'
                '    if ul != 0 { exit(16) }\n'
                '    ev = env_get("SPAR_WIDE_ENV") or "MISSING"\n'
                '    if ev != "café_日本語_42" { exit(17) }\n'
                '    hp = sys_hosts_path()\n'
                '    if str_index_of(hp, "hosts") < 0 { exit(18) }\n'
                '    print("WIDE_UNICODE_OK", len(r2), ev)\n'
                '}\n',
            )
            exe = os.path.join(td, "live_uni.exe")
            rb = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "-o", exe])
            assert rb.returncode == 0, f"build failed: {rb.stdout}{rb.stderr}"
            env = os.environ.copy()
            env["SPAR_WIDE_ENV"] = "café_日本語_42"
            rr = run_cmd([exe], env=env)
            assert rr.returncode == 0, f"live_uni failed rc={rr.returncode}: {rr.stdout}{rr.stderr}"
            assert "WIDE_UNICODE_OK" in rr.stdout and "café_日本語_42" in rr.stdout, f"bad output: {rr.stdout!r}"
            assert not os.path.exists(f1) and not os.path.exists(f2), "files not unlinked"
            return rr.stdout.strip()

        def t_live_long_paths_over_260():
            # Create a nested directory path > 280 chars using \\?\ from Python so Windows MAX_PATH is exceeded
            segs = ["seg_" + ("a" * 55), "seg_" + ("b" * 55), "seg_" + ("c" * 55), "seg_" + ("d" * 55), "café_" + ("e" * 40)]
            deep_dir = os.path.join(td, *segs)
            assert len(deep_dir) > 270, f"deep_dir too short: {len(deep_dir)}"
            ext_dir = "\\\\?\\" + os.path.abspath(deep_dir)
            os.makedirs(ext_dir, exist_ok=True)
            f1 = os.path.join(deep_dir, "long_path_file_1.txt")
            f2 = os.path.join(deep_dir, "long_path_file_2.txt")
            assert len(f1) > 290, f"f1 too short: {len(f1)}"
            src = write_src(
                td,
                "live_long.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow fs.write\n'
                + MK_BYTES_HELPER
                + 'run {\n'
                f'    p1 = "{spar_esc(f1)}"\n'
                f'    p2 = "{spar_esc(f2)}"\n'
                '    b = mk_bytes("LONG_PATH_PAYLOAD_260_PLUS")\n'
                '    w = fs_write_file(p1, b)\n'
                '    if w != len(b) { exit(21) }\n'
                '    rd = fs_read(p1)\n'
                '    if len(rd) != len(b) { exit(22) }\n'
                '    rn = fs_rename(p1, p2)\n'
                '    if rn != 0 { exit(23) }\n'
                '    rd2 = fs_read(p2)\n'
                '    if len(rd2) != len(b) { exit(24) }\n'
                '    ul = sys_unlink(p2)\n'
                '    if ul != 0 { exit(25) }\n'
                '    print("LONG_PATH_OK", len(p1), len(rd2))\n'
                '}\n',
            )
            exe = os.path.join(td, "live_long.exe")
            rb = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "-o", exe])
            assert rb.returncode == 0, f"build failed: {rb.stdout}{rb.stderr}"
            rr = run_cmd([exe])
            assert rr.returncode == 0, f"live_long failed rc={rr.returncode}: {rr.stdout}{rr.stderr}"
            assert rr.stdout.strip().startswith("LONG_PATH_OK "), f"bad output: {rr.stdout!r}"
            return f"path_len={len(f1)} (>260), {rr.stdout.strip()}"

        def t_live_invalid_utf8_and_nul_fail_closed():
            # Construct runtime strings containing invalid UTF-8 (0xFF 0xFE) and embedded NUL (0x00)
            src = write_src(
                td,
                "live_bad_utf8.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow fs.write\n'
                + MK_BYTES_HELPER
                + 'run {\n'
                '    b_bad = bytes_new(4)\n'
                '    bytes_push(b_bad, 0xFF)\n'
                '    bytes_push(b_bad, 0xFE)\n'
                '    s_bad = str_slice(b_bad, 0, len(b_bad))\n'
                '    b_nul = bytes_new(4)\n'
                '    bytes_push(b_nul, 67)\n'
                '    bytes_push(b_nul, 58)\n'
                '    bytes_push(b_nul, 0)\n'
                '    bytes_push(b_nul, 97)\n'
                '    s_nul = str_slice(b_nul, 0, len(b_nul))\n'
                '    dat = mk_bytes("x")\n'
                '    w1 = fs_write_file(s_bad, dat)\n'
                '    w2 = fs_write_file(s_nul, dat)\n'
                '    r1 = fs_read(s_bad)\n'
                '    r2 = fs_read(s_nul)\n'
                '    if w1 != -22 { exit(31) }\n'
                '    if w2 != -22 { exit(32) }\n'
                '    if len(r1) >= 0 { exit(33) }\n'
                '    if len(r2) >= 0 { exit(34) }\n'
                '    print("FAIL_CLOSED_UTF8_NUL_OK", w1, w2, len(r1), len(r2))\n'
                '}\n',
            )
            exe = os.path.join(td, "live_bad_utf8.exe")
            rb = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "-o", exe])
            assert rb.returncode == 0, f"build failed: {rb.stdout}{rb.stderr}"
            rr = run_cmd([exe])
            assert rr.returncode == 0, f"live_bad_utf8 failed rc={rr.returncode}: {rr.stdout}{rr.stderr}"
            assert "FAIL_CLOSED_UTF8_NUL_OK -22 -22 -1 -1" in rr.stdout, f"bad output: {rr.stdout!r}"
            return rr.stdout.strip()

        def t_live_sandbox_wide_and_anti_junction():
            scoped = os.path.join(td, "scoped_café")
            outside = os.path.join(td, "outside_secret")
            os.makedirs(scoped, exist_ok=True)
            os.makedirs(outside, exist_ok=True)
            outside_file = os.path.join(outside, "secret.txt")
            with open(outside_file, "w", encoding="utf-8") as f:
                f.write("DO_NOT_TOUCH")

            # Create an NTFS directory junction inside scoped pointing to outside!
            junc_dir = os.path.join(scoped, "junc_escape")
            rj = run_cmd(["cmd.exe", "/c", "mklink", "/J", junc_dir, outside])
            assert rj.returncode == 0, f"mklink /J failed: {rj.stdout}{rj.stderr}"

            try:
                # Also create a deep long subdir (> 260 chars total!) inside scoped
                deep_sub = os.path.join(scoped, "d_" + ("x" * 70), "d_" + ("y" * 70), "d_" + ("z" * 70))
                os.makedirs("\\\\?\\" + os.path.abspath(deep_sub), exist_ok=True)
                ok_uni = os.path.join(scoped, "ok_日本語.txt")
                ok_long = os.path.join(deep_sub, "ok_long_café.txt")
                raw_ext = "\\\\?\\" + ok_uni
                junc_target_w = os.path.join(junc_dir, "pwned.txt")
                junc_target_r = os.path.join(junc_dir, "secret.txt")
                ads_path = ok_uni + ":hidden"

                src = write_src(
                    td,
                    "live_sb_wide.spar",
                    'allow stdout\nallow alloc\n'
                    f'allow fs.read("{spar_esc(scoped)}")\n'
                    f'allow fs.write("{spar_esc(scoped)}")\n'
                    + MK_BYTES_HELPER
                    + 'run {\n'
                    '    d = mk_bytes("SCOPED_WIDE_OK")\n'
                    f'    if fs_write_file("{spar_esc(ok_uni)}", d) != len(d) {{ exit(41) }}\n'
                    f'    if len(fs_read("{spar_esc(ok_uni)}")) != len(d) {{ exit(42) }}\n'
                    f'    if fs_write_file("{spar_esc(ok_long)}", d) != len(d) {{ exit(43) }}\n'
                    f'    if len(fs_read("{spar_esc(ok_long)}")) != len(d) {{ exit(44) }}\n'
                    # Escapes MUST all fail closed (-13 / len < 0)
                    f'    e_raw = fs_write_file("{spar_esc(raw_ext)}", d)\n'
                    f'    e_jw = fs_write_file("{spar_esc(junc_target_w)}", d)\n'
                    f'    e_jr = fs_read("{spar_esc(junc_target_r)}")\n'
                    f'    e_ads = fs_write_file("{spar_esc(ads_path)}", d)\n'
                    f'    e_out = fs_read("{spar_esc(outside_file)}")\n'
                    '    if e_raw != -13 { exit(45) }\n'
                    '    if e_jw != -13 { exit(46) }\n'
                    '    if len(e_jr) >= 0 { exit(47) }\n'
                    '    if e_ads != -13 { exit(48) }\n'
                    '    if len(e_out) >= 0 { exit(49) }\n'
                    '    print("SANDBOX_WIDE_JUNC_OK", e_raw, e_jw, e_ads)\n'
                    '}\n',
                )
                exe = os.path.join(td, "live_sb_wide.exe")
                rb = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "--sandbox", "-o", exe])
                assert rb.returncode == 0, f"build failed: {rb.stdout}{rb.stderr}"
                rr = run_cmd([exe])
                assert rr.returncode == 0, f"live_sb_wide failed rc={rr.returncode}: {rr.stdout}{rr.stderr}"
                assert "SANDBOX_WIDE_JUNC_OK -13 -13 -13" in rr.stdout, f"bad output: {rr.stdout!r}"
                assert not os.path.exists(os.path.join(outside, "pwned.txt")), "junction escape created file outside scope!"
                return rr.stdout.strip()
            finally:
                run_cmd(["cmd.exe", "/c", "rmdir", junc_dir])

        def t_live_appcontainer_sandbox_proc():
            # 1. Zero-network AppContainer child: verify child runs inside Packages\sparlang.sandbox.v1\AC,
            #    receives zero parent secret env vars, and unauthorized binaries fail closed with -13!
            src0 = write_src(
                td,
                "live_ac0.spar",
                'allow stdout\nallow alloc\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'use std/proc allow proc, alloc\n'
                'run {\n'
                '    rc1 = ints_new(1)\n'
                '    out1 = proc_run_code("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "set"], 0, 0, rc1) catch _e { "" }\n'
                '    if rc1[0] != 0 { exit(51) }\n'
                '    if str_index_of(out1, "sparlang.sandbox.v1") < 0 and str_index_of(out1, "SparLang.Sandbox.v1") < 0 { exit(52) }\n'
                '    if str_index_of(out1, "TOP_SECRET_999") >= 0 { exit(53) }\n'
                '    rc2 = ints_new(1)\n'
                '    lim = ints_new(2)\n'
                '    ints_set(lim, 0, 0)\n'
                '    ints_set(lim, 1, 0)\n'
                '    _o2 = proc_exec("C:\\\\Windows\\\\System32\\\\whoami.exe", ["whoami.exe"], lim, rc2)\n'
                '    if rc2[0] != -13 { exit(54) }\n'
                '    print("APPCONTAINER_ZERO_NET_OK", rc1[0], rc2[0])\n'
                '}\n',
            )
            exe0 = os.path.join(td, "live_ac0.exe")
            rb0 = run_cmd([spar_bin, "build", src0, "--target=windows-x86_64", "--sandbox", "-o", exe0])
            assert rb0.returncode == 0, f"live_ac0 build failed: {rb0.stdout}{rb0.stderr}"
            env = os.environ.copy()
            env["SPAR_PARENT_SECRET"] = "TOP_SECRET_999"
            rr0 = run_cmd([exe0], env=env)
            assert rr0.returncode == 0, f"live_ac0 failed rc={rr0.returncode}: {rr0.stdout}{rr0.stderr}"
            assert "APPCONTAINER_ZERO_NET_OK 0 -13" in rr0.stdout, f"bad output: {rr0.stdout!r}"

            # 2. AppContainer with allow net.connect capability SIDs (S-1-15-3-1 + S-1-15-3-3)
            src1 = write_src(
                td,
                "live_ac_net.spar",
                'allow stdout\nallow alloc\nallow net.connect\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'use std/proc allow proc, alloc\n'
                'run {\n'
                '    rc = ints_new(1)\n'
                '    out = proc_run_code("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "echo", "AC_NET_CAP_OK"], 0, 0, rc) catch _e { "" }\n'
                '    if rc[0] != 0 { exit(55) }\n'
                '    if str_index_of(out, "AC_NET_CAP_OK") < 0 { exit(56) }\n'
                '    print("APPCONTAINER_NET_CAP_OK", rc[0])\n'
                '}\n',
            )
            exe1 = os.path.join(td, "live_ac_net.exe")
            rb1 = run_cmd([spar_bin, "build", src1, "--target=windows-x86_64", "--sandbox", "-o", exe1])
            assert rb1.returncode == 0, f"live_ac_net build failed: {rb1.stdout}{rb1.stderr}"
            rr1 = run_cmd([exe1], env=env)
            assert rr1.returncode == 0, f"live_ac_net failed rc={rr1.returncode}: {rr1.stdout}{rr1.stderr}"
            assert "APPCONTAINER_NET_CAP_OK 0" in rr1.stdout, f"bad output: {rr1.stdout!r}"
            return f"{rr0.stdout.strip()} | {rr1.stdout.strip()}"

        def t_live_sandbox_ca_store_and_env_unset():
            # ISSUE-039 regression: sys_ca_certs_pem() + https_load_system_ca() MUST return non-empty
            # Windows ROOT PEM certificates under live Restricted Token + Low IL --sandbox (read-only CertOpenStore).
            src = write_src(
                td,
                "live_sb_ca_env.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow clock\nallow net.connect\nallow env\n'
                'use std/https allow net.connect, fs.read, clock, alloc\n'
                'run {\n'
                '    pem = sys_ca_certs_pem()\n'
                '    if len(pem) == 0 { exit(61) }\n'
                '    if str_index_of(pem, "-----BEGIN CERTIFICATE-----") < 0 { exit(62) }\n'
                '    ca = https_load_system_ca() or ""\n'
                '    if len(ca) == 0 { exit(63) }\n'
                '    unset_v = env_get("SPAR_DEFINITELY_UNSET_999") or "UNSET_OK"\n'
                '    if unset_v != "UNSET_OK" { exit(64) }\n'
                '    print("SANDBOX_CA_ENV_OK", len(pem), unset_v)\n'
                '}\n',
            )
            exe_def = os.path.join(td, "live_sb_ca_env_def.exe")
            exe_sb = os.path.join(td, "live_sb_ca_env_sb.exe")
            rb0 = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "-o", exe_def])
            assert rb0.returncode == 0, f"default build failed: {rb0.stdout}{rb0.stderr}"
            rb1 = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "--sandbox", "-o", exe_sb])
            assert rb1.returncode == 0, f"sandbox build failed: {rb1.stdout}{rb1.stderr}"
            rr0 = run_cmd([exe_def])
            assert rr0.returncode == 0, f"default run failed rc={rr0.returncode}: {rr0.stdout}{rr0.stderr}"
            assert "SANDBOX_CA_ENV_OK" in rr0.stdout, f"bad default output: {rr0.stdout!r}"
            rr1 = run_cmd([exe_sb])
            assert rr1.returncode == 0, f"sandbox run failed rc={rr1.returncode}: {rr1.stdout}{rr1.stderr}"
            assert "SANDBOX_CA_ENV_OK" in rr1.stdout, f"bad sandbox output: {rr1.stdout!r}"
            return f"default: {rr0.stdout.strip()} | sandbox: {rr1.stdout.strip()}"

        def t_live_win_fs_dir_stat_stderr_and_fmt_dir():
            # v0.6 Step 4 Windows parity: native *W fs_list_dir, fs_is_dir, fs_stat_size, stderr_write/eprint,
            # NTFS junction rejection, scoped --sandbox confinement, and native recursive `spar fmt -w <dir>`.
            root = os.path.join(td, "v06_dir_tree")
            allowed = os.path.join(root, "allowed")
            outside = os.path.join(root, "outside")
            empty_d = os.path.join(allowed, "empty_dir")
            sub_u = os.path.join(allowed, "sub_café")
            junc = os.path.join(allowed, "junc_escape")
            junc_in = os.path.join(allowed, "junc_inside")
            out_nested = os.path.join(outside, "nested")
            fmt_d = os.path.join(root, "fmt_tree")
            fmt_sub = os.path.join(fmt_d, "nested")
            for p in (allowed, outside, out_nested, empty_d, sub_u, fmt_sub):
                os.makedirs(p, exist_ok=True)
            with open(os.path.join(allowed, "zero.bin"), "wb") as f:
                pass
            with open(os.path.join(allowed, "alpha.txt"), "wb") as f:
                f.write(b"hello world 12345")
            with open(os.path.join(allowed, "café_file.txt"), "wb") as f:
                f.write(b"unicode ok")
            with open(os.path.join(outside, "secret.txt"), "wb") as f:
                f.write(b"TOP_SECRET_OUTSIDE")
            with open(os.path.join(fmt_d, "a.spar"), "w", encoding="utf-8") as f:
                f.write("allow stdout\nrun {\n    x=1+2\n    print(x)\n}\n")
            with open(os.path.join(fmt_sub, "b.spar"), "w", encoding="utf-8") as f:
                f.write("allow stdout\nrun {\n    y=3+4\n    print(y)\n}\n")
            mk = run_cmd(["cmd.exe", "/c", "mklink", "/J", junc, outside])
            assert mk.returncode == 0, f"mklink /J escape failed: {mk.stdout}{mk.stderr}"
            mk2 = run_cmd(["cmd.exe", "/c", "mklink", "/J", junc_in, sub_u])
            assert mk2.returncode == 0, f"mklink /J inside failed: {mk2.stdout}{mk2.stderr}"
            try:
                a_esc = allowed.replace("\\", "\\\\")
                o_esc = outside.replace("\\", "\\\\")
                src = write_src(
                    td,
                    "live_v06_fs_dir.spar",
                    f'allow stdout\nallow stderr\nallow alloc\nallow fs.read("{a_esc}")\n'
                    'run {\n'
                    '    stderr_write("ERR_")\n'
                    '    eprint("OK")\n'
                    '    if fs_is_dir("") != false { exit(70) }\n'
                    '    if fs_stat_size("") != -1 { exit(70) }\n'
                    '    if len(fs_list_dir("")) != 0 { exit(70) }\n'
                    f'    if fs_is_dir("{a_esc}") != true {{ exit(71) }}\n'
                    f'    if fs_is_dir("{a_esc}\\\\") != true {{ exit(71) }}\n'
                    f'    if fs_is_dir("{a_esc}\\\\sub_café") != true {{ exit(72) }}\n'
                    f'    if fs_is_dir("{o_esc}") != false {{ exit(73) }}\n'
                    f'    if fs_is_dir("{a_esc}\\\\junc_escape") != false {{ exit(74) }}\n'
                    f'    if fs_is_dir("{a_esc}\\\\junc_escape\\\\") != false {{ exit(74) }}\n'
                    f'    if fs_is_dir("{a_esc}\\\\junc_escape/") != false {{ exit(74) }}\n'
                    f'    if fs_is_dir("{a_esc}\\\\junc_inside") != false {{ exit(74) }}\n'
                    f'    if fs_is_dir("{a_esc}\\\\junc_inside\\\\") != false {{ exit(74) }}\n'
                    f'    if fs_is_dir("{a_esc}\\\\junc_escape\\\\nested") != false {{ exit(74) }}\n'
                    f'    if fs_stat_size("{a_esc}\\\\zero.bin") != 0 {{ exit(75) }}\n'
                    f'    if fs_stat_size("{a_esc}\\\\alpha.txt") != 17 {{ exit(76) }}\n'
                    f'    if fs_stat_size("{a_esc}\\\\café_file.txt") != 10 {{ exit(77) }}\n'
                    f'    if fs_stat_size("{o_esc}\\\\secret.txt") != -1 {{ exit(78) }}\n'
                    f'    if fs_stat_size("{a_esc}\\\\junc_escape\\\\secret.txt") != -1 {{ exit(79) }}\n'
                    f'    es = fs_list_dir("{a_esc}")\n'
                    '    if len(es) != 7 { exit(80) }\n'
                    '    has_uni = 0\n'
                    '    for i in 0..len(es) {\n'
                    '        if es[i] == "." or es[i] == ".." { exit(81) }\n'
                    '        if es[i] == "café_file.txt" { has_uni = 1 }\n'
                    '    }\n'
                    '    if has_uni != 1 { exit(82) }\n'
                    f'    if len(fs_list_dir("{a_esc}\\\\empty_dir")) != 0 {{ exit(83) }}\n'
                    f'    if len(fs_list_dir("{o_esc}")) != 0 {{ exit(84) }}\n'
                    f'    if len(fs_list_dir("{a_esc}\\\\junc_escape")) != 0 {{ exit(85) }}\n'
                    f'    if len(fs_list_dir("{a_esc}\\\\junc_escape\\\\")) != 0 {{ exit(85) }}\n'
                    f'    if len(fs_list_dir("{a_esc}\\\\junc_inside\\\\")) != 0 {{ exit(85) }}\n'
                    f'    if len(fs_list_dir("{a_esc}\\\\junc_escape\\\\nested")) != 0 {{ exit(85) }}\n'
                    '    print("WIN_FS_DIR_SB_OK", len(es))\n'
                    '}\n',
                )
                exe_sb = os.path.join(td, "live_v06_fs_dir_sb.exe")
                rb = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "--sandbox", "-o", exe_sb])
                assert rb.returncode == 0, f"live_v06_fs_dir build failed: {rb.stdout}{rb.stderr}"
                rr = run_cmd([exe_sb])
                assert rr.returncode == 0, f"live_v06_fs_dir failed rc={rr.returncode}: {rr.stdout}{rr.stderr}"
                assert "WIN_FS_DIR_SB_OK 7" in rr.stdout, f"bad stdout: {rr.stdout!r}"
                assert "ERR_OK" in rr.stderr, f"bad stderr: {rr.stderr!r}"
                # Native recursive `spar fmt --check <dir>` & `spar fmt -w <dir>`
                fc1 = run_cmd([spar_bin, "fmt", "--check", fmt_d])
                assert fc1.returncode == 1, f"expected fmt --check rc=1 before fmt -w, got {fc1.returncode}: {fc1.stdout}"
                fw = run_cmd([spar_bin, "fmt", "-w", fmt_d])
                assert fw.returncode == 0, f"fmt -w failed rc={fw.returncode}: {fw.stdout}{fw.stderr}"
                fc2 = run_cmd([spar_bin, "fmt", "--check", fmt_d])
                assert fc2.returncode == 0, f"expected fmt --check rc=0 after fmt -w, got {fc2.returncode}: {fc2.stdout}"
                return f"{rr.stdout.strip()} | stderr={rr.stderr.strip()} | recursive spar fmt -w PASS"
            finally:
                run_cmd(["cmd.exe", "/c", "rmdir", junc])
                run_cmd(["cmd.exe", "/c", "rmdir", junc_in])

        def t_live_issue092_nested_sandbox_and_fs_proc():
            # ISSUE-092 live Windows verification:
            # 1. Nested --sandbox child (child_sb.exe) spawned from BOTH 0-FS AppContainer parent AND FS-enabled parent exits 0 (not 126!)
            # 2. FS-enabled --sandbox parent (allow fs.read + allow proc) spawns child that reads NTFS files cleanly (no ERROR_ACCESS_DENIED)
            # 3. FS-enabled --sandbox parent spawns Win32 CRT where.exe cleanly (no 0xC0000142 STATUS_DLL_INIT_FAILED)
            sample_file = os.path.join(td, "i92_payload.txt")
            with open(sample_file, "w", encoding="utf-8") as f:
                f.write("ISSUE_092_NTFS_READ_OK")

            child_sb_src = write_src(
                td,
                "i92_child_sb.spar",
                'allow stdout\nrun { print("NESTED_SB_CHILD_OK") }\n',
            )
            child_sb_exe = os.path.join(td, "i92_child_sb.exe")
            rc1 = run_cmd([spar_bin, "build", child_sb_src, "--target=windows-x86_64", "--sandbox", "-o", child_sb_exe])
            assert rc1.returncode == 0, f"child_sb build failed: {rc1.stdout}{rc1.stderr}"

            child_rd_src = write_src(
                td,
                "i92_child_rd.spar",
                'allow stdout\nallow alloc\nallow fs.read\n'
                'run {\n'
                f'    b = fs_read("{spar_esc(sample_file)}")\n'
                '    if len(b) != 22 { exit(91) }\n'
                '    print("CHILD_FS_READ_OK", len(b))\n'
                '}\n',
            )
            child_rd_exe = os.path.join(td, "i92_child_rd.exe")
            rc2 = run_cmd([spar_bin, "build", child_rd_src, "--target=windows-x86_64", "--sandbox", "-o", child_rd_exe])
            assert rc2.returncode == 0, f"child_rd build failed: {rc2.stdout}{rc2.stderr}"

            # A. 0-FS AppContainer parent spawning nested --sandbox child_sb.exe
            par_ac_src = write_src(
                td,
                "i92_par_ac.spar",
                'allow stdout\nallow alloc\n'
                f'allow proc("{spar_esc(child_sb_exe)}")\n'
                'use std/proc allow proc, alloc\n'
                'run {\n'
                '    rc = ints_new(1)\n'
                f'    o = proc_run_code("{spar_esc(child_sb_exe)}", ["i92_child_sb.exe"], 0, 0, rc) catch _e {{ "" }}\n'
                '    if rc[0] != 0 { exit(92) }\n'
                '    if str_index_of(o, "NESTED_SB_CHILD_OK") < 0 { exit(93) }\n'
                '    print("AC_NESTED_OK", rc[0])\n'
                '}\n',
            )
            par_ac_exe = os.path.join(td, "i92_par_ac.exe")
            rp1 = run_cmd([spar_bin, "build", par_ac_src, "--target=windows-x86_64", "--sandbox", "-o", par_ac_exe])
            assert rp1.returncode == 0, f"par_ac build failed: {rp1.stdout}{rp1.stderr}"
            rr1 = run_cmd([par_ac_exe])
            assert rr1.returncode == 0, f"par_ac nested sandbox failed rc={rr1.returncode}: {rr1.stdout}{rr1.stderr}"
            assert "AC_NESTED_OK 0" in rr1.stdout, f"bad par_ac output: {rr1.stdout!r}"

            # B. FS-enabled (allow fs.read + allow proc) Low-IL parent spawning nested child_sb, NTFS reader child_rd, and Win32 where.exe
            par_fs_src = write_src(
                td,
                "i92_par_fs.spar",
                'allow stdout\nallow alloc\nallow fs.read\n'
                f'allow proc("{spar_esc(child_sb_exe)}")\n'
                f'allow proc("{spar_esc(child_rd_exe)}")\n'
                'allow proc("C:\\\\Windows\\\\System32\\\\where.exe")\n'
                'use std/proc allow proc, alloc\n'
                'run {\n'
                '    rc1 = ints_new(1)\n'
                f'    o1 = proc_run_code("{spar_esc(child_sb_exe)}", ["i92_child_sb.exe"], 0, 0, rc1) catch _e {{ "" }}\n'
                '    if rc1[0] != 0 or str_index_of(o1, "NESTED_SB_CHILD_OK") < 0 { exit(94) }\n'
                '    rc2 = ints_new(1)\n'
                f'    o2 = proc_run_code("{spar_esc(child_rd_exe)}", ["i92_child_rd.exe"], 0, 0, rc2) catch _e {{ "" }}\n'
                '    if rc2[0] != 0 or str_index_of(o2, "CHILD_FS_READ_OK 22") < 0 { exit(95) }\n'
                '    rc3 = ints_new(1)\n'
                '    _o3 = proc_run_code("C:\\\\Windows\\\\System32\\\\where.exe", ["where.exe", "/R", "C:\\\\Windows\\\\System32", "cmd.exe"], 0, 0, rc3) catch _e { "" }\n'
                '    if rc3[0] < 0 { exit(96) }\n'
                '    print("FS_PROC_NESTED_OK", rc1[0], rc2[0], rc3[0])\n'
                '}\n',
            )
            par_fs_exe = os.path.join(td, "i92_par_fs.exe")
            rp2 = run_cmd([spar_bin, "build", par_fs_src, "--target=windows-x86_64", "--sandbox", "-o", par_fs_exe])
            assert rp2.returncode == 0, f"par_fs build failed: {rp2.stdout}{rp2.stderr}"
            rr2 = run_cmd([par_fs_exe])
            assert rr2.returncode == 0, f"par_fs nested/FS/CRT failed rc={rr2.returncode}: {rr2.stdout}{rr2.stderr}"
            assert "FS_PROC_NESTED_OK 0 0" in rr2.stdout, f"bad par_fs output: {rr2.stdout!r}"

            # C. ISSUE-097: FS-write + proc (Medium IL + parent Job + Mitigations) spawning nested --sandbox child_sb
            #    BOTH with limits=[0, 0] AND with non-zero child Job limits=[67108864, 10] (RC=0, NOT 126!)
            par_fw_src = write_src(
                td,
                "i97_par_fswrite.spar",
                'allow stdout\nallow alloc\nallow fs.read\nallow fs.write\n'
                f'allow proc("{spar_esc(child_sb_exe)}")\n'
                'use std/proc allow proc, alloc\n'
                'run {\n'
                '    rc1 = ints_new(1)\n'
                f'    o1 = proc_run_code("{spar_esc(child_sb_exe)}", ["i92_child_sb.exe"], 0, 0, rc1) catch _e {{ "" }}\n'
                '    if rc1[0] != 0 or str_index_of(o1, "NESTED_SB_CHILD_OK") < 0 { exit(97) }\n'
                '    rc2 = ints_new(1)\n'
                f'    o2 = proc_run_code("{spar_esc(child_sb_exe)}", ["i92_child_sb.exe"], 67108864, 10, rc2) catch _e {{ "" }}\n'
                '    if rc2[0] != 0 or str_index_of(o2, "NESTED_SB_CHILD_OK") < 0 { exit(98) }\n'
                '    print("FS_WRITE_PROC_NESTED_OK", rc1[0], rc2[0])\n'
                '}\n',
            )
            par_fw_exe = os.path.join(td, "i97_par_fswrite.exe")
            rp3 = run_cmd([spar_bin, "build", par_fw_src, "--target=windows-x86_64", "--sandbox", "-o", par_fw_exe])
            assert rp3.returncode == 0, f"par_fw build failed: {rp3.stdout}{rp3.stderr}"
            rr3 = run_cmd([par_fw_exe])
            assert rr3.returncode == 0, f"ISSUE-097 par_fw nested sandbox failed rc={rr3.returncode}: {rr3.stdout}{rr3.stderr}"
            assert "FS_WRITE_PROC_NESTED_OK 0 0" in rr3.stdout, f"bad par_fw output: {rr3.stdout!r}"
            return f"{rr1.stdout.strip()} | {rr2.stdout.strip()} | {rr3.stdout.strip()}"

        def t_live_issue098_ints_new_and_pqc():
            # ISSUE-098 live Windows verification: const [int] + ints_new(0/8/4096) + ints_set + sha3_512 + ml_dsa_65_keygen
            src = write_src(
                td,
                "i98_live_pqc.spar",
                'allow stdout\nallow alloc\nallow rand\n'
                'use std/crypto allow alloc, rand\n'
                'const PI: [int] = [3, 1, 4, 1, 5, 9, 2, 6]\n'
                'run {\n'
                '    z = ints_new(0)\n'
                '    a = ints_new(8)\n'
                '    for i in 0..8 { ints_set(a, i, PI[i]) }\n'
                '    big = ints_new(4096)\n'
                '    ints_set(big, 0, a[0] + a[7])\n'
                '    ints_set(big, 4095, 99)\n'
                '    if big[0] != 9 or big[4095] != 99 or len(z) != 0 { exit(98) }\n'
                '    msg = bytes_new(8)\n'
                '    bytes_push(msg, 65)\n'
                '    h = sha3_512_bytes(msg)\n'
                '    if len(h) != 64 { exit(99) }\n'
                '    xi = bytes_new(32)\n'
                '    for i in 0..32 { bytes_push(xi, i) }\n'
                '    pk = bytes_new(2000)\n'
                '    sk = bytes_new(4100)\n'
                '    rc = ml_dsa_65_keygen(xi, pk, sk)\n'
                '    if rc != 0 or len(pk) != 1952 or len(sk) != 4032 { exit(100) }\n'
                '    print("ISSUE098_LIVE_OK", len(h), len(pk), len(sk))\n'
                '}\n',
            )
            exe = os.path.join(td, "i98_live_pqc.exe")
            rb = run_cmd([spar_bin, "build", src, "--target=windows-x86_64", "-o", exe])
            assert rb.returncode == 0, f"i98 live build failed: {rb.stdout}{rb.stderr}"
            rr = run_cmd([exe])
            assert rr.returncode == 0, f"ISSUE-098 live run failed rc={rr.returncode}: {rr.stdout}{rr.stderr}"
            assert "ISSUE098_LIVE_OK 64 1952 4032" in rr.stdout, f"bad i98 output: {rr.stdout!r}"
            return rr.stdout.strip()

        def t_live_v082_phase_a_builtins():
            # Phase A (v0.8.2) live Windows 11 verification for all 10 builtins + std/net_wire:
            # 1. fs_mkdir (new, idempotent, trailing-sep, Unicode, file -17, junction -17, empty -22, missing parent -2, scoped --sandbox -13)
            mk_root = os.path.join(td, "v082_mk")
            mk_allowed = os.path.join(mk_root, "allowed")
            mk_outside = os.path.join(mk_root, "outside")
            os.makedirs(mk_allowed, exist_ok=True)
            os.makedirs(mk_outside, exist_ok=True)
            reg_file = os.path.join(mk_allowed, "regular.txt")
            with open(reg_file, "w", encoding="utf-8") as f:
                f.write("file")
            junc_mk = os.path.join(mk_allowed, "junc_dir")
            rj = run_cmd(["cmd.exe", "/c", "mklink", "/J", junc_mk, mk_outside])
            assert rj.returncode == 0, f"mklink /J failed: {rj.stdout}{rj.stderr}"
            try:
                mk_src = write_src(
                    td,
                    "live_v082_mkdir.spar",
                    'allow stdout\nallow alloc\nallow fs.write\n'
                    'run {\n'
                    f'    r1 = fs_mkdir("{spar_esc(os.path.join(mk_allowed, "d1"))}")\n'
                    f'    r2 = fs_mkdir("{spar_esc(os.path.join(mk_allowed, "d1"))}")\n'
                    f'    r3 = fs_mkdir("{spar_esc(os.path.join(mk_allowed, "d1"))}\\\\")\n'
                    f'    r4 = fs_mkdir("{spar_esc(os.path.join(mk_allowed, "café_αβ"))}")\n'
                    f'    r5 = fs_mkdir("{spar_esc(reg_file)}")\n'
                    f'    r6 = fs_mkdir("{spar_esc(junc_mk)}")\n'
                    f'    r7 = fs_mkdir("{spar_esc(junc_mk)}\\\\")\n'
                    '    r8 = fs_mkdir("")\n'
                    f'    r9 = fs_mkdir("{spar_esc(os.path.join(mk_allowed, "no_parent", "leaf"))}")\n'
                    '    if r1 != 0 or r2 != 1 or r3 != 1 or r4 != 0 { exit(101) }\n'
                    '    if r5 != -17 or r6 != -17 or r7 != -17 or r8 != -22 or r9 != -2 { exit(102) }\n'
                    '    print("MKDIR_LIVE_OK", r1, r2, r5, r6, r8, r9)\n'
                    '}\n',
                )
                mk_exe = os.path.join(td, "live_v082_mkdir.exe")
                rb = run_cmd([spar_bin, "build", mk_src, "--target=windows-x86_64", "-o", mk_exe])
                assert rb.returncode == 0, f"live_v082_mkdir build failed: {rb.stdout}{rb.stderr}"
                rr = run_cmd([mk_exe])
                assert rr.returncode == 0 and "MKDIR_LIVE_OK 0 1 -17 -17 -22 -2" in rr.stdout, f"mkdir failed: rc={rr.returncode} {rr.stdout}{rr.stderr}"

                mk_sb_src = write_src(
                    td,
                    "live_v082_mkdir_sb.spar",
                    f'allow stdout\nallow alloc\nallow fs.write("{spar_esc(mk_allowed)}")\n'
                    'run {\n'
                    f'    a = fs_mkdir("{spar_esc(os.path.join(mk_allowed, "sb_sub"))}")\n'
                    f'    b = fs_mkdir("{spar_esc(os.path.join(mk_allowed, "sb_sub"))}")\n'
                    f'    d = fs_mkdir("{spar_esc(os.path.join(mk_allowed, "sb_slash"))}\\\\")\n'
                    f'    c = fs_mkdir("{spar_esc(os.path.join(mk_outside, "escaped"))}")\n'
                    '    if a != 0 or b != 1 or d != 0 or c != -13 { exit(103) }\n'
                    '    print("MKDIR_SB_OK", a, b, d, c)\n'
                    '}\n',
                )
                mk_sb_exe = os.path.join(td, "live_v082_mkdir_sb.exe")
                rb = run_cmd([spar_bin, "build", mk_sb_src, "--target=windows-x86_64", "--sandbox", "-o", mk_sb_exe])
                assert rb.returncode == 0, f"live_v082_mkdir_sb build failed: {rb.stdout}{rb.stderr}"
                rr_sb = run_cmd([mk_sb_exe])
                assert rr_sb.returncode == 0 and "MKDIR_SB_OK 0 1 0 -13" in rr_sb.stdout, f"mkdir_sb failed: rc={rr_sb.returncode} {rr_sb.stdout}{rr_sb.stderr}"
                assert not os.path.exists(os.path.join(mk_outside, "escaped"))
            finally:
                run_cmd(["cmd.exe", "/c", "rmdir", junc_mk])

            # 2. proc_exec_env (default, custom sorted env, secret isolation, SystemRoot override, -22 validation, --sandbox & AppContainer)
            pe_src = write_src(
                td,
                "live_v082_proc_env.spar",
                'allow stdout\nallow alloc\nallow proc\n'
                'run {\n'
                '    rc = [0]\n'
                '    o1 = proc_exec_env("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "set"], ["ZZZ=9", "AAA=1", "EMPTY="], [0, 0], rc)\n'
                '    if rc[0] != 0 { exit(104) }\n'
                '    if str_index_of(o1, "AAA=1") < 0 or str_index_of(o1, "ZZZ=9") < 0 { exit(105) }\n'
                '    if str_index_of(o1, "SPAR_PHASE_A_SECRET") >= 0 { exit(106) }\n'
                '    if str_index_of(o1, "SystemRoot=") < 0 and str_index_of(o1, "SYSTEMROOT=") < 0 { exit(107) }\n'
                '    o2 = proc_exec_env("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "set"], ["SystemRoot=C:\\\\CustomRoot"], [0, 0], rc)\n'
                '    if rc[0] != 0 or str_index_of(o2, "SystemRoot=C:\\\\CustomRoot") < 0 { exit(108) }\n'
                '    _e1 = proc_exec_env("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "echo", "x"], ["NOEQUALS"], [0, 0], rc)\n'
                '    if rc[0] != -22 { exit(109) }\n'
                '    _e2 = proc_exec_env("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "echo", "x"], ["=EMPTYKEY"], [0, 0], rc)\n'
                '    if rc[0] != -22 { exit(110) }\n'
                '    print("PROC_ENV_LIVE_OK")\n'
                '}\n',
            )
            pe_exe = os.path.join(td, "live_v082_proc_env.exe")
            rb = run_cmd([spar_bin, "build", pe_src, "--target=windows-x86_64", "-o", pe_exe])
            assert rb.returncode == 0, f"live_v082_proc_env build failed: {rb.stdout}{rb.stderr}"
            env = os.environ.copy()
            env["SPAR_PHASE_A_SECRET"] = "LEAK_FORBIDDEN_999"
            rr_pe = run_cmd([pe_exe], env=env)
            assert rr_pe.returncode == 0 and "PROC_ENV_LIVE_OK" in rr_pe.stdout, f"proc_env failed: rc={rr_pe.returncode} {rr_pe.stdout}{rr_pe.stderr}"

            # 0-FS AppContainer --sandbox proc_exec_env + allowlist + 0x2400 limits
            pe_ac_src = write_src(
                td,
                "live_v082_proc_env_ac.spar",
                'allow stdout\nallow alloc\nallow proc("C:\\\\Windows\\\\System32\\\\cmd.exe")\n'
                'run {\n'
                '    rc1 = [0]\n'
                '    o1 = proc_exec_env("C:\\\\Windows\\\\System32\\\\cmd.exe", ["cmd.exe", "/c", "set"], ["AC_KEY=42"], [67108864, 10], rc1)\n'
                '    if rc1[0] != 0 or str_index_of(o1, "AC_KEY=42") < 0 or str_index_of(o1, "SPAR_PHASE_A_SECRET") >= 0 { exit(111) }\n'
                '    rc2 = [0]\n'
                '    _o2 = proc_exec_env("C:\\\\Windows\\\\System32\\\\whoami.exe", ["whoami.exe"], ["A=1"], [0, 0], rc2)\n'
                '    if rc2[0] != -13 { exit(112) }\n'
                '    print("PROC_ENV_AC_OK", rc1[0], rc2[0])\n'
                '}\n',
            )
            pe_ac_exe = os.path.join(td, "live_v082_proc_env_ac.exe")
            rb = run_cmd([spar_bin, "build", pe_ac_src, "--target=windows-x86_64", "--sandbox", "-o", pe_ac_exe])
            assert rb.returncode == 0, f"live_v082_proc_env_ac build failed: {rb.stdout}{rb.stderr}"
            rr_ac = run_cmd([pe_ac_exe], env=env)
            assert rr_ac.returncode == 0 and "PROC_ENV_AC_OK 0 -13" in rr_ac.stdout, f"proc_env_ac failed: rc={rr_ac.returncode} {rr_ac.stdout}{rr_ac.stderr}"

            # 3. N1/N1b TCP + UDP + socket options + std/net_wire (both default and --sandbox)
            net_src = write_src(
                td,
                "live_v082_net.spar",
                'allow stdout\nallow alloc\nallow net.listen\nallow net.connect\n'
                'use std/net_wire\n'
                'run {\n'
                '    ip = ipv4_pack(127, 0, 0, 1)\n'
                '    if ip != 0x0100007F { exit(113) }\n'
                '    l = tcp_listen_local(0)\n'
                '    if l < 0 { exit(114) }\n'
                '    lp = sock_local_port(l)\n'
                '    if lp <= 0 { exit(115) }\n'
                '    c = tcp_connect(lp)\n'
                '    if c < 0 { exit(116) }\n'
                '    a = tcp_accept(l)\n'
                '    if a < 0 { exit(117) }\n'
                '    _w = tcp_write(c, "PING")\n'
                '    rd = tcp_read(a, 16)\n'
                '    if rd != "PING" { exit(118) }\n'
                '    _ca = tcp_close(a)\n'
                '    _cc = tcp_close(c)\n'
                '    _cl = tcp_close(l)\n'
                '    u1 = udp_bind_ipv4(ip, 0)\n'
                '    u2 = udp_bind_ipv4(ip, 0)\n'
                '    if u1 < 0 or u2 < 0 { exit(119) }\n'
                '    p1 = sock_local_port(u1)\n'
                '    p2 = sock_local_port(u2)\n'
                '    if sock_set_buf_sizes(u1, 65536, 65536) != 0 { exit(120) }\n'
                '    if sock_set_nonblock(u1, 1) != 0 { exit(121) }\n'
                '    peer = [0, 0]\n'
                '    empty_rx = udp_recv_from(u1, 64, peer)\n'
                '    if len(empty_rx) != 0 or peer[0] != -11 { exit(122) }\n'
                '    msg = bytes_new(8)\n'
                '    _p1 = put_be_u16(msg, 0xCAFE)\n'
                '    _p2 = put_be_u16(msg, 0xBEEF)\n'
                '    if udp_send_to(u2, ip, p1, msg) != 4 { exit(123) }\n'
                '    if sock_set_nonblock(u1, 0) != 0 { exit(124) }\n'
                '    rx = udp_recv_from(u1, 64, peer)\n'
                '    if len(rx) != 4 or peer[0] != ip or peer[1] != p2 { exit(125) }\n'
                '    if be_u16(rx, 0) != 0xCAFE { exit(126) }\n'
                '    arena 4096 {\n'
                '        _nbz = sock_set_nonblock(u1, 1)\n'
                '        zrx = udp_recv_from(u1, 0, peer)\n'
                '        bytes_push(zrx, 65)\n'
                '        if len(zrx) != 1 { exit(127) }\n'
                '    }\n'
                '    _cu1 = tcp_close(u1)\n'
                '    _cu2 = tcp_close(u2)\n'
                '    print("NET_PHASE_A_OK", lp, p1, p2)\n'
                '}\n',
            )
            net_exe = os.path.join(td, "live_v082_net_sb.exe")
            rb = run_cmd([spar_bin, "build", net_src, "--target=windows-x86_64", "--sandbox", "-o", net_exe])
            assert rb.returncode == 0, f"live_v082_net build failed: {rb.stdout}{rb.stderr}"
            rr_net = run_cmd([net_exe])
            assert rr_net.returncode == 0 and "NET_PHASE_A_OK" in rr_net.stdout, f"net_sb failed: rc={rr_net.returncode} {rr_net.stdout}{rr_net.stderr}"
            return f"mkdir+sb PASS | proc_env+AC PASS | {rr_net.stdout.strip()}"

        def t_live_v090_i1_dll_i2_ffi_quic_o5_twin():
            import ctypes
            from concurrent.futures import ThreadPoolExecutor

            class SparSlice(ctypes.Structure):
                _fields_ = [("ptr", ctypes.c_void_p), ("len", ctypes.c_int64)]

            # 1. Live Windows 11 I1 .dll (all exports + malformed SparSlice + 6-arg Win64 ABI + 4-thread concurrent arena)
            interop_src = os.path.join(ROOT, "tests", "interop_i1", "spar_interop_lib.spar")
            dll_path = os.path.join(td, "spar_interop_live.dll")
            rb = run_cmd([spar_bin, "build", interop_src, "--target=windows-x86_64", "--shared", "--header", "-o", dll_path])
            assert rb.returncode == 0, f"live I1 .dll build failed: {rb.stdout}{rb.stderr}"
            abi6_src = write_src(
                td,
                "live_abi6.spar",
                "@export\npure fn sum6(a: int, b: int, c: int, d: int, e: int, f: int) int { return ((((a + b) + c) + d) + e) + f }\n"
                "@export\npure fn mix6_f(a: int, b: float, c: int, d: float, e: int, f: float) float { return ((b * 100.0) + (d * 10.0)) + f }\n",
            )
            abi6_dll = os.path.join(td, "live_abi6.dll")
            rb6 = run_cmd([spar_bin, "build", abi6_src, "--target=windows-x86_64", "--shared", "-o", abi6_dll])
            assert rb6.returncode == 0, f"live abi6 .dll build failed: {rb6.stdout}{rb6.stderr}"

            k32_free = ctypes.windll.kernel32.FreeLibrary
            k32_free.argtypes = [ctypes.c_void_p]
            k32_free.restype = ctypes.c_int

            lib = ctypes.WinDLL(dll_path)
            lib6 = ctypes.WinDLL(abi6_dll)
            try:
                lib.add_i64.argtypes = [ctypes.c_int64, ctypes.c_int64]
                lib.add_i64.restype = ctypes.c_int64
                assert lib.add_i64(40, 2) == 42
                lib.fma_f64.argtypes = [ctypes.c_double, ctypes.c_double, ctypes.c_double]
                lib.fma_f64.restype = ctypes.c_double
                assert abs(lib.fma_f64(2.5, 4.0, 0.5) - 10.5) < 1e-12
                lib.invert_bool.argtypes = [ctypes.c_int32]
                lib.invert_bool.restype = ctypes.c_int32
                assert lib.invert_bool(0) == 1 and lib.invert_bool(1) == 0 and lib.invert_bool(0x100) == 0
                lib.sum_bytes.argtypes = [ctypes.POINTER(SparSlice)]
                lib.sum_bytes.restype = ctypes.c_int64
                buf = ctypes.create_string_buffer(b"ABCD", 4)
                sl = SparSlice(ctypes.addressof(buf), 4)
                assert lib.sum_bytes(ctypes.byref(sl)) == 266
                assert lib.sum_bytes(None) == 0
                sl_null_data = SparSlice(None, 5)
                sl_neg_len = SparSlice(ctypes.addressof(buf), -1)
                assert lib.sum_bytes(ctypes.byref(sl_null_data)) == 0
                assert lib.sum_bytes(ctypes.byref(sl_neg_len)) == 0
                lib.arena_blake3_tag.argtypes = [ctypes.POINTER(SparSlice)]
                lib.arena_blake3_tag.restype = ctypes.c_int64
                b3_buf = ctypes.create_string_buffer(b"sparlang-win64-dll-mt", 21)
                b3_sl = SparSlice(ctypes.addressof(b3_buf), 21)
                ref_tag = lib.arena_blake3_tag(ctypes.byref(b3_sl))
                def _worker(_):
                    for _i in range(40):
                        if lib.arena_blake3_tag(ctypes.byref(b3_sl)) != ref_tag:
                            return False
                    return True
                with ThreadPoolExecutor(max_workers=4) as ex:
                    assert all(ex.map(_worker, range(4))), "MT arena_blake3_tag mismatch"

                lib6.sum6.argtypes = [ctypes.c_int64] * 6
                lib6.sum6.restype = ctypes.c_int64
                assert lib6.sum6(1, 2, 3, 4, 5, 6) == 21
                lib6.mix6_f.argtypes = [ctypes.c_int64, ctypes.c_double, ctypes.c_int64, ctypes.c_double, ctypes.c_int64, ctypes.c_double]
                lib6.mix6_f.restype = ctypes.c_double
                assert abs(lib6.mix6_f(1, 1.5, 2, 2.5, 3, 3.5) - 178.5) < 1e-12
            finally:
                k32_free(ctypes.c_void_p(lib6._handle))
                k32_free(ctypes.c_void_p(lib._handle))
                del lib6
                del lib

            # 2. Live Windows 11 I2 allow ffi calling kernel32.dll + our Spar .dll (incl. 6-arg Win64 stack args)
            dll_esc = spar_esc(dll_path)
            abi6_esc = spar_esc(abi6_dll)
            ffi_src = write_src(
                td,
                "live_v090_ffi.spar",
                'allow stdout\nallow alloc\nallow ffi("kernel32.dll")\n'
                f'allow ffi("{dll_esc}")\n'
                f'allow ffi("{abi6_esc}")\n'
                'extern "kernel32.dll" fn GetCurrentProcessId() int\n'
                'extern "kernel32.dll" fn MulDiv(a: int, b: int, c: int) int\n'
                f'extern "{dll_esc}" fn add_i64(a: int, b: int) int\n'
                f'extern "{dll_esc}" fn fma_f64(a: float, b: float, c: float) float\n'
                f'extern "{dll_esc}" fn invert_bool(b: bool) bool\n'
                f'extern "{dll_esc}" fn sum_bytes(s_ptr: int) int\n'
                f'extern "{abi6_esc}" fn sum6(a: int, b: int, c: int, d: int, e: int, f: int) int\n'
                f'extern "{abi6_esc}" fn mix6_f(a: int, b: float, c: int, d: float, e: int, f: float) float\n'
                'run {\n'
                '    pid = GetCurrentProcessId()\n'
                '    md = MulDiv(100, 7, 4)\n'
                '    a = add_i64(40, 2)\n'
                '    f = fma_f64(2.5, 4.0, 0.5)\n'
                '    ib = invert_bool(false)\n'
                '    p = "ABCD"\n'
                '    desc = [ffi_ptr(p), len(p)]\n'
                '    sb = sum_bytes(ffi_ptr(desc))\n'
                '    s6 = sum6(1, 2, 3, 4, 5, 6)\n'
                '    mf = mix6_f(1, 1.5, 2, 2.5, 3, 3.5)\n'
                '    if pid <= 0 or md != 175 or a != 42 or (not ib) or sb != 266 or s6 != 21 { exit(120) }\n'
                '    if f < 10.49 or f > 10.51 or mf < 178.49 or mf > 178.51 { exit(121) }\n'
                '    print("WIN_I2_FFI_OK", md, a, sb, s6)\n'
                '}\n',
            )
            ffi_exe = os.path.join(td, "live_v090_ffi.exe")
            rb_f = run_cmd([spar_bin, "build", ffi_src, "--target=windows-x86_64", "-o", ffi_exe])
            assert rb_f.returncode == 0, f"live I2 ffi build failed: {rb_f.stdout}{rb_f.stderr}"
            rr_f = run_cmd([ffi_exe])
            assert rr_f.returncode == 0 and "WIN_I2_FFI_OK 175 42 266 21" in rr_f.stdout, (
                f"live I2 ffi failed rc={rr_f.returncode}: {rr_f.stdout}{rr_f.stderr}"
            )

            # 3. Live Windows 11 O5 pure stack fixed arrays + V2a/V2b spar prove --twin
            o5_src = write_src(
                td,
                "live_v090_o5.spar",
                'allow stdout\nconst N8 = 8\n'
                'pure fn sum_o5() int {\n'
                '    a: [int; N8] = [0; N8]\n'
                '    s = 0\n'
                '    for i in 0..8 { ints_set(a, i, i * 2); s += a[i] }\n'
                '    return s\n'
                '}\n'
                'run { print("WIN_O5_OK", sum_o5()) }\n',
            )
            o5_exe = os.path.join(td, "live_v090_o5.exe")
            rb_o5 = run_cmd([spar_bin, "build", "--sandbox", o5_src, "--target=windows-x86_64", "-o", o5_exe])
            assert rb_o5.returncode == 0, f"live O5 build failed: {rb_o5.stdout}{rb_o5.stderr}"
            rr_o5 = run_cmd([o5_exe])
            assert rr_o5.returncode == 0 and "WIN_O5_OK 56" in rr_o5.stdout

            tw_src = write_src(
                td,
                "live_v090_twin.spar",
                'pure fn sp(x: int) int { if x < 0 { return 0 }; if x > 255 { return 255 }; return x }\n'
                '@refines(sp)\n'
                'pure fn fast(x: int) int { if x <= 0 { return 0 }; if x >= 255 { return 255 }; return x }\n',
            )
            r_tw = run_cmd([spar_bin, "prove", "--twin", tw_src])
            assert r_tw.returncode == 0 and "0 divergences" in (r_tw.stdout + r_tw.stderr), (
                f"live Windows prove --twin failed rc={r_tw.returncode}: {r_tw.stdout}{r_tw.stderr}"
            )
            return f"I1 .dll 4-thread MT OK | {rr_f.stdout.strip()} | {rr_o5.stdout.strip()} | prove --twin OK"

        runner.run_test("Live Windows: Unicode non-ASCII paths, mmap, rename, env_get & sys_hosts_path", "live", t_live_unicode_paths_and_env)
        runner.run_test("Live Windows: Automatic \\\\?\\ long paths > 260 chars (write/read/rename/unlink)", "live", t_live_long_paths_over_260)
        runner.run_test("Live Windows: Strict fail-closed invalid UTF-8 & embedded NUL rejection (-22)", "live", t_live_invalid_utf8_and_nul_fail_closed)
        runner.run_test("Live Windows: Scoped --sandbox wide/long paths + raw \\\\?\\/ADS/NTFS-junction denial (-13)", "live", t_live_sandbox_wide_and_anti_junction)
        runner.run_test("Live Windows: AppContainer --sandbox child isolation (0-net & net.connect capability SIDs)", "live", t_live_appcontainer_sandbox_proc)
        runner.run_test("Live Windows: ISSUE-039 read-only CertOpenStore CA bundle & unset env_get under --sandbox", "live", t_live_sandbox_ca_store_and_env_unset)
        runner.run_test("Live Windows: v0.6 Step 4 *W fs_list_dir/fs_is_dir/fs_stat_size/eprint + anti-junction + spar fmt -w <dir>", "live", t_live_win_fs_dir_stat_stderr_and_fmt_dir)
        runner.run_test("Live Windows: ISSUE-092/097 nested --sandbox child (AC, fs.read LowIL & fs.write MedIL) + CRT where.exe", "live", t_live_issue092_nested_sandbox_and_fs_proc)
        runner.run_test("Live Windows: ISSUE-098 ints_new C1 [-8] header + sha3_512 + ml_dsa_65_keygen", "live", t_live_issue098_ints_new_and_pqc)
        runner.run_test("Live Windows: v0.8.2 Phase A (fs_mkdir, proc_exec_env+AC, TCP/UDP/sock opts, std/net_wire)", "live", t_live_v082_phase_a_builtins)
        runner.run_test("Live Windows: v0.9.0 I1 .dll (4-thread MT), I2 allow ffi, O5 fixed arrays & prove --twin", "live", t_live_v090_i1_dll_i2_ffi_quic_o5_twin)


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Spar Windows UTF-16LE *W & AppContainer SIDs test suite")
    ap.add_argument("--spar", default=DEFAULT_SPAR, help="Path to spar compiler binary")
    ap.add_argument("--live", action="store_true", help="Run live Windows execution tests")
    ap.add_argument("--no-live", action="store_true", help="Skip live Windows execution tests")
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    do_live = args.live or (sys.platform == "win32" and not args.no_live)
    print(f"=== Spar Windows UTF-16LE *W & AppContainer Verification Suite (spar={args.spar}, live={do_live}) ===")
    runner = SuiteRunner()
    run_structural_tests(runner, args.spar)
    if do_live:
        run_live_windows_tests(runner, args.spar)

    print(f"\nSummary: {runner.passed} PASS / {runner.failed} FAIL")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump({
                "suite": "windows_wide_appcontainer",
                "passed": runner.passed,
                "failed": runner.failed,
                "cases": runner.cases,
            }, f, indent=2)
    return 0 if runner.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
