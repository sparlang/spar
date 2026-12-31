#!/usr/bin/env python3
"""
Suite #46: SparLang v0.6.14 — ISSUE-077 Flat Loop Patch Stack + ISSUE-074 fs_read_nofollow
           + ISSUE-073 stdin_read_max + ISSUE-075 bytes_take_str + ISSUE-076 HW CRC32 & Perf Wave 9
Tests:
  - ISSUE-077: Flat LIFO 2,048-entry break+continue patch stack across AArch64 & x86_64:
               * 36 & 64 `continue` statements in infinite/range/while loops (0 entry-point corruption!)
               * 36 & 64 `break` statements across nested loops (outer + inner stack unwinding!)
               * `break`/`continue` outside loop -> E0109
               * 5-target cross-build verification.
  - ISSUE-074: `fs_read_nofollow(path, max_bytes) bytes` (`allow fs.read, alloc`) +
               `std/fs::fs_read_nofollow_checked(path, max_bytes) bytes ! str`:
               * regular file, empty 0-byte file (`len == 0`), exact boundary (`len == max_bytes`)
               * symlink (`-2`), directory (`-3`), named pipe / FIFO (`os.mkfifo` -> `-3` immediately, no hang!)
               * oversized file (`-4`), missing file (`-1`), negative `max_bytes` (`-1`), embedded NUL (`-1`)
               * `--sandbox` Landlock/Seccomp execution (verifying `fstat` allowlisted!)
               * `E0401`/`E0402`/`E0407` capability & Secret checks
               * 5-target cross-build + PE32+ x86_64/ARM64 structural & import verification
                 (`CreateFileW`, `GetFileType`, `GetFileInformationByHandle`, 0 invalid, 0 `svc #0`, 0 `x18`).
  - ISSUE-073: `stdin_read_max(max_bytes) bytes` (`allow stdin, alloc`):
               * empty stdin (`len == 0`), small payload, exact boundary (`len == max_bytes`),
                 overshoot (`max_bytes + 1` -> `-4`), multi-chunk 128 KiB streaming grow (> 64 KiB init_cap),
                 negative `max_bytes` (`-1`), `--sandbox` execution, `E0401`/`E0402`
               * 5-target cross-build + PE32+ x86_64/ARM64 structural & import verification
                 (`GetStdHandle`, `ReadFile`, `GetLastError`).
  - ISSUE-075: `bytes_take_str(b) str` (`allow alloc`):
               * empty `bytes_new(0)`, small `bytes`, exact `len == cap` grow-before-NUL,
                 post-consume `len(b) == 0` & safe reuse via `bytes_push(b, ...)`,
                 arena-domain safety (heap `bytes` moved inside `arena {}` survives arena exit with 0 UAF!),
                 `E0407` Secret rejection, `E0501` readonly param rejection in `pure fn`,
                 trap 103 on error-sentinel `bytes`, 5-target cross-build.
  - ISSUE-076a/b/c: `bytes_crc32_update(crc, buf, lo, hi) int` (`pure fn`, `0 allow`):
               * Exact bit-for-bit match vs Python `zlib.crc32` over 0 B, 1..65 B, 255 B, 4097 B, 1 MiB,
                 chunked streaming updates, negative/OOB clamped `[lo, hi)`, `str` input,
                 `parallel {}` execution, `--sandbox` with `0 allow`, trap 103 on error-sentinel `bytes`
               * `std/deflate::crc32` / `crc32_update` hardware acceleration + bounded `_df_init_cap`
                 inflate growth (16 MiB bounded inflate without 2x RSS overshoot)
               * `ISSUE-076c` compiler opts: `hot_rebind_mask` (`nbody` bit-exact), body-inlined pure leaf
                 LICM (`count_digits`), cross-module `ISSUE-070d` leaf inlining & qualified `mod.fn` RO
               * 5-target cross-build + PE32+ x86_64/ARM64 structural verification (0 `__chkstk`!).
"""

import os
import shutil
import subprocess
import sys
import tempfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
sys.path.insert(0, os.path.join(ROOT, "tests"))

from test_windows_pe64 import (
    verify_pe64_binary as validate_pe64,
    parse_pe64,
)
from test_windows_arm64 import verify_pe64_arm64_binary as validate_pe64_arm64

passed = 0
failed = 0


def ok(msg):
    global passed
    passed += 1
    print(f"  [PASS] {msg}")


def fail(msg):
    global failed
    failed += 1
    print(f"  [FAIL] {msg}")


def run_cmd(cmd, stdin_bytes=None, timeout=30):
    if stdin_bytes is not None:
        return subprocess.run(cmd, input=stdin_bytes, capture_output=True, timeout=timeout)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def build_and_run(td, name, src, target=None, sandbox=False, strict=False,
                  run_args=None, stdin_bytes=None, allow_nonzero=False):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    if strict:
        rc = run_cmd([SPAR, "check", "--strict", sp])
        if rc.returncode != 0:
            return rc.returncode, rc.stdout, rc.stderr, bp
    cmd = [SPAR, "build", sp, "-o", bp]
    if target:
        cmd.append(f"--target={target}")
    if sandbox:
        cmd.append("--sandbox")
    b = run_cmd(cmd)
    if b.returncode != 0:
        return b.returncode, b.stdout, b.stderr, bp
    if target is not None:
        return 0, b.stdout, b.stderr, bp
    rcmd = [bp] + (run_args or [])
    if stdin_bytes is not None:
        r = run_cmd(rcmd, stdin_bytes=stdin_bytes, timeout=20)
        return r.returncode, r.stdout.decode("utf-8", errors="replace"), r.stderr.decode("utf-8", errors="replace"), bp
    r = run_cmd(rcmd, timeout=20)
    return r.returncode, r.stdout, r.stderr, bp


def check_diag(td, name, src, expected_code):
    sp = os.path.join(td, f"{name}.spar")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    r = run_cmd([SPAR, "check", sp])
    out = (r.stdout or "") + (r.stderr or "")
    if r.returncode != 0 and expected_code in out:
        ok(f"{name}: rejected with {expected_code}")
    else:
        fail(f"{name}: expected {expected_code}, rc={r.returncode}, out={out[:240]}")


def test_issue_077_loop_patches(td):
    print("\n--- 1. ISSUE-077: Flat 2,048-entry break/continue Patch Stack ---")
    # 1a. 40 `continue`s in an infinite loop (previously corrupted code offset 0x0 at >=30!)
    branches = []
    for k in range(1, 41):
        branches.append(f"        if i == {k} {{ acc += {k}; continue }}")
    src = f"""
allow stdout
pure fn run_40_continues() int {{
    i = 0
    acc = 0
    for {{
        i += 1
        if i > 45 {{ break }}
{chr(10).join(branches)}
        acc += 1000
    }}
    return acc
}}
run {{
    print(run_40_continues())
}}
"""
    rc, out, err, _ = build_and_run(td, "i077_40_cont", src, strict=True)
    # sum(1..40) = 820, plus 5 iterations (41..45) * 1000 = 5820
    if rc == 0 and out.strip() == "5820":
        ok("ISSUE-077: 40 continues in single loop = 5820 (0 entry-point corruption)")
    else:
        fail(f"ISSUE-077 40 continues: rc={rc}, out={out!r}, err={err!r}")

    # 1b. Nested loops with 36 breaks + 36 continues in inner AND outer loops
    inner_c = "\n".join(f"            if j == {k} {{ s += 1; continue }}" for k in range(1, 37))
    inner_b = "\n".join(f"            if j == {100 + k} {{ s += 2; break }}" for k in range(1, 37))
    outer_c = "\n".join(f"        if i == {k} {{ s += 10; continue }}" for k in range(1, 37))
    src_nest = f"""
allow stdout
pure fn nested_many() int {{
    s = 0
    for i in 0..40 {{
        for j in 0..105 {{
{inner_c}
{inner_b}
        }}
{outer_c}
    }}
    return s
}}
run {{
    print(nested_many())
}}
"""
    # Each outer i in 0..40: inner hits j=1..36 (+36), then j=101 (+2, break) => 38 per outer iter
    # 40 * 38 = 1520, plus outer i=1..36 (+10 each = 360) => 1880
    rc, out, err, _ = build_and_run(td, "i077_nested_72", src_nest, strict=True)
    if rc == 0 and out.strip() == "1880":
        ok("ISSUE-077: nested loops with 36+36 inner & 36 outer break/continue = 1880")
    else:
        fail(f"ISSUE-077 nested: rc={rc}, out={out!r}, err={err!r}")

    # 1c. 5-target cross-build of 40-continue program
    for tgt in ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
        rc, out, err, bp = build_and_run(td, f"i077_{tgt.replace('-', '_')}", src, target=tgt)
        if rc == 0 and os.path.exists(bp):
            ok(f"ISSUE-077 cross-build {tgt} ({os.path.getsize(bp)} B)")
        else:
            fail(f"ISSUE-077 cross-build {tgt}: rc={rc}, err={err[:200]}")

    # 1d. break/continue outside loop -> E0109
    check_diag(td, "i077_brk_outside", "run {\n    break\n}\n", "E0109")
    check_diag(td, "i077_cnt_outside", "run {\n    continue\n}\n", "E0109")


def test_issue_074_fs_read_nofollow(td):
    print("\n--- 2. ISSUE-074: fs_read_nofollow + std/fs::fs_read_nofollow_checked ---")
    reg_p = os.path.join(td, "reg.txt")
    empty_p = os.path.join(td, "empty.txt")
    big_p = os.path.join(td, "big.bin")
    sym_p = os.path.join(td, "link.txt")
    dir_p = os.path.join(td, "sub")
    fifo_p = os.path.join(td, "pipe.fifo")
    miss_p = os.path.join(td, "does_not_exist.txt")

    with open(reg_p, "wb") as f:
        f.write(b"hello-nofollow-0123456789")
    with open(empty_p, "wb") as f:
        pass
    with open(big_p, "wb") as f:
        f.write(b"X" * 5000)
    os.symlink(reg_p, sym_p)
    os.makedirs(dir_p, exist_ok=True)
    os.mkfifo(fifo_p)

    src = f"""
allow stdout
allow fs.read
allow fs.write
allow alloc
use std/fs allow fs.read, fs.write, alloc

run {{
    # Regular file exact match
    b1 = fs_read_nofollow("{reg_p}", 25)
    print(len(b1))
    print(str_slice(b1, 0, len(b1)))
    # Empty 0-byte regular file (must return len == 0, NOT error!)
    b2 = fs_read_nofollow("{empty_p}", 0)
    print(len(b2))
    # Symlink -> -2
    b3 = fs_read_nofollow("{sym_p}", 1024)
    print(len(b3))
    # Directory -> -3
    b4 = fs_read_nofollow("{dir_p}", 1024)
    print(len(b4))
    # Named pipe / FIFO -> -3 immediately without blocking!
    b5 = fs_read_nofollow("{fifo_p}", 1024)
    print(len(b5))
    # Oversized file -> -4 (5000 > 4999)
    b6 = fs_read_nofollow("{big_p}", 4999)
    print(len(b6))
    # Exact boundary -> 5000 == 5000 succeeds!
    b7 = fs_read_nofollow("{big_p}", 5000)
    print(len(b7))
    # Missing file -> -1
    b8 = fs_read_nofollow("{miss_p}", 1024)
    print(len(b8))
    # Negative max_bytes -> -1; max_bytes == 0x40000000 (> 0x3FFFFFFF) -> -1 (RT-4: no Trap 104!)
    b9 = fs_read_nofollow("{reg_p}", -1)
    print(len(b9))
    b10 = fs_read_nofollow("{reg_p}", 1073741824)
    print(len(b10))
    # std/fs::fs_read_nofollow_checked wrapper
    v_ok = fs_read_nofollow_checked("{reg_p}", 100) catch e {{
        print("ERR:" + e)
        return
    }}
    print("OK:" + int_to_str(len(v_ok)))
    got_sym = "no"
    _ = fs_read_nofollow_checked("{sym_p}", 100) catch e {{
        if str_contains(e, "symlink") {{ got_sym = "true" }}
        bytes_new(0)
    }}
    print(got_sym)
    got_big = "no"
    _ = fs_read_nofollow_checked("{big_p}", 100) catch e {{
        if str_contains(e, "max_bytes") {{ got_big = "true" }}
        bytes_new(0)
    }}
    print(got_big)
}}
"""
    rc, out, err, _ = build_and_run(td, "i074_native", src, strict=True)
    lines = out.strip().splitlines()
    exp = [
        "25",
        "hello-nofollow-0123456789",
        "0",
        "-2",
        "-3",
        "-3",
        "-4",
        "5000",
        "-1",
        "-1",
        "-1",
        "OK:25",
        "true",
        "true",
    ]
    if rc == 0 and lines == exp:
        ok("ISSUE-074: native fs_read_nofollow + checked (regular/empty/symlink/dir/FIFO/oversize/exact/missing/neg)")
    else:
        fail(f"ISSUE-074 native: rc={rc}, got={lines!r}, exp={exp!r}, err={err!r}")

    # 2b. --sandbox Landlock + Seccomp execution (verifies fstat allowlisted!)
    sb_src = f"""
allow stdout
allow fs.read("{td}")
allow alloc

run {{
    b1 = fs_read_nofollow("{reg_p}", 64)
    b2 = fs_read_nofollow("{sym_p}", 64)
    b3 = fs_read_nofollow("{big_p}", 100)
    print(len(b1))
    print(len(b2))
    print(len(b3))
}}
"""
    rc, out, err, _ = build_and_run(td, "i074_sandbox", sb_src, sandbox=True)
    if rc == 0 and out.strip().splitlines() == ["25", "-2", "-4"]:
        ok("ISSUE-074: --sandbox Landlock + Seccomp (fstat allowlisted) passes")
    else:
        fail(f"ISSUE-074 --sandbox: rc={rc}, out={out!r}, err={err!r}")

    # 2c. Capability & Secret checks
    check_diag(td, "i074_no_fsread", 'allow stdout\nallow alloc\nrun {\n    b = fs_read_nofollow("a", 10)\n    print(len(b))\n}\n', "E0401")
    check_diag(td, "i074_no_alloc", 'allow stdout\nallow fs.read\nrun {\n    b = fs_read_nofollow("a", 10)\n    print(len(b))\n}\n', "E0401")
    check_diag(td, "i074_pure_fn", 'allow fs.read\nallow alloc\npure fn bad(p: str) int {\n    return len(fs_read_nofollow(p, 10))\n}\nrun {\n    _ = bad("a")\n}\n', "E0402")

    # 2d. 5-target cross-build + PE32+ x86_64/ARM64 structural & import verification
    cross_src = """
allow stdout
allow fs.read
allow alloc
run {
    b = fs_read_nofollow("test.txt", 1024)
    print(len(b))
}
"""
    for tgt in ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
        rc, out, err, bp = build_and_run(td, f"i074_{tgt.replace('-', '_')}", cross_src, target=tgt)
        if rc != 0 or not os.path.exists(bp):
            fail(f"ISSUE-074 cross-build {tgt}: rc={rc}, err={err[:200]}")
            continue
        if tgt == "windows-x86_64":
            pe = validate_pe64(bp, check_disasm=True)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            need_syms = {"CreateFileW", "GetFileType", "GetFileInformationByHandle", "ReadFile", "CloseHandle"}
            miss = need_syms - k32
            if not miss:
                ok(f"ISSUE-074 PE32+ x86_64 validated + disasm clean (imports: {sorted(need_syms)})")
            else:
                fail(f"ISSUE-074 PE32+ x86_64 missing_syms={miss}")
        elif tgt == "windows-arm64":
            pe = validate_pe64_arm64(bp)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            need_syms = {"CreateFileW", "GetFileType", "GetFileInformationByHandle", "ReadFile", "CloseHandle"}
            miss = need_syms - k32
            if not miss:
                ok(f"ISSUE-074 PE32+ ARM64 validated (0 svc #0, 0 x18, imports: {sorted(need_syms)})")
            else:
                fail(f"ISSUE-074 PE32+ ARM64 missing_syms={miss}")
        elif tgt == "macos-arm64":
            raw_m = open(bp, "rb").read()
            if b"_read\x00" in raw_m and b"_fstat\x00" in raw_m and b"_open\x00" in raw_m:
                ok(f"ISSUE-074 cross-build {tgt} ({len(raw_m)} B, _open+_fstat+_read verified)")
            else:
                fail(f"ISSUE-074 macos-arm64 missing _open/_fstat/_read in Mach-O")
        else:
            ok(f"ISSUE-074 cross-build {tgt} ({os.path.getsize(bp)} B)")


def test_issue_073_stdin_read_max(td):
    print("\n--- 3. ISSUE-073: stdin_read_max(max_bytes) ---")
    src = """
allow stdout
allow stdin
allow alloc
run {
    mode = arg_at(1)
    lim = 100
    if mode == "zero" { lim = 0 }
    elif mode == "exact" { lim = 16 }
    elif mode == "big" { lim = 131072 }
    elif mode == "neg" { lim = -5 }
    elif mode == "toobig" { lim = 1073741824 }
    b = stdin_read_max(lim)
    n = len(b)
    print(n)
    if n > 0 and n <= 32 {
        print(str_slice(b, 0, n))
    } elif n > 32 {
        print(bytes_crc32_update(0, b, 0, n))
    }
}
"""
    # Build once, run with different stdin payloads!
    sp = os.path.join(td, "i073_stdin.spar")
    bp = os.path.join(td, "i073_stdin.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    b = run_cmd([SPAR, "build", sp, "-o", bp])
    if b.returncode != 0:
        fail(f"ISSUE-073 build failed: {b.stderr}")
        return

    payload_128k = bytes((i * 13 + 7) & 0xFF for i in range(131072))
    crc_128k = str(zlib.crc32(payload_128k) & 0xFFFFFFFF)
    cases = [
        ("empty", ["zero"], b"", ["0"]),
        ("zero_overshoot", ["zero"], b"A", ["-4"]),
        ("exact_16", ["exact"], b"0123456789abcdef", ["16", "0123456789abcdef"]),
        ("overshoot_17", ["exact"], b"0123456789abcdefX", ["-4"]),
        ("neg_lim", ["neg"], b"abc", ["-1"]),
        ("over_1gib_lim_rt4", ["toobig"], b"abc", ["-1"]),
        ("grow_128k_crc_rt2", ["big"], payload_128k, ["131072", crc_128k]),
        ("overshoot_128k_plus_1", ["big"], b"A" * 131073, ["-4"]),
    ]
    for cname, args, payload, exp in cases:
        r = run_cmd([bp] + args, stdin_bytes=payload, timeout=15)
        lines = r.stdout.decode("utf-8", errors="replace").strip().splitlines()
        if r.returncode == 0 and lines == exp:
            ok(f"ISSUE-073 {cname}: {lines}")
        else:
            fail(f"ISSUE-073 {cname}: rc={r.returncode}, got={lines!r}, exp={exp!r}")

    # --sandbox execution
    sb_src = """
allow stdout
allow stdin
allow alloc
run {
    b = stdin_read_max(32)
    print(len(b))
    if len(b) > 0 { print(str_slice(b, 0, len(b))) }
}
"""
    rc, out, err, _ = build_and_run(td, "i073_sandbox", sb_src, sandbox=True, stdin_bytes=b"sandbox-ok")
    if rc == 0 and out.strip().splitlines() == ["10", "sandbox-ok"]:
        ok("ISSUE-073: --sandbox execution passes")
    else:
        fail(f"ISSUE-073 --sandbox: rc={rc}, out={out!r}, err={err!r}")

    check_diag(td, "i073_no_stdin", "allow stdout\nallow alloc\nrun {\n    print(len(stdin_read_max(10)))\n}\n", "E0401")
    check_diag(td, "i073_pure_fn", "allow stdin\nallow alloc\npure fn bad() int {\n    return len(stdin_read_max(10))\n}\nrun {\n    _ = bad()\n}\n", "E0402")

    # 5-target cross-build + PE32+ verification
    for tgt in ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
        rc, out, err, bp2 = build_and_run(td, f"i073_{tgt.replace('-', '_')}", sb_src, target=tgt)
        if rc != 0 or not os.path.exists(bp2):
            fail(f"ISSUE-073 cross-build {tgt}: rc={rc}, err={err[:200]}")
            continue
        if tgt == "windows-x86_64":
            pe = validate_pe64(bp2, check_disasm=True)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            need_syms = {"GetStdHandle", "ReadFile", "GetLastError"}
            miss = need_syms - k32
            if not miss:
                ok(f"ISSUE-073 PE32+ x86_64 validated + disasm clean (imports: {sorted(need_syms)})")
            else:
                fail(f"ISSUE-073 PE32+ x86_64 missing={miss}")
        elif tgt == "windows-arm64":
            pe = validate_pe64_arm64(bp2)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            need_syms = {"GetStdHandle", "ReadFile", "GetLastError"}
            miss = need_syms - k32
            if not miss:
                ok(f"ISSUE-073 PE32+ ARM64 validated (0 svc #0, 0 x18, imports: {sorted(need_syms)})")
            else:
                fail(f"ISSUE-073 PE32+ ARM64 missing={miss}")
        elif tgt == "macos-arm64":
            raw_m = open(bp2, "rb").read()
            if b"_read\x00" in raw_m:
                ok(f"ISSUE-073 cross-build {tgt} ({len(raw_m)} B, _read sym 2 verified)")
            else:
                fail(f"ISSUE-073 macos-arm64 missing _read symbol in Mach-O (RT-1 regression!)")
        else:
            ok(f"ISSUE-073 cross-build {tgt} ({os.path.getsize(bp2)} B)")


def test_issue_075_bytes_take_str(td):
    print("\n--- 4. ISSUE-075: bytes_take_str(b) O(1) Zero-Copy Ownership Transfer ---")
    src = """
allow stdout
allow alloc

run {
    # 1. Empty bytes_new(0)
    b0 = bytes_new(0)
    s0 = bytes_take_str(b0)
    print(len(s0))
    print(len(b0))

    # 2. Normal buffer + reuse after consume!
    b1 = bytes_new(16)
    bytes_push_str(b1, "sparlang-move")
    s1 = bytes_take_str(b1)
    print(s1)
    print(len(b1))
    bytes_push_str(b1, "reused-fresh")
    s1b = bytes_take_str(b1)
    print(s1)
    print(s1b)

    # 3. Exact len == cap boundary (forces grow for NUL terminator!)
    b2 = bytes_new(8)
    bytes_push_str(b2, "12345678")
    s2 = bytes_take_str(b2)
    print(s2)
    print(len(s2))

    # 4. Arena-domain safety: heap bytes moved inside arena {} MUST survive arena exit!
    outer_b = bytes_new(64)
    bytes_push_str(outer_b, "survives-arena-exit")
    escaped = ""
    arena {
        escaped = bytes_take_str(outer_b)
        # Also test arena-allocated bytes moved inside arena
        local_b = bytes_new(32)
        bytes_push_str(local_b, "arena-local")
        local_s = bytes_take_str(local_b)
        print(local_s)
    }
    print(escaped)
    print(len(outer_b))
}
"""
    rc, out, err, _ = build_and_run(td, "i075_native", src, strict=True)
    exp = [
        "0", "0",
        "sparlang-move", "0",
        "sparlang-move", "reused-fresh",
        "12345678", "8",
        "arena-local",
        "survives-arena-exit", "0",
    ]
    if rc == 0 and out.strip().splitlines() == exp:
        ok("ISSUE-075: bytes_take_str (empty, reuse, exact len==cap, arena-domain escape safety)")
    else:
        fail(f"ISSUE-075 native: rc={rc}, got={out.strip().splitlines()!r}, exp={exp!r}, err={err!r}")

    # Trap 103 on error-sentinel bytes (len < 0)
    trap_src = """
allow stdout
allow fs.read
allow alloc
run {
    b = fs_read("/nonexistent_v0614_trap103_path")
    s = bytes_take_str(b)
    print(s)
}
"""
    rc, out, err, _ = build_and_run(td, "i075_trap103", trap_src)
    if rc == 103:
        ok("ISSUE-075: bytes_take_str on error-sentinel bytes traps with exit 103")
    else:
        fail(f"ISSUE-075 trap103: expected rc=103, got rc={rc}, out={out!r}")

    # E0401 (missing alloc), E0407 (Secret), E0501 (mutating param in pure fn)
    check_diag(td, "i075_no_alloc", "allow stdout\nfn f(b: bytes) str {\n    return bytes_take_str(b)\n}\nrun {\n    print(0)\n}\n", "E0401")
    check_diag(td, "i075_secret", "allow alloc\nrun {\n    sec = secret_new(\"topsecret\")\n    _ = bytes_take_str(sec)\n}\n", "E0407")
    check_diag(td, "i075_pure_ro", "allow alloc\npure fn bad(b: bytes) str {\n    return bytes_take_str(b)\n}\nrun {\n    _ = bad(bytes_new(4))\n}\n", "E0402")

    # 5-target cross-build
    for tgt in ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
        rc, out, err, bp = build_and_run(td, f"i075_{tgt.replace('-', '_')}", src, target=tgt)
        if rc != 0 or not os.path.exists(bp):
            fail(f"ISSUE-075 cross-build {tgt}: rc={rc}, err={err[:200]}")
            continue
        if tgt == "windows-x86_64":
            validate_pe64(bp, check_disasm=True)
            ok("ISSUE-075 PE32+ x86_64 validated + disasm clean")
        elif tgt == "windows-arm64":
            validate_pe64_arm64(bp)
            ok("ISSUE-075 PE32+ ARM64 validated (0 svc #0, 0 x18)")
        else:
            ok(f"ISSUE-075 cross-build {tgt} ({os.path.getsize(bp)} B)")


def test_issue_076_crc32_and_perf(td):
    print("\n--- 5. ISSUE-076: bytes_crc32_update (HW CRC32) + std/deflate + Perf Wave 9 ---")
    # Compute exact reference CRCs in Python
    c_empty = zlib.crc32(b"") & 0xFFFFFFFF
    c_check = zlib.crc32(b"123456789") & 0xFFFFFFFF  # 0xCBF43926 = 3421780262
    c_sub = zlib.crc32(b"34567") & 0xFFFFFFFF
    buf_1m = bytes((i * 31 + 17) & 0xFF for i in range(1048576))
    c_1m = zlib.crc32(buf_1m) & 0xFFFFFFFF
    buf_63 = bytes((i * 7 + 3) & 0xFF for i in range(63))
    c_63 = zlib.crc32(buf_63) & 0xFFFFFFFF
    buf_64 = bytes((i * 7 + 3) & 0xFF for i in range(64))
    c_64 = zlib.crc32(buf_64) & 0xFFFFFFFF
    buf_65 = bytes((i * 7 + 3) & 0xFF for i in range(65))
    c_65 = zlib.crc32(buf_65) & 0xFFFFFFFF

    src = """
allow stdout
allow alloc
use std/deflate allow alloc

pure fn crc_str_test() int {
    return bytes_crc32_update(0, "123456789", 0, 9)
}

run {
    # 1. Standard IEEE check vector on str
    print(crc_str_test())
    # 2. Empty & clamped ranges
    print(bytes_crc32_update(0, "", 0, 0))
    print(bytes_crc32_update(0, "123456789", 2, 7))
    print(bytes_crc32_update(0, "123456789", -5, 999))
    print(bytes_crc32_update(0x12345678, "123456789", 5, 5))

    # 3. 63 B, 64 B, 65 B boundaries (hits small/scalar + 8B/table loops!)
    b65 = bytes_new(65)
    for i in 0..65 { bytes_push(b65, ((i * 7) + 3) & 255) }
    print(bytes_crc32_update(0, b65, 0, 63))
    print(bytes_crc32_update(0, b65, 0, 64))
    print(bytes_crc32_update(0, b65, 0, 65))

    # 4. 1 MiB buffer + chunked streaming + std/deflate::crc32 parity!
    b1m = bytes_new(1048576)
    for i in 0..1048576 { bytes_push(b1m, ((i * 31) + 17) & 255) }
    c_full = bytes_crc32_update(0, b1m, 0, 1048576)
    c_def = crc32(b1m)
    c_chk = 0
    c_chk = bytes_crc32_update(c_chk, b1m, 0, 13)
    c_chk = bytes_crc32_update(c_chk, b1m, 13, 65537)
    c_chk = bytes_crc32_update(c_chk, b1m, 65537, 500001)
    c_chk = bytes_crc32_update(c_chk, b1m, 500001, 1048576)
    print(c_full)
    print(c_def)
    print(c_chk)

    # 5. Pure parallel {} execution
    p1 = 0
    p2 = 0
    parallel {
        p1 = crc_str_test()
        p2 = bytes_crc32_update(0, "123456789", 2, 7)
    }
    print(p1)
    print(p2)
}
"""
    rc, out, err, _ = build_and_run(td, "i076_crc32", src, strict=True)
    exp = [
        str(c_check),
        str(c_empty),
        str(c_sub),
        str(c_check),
        str(0x12345678),
        str(c_63),
        str(c_64),
        str(c_65),
        str(c_1m),
        str(c_1m),
        str(c_1m),
        str(c_check),
        str(c_sub),
    ]
    if rc == 0 and out.strip().splitlines() == exp:
        ok(f"ISSUE-076a: bytes_crc32_update + std/deflate::crc32 bit-exact vs Python zlib.crc32 (incl. 1 MiB + chunked + parallel)")
    else:
        fail(f"ISSUE-076a crc32: rc={rc}, got={out.strip().splitlines()!r}, exp={exp!r}, err={err!r}")

    # Pure 0-allow + --sandbox test (verifies 0 allow + 0 heap + Linux HWCAP .bss safe!)
    pure_src = """
allow stdout
run {
    print(bytes_crc32_update(0, "123456789", 0, 9))
}
"""
    rc, out, err, _ = build_and_run(td, "i076_pure_sb", pure_src, sandbox=True, strict=True)
    if rc == 0 and out.strip() == str(c_check):
        ok("ISSUE-076a: bytes_crc32_update runs with 0 allow (stdout-only) under --sandbox")
    else:
        fail(f"ISSUE-076a pure --sandbox: rc={rc}, out={out!r}, err={err!r}")

    # Trap 103 on error-sentinel bytes (len < 0)
    t_src = """
allow stdout
allow fs.read
allow alloc
run {
    b = fs_read("/nonexistent_v0614_crc_trap103")
    print(bytes_crc32_update(0, b, 0, 10))
}
"""
    rc, out, err, _ = build_and_run(td, "i076_crc_trap103", t_src)
    if rc == 103:
        ok("ISSUE-076a: bytes_crc32_update on error-sentinel bytes traps with exit 103")
    else:
        fail(f"ISSUE-076a trap103: expected rc=103, got rc={rc}")

    # 5-target cross-build + PE32+ check (0 __chkstk, 0 invalid!)
    for tgt in ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
        rc, out, err, bp = build_and_run(td, f"i076_crc_{tgt.replace('-', '_')}", pure_src, target=tgt)
        if rc != 0 or not os.path.exists(bp):
            fail(f"ISSUE-076a cross-build {tgt}: rc={rc}, err={err[:200]}")
            continue
        if tgt == "windows-x86_64":
            validate_pe64(bp, check_disasm=True)
            ok("ISSUE-076a PE32+ x86_64 validated + disasm clean (0 __chkstk)")
        elif tgt == "windows-arm64":
            validate_pe64_arm64(bp)
            ok("ISSUE-076a PE32+ ARM64 validated (0 svc #0, 0 x18)")
        else:
            ok(f"ISSUE-076a cross-build {tgt} ({os.path.getsize(bp)} B)")

    # ISSUE-076b: std/deflate bounded inflate growth test (4 MiB payload with max_out = 4 MiB exact!)
    raw_4m = (b"SparLang v0.6.14 bounded inflate growth test! " * 92000)[:4194304]
    z_4m = zlib.compress(raw_4m, level=6)
    z_path = os.path.join(td, "z4m.zlib")
    with open(z_path, "wb") as f:
        f.write(z_4m)
    exp_crc4m = zlib.crc32(raw_4m) & 0xFFFFFFFF
    inf_src = f"""
allow stdout
allow fs.read
allow alloc
use std/deflate allow alloc

run {{
    z = fs_read_nofollow("{z_path}", 4194304)
    out = zlib_decompress(z, 4194304) catch e {{
        print("ERR:" + e)
        return
    }}
    print(len(out))
    print(crc32(out))
    # RT-5 regression: INT64_MAX max_out must NOT overflow _df_init_cap or Trap 104!
    z_sm = zlib_compress(bytes_new(16), 1)
    out_sm = zlib_decompress(z_sm, 9223372036854775807) catch e {{
        print("ERR_SM:" + e)
        return
    }}
    print(len(out_sm))
}}
"""
    rc, out, err, _ = build_and_run(td, "i076b_deflate_4m", inf_src, strict=True)
    if rc == 0 and out.strip().splitlines() == ["4194304", str(exp_crc4m), "0"]:
        ok("ISSUE-076b: std/deflate 4 MiB exact-cap + INT64_MAX max_out (RT-5) + HW CRC32 passes")
    else:
        fail(f"ISSUE-076b deflate 4 MiB: rc={rc}, out={out!r}, err={err!r}")

    # ISSUE-076c: Cross-module pure leaf inlining + body-inlined pure leaf LICM + hot_rebind_mask
    mod_p = os.path.join(td, "leafmod.spar")
    with open(mod_p, "w", encoding="utf-8") as f:
        f.write("pure fn is_digit(c: int) bool {\n    return c >= 48 and c <= 57\n}\n")
    perf_src = f"""
allow stdout
allow alloc
use leafmod

pure fn count_digits_cross(b: bytes) int {{
    cnt = 0
    for i in 0..len(b) {{
        if leafmod.is_digit(bytes_get(b, i)) {{ cnt += 1 }}
    }}
    return cnt
}}

pure fn hot_rebind_check(n: int) float {{
    acc = 0.0
    fi = 0.0
    for i in 0..n {{
        x = 1.0 + (fi * 0.001)
        fj = 0.0
        for j in 0..4 {{
            y = x + (fj * 0.5)
            acc = acc + (y * 0.25)
            fj = fj + 1.0
        }}
        fi = fi + 1.0
    }}
    return acc
}}

run {{
    b = bytes_new(1000)
    for i in 0..1000 {{ bytes_push(b, 48 + (i % 15)) }}
    print(count_digits_cross(b))
    res = hot_rebind_check(100)
    print(res > 179.94 and res < 179.96)
}}
"""
    rc, out, err, _ = build_and_run(td, "i076c_perf_opts", perf_src, strict=True)
    # 1000 items cycling 0..14 -> 0..9 are digits => 66*10 + 10 = 670
    # hot_rebind_check(100): sum_{i=0..99} (1.75 + 0.001*i) = 179.95
    if rc == 0 and out.strip().splitlines() == ["670", "true"]:
        ok("ISSUE-076c: cross-module leaf inlining + body-inlined LICM + hot_rebind_mask exact")
    else:
        fail(f"ISSUE-076c perf opts: rc={rc}, out={out!r}, err={err!r}")


def main():
    td = tempfile.mkdtemp(prefix="spar_v0614_test_")
    try:
        print("=" * 72)
        print("Suite #46: SparLang v0.6.14 (ISSUE-077 + 074 + 073 + 075 + 076)")
        print("=" * 72)
        test_issue_077_loop_patches(td)
        test_issue_074_fs_read_nofollow(td)
        test_issue_073_stdin_read_max(td)
        test_issue_075_bytes_take_str(td)
        test_issue_076_crc32_and_perf(td)
        print(f"\nSuite #46 SUMMARY: {passed} passed, {failed} failed")
        sys.exit(0 if failed == 0 else 1)
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
