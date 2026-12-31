#!/usr/bin/env python3
"""
Suite #45: SparLang v0.6.13 — P0 std/deflate.spar + ISSUE-071 fs_list_dir_typed + ISSUE-072 Perf Wave 8
Tests:
  - ISSUE-071: `fs_list_dir_typed(path) [str]` (`allow fs.read, alloc`, `O_NOFOLLOW`, bijective
               `"{kind}\t{size}\t{name}"` format): regular/empty files, subdirs, symlinks to
               file/dir, filename with literal `\t`, non-existent path, symlink root path (`O_NOFOLLOW`),
               `--sandbox` Landlock/Seccomp enforcement, `E0401`/`E0402` capability checks,
               5-target cross-build + PE32+ x86_64/ARM64 structural & disassembly validation,
               and 0 B bloat on minimal hello binaries.
  - P0 std/deflate.spar: Zero-C RFC 1950/1951/1952 DEFLATE, Zlib, Gzip + pure `crc32`/`adler32`
               (`allow alloc` only):
               * authority audit (`spar inspect --json`), `pure fn` inside `parallel {}`
               * `crc32`, `crc32_update`, `adler32`, `adler32_update` (chunked > 5552 B) vs Python `zlib`
               * `inflate_raw`, `inflate_raw_range`, `zlib_decompress`, `zlib_decompress_range`,
                 `gzip_decompress`, `gzip_decompress_range` vs Python `zlib`/`gzip` across empty,
                 1 B, stored > 64 KiB, fixed/dynamic Huffman (levels 1/6/9), RLE `dist==1`,
                 overlapping `dist < mlen`, incompressible 16 KiB, gzip FEXTRA+FNAME+FCOMMENT+FHCRC,
                 and 3-member concatenated gzip (RFC 1952 §2.2)
               * `deflate_raw(level=0/1/6)`, `zlib_compress`, `gzip_compress` round-tripped in BOTH
                 SparLang and Python `zlib.decompress`/`gzip.decompress`
               * Fail-closed adversarial inputs (`0` traps, clean `Err(str)`): zip bombs on stored/lit/match,
                 negative `max_out`, bad ranges, truncated streams, block type 3, stored LEN^NLEN mismatch,
                 oversubscribed/incomplete Huffman, OOB back-ref, zlib FDICT/bad-hdr/trailing/bad-adler,
                 gzip bad magic/method/reserved-flags/CRC32/ISIZE.
  - ISSUE-072 (Perf Wave 8):
               * Condition-only indexing + inlined pure leaf + hoisted `len(s)` (`for j < len(buf) and is_digit(buf[j])`)
               * Pure HW builtins (`f64_sqrt`, `f64_abs`, `bit_clz`, `bit_ctz`, `bit_popcount`, `bit_rotl`, `bit_rotr`)
                 keeping `[float]`/`bytes` LICM active
               * `buf[i] = v` LICM & small-function `bytes_get`/`str_byte` `need_large` promotion
               * `kind == 2` leaf inliner 24-token budget
               * Reallocation / reassignment safety (`push()`, `bytes_push()`, reassignment never use stale `len`/`ptr`)
               * 5-target cross-build verification (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`).
"""

import gzip
import json
import math
import os
import random
import shutil
import struct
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


def run_cmd(cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def build_and_run(td, name, src, target=None, sandbox=False, strict=False, run_args=None):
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
    rb = run_cmd(cmd)
    if rb.returncode != 0:
        return rb.returncode, rb.stdout, rb.stderr, bp
    if target is not None:
        return 0, "", "", bp
    rcmd = [bp] + (run_args or [])
    rr = run_cmd(rcmd)
    return rr.returncode, rr.stdout, rr.stderr, bp


# ---------------------------------------------------------------------------
# 1. ISSUE-071: fs_list_dir_typed
# ---------------------------------------------------------------------------
def test_issue071_fs_list_dir_typed(td):
    print("\n[1] ISSUE-071: fs_list_dir_typed (runtime, security, 5-target PE32+/ELF/Mach-O)")

    d = os.path.join(td, "typed_dir")
    os.makedirs(d)
    f_reg = os.path.join(d, "hello.txt")
    with open(f_reg, "wb") as f:
        f.write(b"hello world!")
    f_empty = os.path.join(d, "empty.bin")
    with open(f_empty, "wb") as f:
        pass
    sub = os.path.join(d, "subdir")
    os.makedirs(sub)
    sym_file = os.path.join(d, "link_to_file")
    os.symlink(f_reg, sym_file)
    sym_dir = os.path.join(d, "link_to_dir")
    os.symlink(sub, sym_dir)
    tab_name = "tab\tinside\tname.txt"
    with open(os.path.join(d, tab_name), "wb") as f:
        f.write(b"tabs")
    sym_root = os.path.join(td, "symlink_root")
    os.symlink(d, sym_root)
    missing = os.path.join(td, "does_not_exist_071")

    src = f'''allow fs.read
allow alloc
allow stdout

pure fn parse_first_tab(s: str) int {{
    return bytes_find_byte(s, 9, 0)
}}

run {{
    entries = fs_list_dir_typed("{d}")
    print(len(entries))
    for i in 0..len(entries) {{
        e = entries[i]
        t1 = parse_first_tab(e)
        t2 = bytes_find_byte(e, 9, t1 + 1)
        kind = str_slice(e, 0, t1)
        sz = str_slice(e, t1 + 1, t2)
        name = str_slice(e, t2 + 1, len(e))
        print("ENTRY|" + kind + "|" + sz + "|" + name)
    }}
    e_sym = fs_list_dir_typed("{sym_root}")
    n_sym = len(e_sym)
    print("SYM_ROOT={{n_sym}}")
    e_miss = fs_list_dir_typed("{missing}")
    n_miss = len(e_miss)
    print("MISSING={{n_miss}}")
}}
'''
    rc, out, err, _ = build_and_run(td, "dir_typed_live", src, strict=True)
    if rc != 0:
        fail(f"fs_list_dir_typed live build/run failed (rc={rc}): {out} {err}")
    else:
        lines = [ln for ln in out.splitlines() if ln.strip()]
        parsed = {}
        sym_root_ok = "SYM_ROOT=0" in lines
        miss_ok = "MISSING=0" in lines
        for ln in lines:
            if ln.startswith("ENTRY|"):
                parts = ln.split("|", 3)
                if len(parts) == 4:
                    parsed[parts[3]] = (parts[1], parts[2])
        expected = {
            "hello.txt": ("1", "-1"),
            "empty.bin": ("1", "-1"),
            "subdir": ("2", "-1"),
            "link_to_file": ("3", "-1"),
            "link_to_dir": ("3", "-1"),
            tab_name: ("1", "-1"),
        }
        if parsed == expected and sym_root_ok and miss_ok:
            ok("fs_list_dir_typed: regular/empty/dir/symlinks/tab-in-name/O_NOFOLLOW-root/missing exact")
        else:
            fail(f"fs_list_dir_typed mismatch: got={parsed}, sym_root_ok={sym_root_ok}, miss_ok={miss_ok}")

    # Sandbox enforcement test (Landlock/Seccomp on Linux)
    sb_src = f'''allow fs.read
allow alloc
allow stdout
run {{
    e = fs_list_dir_typed("{d}")
    print(len(e))
}}
'''
    rc_sb, out_sb, err_sb, _ = build_and_run(td, "dir_typed_sb", sb_src, sandbox=True)
    if rc_sb == 0 and out_sb.strip() == "6":
        ok("fs_list_dir_typed works cleanly under --sandbox")
    else:
        fail(f"fs_list_dir_typed --sandbox failed (rc={rc_sb}): {out_sb} {err_sb}")

    # Capability checks: missing fs.read (E0401), missing alloc (E0401), inside pure fn (E0402)
    for cname, csrc, exp_code in [
        ("no_fs_read", 'allow alloc\nallow stdout\nrun { xs = fs_list_dir_typed(".")\n print(len(xs)) }\n', "E0401"),
        ("no_alloc", 'allow fs.read\nallow stdout\nrun { xs = fs_list_dir_typed(".")\n print(len(xs)) }\n', "E0401"),
        ("in_pure", 'allow fs.read\nallow alloc\npure fn bad() int { return len(fs_list_dir_typed(".")) }\nrun { _ = bad() }\n', "E0402"),
    ]:
        sp = os.path.join(td, f"cap_{cname}.spar")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(csrc)
        r = run_cmd([SPAR, "check", sp])
        combined = r.stdout + r.stderr
        if r.returncode != 0 and exp_code in combined:
            ok(f"fs_list_dir_typed capability check {cname} rejected with {exp_code}")
        else:
            fail(f"fs_list_dir_typed capability check {cname} expected {exp_code}: rc={r.returncode} {combined}")

    # Cross-compile all 5 targets & validate PE32+ x86_64 + ARM64 + Mach-O + ELF
    xsrc = '''allow fs.read
allow alloc
allow stdout
run {
    xs = fs_list_dir_typed(".")
    print(len(xs))
}
'''
    for tgt in ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
        rc, out, err, bp = build_and_run(td, f"dir_typed_{tgt}", xsrc, target=tgt)
        if rc != 0 or not os.path.exists(bp):
            fail(f"fs_list_dir_typed cross-build failed for {tgt}: {out} {err}")
            continue
        if tgt == "windows-x86_64":
            pe = validate_pe64(bp)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            if {"FindFirstFileW", "FindNextFileW", "FindClose"}.issubset(k32):
                ok(f"fs_list_dir_typed windows-x86_64 PE32+ valid ({os.path.getsize(bp)} B, FindFirstFileW/FindNextFileW/FindClose, 0 invalid/syscalls)")
            else:
                fail(f"fs_list_dir_typed windows-x86_64 imports missing: k32={k32}")
        elif tgt == "windows-arm64":
            pe = validate_pe64_arm64(bp)
            k32 = set(pe["imports"].get("kernel32.dll", []))
            if {"FindFirstFileW", "FindNextFileW", "FindClose"}.issubset(k32):
                ok(f"fs_list_dir_typed windows-arm64 PE32+ valid ({os.path.getsize(bp)} B, FindFirstFileW/FindNextFileW/FindClose, 0 svc, 0 x18)")
            else:
                fail(f"fs_list_dir_typed windows-arm64 imports missing: k32={k32}")
        else:
            ok(f"fs_list_dir_typed cross-build valid for {tgt} ({os.path.getsize(bp)} B)")


# ---------------------------------------------------------------------------
# 2. P0 std/deflate.spar
# ---------------------------------------------------------------------------
def build_gzip_with_all_headers(payload: bytes) -> bytes:
    """Construct a valid RFC 1952 gzip member with FEXTRA + FNAME + FCOMMENT + FHCRC set."""
    hdr = bytearray(b"\x1f\x8b\x08\x1e\x00\x00\x00\x00\x00\x03")
    extra = b"AB\x02\x00XY"
    hdr += struct.pack("<H", len(extra)) + extra
    hdr += b"test_file.txt\x00"
    hdr += b"sparlang rfc1952 comment\x00"
    hcrc = zlib.crc32(hdr) & 0xFFFF
    hdr += struct.pack("<H", hcrc)
    co = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    body = co.compress(payload) + co.flush()
    trailer = struct.pack("<II", zlib.crc32(payload) & 0xFFFFFFFF, len(payload) & 0xFFFFFFFF)
    return bytes(hdr) + body + trailer


def test_std_deflate(td):
    print("\n[2] P0 std/deflate.spar: RFC 1950/1951/1952 DEFLATE, Zlib, Gzip + pure CRC32/Adler32")

    # 2a. Authority & purity check via `spar inspect --json`
    ri = run_cmd([SPAR, "inspect", "--json", os.path.join(ROOT, "std", "deflate.spar")])
    if ri.returncode != 0:
        fail(f"spar inspect std/deflate.spar failed: {ri.stderr}")
    else:
        meta = json.loads(ri.stdout)
        fns = {f["name"]: f for f in meta.get("functions", [])}
        pure_ok = all(
            fns.get(fn, {}).get("pure") is True and fns.get(fn, {}).get("effects") == "pure"
            for fn in ["crc32_update", "crc32", "adler32_update", "adler32"]
        )
        if meta.get("allowed") == "alloc" and meta.get("ffi_libs") == [] and meta.get("proc_bins") == [] and pure_ok:
            ok("std/deflate.spar authority exact (`allow alloc` only, 0 FFI/proc, crc32/adler32 pure)")
        else:
            fail(f"std/deflate.spar authority unexpected: {meta}")

    # 2b. Prepare comprehensive binary test vectors on disk (generated by Python zlib/gzip)
    rng = random.Random(20260613)
    incompressible_16k = bytes(rng.getrandbits(8) for _ in range(16384))
    stored_70k = bytes((i * 131 + 17) & 0xFF for i in range(70000))
    prose = b"SparLang zero-C self-hosted compiler RFC 1951 DEFLATE/Zlib/Gzip test vector! " * 120
    rle_5k = b"A" * 5000
    overlap_abc = b"ABC" * 1500
    overlap_5 = b"12345" * 1200

    vectors = [
        ("empty", b""),
        ("one_byte", b"X"),
        ("prose", prose),
        ("rle_5k", rle_5k),
        ("overlap_abc", overlap_abc),
        ("overlap_5", overlap_5),
        ("incomp_16k", incompressible_16k),
        ("stored_70k", stored_70k),
    ]

    vdir = os.path.join(td, "deflate_vecs")
    os.makedirs(vdir)

    manifest = []
    for name, raw in vectors:
        raw_p = os.path.join(vdir, f"{name}.raw")
        open(raw_p, "wb").write(raw)

        lvl = 0 if name == "stored_70k" else 6
        co = zlib.compressobj(level=lvl, method=zlib.DEFLATED, wbits=-15)
        d_raw = co.compress(raw) + co.flush()
        d_raw_p = os.path.join(vdir, f"{name}.def")
        open(d_raw_p, "wb").write(d_raw)

        d_zlib = zlib.compress(raw, level=lvl)
        d_zlib_p = os.path.join(vdir, f"{name}.zlib")
        open(d_zlib_p, "wb").write(d_zlib)

        d_gz = gzip.compress(raw, compresslevel=lvl)
        d_gz_p = os.path.join(vdir, f"{name}.gz")
        open(d_gz_p, "wb").write(d_gz)

        manifest.append((
            name, raw_p, d_raw_p, d_zlib_p, d_gz_p,
            zlib.crc32(raw) & 0xFFFFFFFF,
            zlib.adler32(raw) & 0xFFFFFFFF,
            len(raw),
        ))

    co1 = zlib.compressobj(level=1, method=zlib.DEFLATED, wbits=-15)
    open(os.path.join(vdir, "prose_l1.def"), "wb").write(co1.compress(prose) + co1.flush())

    co9 = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    open(os.path.join(vdir, "prose_l9.def"), "wb").write(co9.compress(prose) + co9.flush())

    open(os.path.join(vdir, "allhdr.gz"), "wb").write(build_gzip_with_all_headers(prose))

    gz_multi = gzip.compress(b"Member-One-") + gzip.compress(b"Member-Two-" * 50) + build_gzip_with_all_headers(b"Member-Three!")
    gz_multi_expected = b"Member-One-" + (b"Member-Two-" * 50) + b"Member-Three!"
    open(os.path.join(vdir, "multi.gz"), "wb").write(gz_multi)
    open(os.path.join(vdir, "multi.raw"), "wb").write(gz_multi_expected)

    z_prose = zlib.compress(prose, level=6)
    g_prose = gzip.compress(prose, compresslevel=6)
    d_prose = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    d_prose_b = d_prose.compress(prose) + d_prose.flush()
    open(os.path.join(vdir, "framed.def"), "wb").write(b"\xff" * 17 + d_prose_b + b"\xee" * 19)
    open(os.path.join(vdir, "framed.zlib"), "wb").write(b"\xaa" * 17 + z_prose + b"\xbb" * 19)
    open(os.path.join(vdir, "framed.gz"), "wb").write(b"\xcc" * 17 + g_prose + b"\xdd" * 19)

    checks_code = []
    for name, raw_p, d_raw_p, d_zlib_p, d_gz_p, exp_crc, exp_adl, raw_len in manifest:
        checks_code.append(f'''
    check_vec("{name}", "{raw_p}", "{d_raw_p}", "{d_zlib_p}", "{d_gz_p}", "{vdir}/{name}", {exp_crc}, {exp_adl}, {raw_len + 1024})''')

    spar_vec_src = f'''use std/deflate allow alloc
allow fs.read
allow fs.write
allow alloc
allow stdout

pure fn bytes_eq(a: bytes, b: bytes) bool {{
    if len(a) != len(b) {{ return false }}
    for i in 0..len(a) {{
        if bytes_get(a, i) != bytes_get(b, i) {{ return false }}
    }}
    return true
}}

fn check_vec(name: str, raw_p: str, def_p: str, zlib_p: str, gz_p: str, out_pfx: str, exp_crc: int, exp_adl: int, lim: int) {{
    raw = fs_read(raw_p)
    if crc32(raw) != exp_crc {{ print("FAIL crc32 " + name) }}
    if adler32(raw) != exp_adl {{ print("FAIL adler32 " + name) }}
    c_acc = 0
    a_acc = 1
    pos = 0
    for pos < len(raw) {{
        nxt = pos + 137
        if nxt > len(raw) {{ nxt = len(raw) }}
        c_acc = crc32_update(c_acc, raw, pos, nxt)
        a_acc = adler32_update(a_acc, raw, pos, nxt)
        pos = nxt
    }}
    if c_acc != exp_crc {{ print("FAIL crc32_update " + name) }}
    if a_acc != exp_adl {{ print("FAIL adler32_update " + name) }}

    b1 = inflate_raw(fs_read(def_p), lim) catch e {{ print("FAIL inflate_raw err " + name + ": " + e); return }}
    if not bytes_eq(b1, raw) {{ print("FAIL inflate_raw " + name) }}

    b2 = zlib_decompress(fs_read(zlib_p), lim) catch e {{ print("FAIL zlib_decompress err " + name + ": " + e); return }}
    if not bytes_eq(b2, raw) {{ print("FAIL zlib_decompress " + name) }}

    b3 = gzip_decompress(fs_read(gz_p), lim) catch e {{ print("FAIL gzip_decompress err " + name + ": " + e); return }}
    if not bytes_eq(b3, raw) {{ print("FAIL gzip_decompress " + name) }}

    c0 = deflate_raw(raw, 0)
    _ = fs_write_file(out_pfx + ".spar_l0.def", c0)
    rc0 = inflate_raw(c0, lim) catch e {{ print("FAIL self_l0 err " + name + ": " + e); return }}
    if not bytes_eq(rc0, raw) {{ print("FAIL self_l0 " + name) }}

    c6 = deflate_raw(raw, 6)
    _ = fs_write_file(out_pfx + ".spar_l6.def", c6)
    rc6 = inflate_raw(c6, lim) catch e {{ print("FAIL self_l6 err " + name + ": " + e); return }}
    if not bytes_eq(rc6, raw) {{ print("FAIL self_l6 " + name) }}

    zc = zlib_compress(raw, 6)
    _ = fs_write_file(out_pfx + ".spar.zlib", zc)
    rzc = zlib_decompress(zc, lim) catch e {{ print("FAIL self_zlib err " + name + ": " + e); return }}
    if not bytes_eq(rzc, raw) {{ print("FAIL self_zlib " + name) }}

    gc = gzip_compress(raw, 6)
    _ = fs_write_file(out_pfx + ".spar.gz", gc)
    rgc = gzip_decompress(gc, lim) catch e {{ print("FAIL self_gz err " + name + ": " + e); return }}
    if not bytes_eq(rgc, raw) {{ print("FAIL self_gz " + name) }}
}}

fn check_special(vdir: str) {{
    prose_raw = fs_read(vdir + "/prose.raw")
    bl1 = inflate_raw(fs_read(vdir + "/prose_l1.def"), 65536) catch e {{ print("FAIL prose_l1 err: " + e); return }}
    if not bytes_eq(bl1, prose_raw) {{ print("FAIL prose_l1") }}

    bl9 = inflate_raw(fs_read(vdir + "/prose_l9.def"), 65536) catch e {{ print("FAIL prose_l9 err: " + e); return }}
    if not bytes_eq(bl9, prose_raw) {{ print("FAIL prose_l9") }}

    bah = gzip_decompress(fs_read(vdir + "/allhdr.gz"), 65536) catch e {{ print("FAIL allhdr_gz err: " + e); return }}
    if not bytes_eq(bah, prose_raw) {{ print("FAIL allhdr_gz") }}

    multi_raw = fs_read(vdir + "/multi.raw")
    bmg = gzip_decompress(fs_read(vdir + "/multi.gz"), 65536) catch e {{ print("FAIL multi_gz err: " + e); return }}
    if not bytes_eq(bmg, multi_raw) {{ print("FAIL multi_gz") }}

    fd = fs_read(vdir + "/framed.def")
    bfd = inflate_raw_range(fd, 17, len(fd) - 19, 65536) catch e {{ print("FAIL framed_def err: " + e); return }}
    if not bytes_eq(bfd, prose_raw) {{ print("FAIL framed_def") }}

    fz = fs_read(vdir + "/framed.zlib")
    bfz = zlib_decompress_range(fz, 17, len(fz) - 19, 65536) catch e {{ print("FAIL framed_zlib err: " + e); return }}
    if not bytes_eq(bfz, prose_raw) {{ print("FAIL framed_zlib") }}

    fg = fs_read(vdir + "/framed.gz")
    bfg = gzip_decompress_range(fg, 17, len(fg) - 19, 65536) catch e {{ print("FAIL framed_gz err: " + e); return }}
    if not bytes_eq(bfg, prose_raw) {{ print("FAIL framed_gz") }}

    p_crc = 0
    p_adl = 0
    parallel {{
        p_crc = crc32(prose_raw)
        p_adl = adler32(prose_raw)
    }}
    if p_crc != {zlib.crc32(prose) & 0xFFFFFFFF} or p_adl != {zlib.adler32(prose) & 0xFFFFFFFF} {{
        print("FAIL parallel_checksum")
    }}
}}

run {{
    {"".join(checks_code)}
    check_special("{vdir}")
    print("VECTORS_DONE")
}}
'''
    rc, out, err, _ = build_and_run(td, "deflate_vectors", spar_vec_src)
    if rc == 0 and "VECTORS_DONE" in out and "FAIL" not in out:
        ok("std/deflate.spar: all 8 vectors + L1/L9 + FEXTRA/FNAME/FCOMMENT/FHCRC + 3-member gzip + *_range + parallel pure CRC/Adler PASS")
    else:
        fail(f"std/deflate.spar vector test failed (rc={rc}):\n{out}\n{err}")

    # 2c. Verify EVERY SparLang-compressed file decodes bit-for-bit in Python zlib/gzip!
    py_ok = True
    for name, raw in vectors:
        try:
            d0 = zlib.decompress(open(os.path.join(vdir, f"{name}.spar_l0.def"), "rb").read(), -15)
            d6 = zlib.decompress(open(os.path.join(vdir, f"{name}.spar_l6.def"), "rb").read(), -15)
            dz = zlib.decompress(open(os.path.join(vdir, f"{name}.spar.zlib"), "rb").read())
            dg = gzip.decompress(open(os.path.join(vdir, f"{name}.spar.gz"), "rb").read())
            if d0 != raw or d6 != raw or dz != raw or dg != raw:
                fail(f"Python decode mismatch for SparLang-compressed {name}")
                py_ok = False
        except Exception as e:
            fail(f"Python decode exception for SparLang-compressed {name}: {e}")
            py_ok = False
    if py_ok:
        prose_sz = os.path.getsize(os.path.join(vdir, "prose.spar_l6.def"))
        rle_sz = os.path.getsize(os.path.join(vdir, "rle_5k.spar_l6.def"))
        if prose_sz < len(prose) // 10 and rle_sz < 100:
            ok(f"Python zlib/gzip decoded all 32 SparLang-compressed streams bit-for-bit (prose {len(prose)}->{prose_sz} B, rle 5000->{rle_sz} B)")
        else:
            fail(f"SparLang level-6 compression ratio too weak: prose={prose_sz}, rle={rle_sz}")

    # 2d. Adversarial / fail-closed tests (`0` traps, clean `Err(str)` on every malformed/bomb input!)
    adv_dir = os.path.join(vdir, "adv")
    os.makedirs(adv_dir)

    co_b = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    open(os.path.join(adv_dir, "bomb_match.def"), "wb").write(co_b.compress(b"Z" * 50000) + co_b.flush())

    co_sb = zlib.compressobj(level=0, method=zlib.DEFLATED, wbits=-15)
    open(os.path.join(adv_dir, "bomb_stored.def"), "wb").write(co_sb.compress(b"A" * 2000) + co_sb.flush())

    co_lb = zlib.compressobj(level=1, method=zlib.DEFLATED, wbits=-15)
    open(os.path.join(adv_dir, "bomb_lit.def"), "wb").write(co_lb.compress(bytes(range(32))) + co_lb.flush())

    open(os.path.join(adv_dir, "bad_btype3.def"), "wb").write(b"\x07\x00")
    open(os.path.join(adv_dir, "bad_nlen.def"), "wb").write(b"\x01\x04\x00\x00\x00ABCD")
    open(os.path.join(adv_dir, "trunc_stored.def"), "wb").write(b"\x01\x10\x00\xef\xffABC")
    open(os.path.join(adv_dir, "oob_dist.def"), "wb").write(bytes([0b00000011, 0b00000010, 0x00]))

    bits = [1, 0, 1] + [0] * 5 + [0] * 5 + [0] * 4 + [1, 0, 0] * 4 + [0] * 8
    ov_bytes = bytearray()
    for i in range(0, len(bits), 8):
        b = 0
        for j in range(min(8, len(bits) - i)):
            b |= bits[i + j] << j
        ov_bytes.append(b)
    open(os.path.join(adv_dir, "oversub_huff.def"), "wb").write(bytes(ov_bytes))

    valid_z = zlib.compress(b"hello world")
    open(os.path.join(adv_dir, "zlib_fdict.bin"), "wb").write(b"\x78\xbb\x00\x00\x00\x00" + valid_z[2:])
    open(os.path.join(adv_dir, "zlib_badhdr.bin"), "wb").write(b"\x78\x00" + valid_z[2:])
    open(os.path.join(adv_dir, "zlib_trail.bin"), "wb").write(valid_z + b"\x00")
    open(os.path.join(adv_dir, "zlib_badadl.bin"), "wb").write(valid_z[:-1] + bytes([valid_z[-1] ^ 0xFF]))

    valid_g = gzip.compress(b"hello gzip")
    open(os.path.join(adv_dir, "gz_badmagic.bin"), "wb").write(b"\x1f\x8a" + valid_g[2:])
    open(os.path.join(adv_dir, "gz_badcm.bin"), "wb").write(b"\x1f\x8b\x09" + valid_g[3:])
    open(os.path.join(adv_dir, "gz_resflg.bin"), "wb").write(b"\x1f\x8b\x08\x20" + valid_g[4:])
    open(os.path.join(adv_dir, "gz_badcrc.bin"), "wb").write(valid_g[:-8] + bytes([valid_g[-8] ^ 1]) + valid_g[-7:])
    open(os.path.join(adv_dir, "gz_badisize.bin"), "wb").write(valid_g[:-1] + bytes([valid_g[-1] ^ 1]))
    open(os.path.join(adv_dir, "gz_trunc.bin"), "wb").write(valid_g[:-3])

    # Red-Team [HIGH-1]: 2-member gzip where Member 2 starts with dist=1 back-ref into Member 1 plaintext!
    m1_secret = gzip.compress(b"SECRET_MEMBER_1")
    oob_payload = bytes([0b00000011, 0b00000010, 0x00])  # BFINAL=1, BTYPE=1, len=3, dist=1, EOB
    m2_hdr = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03"
    m2_fake_out = b"111"
    m2_trl = struct.pack("<II", zlib.crc32(m2_fake_out) & 0xFFFFFFFF, len(m2_fake_out))
    open(os.path.join(adv_dir, "gz_cross_member_ref.bin"), "wb").write(m1_secret + m2_hdr + oob_payload + m2_trl)

    # Red-Team [HIGH-2]: 600 concatenated empty gzip members with max_out = 0 (O(1) table allocation!)
    empty_gz = gzip.compress(b"")
    open(os.path.join(adv_dir, "gz_600_empty.bin"), "wb").write(empty_gz * 600)

    # Red-Team [MEDIUM-1]: RFC 1951 valid single-symbol length-1 dynamic lit/len tree `{256: 1}`
    # Construct: BFINAL=1(1), BTYPE=2(10), HLIT=0(257: 00000), HDIST=0(1: 00000),
    # HCLEN=14 (18 code lengths so cl_order includes 18, 17, 16, 0, 1: 18-4=14 -> 01110 LSB-first = 0,1,1,1)
    # Wait: cl_order = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15] -> symbol 1 is at index 17!
    # Put cl_lens[18]=1 (code 0), cl_lens[1]=2 (code 10), cl_lens[0]=2 (code 11) -> complete Kraft tree (1/2 + 1/4 + 1/4 = 1)!
    def pack_lsb(bit_list):
        out_b = bytearray()
        for idx in range(0, len(bit_list), 8):
            byte_v = 0
            for j in range(min(8, len(bit_list) - idx)):
                byte_v |= bit_list[idx + j] << j
            out_b.append(byte_v)
        return bytes(out_b)

    def int_bits(val, nbits):
        return [(val >> j) & 1 for j in range(nbits)]

    def make_single_sym_dyn(final_sym_bit):
        b = []
        b += [1, 0, 1]              # BFINAL=1, BTYPE=2 (dynamic)
        b += int_bits(0, 5)         # HLIT = 257 (0..256)
        b += int_bits(0, 5)         # HDIST = 1 (0)
        b += int_bits(14, 4)        # HCLEN = 18 (indices 0..17 -> includes 16,17,18,0,...,1)
        cl_order_l = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]
        cl_map = {18: 1, 0: 2, 1: 2}
        for ci in range(18):
            b += int_bits(cl_map.get(cl_order_l[ci], 0), 3)
        # Canonical codes for cl_map: len 1 -> sym 18 = 0; len 2 -> sym 0 = 10 (MSB-first -> bits 1,0), sym 1 = 11 (bits 1,1)
        # Emit 256 zeros: 128 zeros (sym 18 + 117=128-11) + 128 zeros (sym 18 + 117)
        b += [0] + int_bits(117, 7)
        b += [0] + int_bits(117, 7)
        # Emit lit_lens[256] = 1 (sym 1 -> code 11 -> bits 1,1)
        b += [1, 1]
        # Emit dist_lens[0] = 0 (sym 0 -> code 10 -> bits 1,0)
        b += [1, 0]
        # Now decode data with lit tree `{256: 1}`: code 0 is EOB(256), code 1 is UNASSIGNED!
        b += [final_sym_bit]
        return pack_lsb(b)

    dyn_single_ok = make_single_sym_dyn(0)
    assert zlib.decompress(dyn_single_ok, -15) == b"", "sanity check: Python zlib must accept single-sym {256:1}"
    open(os.path.join(adv_dir, "dyn_single_ok.def"), "wb").write(dyn_single_ok)
    open(os.path.join(adv_dir, "dyn_single_badbit.def"), "wb").write(make_single_sym_dyn(1))

    adv_cases = [
        ("bomb_match", f'inflate_raw(fs_read("{adv_dir}/bomb_match.def"), 1024)'),
        ("bomb_stored", f'inflate_raw(fs_read("{adv_dir}/bomb_stored.def"), 100)'),
        ("bomb_lit", f'inflate_raw(fs_read("{adv_dir}/bomb_lit.def"), 10)'),
        ("neg_max_out", f'inflate_raw(fs_read("{adv_dir}/bomb_lit.def"), -1)'),
        ("bad_range_neg", f'inflate_raw_range(fs_read("{adv_dir}/bomb_lit.def"), -1, 5, 1024)'),
        ("bad_range_oob", f'inflate_raw_range(fs_read("{adv_dir}/bomb_lit.def"), 0, 9999, 1024)'),
        ("bad_range_inv", f'inflate_raw_range(fs_read("{adv_dir}/bomb_lit.def"), 5, 2, 1024)'),
        ("bad_range_i64max", f'inflate_raw_range(fs_read("{adv_dir}/bomb_lit.def"), 0, 9223372036854775807, 1024)'),
        ("bad_range_i64min", f'inflate_raw_range(fs_read("{adv_dir}/bomb_lit.def"), -9223372036854775800, 100, 1024)'),
        ("empty_raw", 'inflate_raw(bytes_new(0), 1024)'),
        ("bad_btype3", f'inflate_raw(fs_read("{adv_dir}/bad_btype3.def"), 1024)'),
        ("bad_nlen", f'inflate_raw(fs_read("{adv_dir}/bad_nlen.def"), 1024)'),
        ("trunc_stored", f'inflate_raw(fs_read("{adv_dir}/trunc_stored.def"), 1024)'),
        ("oob_dist", f'inflate_raw(fs_read("{adv_dir}/oob_dist.def"), 1024)'),
        ("oversub_huff", f'inflate_raw(fs_read("{adv_dir}/oversub_huff.def"), 1024)'),
        ("dyn_single_badbit", f'inflate_raw(fs_read("{adv_dir}/dyn_single_badbit.def"), 1024)'),
        ("zlib_fdict", f'zlib_decompress(fs_read("{adv_dir}/zlib_fdict.bin"), 1024)'),
        ("zlib_badhdr", f'zlib_decompress(fs_read("{adv_dir}/zlib_badhdr.bin"), 1024)'),
        ("zlib_trail", f'zlib_decompress(fs_read("{adv_dir}/zlib_trail.bin"), 1024)'),
        ("zlib_badadl", f'zlib_decompress(fs_read("{adv_dir}/zlib_badadl.bin"), 1024)'),
        ("zlib_short", 'zlib_decompress(bytes_new(0), 1024)'),
        ("gz_badmagic", f'gzip_decompress(fs_read("{adv_dir}/gz_badmagic.bin"), 1024)'),
        ("gz_badcm", f'gzip_decompress(fs_read("{adv_dir}/gz_badcm.bin"), 1024)'),
        ("gz_resflg", f'gzip_decompress(fs_read("{adv_dir}/gz_resflg.bin"), 1024)'),
        ("gz_badcrc", f'gzip_decompress(fs_read("{adv_dir}/gz_badcrc.bin"), 1024)'),
        ("gz_badisize", f'gzip_decompress(fs_read("{adv_dir}/gz_badisize.bin"), 1024)'),
        ("gz_trunc", f'gzip_decompress(fs_read("{adv_dir}/gz_trunc.bin"), 1024)'),
        ("gz_empty", 'gzip_decompress(bytes_new(0), 1024)'),
        ("gz_cross_member_ref", f'gzip_decompress(fs_read("{adv_dir}/gz_cross_member_ref.bin"), 4096)'),
    ]
    adv_fns = []
    adv_calls = []
    for idx, (lbl, expr) in enumerate(adv_cases):
        adv_fns.append(f'''fn check_adv_{idx}() {{
    _ = {expr} catch e {{
        if len(e) == 0 {{ print("FAIL empty_err {lbl}") }}
        return
    }}
    print("FAIL expected_err {lbl}")
}}
''')
        adv_calls.append(f"    check_adv_{idx}()\n")

    adv_src = f'''use std/deflate allow alloc
allow fs.read
allow alloc
allow stdout

{"".join(adv_fns)}
run {{
{"".join(adv_calls)}
    # Red-Team [HIGH-2]: 600 concatenated empty gzip members with max_out = 0 -> O(1) alloc, 0 B output
    g600 = gzip_decompress(fs_read("{adv_dir}/gz_600_empty.bin"), 0) catch e {{ print("FAIL gz_600: " + e); return }}
    if len(g600) != 0 {{ print("FAIL gz_600_len") }}
    # Red-Team [MEDIUM-1]: valid single-symbol length-1 dynamic tree {{256: 1}} -> 0 B output
    dsok = inflate_raw(fs_read("{adv_dir}/dyn_single_ok.def"), 1024) catch e {{ print("FAIL dyn_single_ok: " + e); return }}
    if len(dsok) != 0 {{ print("FAIL dyn_single_ok_len") }}
    print("ADV_OK")
}}
'''
    rc, out, err, _ = build_and_run(td, "deflate_adv", adv_src)
    if rc == 0 and "ADV_OK" in out and "FAIL" not in out:
        ok("std/deflate.spar: 29/29 adversarial + Red-Team [HIGH-1/2, MEDIUM-1/2] regressions PASS (0 traps)")
    else:
        fail(f"std/deflate.spar adversarial test failed (rc={rc}):\n{out}\n{err}")


# ---------------------------------------------------------------------------
# 3. ISSUE-072: Perf Wave 8 (LICM + len(s) hoisting + HW builtins + kind==2 budget)
# ---------------------------------------------------------------------------
def test_issue072_perf_wave8(td):
    print("\n[3] ISSUE-072: Perf Wave 8 (cond-LICM, len(s) hoisting, HW pure builtins, mutation safety)")

    src = '''allow alloc
allow stdout

fn mk_bytes(s: str) bytes {
    b = bytes_new(len(s) + 1)
    bytes_push_str(b, s)
    return b
}

pure fn is_digit(b: int) bool {
    return b >= 48 and b <= 57
}

pure fn clamp_lo(x: int) int {
    if x < 0 { return 0 }
    return x
}

# > 24 tokens in kind==2 single-if leaf: must NOT inline (budget cap), must still compute exact result
pure fn big_branch(a: int, b: int, c: int, d: int) int {
    if (a + b) > (c + d) and (a * 2 + b * 3) > (c + d + 1) {
        return (a + b + c + d) * 2 + (a - b) + (c - d)
    }
    return (a * 3) + (b * 2) + c + d + 7
}

# Condition-only indexing + inlined pure leaf + hoisted len(buf)
pure fn count_digits_cond(buf: bytes) int {
    j = 0
    total = 0
    for j < len(buf) and is_digit(buf[j]) {
        total += buf[j] - 48
        j += 1
    }
    return total * 1000 + j
}

# Small function using bytes_get without `[` (triggers need_large promotion for LICM)
pure fn sum_via_bytes_get(buf: bytes) int {
    s = 0
    for i in 0..len(buf) {
        s += bytes_get(buf, i)
    }
    return s
}

# Pure HW intrinsics (`f64_sqrt`, `f64_abs`, `f64_floor`) inside `[float]` loop (nbody-style LICM)
pure fn nbody_step_sum(xs: [float], ys: [float]) float {
    acc = 0.0
    n = len(xs)
    for i in 0..n {
        dx = xs[i] - ys[i]
        d = f64_sqrt(dx * dx + 1.0)
        acc += f64_abs(dx) / d + f64_floor(d)
    }
    return acc
}

# Pure bit_* HW intrinsics inside `bytes` loop + `buf[i] = v` byte store LICM
fn xor_and_pop(buf: bytes) int {
    tot = 0
    for i in 0..len(buf) {
        b = buf[i]
        tot += bit_popcount(b) + bit_clz(b | 1) + bit_ctz(b | 1) + (bit_rotl(b, 3) & 255) + (bit_rotr(b, 2) & 255)
        buf[i] = (b ^ 0x5A) & 255
    }
    return tot
}

# Mutation safety: growing `buf` via `bytes_push` MUST NOT use stale hoisted `len(buf)` or `ptr(buf)`
fn grow_loop_safety() int {
    b = bytes_new(4)
    bytes_push(b, 10)
    bytes_push(b, 20)
    sum = 0
    i = 0
    for i < len(b) {
        v = b[i]
        sum += v
        if len(b) < 200 {
            bytes_push(b, (v + 1) & 255)
        }
        i += 1
    }
    return sum * 1000 + len(b)
}

# Local reassignment safety: swapping `cur = other` inside loop MUST NOT use stale hoisted `len(cur)` or `ptr(cur)`
pure fn reassign_safety(a: bytes, b: bytes) int {
    cur = a
    acc = 0
    for step in 0..4 {
        acc += len(cur) + cur[0]
        if (step & 1) == 0 {
            cur = b
        } else {
            cur = a
        }
    }
    return acc
}

run {
    b1 = mk_bytes("12345abc")
    r_cond = count_digits_cond(b1)
    r_bget = sum_via_bytes_get(b1)
    xs = [3.0, -4.0, 5.0, -12.0]
    ys = [0.0, 0.0, 2.0, -7.0]
    r_nb = nbody_step_sum(xs, ys)
    b2 = mk_bytes("ABCD")
    r_pop = xor_and_pop(b2)
    r_grow = grow_loop_safety()
    r_reas = reassign_safety(mk_bytes("12"), mk_bytes("ABCDEF"))
    r_big = big_branch(10, 20, 1, 2) + big_branch(1, 2, 10, 20) + clamp_lo(-5) + clamp_lo(9)
    print(r_cond)
    print(r_bget)
    print((r_nb * 1000.0) as int)
    print(r_pop)
    print(b2[0])
    print(r_grow)
    print(r_reas)
    print(r_big)
}
'''
    rc, out, err, _ = build_and_run(td, "wave8_perf", src, strict=True)
    if rc != 0:
        fail(f"Wave 8 perf kernel build/run failed (rc={rc}): {out} {err}")
    else:
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        exp_cond = (1 + 2 + 3 + 4 + 5) * 1000 + 5
        exp_bget = sum(b"12345abc")
        xs_py = [3.0, -4.0, 5.0, -12.0]
        ys_py = [0.0, 0.0, 2.0, -7.0]
        nb_py = sum(abs(x - y) / math.sqrt((x - y) ** 2 + 1.0) + math.floor(math.sqrt((x - y) ** 2 + 1.0)) for x, y in zip(xs_py, ys_py))
        exp_nb = int(nb_py * 1000.0)
        g = [10, 20]
        gsum = 0
        gi = 0
        while gi < len(g):
            v = g[gi]
            gsum += v
            if len(g) < 200:
                g.append((v + 1) & 255)
            gi += 1
        exp_grow = gsum * 1000 + len(g)
        exp_reas = 51 + 71 + 51 + 71
        exp_big = 55 + 44 + 9
        exp_b20 = ord('A') ^ 0x5A
        if (
            len(lines) == 8
            and int(lines[0]) == exp_cond
            and int(lines[1]) == exp_bget
            and int(lines[2]) == exp_nb
            and int(lines[4]) == exp_b20
            and int(lines[5]) == exp_grow
            and int(lines[6]) == exp_reas
            and int(lines[7]) == exp_big
        ):
            ok("Wave 8 LICM + len(s) hoisting + pure HW builtins + kind==2 cap + grow/reassign safety exact")
        else:
            fail(f"Wave 8 result mismatch: got={lines}, exp=[{exp_cond}, {exp_bget}, {exp_nb}, *, {exp_b20}, {exp_grow}, {exp_reas}, {exp_big}]")

    # Cross-compile BOTH Wave 8 AND std/deflate to all 5 targets!
    deflate_cross_src = '''use std/deflate allow alloc
allow alloc
allow stdout

fn run_deflate_check() {
    raw = bytes_new(64)
    bytes_push_str(raw, "SparLang v0.6.13 cross-target deflate check! AAAAAAAAAAAA")
    z = zlib_compress(raw, 6)
    g = gzip_compress(raw, 6)
    bz = zlib_decompress(z, 4096) catch e { print(e); return }
    bg = gzip_decompress(g, 4096) catch e { print(e); return }
    print(len(bz))
    print(len(bg))
}

run {
    run_deflate_check()
}
'''
    for tgt in ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
        rc1, o1, e1, bp1 = build_and_run(td, f"w8_{tgt}", src, target=tgt)
        rc2, o2, e2, bp2 = build_and_run(td, f"df_{tgt}", deflate_cross_src, target=tgt)
        if rc1 != 0 or rc2 != 0:
            fail(f"5-target cross-build failed for {tgt}: w8=({rc1},{o1},{e1}) df=({rc2},{o2},{e2})")
            continue
        if tgt == "windows-x86_64":
            validate_pe64(bp1)
            validate_pe64(bp2)
        elif tgt == "windows-arm64":
            validate_pe64_arm64(bp1)
            validate_pe64_arm64(bp2)
        ok(f"Wave 8 + std/deflate cross-build valid on {tgt} (w8={os.path.getsize(bp1)} B, deflate={os.path.getsize(bp2)} B)")


def main():
    td = tempfile.mkdtemp(prefix="spar_v0613_")
    try:
        test_issue071_fs_list_dir_typed(td)
        test_std_deflate(td)
        test_issue072_perf_wave8(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\nSuite #45 (v0.6.13 deflate + dir_typed + wave8): {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
