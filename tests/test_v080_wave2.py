#!/usr/bin/env python3
"""v0.8.0 Wave 2 Permanent Regression Suite (Multi-Arch Safe: aarch64 + x86_64 + wasm32).

Covers all 7 Wave 2 tracks + Section 8 Red-Team Regressions:
  1. P1   — Compile-Time `const` Scalars & Static `.rodata` Lookup Tables + `std/crypto` KATs + 6-target W^X / 0-import wasm32
  2. P2   — Hot Integer Loops, Bounds Cache, Two-Pointer Hoisting, Cold Trap Stubs, Packed Dispatch, fannkuch_redux & brainfuck
  3. L3   — `par for i in lo..hi { body }` Multi-Core + `--sandbox` + Race-Freedom `E0503` + Cross-Target W^X / wasm32 `E0411`
  4. RT1  — Capability-Gated Real-Time Primitives (`sleep_ns`, `cpu_pin`, `allow mem.lock` -> `arena_lock`, `spar sim`, `E0401`/`W1004`/`E0409`)
  5. STD4 — 4 Leaf `atomic_*_i64` Intrinsics (`load`, `store`, `add`, `cas`, 4-way parallel stress, `trap 103`, `E0407`/`E0501`/`E0311`/`E0411`, pure)
  6. SYNC — `std/sync.spar` Lock-Free Concurrency (`AtomicCounter`, `AtomicFlag`, `OnceFlag`, `SpinBarrier`, `SpscRingInt`, `SpscRingBytes`, `MpscQueue`, `--sandbox`, W^X cross-build, wasm32 `E0411`)
  7. RT   — Wave 2 Red-Team Regressions (`C1..C5`, `H1..H2`, `M1..M4`, `L1`)
"""

import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
NODE = shutil.which("node")
_MACH = platform.machine().lower()
HOST_ARCH = (
    "macos-arm64"
    if (platform.system() == "Darwin" and _MACH in ("aarch64", "arm64"))
    else ("aarch64" if _MACH in ("aarch64", "arm64") else "x86_64")
)
ALL_NATIVE_TARGETS = ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64")
CROSS_TARGETS = tuple(t for t in ALL_NATIVE_TARGETS if t != HOST_ARCH)

PASSED = 0
FAILED = 0


def ok(msg):
    global PASSED
    PASSED += 1
    print(f"  [PASS] {msg}")


def fail(msg):
    global FAILED
    FAILED += 1
    print(f"  [FAIL] {msg}")


def _read_uleb128(data, pos):
    val = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    raise ValueError("truncated uleb128")


def validate_binary_wx(path, target, check_zero_imports=False):
    """Validate binary header, target machine, and strict W^X (or 0-import wasm32)."""
    if not os.path.exists(path) or os.path.getsize(path) < 16:
        return False, "missing or too small"
    with open(path, "rb") as f:
        data = f.read()

    if target in ("aarch64", "x86_64"):
        if data[:4] != b"\x7fELF" or data[4] != 2:
            return False, f"not ELF64 ({data[:4]!r})"
        e_machine = struct.unpack_from("<H", data, 18)[0]
        want_mach = 0xB7 if target == "aarch64" else 0x3E
        if e_machine != want_mach:
            return False, f"e_machine=0x{e_machine:x}, expected 0x{want_mach:x}"
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_phentsize = struct.unpack_from("<H", data, 54)[0]
        e_phnum = struct.unpack_from("<H", data, 56)[0]
        loads = 0
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_flags = struct.unpack_from("<II", data, off)
            if p_type == 1:  # PT_LOAD
                loads += 1
                if (p_flags & 3) == 3:  # PF_W | PF_X
                    return False, f"W^X violation in PT_LOAD[{i}] flags=0x{p_flags:x}"
        if loads == 0:
            return False, "no PT_LOAD segments"
        return True, f"ELF64 {target} W^X ({len(data)} B, {loads} PT_LOAD)"

    if target == "macos-arm64":
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic != 0xFEEDFACF:
            return False, f"bad Mach-O magic 0x{magic:x}"
        cputype = struct.unpack_from("<I", data, 4)[0]
        if cputype != 0x0100000C:
            return False, f"bad cputype 0x{cputype:x}"
        ncmds = struct.unpack_from("<I", data, 16)[0]
        off = 32
        segs = 0
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmd == 0x19:  # LC_SEGMENT_64
                segs += 1
                maxprot, initprot = struct.unpack_from("<II", data, off + 56)
                if (initprot & 6) == 6 or (maxprot & 6) == 6:
                    return False, f"Mach-O W^X violation init=0x{initprot:x} max=0x{maxprot:x}"
            off += cmdsize
        if segs == 0:
            return False, "no LC_SEGMENT_64"
        return True, f"Mach-O64 arm64 W^X ({len(data)} B, {segs} segs)"

    if target in ("windows-x86_64", "windows-arm64"):
        if data[:2] != b"MZ":
            return False, "missing MZ header"
        pe_off = struct.unpack_from("<I", data, 60)[0]
        if data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return False, "missing PE signature"
        mach = struct.unpack_from("<H", data, pe_off + 4)[0]
        want = 0x8664 if target == "windows-x86_64" else 0xAA64
        if mach != want:
            return False, f"PE machine=0x{mach:x}, expected 0x{want:x}"
        n_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
        opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
        opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
        if opt_magic != 0x20B:
            return False, f"not PE32+ (magic=0x{opt_magic:x})"
        sec_off = pe_off + 24 + opt_sz
        for i in range(n_sec):
            ch = struct.unpack_from("<I", data, sec_off + i * 40 + 36)[0]
            if (ch & 0xA0000000) == 0xA0000000:
                return False, f"PE W^X violation in section[{i}] ch=0x{ch:x}"
        return True, f"PE32+ {target} W^X ({len(data)} B, {n_sec} secs)"

    if target == "wasm32":
        if data[:8] != b"\x00asm\x01\x00\x00\x00":
            return False, f"bad wasm magic {data[:8]!r}"
        if check_zero_imports:
            pos = 8
            while pos < len(data):
                sec_id = data[pos]
                pos += 1
                sec_len, pos = _read_uleb128(data, pos)
                if sec_id == 2:
                    return False, "unexpected wasm Import section (id=2)"
                pos += sec_len
            return True, f"wasm32 0-import ({len(data)} B)"
        return True, f"wasm32 ({len(data)} B)"

    return False, f"unknown target {target}"


def run_spar_prog(td, name, src, expect_out=None, expect_rc=0, target=None,
                  extra_build_args=None, verify_wx=False, timeout=20,
                  return_size=False):
    sp = os.path.join(td, f"{name}.spar")
    ext = ".exe" if target in ("windows-x86_64", "windows-arm64") else (".wasm" if target == "wasm32" else ".bin")
    bp = os.path.join(td, f"{name}{ext}")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build", sp, "-o", bp]
    if target:
        cmd.append(f"--target={target}")
    if extra_build_args:
        cmd.extend(extra_build_args)
    rb = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    if rb.returncode != 0:
        fail(f"{name}: build failed (rc={rb.returncode}): {(rb.stdout + rb.stderr)[:350]}")
        return (None, 0) if return_size else None
    bsize = os.path.getsize(bp)
    eff_target = target or HOST_ARCH
    if verify_wx:
        wx_ok, detail = validate_binary_wx(bp, eff_target)
        if not wx_ok:
            fail(f"{name} ({eff_target}): header/W^X check failed: {detail}")
            return (None, bsize) if return_size else None
    if target and target != HOST_ARCH:
        detail = f"{bsize} B"
        if verify_wx:
            _, detail = validate_binary_wx(bp, target)
        ok(f"{name} ({target}): cross-built ({detail})")
        return ("", bsize) if return_size else ""
    rr = subprocess.run([bp], cwd=td, capture_output=True, text=True, timeout=timeout)
    if rr.returncode != expect_rc:
        fail(f"{name}: expected rc={expect_rc}, got rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")
        return (None, bsize) if return_size else None
    if expect_out is not None and rr.stdout.strip() != expect_out.strip():
        fail(f"{name}: expected out={expect_out!r}, got {rr.stdout.strip()!r}")
        return (None, bsize) if return_size else None
    ok(f"{name}: rc={rr.returncode}" + (f" out={rr.stdout.strip()!r}" if rr.stdout.strip() else ""))
    return (rr.stdout, bsize) if return_size else rr.stdout


def check_diag(td, name, src, want_code, extra_args=None, expect_rc=1, cmd_verb="check", target=None):
    sp = os.path.join(td, f"{name}.spar")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, cmd_verb]
    if extra_args:
        cmd.extend(extra_args)
    if target:
        cmd.append(f"--target={target}")
    cmd.append(sp)
    if cmd_verb == "build":
        cmd.extend(["-o", os.path.join(td, f"{name}.out")])
    t0 = time.perf_counter()
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=20)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    comb = r.stdout + r.stderr
    rc_ok = (r.returncode == expect_rc) if expect_rc is not None else (r.returncode != 0)
    if rc_ok and want_code in comb:
        ok(f"{name}: {want_code} (rc={r.returncode}, {dt_ms:.1f} ms)")
    else:
        fail(f"{name}: expected rc={expect_rc} with {want_code}, got rc={r.returncode} out={comb[:350]!r}")


def check_clean(td, name, src, extra_args=None, forbid_code=None, cmd_verb="check", cwd=None):
    sp = os.path.join(td, f"{name}.spar")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, cmd_verb]
    if extra_args:
        cmd.extend(extra_args)
    cmd.append(sp)
    if cmd_verb == "build":
        cmd.extend(["-o", os.path.join(td, f"{name}.out")])
    r = subprocess.run(cmd, cwd=(cwd or ROOT), capture_output=True, text=True, timeout=20)
    comb = r.stdout + r.stderr
    if r.returncode != 0:
        fail(f"{name}: expected rc=0, got rc={r.returncode} out={comb[:350]!r}")
        return
    if forbid_code and forbid_code in comb:
        fail(f"{name}: unexpected {forbid_code} in output: {comb[:350]!r}")
        return
    ok(f"{name}: clean rc=0" + (f" (0 {forbid_code})" if forbid_code else ""))


# =============================================================================
# 1. P1 — Compile-Time `const` Scalars & Static `.rodata` Lookup Tables
# =============================================================================
def test_p1_const_rodata(td):
    print("\n=== 1. P1: Compile-Time `const` Scalars & Static `.rodata` Lookup Tables ===")

    # 1a. Scalar consts + static .rodata [int] and bytes + helper passing + munmap_bytes(B) == -1
    const_src = """allow stdout
allow alloc

const POS_I = 42
const NEG_I = -1337
const HEX64 = 0x9E3779B97F4A7C15
const EXPR_I = (1 << 10) + 5
const DERIVED_I = (POS_I * 2) + EXPR_I
const FLAG_T = true
const FLAG_F = false
const PI_POS = 3.141592653589793
const NEG_F = -2.5
const GREET = "spar-rodata"

const LUT: [int] = [10, 20, 30, 40, -50, 0x7F4A7C15]
const RAW: bytes = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF]

pure fn sum_ints(a: [int]) int {
    s = 0
    for i in 0..len(a) {
        s += a[i]
    }
    return s
}

pure fn xor_bytes(b: bytes) int {
    x = 0
    for i in 0..len(b) {
        x = x ^ bytes_get(b, i)
    }
    return x
}

run {
    ok_scalar = (POS_I == 42) and ((NEG_I == -1337) and
                ((HEX64 == 0x9E3779B97F4A7C15) and ((EXPR_I == 1029) and
                ((DERIVED_I == 1113) and (FLAG_T and ((not FLAG_F) and
                ((PI_POS > 3.14159) and ((PI_POS < 3.14160) and
                ((NEG_F == -2.5) and (GREET == "spar-rodata"))))))))))

    idx = 2
    ok_lut = (len(LUT) == 6) and ((LUT[0] == 10) and ((LUT[idx] == 30) and
             ((LUT[4] == -50) and ((LUT[5] == 0x7F4A7C15) and
             (sum_ints(LUT) == (50 + 0x7F4A7C15))))))

    ok_raw = (len(RAW) == 6) and ((bytes_get(RAW, 0) == 0xDE) and
             ((bytes_get(RAW, 3) == 0xEF) and ((bytes_get(RAW, 5) == 0xFF) and
             (xor_bytes(RAW) == (((((0xDE ^ 0xAD) ^ 0xBE) ^ 0xEF) ^ 0x00) ^ 0xFF)))))

    rc_munmap = munmap_bytes(RAW)
    ok_munmap = (rc_munmap == -1)

    print("{ok_scalar}|{ok_lut}|{ok_raw}|{ok_munmap}")
}
"""
    run_spar_prog(td, "p1_const_scalars_and_rodata", const_src, expect_out="true|true|true|true", verify_wx=True)

    # 1b. Bounds-checked OOB traps on const [int] and const bytes -> trap 103
    run_spar_prog(td, "p1_const_lut_oob_hi_trap103", """const T: [int] = [1, 2, 3]
run {
    i = 3
    _ = T[i]
}
""", expect_rc=103)

    run_spar_prog(td, "p1_const_lut_oob_neg_trap103", """const T: [int] = [1, 2, 3]
run {
    i = -1
    _ = T[i]
}
""", expect_rc=103)

    run_spar_prog(td, "p1_const_bytes_oob_trap103", """const B: bytes = [7, 8, 9]
run {
    i = 3
    _ = bytes_get(B, i)
}
""", expect_rc=103)

    # 1c. Runtime alias protection: passing const bytes to helper that mutates -> trap 103 (cap == 0, no SIGSEGV!)
    run_spar_prog(td, "p1_const_bytes_alias_mut_trap103", """const B: bytes = [1, 2, 3, 4]
fn bad(x: bytes) {
    bytes_set(x, 0, 1)
}
run {
    bad(B)
}
""", expect_rc=103)

    # 1d. Compile-time immutability E0501 on BOTH host AND --target=x86_64
    e0501_cases = [
        ("assign_scalar", "const C = 1\nrun {\n    C = 2\n}\n"),
        ("addassign_scalar", "const C = 1\nrun {\n    C += 1\n}\n"),
        ("lut_idx_set", "const T: [int] = [1, 2]\nrun {\n    T[0] = 9\n}\n"),
        ("lut_ints_set", "const T: [int] = [1, 2]\nrun {\n    ints_set(T, 0, 9)\n}\n"),
        ("lut_push", "allow alloc\nconst T: [int] = [1, 2]\nrun {\n    push(T, 9)\n}\n"),
        ("bytes_set", "const B: bytes = [1, 2]\nrun {\n    bytes_set(B, 0, 9)\n}\n"),
        ("bytes_push", "allow alloc\nconst B: bytes = [1, 2]\nrun {\n    bytes_push(B, 9)\n}\n"),
        ("bytes_clear", "const B: bytes = [1, 2]\nrun {\n    bytes_clear(B)\n}\n"),
    ]
    diag_targets = [None, "x86_64"] if HOST_ARCH != "x86_64" else [None, "aarch64"]
    for cname, csrc in e0501_cases:
        for dtgt in diag_targets:
            tag = dtgt or "host"
            check_diag(td, f"p1_e0501_{cname}_{tag}", csrc, "E0501", cmd_verb="build", target=dtgt)

    # 1e. Module-scoped const visibility: public const works + 0 false W1002; private _CONST hidden
    mod_dir = os.path.join(td, "p1_mod_pkg")
    os.makedirs(mod_dir, exist_ok=True)
    with open(os.path.join(mod_dir, "constmod.spar"), "w", encoding="utf-8") as f:
        f.write("""const PUB_MAGIC = 0x1234
const PUB_TAB: [int] = [11, 22, 33]
const _PRIV_SECRET = 999

pure fn read_priv() int {
    return _PRIV_SECRET
}
""")
    pub_use_src = """allow stdout

use constmod

run {
    v = PUB_MAGIC + PUB_TAB[2] + read_priv()
    print("{v}")
}
"""
    sp_pub = os.path.join(mod_dir, "use_pub.spar")
    bp_pub = os.path.join(mod_dir, "use_pub.bin")
    with open(sp_pub, "w", encoding="utf-8") as f:
        f.write(pub_use_src)
    r_chk = subprocess.run([SPAR, "check", sp_pub], cwd=mod_dir, capture_output=True, text=True, timeout=15)
    comb_chk = r_chk.stdout + r_chk.stderr
    if r_chk.returncode == 0 and "W1002" not in comb_chk:
        ok("p1_mod_const_pub_no_w1002: clean rc=0 (0 W1002)")
    else:
        fail(f"p1_mod_const_pub_no_w1002: rc={r_chk.returncode} out={comb_chk[:300]!r}")

    r_bld = subprocess.run([SPAR, "build", sp_pub, "-o", bp_pub], cwd=mod_dir, capture_output=True, text=True, timeout=15)
    if r_bld.returncode != 0:
        fail(f"p1_mod_const_pub_run: build failed: {(r_bld.stdout + r_bld.stderr)[:300]!r}")
    else:
        r_run = subprocess.run([bp_pub], cwd=mod_dir, capture_output=True, text=True, timeout=15)
        want = str(0x1234 + 33 + 999)
        if r_run.returncode == 0 and r_run.stdout.strip() == want:
            ok(f"p1_mod_const_pub_run: rc=0 out={want!r}")
        else:
            fail(f"p1_mod_const_pub_run: rc={r_run.returncode} out={r_run.stdout!r}")

    priv_use_src = """allow stdout

use constmod

run {
    print("{_PRIV_SECRET}")
}
"""
    sp_priv = os.path.join(mod_dir, "use_priv.spar")
    with open(sp_priv, "w", encoding="utf-8") as f:
        f.write(priv_use_src)
    r_priv = subprocess.run([SPAR, "build", sp_priv, "-o", os.path.join(mod_dir, "use_priv.bin")],
                            cwd=mod_dir, capture_output=True, text=True, timeout=15)
    if r_priv.returncode != 0:
        ok(f"p1_mod_const_priv_hidden: rejected private _PRIV_SECRET (rc={r_priv.returncode})")
    else:
        fail("p1_mod_const_priv_hidden: expected rejection of private _PRIV_SECRET across module boundary")

    # 1f. std/crypto.spar .rodata migration verification: SHA-256, SHA-512, BLAKE3, SHA-3, Ed25519, ML-KEM-768, ML-DSA-65 KATs
    crypto_kat_src = """allow stdout
allow alloc

use std/crypto allow alloc

run {
    # SHA-256("abc")
    h256 = sha256_hex("abc")
    ok_sha256 = (h256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    # SHA-512("abc")
    h512 = bytes_to_hex(sha512_bytes(str_to_bytes("abc")))
    ok_sha512 = (h512 == "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")

    # BLAKE3("") and BLAKE3("abc")
    b3_e = blake3_hex("")
    b3_a = blake3_hex("abc")
    ok_b3 = (b3_e == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262") and
            (b3_a == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")

    # SHA3-256("abc") and SHA3-512("abc")
    s3_256 = bytes_to_hex(sha3_256_bytes(str_to_bytes("abc")))
    s3_512 = bytes_to_hex(sha3_512_bytes(str_to_bytes("abc")))
    ok_sha3 = (s3_256 == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532") and
              (s3_512 == "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")

    # Ed25519 RFC 8032 TV1
    ed_seed = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    ed_pub = ed25519_public_key(ed_seed)
    ed_sig = ed25519_sign(ed_seed, bytes_new(0))
    ok_ed = (bytes_to_hex(ed_pub) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a") and
            (ed25519_verify(ed_pub, bytes_new(0), ed_sig) and (not ed25519_verify(ed_pub, str_to_bytes("x"), ed_sig)))

    # ML-KEM-768 keygen + encaps + decaps + implicit rejection
    d = bytes_new(32)
    z = bytes_new(32)
    m = bytes_new(32)
    for i in 0..32 {
        bytes_push(d, i)
        bytes_push(z, 32 + i)
        bytes_push(m, 64 + i)
    }
    ek = bytes_new(1200)
    dk = bytes_new(2416)
    ct = bytes_new(1104)
    _kg = ml_kem_768_keygen(d, z, ek, dk)
    k1 = ml_kem_768_encaps(ek, m, ct) catch e { bytes_new(1) }
    k2 = ml_kem_768_decaps(dk, ct) catch e { bytes_new(1) }
    bytes_set(ct, 0, bytes_get(ct, 0) ^ 1)
    k_rej = ml_kem_768_decaps(dk, ct) catch e { bytes_new(1) }
    ok_kem = (len(k1) == 32) and (ct_eq_bytes(k1, k2) and (not ct_eq_bytes(k1, k_rej)))

    # ML-DSA-65 keygen + deterministic sign + verify + tamper reject
    pk = bytes_new(1952)
    sk = bytes_new(4032)
    rnd0 = bytes_zeroed(32)
    msg = str_to_bytes("spar-p1-rodata-kat")
    ctx = str_to_bytes("v080")
    rc_dsa = ml_dsa_65_keygen(ed_seed, pk, sk)
    sig = ml_dsa_65_sign(sk, msg, ctx, rnd0) catch e { bytes_new(0) }
    ok_dsa = (rc_dsa == 0) and ((len(sig) == 3309) and
             (ml_dsa_65_verify(pk, msg, ctx, sig) and (not ml_dsa_65_verify(pk, str_to_bytes("bad"), ctx, sig))))

    print("{ok_sha256}|{ok_sha512}|{ok_b3}|{ok_sha3}|{ok_ed}|{ok_kem}|{ok_dsa}")
}
"""
    run_spar_prog(td, "p1_std_crypto_rodata_kats", crypto_kat_src,
                  expect_out="true|true|true|true|true|true|true", extra_build_args=["--sandbox"], timeout=30)

    # 1g. All 6 targets: cross-build const program on native targets (W^X) + 0-import wasm32 live Node exec
    for tgt in CROSS_TARGETS:
        run_spar_prog(td, f"p1_const_cross_{tgt}", const_src, target=tgt, verify_wx=True)

    wasm_const_src = """const W_I = (1 << 8) + 42
const W_NEG = -19
const W_HEX = 0x9E3779B97F4A7C15
const W_BOOL = true
const W_FLT = -2.5
const W_STR = "wasm-ro"
const W_LUT: [int] = [3, 14, 15, 92, 65]
const W_RAW: bytes = [0x10, 0x20, 0x30, 0x40]

pure fn p1_wasm_const_check() int {
    if (W_I != 298) or (W_NEG != -19) { return -1 }
    if (W_HEX != 0x9E3779B97F4A7C15) or (not W_BOOL) { return -2 }
    if (W_FLT != -2.5) or (len(W_STR) != 7) { return -3 }
    if (len(W_LUT) != 5) or ((W_LUT[0] + W_LUT[4]) != 68) { return -4 }
    if (len(W_RAW) != 4) or ((bytes_get(W_RAW, 1) + bytes_get(W_RAW, 3)) != 0x60) { return -5 }
    return 2080
}
"""
    sp_w = os.path.join(td, "p1_const_wasm.spar")
    wp_w = os.path.join(td, "p1_const_wasm.wasm")
    with open(sp_w, "w", encoding="utf-8") as f:
        f.write(wasm_const_src)
    rw = subprocess.run([SPAR, "build", "--target=wasm32", sp_w, "-o", wp_w],
                        cwd=ROOT, capture_output=True, text=True, timeout=20)
    if rw.returncode != 0:
        fail(f"p1_const_wasm32: build failed: {(rw.stdout + rw.stderr)[:300]!r}")
    else:
        w_ok, w_det = validate_binary_wx(wp_w, "wasm32", check_zero_imports=True)
        if not w_ok:
            fail(f"p1_const_wasm32: {w_det}")
        elif NODE:
            rn = subprocess.run(
                [NODE, "-e",
                 f"const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync({wp_w!r}));"
                 f"const imps=WebAssembly.Module.imports(m);if(imps.length!==0)process.exit(9);"
                 f"const i=new WebAssembly.Instance(m,{{}});console.log(String(i.exports.p1_wasm_const_check()));"],
                cwd=td, capture_output=True, text=True, timeout=10,
            )
            if rn.returncode == 0 and rn.stdout.strip() == "2080":
                ok(f"p1_const_wasm32: 0 imports ({w_det}) + live Node returned 2080")
            else:
                fail(f"p1_const_wasm32: Node rc={rn.returncode} out={rn.stdout!r} err={rn.stderr!r}")
        else:
            ok(f"p1_const_wasm32: {w_det} (node not installed)")


# =============================================================================
# 2. P2 — Hot Integer Loops, Bounds Cache, Two-Pointer Hoisting, Cold Traps, Packed Dispatch
# =============================================================================
def test_p2_hot_int_loops(td):
    print("\n=== 2. P2: Hot Integer Loops, Bounds Cache, Two-Pointer Hoisting, Cold Traps & Packed Dispatch ===")

    # 2a. Two-pointer `for lo < hi` swap: normal reverse + 0-iter + OOB hi + neg lo -> trap 103
    twoptr_ok_src = """allow stdout
allow alloc

run {
    a = ints_new(7)
    for i in 0..7 { ints_set(a, i, (i + 1) * 10) }
    lo = 0
    hi = 6
    for lo < hi {
        t = a[lo]
        ints_set(a, lo, a[hi])
        ints_set(a, hi, t)
        lo += 1
        hi -= 1
    }
    ok_rev = (a[0] == 70) and ((a[3] == 40) and (a[6] == 10))

    # 0-iteration case (lo >= hi) must not touch array
    lo2 = 5
    hi2 = 2
    for lo2 < hi2 {
        t = a[lo2]
        ints_set(a, lo2, a[hi2])
        ints_set(a, hi2, t)
        lo2 += 1
        hi2 -= 1
    }
    ok_zero = (a[0] == 70) and ((lo2 == 5) and (hi2 == 2))
    print("{ok_rev}|{ok_zero}")
}
"""
    run_spar_prog(td, "p2_twoptr_rev_and_zero", twoptr_ok_src, expect_out="true|true")

    run_spar_prog(td, "p2_twoptr_oob_hi_trap103", """allow alloc
run {
    a = ints_new(5)
    lo = 0
    hi = 5
    for lo < hi {
        t = a[lo]
        ints_set(a, lo, a[hi])
        ints_set(a, hi, t)
        lo += 1
        hi -= 1
    }
}
""", expect_rc=103)

    run_spar_prog(td, "p2_twoptr_neg_lo_trap103", """allow alloc
run {
    a = ints_new(5)
    lo = -1
    hi = 3
    for lo < hi {
        t = a[lo]
        ints_set(a, lo, a[hi])
        ints_set(a, hi, t)
        lo += 1
        hi -= 1
    }
}
""", expect_rc=103)

    # 2b. Intra-block bcache soundness: valid hit + invalidated on i += 1 / push / branch
    run_spar_prog(td, "p2_bcache_valid_and_push", """allow stdout
allow alloc

run {
    a = ints_new(4)
    for k in 0..4 { ints_set(a, k, k + 10) }
    i = 2
    t = a[i]
    ints_set(a, i, 99)
    ok1 = (t == 12) and (a[i] == 99)

    # push grows a; reading newly pushed element must succeed
    push(a, 777)
    ok2 = (len(a) == 5) and (a[4] == 777)
    print("{ok1}|{ok2}")
}
""", expect_out="true|true")

    run_spar_prog(td, "p2_bcache_inval_inc_trap103", """allow alloc
run {
    a = ints_new(3)
    i = 2
    _ = a[i]
    i += 1
    _ = a[i]
}
""", expect_rc=103)

    run_spar_prog(td, "p2_bcache_inval_branch_trap103", """allow alloc
run {
    a = ints_new(3)
    i = 1
    _ = a[i]
    flag = 1
    if flag == 1 {
        i = 5
    }
    _ = a[i]
}
""", expect_rc=103)

    run_spar_prog(td, "p2_bcache_inval_push_trap103", """allow alloc
run {
    a = ints_new(3)
    i = 2
    _ = a[i]
    push(a, 10)
    _ = a[4]
}
""", expect_rc=103)

    # 2c. Constant-length bytes_zeroed(4096) + OOB 4096 -> trap 103 + bytes_push invalidates const len
    run_spar_prog(td, "p2_bytes_zeroed_const_len_and_push", """allow stdout
allow alloc

run {
    b = bytes_zeroed(4096)
    bytes_set(b, 4095, 0xAB)
    ok1 = (bytes_get(b, 0) == 0) and (bytes_get(b, 4095) == 0xAB)

    b2 = bytes_zeroed(4)
    bytes_push(b2, 42)
    ok2 = (len(b2) == 5) and (bytes_get(b2, 4) == 42)
    print("{ok1}|{ok2}")
}
""", expect_out="true|true")

    run_spar_prog(td, "p2_bytes_zeroed_oob_trap103", """allow alloc
run {
    b = bytes_zeroed(4096)
    _ = bytes_get(b, 4096)
}
""", expect_rc=103)

    # 2d. Cold trap stubs: trap 101 (+, -, *, spilled +=) and trap 103 (neg, OOB)
    run_spar_prog(td, "p2_cold_trap101_add", """run {
    x = 9223372036854775807
    y = 1
    _ = x + y
}
""", expect_rc=101)

    run_spar_prog(td, "p2_cold_trap101_sub", """run {
    x = (-9223372036854775807) - 1
    y = 1
    _ = x - y
}
""", expect_rc=101)

    run_spar_prog(td, "p2_cold_trap101_mul", """run {
    x = 3037000500
    y = 3037000500
    _ = x * y
}
""", expect_rc=101)

    run_spar_prog(td, "p2_cold_trap101_spilled_addassign", """fn spill_ovf(d: int) int {
    v0 = d + 1
    v1 = d + 2
    v2 = d + 3
    v3 = d + 4
    v4 = d + 5
    v5 = d + 6
    v6 = d + 7
    v7 = d + 8
    v8 = d + 9
    v9 = d + 10
    v10 = d + 11
    v11 = d + 12
    v12 = d + 13
    v13 = d + 14
    v14 = 9223372036854775807
    v14 += d
    return (((((((v0 + v1) + (v2 + v3)) + ((v4 + v5) + (v6 + v7))) +
               (((v8 + v9) + (v10 + v11)) + (v12 + v13))) + v14))
}
run {
    _ = spill_ovf(1)
}
""", expect_rc=101)

    run_spar_prog(td, "p2_cold_trap103_neg_idx", """allow alloc
run {
    a = ints_new(4)
    idx = -2
    _ = a[idx]
}
""", expect_rc=103)

    run_spar_prog(td, "p2_cold_trap103_oob_idx", """allow alloc
run {
    a = ints_new(4)
    idx = 4
    _ = a[idx]
}
""", expect_rc=103)

    # 2e. Packed >= 4-arm integer if/elif dispatch: 7 arms + fallthrough + else + mutated var + duplicate arm + bcache isolation
    dispatch_src = """allow stdout
allow alloc

fn dispatch7_else(op: int) int {
    r = 0
    if op == 10 { r = 1 }
    elif op == 20 { r = 2 }
    elif op == 30 { r = 3 }
    elif op == 40 { r = 4 }
    elif op == 50 { r = 5 }
    elif op == 60 { r = 6 }
    elif op == 70 { r = 7 }
    else { r = -1 }
    return r
}

fn dispatch7_noelse(op: int) int {
    r = 99
    if op == 1 { r = 11 }
    elif op == 2 { r = 22 }
    elif op == 3 { r = 33 }
    elif op == 4 { r = 44 }
    elif op == 5 { r = 55 }
    return r
}

fn dispatch_dup_and_mut(op_in: int) int {
    op = op_in
    r = 0
    if op == 5 {
        op = 999
        r = 100 + op
    } elif op == 5 {
        r = -999
    } elif op == 6 {
        r = 60
    } elif op == 7 {
        r = 70
    } elif op == 8 {
        r = 80
    } else {
        r = -1
    }
    return r
}

run {
    sum7 = 0
    for k in 1..8 { sum7 += dispatch7_else(k * 10) }
    ok_all = (sum7 == 28) and (dispatch7_else(99) == -1)
    ok_ft = (dispatch7_noelse(3) == 33) and (dispatch7_noelse(99) == 99)
    ok_dup = (dispatch_dup_and_mut(5) == 1099) and ((dispatch_dup_and_mut(7) == 70) and (dispatch_dup_and_mut(1) == -1))
    print("{ok_all}|{ok_ft}|{ok_dup}")
}
"""
    run_spar_prog(td, "p2_packed_dispatch_7arm", dispatch_src, expect_out="true|true|true")

    # Packed dispatch bcache isolation across arms: arm 2 sets idx OOB and reads -> must trap 103
    run_spar_prog(td, "p2_packed_dispatch_bcache_iso_trap103", """allow alloc
run {
    a = ints_new(4)
    i = 1
    _ = a[i]
    op = 2
    if op == 1 {
        _ = a[i]
    } elif op == 2 {
        i = 99
        _ = a[i]
    } elif op == 3 {
        _ = a[0]
    } elif op == 4 {
        _ = a[0]
    } elif op == 5 {
        _ = a[0]
    }
}
""", expect_rc=103)

    # 2f. Loop-scoped promotion on spilled while: 0 iters, normal exit, break, continue, return
    spilled_while_src = """allow stdout

fn spilled_while_mode(mode: int, limit: int) int {
    # Many live locals to force spilling
    s0 = 1
    s1 = 2
    s2 = 3
    s3 = 4
    s4 = 5
    s5 = 6
    s6 = 7
    s7 = 8
    s8 = 9
    s9 = 10
    s10 = 11
    s11 = 12
    s12 = 13
    s13 = 14
    acc = 0
    i = 0
    for i < limit {
        i += 1
        if (mode == 2) and ((i % 2) == 0) {
            continue
        }
        acc += i
        if (mode == 1) and (i == 4) {
            break
        }
        if (mode == 3) and (i == 3) {
            return acc + (s0 + s13)
        }
    }
    base = (((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7))) +
           (((s8 + s9) + (s10 + s11)) + (s12 + s13))
    return (acc * 1000) + base
}

run {
    r_zero = spilled_while_mode(0, 0)
    r_norm = spilled_while_mode(0, 5)
    r_brk  = spilled_while_mode(1, 10)
    r_cont = spilled_while_mode(2, 6)
    r_ret  = spilled_while_mode(3, 10)
    # base = sum(1..14) = 105
    # norm: acc=15 -> 15105; brk: acc=10 -> 10105; cont (odd 1+3+5=9): 9105; ret (1+2+3=6 + 15): 21
    print("{r_zero}|{r_norm}|{r_brk}|{r_cont}|{r_ret}")
}
"""
    run_spar_prog(td, "p2_spilled_while_promotion", spilled_while_src, expect_out="105|15105|10105|9105|21")

    # 2g. Exact output parity on fannkuch_redux (FANNKUCH=8629|30) and brainfuck (BF=8601503|200|1592601845)
    fannkuch_src = """allow stdout
allow alloc 4MB

run {
    n = 9
    perm = ints_new(n)
    perm1 = ints_new(n)
    count = ints_new(n)
    for i in 0..n {
        ints_set(perm1, i, i)
    }
    max_flips = 0
    checksum = 0
    r = n
    sign = 1
    for {
        for r != 1 {
            ints_set(count, r - 1, r)
            r -= 1
        }
        p0 = perm1[0]
        if p0 != 0 {
            for i in 0..n {
                ints_set(perm, i, perm1[i])
            }
            flips = 0
            k = perm[0]
            for k != 0 {
                lo = 0
                hi = k
                for lo < hi {
                    t = perm[lo]
                    ints_set(perm, lo, perm[hi])
                    ints_set(perm, hi, t)
                    lo += 1
                    hi -= 1
                }
                flips += 1
                k = perm[0]
            }
            if flips > max_flips { max_flips = flips }
            if sign == 1 { checksum += flips }
            else { checksum -= flips }
        }
        if sign == 1 {
            t = perm1[0]
            ints_set(perm1, 0, perm1[1])
            ints_set(perm1, 1, t)
            sign = 0
        } else {
            t = perm1[1]
            ints_set(perm1, 1, perm1[2])
            ints_set(perm1, 2, t)
            sign = 1
            done = 1
            for i in 2..n {
                if count[i] > 1 {
                    ints_set(count, i, count[i] - 1)
                    r = i
                    done = 0
                    break
                }
                if i == (n - 1) {
                    done = 1
                    break
                }
                ints_set(count, i, i + 1)
                t0 = perm1[0]
                for j in 0..(i + 1) {
                    ints_set(perm1, j, perm1[j + 1])
                }
                ints_set(perm1, i + 1, t0)
            }
            if done == 1 { break }
        }
    }
    print("FANNKUCH={checksum}|{max_flips}")
}
"""
    brainfuck_src = """allow stdout
allow alloc 4MB

run {
    prog = "++++++++++++++++++++[>++++++++++<-]>[>++++++++++++++++++++++++++++++++++++++++++++++++++[>++++++++++[>++++++++++<-]>[-<+>]<[-]<-]<.-]"
    plen = len(prog)
    jumps = ints_new(plen)
    stk = ints_new(plen)
    sp = 0
    for i in 0..plen {
        c = str_byte(prog, i)
        if c == 91 {
            ints_set(stk, sp, i)
            sp += 1
        } elif c == 93 {
            sp -= 1
            j = stk[sp]
            ints_set(jumps, j, i)
            ints_set(jumps, i, j)
        }
    }
    tape = bytes_zeroed(4096)
    pc = 0
    dp = 0
    ops = 0
    out_cnt = 0
    out_hash = 2166136261
    for pc < plen {
        c = str_byte(prog, pc)
        ops += 1
        if c == 43 {
            bytes_set(tape, dp, (bytes_get(tape, dp) + 1) & 255)
        } elif c == 45 {
            bytes_set(tape, dp, (bytes_get(tape, dp) - 1) & 255)
        } elif c == 62 {
            dp += 1
        } elif c == 60 {
            dp -= 1
        } elif c == 91 {
            if bytes_get(tape, dp) == 0 {
                pc = jumps[pc]
            }
        } elif c == 93 {
            if bytes_get(tape, dp) != 0 {
                pc = jumps[pc]
            }
        } elif c == 46 {
            out_cnt += 1
            out_hash = ((out_hash ^ bytes_get(tape, dp)) *% 16777619) & 0x7FFFFFFF
        }
        pc += 1
    }
    print("BF={ops}|{out_cnt}|{out_hash}")
}
"""
    run_spar_prog(td, "p2_fannkuch_redux_host", fannkuch_src, expect_out="FANNKUCH=8629|30", verify_wx=True)
    run_spar_prog(td, "p2_brainfuck_host", brainfuck_src, expect_out="BF=8601503|200|1592601845", verify_wx=True)
    other_linux = "x86_64" if HOST_ARCH == "aarch64" else "aarch64"
    run_spar_prog(td, f"p2_fannkuch_redux_{other_linux}", fannkuch_src, target=other_linux, verify_wx=True)
    run_spar_prog(td, f"p2_brainfuck_{other_linux}", brainfuck_src, target=other_linux, verify_wx=True)


# =============================================================================
# 3. L3 — `par for i in lo..hi { body }`
# =============================================================================
def test_l3_par_for(td):
    print("\n=== 3. L3: `par for i in lo..hi { body }` ===")

    # 3a. Multi-core 0..8192 int + bytes write vs sequential reference (normal + --sandbox)
    par_main_src = """allow stdout
allow alloc

run {
    n = 8192
    a = ints_new(n)
    b = ints_new(n)
    out = ints_new(n)
    ref = ints_new(n)
    bout = bytes_zeroed(n)
    bref = bytes_zeroed(n)
    for i in 0..n {
        ints_set(a, i, (i * 7) - 1000)
        ints_set(b, i, (i ^ 0x5A) + 13)
        ints_set(ref, i, (a[i] * 3) + b[i])
        bytes_set(bref, i, ((i * 11) + 5) & 255)
    }
    par for i in 0..n {
        out[i] = (a[i] * 3) + b[i]
        bytes_set(bout, i, ((i * 11) + 5) & 255)
    }
    ok_int = true
    ok_byt = true
    for i in 0..n {
        if out[i] != ref[i] { ok_int = false }
        if bytes_get(bout, i) != bytes_get(bref, i) { ok_byt = false }
    }
    print("{ok_int}|{ok_byt}")
}
"""
    run_spar_prog(td, "l3_par_for_8192_normal", par_main_src, expect_out="true|true", verify_wx=True)
    run_spar_prog(td, "l3_par_for_8192_sandbox", par_main_src, expect_out="true|true",
                  extra_build_args=["--sandbox"], verify_wx=True)

    # 3b. Edge ranges & constructs: empty 5..5, reversed 10..2, tiny <64 (0..17), non-zero lo (100..500),
    #     continue inside par for, body-local mutable vars, inner nested for with break
    par_edge_src = """allow stdout
allow alloc

run {
    out = ints_new(600)
    for k in 0..600 { ints_set(out, k, -1) }

    # Empty 5..5 and reversed 10..2 must not write anything
    par for i in 5..5 {
        out[i] = 999
    }
    par for i in 10..2 {
        out[i] = 888
    }
    ok_empty = (out[5] == -1) and ((out[2] == -1) and (out[9] == -1))

    # Tiny < 64 (0..17 sequential fast path)
    par for i in 0..17 {
        out[i] = (i * i) + 1
    }
    ok_tiny = (out[0] == 1) and ((out[16] == 257) and (out[17] == -1))

    # Non-zero lo (100..500) + continue + body-local mutable var + inner nested for with break
    par for i in 100..500 {
        if (i % 2) == 1 {
            continue
        }
        acc = 0
        for j in 0..10 {
            if j == 5 { break }
            acc += j
        }
        out[i] = i + acc
    }
    ok_nz = (out[99] == -1) and ((out[100] == 110) and ((out[101] == -1) and ((out[498] == 508) and (out[500] == -1))))
    print("{ok_empty}|{ok_tiny}|{ok_nz}")
}
"""
    run_spar_prog(td, "l3_par_for_edges", par_edge_src, expect_out="true|true|true")

    # 3c. Compile-time race-freedom E0503 checks on BOTH host AND --target=x86_64 (or aarch64)
    e0503_cases = [
        ("outer_scalar_mut", """allow alloc
run {
    sum = 0
    par for i in 0..100 {
        sum += i
    }
}
"""),
        ("non_i_idx_const", """allow alloc
run {
    out = ints_new(100)
    par for i in 0..100 {
        out[0] = i
    }
}
"""),
        ("non_i_idx_expr", """allow alloc
run {
    out = ints_new(102)
    par for i in 0..100 {
        out[i + 1] = i
    }
}
"""),
        ("ints_set_non_i", """allow alloc
run {
    out = ints_new(100)
    par for i in 0..100 {
        ints_set(out, 0, i)
    }
}
"""),
        ("outer_push", """allow alloc
run {
    out = seq_new(16)
    par for i in 0..100 {
        push(out, i)
    }
}
"""),
        ("outer_bytes_push", """allow alloc
run {
    b = bytes_new(16)
    par for i in 0..100 {
        bytes_push(b, 1)
    }
}
"""),
        ("impure_print", """allow stdout
run {
    par for i in 0..100 {
        print("{i}")
    }
}
"""),
        ("return_in_par_for", """fn bad_ret() int {
    par for i in 0..100 {
        return i
    }
    return 0
}
run {
    _ = bad_ret()
}
"""),
        ("break_in_par_for", """allow alloc
run {
    out = ints_new(100)
    par for i in 0..100 {
        if i == 5 { break }
        out[i] = i
    }
}
"""),
        ("nested_par_for", """allow alloc
run {
    out = ints_new(100)
    par for i in 0..10 {
        par for j in 0..10 {
            out[j] = j
        }
    }
}
"""),
        ("outer_map_mut", """allow alloc
run {
    m: {int: int} = {}
    par for i in 0..100 {
        m[i] = 1
    }
}
"""),
    ]
    diag_targets = [None, "x86_64"] if HOST_ARCH != "x86_64" else [None, "aarch64"]
    for cname, csrc in e0503_cases:
        for dtgt in diag_targets:
            tag = dtgt or "host"
            check_diag(td, f"l3_e0503_{cname}_{tag}", csrc, "E0503", cmd_verb="build", target=dtgt)

    # 3d. Cross-target W^X build + fail-closed E0411 on wasm32
    for tgt in CROSS_TARGETS:
        run_spar_prog(td, f"l3_par_for_cross_{tgt}", par_main_src, target=tgt, verify_wx=True)

    check_diag(td, "l3_par_for_wasm32_e0411", """allow alloc
run {
    out = ints_new(16)
    par for i in 0..16 {
        out[i] = i
    }
}
""", "E0411", cmd_verb="build", target="wasm32")


# =============================================================================
# 4. RT1 — Capability-Gated Real-Time Primitives (`sleep_ns`, `cpu_pin`, `arena_lock`)
# =============================================================================
def test_rt1_realtime(td):
    print("\n=== 4. RT1: Capability-Gated Real-Time Primitives (`sleep_ns`, `cpu_pin`, `arena_lock`) ===")

    # 4a. Live sleep_ns + cpu_pin + arena_lock (normal AND --sandbox)
    rt_src = """allow stdout
allow alloc
allow clock
allow mem.lock

run {
    # sleep_ns validation & real 2 ms sleep
    s_neg = sleep_ns(-1)
    s_zero = sleep_ns(0)
    t0 = clock_ns()
    s_2ms = sleep_ns(2000000)
    t1 = clock_ns()
    ok_sleep = (s_neg == -22) and ((s_zero == 0) and ((s_2ms == 0) and ((t1 - t0) >= 1000000)))

    # cpu_pin validation & core 0 pin
    p_neg = cpu_pin(-1)
    p_hi = cpu_pin(1024)
    p_0 = cpu_pin(0)
    ok_pin = (p_neg == -22) and ((p_hi == -22) and (p_0 == __EXPECT_PIN0__))

    # arena_lock outside arena -> -22; inside arena -> 0 or -1/-12 (RLIMIT_MEMLOCK safe, never crashes)
    a_out = arena_lock()
    a_in = -999
    arena 65536 {
        a_in = arena_lock()
    }
    ok_arena = (a_out == -22) and ((a_in == 0) or ((a_in == -1) or (a_in == -12)))

    print("{ok_sleep}|{ok_pin}|{ok_arena}")
}
"""
    # cpu_pin validation & core 0 pin (Darwin documents fail-closed -38 -ENOSYS)
    expect_pin0 = -38 if sys.platform == "darwin" else 0
    rt_src = rt_src.replace("__EXPECT_PIN0__", str(expect_pin0))
    run_spar_prog(td, "rt1_live_normal", rt_src, expect_out="true|true|true", verify_wx=True)
    run_spar_prog(td, "rt1_live_sandbox", rt_src, expect_out="true|true|true",
                  extra_build_args=["--sandbox"], verify_wx=True)

    # 4b. `spar sim --seed=1` deterministic virtual clock advance (5 virtual seconds in < 1.5s wall time)
    sim_src = """allow stdout
allow clock

run {
    t0 = sim_now_ms()
    rc = sleep_ns(5000000000)
    t1 = sim_now_ms()
    dt = t1 - t0
    print("{rc}|{dt}")
}
"""
    sp_sim = os.path.join(td, "rt1_sim_sleep.spar")
    with open(sp_sim, "w", encoding="utf-8") as f:
        f.write(sim_src)
    t_wall0 = time.perf_counter()
    r_sim = subprocess.run([SPAR, "sim", "--seed=1", sp_sim], cwd=ROOT, capture_output=True, text=True, timeout=15)
    wall_ms = (time.perf_counter() - t_wall0) * 1000.0
    if r_sim.returncode == 0 and "0|5000" in r_sim.stdout and wall_ms < 500.0:
        ok(f"rt1_spar_sim_virtual_sleep: virtual +5000 ms completed in {wall_ms:.1f} ms wall (no real 5s stall)")
    else:
        fail(f"rt1_spar_sim_virtual_sleep: rc={r_sim.returncode} wall={wall_ms:.1f}ms out={r_sim.stdout!r} err={r_sim.stderr!r}")

    # 4c. Compile-time capability enforcement: E0401, W1004, E0409
    check_diag(td, "rt1_e0401_sleep_no_clock", "run {\n    _ = sleep_ns(0)\n}\n", "E0401", cmd_verb="check")
    check_diag(td, "rt1_e0401_cpupin_no_memlock", "run {\n    _ = cpu_pin(0)\n}\n", "E0401", cmd_verb="check")
    check_diag(td, "rt1_e0401_arenalock_no_memlock", "run {\n    _ = arena_lock()\n}\n", "E0401", cmd_verb="check")

    check_diag(td, "rt1_w1004_unused_memlock", "allow stdout\nallow mem.lock\nrun {\n    print(\"hi\")\n}\n",
               "W1004", expect_rc=0, cmd_verb="check")

    check_diag(td, "rt1_e0409_max_allow_rejects_memlock",
               "allow stdout\nallow mem.lock\nrun {\n    _ = cpu_pin(0)\n    print(\"ok\")\n}\n",
               "E0409", extra_args=["--max-allow=stdout,alloc"], cmd_verb="check")

    # 4d. Cross-target W^X build + fail-closed E0411 on wasm32
    for tgt in CROSS_TARGETS:
        run_spar_prog(td, f"rt1_cross_{tgt}", rt_src, target=tgt, verify_wx=True)

    for bname, bsrc in [
        ("sleep_ns", "allow clock\nrun {\n    _ = sleep_ns(0)\n}\n"),
        ("cpu_pin", "allow mem.lock\nrun {\n    _ = cpu_pin(0)\n}\n"),
        ("arena_lock", "allow mem.lock\nrun {\n    _ = arena_lock()\n}\n"),
    ]:
        check_diag(td, f"rt1_wasm32_{bname}_e0411", bsrc, "E0411", cmd_verb="build", target="wasm32")


# =============================================================================
# 5. STD4 — 4 Leaf `atomic_*_i64` Intrinsics
# =============================================================================
def test_std4_atomics(td):
    print("\n=== 5. STD4: 4 Leaf `atomic_*_i64` Intrinsics ===")

    # 5a. Single-thread semantics + pure fn (0 effect bits) + INT64_MIN/MAX wraparound + CAS true/false
    atomic_st_src = """allow stdout
allow alloc

pure fn atomic_pure_helper(buf: [int]) int {
    imax = 9223372036854775807
    imin = (-9223372036854775807) - 1
    atomic_store_i64(buf, 0, imax)
    v0 = atomic_load_i64(buf, 0)
    old1 = atomic_add_i64(buf, 0, 1)
    v1 = atomic_load_i64(buf, 0)
    ok_wrap = (v0 == imax) and ((old1 == imax) and (v1 == imin))

    c_miss = atomic_cas_i64(buf, 0, 12345, 99)
    c_hit = atomic_cas_i64(buf, 0, imin, 777)
    v2 = atomic_load_i64(buf, 0)
    ok_cas = (not c_miss) and (c_hit and (v2 == 777))

    old2 = atomic_add_i64(buf, 0, -77)
    v3 = atomic_load_i64(buf, 0)
    ok_sub = (old2 == 777) and (v3 == 700)
    if ok_wrap and (ok_cas and ok_sub) { return 1 }
    return 0
}

run {
    a = ints_new(4)
    rc = atomic_pure_helper(a)
    print("{rc}")
}
"""
    run_spar_prog(td, "std4_atomic_single_thread_pure", atomic_st_src, expect_out="1", verify_wx=True)

    # 5b. Multi-thread 4-way parallel {} stress: 4 x 10,000 atomic_add_i64 -> exact 40,000 (normal + --sandbox)
    atomic_mt_src = """allow stdout
allow alloc

pure fn bump_10k(ctr: [int]) int {
    for _ in 0..10000 {
        _ = atomic_add_i64(ctr, 0, 1)
    }
    return 1
}

run {
    ctr = ints_new(2)
    atomic_store_i64(ctr, 0, 0)
    parallel {
        r0 = bump_10k(ctr)
        r1 = bump_10k(ctr)
        r2 = bump_10k(ctr)
        r3 = bump_10k(ctr)
    }
    tot = atomic_load_i64(ctr, 0)
    s = ((r0 + r1) + (r2 + r3))
    print("{tot}|{s}")
}
"""
    run_spar_prog(td, "std4_atomic_mt_4way_normal", atomic_mt_src, expect_out="40000|4", verify_wx=True)
    run_spar_prog(td, "std4_atomic_mt_4way_sandbox", atomic_mt_src, expect_out="40000|4",
                  extra_build_args=["--sandbox"], verify_wx=True)

    # 5c. Bounds safety traps -> trap 103
    run_spar_prog(td, "std4_atomic_load_neg_trap103", """allow alloc
run {
    a = ints_new(4)
    i = -1
    _ = atomic_load_i64(a, i)
}
""", expect_rc=103)

    run_spar_prog(td, "std4_atomic_store_oob_trap103", """allow alloc
run {
    a = ints_new(4)
    i = len(a)
    atomic_store_i64(a, i, 1)
}
""", expect_rc=103)

    run_spar_prog(td, "std4_atomic_add_oob_trap103", """allow alloc
run {
    a = ints_new(4)
    _ = atomic_add_i64(a, 99, 1)
}
""", expect_rc=103)

    run_spar_prog(td, "std4_atomic_cas_neg_trap103", """allow alloc
run {
    a = ints_new(4)
    i = -1
    _ = atomic_cas_i64(a, i, 0, 1)
}
""", expect_rc=103)

    # 5d. Compile-time checks: E0407 on Secret, E0501 on const [int], E0311 arity, E0411 on wasm32
    check_diag(td, "std4_e0407_secret", """allow alloc
run {
    a = ints_new(4)
    s = secret_from_bytes(bytes_zeroed(8))
    atomic_store_i64(a, 0, s)
}
""", "E0407", cmd_verb="build")

    check_diag(td, "std4_e0501_const_store", """const T: [int] = [1, 2, 3]
run {
    atomic_store_i64(T, 0, 9)
}
""", "E0501", cmd_verb="build")

    check_diag(td, "std4_e0501_const_add", """const T: [int] = [1, 2, 3]
run {
    _ = atomic_add_i64(T, 0, 1)
}
""", "E0501", cmd_verb="build")

    check_diag(td, "std4_e0501_const_cas", """const T: [int] = [1, 2, 3]
run {
    _ = atomic_cas_i64(T, 0, 1, 2)
}
""", "E0501", cmd_verb="build")

    check_diag(td, "std4_e0311_arity", """allow alloc
run {
    a = ints_new(4)
    _ = atomic_load_i64(a)
}
""", "E0311", cmd_verb="build")

    check_diag(td, "std4_e0411_wasm32", """allow alloc
run {
    a = ints_new(4)
    _ = atomic_load_i64(a, 0)
}
""", "E0411", cmd_verb="build", target="wasm32")

    # 5e. Cross-target W^X build
    for tgt in CROSS_TARGETS:
        run_spar_prog(td, f"std4_atomic_cross_{tgt}", atomic_mt_src, target=tgt, verify_wx=True)


# =============================================================================
# 7. STD4-Lib — `std/sync.spar` Lock-Free Primitives, SpinBarrier, SPSC & MPSC
# =============================================================================
def test_std_sync(td):
    print("\n=== 7. STD4-Lib: `std/sync.spar` Lock-Free Concurrency Primitives ===")

    # 7a. inspect --json confirms allowed == "alloc" + --strict --strict-fmt --strict-safety PASS
    r_ins = subprocess.run([SPAR, "inspect", "--json", "std/sync.spar"],
                           cwd=ROOT, capture_output=True, text=True, timeout=20)
    if r_ins.returncode != 0:
        fail(f"sync_inspect: rc={r_ins.returncode} err={r_ins.stderr[:250]!r}")
    else:
        try:
            doc = json.loads(r_ins.stdout)
            allowed = doc.get("allowed", "")
            if allowed == "alloc":
                ok("sync_inspect_std/sync.spar: allowed='alloc' (0 fs.*, 0 net.*, 0 proc)")
            else:
                fail(f"sync_inspect_std/sync.spar: expected allowed='alloc', got {allowed!r}")
        except Exception as exc:
            fail(f"sync_inspect_std/sync.spar: invalid JSON: {exc}")

    r_st = subprocess.run(
        [SPAR, "check", "--strict", "--strict-fmt", "--strict-safety", "std/sync.spar"],
        cwd=ROOT, capture_output=True, text=True, timeout=25,
    )
    if r_st.returncode == 0:
        ok("sync_strict_checks_std/sync.spar: --strict --strict-fmt --strict-safety PASS")
    else:
        fail(f"sync_strict_checks_std/sync.spar: rc={r_st.returncode} out={(r_st.stdout + r_st.stderr)[:350]!r}")

    # 7b. Multi-threaded parallel {} stress test (normal AND --sandbox) covering all 7 records
    sync_stress_src = """allow stdout
allow alloc

use std/mem
use std/sync allow alloc

pure fn _w_counter_5k(c: AtomicCounter) int {
    for _ in 0..5000 {
        _ = c.inc()
    }
    return 1
}

pure fn _w_flag_race(f: AtomicFlag) int {
    if not f.test_and_set() { return 1 }
    return 0
}

pure fn _w_once_race(o: OnceFlag, shared: [int], tid: int) int {
    won = 0
    if o.try_begin() {
        atomic_store_i64(shared, 0, 7777 + tid)
        o.finish()
        won = 1
    } else {
        o.wait()
    }
    v = atomic_load_i64(shared, 0)
    if (v >= 7777) and (v <= 7780) {
        return (won * 10) + 1
    }
    return -1
}

pure fn _w_barrier_4gen(b: SpinBarrier, vis: [int], tid: int) int {
    leaders = 0
    ok_all = 1
    for gen in 1..5 {
        # Write our slot for this generation, then sync
        atomic_store_i64(vis, tid, (gen * 100) + tid)
        if b.wait() { leaders += 1 }
        # Verify all 4 peers' writes from this generation are visible
        for p in 0..4 {
            if atomic_load_i64(vis, p) != ((gen * 100) + p) {
                ok_all = 0
            }
        }
        # Second barrier before next generation overwrites vis[]
        _ = b.wait()
    }
    if ok_all == 1 { return leaders }
    return -100
}

pure fn _w_spsc_int_prod(r: SpscRingInt) int {
    imin = (-9223372036854775807) - 1
    imax = 9223372036854775807
    for i in 0..2000 {
        v = i
        if i == 0 { v = imin }
        elif i == 1 { v = imax }
        for not r.try_push(v) {}
    }
    return 1
}

pure fn _w_spsc_int_cons(r: SpscRingInt, out1: [int]) int {
    imin = (-9223372036854775807) - 1
    imax = 9223372036854775807
    ok_all = 1
    for i in 0..2000 {
        for not r.try_pop(out1) {}
        want = i
        if i == 0 { want = imin }
        elif i == 1 { want = imax }
        if out1[0] != want { ok_all = 0 }
    }
    return ok_all
}

pure fn _w_spsc_bytes_prod(rb: SpscRingBytes, tmp: bytes) int {
    for i in 0..1000 {
        if (i % 2) == 0 {
            _ = mem_write_u32_le(tmp, 0, i)
            _ = mem_write_u32_le(tmp, 4, (i * 7) ^ 0x5A5A)
            for not rb.try_push_bytes(tmp, 0, 8) {}
        } else {
            off = -1
            for off < 0 {
                off = rb.try_acquire_write_slot()
            }
            _ = mem_write_u32_le(rb.slab, off, i)
            _ = mem_write_u32_le(rb.slab, off + 4, (i * 7) ^ 0x5A5A)
            if not rb.commit_write_slot(8) { return 0 }
        }
    }
    return 1
}

pure fn _w_spsc_bytes_cons(rb: SpscRingBytes, dst: bytes) int {
    ok_all = 1
    for i in 0..1000 {
        if (i % 2) == 0 {
            for rb.peek_len() < 0 {}
            v = rb.try_peek_view()
            if len(v) != 8 { ok_all = 0 }
            else {
                a = mem_read_u32_le(v, 0)
                b = mem_read_u32_le(v, 4)
                if (a != i) or (b != ((i * 7) ^ 0x5A5A)) { ok_all = 0 }
            }
            if not rb.commit_pop() { ok_all = 0 }
        } else {
            got = -1
            for got < 0 {
                got = rb.try_pop_into(dst, 0)
            }
            if got != 8 { ok_all = 0 }
            else {
                a = mem_read_u32_le(dst, 0)
                b = mem_read_u32_le(dst, 4)
                if (a != i) or (b != ((i * 7) ^ 0x5A5A)) { ok_all = 0 }
            }
        }
    }
    return ok_all
}

pure fn _w_mpsc_prod(q: MpscQueue, base: int) int {
    for i in 0..400 {
        if not q.push(base + i) { return 0 }
    }
    return 1
}

pure fn _w_mpsc_cons(q: MpscQueue) int {
    sum = 0
    for _ in 0..1200 {
        v = q.pop()
        if v == none { return -1 }
        sum += (v or 0)
    }
    return sum
}

run {
    imin = (-9223372036854775807) - 1

    # 1. AtomicCounter: 4 x 5,000 incs = 20,000 + fetch_add/fetch_sub/dec/cas/swap/INT64_MIN
    ctr = atomic_counter_new(0)
    parallel {
        cw0 = _w_counter_5k(ctr)
        cw1 = _w_counter_5k(ctr)
        cw2 = _w_counter_5k(ctr)
        cw3 = _w_counter_5k(ctr)
    }
    c_20k = ctr.load()
    fa_old = ctr.fetch_add(10)
    fs_old = ctr.fetch_sub(5)
    d_new = ctr.dec()
    cas_no = ctr.cas(123, 999)
    cas_ok = ctr.cas(20004, imin)
    sw_old = ctr.swap(42)
    ok_ctr = (((cw0 + cw1) + (cw2 + cw3)) == 4) and ((c_20k == 20000) and ((fa_old == 20000) and ((fs_old == 20010) and
             ((d_new == 20004) and ((not cas_no) and (cas_ok and ((sw_old == imin) and (ctr.load() == 42))))))))

    # 2. AtomicFlag: 4-thread test_and_set race -> exactly ONE winner
    flg = atomic_flag_new(false)
    parallel {
        fw0 = _w_flag_race(flg)
        fw1 = _w_flag_race(flg)
        fw2 = _w_flag_race(flg)
        fw3 = _w_flag_race(flg)
    }
    flg_wins = ((fw0 + fw1) + (fw2 + fw3))
    was_set = flg.is_set()
    flg.clear()
    ok_flg = (flg_wins == 1) and (was_set and (not flg.is_set()))

    # 3. OnceFlag: 4-thread race -> exactly ONE initializer, all 4 see initialized value
    once = once_flag_new()
    shared = ints_new(4)
    atomic_store_i64(shared, 0, 0)
    parallel {
        o0 = _w_once_race(once, shared, 0)
        o1 = _w_once_race(once, shared, 1)
        o2 = _w_once_race(once, shared, 2)
        o3 = _w_once_race(once, shared, 3)
    }
    # Each peer returns 1 (saw valid init) + 10 if winner -> total must be 14
    ok_once = (((o0 + o1) + (o2 + o3)) == 14) and once.is_done()

    # 4. SpinBarrier: 4 threads x 4 cyclic generations with shared memory visibility
    bar = spin_barrier_new(4) catch e { exit(21) }
    vis = ints_new(8)
    parallel {
        b0 = _w_barrier_4gen(bar, vis, 0)
        b1 = _w_barrier_4gen(bar, vis, 1)
        b2 = _w_barrier_4gen(bar, vis, 2)
        b3 = _w_barrier_4gen(bar, vis, 3)
    }
    ok_bar = (((b0 + b1) + (b2 + b3)) == 4)

    # 5. SpscRingInt: concurrent 2,000 items (incl INT64_MIN/MAX) + try_pop_opt + dropped_count + close drain
    ri = spsc_ring_int_new(64) catch e { exit(22) }
    ri_out1 = ints_new(1)
    parallel {
        rp_ok = _w_spsc_int_prod(ri)
        rc_ok = _w_spsc_int_cons(ri, ri_out1)
    }
    # Sequential edge checks on fresh small ring (cap=2): try_pop_opt, drop on full, close drain
    ri2 = spsc_ring_int_new(2) catch e { exit(23) }
    _ = ri2.try_push(11)
    _ = ri2.try_push(22)
    drop_full = not ri2.try_push(33)
    ri2.close()
    drop_closed = not ri2.try_push(44)
    p1 = ri2.try_pop_opt()
    p2 = ri2.try_pop_opt()
    p3 = ri2.try_pop_opt()
    ok_ri = (rp_ok == 1) and ((rc_ok == 1) and (drop_full and (drop_closed and
            ((ri2.dropped_count() == 2) and (ri2.is_closed() and
            (((p1 or -1) == 11) and (((p2 or -1) == 22) and (p3 == none))))))))

    # 6. SpscRingBytes: concurrent 1,000 frames + 0-byte frame + -2 small-buffer preservation
    rb = spsc_ring_bytes_new(32, 16) catch e { exit(24) }
    rb_tmp = bytes_zeroed(16)
    rb_dst = bytes_zeroed(16)
    parallel {
        bp_ok = _w_spsc_bytes_prod(rb, rb_tmp)
        bc_ok = _w_spsc_bytes_cons(rb, rb_dst)
    }
    # 0-byte frame & -2 small-buffer preservation
    rb2 = spsc_ring_bytes_new(4, 16) catch e { exit(25) }
    empty_b = bytes_zeroed(4)
    ok_zpush = rb2.try_push_bytes(empty_b, 0, 0)
    ok_zpeek = (rb2.peek_len() == 0) and (len(rb2.try_peek_view()) == 0)
    ok_zpop = (rb2.try_pop_into(empty_b, 0) == 0)
    frame6 = bytes_zeroed(6)
    for k in 0..6 { bytes_set(frame6, k, 65 + k) }
    _ = rb2.try_push_bytes(frame6, 0, 6)
    tiny_dst = bytes_zeroed(3)
    rc_small = rb2.try_pop_into(tiny_dst, 0)
    big_dst = bytes_zeroed(8)
    rc_good = rb2.try_pop_into(big_dst, 0)
    ok_rb = (bp_ok == 1) and ((bc_ok == 1) and (ok_zpush and (ok_zpeek and (ok_zpop and
            ((rc_small == -2) and ((rc_good == 6) and ((bytes_get(big_dst, 0) == 65) and (bytes_get(big_dst, 5) == 70))))))))

    # 7. MpscQueue: 3 producers x 400 = 1,200 items + 1 consumer + fail-closed INT64_MIN rejection
    mq = mpsc_queue_new(64) catch e { exit(26) }
    parallel {
        mp0 = _w_mpsc_prod(mq, 1)
        mp1 = _w_mpsc_prod(mq, 1001)
        mp2 = _w_mpsc_prod(mq, 2001)
        msum = _w_mpsc_cons(mq)
    }
    # Expected sum: sum(1..400) + sum(1001..1400) + sum(2001..2400) = 3 * 80200 + 400 * 3000 = 1440600
    rej_try = not mq.try_push(imin)
    rej_blk = not mq.push(imin)
    ok_mq = (((mp0 + mp1) + mp2) == 3) and ((msum == 1440600) and
            ((mq.pushed_count() == 1200) and ((mq.popped_count() == 1200) and
            (rej_try and (rej_blk and (mq.dropped_count() == 2))))))

    print("{ok_ctr}|{ok_flg}|{ok_once}|{ok_bar}|{ok_ri}|{ok_rb}|{ok_mq}")
}
"""
    run_spar_prog(td, "sync_stress_normal", sync_stress_src,
                  expect_out="true|true|true|true|true|true|true", verify_wx=True, timeout=30)
    run_spar_prog(td, "sync_stress_sandbox", sync_stress_src,
                  expect_out="true|true|true|true|true|true|true",
                  extra_build_args=["--sandbox"], verify_wx=True, timeout=30)

    # 7c. Invalid constructor checks return ! str error
    bad_ctors_src = """allow stdout
allow alloc

use std/sync allow alloc

run {
    e1 = false
    _ = spin_barrier_new(0) catch _ {
        e1 = true
        spin_barrier_new(1) catch _ { exit(31) }
    }
    e2 = false
    _ = spsc_ring_int_new(3) catch _ {
        e2 = true
        spsc_ring_int_new(2) catch _ { exit(32) }
    }
    e3 = false
    _ = spsc_ring_bytes_new(4, 0) catch _ {
        e3 = true
        spsc_ring_bytes_new(2, 1) catch _ { exit(33) }
    }
    e4 = false
    _ = mpsc_queue_new(0) catch _ {
        e4 = true
        mpsc_queue_new(1) catch _ { exit(34) }
    }
    print("{e1}|{e2}|{e3}|{e4}")
}
"""
    run_spar_prog(td, "sync_invalid_constructors", bad_ctors_src, expect_out="true|true|true|true")

    # 7d. 4-target W^X cross-build + fail-closed E0411 on wasm32
    for tgt in CROSS_TARGETS:
        run_spar_prog(td, f"sync_cross_{tgt}", sync_stress_src, target=tgt, verify_wx=True)

    check_diag(td, "sync_wasm32_e0411", """allow alloc
use std/sync allow alloc
run {
    c = atomic_counter_new(0)
    _ = c.inc()
}
""", "E0411", cmd_verb="build", target="wasm32")


# =============================================================================
# 8. Wave 2 Red-Team Regressions (C1..C5, H1..H4, M1..M4, L1..L2)
# =============================================================================
def test_wave2_redteam_regressions(td):
    print("\n=== 8. Wave 2 Red-Team Regressions (C1..C5, H1..H4, M1..M4, L1..L2) ===")

    # 8.1 C1 + C2: Aliased const [int] & const bytes mutation -> trap 103 on native (0 SIGSEGV!)
    c1_int_cases = [
        ("push_ret", "allow alloc\nconst T: [int] = [1, 2, 3, 4, 5, 6, 7, 8]\nfn f(x: [int]) [int] {\n    push(x, 99)\n    return x\n}\nrun {\n    _ = f(T)\n}\n"),
        ("push_local_alias", "allow alloc\nconst T: [int] = [1, 2, 3, 4, 5, 6, 7, 8]\nrun {\n    y = T\n    push(y, 99)\n}\n"),
        ("ints_set", "const T: [int] = [1, 2, 3, 4, 5, 6, 7, 8]\nfn f(x: [int]) {\n    ints_set(x, 0, 99)\n}\nrun {\n    f(T)\n}\n"),
        ("idx_set", "const T: [int] = [1, 2, 3, 4, 5, 6, 7, 8]\nfn f(x: [int]) {\n    x[0] = 99\n}\nrun {\n    f(T)\n}\n"),
        ("atomic_store", "const T: [int] = [1, 2, 3, 4, 5, 6, 7, 8]\nfn f(x: [int]) {\n    atomic_store_i64(x, 0, 99)\n}\nrun {\n    f(T)\n}\n"),
        ("atomic_add", "const T: [int] = [1, 2, 3, 4, 5, 6, 7, 8]\nfn f(x: [int]) {\n    _ = atomic_add_i64(x, 0, 1)\n}\nrun {\n    f(T)\n}\n"),
        ("atomic_cas", "const T: [int] = [1, 2, 3, 4, 5, 6, 7, 8]\nfn f(x: [int]) {\n    _ = atomic_cas_i64(x, 0, 1, 99)\n}\nrun {\n    f(T)\n}\n"),
        ("sha256_ws_k", "allow alloc\nuse std/crypto allow alloc\nrun {\n    ws = sha256_ws_new()\n    ints_set(ws.k, 0, 0)\n}\n"),
    ]
    for cname, csrc in c1_int_cases:
        run_spar_prog(td, f"rt_c1_const_int_alias_{cname}_trap103", csrc, expect_rc=103)

    c2_bytes_cases = [
        ("bytes_push", "allow alloc\nconst B: bytes = [10, 20, 30, 40]\nfn g(b: bytes) {\n    bytes_push(b, 50)\n}\nrun {\n    g(B)\n}\n"),
        ("bytes_push_str", "allow alloc\nconst B: bytes = [10, 20, 30, 40]\nfn g(b: bytes) {\n    bytes_push_str(b, \"x\")\n}\nrun {\n    g(B)\n}\n"),
        ("bytes_set", "const B: bytes = [10, 20, 30, 40]\nfn g(b: bytes) {\n    bytes_set(b, 0, 99)\n}\nrun {\n    g(B)\n}\n"),
        ("bytes_clear", "const B: bytes = [10, 20, 30, 40]\nfn g(b: bytes) {\n    bytes_clear(b)\n}\nrun {\n    g(B)\n}\n"),
    ]
    for cname, csrc in c2_bytes_cases:
        run_spar_prog(td, f"rt_c2_const_bytes_alias_{cname}_trap103", csrc, expect_rc=103)

    run_spar_prog(td, "rt_c2_munmap_const_bytes_and_empty_seq_push", """allow stdout
allow alloc

const B: bytes = [10, 20, 30, 40]

fn try_unmap(b: bytes) int {
    rc = munmap_bytes(b)
    if (rc == -1) and ((len(b) == 4) and (bytes_get(b, 3) == 40)) { return 1 }
    return 0
}

run {
    ok_unmap = (try_unmap(B) == 1)
    # Empty stack literal [] MUST still grow cleanly via push (not falsely trapped!)
    xs = []
    push(xs, 42)
    push(xs, 99)
    ok_empty_push = (len(xs) == 2) and ((xs[0] == 42) and (xs[1] == 99))
    print("{ok_unmap}|{ok_empty_push}")
}
""", expect_out="true|true")

    # C1 + C2 on --target=wasm32 live via Node.js: aliased mutations MUST trap (WebAssembly.RuntimeError: unreachable)
    wasm_c12_src = """allow alloc

const WT: [int] = [1, 2, 3, 4]
const WB: bytes = [10, 20, 30, 40]

fn _bad_ints_set(x: [int]) int {
    ints_set(x, 0, 99)
    return x[0]
}

fn _bad_push(x: [int]) int {
    push(x, 99)
    return len(x)
}

fn _bad_bytes_set(b: bytes) int {
    bytes_set(b, 0, 99)
    return bytes_get(b, 0)
}

fn _bad_bytes_push(b: bytes) int {
    bytes_push(b, 1)
    return len(b)
}

fn test_ints_set() int { return _bad_ints_set(WT) }
fn test_push() int { return _bad_push(WT) }
fn test_bytes_set() int { return _bad_bytes_set(WB) }
fn test_bytes_push() int { return _bad_bytes_push(WB) }
"""
    sp_wc = os.path.join(td, "rt_c12_wasm32.spar")
    wp_wc = os.path.join(td, "rt_c12_wasm32.wasm")
    with open(sp_wc, "w", encoding="utf-8") as f:
        f.write(wasm_c12_src)
    rwc = subprocess.run([SPAR, "build", "--target=wasm32", sp_wc, "-o", wp_wc],
                         cwd=ROOT, capture_output=True, text=True, timeout=20)
    if rwc.returncode != 0:
        fail(f"rt_c12_wasm32_build: rc={rwc.returncode} out={(rwc.stdout + rwc.stderr)[:300]!r}")
    else:
        w_ok, w_det = validate_binary_wx(wp_wc, "wasm32", check_zero_imports=True)
        if not w_ok:
            fail(f"rt_c12_wasm32_wx: {w_det}")
        elif NODE:
            for fn_name in ("test_ints_set", "test_push", "test_bytes_set", "test_bytes_push"):
                rn = subprocess.run(
                    [NODE, "-e",
                     f"const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync({wp_wc!r}));"
                     f"const i=new WebAssembly.Instance(m,{{}});"
                     f"try {{ i.exports.{fn_name}(); console.log('NO_TRAP'); process.exit(2); }}"
                     f"catch (e) {{ if (e instanceof WebAssembly.RuntimeError && /unreachable/.test(e.message)) "
                     f"{{ console.log('TRAPPED'); process.exit(0); }} console.log('OTHER:'+e); process.exit(3); }}"],
                    cwd=td, capture_output=True, text=True, timeout=10,
                )
                if rn.returncode == 0 and rn.stdout.strip() == "TRAPPED":
                    ok(f"rt_c12_wasm32_{fn_name}: WebAssembly.RuntimeError unreachable")
                else:
                    fail(f"rt_c12_wasm32_{fn_name}: rc={rn.returncode} out={rn.stdout!r} err={rn.stderr!r}")
        else:
            ok(f"rt_c12_wasm32: {w_det} (node not installed)")

    # 8.2 C3: check_two_ptr_loop_safe double lo+=1 / hi-=1, nested for, fail before a[hi]
    run_spar_prog(td, "rt_c3_twoptr_double_lo_inc_trap103", """allow alloc
run {
    a = [1, 2, 3]
    lo = 0
    hi = 2
    for lo < hi {
        lo += 1
        lo += 1
        lo += 1
        _ = a[lo]
        hi -= 1
    }
}
""", expect_rc=103)

    run_spar_prog(td, "rt_c3_twoptr_double_hi_dec_trap103", """allow alloc
run {
    a = [1, 2, 3]
    lo = 0
    hi = 1
    for lo < hi {
        hi -= 1
        hi -= 1
        a[hi] = 999
        lo += 1
    }
}
""", expect_rc=103)

    run_spar_prog(td, "rt_c3_twoptr_nested_for_hi_dec_trap103", """allow alloc
run {
    a = [1, 2, 3, 4]
    lo = 0
    hi = 2
    for lo < hi {
        for _ in 0..3 {
            hi -= 1
        }
        _ = a[hi]
        _ = a[lo]
        lo += 1
    }
}
""", expect_rc=103)

    run_spar_prog(td, "rt_c3_twoptr_early_fail_not_trap103", """allow stdout
allow alloc

fn f() int ! str {
    a = [1, 2]
    lo = 0
    hi = 99
    for lo < hi {
        fail "early"
        _ = a[hi]
        _ = a[lo]
        lo += 1
        hi -= 1
    }
    return 0
}

run {
    got = ""
    _ = f() catch e {
        got = err_root(e)
        -1
    }
    print("{got}")
}
""", expect_out="early")

    # 8.3 C4: AArch64 par for with >= 10 captured outer locals in a call-free leaf body
    c4_src = """allow stdout
allow alloc

run {
    n = 1024
    c0 = 1
    c1 = 2
    c2 = 3
    c3 = 4
    c4 = 5
    c5 = 6
    c6 = 7
    c7 = 8
    c8 = 9
    c9 = 10
    src_a = ints_new(n)
    out = ints_new(n)
    for i in 0..n { ints_set(src_a, i, i * 2) }
    # 12 distinct outer captures (10 ints + src_a + out) in a call-free leaf body
    par for i in 0..n {
        s = ((((c0 + c1) + (c2 + c3)) + ((c4 + c5) + (c6 + c7))) + (c8 + c9))
        out[i] = src_a[i] + s
    }
    ok_all = true
    for i in 0..n {
        if out[i] != ((i * 2) + 55) { ok_all = false }
    }
    print("{ok_all}")
}
"""
    run_spar_prog(td, "rt_c4_par_for_12_captures_host", c4_src, expect_out="true", verify_wx=True)
    other_linux = "x86_64" if HOST_ARCH == "aarch64" else "aarch64"
    run_spar_prog(td, f"rt_c4_par_for_12_captures_{other_linux}", c4_src, target=other_linux, verify_wx=True)

    # 8.4 C5: check_par_for_body & strict callee par_checks -> ALL 5 bypasses rejected with E0503 on host & x86_64
    c5_cases = [
        ("local_alias", """allow alloc
run {
    out = ints_new(100)
    par for i in 0..100 {
        alias = out
        alias[0] = i
    }
}
"""),
        ("pure_helper_mut", """allow alloc
pure fn sneak(a: [int], v: int) {
    ints_set(a, 0, v)
}
run {
    out = ints_new(100)
    par for i in 0..100 {
        sneak(out, i)
    }
}
"""),
        ("rec_field_arr_write", """allow alloc
record Box {
    arr: [int]
}
run {
    rec = Box(arr: ints_new(100))
    par for i in 0..100 {
        rec.arr[0] = i
    }
}
"""),
        ("rec_mutating_method", """allow alloc
record MutBox {
    arr: [int]
    fn mutate_arr() {
        ints_set(arr, 0, 1)
    }
}
run {
    rec = MutBox(arr: ints_new(100))
    par for i in 0..100 {
        rec.mutate_arr()
    }
}
"""),
        ("helper_fs_read", """allow fs.read
allow alloc
fn peek_file() int {
    s = fs_read("/etc/hosts") or ""
    return len(s)
}
run {
    out = ints_new(100)
    par for i in 0..100 {
        out[i] = peek_file()
    }
}
"""),
    ]
    diag_targets = [None, "x86_64"] if HOST_ARCH != "x86_64" else [None, "aarch64"]
    for cname, csrc in c5_cases:
        for dtgt in diag_targets:
            tag = dtgt or "host"
            check_diag(td, f"rt_c5_par_for_{cname}_{tag}", csrc, "E0503", cmd_verb="build", target=dtgt)

    # 8.5 H1: block_is_leaf_fp with par for inside for & arena loop
    h1_src = """allow stdout
allow alloc

run {
    out = ints_new(256)
    for k in 0..4 {
        par for i in 0..256 {
            out[i] = (i * 3) + k
        }
    }
    ok_pf = (out[0] == 3) and (out[255] == 768)

    acc_arr = ints_new(16)
    arena 16384 {
        for j in 0..16 {
            ints_set(acc_arr, j, (j + 1) * 11)
        }
    }
    ok_ar = (acc_arr[0] == 11) and (acc_arr[15] == 176)
    print("{ok_pf}|{ok_ar}")
}
"""
    run_spar_prog(td, "rt_h1_leaf_fp_par_for_and_arena_host", h1_src, expect_out="true|true", verify_wx=True)
    run_spar_prog(td, f"rt_h1_leaf_fp_par_for_and_arena_{other_linux}", h1_src, target=other_linux, verify_wx=True)

    # 8.7 M2: bcache_clear across parallel {} -> OOB access after parallel { i = 5 } MUST trap 103
    run_spar_prog(td, "rt_m2_bcache_clear_parallel_trap103", """allow alloc
run {
    a = [10, 20]
    i = 0
    _ = a[i]
    parallel {
        i = 5
        _d = 1
    }
    _ = a[i]
}
""", expect_rc=103)

    # 8.8 M3: spar inspect --json reports sleep_ns, cpu_pin, arena_lock effects ("clock" and "mem.lock")
    m3_src = """allow clock
allow mem.lock

fn rt_worker() int {
    _ = sleep_ns(0)
    _ = cpu_pin(0)
    _ = arena_lock()
    return 0
}

run {
    _ = rt_worker()
}
"""
    sp_m3 = os.path.join(td, "rt_m3_inspect.spar")
    with open(sp_m3, "w", encoding="utf-8") as f:
        f.write(m3_src)
    r_m3 = subprocess.run([SPAR, "inspect", "--json", sp_m3], cwd=ROOT, capture_output=True, text=True, timeout=15)
    if r_m3.returncode != 0:
        fail(f"rt_m3_inspect_rt_effects: rc={r_m3.returncode} err={r_m3.stderr[:250]!r}")
    else:
        try:
            doc = json.loads(r_m3.stdout)
            fn_map = {fn.get("name"): fn.get("effects", "") for fn in doc.get("functions", [])}
            eff = fn_map.get("rt_worker", "")
            if "clock" in eff and "mem.lock" in eff:
                ok(f"rt_m3_inspect_rt_effects: rt_worker effects={eff!r}")
            else:
                fail(f"rt_m3_inspect_rt_effects: expected 'clock' and 'mem.lock' in rt_worker effects, got {eff!r} (all={fn_map!r})")
        except Exception as exc:
            fail(f"rt_m3_inspect_rt_effects: invalid JSON: {exc}")

    # 8.9 M4: spar sim unified clock_ns() after sleep_ns(2500000) -> exact 2500000 ns delta, 0 real wait
    m4_src = """allow stdout
allow clock

run {
    t0 = clock_ns()
    rc = sleep_ns(2500000)
    t1 = clock_ns()
    dt = t1 - t0
    print("{rc}|{dt}")
}
"""
    sp_m4 = os.path.join(td, "rt_m4_sim_clock_ns.spar")
    with open(sp_m4, "w", encoding="utf-8") as f:
        f.write(m4_src)
    t_w0 = time.perf_counter()
    r_m4 = subprocess.run([SPAR, "sim", "--seed=1", sp_m4], cwd=ROOT, capture_output=True, text=True, timeout=15)
    wall_m4 = (time.perf_counter() - t_w0) * 1000.0
    if r_m4.returncode == 0 and "0|2500000" in r_m4.stdout and wall_m4 < 500.0:
        ok(f"rt_m4_sim_clock_ns_exact: exact +2500000 ns in {wall_m4:.1f} ms wall")
    else:
        fail(f"rt_m4_sim_clock_ns_exact: rc={r_m4.returncode} wall={wall_m4:.1f}ms out={r_m4.stdout!r} err={r_m4.stderr!r}")

    # 8.10 Internal EFF_PARAM_MUT (bit 25) must NOT leak into --max-allow E0409 checks
    r_ma = subprocess.run(
        [SPAR, "check", "--strict", "--max-allow=stdout", "examples/hello.spar"],
        cwd=ROOT, capture_output=True, text=True, timeout=15,
    )
    if r_ma.returncode == 0 and "E0409" not in (r_ma.stdout + r_ma.stderr):
        ok("rt_max_allow_no_param_mut_leak: examples/hello.spar --strict --max-allow=stdout PASS")
    else:
        fail(f"rt_max_allow_no_param_mut_leak: rc={r_ma.returncode} out={r_ma.stdout!r} err={r_ma.stderr!r}")

    # 8.11 ISSUE-096: ARM64 mode-7 leaf functions must NEVER allocate x16/x17 (IP0/IP1) to locals
    issue096_src = """allow stdout

pure fn delta_pct(base_val: float, cand_val: float) float {
    diff = cand_val - base_val
    if diff < 0.0 { diff = 0.0 - diff }
    denom = base_val
    if denom < 0.0 { denom = 0.0 - denom }
    if denom < 0.000000001 {
        if diff < 0.000000001 { return 0.0 }
        return 100.0
    }
    return (diff / denom) * 100.0
}

pure fn five_local_f64(a: float, b: float) float {
    c = a + b
    d = a * 3.141592653589793
    e = b * 0.000000001
    if d < 0.000000001 { return e }
    if e < 0.0000000001 { return c }
    return (d / c) + e
}

run {
    r1 = delta_pct(100.0, 105.0)
    r2 = delta_pct(-100.0, -105.0)
    r3 = delta_pct(0.0, 0.0)
    r4 = delta_pct(0.0, 1.0)
    r5 = five_local_f64(2.0, 3.0)
    print("{r1}|{r2}|{r3}|{r4}|{(r5 > 1.25 and r5 < 1.26)}")
}
"""
    run_spar_prog(td, "rt_issue096_arm64_leaf_x16_clobber", issue096_src, expect_out="5.0|5.0|0.0|100.0|true")


def main():
    print(f"=== SparLang v0.8.0 Wave 2 Comprehensive Test Suite (host={HOST_ARCH}, bin={SPAR}) ===")
    td = tempfile.mkdtemp(prefix="spar_v080_wave2_")
    try:
        test_p1_const_rodata(td)
        test_p2_hot_int_loops(td)
        test_l3_par_for(td)
        test_rt1_realtime(td)
        test_std4_atomics(td)
        test_std_sync(td)
        test_wave2_redteam_regressions(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSUMMARY: {PASSED} passed, {FAILED} failed")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
