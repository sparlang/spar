#!/usr/bin/env python3
"""Regression test suite for SparLang v0.6 Project Turbo:
  - Wave A: `n = len(x)` & `ints_new(N)` static bounds elision across `bytes_get`,
            `str_byte`, `bytes_set`, `ints_set`, `b[i]`, `s[i]`, `a[i]`, plus
            adversarial invalidation soundness (all mutated/OOB cases MUST trap 103).
  - Wave B1: Tree-shaken ARMv8.0-Crypto hardware SHA-256 (`sha256_hw_compress`),
             AT_HWCAP detection (0 syscalls, --sandbox safe), FIPS 180-4 & boundary
             bit-exactness, OOB/overflow trap 103, E0407 Secret check, par_map safety,
             and 5-target cross-compilation.
  - Wave B2: Fast Ed25519 (Shamir double scalarmult, dbl-2008-hwcd, unrolled
             GF(2^255-19) mul/sq, Bernstein addition chains) & X25519 RFC 8032/7748
             vectors, torsion/canonical-S checks, and nested arena (ISSUE-038).
"""

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", str(ROOT / "bin" / "spar")))
IS_MACOS = platform.system().lower() == "darwin"
HOST_TARGET = "macos-arm64" if IS_MACOS else ("aarch64" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64")

PASSED = 0
FAILED = 0


def run_test(name, fn):
    global PASSED, FAILED
    try:
        fn()
        print(f"  [PASS] {name}")
        PASSED += 1
    except Exception as exc:
        print(f"  [FAIL] {name}: {exc}")
        FAILED += 1


def build_and_run(tmp: Path, name: str, code: str, extra_flags=None):
    src = tmp / f"{name}.spar"
    out = tmp / name
    src.write_text(code)
    flags = list(extra_flags or [])
    if not any(f.startswith("--target=") for f in flags):
        flags.append(f"--target={HOST_TARGET}")
    cmd = [SPAR, "build"] + flags + [str(src), "-o", str(out)]
    r_b = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    assert r_b.returncode == 0, f"build failed: {r_b.stdout}\n{r_b.stderr}"
    r_r = subprocess.run([str(out)], cwd=str(ROOT), capture_output=True, text=True)
    return r_r


def main():
    tmp = Path(tempfile.mkdtemp(prefix="spar_v06_turbo_"))
    try:
        # 1. Wave A: static bounds elision verified via `spar inspect` + runtime exactness
        def t_wave_a_bounds_elision():
            code = """allow stdout
allow alloc

fn sum_ints(a: [int]) int {
    n = len(a)
    acc = 0
    for i in 0..n {
        acc = acc +% a[i]
    }
    return acc
}

fn scan_bytes(b: bytes) int {
    n = len(b)
    cnt = 0
    for i in 0..n {
        if bytes_get(b, i) == 65 { cnt = cnt +% 1 }
    }
    return cnt
}

fn scan_str_idx(s: str) int {
    n = len(s)
    tot = 0
    for i in 0..n {
        tot = tot +% str_byte(s, i) +% s[i]
    }
    return tot
}

fn fill_fixed() int {
    a = ints_new(16)
    for i in 0..16 {
        ints_set(a, i, i * 3)
    }
    s = 0
    for i in 0..16 {
        s = s +% a[i]
    }
    return s
}

fn flip_bytes(b: bytes) int {
    n = len(b)
    for i in 0..n {
        bytes_set(b, i, b[i] ^ 1)
    }
    return bytes_get(b, 0)
}

run {
    a = ints_new(10)
    for i in 0..10 { ints_set(a, i, i + 1) }
    b = bytes_new(8)
    bytes_push(b, 65)
    bytes_push(b, 66)
    bytes_push(b, 65)
    s1 = sum_ints(a)
    s2 = scan_bytes(b)
    s3 = scan_str_idx("AB")
    s4 = fill_fixed()
    s5 = flip_bytes(b)
    print("{s1} {s2} {s3} {s4} {s5}")
}
"""
            r = build_and_run(tmp, "wave_a_elide", code)
            assert r.returncode == 0, r.stderr
            assert r.stdout.strip() == "55 2 262 360 64", repr(r.stdout)

            insp = subprocess.run(
                [SPAR, "inspect", str(tmp / "wave_a_elide.spar")],
                cwd=str(ROOT), capture_output=True, text=True,
            )
            assert insp.returncode == 0, insp.stderr
            data = json.loads(insp.stdout)
            if platform.machine().lower() in ("aarch64", "arm64"):
                fn_map = {f["name"]: f for f in data["functions"]}
                for fname in ("sum_ints", "scan_bytes", "scan_str_idx", "fill_fixed"):
                    assert fn_map[fname]["runtime_checks"] == 0, f"{fname} had runtime checks: {fn_map[fname]}"
                    assert fn_map[fname]["proven_checks"] >= 1, f"{fname} had 0 proven checks: {fn_map[fname]}"

        # 2. Wave A soundness: every mutation/rebind case MUST invalidate and trap 103
        def t_wave_a_invalidation_soundness():
            cases = [
                ("rebind_seq_straight", """allow alloc
fn f(b: bytes) int {
    s = bytes_new(4)
    bytes_push(s, 1)
    bytes_push(s, 2)
    bytes_push(s, 3)
    n = len(s)
    s = b
    tot = 0
    for i in 0..n { tot += bytes_get(s, i) }
    return tot
}
run {
    tiny = bytes_new(1)
    bytes_push(tiny, 9)
    _ = f(tiny)
}"""),
                ("rebind_seq_in_if", """allow alloc
fn f(b: bytes, cond: int) int {
    s = bytes_new(4)
    for k in 0..4 { bytes_push(s, k) }
    n = len(s)
    if cond == 1 {
        s = b
    }
    tot = 0
    for i in 0..n { tot += bytes_get(s, i) }
    return tot
}
run {
    tiny = bytes_new(1)
    bytes_push(tiny, 9)
    _ = f(tiny, 1)
}"""),
                ("mutate_n_after_len", """allow alloc
run {
    s = bytes_new(4)
    bytes_push(s, 1)
    bytes_push(s, 2)
    n = len(s)
    n += 1
    tot = 0
    for i in 0..n { tot += bytes_get(s, i) }
}"""),
                ("rebind_seq_in_outer_loop", """allow alloc
fn f(tiny: bytes) int {
    s = bytes_new(4)
    for k in 0..4 { bytes_push(s, k) }
    n = len(s)
    tot = 0
    for outer in 0..2 {
        for i in 0..n { tot += bytes_get(s, i) }
        s = tiny
    }
    return tot
}
run {
    tiny = bytes_new(1)
    bytes_push(tiny, 9)
    _ = f(tiny)
}"""),
                ("rebind_seq_inside_for", """allow alloc
fn f(tiny: bytes) int {
    s = bytes_new(4)
    for k in 0..4 { bytes_push(s, k) }
    n = len(s)
    tot = 0
    for i in 0..n {
        tot += bytes_get(s, i)
        s = tiny
    }
    return tot
}
run {
    tiny = bytes_new(1)
    bytes_push(tiny, 9)
    _ = f(tiny)
}"""),
                ("conditional_outer_n_len", """allow alloc
fn f(cond: int) int {
    s = bytes_new(2)
    bytes_push(s, 1)
    bytes_push(s, 2)
    n = 10
    if cond == 1 {
        n = len(s)
    }
    tot = 0
    for i in 0..n { tot += bytes_get(s, i) }
    return tot
}
run { _ = f(0) }"""),
            ]
            for cname, code in cases:
                r = build_and_run(tmp, f"wa_inv_{cname}", code)
                assert r.returncode == 103, f"{cname}: expected trap 103, got rc={r.returncode}"

        # 3. Wave B1: Hardware SHA-256 bit-exactness across FIPS 180-4, boundaries & 1 MiB + --sandbox
        def t_wave_b1_sha256_exact_and_sandbox():
            code = """allow stdout
allow alloc
use std/crypto allow alloc

run {
    print("empty:{sha256_hex(\"\")}")
    print("abc:{sha256_hex(\"abc\")}")
    print("448:{sha256_hex(\"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq\")}")
    lens = [0, 1, 55, 56, 57, 63, 64, 65, 127, 128, 129, 513]
    for li in 0..len(lens) {
        n = lens[li]
        b = bytes_new(n + 8)
        for i in 0..n { bytes_push(b, ((i * 37) + 11) & 255) }
        print("L{n}:{bytes_to_hex(sha256_bytes(b))}")
    }
    big = bytes_new(1048576 + 16)
    for i in 0..1048576 { bytes_push(big, ((i * 131) + 7) & 255) }
    print("1M:{bytes_to_hex(sha256_bytes(big))}")
}
"""
            expected = {
                "empty": hashlib.sha256(b"").hexdigest(),
                "abc": hashlib.sha256(b"abc").hexdigest(),
                "448": hashlib.sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").hexdigest(),
                "1M": hashlib.sha256(bytes(((i * 131 + 7) & 255) for i in range(1048576))).hexdigest(),
            }
            for n in [0, 1, 55, 56, 57, 63, 64, 65, 127, 128, 129, 513]:
                expected[f"L{n}"] = hashlib.sha256(bytes(((i * 37 + 11) & 255) for i in range(n))).hexdigest()

            for flags, tag in [([], "normal"), (["--sandbox"], "sandbox")]:
                r = build_and_run(tmp, f"sha_exact_{tag}", code, extra_flags=flags)
                assert r.returncode == 0, f"{tag} failed: rc={r.returncode} {r.stderr}"
                seen = 0
                for line in r.stdout.splitlines():
                    k, _, v = line.partition(":")
                    if k in expected:
                        assert v == expected[k], f"{tag} {k}: got {v}, want {expected[k]}"
                        seen += 1
                assert seen == len(expected), f"{tag}: saw {seen}/{len(expected)} vectors"

        # 4. Wave B1: sha256_hw_compress OOB & overflow traps (deterministic trap 103 on AArch64)
        def t_wave_b1_hw_oob_traps():
            if platform.machine() != "aarch64":
                return
            cases = [
                ("short_state", "h = ints_new(7)\n    b = bytes_new(64)\n    for i in 0..64 { bytes_push(b, 0) }\n    _ = sha256_hw_compress(h, b, 0, 1)"),
                ("neg_off", "h = ints_new(8)\n    b = bytes_new(64)\n    for i in 0..64 { bytes_push(b, 0) }\n    _ = sha256_hw_compress(h, b, -1, 1)"),
                ("neg_nblocks", "h = ints_new(8)\n    b = bytes_new(64)\n    for i in 0..64 { bytes_push(b, 0) }\n    _ = sha256_hw_compress(h, b, 0, -1)"),
                ("huge_nblocks", "h = ints_new(8)\n    b = bytes_new(64)\n    for i in 0..64 { bytes_push(b, 0) }\n    _ = sha256_hw_compress(h, b, 0, 33554432)"),
                ("oob_len", "h = ints_new(8)\n    b = bytes_new(64)\n    for i in 0..63 { bytes_push(b, 0) }\n    _ = sha256_hw_compress(h, b, 0, 1)"),
                ("off_overflow", "h = ints_new(8)\n    b = bytes_new(64)\n    for i in 0..64 { bytes_push(b, 0) }\n    _ = sha256_hw_compress(h, b, 9223372036854775800, 1)"),
            ]
            for cname, body in cases:
                code = f"allow alloc\nrun {{\n    {body}\n}}\n"
                r = build_and_run(tmp, f"sha_oob_{cname}", code)
                assert r.returncode == 103, f"{cname}: expected trap 103, got rc={r.returncode}"

        # 5. Wave B1: E0407 Secret & E0301 type checks on sha256_hw_compress
        def t_wave_b1_secret_and_types():
            sec_src = tmp / "sha_sec.spar"
            sec_src.write_text("""allow alloc
run {
    h = ints_new(8)
    s = secret_new(64)
    _ = sha256_hw_compress(h, s, 0, 0)
}
""")
            r = subprocess.run([SPAR, "check", str(sec_src)], cwd=str(ROOT), capture_output=True, text=True)
            assert r.returncode != 0 and "E0407" in (r.stdout + r.stderr), r.stdout + r.stderr

            ty_src = tmp / "sha_ty.spar"
            ty_src.write_text("""allow alloc
run {
    b = bytes_new(64)
    _ = sha256_hw_compress(b, b, 0, 0)
}
""")
            r2 = subprocess.run([SPAR, "check", str(ty_src)], cwd=str(ROOT), capture_output=True, text=True)
            assert r2.returncode != 0 and "E0301" in (r2.stdout + r2.stderr), r2.stdout + r2.stderr

        # 6. Wave B1: parallel concurrent hardware SHA-256 thread safety (pure fn!)
        def t_wave_b1_par_map_sha256():
            code = """allow stdout
allow alloc

pure fn hash_worker(h: [int], b: bytes) int {
    ok = sha256_hw_compress(h, b, 0, 4)
    if not ok { return -1 }
    return h[0]
}

fn make_iv() [int] {
    h = ints_new(8)
    ints_set(h, 0, 0x6a09e667)
    ints_set(h, 1, 0xbb67ae85)
    ints_set(h, 2, 0x3c6ef372)
    ints_set(h, 3, 0xa54ff53a)
    ints_set(h, 4, 0x510e527f)
    ints_set(h, 5, 0x9b05688c)
    ints_set(h, 6, 0x1f83d9ab)
    ints_set(h, 7, 0x5be0cd19)
    return h
}

fn make_buf(seed: int) bytes {
    b = bytes_new(256)
    for j in 0..256 { bytes_push(b, (seed + j) & 255) }
    return b
}

run {
    h0 = make_iv()
    h1 = make_iv()
    h2 = make_iv()
    h3 = make_iv()
    b0 = make_buf(11)
    b1 = make_buf(23)
    b2 = make_buf(37)
    b3 = make_buf(53)
    parallel {
        r0 = hash_worker(h0, b0)
        r1 = hash_worker(h1, b1)
        r2 = hash_worker(h2, b2)
        r3 = hash_worker(h3, b3)
    }
    e0 = hash_worker(make_iv(), b0)
    e1 = hash_worker(make_iv(), b1)
    e2 = hash_worker(make_iv(), b2)
    e3 = hash_worker(make_iv(), b3)
    if (r0 != e0 or r1 != e1) or (r2 != e2 or r3 != e3) { print("MISMATCH"); return }
    print("OK {r0}")
}
"""
            r = build_and_run(tmp, "sha_par", code)
            assert r.returncode == 0 and r.stdout.strip().startswith("OK "), f"{r.returncode} {r.stdout} {r.stderr}"

        # 7. Wave B2: Fast Ed25519 RFC 8032 vectors, torsion/canonical-S, X25519, & nested arena (ISSUE-038)
        def t_wave_b2_ed25519_and_x25519():
            code = """allow stdout
allow alloc
use std/crypto allow alloc

run {
    # RFC 8032 Vector 1 (empty)
    sk1 = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk1 = ed25519_public_key(sk1)
    sig1 = ed25519_sign(sk1, str_to_bytes(""))
    if bytes_to_hex(pk1) != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" { print("FAIL pk1"); return }
    if bytes_to_hex(sig1) != "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" { print("FAIL sig1"); return }
    if not ed25519_verify(pk1, str_to_bytes(""), sig1) { print("FAIL v1"); return }

    # RFC 8032 Vector 2 (0x72)
    sk2 = hex_to_bytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pk2 = ed25519_public_key(sk2)
    m2 = hex_to_bytes("72")
    sig2 = ed25519_sign(sk2, m2)
    if bytes_to_hex(pk2) != "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c" { print("FAIL pk2"); return }
    if bytes_to_hex(sig2) != "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00" { print("FAIL sig2"); return }
    if not ed25519_verify(pk2, m2, sig2) { print("FAIL v2"); return }

    # RFC 8032 Vector 3 (0xaf82)
    sk3 = hex_to_bytes("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    pk3 = ed25519_public_key(sk3)
    m3 = hex_to_bytes("af82")
    sig3 = ed25519_sign(sk3, m3)
    if bytes_to_hex(pk3) != "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025" { print("FAIL pk3"); return }
    if bytes_to_hex(sig3) != "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a" { print("FAIL sig3"); return }
    if not ed25519_verify(pk3, m3, sig3) { print("FAIL v3"); return }

    # Tampered signature, tampered msg, low-order torsion pubkey, non-canonical S >= L
    bad_s = bytes_slice(sig2, 0, 64)
    bytes_set(bad_s, 63, 0x10)
    if ed25519_verify(pk2, m2, bad_s) { print("FAIL noncanon_S"); return }
    if ed25519_verify(pk2, m3, sig2) { print("FAIL wrong_msg"); return }
    tors = hex_to_bytes("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
    if ed25519_verify(tors, m2, sig2) { print("FAIL torsion"); return }

    # ISSUE-038: ed25519_verify & ed25519_sign inside nested arena 1048576
    arena 1048576 {
        s_in = ed25519_sign(sk1, m3)
        if not ed25519_verify(pk1, m3, s_in) { print("FAIL arena_ed"); return }
    }

    # RFC 7748 X25519 + checked low-order rejection
    priv_a = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    pub_b = hex_to_bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    sh = x25519(priv_a, pub_b)
    if bytes_to_hex(sh) != "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742" { print("FAIL x25519"); return }
    zero32 = hex_to_bytes("0000000000000000000000000000000000000000000000000000000000000000")
    low_ok = 0
    _bad = x25519_checked(priv_a, zero32) catch _e { low_ok = 1; bytes_new(1) }
    if low_ok != 1 { print("FAIL x25519_low"); return }

    print("ALL_ED_X25519_OK")
}
"""
            r = build_and_run(tmp, "ed_x25519", code)
            assert r.returncode == 0 and r.stdout.strip() == "ALL_ED_X25519_OK", f"{r.returncode} {r.stdout} {r.stderr}"

        # 8. Cross-platform 5-target build of std/crypto (SHA-256 + Ed25519)
        def t_five_target_crypto_builds():
            src = tmp / "crypto_5t.spar"
            src.write_text("""allow stdout
allow alloc
use std/crypto allow alloc

run {
    h = sha256_hex("hello")
    sk = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk = ed25519_public_key(sk)
    sig = ed25519_sign(sk, str_to_bytes("hi"))
    ok = ed25519_verify(pk, str_to_bytes("hi"), sig)
    print("{h} {ok}")
}
""")
            for tgt in ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
                out = tmp / f"c5_{tgt}"
                r = subprocess.run(
                    [SPAR, "build", f"--target={tgt}", str(src), "-o", str(out)],
                    cwd=str(ROOT), capture_output=True, text=True,
                )
                assert r.returncode == 0, f"target={tgt} failed: {r.stdout}\n{r.stderr}"
                assert out.exists() and out.stat().st_size > 1000, f"target={tgt} empty output"

        # 9. Red-Team regressions: C1-C6, H1-H2 Wave A soundness escapes (ALL MUST trap 103!)
        def t_rt_wave_a_all_escapes_trap():
            cases = [
                ("C1_lit_rebind", """allow alloc
fn pwn(b: bytes) int {
    n = len(b)
    n = 9999
    tot = 0
    for i in 0..n { tot = tot +% bytes_get(b, i) }
    return tot
}
run {
    b = bytes_new(4)
    bytes_push(b, 1)
    _ = pwn(b)
}"""),
                ("C2_typed_rebind", """allow alloc
fn pwn(b: bytes) int {
    n = len(b)
    n: int = 9999
    tot = 0
    for i in 0..n { tot = tot +% bytes_get(b, i) }
    return tot
}
run {
    b = bytes_new(4)
    bytes_push(b, 1)
    _ = pwn(b)
}"""),
                ("C3_neon_rebind", """allow alloc
fn pwn(b: bytes) int {
    n = len(b)
    for j in 0..100 { n = n +% j }
    tot = 0
    for i in 0..n { tot = tot +% bytes_get(b, i) }
    return tot
}
run {
    b = bytes_new(4)
    bytes_push(b, 1)
    _ = pwn(b)
}"""),
                ("C4_slot_reuse_for_in", """allow alloc
fn pwn(b: bytes, bad_idx: [int]) int {
    if true {
        t0 = 0
        t1 = 0
        t2 = 0
        for j in 0..len(b) { _ = j + t0 + t1 + t2 }
    }
    tot = 0
    for x in bad_idx {
        tot = tot +% bytes_get(b, x)
    }
    return tot
}
run {
    b = bytes_new(4)
    bytes_push(b, 1)
    bad = [9999]
    _ = pwn(b, bad)
}"""),
                ("C5_push_in_loop_known_len", """allow alloc
fn pwn() int {
    a = ints_new(4)
    b = ints_new(5)
    for j in 0..10 {
        idx = len(a)
        ints_set(b, idx, 42)
        push(a, 1)
    }
    return b[0]
}
run { _ = pwn() }"""),
                ("C6_stale_sys_cores_ints_new", """allow alloc
fn pwn() int {
    k = 10000
    a = ints_new(sys_cores())
    ints_set(a, 9999, k)
    return a[9999]
}
run { _ = pwn() }"""),
                ("H1_for_len_plus_k", """allow alloc
fn pwn(b: bytes) int {
    tot = 0
    for i in 0..len(b) + 100 { tot = tot +% bytes_get(b, i) }
    return tot
}
run {
    b = bytes_new(4)
    bytes_push(b, 1)
    _ = pwn(b)
}"""),
                ("H2_munmap_invalidation", """allow alloc
allow fs.read
run {
    b = mmap_readonly("/etc/hosts")
    n = len(b)
    _ = munmap_bytes(b)
    tot = 0
    for i in 0..n { tot = tot +% bytes_get(b, i) }
}"""),
            ]
            for cname, code in cases:
                r = build_and_run(tmp, f"rt_{cname}", code)
                assert r.returncode == 103, f"Red-Team {cname}: expected trap 103, got rc={r.returncode}"

        # 10. Red-Team regressions: C7 (failed fs_read -> trap 103, not SIGSEGV), L2 (range int), L3 (sha256_bytes on failed fs_read), M1 (spar sim + hw sha256)
        def t_rt_wave_b1_hardening():
            if platform.machine().lower() in ("aarch64", "arm64"):
                # C7: failed fs_read (ptr=NULL, len=-1) MUST trap 103 in sha256_hw_compress
                c7_code = """allow alloc
allow fs.read
run {
    h = ints_new(8)
    bad = fs_read("/definitely/does/not/exist/spar_rt_c7")
    _ = sha256_hw_compress(h, bad, 0, 1)
}
"""
                r_c7 = build_and_run(tmp, "rt_c7", c7_code)
                assert r_c7.returncode == 103, f"C7: expected trap 103, got rc={r_c7.returncode}"

            # L2 + L3: range-typed int args to sha256_hw_compress AND sha256_bytes on failed fs_read
            l23_code = """allow stdout
allow alloc
allow fs.read
use std/crypto allow alloc

run {
    off: 0..64 = 0
    nb: 0..16 = 0
    h = ints_new(8)
    b = bytes_new(64)
    _ = sha256_hw_compress(h, b, off, nb)
    bad = fs_read("/definitely/does/not/exist/spar_rt_l3")
    d = bytes_to_hex(sha256_bytes(bad))
    print("{d}")
}
"""
            r_l23 = build_and_run(tmp, "rt_l23", l23_code)
            assert r_l23.returncode == 0, f"L2/L3 failed: rc={r_l23.returncode} {r_l23.stderr}"
            assert r_l23.stdout.strip() == hashlib.sha256(b"").hexdigest(), repr(r_l23.stdout)

            # M1: spar sim (--spar-sim-seed=42) + hardware SHA-256 preserves auxv cleanly
            m1_src = tmp / "rt_m1_sim.spar"
            m1_src.write_text("""allow stdout
allow alloc
allow clock
use std/crypto allow alloc

run {
    _t = clock_ns()
    print("{sha256_hex(\"abc\")}")
}
""")
            r_m1 = subprocess.run(
                [SPAR, "sim", "--seed=42", str(m1_src)],
                cwd=str(ROOT), capture_output=True, text=True,
            )
            assert r_m1.returncode == 0, f"M1 sim failed: {r_m1.stdout}\n{r_m1.stderr}"
            assert hashlib.sha256(b"abc").hexdigest() in r_m1.stdout, repr(r_m1.stdout)

        run_test("Wave A: n=len(x) & ints_new(N) static bounds elision (0 runtime checks)", t_wave_a_bounds_elision)
        run_test("Wave A: mutation/rebind invalidation soundness (6/6 trap 103)", t_wave_a_invalidation_soundness)
        run_test("Wave B1: ARMv8-Crypto SHA-256 bit-exactness (16 vectors + 1MiB, normal & --sandbox)", t_wave_b1_sha256_exact_and_sandbox)
        run_test("Wave B1: sha256_hw_compress OOB & overflow traps (6/6 trap 103)", t_wave_b1_hw_oob_traps)
        run_test("Wave B1: sha256_hw_compress E0407 Secret & E0301 type enforcement", t_wave_b1_secret_and_types)
        run_test("Wave B1: par_map concurrent hardware SHA-256 thread safety", t_wave_b1_par_map_sha256)
        run_test("Wave B2: Fast Ed25519 RFC 8032 + torsion/S<L + arena (ISSUE-038) + X25519", t_wave_b2_ed25519_and_x25519)
        run_test("Cross-platform: 5-target std/crypto builds (Linux/macOS/Windows)", t_five_target_crypto_builds)
        run_test("Red-Team C1-C6 & H1-H2: Wave A soundness escapes all trap 103 (8/8)", t_rt_wave_a_all_escapes_trap)
        run_test("Red-Team C7/M1/L2/L3: failed fs_read trap 103, range ints, spar sim auxv", t_rt_wave_b1_hardening)

    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nProject Turbo Suite: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
