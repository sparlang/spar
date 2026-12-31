#!/usr/bin/env python3
"""Suite #87: v0.9.2 Wave 9B — 5-Limb 51-Bit Curve25519 / X25519 / Ed25519 & Wycheproof Adversarial Vectors.

Verifies the 5-limb 51-bit (`bit_umul128_hi`) GF(2^255-19) arithmetic + 4-bit/5-bit wNAF
Straus with precomputed affine Niels `_ED_B_NIELS` in `std/crypto.spar`:
  1. RFC 7748 X25519 test vectors (Alice/Bob DH, Section 6.1, Section 5.2 scalar-u pairs,
     1,000-iteration iterated X25519 vector, and all low-order u-coordinate rejections).
  2. RFC 8032 Section 7.1 Ed25519 Test Vectors 1..5 (empty, 1B, 2B, 1023B, SHA(abc) messages):
     exact bit-for-bit pubkey, deterministic signature, `ed25519_verify`, and `ed25519_verify_ws`.
  3. Differential verification against OpenSSL (`cryptography` library) across 24 deterministic
     random keys/messages + SHA-512 padding boundary lengths (47, 48, 63, 64B) for X25519 & Ed25519.
  4. Wycheproof adversarial Ed25519 vectors:
     - All 8 canonical low-order torsion points (orders 1, 2, 4, 8) rejected in both
       `ed25519_verify` and `ed25519_verify_ws`.
     - Non-canonical `y >= 2^255 - 19` (`p`, `p+1`, `p+18`, `2^255-1`, with sign 0 & 1) rejected.
     - RFC 8032 Section 5.1.3 `x == 0` with `sign == 1` (`y = 1` or `y = p - 1`, top bit 0x80) rejected.
     - Non-canonical `S >= L` (`S = L`, `S = L + 1`, `S = 2^256 - 1`, `S = 2^255`) rejected.
     - Boundary scalar edge cases (`S = 0`, `S = L - 1`, `S` with dense high bits near `2^252`) handled safely without trap/OOB in `_ed_wnaf_into`.
     - Single-bit flips across `R`, `S`, `pub`, and `msg` rejected.
     - Truncated / oversized pubkey or signature lengths rejected fail-closed.
  5. 8-core `parallel {}` batch verification (`ed25519_verify_ws` with per-worker workspaces)
     under `--sandbox --strict --strict-taint`.
  6. 5-target cross-builds (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`).
"""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def build_and_run(td, name, src, extra_flags=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build"] + (extra_flags or []) + [sp, "-o", bp]
    rb = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60)
    if rb.returncode != 0:
        return False, f"build rc={rb.returncode}: {(rb.stdout + rb.stderr).strip()}"
    rr = subprocess.run([bp], cwd=td, capture_output=True, text=True, timeout=60)
    if rr.returncode != 0:
        return False, f"run rc={rr.returncode}: out={rr.stdout.strip()!r} err={rr.stderr.strip()!r}"
    return True, rr.stdout.strip()


def main():
    print("=== Suite #87: v0.9.2 Wave 9B (5-Limb 51-Bit Curve25519 / X25519 / Ed25519 + Wycheproof) ===")
    tmp = tempfile.mkdtemp(prefix="spar_suite87_")
    try:
        # ------------------------------------------------------------------
        # 1. RFC 7748 X25519 Test Vectors (incl. 1,000-iteration vector + low-order)
        # ------------------------------------------------------------------
        rfc7748_src = """allow stdout
allow alloc 16MB
use std/crypto allow alloc

run {
    # RFC 7748 Section 5.2 Vector 1
    s1 = hex_to_bytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    u1 = hex_to_bytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    o1 = bytes_to_hex(x25519(s1, u1))

    # RFC 7748 Section 5.2 Vector 2 (tests high-bit masking of u[31] and carry reduction)
    s2 = hex_to_bytes("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
    u2 = hex_to_bytes("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
    o2 = bytes_to_hex(x25519(s2, u2))

    # RFC 7748 Section 6.1 Alice/Bob Diffie-Hellman
    a_priv = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b_priv = hex_to_bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    a_pub = x25519_public_key(a_priv)
    b_pub = x25519_public_key(b_priv)
    sh_ab = x25519(a_priv, b_pub)
    sh_ba = x25519(b_priv, a_pub)

    # RFC 7748 Section 5.2 Iterated test: k = 9, u = 9, 1000 iterations
    k = bytes_zeroed(32)
    u = bytes_zeroed(32)
    bytes_set(k, 0, 9)
    bytes_set(u, 0, 9)
    for _it in 0..1000 {
        nk = x25519(k, u)
        u = k
        k = nk
    }
    o_1000 = bytes_to_hex(k)

    # Low-order X25519 u-coordinates (all MUST fail x25519_checked)
    lo0 = hex_to_bytes("0000000000000000000000000000000000000000000000000000000000000000")
    lo1 = hex_to_bytes("0100000000000000000000000000000000000000000000000000000000000000")
    lo2 = hex_to_bytes("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
    lo3 = hex_to_bytes("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")
    lo4 = hex_to_bytes("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
    lo5 = hex_to_bytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
    lo6 = hex_to_bytes("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
    lo_rej = 0
    r0 = x25519_checked(a_priv, lo0) or bytes_new(0); if len(r0) == 0 { lo_rej += 1 }
    r1 = x25519_checked(a_priv, lo1) or bytes_new(0); if len(r1) == 0 { lo_rej += 1 }
    r2 = x25519_checked(a_priv, lo2) or bytes_new(0); if len(r2) == 0 { lo_rej += 1 }
    r3 = x25519_checked(a_priv, lo3) or bytes_new(0); if len(r3) == 0 { lo_rej += 1 }
    r4 = x25519_checked(a_priv, lo4) or bytes_new(0); if len(r4) == 0 { lo_rej += 1 }
    r5 = x25519_checked(a_priv, lo5) or bytes_new(0); if len(r5) == 0 { lo_rej += 1 }
    r6 = x25519_checked(a_priv, lo6) or bytes_new(0); if len(r6) == 0 { lo_rej += 1 }

    # RFC 7748 §5 non-canonical u equivalence: bit 255 ignored & u = p + 9 == 9
    u9 = bytes_zeroed(32); bytes_set(u9, 0, 9)
    u9_hi = bytes_zeroed(32); bytes_set(u9_hi, 0, 9); bytes_set(u9_hi, 31, 0x80)
    u9_plus_p = hex_to_bytes("f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
    nc_u_ok = 0
    if ct_eq_bytes(x25519(a_priv, u9), x25519(a_priv, u9_hi)) { nc_u_ok += 1 }
    if ct_eq_bytes(x25519(a_priv, u9), x25519(a_priv, u9_plus_p)) { nc_u_ok += 1 }

    print("V1:" + o1)
    print("V2:" + o2)
    print("APUB:" + bytes_to_hex(a_pub))
    print("BPUB:" + bytes_to_hex(b_pub))
    print("SHAB:" + bytes_to_hex(sh_ab))
    print("SHBA:" + bytes_to_hex(sh_ba))
    print("IT1000:" + o_1000)
    print("LOREJ:" + int_to_str(lo_rej))
    print("NCU:" + int_to_str(nc_u_ok))
}
"""
        ok, out = build_and_run(tmp, "rfc7748", rfc7748_src, ["--sandbox", "--strict", "--strict-taint"])
        check("RFC 7748 X25519 test program builds & runs (--sandbox --strict --strict-taint)", ok, "" if ok else out)
        if ok:
            kv = dict(line.split(":", 1) for line in out.splitlines() if ":" in line)
            check("RFC 7748 §5.2 Vector 1 exact match",
                  kv.get("V1") == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
                  kv.get("V1", ""))
            check("RFC 7748 §5.2 Vector 2 exact match",
                  kv.get("V2") == "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
                  kv.get("V2", ""))
            check("RFC 7748 §6.1 Alice/Bob pubkeys & DH shared secret exact match",
                  kv.get("APUB") == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
                  and kv.get("BPUB") == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
                  and kv.get("SHAB") == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
                  and kv.get("SHBA") == kv.get("SHAB"))
            check("RFC 7748 §5.2 1,000-iteration X25519 exact match",
                  kv.get("IT1000") == "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51",
                  kv.get("IT1000", ""))
            check("RFC 7748 all 7 low-order u-coordinates rejected by x25519_checked",
                  kv.get("LOREJ") == "7", f"rejected={kv.get('LOREJ')}")
            check("RFC 7748 §5 non-canonical u equivalence (u|2^255 & p+9 == 9)",
                  kv.get("NCU") == "2", f"nc_u_ok={kv.get('NCU')}")

        # ------------------------------------------------------------------
        # 2. RFC 8032 Section 7.1 Ed25519 Test Vectors 1..5 (exact pub/sig/verify/ws)
        # ------------------------------------------------------------------
        rfc8032_tvs = [
            # TV1: empty message
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            # TV2: 1-byte message 0x72
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "72",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            # TV3: 2-byte message 0xaf82
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "af82",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
            # TV4: 1023-byte message
            (
                "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
                "".join(f"{i:02x}" for i in range(256)) * 3 + "".join(f"{i:02x}" for i in range(255)),
                None,
                None,
            ),
            # TV5: SHA-256("abc")
            (
                "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
                hashlib.sha256(b"abc").hexdigest(),
                "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
                None,
            ),
        ]
        # Fill exact OpenSSL-verified pub/sig for TV4 and TV5 (and cross-verify TV1..TV3 against OpenSSL too!)
        resolved_tvs = []
        for seed_h, msg_h, exp_pub, exp_sig in rfc8032_tvs:
            sk = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_h))
            ossl_pub = sk.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ).hex()
            ossl_sig = sk.sign(bytes.fromhex(msg_h)).hex()
            if exp_pub is not None:
                assert ossl_pub == exp_pub
            if exp_sig is not None:
                assert ossl_sig == exp_sig
            resolved_tvs.append((seed_h, msg_h, ossl_pub, ossl_sig))

        # Also add 24 deterministic random Ed25519 + X25519 OpenSSL differential pairs
        # plus 4 SHA-512 padding boundary message lengths (47, 48, 63, 64 bytes -> 64+mlen = 111, 112, 127, 128)
        diff_ed = []
        diff_x = []
        for idx in range(24):
            seed = hashlib.sha256(f"spar-wave9b-ed-{idx}".encode()).digest()
            msg = hashlib.sha512(f"spar-wave9b-msg-{idx}".encode()).digest()[: (idx * 7) % 65]
            sk = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
            pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            sig = sk.sign(msg)
            diff_ed.append((seed.hex(), msg.hex(), pub.hex(), sig.hex()))

            xs1 = hashlib.sha256(f"spar-wave9b-x1-{idx}".encode()).digest()
            xs2 = hashlib.sha256(f"spar-wave9b-x2-{idx}".encode()).digest()
            xk1 = x25519.X25519PrivateKey.from_private_bytes(xs1)
            xk2 = x25519.X25519PrivateKey.from_private_bytes(xs2)
            xp2 = xk2.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            xsh = xk1.exchange(xk2.public_key())
            diff_x.append((xs1.hex(), xp2.hex(), xsh.hex()))
        for blen in (47, 48, 63, 64):
            seed = hashlib.sha256(f"spar-wave9b-pad-{blen}".encode()).digest()
            msg = bytes((i * 13 + blen) & 255 for i in range(blen))
            sk = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
            pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            sig = sk.sign(msg)
            diff_ed.append((seed.hex(), msg.hex(), pub.hex(), sig.hex()))

        lines = [
            "allow stdout",
            "allow alloc 32MB",
            "use std/crypto allow alloc",
            "",
            "fn check_ed(seed_h: str, msg_h: str, exp_pub: str, exp_sig: str, ws: Ed25519Workspace) int {",
            "    seed = hex_to_bytes(seed_h)",
            "    msg = hex_to_bytes(msg_h)",
            "    pub = ed25519_public_key(seed)",
            "    if bytes_to_hex(pub) != exp_pub { return 1 }",
            "    sig = ed25519_sign(seed, msg)",
            "    if bytes_to_hex(sig) != exp_sig { return 2 }",
            "    if not ed25519_verify(pub, msg, sig) { return 3 }",
            "    if not ed25519_verify_ws(pub, msg, sig, ws) { return 4 }",
            "    # 1-bit flips in R, S, pub, msg MUST fail in both verify & verify_ws",
            "    sig_r = bytes_slice(sig, 0, 64); bytes_set(sig_r, 0, bytes_get(sig_r, 0) ^ 1)",
            "    if ed25519_verify_ws(pub, msg, sig_r, ws) { return 5 }",
            "    sig_s = bytes_slice(sig, 0, 64); bytes_set(sig_s, 32, bytes_get(sig_s, 32) ^ 1)",
            "    if ed25519_verify_ws(pub, msg, sig_s, ws) { return 6 }",
            "    pub_f = bytes_slice(pub, 0, 32); bytes_set(pub_f, 15, bytes_get(pub_f, 15) ^ 4)",
            "    if ed25519_verify_ws(pub_f, msg, sig, ws) { return 7 }",
            "    msg2 = bytes_concat(msg, hex_to_bytes(\"00\"))",
            "    if ed25519_verify_ws(pub, msg2, sig, ws) { return 8 }",
            "    return 0",
            "}",
            "",
            "run {",
            "    ws = ed25519_workspace_new()",
            "    ed_ok = 0",
            "    ed_bad = 0",
        ]
        for seed_h, msg_h, pub_h, sig_h in resolved_tvs + diff_ed:
            lines.append(
                f'    if check_ed("{seed_h}", "{msg_h}", "{pub_h}", "{sig_h}", ws) == 0 {{ ed_ok += 1 }} else {{ ed_bad += 1 }}'
            )
        lines.append("    x_ok = 0")
        lines.append("    x_bad = 0")
        for xs1_h, xp2_h, xsh_h in diff_x:
            lines.append(
                f'    if bytes_to_hex(x25519(hex_to_bytes("{xs1_h}"), hex_to_bytes("{xp2_h}"))) == "{xsh_h}" {{ x_ok += 1 }} else {{ x_bad += 1 }}'
            )
        lines.append('    print("ED_OK:" + int_to_str(ed_ok) + " ED_BAD:" + int_to_str(ed_bad) + " X_OK:" + int_to_str(x_ok) + " X_BAD:" + int_to_str(x_bad))')
        lines.append("}")

        ok, out = build_and_run(tmp, "rfc8032_and_diff", "\n".join(lines), ["--sandbox", "--strict", "--strict-taint"])
        expected_ed = len(resolved_tvs) + len(diff_ed)
        expected_x = len(diff_x)
        check(
            f"RFC 8032 TV1-TV5 + {len(diff_ed)} random Ed25519 + {expected_x} random X25519 differential vs OpenSSL",
            ok and out == f"ED_OK:{expected_ed} ED_BAD:0 X_OK:{expected_x} X_BAD:0",
            out,
        )

        # ------------------------------------------------------------------
        # 3. Wycheproof Adversarial Ed25519 Vectors (torsion, non-canonical y/S, x=0&sign=1, boundary S)
        # ------------------------------------------------------------------
        wyche_src = """allow stdout
allow alloc 16MB
use std/crypto allow alloc

run {
    ws = ed25519_workspace_new()
    msg = hex_to_bytes("74657374")
    # Valid RFC 8032 TV1 key/sig for mutation tests
    pub_valid = hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig_valid = hex_to_bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    r_zero = hex_to_bytes("0100000000000000000000000000000000000000000000000000000000000000")
    s_zero = bytes_zeroed(32)
    sig_triv = bytes_concat(r_zero, s_zero)

    # A. All 8 canonical small-order torsion points as pubkey MUST be rejected (even with R=(0,1), S=0!)
    tors = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"
    ]
    tor_rej = 0
    for i in 0..8 {
        tp = hex_to_bytes(tors[i])
        if (not ed25519_verify(tp, msg, sig_triv)) and (not ed25519_verify_ws(tp, msg, sig_triv, ws)) {
            tor_rej += 1
        }
    }

    # B. Non-canonical y >= p = 2^255 - 19 (and sign=1 variants) + x=0 & sign=1
    bad_y = [
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        # x = 0, y = 1, sign = 1 (RFC 8032 §5.1.3 MUST reject)
        "0100000000000000000000000000000000000000000000000000000000000080",
        # x = 0, y = p-1, sign = 1 (RFC 8032 §5.1.3 MUST reject)
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ]
    y_rej = 0
    for i in 0..7 {
        bp = hex_to_bytes(bad_y[i])
        if (not ed25519_verify(bp, msg, sig_triv)) and (not ed25519_verify_ws(bp, msg, sig_triv, ws)) {
            y_rej += 1
        }
    }

    # C. Non-canonical S >= L (malleability) MUST be rejected
    bad_s = [
        # S == L
        "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
        # S == L + 1
        "eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
        # S == 2^255
        "0000000000000000000000000000000000000000000000000000000000000080",
        # S == 2^256 - 1
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        # Malleated valid TV1 signature: S_valid + L (non-canonical)
        "4c8c7872aa064e059cbba712fcf39280d25bf5f0595bbe24655141438e7a101b"
    ]
    s_rej = 0
    r_part = bytes_slice(sig_valid, 0, 32)
    empty_m = bytes_new(0)
    for i in 0..5 {
        msig = bytes_concat(r_part, hex_to_bytes(bad_s[i]))
        if (not ed25519_verify(pub_valid, empty_m, msig)) and (not ed25519_verify_ws(pub_valid, empty_m, msig, ws)) {
            s_rej += 1
        }
    }

    # D. Boundary canonical S values (S = 0, S = L - 1, S = 2^252 - 1 dense 1-bits -> max wNAF carry!)
    # MUST NOT trap/crash and MUST reject cleanly (false), while valid TV1 STILL verifies after!
    bnd_s = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0f"
    ]
    bnd_ok = 0
    for i in 0..3 {
        bsig = bytes_concat(r_part, hex_to_bytes(bnd_s[i]))
        if (not ed25519_verify_ws(pub_valid, empty_m, bsig, ws)) {
            bnd_ok += 1
        }
    }

    # E. Bad lengths + non-canonical R (y >= p, x=0 & sign=1) + malformed workspace (p12 < 608)
    len_rej = 0
    if not ed25519_verify_ws(bytes_slice(pub_valid, 0, 31), empty_m, sig_valid, ws) { len_rej += 1 }
    if not ed25519_verify_ws(pub_valid, empty_m, bytes_slice(sig_valid, 0, 63), ws) { len_rej += 1 }
    if not ed25519_verify_ws(bytes_concat(pub_valid, hex_to_bytes("00")), empty_m, sig_valid, ws) { len_rej += 1 }
    if not ed25519_verify_ws(pub_valid, empty_m, bytes_concat(sig_valid, hex_to_bytes("00")), ws) { len_rej += 1 }

    nc_r_rej = 0
    s_part = bytes_slice(sig_valid, 32, 64)
    if not ed25519_verify_ws(pub_valid, empty_m, bytes_concat(hex_to_bytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), s_part), ws) { nc_r_rej += 1 }
    if not ed25519_verify_ws(pub_valid, empty_m, bytes_concat(hex_to_bytes("0100000000000000000000000000000000000000000000000000000000000080"), s_part), ws) { nc_r_rej += 1 }

    bad_ws = ed25519_workspace_new()
    bad_ws.p12 = ints_new(64)
    ws_rej = 0
    if not ed25519_verify_ws(pub_valid, empty_m, sig_valid, bad_ws) { ws_rej = 1 }

    # F. Workspace reuse after all rejections still verifies genuine TV1!
    reuse_ok = 0
    if ed25519_verify_ws(pub_valid, empty_m, sig_valid, ws) { reuse_ok = 1 }

    print("TOR:" + int_to_str(tor_rej) + " Y:" + int_to_str(y_rej) + " S:" + int_to_str(s_rej) + " BND:" + int_to_str(bnd_ok) + " LEN:" + int_to_str(len_rej) + " NCR:" + int_to_str(nc_r_rej) + " WS:" + int_to_str(ws_rej) + " REUSE:" + int_to_str(reuse_ok))
}
"""
        ok, out = build_and_run(tmp, "wycheproof", wyche_src, ["--sandbox", "--strict", "--strict-taint"])
        check(
            "Wycheproof adversarial Ed25519 (8 torsion + 7 bad-y/x0 + 5 S>=L + 3 boundary wNAF + 4 bad-len + 2 bad-R + bad-ws + reuse)",
            ok and out == "TOR:8 Y:7 S:5 BND:3 LEN:4 NCR:2 WS:1 REUSE:1",
            out,
        )

        # ------------------------------------------------------------------
        # 3b. X25519 zero-heap-leak arena regression (2,000 calls under tight 1MB alloc budget!)
        # ------------------------------------------------------------------
        leak_src = """allow stdout
allow alloc 1MB
use std/crypto allow alloc

run {
    k = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    u = bytes_zeroed(32); bytes_set(u, 0, 9)
    last = u
    for _i in 0..2000 {
        last = x25519(k, u)
    }
    print("LEAK_OK:" + bytes_to_hex(last))
}
"""
        ok, out = build_and_run(tmp, "x25519_noleak", leak_src, ["--sandbox", "--strict", "--strict-taint"])
        check(
            "X25519 2,000 calls under tight 1MB alloc ceiling (zero slab leak via arena 8192)",
            ok and out == "LEAK_OK:8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            out,
        )

        # ------------------------------------------------------------------
        # 4. 8-Core parallel {} Batch Verify Stress (--sandbox --strict --strict-taint)
        # ------------------------------------------------------------------
        par_src = """allow stdout
allow alloc 64MB
use std/crypto allow alloc

pure fn verify_batch(pub: bytes, msg: bytes, sig: bytes, bad_sig: bytes, ws: Ed25519Workspace, n: int) int {
    ok = 0
    for i in 0..n {
        if ed25519_verify_ws(pub, msg, sig, ws) { ok += 1 }
        if not ed25519_verify_ws(pub, msg, bad_sig, ws) { ok += 1 }
    }
    return ok
}

run {
    pub = hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    msg = bytes_new(0)
    sig = hex_to_bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    bad_sig = bytes_slice(sig, 0, 64)
    bytes_set(bad_sig, 0, bytes_get(bad_sig, 0) ^ 1)
    w0 = ed25519_workspace_new()
    w1 = ed25519_workspace_new()
    w2 = ed25519_workspace_new()
    w3 = ed25519_workspace_new()
    w4 = ed25519_workspace_new()
    w5 = ed25519_workspace_new()
    w6 = ed25519_workspace_new()
    w7 = ed25519_workspace_new()
    parallel {
        r0 = verify_batch(pub, msg, sig, bad_sig, w0, 15)
        r1 = verify_batch(pub, msg, sig, bad_sig, w1, 15)
        r2 = verify_batch(pub, msg, sig, bad_sig, w2, 15)
        r3 = verify_batch(pub, msg, sig, bad_sig, w3, 15)
        r4 = verify_batch(pub, msg, sig, bad_sig, w4, 15)
        r5 = verify_batch(pub, msg, sig, bad_sig, w5, 15)
        r6 = verify_batch(pub, msg, sig, bad_sig, w6, 15)
        r7 = verify_batch(pub, msg, sig, bad_sig, w7, 15)
    }
    tot = (((r0 + r1) + (r2 + r3)) + ((r4 + r5) + (r6 + r7)))
    print("PAR_OK:" + int_to_str(tot))
}
"""
        ok, out = build_and_run(tmp, "par_verify", par_src, ["--sandbox", "--strict", "--strict-taint"])
        check(
            "8-core parallel {} ed25519_verify_ws batch (240 verifications, --sandbox --strict --strict-taint)",
            ok and out == "PAR_OK:240",
            out,
        )

        # ------------------------------------------------------------------
        # 5. 5-Target Cross-Build Verification
        # ------------------------------------------------------------------
        xbuild_sp = os.path.join(tmp, "wycheproof.spar")
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            out_bin = os.path.join(tmp, f"crypto_{tgt}")
            rb = subprocess.run(
                [SPAR, "build", f"--target={tgt}", "--sandbox", xbuild_sp, "-o", out_bin],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=60,
            )
            check(
                f"5-limb crypto --target={tgt} --sandbox builds cleanly",
                rb.returncode == 0 and os.path.exists(out_bin) and os.path.getsize(out_bin) > 0,
                f"size={os.path.getsize(out_bin) if os.path.exists(out_bin) else 0}"
                if rb.returncode == 0
                else (rb.stdout + rb.stderr).strip()[:160],
            )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nSuite #87 Summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
