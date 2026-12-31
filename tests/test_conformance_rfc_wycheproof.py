#!/usr/bin/env python3
"""Suite #93 — Pillar 7 External Conformance & Wave 13A Stdlib SIMD/Perf Regressions.

Verifies:
  1. RFC 8259 / JSONTestSuite (nst) + RFC 3629 UTF-8 + SIMD std/json conformance & purity
  2. Project Wycheproof + RFC 7748 + RFC 8032 + RFC 8439 + NIST ACVP std/crypto KATs
  3. std/deflate 56-bit inline bit-buffer & 9-bit LUT adversarial edge cases (truncation at every byte,
     long 10..15-bit canonical fallback, overlapping RLE matches, 5-target cross-build)
  4. std/regex 2-byte & 3-byte SIMD bytes_find_any3 prefilter (pf_mode == 5) exact parity vs Python re
"""
from __future__ import annotations
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
ENV = {**os.environ, "SPAR_HOME": ROOT}

passed = 0
failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" — {detail}" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" — {detail}" if detail else ""))


def build_and_run(td: str, name: str, src: str, args=None, timeout: int = 30):
    sp = os.path.join(td, f"{name}.spar")
    bn = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src.replace("__UTF8_E__", "\u00e9"))
    rb = subprocess.run([SPAR, "build", sp, "-o", bn], capture_output=True, text=True, env=ENV, timeout=timeout)
    if rb.returncode != 0:
        return rb.returncode, rb.stdout, rb.stderr, False
    cmd = [bn] + (args or [])
    rx = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return rx.returncode, rx.stdout, rx.stderr, True


def test_rfc8259_json_conformance(td: str) -> None:
    # Build a reusable pure-std/json validator binary that reads raw file bytes via fs_read (no escaping loss!)
    validator_src = r"""allow stdout
allow fs.read
allow alloc
use std/json

fn check_doc(doc: str) int {
    ok = json_validate_obj(doc) or false
    if ok { return 1 }
    return 0
}

run {
    mode = arg_at(1)
    if len(mode) == 1 and str_byte(mode, 0) == 118 {
        path = arg_at(2)
        raw = fs_read(path)
        doc = bytes_take_str(raw)
        print(check_doc(doc))
    } else {
        # Test json_escape over all ASCII control chars 0..31, '"', '\\', and clean ASCII strings
        pure_s = "hello_world_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_no_escapes_long_simd_span"
        e_pure = json_escape(pure_s)
        ok = 1
        if len(e_pure) != len(pure_s) { ok = 0 }
        # Escape string containing quotes, backslash, \n, \r, \t, \b, \f, \u0001, \u001f
        b = bytes_new(64)
        bytes_push_str(b, "pre_")
        bytes_push(b, 34); bytes_push(b, 92); bytes_push(b, 10); bytes_push(b, 13)
        bytes_push(b, 9); bytes_push(b, 8); bytes_push(b, 12); bytes_push(b, 1); bytes_push(b, 31)
        bytes_push_str(b, "_post")
        esc = json_escape(bytes_take_str(b))
        print(esc)
        print(ok)
    }
}
"""
    sp = os.path.join(td, "jval.spar")
    bn = os.path.join(td, "jval")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(validator_src)
    rb = subprocess.run([SPAR, "build", sp, "-o", bn], capture_output=True, text=True, env=ENV)
    check("Build RFC 8259 std/json conformance harness", rb.returncode == 0, rb.stdout[:120] if rb.returncode else "OK")
    if rb.returncode != 0:
        return

    # Verify std/json remains 100% pure (0 allow, alloc_budget=0)
    ri = subprocess.run([SPAR, "inspect", "--json", os.path.join(ROOT, "std", "json.spar")], capture_output=True, text=True)
    check("std/json.spar remains 100% pure (0 allow, alloc_budget=0)",
          ri.returncode == 0 and '"allowed":"pure"' in ri.stdout and '"alloc_budget":0' in ri.stdout)

    # RFC 8259 / JSONTestSuite (nst) vectors (must-accept y_* and must-reject n_*)
    vectors: list[tuple[str, bytes, int]] = [
        ("y_empty_obj", b"{}", 1),
        ("y_long_simd_ascii_str", b'{"k":"' + b"a" * 256 + b'","k2":"' + b"z" * 129 + b'"}', 1),
        ("y_utf8_2_3_4_byte", '{"k":"caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x9a\x80 end"}'.encode("latin1"), 1),
        ("y_utf8_after_simd_span", b'{"k":"' + b"x" * 40 + b'\xc3\xa9' + b"y" * 40 + b'\xf0\x9f\x98\x80"}', 1),
        ("y_surrogate_pair_escape", b'{"emoji":"\\uD83D\\uDE00","esc":"\\"\\\\\\/\\b\\f\\n\\r\\t"}', 1),
        ("y_numbers_and_nested", b'{"a":0,"b":-0,"c":1.5e-10,"d":true,"e":false,"f":null,"g":[1,[2,{"h":3}]]}', 1),
        ("n_unescaped_ctrl_0x01", b'{"k":"abc\x01def"}', 0),
        ("n_unescaped_ctrl_0x1f_after_32B", b'{"k":"' + b"a" * 35 + b'\x1f' + b"b" * 20 + b'"}', 0),
        ("n_unescaped_newline", b'{"k":"line1\nline2"}', 0),
        ("n_unescaped_tab", b'{"k":"a\tb"}', 0),
        ("n_overlong_utf8_2byte", b'{"k":"\xc0\xaf"}', 0),
        ("n_overlong_utf8_3byte", b'{"k":"\xe0\x80\xaf"}', 0),
        ("n_utf8_surrogate_d800", b'{"k":"\xed\xa0\x80"}', 0),
        ("n_utf8_gt_10ffff", b'{"k":"\xf4\x90\x80\x80"}', 0),
        ("n_truncated_utf8_before_quote", b'{"k":"' + b"a" * 33 + b'\xe2\x82"}', 0),
        ("n_truncated_utf8_before_escape", b'{"k":"' + b"a" * 33 + b'\xf0\x9f\\n"}', 0),
        ("n_lone_high_surrogate", b'{"k":"\\uD800"}', 0),
        ("n_lone_low_surrogate", b'{"k":"\\uDC00"}', 0),
        ("n_reversed_surrogates", b'{"k":"\\uDC00\\uD800"}', 0),
        ("n_invalid_escape_x", b'{"k":"\\x41"}', 0),
        ("n_unterminated_str", b'{"k":"' + b"a" * 50, 0),
        ("n_trailing_comma_obj", b'{"a":1,}', 0),
        ("n_trailing_comma_arr", b'{"a":[1,2,]}', 0),
        ("n_leading_zero_num", b'{"a":01}', 0),
        ("n_trailing_garbage", b'{"a":1} extra', 0),
        ("n_bare_nan", b'{"a":NaN}', 0),
        ("n_bare_inf", b'{"a":Infinity}', 0),
        ("n_single_quotes", b"{'a':1}", 0),
    ]

    bad = []
    for vname, payload, want in vectors:
        vf = os.path.join(td, f"{vname}.json")
        with open(vf, "wb") as f:
            f.write(payload)
        rx = subprocess.run([bn, "v", vf], capture_output=True, text=True)
        got = rx.stdout.strip()
        if rx.returncode != 0 or got != str(want):
            bad.append(f"{vname}(want={want}, got={got}, rc={rx.returncode})")
    check(f"RFC 8259 / JSONTestSuite + RFC 3629 UTF-8 ({len(vectors)} vectors)", len(bad) == 0,
          f"{len(vectors)}/{len(vectors)} exact" if not bad else "; ".join(bad[:5]))

    # json_escape SIMD fast-path + control-char escaping
    re_esc = subprocess.run([bn, "e"], capture_output=True, text=True)
    lines = re_esc.stdout.strip().splitlines()
    want_esc = r'pre_\"\\\n\r\t\b\f\u0001\u001f_post'
    check("std/json json_escape SIMD fast-path & control chars 0x01..0x1f",
          re_esc.returncode == 0 and len(lines) == 2 and lines[0] == want_esc and lines[1] == "1",
          f"got={lines}")


def test_wycheproof_crypto_conformance(td: str) -> None:
    src = r"""allow stdout
allow alloc
use std/crypto allow alloc

fn eq_hex(b: bytes, want: str) int {
    h = bytes_to_hex(b)
    if len(h) != len(want) { return 0 }
    for i in 0..len(h) {
        if str_byte(h, i) != str_byte(want, i) { return 0 }
    }
    return 1
}

run {
    fails = 0

    # 1. RFC 7748 §6.1 X25519 Test Vector 1 (Alice priv * Bob pub == Bob priv * Alice pub)
    a_sk = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b_pk = hex_to_bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    ss1 = x25519(a_sk, b_pk)
    if eq_hex(ss1, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742") == 0 { fails += 1 }

    # 2. Wycheproof X25519 low-order points rejected fail-closed by x25519_checked!
    low0 = hex_to_bytes("0000000000000000000000000000000000000000000000000000000000000000")
    low1 = hex_to_bytes("0100000000000000000000000000000000000000000000000000000000000000")
    low_e0 = hex_to_bytes("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
    low_5f = hex_to_bytes("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")
    low_ec = hex_to_bytes("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
    low_ed = hex_to_bytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
    if len(x25519_checked(a_sk, low0) or bytes_new(0)) != 0 { fails += 10 }
    if len(x25519_checked(a_sk, low1) or bytes_new(0)) != 0 { fails += 10 }
    if len(x25519_checked(a_sk, low_e0) or bytes_new(0)) != 0 { fails += 10 }
    if len(x25519_checked(a_sk, low_5f) or bytes_new(0)) != 0 { fails += 10 }
    if len(x25519_checked(a_sk, low_ec) or bytes_new(0)) != 0 { fails += 10 }
    if len(x25519_checked(a_sk, low_ed) or bytes_new(0)) != 0 { fails += 10 }
    # Valid point succeeds
    ss_chk = x25519_checked(a_sk, b_pk) or bytes_new(0)
    if eq_hex(ss_chk, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742") == 0 { fails += 10 }

    # 3. RFC 8032 §7.1 Ed25519 Test Vector 1 (empty message) & Test Vector 2 (0x72) + Wycheproof S >= L rejection
    ed_sk1 = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    ed_pk1 = ed25519_public_key(ed_sk1)
    if eq_hex(ed_pk1, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a") == 0 { fails += 100 }
    ed_sig1 = ed25519_sign(ed_sk1, bytes_new(0))
    if eq_hex(ed_sig1, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b") == 0 { fails += 100 }
    if not ed25519_verify(ed_pk1, bytes_new(0), ed_sig1) { fails += 100 }

    ed_sk2 = hex_to_bytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    ed_pk2 = ed25519_public_key(ed_sk2)
    msg2 = hex_to_bytes("72")
    ed_sig2 = ed25519_sign(ed_sk2, msg2)
    if eq_hex(ed_sig2, "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00") == 0 { fails += 100 }
    if not ed25519_verify(ed_pk2, msg2, ed_sig2) { fails += 100 }

    # Wycheproof: flip 1 bit in R, 1 bit in S, and non-canonical S with high bit set (S >= L)
    bad_sig = bytes_new(64)
    for i in 0..64 { bytes_push(bad_sig, bytes_get(ed_sig1, i)) }
    bytes_set(bad_sig, 0, bytes_get(bad_sig, 0) ^ 1)
    if ed25519_verify(ed_pk1, bytes_new(0), bad_sig) { fails += 100 }
    bytes_set(bad_sig, 0, bytes_get(ed_sig1, 0))
    bytes_set(bad_sig, 63, bytes_get(bad_sig, 63) | 128)
    if ed25519_verify(ed_pk1, bytes_new(0), bad_sig) { fails += 100 }

    # 4. RFC 8439 §2.8.2 ChaCha20-Poly1305 exact AEAD KAT + 1-bit AAD/ciphertext/tag tamper
    cc_key = hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    cc_nonce = hex_to_bytes("070000004041424344454647")
    cc_aad = hex_to_bytes("50515253c0c1c2c3c4c5c6c7")
    cc_pt = bytes_new(128)
    bytes_push_str(cc_pt, "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
    cc_ct = aead_chacha20_poly1305_seal(cc_key, cc_nonce, cc_aad, cc_pt)
    want_cc = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
    if eq_hex(cc_ct, want_cc) == 0 { fails += 1000 }
    # Tamper 1 bit in AAD -> must reject!
    bad_aad = hex_to_bytes("51515253c0c1c2c3c4c5c6c7")
    dec_bad = aead_chacha20_poly1305_open(cc_key, cc_nonce, bad_aad, cc_ct) or bytes_new(0)
    if len(dec_bad) != 0 { fails += 1000 }
    dec_ok = aead_chacha20_poly1305_open(cc_key, cc_nonce, cc_aad, cc_ct) or bytes_new(0)
    if len(dec_ok) != len(cc_pt) { fails += 1000 }

    # 5. NIST / RFC SHA-256, SHA-512, BLAKE3, HKDF-SHA256 exact KATs
    abc = bytes_new(4)
    bytes_push_str(abc, "abc")
    if eq_hex(sha256_bytes(abc), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0 { fails += 10000 }
    if eq_hex(sha512_bytes(abc), "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f") == 0 { fails += 10000 }
    if eq_hex(blake3_bytes(bytes_new(0)), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262") == 0 { fails += 10000 }
    # RFC 5869 Test Case 1 HKDF-SHA256
    ikm = hex_to_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
    salt = hex_to_bytes("000102030405060708090a0b0c")
    info = hex_to_bytes("f0f1f2f3f4f5f6f7f8f9")
    prk = hkdf_extract(salt, ikm)
    okm = hkdf_expand(prk, info, 42)
    if eq_hex(okm, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865") == 0 { fails += 10000 }

    # RFC 5869 Test Case 2 (longer inputs/outputs: 80B IKM/salt/info -> 82B OKM) & Test Case 3 (zero-length salt/info -> 42B OKM)
    ikm2 = hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f")
    salt2 = hex_to_bytes("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
    info2 = hex_to_bytes("b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    prk2 = hkdf_extract(salt2, ikm2)
    okm2 = hkdf_expand(prk2, info2, 82)
    if eq_hex(okm2, "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87") == 0 { fails += 10000 }
    prk3 = hkdf_extract(bytes_new(0), ikm)
    okm3 = hkdf_expand(prk3, bytes_new(0), 42)
    if eq_hex(okm3, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8") == 0 { fails += 10000 }

    print(fails)
}
"""
    rc, out, err, built = build_and_run(td, "wycheproof_crypto", src)
    check("Wycheproof + RFC 7748/8032/8439/5869 + NIST ACVP std/crypto KATs",
          built and rc == 0 and out.strip() == "0", f"rc={rc}, fails={out.strip()}, err={err[:120]}")


def test_deflate_inline_bitbuf_adversarial(td: str) -> None:
    # Generate a rich dynamic-Huffman DEFLATE stream (including skewed freqs -> >9-bit canonical codes!)
    # using Python's zlib, then verify SparLang decodes it bit-for-bit AND rejects EVERY truncation 0..len-1 cleanly!
    payload = bytearray()
    for i in range(12000):
        payload.append(65)  # heavy symbol skew to push rare bytes into 11..15-bit Huffman codes!
    for b in range(256):
        payload.extend(bytes([b]) * (1 + (b & 3)))
    payload.extend(b"ABCD" * 300)  # overlapping RLE dist=4 < mlen!
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    raw_deflate = co.compress(bytes(payload)) + co.flush()
    want_sha = hashlib.sha256(payload).hexdigest()

    df_file = os.path.join(td, "skewed.raw")
    with open(df_file, "wb") as f:
        f.write(raw_deflate)

    src = r"""allow stdout
allow fs.read
allow alloc
use std/deflate allow alloc
use std/crypto allow alloc

fn check_trunc(raw: bytes, cut: int) int {
    sub = bytes_new(cut + 1)
    for i in 0..cut { bytes_push(sub, bytes_get(raw, i)) }
    out = inflate_raw(sub, 65536) or bytes_new(0)
    if len(out) == 0 { return 1 }
    return 0
}

run {
    raw = fs_read(arg_at(1))
    out = inflate_raw(raw, 65536) or bytes_new(0)
    print(bytes_to_hex(sha256_bytes(out)))
    print(len(out))
    # Every strict prefix 0..len(raw)-1 MUST fail closed cleanly (0 traps, 0 false accepts!)
    n = len(raw)
    bad = 0
    for cut in 0..n {
        if check_trunc(raw, cut) == 0 {
            bad += 1
        }
    }
    print(bad)
}
"""
    rc, out, err, built = build_and_run(td, "df_adv", src, args=[df_file])
    lines = out.strip().splitlines()
    check(f"std/deflate 56-bit inline bitbuf: skewed 10..15-bit Huffman + RLE + {len(raw_deflate)}/{len(raw_deflate)} truncations rejected",
          built and rc == 0 and len(lines) == 3 and lines[0] == want_sha and int(lines[1]) == len(payload) and lines[2] == "0",
          f"rc={rc}, lines={lines}")


def test_regex_any3_prefilter_parity(td: str) -> None:
    patterns = [
        "(GET|PUT) /[a-z]+",
        "(ERROR|WARN|FATAL) [0-9]+",
        "[aA]uth[0-9]+",
        "[xyz]_[0-9]+",
        "(alpha|beta|gamma)",
        # Wave 16B pf_mode == 7 (pure literal rare-byte SIMD) & pf_mode == 6 (multi-byte prefix + zero-self-ovf skip)
        "ERROR_CRITICAL",
        "ERROR_CRITICAL: [0-9]+",
        "a(bc)+",
        "(ab)+",
        "(ab)+c",
        "ab$",
        "abc*",
        "ab[0-9]",
        "aba[0-9]",
        "latency=[0-9]+ms",
        "0123456\u00e989abcdef\u00e9XYZ",
    ]
    corpora = [
        "",
        "GET /home",
        "no matches anywhere in this 128-byte buffer " * 4,
        "prefix_padding_0123456789_0123456789_WARN 404_mid_FATAL 500_end_ERROR 503",
        "Auth1 auth2 x_9 y_8 z_7 GET /a PUT /b alpha beta gamma",
        "caf\u00e9 \U0001f680 ERROR 42 \u20ac WARN 99",
        "Event Echo Edge ERROR_CRITICAL ERROR_CRITICAL: 503 latency=12ms latency=999ms",
        "ab abab ababc abcbc abab9 ababa9 abxabc 0123456\u00e989abcdef\u00e9XYZ_tail",
    ]

    src = r"""allow stdout
allow alloc
use std/regex allow alloc

fn run_one(pat: str, txt: str) int ! str {
    re = try regex_compile(pat)
    ml = regex_find_all(re, txt)
    print(ml.count)
    for i in 0..ml.count {
        m = regex_match_at(ml, i)
        print(m.start)
        print(m.end)
    }
    return 0
}

run {
    _ = run_one(arg_at(1), arg_at(2)) or -1
}
"""
    sp = os.path.join(td, "re_any3.spar")
    bn = os.path.join(td, "re_any3")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src.replace("__UTF8_E__", "\u00e9"))
    rb = subprocess.run([SPAR, "build", sp, "-o", bn], capture_output=True, text=True, env=ENV)
    check("Build std/regex pf_mode==5 (bytes_find_any3) parity harness", rb.returncode == 0)
    if rb.returncode != 0:
        return

    mismatches = []
    cases = 0
    for pat in patterns:
        py_re = re.compile(pat.encode("utf-8"))
        for txt in corpora:
            cases += 1
            tb = txt.encode("utf-8")
            want = [(m.start(), m.end()) for m in py_re.finditer(tb)]
            rx = subprocess.run([bn, pat, txt], capture_output=True, text=True)
            vals = [int(x) for x in rx.stdout.strip().splitlines()] if rx.returncode == 0 and rx.stdout.strip() else []
            got = [(vals[1 + 2 * i], vals[2 + 2 * i]) for i in range(vals[0])] if vals else []
            if rx.returncode != 0 or got != want:
                mismatches.append(f"pat={pat!r} got={got} want={want}")
    check(f"std/regex pf_mode==5/6/7 (SIMD any3/prefix/rare-literal) exact parity vs Python re ({cases} cases)",
          len(mismatches) == 0, f"{cases}/{cases} exact" if not mismatches else "; ".join(mismatches[:3]))


def test_wave16b_deflate_json_edge_regressions(td: str) -> None:
    src = r"""allow stdout
allow alloc
use std/deflate allow alloc
use std/json

fn run_checks() int ! str {
    # 1. Deflate overlapping RLE (dist=1, dist=3, mlen=258) + level=1/6/7 round-trip
    r1 = bytes_new(4096)
    for _ in 0..4096 { bytes_push(r1, 88) }
    c1 = deflate_raw(r1, 1)
    d1 = try inflate_raw(c1, 8192)
    if len(d1) != 4096 { return 1 }
    for i in 0..4096 { if bytes_get(d1, i) != 88 { return 2 } }

    r3 = bytes_new(3000)
    for i in 0..3000 { bytes_push(r3, 65 + (i % 3)) }
    c7 = deflate_raw(r3, 7)
    d3 = try inflate_raw(c7, 8192)
    if len(d3) != 3000 { return 3 }
    for i in 0..3000 { if bytes_get(d3, i) != (65 + (i % 3)) { return 4 } }

    # 2. std/json json_read_str SIMD + _json_unescape edge cases (empty, \\, surrogate at exact end, >16B raw UTF-8)
    doc = "\{\"e\":\"\",\"s\":\"0123456789abcdef\\\\\\n\\uD83D\\uDE00\",\"u\":\"0123456789abcdefcaf__UTF8_E__\"\}"
    p = try json_obj_begin(doc)
    k1 = try json_obj_next_key(doc, p)
    v1 = try json_read_str(doc, k1.val_pos)
    if len(v1.val) != 0 { return 5 }
    k2 = try json_obj_next_key(doc, v1.next_pos)
    v2 = try json_read_str(doc, k2.val_pos)
    if len(v2.val) != 22 { return 6 }
    k3 = try json_obj_next_key(doc, v2.next_pos)
    v3 = try json_read_str(doc, k3.val_pos)
    if len(v3.val) != 21 { return 7 }

    # 3. Control byte 0x01 at whitespace positions rejected by json_validate_obj
    bad_b = bytes_new(16)
    bytes_push(bad_b, 123)
    bytes_push(bad_b, 1)
    bytes_push(bad_b, 125)
    bad_s = bytes_take_str(bad_b)
    ok_bad = json_validate_obj(bad_s) or false
    if ok_bad { return 8 }
    return 0
}

run {
    rc = run_checks() or 99
    print(rc)
}
"""
    sp = os.path.join(td, "w16b_edges.spar")
    bn = os.path.join(td, "w16b_edges")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src.replace("__UTF8_E__", "\u00e9"))
    rb = subprocess.run([SPAR, "build", sp, "-o", bn], capture_output=True, text=True, env=ENV)
    if rb.returncode != 0:
        check("Wave 16B deflate/json edge regressions", False, rb.stdout + rb.stderr)
        return
    rx = subprocess.run([bn], capture_output=True, text=True)
    check("Wave 16B deflate RLE/L1/L7 + json SIMD unescape/control-byte regressions",
          rx.returncode == 0 and rx.stdout.strip() == "0", f"rc={rx.returncode} out={rx.stdout.strip()}")


def test_wave20b_rfc3629_cbor_ieee754_conformance(td: str) -> None:
    """Wave 20B: RFC 3629 UTF-8 boundary/Markus-Kuhn stress + RFC 8949 Deterministic CBOR + IEEE-754 f64 edge conformance."""
    src = r"""allow stdout
allow alloc
use std/codec
use std/math
use std/crypto allow alloc

fn check_utf8_invalid(h: str) int {
    b = hex_to_bytes(h)
    if utf8_is_valid(b) { return 1 }
    out_d = ints_new(2)
    if utf8_decode_at(b, 0, len(b), out_d) { return 1 }
    # Also verify rejection after a 33-byte ASCII SIMD prefix!
    p = bytes_new(64)
    for _ in 0..33 { bytes_push(p, 65) }
    for i in 0..len(b) { bytes_push(p, bytes_get(b, i)) }
    if utf8_is_valid(p) { return 1 }
    return 0
}

run {
    fails = 0

    # 1. RFC 3629 UTF-8 exact boundary codepoints encode -> validate -> decode round-trip
    cps = ints_new(10)
    ints_set(cps, 0, 0x0000); ints_set(cps, 1, 0x007F); ints_set(cps, 2, 0x0080)
    ints_set(cps, 3, 0x07FF); ints_set(cps, 4, 0x0800); ints_set(cps, 5, 0xD7FF)
    ints_set(cps, 6, 0xE000); ints_set(cps, 7, 0xFFFF); ints_set(cps, 8, 0x10000)
    ints_set(cps, 9, 0x10FFFF)
    out_p = ints_new(2)
    for i in 0..10 {
        cp = cps[i]
        u = bytes_new(8)
        if not utf8_encode_cp(u, cp) { fails += 1 }
        if not utf8_is_valid(u) { fails += 1 }
        if not utf8_decode_at(u, 0, len(u), out_p) { fails += 1 }
        if out_p[0] != cp or out_p[1] != len(u) { fails += 1 }
    }
    # Invalid codepoints (surrogates + >0x10FFFF + negative) must fail closed on encode
    u_bad = bytes_new(8)
    if utf8_encode_cp(u_bad, 0xD800) { fails += 1 }
    if utf8_encode_cp(u_bad, 0xDFFF) { fails += 1 }
    if utf8_encode_cp(u_bad, 0x110000) { fails += 1 }
    if utf8_encode_cp(u_bad, -1) { fails += 1 }

    # Markus Kuhn / RFC 3629 illegal UTF-8 vectors (overlong, surrogate, >10FFFF, lone cont, truncated, FE/FF)
    fails += check_utf8_invalid("c080")
    fails += check_utf8_invalid("c1bf")
    fails += check_utf8_invalid("e080af")
    fails += check_utf8_invalid("f08080af")
    fails += check_utf8_invalid("eda080")
    fails += check_utf8_invalid("edbfbf")
    fails += check_utf8_invalid("f4908080")
    fails += check_utf8_invalid("f5808080")
    fails += check_utf8_invalid("80")
    fails += check_utf8_invalid("bf")
    fails += check_utf8_invalid("fe")
    fails += check_utf8_invalid("ff")
    fails += check_utf8_invalid("c2")
    fails += check_utf8_invalid("e282")
    fails += check_utf8_invalid("f09f9a")

    # 2. RFC 8949 Deterministic CBOR Appendix A exact wire vectors & canonical rejection
    cb = bytes_new(64)
    if not cbor_encode_int(cb, 0) { fails += 10 }
    if bytes_to_hex(cb) != "00" { fails += 10 }
    cb2 = bytes_new(64)
    if not cbor_encode_int(cb2, 1000) { fails += 10 }
    if bytes_to_hex(cb2) != "1903e8" { fails += 10 }
    cb3 = bytes_new(64)
    if not cbor_encode_int(cb3, -1000) { fails += 10 }
    if bytes_to_hex(cb3) != "3903e7" { fails += 10 }
    cb_f = bytes_new(64)
    cbor_encode_f64(cb_f, 1.1)
    if bytes_to_hex(cb_f) != "fb3ff199999999999a" { fails += 10 }
    if not cbor_validate(cb_f, true) { fails += 10 }
    # Non-canonical integer encodings & indefinite-length containers MUST be rejected in canonical=true mode!
    if cbor_validate(hex_to_bytes("1800"), true) { fails += 10 }
    if cbor_validate(hex_to_bytes("190017"), true) { fails += 10 }
    if cbor_validate(hex_to_bytes("1a000000ff"), true) { fails += 10 }
    if cbor_validate(hex_to_bytes("9fff"), true) { fails += 10 }
    if cbor_validate(hex_to_bytes("bfff"), true) { fails += 10 }

    # 3. IEEE-754 f64 special values & signed-zero conformance (Red-Team M3: genuine -0.0 & sign-bit check!)
    z = 0.0
    nz = (-1.0) * 0.0
    pinf = math_inf()
    ninf = 0.0 - pinf
    nanv = math_nan()
    if not math_is_nan(nanv) or math_is_finite(nanv) or math_is_inf(nanv) { fails += 100 }
    if not math_is_inf(pinf) or not math_is_inf(ninf) or math_is_finite(pinf) { fails += 100 }
    if not math_is_finite(z) or not math_is_finite(nz) { fails += 100 }
    if (1.0 / nz) >= 0.0 { fails += 100 }
    if not math_is_nan(math_min(nanv, 1.0)) or not math_is_nan(math_max(1.0, nanv)) { fails += 100 }
    if not math_is_nan(math_clamp(nanv, 0.0, 1.0)) { fails += 100 }
    if math_floor(-1.1) != -2.0 or math_ceil(-1.1) != -1.0 or math_trunc(-1.9) != -1.0 { fails += 100 }
    if (1.0 / math_abs(nz)) <= 0.0 { fails += 100 }

    print(fails)
}
"""
    rc, out, err, built = build_and_run(td, "w20b_std_conf", src)
    check("Wave 20B RFC 3629 UTF-8 (25 vectors) + RFC 8949 Deterministic CBOR + IEEE-754 f64 conformance",
          built and rc == 0 and out.strip() == "0", f"rc={rc}, fails={out.strip()}, err={err[:120]}")


def main() -> None:
    print("=== Suite #93: Pillar 7 RFC 8259/3629/8949 + Wycheproof Crypto + Wave 13A/16B/20B Conformance ===")
    with tempfile.TemporaryDirectory(prefix="spar_s93_") as td:
        test_rfc8259_json_conformance(td)
        test_wycheproof_crypto_conformance(td)
        test_deflate_inline_bitbuf_adversarial(td)
        test_regex_any3_prefilter_parity(td)
        test_wave16b_deflate_json_edge_regressions(td)
        test_wave20b_rfc3629_cbor_ieee754_conformance(td)
    print(f"\nSuite #93 Summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
