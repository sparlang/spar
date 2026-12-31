#!/usr/bin/env python3
"""v0.9.1 Track 2 P1: Pure 0-allow `std/codec.spar` Test Suite
(SIMD RFC 3629 UTF-8, Deterministic RFC 8949 CBOR, Zero-Copy RFC 4180 CSV + 5-target check).
"""
import json
import os
import shutil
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
        print(f"  PASS: {name}")
    else:
        failed += 1
        print(f"  FAIL: {name}" + (f" ({detail})" if detail else ""))


def main():
    td = tempfile.mkdtemp(prefix="spar_std_codec_")
    try:
        # 1. Verify strict 0-allow purity
        r_insp = subprocess.run([SPAR, "inspect", "--json", "std/codec.spar"], cwd=ROOT, capture_output=True, text=True)
        pure_ok = False
        pure_det = r_insp.stdout[:200] + r_insp.stderr[:200]
        if r_insp.returncode == 0:
            j = json.loads(r_insp.stdout)
            pure_ok = j.get("allowed") == "pure" and j.get("alloc_budget") == 0
            pure_det = f"allowed={j.get('allowed')} alloc_budget={j.get('alloc_budget')}"
        check("std/codec.spar is 100% pure (0 allow, alloc_budget == 0)", pure_ok, pure_det)

        # 2. Comprehensive native test program (UTF-8 + CBOR + CSV)
        src = r'''allow stdout
allow alloc

use std/codec

fn mk_bytes(xs: [int]) bytes {
    b = bytes_new(len(xs))
    for i in 0..len(xs) {
        bytes_push(b, xs[i])
    }
    return b
}

fn assert_eq(tag: str, a: int, b: int) {
    if a != b {
        print("FAIL {tag}: got {a} expected {b}")
        exit(1)
    }
}

fn assert_true(tag: str, cond: bool) {
    if not cond {
        print("FAIL {tag}")
        exit(1)
    }
}

run {
    # =========================================================================
    # A. RFC 3629 UTF-8 Validator & Codepoint Codec
    # =========================================================================
    # Long ASCII (>64 B exercises SIMD fast path)
    asc = bytes_new(128)
    for i in 0..96 { bytes_push(asc, 65 + (i % 26)) }
    assert_true("utf8_ascii", utf8_is_ascii(asc))
    assert_true("utf8_ascii_valid", utf8_is_valid(asc))
    assert_eq("utf8_ascii_cnt", utf8_count_codepoints(asc, 0, len(asc)), 96)

    # Encode & decode boundary scalar values: U+0000, U+007F, U+0080, U+07FF, U+0800, U+D7FF, U+E000, U+FFFF, U+10000, U+1F680, U+10FFFF
    cps = [0, 0x7F, 0x80, 0x7FF, 0x800, 0xD7FF, 0xE000, 0xFFFF, 0x10000, 0x1F680, 0x10FFFF]
    ub = bytes_new(64)
    for i in 0..len(cps) {
        assert_true("utf8_enc_ok", utf8_encode_cp(ub, cps[i]))
    }
    assert_true("utf8_not_ascii", not utf8_is_ascii(ub))
    assert_true("utf8_bounds_valid", utf8_is_valid(ub))
    assert_eq("utf8_bounds_cnt", utf8_count_codepoints(ub, 0, len(ub)), len(cps))

    pair = [0, 0]
    p = 0
    for i in 0..len(cps) {
        assert_true("utf8_dec_ok", utf8_decode_at(ub, p, len(ub), pair))
        assert_eq("utf8_dec_cp", pair[0], cps[i])
        p = pair[1]
    }
    assert_eq("utf8_dec_end", p, len(ub))

    # Reject surrogates & out-of-range in encoder
    tmp_u = bytes_new(8)
    assert_true("utf8_enc_neg", not utf8_encode_cp(tmp_u, -1))
    assert_true("utf8_enc_surr_lo", not utf8_encode_cp(tmp_u, 0xD800))
    assert_true("utf8_enc_surr_hi", not utf8_encode_cp(tmp_u, 0xDFFF))
    assert_true("utf8_enc_hi", not utf8_encode_cp(tmp_u, 0x110000))

    # Reject invalid UTF-8 byte sequences (overlongs, surrogates, >U+10FFFF, truncated, lone continuation)
    assert_true("utf8_bad_overlong2", not utf8_is_valid(mk_bytes([0xC0, 0xAF])))
    assert_true("utf8_bad_overlong2b", not utf8_is_valid(mk_bytes([0xC1, 0xBF])))
    assert_true("utf8_bad_overlong3", not utf8_is_valid(mk_bytes([0xE0, 0x9F, 0xBF])))
    assert_true("utf8_bad_surr", not utf8_is_valid(mk_bytes([0xED, 0xA0, 0x80])))
    assert_true("utf8_bad_surr2", not utf8_is_valid(mk_bytes([0xED, 0xBF, 0xBF])))
    assert_true("utf8_bad_overlong4", not utf8_is_valid(mk_bytes([0xF0, 0x8F, 0xBF, 0xBF])))
    assert_true("utf8_bad_gt10ffff", not utf8_is_valid(mk_bytes([0xF4, 0x90, 0x80, 0x80])))
    assert_true("utf8_bad_f5", not utf8_is_valid(mk_bytes([0xF5, 0x80, 0x80, 0x80])))
    assert_true("utf8_bad_trunc2", not utf8_is_valid(mk_bytes([0xC2])))
    assert_true("utf8_bad_trunc3", not utf8_is_valid(mk_bytes([0xE2, 0x82])))
    assert_true("utf8_bad_trunc4", not utf8_is_valid(mk_bytes([0xF0, 0x9F, 0x9A])))
    assert_true("utf8_bad_cont", not utf8_is_valid(mk_bytes([0x80])))
    assert_eq("utf8_bad_cnt", utf8_count_codepoints(mk_bytes([65, 0xED, 0xA0, 0x80]), 0, 4), -1)
    assert_true("utf8_str_ok", utf8_is_valid_str("Hello, SparOS!"))
    # Red-Team UTF-8 boundary tests: multibyte str, start > 0, start == end, OOB, short out_pair, bad byte after >=32 ASCII bytes
    assert_true("utf8_str_mb_ok", utf8_is_valid_str("café 🚀 日本語"))
    assert_true("utf8_empty_range", utf8_is_valid_range(asc, 10, 10))
    assert_true("utf8_bad_range", not utf8_is_valid_range(asc, -1, 5))
    assert_true("utf8_bad_range2", not utf8_is_valid_range(asc, 5, 4))
    assert_true("utf8_bad_range3", not utf8_is_valid_range(asc, 0, 999))
    assert_true("utf8_short_out", not utf8_decode_at(asc, 0, 10, [0]))
    simd_bad = bytes_new(48)
    for i in 0..40 { bytes_push(simd_bad, 65) }
    bytes_push(simd_bad, 0xC0)
    bytes_push(simd_bad, 0xAF)
    assert_true("utf8_simd_cross_bad", not utf8_is_valid(simd_bad))
    print("UTF8_OK")

    # =========================================================================
    # B. Deterministic RFC 8949 CBOR Encoder / Decoder / Validator
    # =========================================================================
    # Boundary integers including INT64_MAX & INT64_MIN
    i64_min = (-9223372036854775807) - 1
    iv = [0, 1, 23, 24, 255, 256, 65535, 65536, 4294967295, 4294967296, 9223372036854775807, -1, -24, -25, -256, -257, -65536, -65537, i64_min]
    cb = bytes_new(256)
    res2 = [0, 0]
    for i in 0..len(iv) {
        bytes_clear(cb)
        assert_true("cbor_enc_int", cbor_encode_int(cb, iv[i]))
        assert_true("cbor_val_int", cbor_validate(cb, true))
        assert_true("cbor_dec_int", cbor_decode_int(cb, 0, len(cb), true, res2))
        assert_eq("cbor_rt_int", res2[0], iv[i])
        assert_eq("cbor_rt_end", res2[1], len(cb))
    }

    # Nested canonical map: { "k": [true, false, null, h'CAFE', 3.5] }
    bytes_clear(cb)
    assert_true("cbor_map", cbor_encode_map_header(cb, 1))
    assert_true("cbor_k", cbor_encode_text(cb, "k"))
    assert_true("cbor_arr", cbor_encode_array_header(cb, 5))
    cbor_encode_bool(cb, true)
    cbor_encode_bool(cb, false)
    cbor_encode_null(cb)
    raw_b = mk_bytes([0xCA, 0xFE])
    assert_true("cbor_b", cbor_encode_bytes(cb, raw_b, 0, 2))
    cbor_encode_f64(cb, 3.5)
    assert_true("cbor_val_nested", cbor_validate(cb, true))

    # Decode nested structure
    meta4 = [0, 0, 0, 0]
    span3 = [0, 0, 0]
    fpos1 = [0]
    assert_true("cbor_dm", cbor_decode_head(cb, 0, len(cb), true, meta4))
    assert_eq("cbor_dm_maj", meta4[0], 5)
    assert_eq("cbor_dm_n", meta4[1], 1)
    assert_true("cbor_dk", cbor_decode_text_span(cb, meta4[2], len(cb), true, span3))
    assert_eq("cbor_dk_len", span3[1], 1)
    assert_eq("cbor_dk_b", bytes_get(cb, span3[0]), 107)
    assert_true("cbor_da", cbor_decode_head(cb, span3[2], len(cb), true, meta4))
    assert_eq("cbor_da_maj", meta4[0], 4)
    assert_eq("cbor_da_n", meta4[1], 5)
    cp = meta4[2]
    assert_true("cbor_db1", cbor_decode_bool(cb, cp, len(cb), res2))
    assert_eq("cbor_db1_v", res2[0], 1)
    cp = res2[1]
    assert_true("cbor_db2", cbor_decode_bool(cb, cp, len(cb), res2))
    assert_eq("cbor_db2_v", res2[0], 0)
    cp = res2[1]
    assert_true("cbor_dnull", cbor_is_null(cb, cp, len(cb)))
    cp += 1
    assert_true("cbor_dbytes", cbor_decode_bytes_span(cb, cp, len(cb), true, span3))
    assert_eq("cbor_dbytes_l", span3[1], 2)
    assert_eq("cbor_dbytes_0", bytes_get(cb, span3[0]), 0xCA)
    assert_eq("cbor_dbytes_1", bytes_get(cb, span3[0] + 1), 0xFE)
    cp = span3[2]
    fv = cbor_decode_f64(cb, cp, len(cb), fpos1)
    assert_eq("cbor_df64_end", fpos1[0], len(cb))
    assert_true("cbor_df64_v", fv == 3.5)

    # Reject non-canonical, indefinite-length, bit-63 overflow, invalid UTF-8 in text, depth > 64, trailing bytes, map bomb
    assert_true("cbor_bad_noncanon", not cbor_validate(mk_bytes([0x18, 0x05]), true))
    assert_true("cbor_ok_noncanon", cbor_validate(mk_bytes([0x18, 0x05]), false))
    assert_true("cbor_bad_indef", not cbor_validate(mk_bytes([0x9F, 0xFF]), false))
    assert_true("cbor_bad_u64_hi", not cbor_validate(mk_bytes([0x1B, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]), false))
    assert_true("cbor_bad_utf8_txt", not cbor_validate(mk_bytes([0x62, 0xC0, 0xAF]), true))
    assert_true("cbor_bad_trail", not cbor_validate(mk_bytes([0x01, 0x02]), true))
    assert_true("cbor_bad_map_bomb", not cbor_validate(mk_bytes([0xBA, 0x7F, 0xFF, 0xFF, 0xFF, 0x00]), false))

    # Depth 64 nesting valid, depth 65 rejected; max_depth=1 allows [1] and [] but rejects [[1]] and [[]]
    deep_ok = bytes_new(80)
    for i in 0..64 { bytes_push(deep_ok, 0x81) }
    bytes_push(deep_ok, 0x01)
    assert_true("cbor_depth_64_ok", cbor_validate(deep_ok, true))
    deep_bad = bytes_new(80)
    for i in 0..65 { bytes_push(deep_bad, 0x81) }
    bytes_push(deep_bad, 0x01)
    assert_true("cbor_depth_65_bad", not cbor_validate(deep_bad, true))
    assert_eq("cbor_md1_arr1", cbor_skip_value(mk_bytes([0x81, 0x01]), 0, 2, true, 1), 2)
    assert_eq("cbor_md1_empty", cbor_skip_value(mk_bytes([0x80]), 0, 1, true, 1), 1)
    assert_eq("cbor_md1_nest", cbor_skip_value(mk_bytes([0x81, 0x80]), 0, 2, true, 1), -1)
    assert_eq("cbor_md0_arr", cbor_skip_value(mk_bytes([0x80]), 0, 1, true, 0), -1)
    assert_eq("cbor_md0_scalar", cbor_skip_value(mk_bytes([0x01]), 0, 1, true, 0), 1)

    # Red-Team HIGH-1: cbor_decode_f64 overflow guard (pos near INT64_MAX) + negative float / f16 / f32 / -0.0 / Inf / NaN
    _ = cbor_decode_f64(mk_bytes([0xFB, 0, 0, 0, 0, 0, 0, 0, 0]), 9223372036854775800, 9, fpos1)
    assert_eq("cbor_f64_ovf", fpos1[0], -1)
    bytes_clear(cb)
    cbor_encode_f64(cb, -3.5)
    fv_neg = cbor_decode_f64(cb, 0, len(cb), fpos1)
    assert_eq("cbor_f64_neg_p", fpos1[0], 9)
    assert_true("cbor_f64_neg_v", fv_neg == -3.5)
    # f16 3.5 = 0x4300 (`0xF9 0x43 0x00`), f32 -1.5 = 0xBFC00000 (`0xFA 0xBF 0xC0 0x00 0x00`)
    fv16 = cbor_decode_f64(mk_bytes([0xF9, 0x43, 0x00]), 0, 3, fpos1)
    assert_eq("cbor_f16_p", fpos1[0], 3)
    assert_true("cbor_f16_v", fv16 == 3.5)
    fv32 = cbor_decode_f64(mk_bytes([0xFA, 0xBF, 0xC0, 0x00, 0x00]), 0, 5, fpos1)
    assert_eq("cbor_f32_p", fpos1[0], 5)
    assert_true("cbor_f32_v", fv32 == -1.5)

    # Red-Team HIGH-2: major 7 simple value bounds (24..31 forbidden, >255 forbidden; 32 allowed)
    bytes_clear(cb)
    assert_true("cbor_m7_bad25", not cbor_encode_head(cb, 7, 25))
    assert_true("cbor_m7_bad256", not cbor_encode_head(cb, 7, 256))
    assert_true("cbor_m7_ok32", cbor_encode_head(cb, 7, 32))
    assert_true("cbor_m7_val32", cbor_validate(cb, true))
    assert_true("cbor_m7_dec_bad31", not cbor_validate(mk_bytes([0xF8, 0x1F]), false))
    assert_true("cbor_ai28_bad", not cbor_validate(mk_bytes([0x1C]), false))

    # Red-Team HIGH-3: canonical map key ordering (rejects duplicate & unsorted keys; accepts sorted compound & scalar keys)
    assert_true("cbor_map_dup_bad", not cbor_validate(mk_bytes([0xA2, 0x01, 0x01, 0x01, 0x02]), true))
    assert_true("cbor_map_unsorted_bad", not cbor_validate(mk_bytes([0xA2, 0x02, 0x00, 0x01, 0x00]), true))
    assert_true("cbor_map_sorted_ok", cbor_validate(mk_bytes([0xA2, 0x01, 0x00, 0x02, 0x00]), true))
    assert_true("cbor_map_unsorted_noncanon_ok", cbor_validate(mk_bytes([0xA2, 0x02, 0x00, 0x01, 0x00]), false))
    # Compound array map keys: {[1]: 0, [2]: 0} sorted OK, {[2]: 0, [1]: 0} rejected
    assert_true("cbor_map_comp_ok", cbor_validate(mk_bytes([0xA2, 0x81, 0x01, 0x00, 0x81, 0x02, 0x00]), true))
    assert_true("cbor_map_comp_bad", not cbor_validate(mk_bytes([0xA2, 0x81, 0x02, 0x00, 0x81, 0x01, 0x00]), true))

    # cbor_encode_bytes with non-zero start offset & self-aliasing
    slice_src = mk_bytes([0x11, 0x22, 0xCA, 0xFE, 0x33])
    bytes_clear(cb)
    assert_true("cbor_bytes_off", cbor_encode_bytes(cb, slice_src, 2, 2))
    assert_true("cbor_bytes_off_dec", cbor_decode_bytes_span(cb, 0, len(cb), true, span3))
    assert_eq("cbor_bytes_off_l", span3[1], 2)
    assert_eq("cbor_bytes_off_0", bytes_get(cb, span3[0]), 0xCA)
    assert_eq("cbor_bytes_off_1", bytes_get(cb, span3[0] + 1), 0xFE)
    print("CBOR_OK")

    # =========================================================================
    # C. Zero-Copy RFC 4180 CSV Framing Helpers
    # =========================================================================
    csv_in = bytes_new(64)
    bytes_push_str(csv_in, "alpha,\"hello, \"\"world\"\"\",3\r\n,last\n")
    cm = [0, 0, 0, 0]
    unesc = bytes_new(32)

    # Row 1: alpha | hello, "world" | 3
    assert_true("csv_f1", csv_next_field(csv_in, 0, len(csv_in), 44, cm))
    assert_eq("csv_f1_len", cm[1], 5)
    assert_eq("csv_f1_fl", cm[3], 0)
    assert_true("csv_f2", csv_next_field(csv_in, cm[2], len(csv_in), 44, cm))
    assert_eq("csv_f2_fl", cm[3], 5)
    bytes_clear(unesc)
    assert_true("csv_f2_un", csv_unescape_field(csv_in, cm[0], cm[1], true, unesc))
    assert_eq("csv_f2_un_len", len(unesc), 14)
    assert_eq("csv_f2_un_q", bytes_get(unesc, 7), 34)
    assert_true("csv_f3", csv_next_field(csv_in, cm[2], len(csv_in), 44, cm))
    assert_eq("csv_f3_len", cm[1], 1)
    assert_eq("csv_f3_fl", cm[3], 2)

    # Row 2: empty | last
    assert_true("csv_r2_f1", csv_next_field(csv_in, cm[2], len(csv_in), 44, cm))
    assert_eq("csv_r2_f1_len", cm[1], 0)
    assert_eq("csv_r2_f1_fl", cm[3], 0)
    assert_true("csv_r2_f2", csv_next_field(csv_in, cm[2], len(csv_in), 44, cm))
    assert_eq("csv_r2_f2_len", cm[1], 4)
    assert_eq("csv_r2_f2_fl", cm[3], 2)
    assert_eq("csv_end", cm[2], len(csv_in))

    # CSV write minimal quoting round-trip
    csv_out = bytes_new(64)
    assert_true("csv_w1", csv_write_field(csv_out, unesc, 0, len(unesc), 44))
    assert_eq("csv_w1_0", bytes_get(csv_out, 0), 34)
    assert_true("csv_w1_parse", csv_next_field(csv_out, 0, len(csv_out), 44, cm))
    rt_out = bytes_new(32)
    assert_true("csv_w1_rt", csv_unescape_field(csv_out, cm[0], cm[1], (cm[3] & 1) != 0, rt_out))
    assert_eq("csv_w1_rt_len", len(rt_out), len(unesc))

    # Reject malformed CSV quoting
    bad_q1 = bytes_new(16)
    bytes_push_str(bad_q1, "\"unclosed")
    assert_true("csv_bad_unclosed", not csv_next_field(bad_q1, 0, len(bad_q1), 44, cm))
    bad_q2 = bytes_new(16)
    bytes_push_str(bad_q2, "\"ok\"junk,2")
    assert_true("csv_bad_trail", not csv_next_field(bad_q2, 0, len(bad_q2), 44, cm))
    bad_q3 = bytes_new(16)
    bytes_push_str(bad_q3, "ab\"cd,2")
    assert_true("csv_bad_bareq", not csv_next_field(bad_q3, 0, len(bad_q3), 44, cm))

    # Red-Team HIGH-4: bare CR rejected symmetrically in both quoted and unquoted fields
    bad_cr_q = bytes_new(8)
    bytes_push_str(bad_cr_q, "\"a\"\r")
    assert_true("csv_bad_cr_q", not csv_next_field(bad_cr_q, 0, len(bad_cr_q), 44, cm))
    bad_cr_u = bytes_new(8)
    bytes_push_str(bad_cr_u, "a\r")
    assert_true("csv_bad_cr_u", not csv_next_field(bad_cr_u, 0, len(bad_cr_u), 44, cm))

    # Red-Team MEDIUM-6: trailing comma `"a,b,"` yields 3 fields (3rd empty with flags==2)
    tr_csv = bytes_new(8)
    bytes_push_str(tr_csv, "a,b,")
    assert_true("csv_tr1", csv_next_field(tr_csv, 0, len(tr_csv), 44, cm))
    assert_eq("csv_tr1_fl", cm[3], 0)
    assert_true("csv_tr2", csv_next_field(tr_csv, cm[2], len(tr_csv), 44, cm))
    assert_eq("csv_tr2_fl", cm[3], 0)
    assert_eq("csv_tr2_pos", cm[2], len(tr_csv))
    assert_true("csv_tr3", csv_next_field(tr_csv, cm[2], len(tr_csv), 44, cm))
    assert_eq("csv_tr3_len", cm[1], 0)
    assert_eq("csv_tr3_fl", cm[3], 2)

    # Red-Team MEDIUM-7: csv_unescape_field is atomic on malformed lone quote
    bad_un = bytes_new(16)
    bytes_push_str(bad_un, "ab\"\"cd\"ef")
    atom_out = bytes_new(16)
    bytes_push_str(atom_out, "KEEP")
    assert_true("csv_un_atomic_fail", not csv_unescape_field(bad_un, 0, len(bad_un), true, atom_out))
    assert_eq("csv_un_atomic_len", len(atom_out), 4)

    # Invalid delimiters rejected
    assert_true("csv_bad_delim0", not csv_next_field(csv_in, 0, len(csv_in), 0, cm))
    assert_true("csv_bad_delim_q", not csv_next_field(csv_in, 0, len(csv_in), 34, cm))
    assert_true("csv_bad_delim_lf", not csv_next_field(csv_in, 0, len(csv_in), 10, cm))
    print("CSV_OK")
}
'''
        p_src = os.path.join(td, "test_codec.spar")
        with open(p_src, "w", encoding="utf-8") as fp:
            fp.write(src)

        # Build & run on host (aarch64)
        b_host = os.path.join(td, "test_codec_host")
        rb = subprocess.run([SPAR, "build", "--sandbox", p_src, "-o", b_host], cwd=ROOT, capture_output=True, text=True)
        rr = subprocess.run([b_host], capture_output=True, text=True) if rb.returncode == 0 else rb
        check(
            "std/codec host --sandbox build + UTF-8/CBOR/CSV runtime suite",
            rb.returncode == 0 and rr.returncode == 0
            and "UTF8_OK" in rr.stdout and "CBOR_OK" in rr.stdout and "CSV_OK" in rr.stdout,
            f"brc={rb.returncode} rrc={rr.returncode} out={rr.stdout!r} err={rb.stderr+rb.stdout!r}",
        )

        # Cross-build parity on x86_64, macos-arm64, windows-x86_64, windows-arm64
        for tgt, ext in [
            ("x86_64", ""),
            ("macos-arm64", ".macho"),
            ("windows-x86_64", ".exe"),
            ("windows-arm64", "_a64.exe"),
        ]:
            out_b = os.path.join(td, f"codec_{tgt}{ext}")
            rt = subprocess.run([SPAR, "build", f"--target={tgt}", p_src, "-o", out_b], cwd=ROOT, capture_output=True, text=True)
            check(
                f"std/codec cross-build --target={tgt}",
                rt.returncode == 0 and os.path.exists(out_b) and os.path.getsize(out_b) > 0,
                f"rc={rt.returncode} err={(rt.stdout+rt.stderr)[:180]!r}",
            )
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
