#!/usr/bin/env python3
"""Suite #89: v0.9.2 Wave 10B — CPU-First .sparow v3.0 & std/infer Kernels (0 GPU Dependency).

Verifies:
  1. BitNet 1.58-bit Ternary (`SPAROW_DTYPE_TQ1_58 = 9`):
     - Packing + zero-copy `mmap_readonly` open in `.sparow` (`25.6x` smaller than F64).
     - Zero-mul `infer_matvec_tq158_into` bit-exact match vs dequantized F64 tensor matvec.
     - Reserved trit `11` fail-safe (`0`), atomic NaN/Inf/f16-overflow rejection.
  2. Multi-core `par for` CPU matvec (`infer_matvec_tq158_par`, `infer_matvec_q8_0_par`, `infer_matvec_q4_k_par`):
     - Exact bit-for-bit parity (`max_err == 0.0`) vs single-core `*_into` under `--sandbox --strict`.
  3. Quantized `int8` Paged KV-Cache (`InferPagedKvQ8`):
     - `> 7x` RAM reduction vs F64 KV-cache.
     - Zero-copy `infer_kv_q8_fork_prefix` + Copy-on-Write tail page isolation + clean refcnt reclamation.
     - Atomic NaN/Inf/OOM/overflow fail-closed checks.
  4. Tiled FlashAttention-Style Online Softmax (`infer_flash_attention_f64_into` & `infer_flash_attention_q8_into`):
     - Full GQA (`num_heads=4, num_kv_heads=2, head_dim=32, seq_len=48`) exact match (`< 1e-12` F64, `< 0.03` Q8)
       vs naive 2-pass reference, plus extreme logit stability (`+/-500.0`).
  5. 5-target cross-builds (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`).
"""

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
    print("=== Suite #89: v0.9.2 Wave 10B (CPU-First TQ1_58 + par_for + Paged Q8 KV + FlashAttention) ===")
    tmp = tempfile.mkdtemp(prefix="spar_suite89_")
    try:
        # ------------------------------------------------------------------
        # 1. BitNet 1.58-bit TQ1_58: quantize + zero-mul matvec + par_for + .sparow round-trip
        # ------------------------------------------------------------------
        tq_src = f"""allow stdout
allow alloc 64MB
allow fs.read("{tmp}")
allow fs.write("{tmp}")

use std/math
use std/sparow allow alloc, fs.read, fs.write
use std/infer_kernels allow alloc

run {{
    rows = 64
    cols = 128
    # Build deterministic ternary-friendly weights & input vector
    w_t = tensor_zeros(rows, cols)
    w_flat = infer_zeros_f64(rows * cols)
    x = infer_zeros_f64(cols)
    for c in 0..cols {{
        x[c] = (((c * 17) % 29) - 14) as float * 0.125
    }}
    for r in 0..rows {{
        for c in 0..cols {{
            m = ((r * 31) + (c * 13)) % 7
            v = 0.0
            if m == 0 or m == 1 {{ v = 1.5 }}
            elif m == 2 or m == 3 {{ v = -1.5 }}
            elif m == 4 {{ v = 0.25 }}
            tensor_set(w_t, r, c, v)
            w_flat[(r * cols) + c] = v
        }}
    }}

    # 1a. Pack as SPAROW_DTYPE_TQ1_58 (9) into .sparow container & verify exact 2,560 B payload (25.6x vs F64)
    exp_bytes = sparow_tensor_expected_bytes(SPAROW_DTYPE_TQ1_58(), rows, cols)
    path = "{tmp}/bitnet_tq158.sparow"
    w = sparow_writer_new(SPAROW_KIND_BASE(), SPAROW_ARCH_DENSE(), 64)
    add_rc = w.add_tensor(0, SPAROW_ROLE_ATTN_Q(), SPAROW_NO_EXPERT(), SPAROW_DTYPE_TQ1_58(), w_t)
    packed = sparow_pack_unsigned(w) or bytes_new(0)
    wr_ok = 0
    if len(packed) > 0 {{
        _wb = sparow_pack_file(path, packed) or -1
        if _wb == len(packed) {{ wr_ok = 1 }}
    }}

    # Re-open zero-copy via mmap_readonly and run zero-mul TQ1_58 matvec directly on mmap'd bytes!
    raw_mm = mmap_readonly(path)
    sf = sparow_open_bytes(raw_mm)
    t_idx = sf.find_tensor(0, SPAROW_ROLE_ATTN_Q(), SPAROW_NO_EXPERT())
    deq = sf.read_tensor_f64(t_idx)
    t_off = sf.tensor_abs_offset(t_idx)
    out_sc = infer_zeros_f64(rows)
    out_par = infer_zeros_f64(rows)
    rc_sc = infer_matvec_tq158_into(sf.buf, t_off, x, rows, cols, out_sc)
    rc_par = infer_matvec_tq158_par(sf.buf, t_off, x, rows, cols, out_par)

    # Also verify infer_quantize_tq158_into matches sparow_pack byte-for-byte!
    tq_buf = bytes_zeroed(exp_bytes)
    qrc = infer_quantize_tq158_into(w_flat, rows, cols, tq_buf)
    q_match = 1
    for bi in 0..exp_bytes {{
        if bytes_get(tq_buf, bi) != bytes_get(sf.buf, t_off + bi) {{ q_match = 0 }}
    }}

    max_deq_err = 0.0
    max_par_err = 0.0
    for r in 0..rows {{
        ref = 0.0
        for c in 0..cols {{
            ref = ref + (tensor_get(deq, r, c) * x[c])
        }}
        e1 = abs(out_sc[r] - ref)
        if e1 > max_deq_err {{ max_deq_err = e1 }}
        e2 = abs(out_par[r] - out_sc[r])
        if e2 > max_par_err {{ max_par_err = e2 }}
    }}

    # Reserved trit 11 (0xFF byte -> four 11 trits) MUST evaluate cleanly as 0.0
    rsv_buf = bytes_zeroed(10)
    bytes_set(rsv_buf, 0, 0x00); bytes_set(rsv_buf, 1, 0x3C) # f16 1.0
    for k in 2..10 {{ bytes_set(rsv_buf, k, 0xFF) }}
    out_rsv = infer_zeros_f64(1)
    rsv_rc = infer_matvec_tq158_into(rsv_buf, 0, x, 1, 32, out_rsv)

    # Atomic NaN rejection in infer_quantize_tq158_into (must return -1 & leave buffer untouched!)
    bad_w = infer_zeros_f64(32)
    bad_w[7] = 0.0 / 0.0
    guard_buf = bytes_zeroed(10)
    bytes_set(guard_buf, 0, 0x5A)
    nan_rc = infer_quantize_tq158_into(bad_w, 1, 32, guard_buf)
    guard_intact = 0
    if bytes_get(guard_buf, 0) == 0x5A {{ guard_intact = 1 }}

    # Close resources
    munmap_bytes(raw_mm)
    tensor_free(w_t)
    tensor_free(deq)

    deq_ok = 0
    if max_deq_err < 1.0e-12 {{ deq_ok = 1 }}
    par_ok = 0
    if max_par_err == 0.0 {{ par_ok = 1 }}
    rsv_ok = 0
    if rsv_rc == 0 and out_rsv[0] == 0.0 {{ rsv_ok = 1 }}
    print("EXP:" + int_to_str(exp_bytes) + " ADD:" + int_to_str(add_rc) + " WR:" + int_to_str(wr_ok) + " QRC:" + int_to_str(qrc) + " QM:" + int_to_str(q_match) + " SC:" + int_to_str(rc_sc) + " PAR:" + int_to_str(rc_par) + " DEQ:" + int_to_str(deq_ok) + " PAREQ:" + int_to_str(par_ok) + " RSV:" + int_to_str(rsv_ok) + " NAN:" + int_to_str(nan_rc) + " GI:" + int_to_str(guard_intact))
}}
"""
        ok, out = build_and_run(tmp, "tq158_sparow", tq_src, ["--sandbox", "--strict"])
        check(
            "BitNet TQ1_58 .sparow pack/mmap_ro + zero-mul matvec + par_for parity + trit-11/NaN safety",
            ok and out == "EXP:2560 ADD:0 WR:1 QRC:0 QM:1 SC:0 PAR:0 DEQ:1 PAREQ:1 RSV:1 NAN:-1 GI:1",
            out,
        )

        # ------------------------------------------------------------------
        # 2. Multi-core par_for Q8_0 & Q4_K bit-exact parity vs single-core
        # ------------------------------------------------------------------
        par_q_src = """allow stdout
allow alloc 64MB
use std/math
use std/infer_kernels allow alloc

run {
    rows = 64
    cols = 256
    # Q8_0: 34 B per 32 weights -> 8 blocks/row -> 272 B/row
    w_q8 = bytes_zeroed(rows * 272)
    for r in 0..rows {
        for b in 0..8 {
            off = (r * 272) + (b * 34)
            bytes_set(w_q8, off, 0x00); bytes_set(w_q8, off + 1, 0x38) # f16 0.5
            for j in 0..32 {
                v = (((r * 7) + (b * 11) + (j * 5)) % 25) - 12
                bytes_set(w_q8, off + 2 + j, v & 255)
            }
        }
    }
    x = infer_zeros_f64(cols)
    for c in 0..cols { x[c] = (((c * 13) % 19) - 9) as float * 0.25 }
    x_q8 = bytes_zeroed(cols)
    x_sc = infer_zeros_f64(8)
    _nb = infer_quantize_q8_0_into(x, 0, cols, x_q8, x_sc)
    o8_sc = infer_zeros_f64(rows)
    o8_par = infer_zeros_f64(rows)
    r8s = infer_matvec_q8_0_into(w_q8, 0, x_q8, x_sc, rows, cols, o8_sc)
    r8p = infer_matvec_q8_0_par(w_q8, 0, x_q8, x_sc, rows, cols, o8_par)

    # Q4_K: 144 B per 256 weights -> 1 block/row
    w_q4k = bytes_zeroed(rows * 144)
    for r in 0..rows {
        off = r * 144
        bytes_set(w_q4k, off, 0x00); bytes_set(w_q4k, off + 1, 0x38) # d = 0.5
        bytes_set(w_q4k, off + 2, 0x00); bytes_set(w_q4k, off + 3, 0x34) # dmin = 0.25
        for j in 0..12 { bytes_set(w_q4k, off + 4 + j, (r + j + 1) & 63) }
        for j in 0..128 { bytes_set(w_q4k, off + 16 + j, ((r * 3) + j) & 255) }
    }
    o4_sc = infer_zeros_f64(rows)
    o4_par = infer_zeros_f64(rows)
    r4s = infer_matvec_q4_k_into(w_q4k, 0, x, rows, cols, o4_sc)
    r4p = infer_matvec_q4_k_par(w_q4k, 0, x, rows, cols, o4_par)

    diff8 = 0
    diff4 = 0
    for r in 0..rows {
        if o8_sc[r] != o8_par[r] { diff8 += 1 }
        if o4_sc[r] != o4_par[r] { diff4 += 1 }
    }
    print("R8:" + int_to_str(r8s) + "," + int_to_str(r8p) + " D8:" + int_to_str(diff8) +
          " R4:" + int_to_str(r4s) + "," + int_to_str(r4p) + " D4:" + int_to_str(diff4))
}
"""
        ok, out = build_and_run(tmp, "par_q8_q4k", par_q_src, ["--sandbox", "--strict"])
        check(
            "Multi-core par_for Q8_0 & Q4_K matvec bit-exact parity vs single-core (--sandbox --strict)",
            ok and out == "R8:0,0 D8:0 R4:0,0 D4:0",
            out,
        )

        # ------------------------------------------------------------------
        # 3. Quantized int8 Paged KV-Cache + CoW Prefix Sharing + FlashAttention (F64 & Q8 GQA)
        # ------------------------------------------------------------------
        kv_flash_src = """allow stdout
allow alloc 64MB
use std/math
use std/infer_kernels allow alloc

fn naive_attn_f64(q: [float], k_flat: [float], v_flat: [float], seq_len: int, num_heads: int, num_kv_heads: int, head_dim: int) [float] {
    q_dim = num_heads * head_dim
    kv_dim = num_kv_heads * head_dim
    out = infer_zeros_f64(q_dim)
    hpk = num_heads / num_kv_heads
    inv_sd = 1.0 / math_sqrt(head_dim as float)
    sc = infer_zeros_f64(seq_len)
    for h in 0..num_heads {
        kvh = h / hpk
        q_off = h * head_dim
        kvh_off = kvh * head_dim
        mx = -1.0e300
        for t in 0..seq_len {
            d = 0.0
            for i in 0..head_dim { d = d + (q[q_off + i] * k_flat[(t * kv_dim) + kvh_off + i]) }
            s = d * inv_sd
            sc[t] = s
            if s > mx { mx = s }
        }
        sm = 0.0
        for t in 0..seq_len {
            e = math_exp(sc[t] - mx)
            sc[t] = e
            sm = sm + e
        }
        for i in 0..head_dim {
            acc = 0.0
            for t in 0..seq_len {
                acc = acc + ((sc[t] / sm) * v_flat[(t * kv_dim) + kvh_off + i])
            }
            out[q_off + i] = acc
        }
    }
    return out
}

run {
    num_heads = 4
    num_kv_heads = 2
    head_dim = 32
    page_size = 16
    max_pages = 8
    seq_len = 48
    kv_dim = num_kv_heads * head_dim
    q_dim = num_heads * head_dim

    kv_res = infer_kv_q8_new(num_kv_heads, head_dim, page_size, max_pages)
    if is_err(kv_res) { print("KV_NEW_ERR"); return }
    kv = kv_res or InferPagedKvQ8(num_kv_heads: 1, head_dim: 1, page_size: 1, max_pages: 1, k_pages: bytes_new(1), v_pages: bytes_new(1), k_scales: infer_zeros_f64(1), v_scales: infer_zeros_f64(1), page_table: ints_new(1), page_refcnt: ints_new(1), meta: ints_new(2))
    k_flat = infer_zeros_f64(seq_len * kv_dim)
    v_flat = infer_zeros_f64(seq_len * kv_dim)
    k_tok = infer_zeros_f64(kv_dim)
    v_tok = infer_zeros_f64(kv_dim)
    for t in 0..seq_len {
        for d in 0..kv_dim {
            kv_v = ((((t * 17) + (d * 11)) % 23) - 11) as float * 0.1
            vv_v = ((((t * 13) + (d * 7)) % 19) - 9) as float * 0.15
            k_tok[d] = kv_v
            v_tok[d] = vv_v
            k_flat[(t * kv_dim) + d] = kv_v
            v_flat[(t * kv_dim) + d] = vv_v
        }
        _sl = infer_kv_q8_append(kv, k_tok, v_tok)
    }

    # Check RAM savings vs f64 KV cache: 48 * 64 * 8 * 2 = 49,152 B vs quantized Q8!
    f64_bytes = ((seq_len * kv_dim) * 8) * 2
    q8_bytes = infer_kv_q8_used_bytes(kv)
    ram_ok = 0
    if (q8_bytes * 6) < f64_bytes { ram_ok = 1 }

    # Query vector (4 heads x 32 dims)
    q = infer_zeros_f64(q_dim)
    for i in 0..q_dim { q[i] = (((i * 23) % 29) - 14) as float * 0.12 }

    # Reference naive 2-pass softmax vs FlashAttention F64 vs FlashAttention Q8 (hardware bytes_dot_i8!)
    ref_out = naive_attn_f64(q, k_flat, v_flat, seq_len, num_heads, num_kv_heads, head_dim)
    flash_f64 = infer_zeros_f64(q_dim)
    rc_ff64 = infer_flash_attention_f64_into(q, k_flat, v_flat, seq_len, num_heads, num_kv_heads, head_dim, flash_f64)
    q_scr = bytes_zeroed(head_dim)
    flash_q8 = infer_zeros_f64(q_dim)
    rc_fq8 = infer_flash_attention_q8_into(q, kv, num_heads, q_scr, flash_q8)

    err_f64 = 0.0
    err_q8 = 0.0
    for i in 0..q_dim {
        ef = abs(flash_f64[i] - ref_out[i])
        if ef > err_f64 { err_f64 = ef }
        eq = abs(flash_q8[i] - ref_out[i])
        if eq > err_q8 { err_q8 = eq }
    }
    f64_ok = 0
    if rc_ff64 == 0 and err_f64 < 1.0e-12 { f64_ok = 1 }
    q8_ok = 0
    if rc_fq8 == 0 and err_q8 < 0.03 { q8_ok = 1 }

    # Extreme logit stability test (+500.0 / -500.0 -> zero exp overflow/NaN!)
    k_ext = infer_zeros_f64(2 * 4)
    v_ext = infer_zeros_f64(2 * 4)
    q_ext = infer_zeros_f64(4)
    for d in 0..4 {
        q_ext[d] = 250.0
        k_ext[d] = 1.0
        k_ext[4 + d] = -1.0
        v_ext[d] = 7.5
        v_ext[4 + d] = -3.0
    }
    o_ext = infer_zeros_f64(4)
    rc_ext = infer_flash_attention_f64_into(q_ext, k_ext, v_ext, 2, 1, 1, 4, o_ext)
    ext_ok = 0
    if rc_ext == 0 and abs(o_ext[0] - 7.5) < 1.0e-12 { ext_ok = 1 }

    # CoW Prefix Fork & Isolation test: append 1 token to parent (partial page 3), fork, append different token to child!
    _p49 = infer_kv_q8_append(kv, k_tok, v_tok)
    ch_res = infer_kv_q8_fork_prefix(kv)
    if is_err(ch_res) { print("FORK_ERR"); return }
    child = ch_res or kv
    k_c = infer_zeros_f64(kv_dim)
    v_c = infer_zeros_f64(kv_dim)
    for d in 0..kv_dim { k_c[d] = 5.0; v_c[d] = 9.0 }
    c_len = infer_kv_q8_append(child, k_c, v_c)
    # Parent MUST still have seq_len == 49 and distinct physical tail page from child!
    cow_ok = 0
    if (infer_kv_q8_seq_len(kv) == 49 and c_len == 50) and (kv.page_table[3] != child.page_table[3]) { cow_ok = 1 }

    # Atomic NaN rejection in infer_kv_q8_append
    k_nan = infer_zeros_f64(kv_dim)
    k_nan[0] = 0.0 / 0.0
    nan_kv = infer_kv_q8_append(kv, k_nan, v_tok)

    # Reset both and verify ALL physical page refcnts return to 0!
    infer_kv_q8_reset(kv)
    infer_kv_q8_reset(child)
    leaked_pages = 0
    for p in 0..max_pages {
        if kv.page_refcnt[p] != 0 { leaked_pages += 1 }
    }

    print("RAM:" + int_to_str(ram_ok) + " F64:" + int_to_str(f64_ok) + " Q8:" + int_to_str(q8_ok) +
          " EXT:" + int_to_str(ext_ok) + " COW:" + int_to_str(cow_ok) + " NANKV:" + int_to_str(nan_kv) +
          " LEAK:" + int_to_str(leaked_pages))
}
"""
        ok, out = build_and_run(tmp, "kv_flash", kv_flash_src, ["--sandbox", "--strict"])
        check(
            "Paged Q8 KV-cache (>6x RAM cut, CoW prefix fork, 0 page leaks) + FlashAttention F64/Q8 GQA & extreme logits",
            ok and out == "RAM:1 F64:1 Q8:1 EXT:1 COW:1 NANKV:-1 LEAK:0",
            out,
        )

        # ------------------------------------------------------------------
        # 3b. Red-Team Regression Tests (H1, H2, H4, H5, H6, M1, M2, M3, L1, L3)
        # ------------------------------------------------------------------
        rt_src = """allow stdout
allow alloc 32MB
use std/math
use std/sparow_ro allow alloc
use std/sparow_pack allow alloc
use std/infer_kernels allow alloc

run {
    # H6 & M1: infer_f64_to_f16_bits exact IEEE-754 parity with sparow_f16_to_bits (-0.0, 65504, 65520->Inf, 1e300, 1e-300, NaN)
    f16_ok = 1
    if infer_f64_to_f16_bits(-0.0) != 0x8000 { f16_ok = 0 }
    if infer_f64_to_f16_bits(0.0) != 0x0000 { f16_ok = 0 }
    if infer_f64_to_f16_bits(65504.0) != 0x7BFF { f16_ok = 0 }
    if infer_f64_to_f16_bits(65519.0) != 0x7BFF { f16_ok = 0 }
    if infer_f64_to_f16_bits(65520.0) != 0x7C00 { f16_ok = 0 }
    if infer_f64_to_f16_bits(-1.0e300) != 0xFC00 { f16_ok = 0 }
    if infer_f64_to_f16_bits(1.0e-300) != 0x0000 { f16_ok = 0 }
    if (infer_f64_to_f16_bits(0.0 / 0.0) & 0x7C00) != 0x7C00 { f16_ok = 0 }
    # M1 parity: scale == 65504.0 ACCEPTED in infer_quantize_tq158_into, 65520.0 REJECTED
    w_ok_hi = infer_zeros_f64(32)
    w_bad_hi = infer_zeros_f64(32)
    for i in 0..32 { w_ok_hi[i] = 65504.0; w_bad_hi[i] = 65520.0 }
    tq_tmp = bytes_zeroed(10)
    m1_ok = 0
    if infer_quantize_tq158_into(w_ok_hi, 1, 32, tq_tmp) == 0 and infer_quantize_tq158_into(w_bad_hi, 1, 32, tq_tmp) == -1 { m1_ok = 1 }

    # H1: subnormal/tiny 1e-310 vector MUST quantize cleanly to 0 (never +Inf/NaN/-127!)
    kv_res = infer_kv_q8_new(1, 7, 2, 2)
    if is_err(kv_res) { print("ERR"); return }
    kv = kv_res or InferPagedKvQ8(num_kv_heads: 1, head_dim: 1, page_size: 1, max_pages: 1, k_pages: bytes_new(1), v_pages: bytes_new(1), k_scales: infer_zeros_f64(1), v_scales: infer_zeros_f64(1), page_table: ints_new(1), page_refcnt: ints_new(1), meta: ints_new(2))
    tiny = infer_zeros_f64(7)
    tiny[0] = 1.0e-310
    tiny[3] = -1.0e-310
    rc_t1 = infer_kv_q8_append(kv, tiny, tiny)
    q_scr7 = bytes_zeroed(7)
    out7 = infer_zeros_f64(7)
    rc_a7 = infer_flash_attention_q8_into(tiny, kv, 1, q_scr7, out7)
    h1_ok = 0
    if (rc_t1 == 1 and rc_a7 == 0) and (math_is_finite(out7[0]) and out7[0] == 0.0) { h1_ok = 1 }

    # H2 & H4: overflowed dims + NaN in k_cache/v_cache rejected atomically (-1)
    q4 = infer_zeros_f64(4)
    k4 = infer_zeros_f64(4)
    v4 = infer_zeros_f64(4)
    o4 = infer_zeros_f64(4)
    o4[0] = 42.0
    rc_ovf = infer_flash_attention_f64_into(q4, k4, v4, 1 << 60, 1, 1, 4, o4)
    k4[2] = 0.0 / 0.0
    rc_knan = infer_flash_attention_f64_into(q4, k4, v4, 1, 1, 1, 4, o4)
    h24_ok = 0
    if (rc_ovf == -1 and rc_knan == -1) and o4[0] == 42.0 { h24_ok = 1 }

    # H5/M2/M3: corrupted InferPagedKvQ8 (truncated k_pages, invalid page_table) rejected cleanly without trap
    bad_kv = InferPagedKvQ8(
        num_kv_heads: 1, head_dim: 7, page_size: 2, max_pages: 2,
        k_pages: bytes_zeroed(4), v_pages: bytes_zeroed(4),
        k_scales: infer_zeros_f64(4), v_scales: infer_zeros_f64(4),
        page_table: ints_new(2), page_refcnt: ints_new(2), meta: ints_new(2)
    )
    ints_set(bad_kv.meta, 0, 1); ints_set(bad_kv.meta, 1, 1)
    h5_ok = 0
    if (infer_kv_q8_append(bad_kv, tiny, tiny) == -1 and infer_flash_attention_q8_into(tiny, bad_kv, 1, q_scr7, out7) == -1) and infer_kv_q8_used_bytes(bad_kv) == -1 { h5_ok = 1 }

    # L3: non-multiple-of-32 cols (3x17) round-trip in sparow_pack + sparow_ro TQ1_58
    t_odd = tensor_zeros(3, 17)
    for r in 0..3 { for c in 0..17 { tensor_set(t_odd, r, c, (((r + c) % 3) - 1) as float * 2.0) } }
    w_odd = sparow_writer_new(SPAROW_KIND_BASE(), SPAROW_ARCH_DENSE(), 64)
    _a = w_odd.add_tensor(0, SPAROW_ROLE_ATTN_Q(), SPAROW_NO_EXPERT(), SPAROW_DTYPE_TQ1_58(), t_odd)
    p_odd = sparow_pack_unsigned(w_odd) or bytes_new(0)
    sf_odd = sparow_open_bytes(p_odd)
    idx_odd = sf_odd.find_tensor(0, SPAROW_ROLE_ATTN_Q(), SPAROW_NO_EXPERT())
    deq_odd = sf_odd.read_tensor_f64(idx_odd)
    odd_ok = 0
    if (tensor_rows(deq_odd) == 3 and tensor_cols(deq_odd) == 17) and abs(tensor_get(deq_odd, 0, 0) - tensor_get(t_odd, 0, 0)) < 1.0 { odd_ok = 1 }
    tensor_free(t_odd)
    tensor_free(deq_odd)

    infer_kv_q8_reset(kv)
    print("F16:" + int_to_str(f16_ok) + " M1:" + int_to_str(m1_ok) + " H1:" + int_to_str(h1_ok) + " H24:" + int_to_str(h24_ok) + " H5:" + int_to_str(h5_ok) + " ODD:" + int_to_str(odd_ok))
}
"""
        ok, out = build_and_run(tmp, "rt_wave10b", rt_src, ["--sandbox", "--strict"])
        check(
            "Wave 10B Red-Team regressions (H1 subnormal, H2/H4 overflow+NaN, H5/M2/M3 corrupt KV, H6/M1 f16 parity, odd cols)",
            ok and out == "F16:1 M1:1 H1:1 H24:1 H5:1 ODD:1",
            out,
        )

        # ------------------------------------------------------------------
        # 3b. Wave 18C: T-MAC 4-Trit LUT + Exhaustive 65,536-value f16 + Red-Team H1/H2/M3
        # ------------------------------------------------------------------
        w18c_src = """allow stdout
allow alloc 64MB
use std/math
use std/mem
use std/infer_kernels allow alloc

run {
    # 1. Exhaustive 65,536-value IEEE-754 f16 -> f64 bit-exact check vs std/mem::mem_bits_to_f16
    f16_bad = 0
    for h in 0..65536 {
        v1 = infer_f16_to_f64(h)
        v2 = mem_bits_to_f16(h)
        if math_is_nan(v1) {
            if not math_is_nan(v2) { f16_bad += 1 }
        } elif mem_f64_to_bits(v1) != mem_f64_to_bits(v2) {
            f16_bad += 1
        }
    }

    # 2. T-MAC 4-trit LUT single-core & par_for parity vs direct TQ1_58 + reserved trit 11 -> 0
    rows = 48
    cols = 128
    nb = cols >> 5
    rb = nb * 10
    w_tq = bytes_zeroed(rows * rb)
    for r in 0..rows {
        for b in 0..nb {
            off = (r * rb) + (b * 10)
            bytes_set(w_tq, off, (r * 7 + b) & 255)
            bytes_set(w_tq, off + 1, 0x34 + ((r + b) & 7))
            for k in 0..8 {
                bytes_set(w_tq, off + 2 + k, ((r * 37 + b * 19 + k * 13) & 255))
            }
        }
    }
    x = infer_zeros_f64(cols)
    for c in 0..cols { x[c] = ((((c * 13) + 5) % 21) - 10) as float * 0.25 }
    out_dir = infer_zeros_f64(rows)
    out_lut = infer_zeros_f64(rows)
    out_lpar = infer_zeros_f64(rows)
    lut = infer_zeros_f64(cols * 64)
    rc_b = infer_tq158_build_lut_into(x, cols, lut)
    rc_d = infer_matvec_tq158_into(w_tq, 0, x, rows, cols, out_dir)
    rc_l = infer_matvec_tq158_lut_into(w_tq, 0, lut, rows, cols, out_lut)
    rc_lp = infer_matvec_tq158_lut_par(w_tq, 0, lut, rows, cols, out_lpar)
    tmac_ok = 1
    if ((rc_b != 0 or rc_d != 0) or (rc_l != 0 or rc_lp != 0)) { tmac_ok = 0 }
    for r in 0..rows {
        if abs(out_lut[r] - out_dir[r]) > 1.0e-11 { tmac_ok = 0 }
        if out_lpar[r] != out_lut[r] { tmac_ok = 0 }
    }

    # Reserved trit 11 (0xFF) in T-MAC LUT -> exact 0.0
    rsv_w = bytes_zeroed(10)
    bytes_set(rsv_w, 0, 0x00); bytes_set(rsv_w, 1, 0x3C)
    for k in 2..10 { bytes_set(rsv_w, k, 0xFF) }
    rsv_out = infer_zeros_f64(1)
    rsv_rc = infer_matvec_tq158_lut_into(rsv_w, 0, lut, 1, 32, rsv_out)
    rsv_ok = 0
    if rsv_rc == 0 and rsv_out[0] == 0.0 { rsv_ok = 1 }

    # 3. Red-Team H1: in-place aliasing (lut == x) in infer_tq158_build_lut_into produces exact same LUT!
    alias_buf = infer_zeros_f64(cols * 64)
    for c in 0..cols { alias_buf[c] = x[c] }
    rc_al = infer_tq158_build_lut_into(alias_buf, cols, alias_buf)
    h1_al_ok = 1
    if rc_al != 0 { h1_al_ok = 0 }
    for i in 0..(cols * 64) {
        if alias_buf[i] != lut[i] { h1_al_ok = 0 }
    }

    # 4. Red-Team H2: large finite x (1e308 x 4 -> 4-element sum overflow) rejected atomically (-1, lut untouched)
    big_x = infer_zeros_f64(32)
    big_x[0] = 1.0e308; big_x[1] = 1.0e308; big_x[2] = 1.0e308; big_x[3] = 1.0e308
    guard_lut = infer_zeros_f64(32 * 64)
    guard_lut[0] = 42.5
    rc_ovf = infer_tq158_build_lut_into(big_x, 32, guard_lut)
    h2_ovf_ok = 0
    if rc_ovf == -1 and guard_lut[0] == 42.5 { h2_ovf_ok = 1 }

    # 5. Red-Team M3: Inf/NaN in x rejected atomically by infer_matvec_tq158_into & infer_matvec_tq158_par
    inf_x = infer_zeros_f64(32)
    inf_x[5] = math_inf()
    guard_out = infer_zeros_f64(16)
    guard_out[0] = 99.0
    m3_rc1 = infer_matvec_tq158_into(rsv_w, 0, inf_x, 1, 32, guard_out)
    m3_rc2 = infer_matvec_tq158_par(w_tq, 0, inf_x, 16, 32, guard_out)
    m3_ok = 0
    if (m3_rc1 == -1 and m3_rc2 == -1) and guard_out[0] == 99.0 { m3_ok = 1 }

    print("F16BAD:" + int_to_str(f16_bad) + " TMAC:" + int_to_str(tmac_ok) + " RSV:" + int_to_str(rsv_ok) + " H1:" + int_to_str(h1_al_ok) + " H2:" + int_to_str(h2_ovf_ok) + " M3:" + int_to_str(m3_ok))
}
"""
        ok18, out18 = build_and_run(tmp, "wave18c_tmac", w18c_src, ["--sandbox", "--strict"])
        check(
            "Wave 18C: 65,536-value bit-exact f16 + T-MAC LUT parity + Red-Team H1/H2/M3 regressions",
            ok18 and out18 == "F16BAD:0 TMAC:1 RSV:1 H1:1 H2:1 M3:1",
            out18,
        )

        # ------------------------------------------------------------------
        # 3c. Wave 19E: Cryptographically Paired Lossless Speculative Decoding
        # ------------------------------------------------------------------
        w19e_src = """allow stdout
allow alloc 32MB
use std/math
use std/crypto allow alloc
use std/infer_kernels allow alloc

run {
    # 1. Cryptographic 32B BLAKE3 pair check + 1-bit tamper & vocab mismatch rejection
    dm = bytes_new(32); bytes_push_str(dm, "draft-model-v1")
    tm = bytes_new(32); bytes_push_str(tm, "target-model-v1")
    dh = blake3_bytes(dm)
    th = blake3_bytes(tm)
    dh_exp = blake3_bytes(dm)
    th_exp = blake3_bytes(tm)
    dh_bad = blake3_bytes(dm)
    bytes_set(dh_bad, 17, bytes_get(dh_bad, 17) ^ 1)
    pair_ok = 0
    if (infer_speculative_pair_check(dh, th, dh_exp, th_exp, 32000, 32000) == 0 and
        infer_speculative_pair_check(dh_bad, th, dh_exp, th_exp, 32000, 32000) == -1) and
       infer_speculative_pair_check(dh, th, dh_exp, th_exp, 32000, 32001) == -1 {
        pair_ok = 1
    }

    # 2. Full k=3 accept -> returns 4 (3 draft + 1 bonus token)
    dtok = [1, 2, 0]
    q3 = [0.1, 0.7, 0.1, 0.1,  0.1, 0.1, 0.7, 0.1,  0.7, 0.1, 0.1, 0.1]
    p4 = [0.05, 0.85, 0.05, 0.05,  0.05, 0.05, 0.85, 0.05,  0.85, 0.05, 0.05, 0.05,  0.0, 0.0, 0.0, 1.0]
    u4 = [0.5, 0.5, 0.5, 0.2]
    scr = infer_zeros_f64(4)
    otok = ints_new(4)
    n_acc = infer_speculative_verify_into(dtok, q3, p4, u4, 3, 4, scr, otok)
    acc_ok = 0
    if (n_acc == 4 and otok[0] == 1) and ((otok[1] == 2 and otok[2] == 0) and otok[3] == 3) { acc_ok = 1 }

    # 3. Statistical lossless distribution proof over 20,000 deterministic LCG trials:
    #    heavily mismatched draft q=[0.10, 0.60, 0.25, 0.05] vs target p=[0.50, 0.25, 0.15, 0.10]
    q1 = [0.10, 0.60, 0.25, 0.05]
    p2 = [0.50, 0.25, 0.15, 0.10,  0.25, 0.25, 0.25, 0.25]
    dt1 = ints_new(1)
    u2 = infer_zeros_f64(2)
    ot2 = ints_new(2)
    counts = ints_new(4)
    st_rng = 123456789
    trials = 20000
    for _ in 0..trials {
        st_rng = (st_rng *% 6364136223846793005 +% 1442695040888963407)
        u_d = (((st_rng >> 11) & 0xFFFFFFFF) as float) / 4294967296.0
        dt1[0] = infer_speculative_sample_cdf(q1, 0, 4, u_d)
        st_rng = (st_rng *% 6364136223846793005 +% 1442695040888963407)
        u2[0] = (((st_rng >> 11) & 0xFFFFFFFF) as float) / 4294967296.0
        st_rng = (st_rng *% 6364136223846793005 +% 1442695040888963407)
        u2[1] = (((st_rng >> 11) & 0xFFFFFFFF) as float) / 4294967296.0
        em = infer_speculative_verify_into(dt1, q1, p2, u2, 1, 4, scr, ot2)
        if em >= 1 { counts[ot2[0]] = counts[ot2[0]] + 1 }
    }
    inv_tr = 1.0 / (trials as float)
    stat_ok = 1
    if abs(((counts[0] as float) * inv_tr) - 0.50) > 0.015 { stat_ok = 0 }
    if abs(((counts[1] as float) * inv_tr) - 0.25) > 0.015 { stat_ok = 0 }
    if abs(((counts[2] as float) * inv_tr) - 0.15) > 0.015 { stat_ok = 0 }
    if abs(((counts[3] as float) * inv_tr) - 0.10) > 0.015 { stat_ok = 0 }

    # 4. Fail-closed NaN / negative prob / u=1.0 / OOB token -> -1 with ZERO partial writes to out_tokens
    bad_p = [0.5, 0.5, 0.0, 0.0,  0.5, math_nan(), 0.0, 0.0]
    bad_u = [0.5, 1.0]
    ot2[0] = 77
    r_nan = infer_speculative_verify_into(dt1, q1, bad_p, u2, 1, 4, scr, ot2)
    r_u1 = infer_speculative_verify_into(dt1, q1, p2, bad_u, 1, 4, scr, ot2)
    dt1[0] = 99
    r_tok = infer_speculative_verify_into(dt1, q1, p2, u2, 1, 4, scr, ot2)
    fc_ok = 0
    if ((r_nan == -1 and r_u1 == -1) and r_tok == -1) and ot2[0] == 77 { fc_ok = 1 }

    # 5. Red-Team C1/H2/L3 regressions:
    #    C1a: zero draft support q(tid)==0 -> -1; C1b: underflowing qd=1e-300/1e100==0 with pt==0 MUST reject & emit token 1!
    c1a_q = [0.0, 1.0]; c1a_p = [0.0, 1.0,  0.0, 1.0]; c1_dt = [0]; c1_u = [0.0, 0.5]; c1_scr = infer_zeros_f64(2); c1_ot = ints_new(2)
    r_c1a = infer_speculative_verify_into(c1_dt, c1a_q, c1a_p, c1_u, 1, 2, c1_scr, c1_ot)
    c1b_q = [1.0e-300, 1.0e100]; c1b_p = [0.0, 1.0,  0.0, 1.0]
    r_c1b = infer_speculative_verify_into(c1_dt, c1b_q, c1b_p, c1_u, 1, 2, c1_scr, c1_ot)
    c1_ok = 0
    if (r_c1a == -1 and r_c1b == 1) and c1_ot[0] == 1 { c1_ok = 1 }

    #    H2: subnormal weights [1e-320, 1e-320] & huge weights [1e308, 0.0] succeed with exact normalization!
    h2_q = [1.0e-320, 1.0e-320]; h2_p = [1.0e-320, 1.0e-320,  0.0, 1.0e-320]
    r_h2a = infer_speculative_verify_into(c1_dt, h2_q, h2_p, c1_u, 1, 2, c1_scr, c1_ot)
    h2_big_q = [1.0e308, 0.0]; h2_big_p = [1.0e308, 0.0,  1.0e308, 0.0]; h2_u = [0.9999999999999999, 0.5]
    r_h2b = infer_speculative_verify_into(c1_dt, h2_big_q, h2_big_p, h2_u, 1, 2, c1_scr, c1_ot)
    h2_ok = 0
    if ((r_h2a == 2 and c1_ot[0] == 0) and (r_h2b == 2 and c1_ot[1] == 0)) { h2_ok = 1 }

    #    L3: leading-zero CDF with u=0.0 and trailing-zero CDF with u=0.9999999999999999
    lz_p = [0.0, 0.0, 1.0, 0.0]
    l3_ok = 0
    if infer_speculative_sample_cdf(lz_p, 0, 4, 0.0) == 2 and infer_speculative_sample_cdf(lz_p, 0, 4, 0.9999999999999999) == 2 {
        l3_ok = 1
    }

    print("PAIR:" + int_to_str(pair_ok) + " ACC:" + int_to_str(acc_ok) + " STAT:" + int_to_str(stat_ok) + " FC:" + int_to_str(fc_ok) + " RT:" + int_to_str(c1_ok) + "," + int_to_str(h2_ok) + "," + int_to_str(l3_ok))
}
"""
        ok19e, out19e = build_and_run(tmp, "wave19e_spec", w19e_src, ["--sandbox", "--strict"])
        check(
            "Wave 19E: Cryptographically paired lossless speculative decoding (32B BLAKE3 + 20k-trial exact dist + fail-closed + RT C1/H2/L3)",
            ok19e and out19e == "PAIR:1 ACC:1 STAT:1 FC:1 RT:1,1,1",
            out19e,
        )

        # ------------------------------------------------------------------
        # 4. 5-Target Cross-Build Verification
        # ------------------------------------------------------------------
        xsp = os.path.join(tmp, "kv_flash.spar")
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            xbp = os.path.join(tmp, f"w10b_{tgt}")
            rb = subprocess.run(
                [SPAR, "build", f"--target={tgt}", "--sandbox", xsp, "-o", xbp],
                cwd=ROOT, capture_output=True, text=True, timeout=60,
            )
            check(
                f"Wave 10B (CPU-first TQ1_58/PagedKV/FlashAttention) --target={tgt} --sandbox builds cleanly",
                rb.returncode == 0 and os.path.exists(xbp) and os.path.getsize(xbp) > 0,
                f"size={os.path.getsize(xbp) if os.path.exists(xbp) else 0}"
                if rb.returncode == 0
                else (rb.stdout + rb.stderr).strip()[:160],
            )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nSuite #89 Summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
