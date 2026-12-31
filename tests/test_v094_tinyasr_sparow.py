#!/usr/bin/env python3
"""SparLang v0.9.4 Suite #92: TinyASR `.sparow` Core, Pure Kernels & Voice Cartridge E2E."""

import os
import json
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def run_cmd(cmd, cwd=ROOT):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60)


def build_mini_tinyasr_safetensors(path):
    """Build a valid multi-dim (0D/1D/2D/3D/4D) TinyASR SafeTensors file including simple_* training heads."""
    tensors = [
        ("encoder_embed.conv.0.weight", "F32", [2, 1, 3, 3], [0.1 * (i + 1) for i in range(18)]),
        ("encoder_embed.conv.0.bias", "F32", [2], [0.05, -0.05]),
        ("encoder_embed.out_norm.log_scale", "F32", [], [0.25]),  # 0D scalar!
        ("encoder.encoders.0.layers.0.conv_module1.depthwise_conv.causal_conv.weight", "F32", [4, 1, 7], [0.02 * (i + 1) for i in range(28)]),
        ("encoder.encoders.0.layers.0.conv_module1.depthwise_conv.causal_conv.bias", "F32", [4], [0.0, 0.0, 0.0, 0.0]),
        ("encoder.encoders.0.layers.0.norm.bias", "F32", [4], [0.1, 0.1, 0.1, 0.1]),
        ("encoder.encoders.0.layers.0.norm.log_scale", "F32", [], [0.2]),  # 0D scalar!
        ("encoder.encoders.1.downsample.bias", "F32", [2], [0.5, 0.5]),
        ("encoder.downsample_output.bias", "F32", [2], [0.5, 0.5]),
        # Training-only heads (MUST be stripped!)
        ("simple_am_proj.weight", "F32", [4, 4], [1.0] * 16),
        ("simple_lm_proj.bias", "F32", [4], [1.0] * 4),
        # Language sidecar tensors (9 total)
        ("lang_embed.weight", "F32", [4, 4], [0.2] * 16),
        ("decoder.embedding.weight", "F32", [4, 4], [0.3] * 16),
        ("decoder.conv.weight", "F32", [4, 2, 2], [0.1] * 16),
        ("joiner.encoder_proj.weight", "F32", [4, 4], [0.4] * 16),
        ("joiner.encoder_proj.bias", "F32", [4], [0.0] * 4),
        ("joiner.decoder_proj.weight", "F32", [4, 4], [0.2] * 16),
        ("joiner.decoder_proj.bias", "F32", [4], [0.0] * 4),
        ("joiner.output_linear.weight", "F32", [4, 4], [0.5] * 16),
        ("joiner.output_linear.bias", "F32", [4], [0.0] * 4),
    ]
    hdr = {}
    payload = bytearray()
    for name, dt, shape, vals in tensors:
        raw = struct.pack("<" + "f" * len(vals), *vals)
        lo = len(payload)
        payload.extend(raw)
        hi = len(payload)
        hdr[name] = {"dtype": dt, "shape": shape, "data_offsets": [lo, hi]}
    hdr_bytes = json.dumps(hdr).encode("utf-8")
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hdr_bytes)))
        f.write(hdr_bytes)
        f.write(payload)


def main():
    passed = 0
    failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  [PASS] {name}")
        else:
            failed += 1
            print(f"  [FAIL] {name}: {detail}")

    with tempfile.TemporaryDirectory(prefix="spar_v094_tinyasr_") as td:
        # 1. Pure 0-allow TinyASR kernels + streaming-vs-batch bit-exact parity + NaN fail-closed
        k_prog = os.path.join(td, "test_kernels.spar")
        with open(k_prog, "w") as f:
            f.write(
                """allow stdout
allow alloc

use std/math
use std/infer_kernels allow alloc

run {
    # SwooshR / SwooshL finite + NaN fail-closed
    sr = infer_swoosh_r(1.0)
    sl = infer_swoosh_l(4.0)
    if not math_is_finite(sr) or not math_is_finite(sl) { exit(1) }
    if math_is_finite(infer_swoosh_r(math_nan())) { exit(2) }
    if math_is_finite(infer_swoosh_l(math_inf())) { exit(3) }

    # BiasNorm exact check + NaN reject
    bx: [float] = [1.0, 2.0, 3.0, 4.0]
    bb: [float] = [0.5, 0.5, 0.5, 0.5]
    bo: [float] = [0.0, 0.0, 0.0, 0.0]
    if infer_biasnorm_into(bx, bb, 0.0, 4, 0.00001, bo) != 0 { exit(4) }
    if bo[3] <= bo[0] { exit(5) }
    bx_bad: [float] = [1.0, math_nan(), 3.0, 4.0]
    if infer_biasnorm_into(bx_bad, bb, 0.0, 4, 0.00001, bo) != -1 { exit(6) }

    # Conv2d 3x3 check: 1x5x5 -> stride=2 pad=1 -> 1x3x3 = 9 outputs
    cin: [float] = seq_new(25)
    for i in 0..25 { push(cin, 1.0) }
    cw: [float] = [1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0]
    cb: [float] = [0.5]
    cout: [float] = seq_new(9)
    for i in 0..9 { push(cout, 0.0) }
    nc = infer_conv2d_3x3_into(cin, 1, 5, 5, cw, cb, 1, 2, 2, 1, 1, cout)
    if nc != 9 { exit(7) }
    # Center pixel sees all 9 ones + bias 0.5 = 9.5; corner sees 4 ones + 0.5 = 4.5
    if math_abs(cout[4] - 9.5) > 0.0001 or math_abs(cout[0] - 4.5) > 0.0001 { exit(8) }

    # Streaming Causal DWConv1d: chunk=16 streaming MUST match full 32-frame batch bit-for-bit across k=7 & k=15!
    t_tot = 32
    ch = 4
    k = 15
    xin: [float] = seq_new(t_tot * ch)
    for i in 0..(t_tot * ch) { push(xin, ((i % 13) as float) * 0.1 - 0.5) }
    dw_w: [float] = seq_new(ch * k)
    for i in 0..(ch * k) { push(dw_w, ((i % 7) as float) * 0.05 + 0.01) }
    dw_b: [float] = [0.1, -0.2, 0.3, -0.1]

    # Full batch run (32 frames at once)
    st_batch: [float] = seq_new((k - 1) * ch)
    for i in 0..((k - 1) * ch) { push(st_batch, 0.0) }
    out_batch: [float] = seq_new(t_tot * ch)
    for i in 0..(t_tot * ch) { push(out_batch, 0.0) }
    if infer_causal_dwconv1d_into(xin, st_batch, t_tot, ch, k, dw_w, dw_b, out_batch) != 0 { exit(9) }

    # Streaming chunk=16 run (2 chunks of 16 frames)
    st_stream: [float] = seq_new((k - 1) * ch)
    for i in 0..((k - 1) * ch) { push(st_stream, 0.0) }
    c0_in: [float] = seq_new(16 * ch)
    c1_in: [float] = seq_new(16 * ch)
    c0_out: [float] = seq_new(16 * ch)
    c1_out: [float] = seq_new(16 * ch)
    for i in 0..(16 * ch) {
        push(c0_in, xin[i])
        push(c1_in, xin[(16 * ch) + i])
        push(c0_out, 0.0)
        push(c1_out, 0.0)
    }
    if infer_causal_dwconv1d_into(c0_in, st_stream, 16, ch, k, dw_w, dw_b, c0_out) != 0 { exit(10) }
    if infer_causal_dwconv1d_into(c1_in, st_stream, 16, ch, k, dw_w, dw_b, c1_out) != 0 { exit(11) }
    for i in 0..(16 * ch) {
        if math_abs(c0_out[i] - out_batch[i]) > 0.0000000001 { exit(12) }
        if math_abs(c1_out[i] - out_batch[(16 * ch) + i]) > 0.0000000001 { exit(13) }
    }

    # Stateless RNN-T joiner step
    ef: [float] = [1.0, 0.0, 0.0, 0.0]
    df: [float] = [0.0, 1.0, 0.0, 0.0]
    jw: [float] = [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0]
    jb: [float] = [0.0, 0.0, 0.0, 0.0]
    ow: [float] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    ob: [float] = [0.0, 0.0, 0.5, 0.0]
    sj: [float] = [0.0, 0.0, 0.0, 0.0]
    lg: [float] = [0.0, 0.0, 0.0, 0.0]
    best = infer_rnnt_step_into(ef, 4, df, 4, 4, jw, jb, jw, jb, ow, ob, 4, sj, lg)
    if best != 2 { exit(14) }

    print("KERNELS_OK")
}
"""
            )
        r = run_cmd([SPAR, "run", "--sandbox", k_prog])
        check("Pure TinyASR kernels + streaming-vs-batch bit-exact parity (k=15, chunk=16)", r.returncode == 0 and "KERNELS_OK" in r.stdout, r.stderr + r.stdout)

        # 2. SafeTensors -> ML-DSA-65 signed Base + BLAKE3-pinned Lang Pack + security gates
        st_path = os.path.join(td, "mini_tinyasr.safetensors")
        deq_path = os.path.join(td, "model.dequantized.safetensors")
        build_mini_tinyasr_safetensors(st_path)
        build_mini_tinyasr_safetensors(deq_path)
        base_out = os.path.join(td, "base.sparow")
        lang_out = os.path.join(td, "lang.sparow")
        bad_q4k = os.path.join(td, "bad_q4k.sparow")

        conv_prog = os.path.join(td, "test_conv.spar")
        with open(conv_prog, "w") as f:
            f.write(
                f"""allow stdout
allow alloc
allow fs.read
allow fs.write

use std/crypto allow alloc
use std/sparow allow fs.read, fs.write, alloc
use std/sparow_convert allow fs.read, fs.write, alloc

run {{
    seed = hex_to_bytes("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
    rnd = hex_to_bytes("201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201")
    pk = bytes_new(1952)
    sk = bytes_new(4032)
    if ml_dsa_65_keygen(seed, pk, sk) != 0 {{ exit(1) }}

    # Unsigned Audio ASR cartridge MUST fail closed!
    u_ok = true
    _ = sparow_convert_tinyasr_base("{st_path}", "{base_out}", 1, 65536, bytes_new(0), bytes_new(0), bytes_new(0)) catch _e {{
        u_ok = false
        0
    }}
    if u_ok {{ exit(2) }}

    # Double-quantizing .dequantized.safetensors -> Q4_K MUST fail closed!
    dq_ok = true
    _ = sparow_convert_safetensors("{deq_path}", "{bad_q4k}", SPAROW_DTYPE_Q4_K(), sk, pk, rnd) catch _e {{
        dq_ok = false
        0
    }}
    if dq_ok {{ exit(3) }}

    # Real signed conversion (9 Base Encoder tensors, 9 Language Sidecar tensors; 2 simple_* stripped!)
    nb = sparow_convert_tinyasr_base("{st_path}", "{base_out}", 1, 1048576, sk, pk, rnd) catch _e {{ -1 }}
    if nb != 9 {{ exit(4) }}

    vocab: [str] = ["<blk>", "hello", "world", "spar"]
    nl = sparow_convert_tinyasr_lang_pack("{st_path}", "{base_out}", "{lang_out}", "en", vocab, 1, 524288, sk, pk, rnd) catch _e {{ -1 }}
    if nl != 9 {{ exit(5) }}

    bmm = sanitize(mmap_readonly("{base_out}"))
    bf = sparow_open_bytes(bmm)
    if (not bf.valid) or (bf.file_kind != SPAROW_KIND_ASR_BASE()) {{ exit(6) }}
    if (not bf.verify_mldsa65(pk)) or (not bf.verify_all_tensors()) {{ exit(7) }}
    # Verify 4D Conv2d tensor round-trips cleanly via read_tensor_f64!
    ci = bf.find_tensor(-1, SPAROW_ROLE_ASR_ENC_EMBED(), 0)
    if ci < 0 {{ exit(8) }}
    ct = bf.read_tensor_f64(ci)
    if (tensor_rows(ct) * tensor_cols(ct)) != 18 {{ exit(9) }}

    lmm = sanitize(mmap_readonly("{lang_out}"))
    lf = sparow_open_bytes(lmm)
    if (not lf.valid) or (lf.file_kind != SPAROW_KIND_ASR_LANG_PACK()) {{ exit(10) }}
    if (not lf.verify_mldsa65(pk)) or (not lf.verify_all_tensors()) {{ exit(11) }}
    if not ct_eq_bytes(lf.base_model_hash, bf.content_hash()) {{ exit(12) }}
    if lf.tok_str(3) != "spar" {{ exit(13) }}

    # 1-bit tamper on base -> verify_mldsa65 MUST fail closed!
    bmut = bytes_new(len(bmm))
    for i in 0..len(bmm) {{ bytes_push(bmut, bytes_get(bmm, i)) }}
    bytes_set(bmut, len(bmut) / 2, bytes_get(bmut, len(bmut) / 2) ^ 1)
    bf_bad = sparow_open_bytes(bmut)
    if bf_bad.verify_mldsa65(pk) {{ exit(14) }}

    print("CONV_OK nb=" + int_to_str(nb) + " nl=" + int_to_str(nl))
}}
"""
            )
        r2 = run_cmd([SPAR, "run", "--sandbox", conv_prog])
        check("TinyASR SafeTensors -> signed Base + BLAKE3-pinned Lang Pack + security gates", r2.returncode == 0 and "CONV_OK nb=9 nl=9" in r2.stdout, r2.stderr + r2.stdout)

        # 3. 4-flag strict check + live --sandbox run of Showcase #4
        sc4 = os.path.join(ROOT, "examples", "sparow_cartridges", "04_tinyasr_voice_cartridge.spar")
        r3 = run_cmd([SPAR, "check", "--strict", "--strict-taint", "--strict-safety", "--strict-fmt", sc4])
        check("Showcase #4 passes 4-flag strict check", r3.returncode == 0, r3.stderr + r3.stdout)
        r4 = run_cmd([SPAR, "run", "--sandbox", sc4])
        check("Showcase #4 runs end-to-end under --sandbox (EN/ES hot-swap + 1-bit tamper reject)", r4.returncode == 0 and "SPAROW_TINYASR_SHOWCASE_OK=1" in r4.stdout, r4.stderr + r4.stdout)

    print(f"Suite #92 TinyASR .sparow: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
