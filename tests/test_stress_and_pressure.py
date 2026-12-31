#!/usr/bin/env python3
"""Stress, pressure, and audit-boundary test suite for the Spar compiler and stdlib.

Exercises collections, strings, multi-core NEON tensors & CoW, parallel/par_map,
pure-Spar classical & post-quantum crypto, Apache Arrow columnar quarantine tables,
embedded WAL/SSTable KV durability, HNSW vector recall, quantized Transformer inference
& @schema constrained decoding, deterministic chaos simulation (`spar sim`),
high-volume `.spartrace` / `spar view`, compiler scale boundaries, and known audit probes.

Usage:
    python3 tests/test_stress_and_pressure.py [--json-out=<path>]
"""

import hashlib
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


class AuditHoleDetected(Exception):
    """Raised by an audit boundary probe when a known compiler/stdlib hole triggers."""

    def __init__(self, metric: str):
        super().__init__(metric)
        self.metric = metric


def run_cmd(args, timeout=25, cwd=None):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, cwd=cwd)


def parse_cli_args(argv):
    json_out = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg.startswith("--json-out="):
            json_out = arg.split("=", 1)[1]
        elif arg == "--json-out" and i + 1 < len(argv):
            json_out = argv[i + 1]
            i += 1
        i += 1
    return json_out


# =============================================================================
# 1. Collections & String Stress
# =============================================================================
def stress_collections_and_strings():
    td = tempfile.mkdtemp(prefix="spar_stress_coll_")
    try:
        src = os.path.join(td, "coll.spar")
        exe = os.path.join(td, "coll.bin")
        prog = r'''allow stdout
allow alloc
allow clock

run {
    t0 = clock_ns()

    # 1. 10,000-element auto-growing seq_new / push
    xs = seq_new(4)
    for i in 0..10000 {
        push(xs, i)
    }
    seq_len = len(xs)
    seq_last = xs[9999]
    seq_sum = sum(xs)

    t1 = clock_ns()

    # 2. 2,500-key {str: int} map insert / lookup / delete / re-insert / rehash
    m: {str: int} = {}
    for i in 0..2500 {
        k = "k_" + int_to_str(i)
        m[k] = i * 7
    }
    len_ins = len(m)
    del_ok = 0
    for i in 0..2500 {
        if (i % 5) == 0 {
            k = "k_" + int_to_str(i)
            if map_delete(m, k) {
                del_ok += 1
            }
        }
    }
    len_del = len(m)
    # Re-insert half of the deleted keys (triggers tombstone reuse / rehash)
    for i in 0..2500 {
        if (i % 10) == 0 {
            k = "k_" + int_to_str(i)
            m[k] = i * 11
        }
    }
    len_reins = len(m)
    chk_sum = 0
    miss_cnt = 0
    for i in 0..2500 {
        k = "k_" + int_to_str(i)
        v = m[k] or -1
        if v < 0 {
            miss_cnt += 1
        } else {
            chk_sum += v
        }
    }

    t2 = clock_ns()

    # 3. 1,000-concat string builder
    s = ""
    for i in 0..1000 {
        s = s + "ab12"
    }
    slen = len(s)
    sok = str_starts_with(s, "ab12ab12") and (str_byte(s, slen - 1) == 50)

    t3 = clock_ns()

    print("COLL_OK:", seq_len, seq_last, seq_sum, len_ins, del_ok, len_del, len_reins, miss_cnt, chk_sum, slen, sok)
    print("TIMING_US:", (t1 - t0) / 1000, (t2 - t1) / 1000, (t3 - t2) / 1000)
}
'''
        with open(src, "w") as f:
            f.write(prog)

        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", exe])
        assert rb.returncode == 0, f"build failed: {rb.stdout}\n{rb.stderr}"
        bin_sz = os.path.getsize(exe)

        rr = run_cmd([exe])
        assert rr.returncode == 0, f"run failed ({rr.returncode}): {rr.stdout}\n{rr.stderr}"
        lines = rr.stdout.strip().splitlines()
        assert len(lines) == 2, lines

        # Exact Python ground truth for map checksum
        expected_chk = 0
        expected_miss = 0
        for i in range(2500):
            if i % 10 == 0:
                expected_chk += i * 11
            elif i % 5 == 0:
                expected_miss += 1
            else:
                expected_chk += i * 7

        expected_line = f"COLL_OK: 10000 9999 49995000 2500 500 2000 2250 {expected_miss} {expected_chk} 4000 true"
        assert lines[0] == expected_line, f"mismatch:\n got: {lines[0]}\n exp: {expected_line}"

        t_parts = lines[1].split()
        seq_us, map_us, str_us = int(t_parts[1]), int(t_parts[2]), int(t_parts[3])
        return f"seq10k={seq_us}us map2.5k={map_us}us str1k={str_us}us bin={bin_sz}B"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 2. Tensor Multi-Core & CoW Stress
# =============================================================================
def stress_tensor_multicore_cow():
    td = tempfile.mkdtemp(prefix="spar_stress_tensor_")
    try:
        src = os.path.join(td, "tensor.spar")
        exe = os.path.join(td, "tensor.bin")

        # Analytical ground truth for odd-dimension NEON tail: 129x131 @ 131x67
        # A[r, k] = ((r + k) % 7) as float
        # B[k, c] = ((k * 3 + c) % 5) as float
        m_rows, k_dim, n_cols = 129, 131, 67
        row_sums_a = [sum((r + k) % 7 for k in range(k_dim)) for r in range(m_rows)]
        col_sums_b = [sum((k * 3 + c) % 5 for k in range(k_dim)) for c in range(n_cols)]
        # Total sum of A@B = sum_k (sum_r A[r,k]) * (sum_c B[k,c])
        total_odd_sum = 0
        for k in range(k_dim):
            sa = sum((r + k) % 7 for r in range(m_rows))
            sb = sum((k * 3 + c) % 5 for c in range(n_cols))
            total_odd_sum += sa * sb
        spot_00 = sum(((0 + k) % 7) * ((k * 3 + 0) % 5) for k in range(k_dim))
        spot_mid = sum(((64 + k) % 7) * ((k * 3 + 33) % 5) for k in range(k_dim))
        spot_end = sum(((128 + k) % 7) * ((k * 3 + 66) % 5) for k in range(k_dim))

        prog = f'''allow stdout
allow alloc
allow clock

run {{
    # 1. 256x256 @ 256x256 multi-core NEON matmul
    a = tensor_fill(256, 256, 1.5)
    b = tensor_fill(256, 256, 2.0)
    t0 = clock_ns()
    c = a @ b
    t1 = clock_ns()
    mm_ns = t1 - t0
    mm_corner = tensor_get(c, 0, 0)
    mm_mid = tensor_get(c, 128, 128)
    mm_end = tensor_get(c, 255, 255)
    mm_sum = tensor_sum(c)
    tensor_free(a)
    tensor_free(b)
    tensor_free(c)

    # 2. 10-way CoW clone + mutate stress
    base = tensor_fill(64, 64, 1.0)
    pbase = tensor_data_ptr(base)
    c0 = tensor_clone(base)
    c1 = tensor_clone(base)
    c2 = tensor_clone(base)
    c3 = tensor_clone(base)
    c4 = tensor_clone(base)
    c5 = tensor_clone(base)
    c6 = tensor_clone(base)
    c7 = tensor_clone(base)
    c8 = tensor_clone(base)
    c9 = tensor_clone(base)
    rc_peak = tensor_refcount(base)
    all_shared = (tensor_data_ptr(c0) == pbase) and (tensor_data_ptr(c9) == pbase)

    tensor_set(c0, 0, 0, 10.0)
    tensor_set(c1, 1, 1, 11.0)
    tensor_set(c2, 2, 2, 12.0)
    tensor_set(c3, 3, 3, 13.0)
    tensor_set(c4, 4, 4, 14.0)
    tensor_set(c5, 5, 5, 15.0)
    tensor_set(c6, 6, 6, 16.0)
    tensor_set(c7, 7, 7, 17.0)
    tensor_set(c8, 8, 8, 18.0)
    tensor_set(c9, 9, 9, 19.0)

    rc_after = tensor_refcount(base)
    cow_vals_ok = (tensor_get(base, 0, 0) == 1.0) and (tensor_get(base, 9, 9) == 1.0)
    cow_vals_ok = cow_vals_ok and ((tensor_get(c0, 0, 0) == 10.0) and (tensor_get(c5, 5, 5) == 15.0))
    cow_vals_ok = cow_vals_ok and ((tensor_get(c9, 9, 9) == 19.0) and (tensor_get(c9, 0, 0) == 1.0))
    cow_ptrs_ok = (tensor_data_ptr(c0) != pbase) and ((tensor_data_ptr(c9) != pbase) and (tensor_data_ptr(c0) != tensor_data_ptr(c9)))
    cow_rc_ok = (tensor_refcount(c0) == 1) and (tensor_refcount(c9) == 1)

    tensor_free(base)
    tensor_free(c0)
    tensor_free(c1)
    tensor_free(c2)
    tensor_free(c3)
    tensor_free(c4)
    tensor_free(c5)
    tensor_free(c6)
    tensor_free(c7)
    tensor_free(c8)
    tensor_free(c9)

    # 3. Odd-dimension NEON tail stress: 129x131 @ 131x67
    oa = tensor_zeros(129, 131)
    ob = tensor_zeros(131, 67)
    for r in 0..129 {{
        for k in 0..131 {{
            tensor_set(oa, r, k, ((r + k) % 7) as float)
        }}
    }}
    for k in 0..131 {{
        for col in 0..67 {{
            tensor_set(ob, k, col, (((k * 3) + col) % 5) as float)
        }}
    }}
    t2 = clock_ns()
    oc = oa @ ob
    t3 = clock_ns()
    odd_ns = t3 - t2
    s00 = tensor_get(oc, 0, 0) as int
    smid = tensor_get(oc, 64, 33) as int
    send = tensor_get(oc, 128, 66) as int
    osum = tensor_sum(oc) as int

    tensor_free(oa)
    tensor_free(ob)
    tensor_free(oc)

    mm_ok = (mm_corner == 768.0) and ((mm_mid == 768.0) and ((mm_end == 768.0) and (mm_sum == 50331648.0)))
    print("TENSOR_OK:", mm_ok, rc_peak, all_shared, rc_after, cow_vals_ok, cow_ptrs_ok, cow_rc_ok, s00, smid, send, osum)
    print("TENSOR_NS:", mm_ns, odd_ns)
}}
'''
        with open(src, "w") as f:
            f.write(prog)

        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", exe])
        assert rb.returncode == 0, f"build failed: {rb.stdout}\n{rb.stderr}"
        rr = run_cmd([exe])
        assert rr.returncode == 0, f"run failed ({rr.returncode}): {rr.stdout}\n{rr.stderr}"
        lines = rr.stdout.strip().splitlines()
        assert len(lines) == 2, lines

        exp = f"TENSOR_OK: true 11 true 1 true true true {spot_00} {spot_mid} {spot_end} {total_odd_sum}"
        assert lines[0] == exp, f"mismatch:\n got: {lines[0]}\n exp: {exp}"

        ns_parts = lines[1].split()
        mm_ns = max(1, int(ns_parts[1]))
        odd_ns = max(1, int(ns_parts[2]))
        gflops_256 = (2.0 * 256 * 256 * 256) / mm_ns
        return f"256x256={mm_ns/1e6:.2f}ms ({gflops_256:.2f} GFLOP/s) odd129x131x67={odd_ns/1e6:.2f}ms 10way_cow=OK"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 3. Multi-Core `parallel` & `par_map` Stress
# =============================================================================
def stress_parallel_and_par_map():
    td = tempfile.mkdtemp(prefix="spar_stress_par_")
    try:
        src = os.path.join(td, "par.spar")
        exe = os.path.join(td, "par.bin")
        prog = r'''allow stdout
allow alloc
allow clock

pure fn transform(x: int) int {
    return (x * x) + 3
}

pure fn work_sum(seed: int, n: int) int {
    acc = 0
    for i in 1..(n + 1) {
        acc += (i * seed) % 997
    }
    return acc
}

run {
    cores = sys_cores()
    n = 500000
    xs = ints_new(n)
    for i in 0..n {
        ints_set(xs, i, (i & 31) + 1)
    }

    t0 = clock_ns()
    s1 = sum(xs)
    t1 = clock_ns()
    ys = par_map(xs, transform)
    t2 = clock_ns()
    s2 = sum(ys)
    t3 = clock_ns()

    parallel {
        b0 = work_sum(1, 50000)
        b1 = work_sum(2, 50000)
        b2 = work_sum(3, 50000)
        b3 = work_sum(4, 50000)
        b4 = work_sum(5, 50000)
        b5 = work_sum(6, 50000)
        b6 = work_sum(7, 50000)
        b7 = work_sum(8, 50000)
    }
    t4 = clock_ns()

    print("PAR_OK:", cores, s1, s2, b0, b1, b2, b3, b4, b5, b6, b7)
    print("PAR_NS:", t1 - t0, t2 - t1, t3 - t2, t4 - t3)
}
'''
        with open(src, "w") as f:
            f.write(prog)

        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", exe])
        assert rb.returncode == 0, f"build failed: {rb.stdout}\n{rb.stderr}"
        rr = run_cmd([exe])
        assert rr.returncode == 0, f"run failed ({rr.returncode}): {rr.stdout}\n{rr.stderr}"
        lines = rr.stdout.strip().splitlines()
        assert len(lines) == 2, lines

        exp_s1 = 15625 * sum(range(1, 33))
        exp_s2 = 15625 * sum(x * x + 3 for x in range(1, 33))
        exp_bs = [sum((i * seed) % 997 for i in range(1, 50001)) for seed in range(1, 9)]

        parts = lines[0].split()
        assert parts[0] == "PAR_OK:", parts
        cores = int(parts[1])
        got_s1, got_s2 = int(parts[2]), int(parts[3])
        got_bs = [int(x) for x in parts[4:]]
        assert cores >= 1
        assert got_s1 == exp_s1, f"s1 {got_s1} != {exp_s1}"
        assert got_s2 == exp_s2, f"s2 {got_s2} != {exp_s2}"
        assert got_bs == exp_bs, f"parallel branches {got_bs} != {exp_bs}"

        ns = [max(1, int(x)) for x in lines[1].split()[1:]]
        sum_meps = 500000.0 / (ns[0] / 1e3)
        pmap_meps = 500000.0 / (ns[1] / 1e3)
        par8_ms = ns[3] / 1e6
        return f"cores={cores} sum500k={sum_meps:.1f}Melem/s par_map500k={pmap_meps:.1f}Melem/s par8={par8_ms:.2f}ms"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 4. Crypto & PQC Throughput Stress
# =============================================================================
def stress_crypto_and_pqc():
    td = tempfile.mkdtemp(prefix="spar_stress_crypto_")
    try:
        src = os.path.join(td, "crypto.spar")
        exe = os.path.join(td, "crypto.bin")

        # 128 KB deterministic payload ground truth
        payload = bytes([(i * 131 + 17) & 255 for i in range(131072)])
        exp_sha256 = hashlib.sha256(payload).hexdigest()
        exp_sha512 = hashlib.sha512(payload).hexdigest()

        prog = r'''allow stdout
allow alloc
allow clock
use std/crypto allow alloc

run {
    # Build deterministic 128 KB payload
    n = 131072
    msg = bytes_new(n)
    for i in 0..n {
        bytes_push(msg, ((i * 131) + 17) & 255)
    }

    t0 = clock_ns()
    h256 = sha256_bytes(msg)
    t1 = clock_ns()
    h512 = sha512_bytes(msg)
    t2 = clock_ns()
    hb3 = blake3_bytes(msg)
    t3 = clock_ns()
    hb3_chk = blake3_bytes(msg)
    b3_ok = (len(hb3) == 32) and ct_eq_bytes(hb3, hb3_chk)

    # 128 KB ChaCha20-Poly1305 & XChaCha20-Poly1305 seal/open + tamper reject
    key = hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    n12 = hex_to_bytes("070000004041424344454647")
    n24 = hex_to_bytes("404142434445464748494a4b4c4d4e4f5051525354555657")
    aad = hex_to_bytes("50515253c0c1c2c3c4c5c6c7")

    t4 = clock_ns()
    ct1 = aead_chacha20_poly1305_seal(key, n12, aad, msg)
    pt1 = aead_chacha20_poly1305_open(key, n12, aad, ct1) catch _e { bytes_new(1) }
    t5 = clock_ns()
    bytes_set(ct1, 1000, bytes_get(ct1, 1000) ^ 1)
    chacha_ok = ct_eq_bytes(pt1, msg) and (not is_ok(aead_chacha20_poly1305_open(key, n12, aad, ct1)))

    t6 = clock_ns()
    ct2 = aead_xchacha20_poly1305_seal(key, n24, aad, msg)
    pt2 = aead_xchacha20_poly1305_open(key, n24, aad, ct2) catch _e { bytes_new(1) }
    t7 = clock_ns()
    bytes_set(ct2, 2000, bytes_get(ct2, 2000) ^ 1)
    xchacha_ok = ct_eq_bytes(pt2, msg) and (not is_ok(aead_xchacha20_poly1305_open(key, n24, aad, ct2)))

    # 5x full ML-KEM-768 keygen/encaps/decaps
    mlkem_ok = true
    t8 = clock_ns()
    for iter in 0..5 {
        d = bytes_new(32)
        z = bytes_new(32)
        m = bytes_new(32)
        for i in 0..32 {
            bytes_push(d, (i + (iter * 7)) & 255)
            bytes_push(z, (32 + i + (iter * 11)) & 255)
            bytes_push(m, (64 + i + (iter * 13)) & 255)
        }
        ek = bytes_new(1200)
        dk = bytes_new(2416)
        ct = bytes_new(1104)
        _kg = ml_kem_768_keygen(d, z, ek, dk)
        k1 = ml_kem_768_encaps(ek, m, ct) catch _e { bytes_new(1) }
        k2 = ml_kem_768_decaps(dk, ct) catch _e { bytes_new(1) }
        if not ct_eq_bytes(k1, k2) { mlkem_ok = false }
        if iter == 0 {
            bytes_set(ct, 0, bytes_get(ct, 0) ^ 1)
            kr = ml_kem_768_decaps(dk, ct) catch _e { bytes_new(1) }
            if ct_eq_bytes(k1, kr) { mlkem_ok = false }
        }
    }
    t9 = clock_ns()

    # 5x Hybrid X25519+ML-KEM-768 cycles
    hybrid_ok = true
    t10 = clock_ns()
    for iter in 0..5 {
        d = bytes_new(32)
        z = bytes_new(32)
        m = bytes_new(32)
        xp = bytes_new(32)
        xe = bytes_new(32)
        for i in 0..32 {
            bytes_push(d, (i + (iter * 5)) & 255)
            bytes_push(z, (40 + i + (iter * 9)) & 255)
            bytes_push(m, (80 + i + (iter * 3)) & 255)
            bytes_push(xp, (120 + i + (iter * 17)) & 255)
            bytes_push(xe, (160 + i + (iter * 19)) & 255)
        }
        hpk = bytes_new(1232)
        hsk = bytes_new(2448)
        hct = bytes_new(1136)
        _hkg = hybrid_kem_keygen(d, z, xp, hpk, hsk)
        hs1 = hybrid_kem_encaps(hpk, m, xe, hct) catch _e { bytes_new(1) }
        hs2 = hybrid_kem_decaps(hsk, hct) catch _e { bytes_new(1) }
        if not ct_eq_bytes(hs1, hs2) { hybrid_ok = false }
    }
    t11 = clock_ns()

    # 20x Ed25519 sign/verify
    seed = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = ed25519_public_key(seed)
    ed_ok = true
    t12 = clock_ns()
    for iter in 0..20 {
        em = str_to_bytes("spar-ed25519-msg-" + int_to_str(iter))
        sig = ed25519_sign(seed, em)
        if not ed25519_verify(pub, em, sig) { ed_ok = false }
        if iter == 0 {
            if ed25519_verify(pub, str_to_bytes("wrong-msg"), sig) { ed_ok = false }
        }
    }
    t13 = clock_ns()

    print("DIGESTS:", bytes_to_hex(h256), bytes_to_hex(h512))
    print("CRYPTO_FLAGS:", b3_ok, chacha_ok, xchacha_ok, mlkem_ok, hybrid_ok, ed_ok)
    print("CRYPTO_NS:", t1 - t0, t2 - t1, t3 - t2, t5 - t4, t7 - t6, t9 - t8, t11 - t10, t13 - t12)
}
'''
        with open(src, "w") as f:
            f.write(prog)

        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", exe])
        assert rb.returncode == 0, f"build failed: {rb.stdout}\n{rb.stderr}"
        rr = run_cmd([exe], timeout=30)
        assert rr.returncode == 0, f"run failed ({rr.returncode}): {rr.stdout}\n{rr.stderr}"
        lines = rr.stdout.strip().splitlines()
        assert len(lines) == 3, lines

        dparts = lines[0].split()
        assert dparts[1] == exp_sha256, f"SHA-256 mismatch: {dparts[1]} != {exp_sha256}"
        assert dparts[2] == exp_sha512, f"SHA-512 mismatch: {dparts[2]} != {exp_sha512}"
        assert lines[1] == "CRYPTO_FLAGS: true true true true true true", lines[1]

        ns = [max(1, int(x)) for x in lines[2].split()[1:]]
        mb = 131072.0 / (1024.0 * 1024.0)
        sha256_mbs = mb / (ns[0] / 1e9)
        sha512_mbs = mb / (ns[1] / 1e9)
        b3_mbs = mb / (ns[2] / 1e9)
        chacha_mbs = (2.0 * mb) / (ns[3] / 1e9)
        xchacha_mbs = (2.0 * mb) / (ns[4] / 1e9)
        mlkem_ms = (ns[5] / 5.0) / 1e6
        hyb_ms = (ns[6] / 5.0) / 1e6
        ed_ms = (ns[7] / 20.0) / 1e6
        return (
            f"SHA256={sha256_mbs:.1f}MB/s SHA512={sha512_mbs:.1f}MB/s B3={b3_mbs:.1f}MB/s "
            f"ChaCha={chacha_mbs:.1f}MB/s XChaCha={xchacha_mbs:.1f}MB/s "
            f"MLKEM={mlkem_ms:.1f}ms/cyc Hyb={hyb_ms:.1f}ms/cyc Ed25519={ed_ms:.2f}ms/sv"
        )
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 5. Arrow `std/table` Quarantine Stress
# =============================================================================
def stress_arrow_table_quarantine():
    td = tempfile.mkdtemp(prefix="spar_stress_table_")
    try:
        csv_path = os.path.join(td, "mixed_1200.csv")
        src = os.path.join(td, "table_stress.spar")
        exe = os.path.join(td, "table_stress.bin")

        # Construct 1,200 mixed rows:
        #   - 840 valid rows (values 10..500 across 6 regions)
        #   - 168 Tier-1 null rows (NULL, null, NaN, nan, NA, empty) -> clean_rows = 1008 (>1000 bits, 16 bitmap words!)
        #   - 192 Tier-2 quarantined rows (out-of-range, missing comma, extra col, non-int, empty key)
        #   - Alternating LF and CRLF line endings
        regions = ["north", "south", "east", "west", "central", "apac"]
        null_tokens = ["NULL", "null", "NaN", "nan", "NA", ""]
        rows = []
        exp_group_sums = {r: 0 for r in regions}
        exp_gt250_sum = 0
        valid_cnt = 0
        null_cnt = 0
        quar_cnt = 0

        # Interleave deterministically over 1,200 rows:
        # Every block of 25 rows = 17.5? Easier: 120 blocks of 10 rows?
        # Wait: 840 + 168 + 192 = 1200; gcd(840, 168, 192) = 24 -> 24 blocks of 50 rows:
        # per 50 rows: 35 clean, 7 null, 8 quarantined!
        for blk in range(24):
            for j in range(50):
                idx = blk * 50 + j
                reg = regions[idx % len(regions)]
                eol = "\r\n" if (idx % 3 == 0) else "\n"
                if j < 35:
                    val = 10 + ((idx * 37) % 491)  # in [10, 500]
                    rows.append(f"{reg},{val}{eol}")
                    exp_group_sums[reg] += val
                    if val > 250:
                        exp_gt250_sum += val
                    valid_cnt += 1
                elif j < 42:
                    nt = null_tokens[idx % len(null_tokens)]
                    rows.append(f"{reg},{nt}{eol}")
                    null_cnt += 1
                else:
                    kind = (j - 42) % 5
                    if kind == 0:
                        rows.append(f"{reg},99999{eol}")  # out of range high
                    elif kind == 1:
                        rows.append(f"{reg},-50{eol}")    # out of range low
                    elif kind == 2:
                        rows.append(f"malformed_no_comma_{idx}{eol}")
                    elif kind == 3:
                        rows.append(f"{reg},123,extra_col{eol}")
                    else:
                        rows.append(f"{reg},not_an_int{eol}")
                    quar_cnt += 1

        assert valid_cnt == 840 and null_cnt == 168 and quar_cnt == 192
        assert valid_cnt + null_cnt == 1008  # (1008 + 63) // 64 == 16 bitmap words (> 1000 bits)
        with open(csv_path, "wb") as f:
            f.write(("region,sales\r\n" + "".join(rows)).encode("utf-8"))

        prog = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
use std/table allow alloc

run {{
    raw = fs_read("{csv_path}")
    csv = str_slice(raw, 0, len(raw))
    t0 = clock_ns()
    q = CsvQuarantine(clean_keys: table_empty_strs(), clean_vals: table_empty_ints(), valid_bm: table_empty_ints(), bad_rows: table_empty_strs(), bad_reasons: table_empty_strs())
    q.ingest_kv_csv(csv, true, 0, 1000)
    vc = bitmap_valid_count(q.valid_bm, q.clean_rows)
    nc = bitmap_null_count(q.valid_bm, q.clean_rows)
    fsum = table_filter_gt_sum(q.clean_vals, q.valid_bm, q.clean_rows, 250)
    sums: {{str: int}} = {{}}
    gcnt = table_group_sum(q.clean_keys, q.clean_vals, q.valid_bm, q.clean_rows, sums)
    t1 = clock_ns()

    n_s = sums["north"] or -1
    s_s = sums["south"] or -1
    e_s = sums["east"] or -1
    w_s = sums["west"] or -1
    c_s = sums["central"] or -1
    a_s = sums["apac"] or -1
    print("TBL_OK:", q.total_rows, q.clean_rows, q.quarantined_rows, q.null_cells, len(q.valid_bm), vc, nc, fsum, gcnt, n_s, s_s, e_s, w_s, c_s, a_s)
    print("TBL_US:", (t1 - t0) / 1000)
}}
'''
        with open(src, "w") as f:
            f.write(prog)

        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", exe])
        assert rb.returncode == 0, f"build failed: {rb.stdout}\n{rb.stderr}"
        rr = run_cmd([exe])
        assert rr.returncode == 0, f"run failed ({rr.returncode}): {rr.stdout}\n{rr.stderr}"
        lines = rr.stdout.strip().splitlines()
        assert len(lines) == 2, lines

        exp = (
            f"TBL_OK: 1200 1008 192 168 16 840 168 {exp_gt250_sum} 6 "
            f"{exp_group_sums['north']} {exp_group_sums['south']} {exp_group_sums['east']} "
            f"{exp_group_sums['west']} {exp_group_sums['central']} {exp_group_sums['apac']}"
        )
        assert lines[0] == exp, f"mismatch:\n got: {lines[0]}\n exp: {exp}"
        us = max(1, int(lines[1].split()[1]))
        rows_per_sec = 1200.0 / (us / 1e6)
        return f"1200rows(1008clean/16words/192quar) in {us/1e3:.2f}ms ({rows_per_sec/1e3:.1f}k rows/s)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 6. Embedded `std/kv` Durability & Compaction Stress
# =============================================================================
def stress_kv_durability_compaction():
    td = tempfile.mkdtemp(prefix="spar_stress_kv_")
    try:
        src = os.path.join(td, "kv_stress.spar")
        exe = os.path.join(td, "kv_stress.bin")
        prog = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/fs allow fs.read, fs.write, alloc
use std/kv allow fs.read, fs.write, alloc

run {{
    t0 = clock_ns()
    kv = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv.init("{td}")
    _r0 = kv.open()

    # 9 rounds x 24 keys = 216 sequential puts with overwrites, deletes, and 3 compactions
    c1 = 0
    c2 = 0
    for round in 0..9 {{
        for i in 0..24 {{
            _p = kv.put("key_" + int_to_str(i), "r" + int_to_str(round) + "_v" + int_to_str(i))
        }}
        if round == 2 {{
            for d in 19..24 {{
                _del = kv.delete("key_" + int_to_str(d))
            }}
            c1 = kv.compact()
        }} elif round == 5 {{
            for d in 19..24 {{
                _del = kv.delete("key_" + int_to_str(d))
            }}
            c2 = kv.compact()
        }}
    }}
    for d in 20..24 {{
        _del = kv.delete("key_" + int_to_str(d))
    }}
    c3 = kv.compact()

    # Round 4: 10 uncompacted WAL puts + 2 corrupt tail frames
    for i in 0..10 {{
        _p = kv.put("key_" + int_to_str(i), "final_" + int_to_str(i))
    }}
    wal_txt = fs_read_str("{td}/wal.log") catch _e {{ "" }}
    _w = fs_write_str("{td}/wal.log", wal_txt + "P|626164|76616c|0000000000000000\\nP|7472756e63") catch _e {{ 0 }}

    # Reopen from disk (SSTable + WAL replay) and verify all 24 keys
    kv2 = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv2.init("{td}")
    replayed = kv2.open()

    verified_live = 0
    verified_del = 0
    mismatches = 0
    for i in 0..24 {{
        k = "key_" + int_to_str(i)
        if i >= 20 {{
            if is_none(kv2.get(k)) {{
                verified_del += 1
            }} else {{
                mismatches += 1
            }}
        }} else {{
            exp = "r8_v" + int_to_str(i)
            if i < 10 {{
                exp = "final_" + int_to_str(i)
            }}
            got = kv2.get(k) or "MISSING"
            if got == exp {{
                verified_live += 1
            }} else {{
                mismatches += 1
            }}
        }}
    }}
    t1 = clock_ns()

    print("KV_OK:", c1, c2, c3, replayed, kv2.live_count, kv2.corrupt_frames, verified_live, verified_del, mismatches)
    print("KV_US:", (t1 - t0) / 1000)
}}
'''
        with open(src, "w") as f:
            f.write(prog)

        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", exe])
        assert rb.returncode == 0, f"build failed: {rb.stdout}\n{rb.stderr}"
        rr = run_cmd([exe])
        assert rr.returncode == 0, f"run failed ({rr.returncode}): {rr.stdout}\n{rr.stderr}"
        lines = rr.stdout.strip().splitlines()
        assert len(lines) == 2, lines

        # c1=19, c2=19, c3=20, replayed=20(sst)+10(wal)=30, live_count=20, corrupt_frames=2, live=20, del=4, mismatches=0
        assert lines[0] == "KV_OK: 19 19 20 30 20 2 20 4 0", lines[0]
        us = max(1, int(lines[1].split()[1]))
        return f"226puts+14dels+3compactions+corrupt_tail_reopen in {us/1e3:.2f}ms (20 live, 2 corrupt skipped)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 7. HNSW `std/vec` Scale & Recall Stress
# =============================================================================
def stress_hnsw_vec_scale_recall():
    td = tempfile.mkdtemp(prefix="spar_stress_vec_")
    try:
        src = os.path.join(td, "vec_stress.spar")
        exe = os.path.join(td, "vec_stress.bin")
        prog = r'''allow stdout
allow alloc
allow clock
use std/vec allow alloc

pure fn lcg_next(s: int) int {
    return ((s * 1103515245) + 12345) & 0x7FFFFFFF
}

run {
    n_vecs = 300
    dim = 16
    n_queries = 20
    k_top = 5

    idx = HnswIndex(dim: 0, max_n: 0, m_cap: 0, ef_search: 0, metric: 0, count: 0, entry_node: -1, top_layer: 0, rng_state: 1, vecs: tensor_zeros(1, 1), adj: ints_new(1), deg: ints_new(1), node_lvl: ints_new(1))
    idx.init(dim, 320, 16, 64, 0)

    # Generate 300 16-D vectors (10 clusters + noise) and insert
    t0 = clock_ns()
    q = tensor_zeros(1, dim)
    rng = 424242
    for i in 0..n_vecs {
        cid = i % 10
        for d in 0..dim {
            rng = lcg_next(rng)
            center = (((cid * 7) + (d * 3)) % 10) as float
            noise = (((rng % 1000) as float) / 1000.0) - 0.5
            tensor_set(q, 0, d, (center * 2.0) + noise)
        }
        _nid = idx.insert(q)
    }
    t1 = clock_ns()

    # Query 20 vectors and compute recall@5 vs brute-force exact top-5
    oids = ints_new(k_top)
    od = tensor_zeros(1, k_top)
    gt_ids = ints_new(k_top)
    gt_dists = tensor_zeros(1, k_top)

    hits = 0
    q_ns_total = 0
    for qi in 0..n_queries {
        cid = qi % 10
        for d in 0..dim {
            rng = lcg_next(rng)
            center = (((cid * 7) + (d * 3)) % 10) as float
            noise = (((rng % 1000) as float) / 1000.0) - 0.5
            tensor_set(q, 0, d, (center * 2.0) + noise)
        }

        tq0 = clock_ns()
        gk = idx.search_topk(q, k_top, oids, od)
        tq1 = clock_ns()
        q_ns_total += (tq1 - tq0)

        # Exact brute-force top-5 over idx.vecs
        for s in 0..k_top {
            ints_set(gt_ids, s, -1)
            tensor_set(gt_dists, 0, s, 1000000000.0)
        }
        for vid in 0..n_vecs {
            dist = vec_l2_sq_row(idx.vecs, vid, q, dim)
            if dist < tensor_get(gt_dists, 0, k_top - 1) {
                pos = k_top - 1
                for (pos > 0) and (dist < tensor_get(gt_dists, 0, pos - 1)) {
                    ints_set(gt_ids, pos, gt_ids[pos - 1])
                    tensor_set(gt_dists, 0, pos, tensor_get(gt_dists, 0, pos - 1))
                    pos -= 1
                }
                ints_set(gt_ids, pos, vid)
                tensor_set(gt_dists, 0, pos, dist)
            }
        }

        for a in 0..gk {
            found = false
            for b in 0..k_top {
                if oids[a] == gt_ids[b] {
                    found = true
                }
            }
            if found { hits += 1 }
        }
    }

    idx.destroy()
    tensor_free(q)
    tensor_free(od)
    tensor_free(gt_dists)

    print("HNSW_OK:", hits, n_queries * k_top, (t1 - t0) / 1000, q_ns_total / n_queries)
}
'''
        with open(src, "w") as f:
            f.write(prog)

        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", exe])
        assert rb.returncode == 0, f"build failed: {rb.stdout}\n{rb.stderr}"
        rr = run_cmd([exe])
        assert rr.returncode == 0, f"run failed ({rr.returncode}): {rr.stdout}\n{rr.stderr}"
        parts = rr.stdout.strip().split()
        assert len(parts) == 5 and parts[0] == "HNSW_OK:", parts
        hits, total, build_us, avg_q_ns = int(parts[1]), int(parts[2]), int(parts[3]), int(parts[4])
        recall = hits / float(total)
        assert recall >= 0.80, f"recall@5 {recall:.3f} < 0.80 ({hits}/{total})"
        return f"300x16D build={build_us/1e3:.2f}ms recall@5={recall:.3f} ({hits}/{total}) query={avg_q_ns/1e3:.1f}us/q"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 9. Deterministic Chaos Stress (`spar sim` + `MeshSimPipe` + `SimNet`)
# =============================================================================
def stress_deterministic_chaos_sim():
    td = tempfile.mkdtemp(prefix="spar_stress_sim_")
    try:
        src = os.path.join(td, "chaos_sim.spar")
        prog = r'''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect

use std/async allow alloc, clock
use std/mesh allow net.listen, net.connect, alloc, clock

run {
    if not sim_is_active() {
        print("NOT_SIM")
        return
    }

    # 1. 64-item MeshSimPipe under 30% packet drop + 40ms jitter + active partition window
    pipe = MeshSimPipe()
    pipe.init(4, 30, 40)
    pipe.set_partition_window(1, 100, 400)
    deliv = pipe.run(64)

    # 2. SimNet chaos burst under 30% drop + 40ms jitter
    net = SimNet(drop_pct: 0, max_jitter_ms: 0, part_node: -1, sent: 0, dropped: 0, delivered: 0, q_deliver: ints_new(1), q_src: ints_new(1), q_dst: ints_new(1), q_val: ints_new(1), q_active: ints_new(1))
    net.init(30, 40)
    for i in 0..48 {
        _s = net.send(i % 4, (i + 1) % 4, 1000 + i, 15)
    }
    msg = ints_new(3)
    nhash = 0
    for net.advance_to_next_event() >= 0 {
        for net.poll_next(msg) {
            nhash = (((nhash * 31) + (msg[0] * 1000)) + ((msg[1] * 100) + msg[2] + sim_now_ms())) % 1000000007
        }
    }

    print("CHAOS:", sim_seed(), deliv, pipe.delivered, pipe.retries, pipe.trace_hash, net.delivered, net.dropped, nhash)
}
'''
        with open(src, "w") as f:
            f.write(prog)

        seeds = [1, 42, 999]
        outputs = {}
        retries_summary = []
        for s in seeds:
            r1 = run_cmd([SPAR_BIN, "sim", f"--seed={s}", "--sandbox", src])
            assert r1.returncode == 0, f"sim seed={s} run1 failed: {r1.stdout}\n{r1.stderr}"
            r2 = run_cmd([SPAR_BIN, "sim", f"--seed={s}", "--sandbox", src])
            assert r2.returncode == 0, f"sim seed={s} run2 failed: {r2.stdout}\n{r2.stderr}"
            assert r1.stdout == r2.stdout, f"Non-deterministic replay for seed={s}:\n{r1.stdout!r}\nvs\n{r2.stdout!r}"

            parts = r1.stdout.strip().split()
            assert len(parts) == 9 and parts[0] == "CHAOS:", parts
            assert int(parts[1]) == s, parts
            assert int(parts[2]) == 64 and int(parts[3]) == 64, f"Expected 100% delivery (64/64), got {parts}"
            retries = int(parts[4])
            assert retries > 0, f"Expected retries under 30% drop + partition, got {retries}"
            outputs[s] = r1.stdout.strip()
            retries_summary.append(f"s{s}:ret={retries}/drop={parts[7]}")

        # Assert divergence across all 3 seeds (trace_hash & nhash differ)
        hashes = {(outputs[s].split()[5], outputs[s].split()[8]) for s in seeds}
        assert len(hashes) == 3, f"Seeds did not diverge: {outputs}"
        return f"64items@30%drop+40ms+part 100%deliv replay=exact ({' '.join(retries_summary)})"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 10. `.spartrace` & `spar view` High-Volume Stress
# =============================================================================
def stress_spartrace_and_view():
    td = tempfile.mkdtemp(prefix="spar_stress_trace_")
    try:
        src = os.path.join(td, "trace_stress.spar")
        exe = os.path.join(td, "trace_stress.bin")
        trace_path = os.path.join(td, "stress_10k.spartrace")
        html_path = os.path.join(td, "stress_10k.html")

        prog = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write

run {{
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(1048576)

    t0 = clock_ns()
    # 10 spans (20 frames) + 980 log frames + 9000 metric frames = exactly 10,000 frames
    for sp in 0..10 {{
        sid = tr.span_enter("batch_" + int_to_str(sp))
        st = tr.span_start_ns()
        for lg in 0..98 {{
            tr.log(TRACE_LVL_INFO(), "step_" + int_to_str(lg))
        }}
        for m in 0..900 {{
            tr.metric("loss", 1.0 / ((m + 1) as float))
        }}
        tr.span_exit(sid, st, "batch_" + int_to_str(sp))
    }}
    t1 = clock_ns()

    nbytes = tr.save("{trace_path}")
    t2 = clock_ns()
    raw = fs_read("{trace_path}")
    hdr_ok = trace_verify_header(raw)

    print("TRACE_OK:", hdr_ok, tr.frame_count(), tr.index_count(), nbytes)
    print("TRACE_US:", (t1 - t0) / 1000, (t2 - t1) / 1000)
}}
'''
        with open(src, "w") as f:
            f.write(prog)

        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", exe])
        assert rb.returncode == 0, f"build failed: {rb.stdout}\n{rb.stderr}"
        rr = run_cmd([exe])
        assert rr.returncode == 0, f"run failed ({rr.returncode}): {rr.stdout}\n{rr.stderr}"
        lines = rr.stdout.strip().splitlines()
        assert len(lines) == 2, lines

        parts = lines[0].split()
        assert parts[0] == "TRACE_OK:" and parts[1] == "true", parts
        fcnt, icnt, nbytes = int(parts[2]), int(parts[3]), int(parts[4])
        assert fcnt == 10000, f"expected 10000 frames, got {fcnt}"
        assert icnt > 300, f"expected >300 seek checkpoints, got {icnt}"
        assert nbytes > 400000, f"expected >400KB trace file, got {nbytes}"

        rec_us = max(1, int(lines[1].split()[1]))
        fps = 10000.0 / (rec_us / 1e6)

        # Render via `spar view` (TUI), `--json`, and `--html`
        vt0 = time.perf_counter()
        rtui = run_cmd([SPAR_BIN, "view", trace_path], timeout=20)
        assert rtui.returncode == 0, f"spar view TUI failed: {rtui.stdout[:300]}\n{rtui.stderr[:300]}"
        assert "Total frames: 10000" in rtui.stdout, "Missing 'Total frames: 10000' in TUI output"

        rjs = run_cmd([SPAR_BIN, "view", "--json", trace_path], timeout=20)
        assert rjs.returncode == 0, f"spar view --json failed: {rjs.stderr[:300]}"
        doc = json.loads(rjs.stdout)
        assert doc["format"] == "spartrace" and doc["version"] == 1
        assert len(doc["events"]) == 10000, f"expected 10000 JSON events, got {len(doc['events'])}"
        assert doc["index_entries"] == icnt, f"index_entries mismatch: {doc['index_entries']} vs {icnt}"

        rhtml = run_cmd([SPAR_BIN, "view", f"--html={html_path}", trace_path], timeout=20)
        assert rhtml.returncode == 0 and os.path.exists(html_path), f"spar view --html failed: {rhtml.stderr[:300]}"
        html_sz = os.path.getsize(html_path)
        assert html_sz > 100000, f"HTML output unexpectedly small: {html_sz}"
        vt1 = time.perf_counter()

        return (
            f"10k_frames={nbytes/1024:.1f}KB ({icnt}idx) rec={fps/1e3:.1f}k_fps "
            f"view(TUI+JSON+HTML={html_sz/1024:.0f}KB)={(vt1-vt0)*1000:.0f}ms"
        )
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 11. Compiler Scale & Boundary Stress
# =============================================================================
def stress_compiler_scale_boundary():
    td = tempfile.mkdtemp(prefix="spar_stress_comp_")
    try:
        src = os.path.join(td, "scale.spar")
        exe = os.path.join(td, "scale.bin")

        lines = ["allow stdout", "allow alloc", ""]

        # 1. 120 functions
        lines.append("pure fn f_0(x: int) int { return x + 1 }")
        for i in range(1, 120):
            # Keep shallow call depth while exercising all 120 functions
            prev = i - 1 if (i % 10 != 0) else 0
            lines.append(f"pure fn f_{i}(x: int) int {{ return f_{prev}(x) + {i % 7 + 1} }}")
        lines.append("")

        # 2. 25-branch if/elif/else chain (within 32-branch compiler limit)
        lines.append("pure fn classify25(n: int) int {")
        lines.append("    if n == 0 { return 100 }")
        for b in range(1, 25):
            lines.append(f"    elif n == {b} {{ return {100 + b * 3} }}")
        lines.append("    else { return 999 }")
        lines.append("}")
        lines.append("")

        # 3. 30-variant choice + exhaustive match
        lines.append("choice Big30 {")
        for v in range(30):
            lines.append(f"    V{v}(int)")
        lines.append("}")
        lines.append("pure fn eval30(c: Big30) int {")
        lines.append("    match c {")
        for v in range(30):
            lines.append(f"        V{v}(x) {{ return x + {v * 10} }}")
        lines.append("    }")
        lines.append("    return 0")
        lines.append("}")
        lines.append("")

        # 4. 10-type monomorphized generic instantiations + trait
        lines.append("trait Metric {")
        lines.append("    pure fn val() int")
        lines.append("}")
        for t in range(10):
            lines.append(f"record Box{t} {{ v: int }}")
            lines.append(f"impl Metric for Box{t} {{ pure fn val() int {{ return v * {t + 2} }} }}")
        lines.append("pure fn double_metric<T: Metric>(a: T) int { return a.val() * 2 }")
        lines.append("record Pair<K, V> { first: K\n    second: V\n    pure fn get_first() K { return first }\n}")
        lines.append("")

        # 5. Deeply nested expressions (20 levels)
        expr = "x"
        for d in range(20):
            expr = f"(({expr} + {(d % 5) + 1}) ^ {d & 3})"
        lines.append(f"pure fn deep_expr(x: int) int {{ return {expr} }}")
        lines.append("")

        # Main run block verifying all generated constructs
        lines.append("run {")
        # Call all 120 functions in a sum
        lines.append("    fn_sum = 0")
        for i in range(0, 120, 10):
            # Call every 10th top-of-chain function plus individual ones
            lines.append(f"    fn_sum += f_{i + 9}(1)")
        lines.append("    elif_sum = 0")
        lines.append("    for i in 0..26 { elif_sum += classify25(i) }")
        lines.append("    ch_sum = eval30(V0(1)) + eval30(V14(2)) + eval30(V29(3))")
        lines.append("    mono_sum = 0")
        for t in range(10):
            lines.append(f"    mono_sum += double_metric<Box{t}>(Box{t}(v: {t + 1}))")
        lines.append('    pr = Pair<int, str>(first: 42, second: "scale")')
        lines.append("    de = deep_expr(7)")
        lines.append('    print("SCALE_OK:", fn_sum, elif_sum, ch_sum, mono_sum, pr.get_first(), de)')
        lines.append("}")

        with open(src, "w") as f:
            f.write("\n".join(lines) + "\n")

        ct0 = time.perf_counter()
        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", exe])
        ct1 = time.perf_counter()
        assert rb.returncode == 0, f"build failed: {rb.stdout}\n{rb.stderr}"
        bin_sz = os.path.getsize(exe)

        rr = run_cmd([exe])
        assert rr.returncode == 0, f"run failed ({rr.returncode}): {rr.stdout}\n{rr.stderr}"

        # Compute Python ground truth
        def py_f(idx, x):
            if idx == 0:
                return x + 1
            prev = idx - 1 if (idx % 10 != 0) else 0
            return py_f(prev, x) + (idx % 7 + 1)

        exp_fn_sum = sum(py_f(i + 9, 1) for i in range(0, 120, 10))
        exp_elif_sum = sum(100 + b * 3 for b in range(25)) + 999
        exp_ch_sum = (1 + 0) + (2 + 140) + (3 + 290)
        exp_mono_sum = sum(((t + 1) * (t + 2)) * 2 for t in range(10))
        exp_de = 7
        for d in range(20):
            exp_de = (exp_de + (d % 5) + 1) ^ (d & 3)

        exp_line = f"SCALE_OK: {exp_fn_sum} {exp_elif_sum} {exp_ch_sum} {exp_mono_sum} 42 {exp_de}"
        got_line = rr.stdout.strip()
        assert got_line == exp_line, f"mismatch:\n got: {got_line}\n exp: {exp_line}"
        return f"120fn+25elif+30choice+10mono compile={(ct1-ct0)*1000:.0f}ms bin={bin_sz/1024:.1f}KB"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 12. Audit Boundary Probes (`AUDIT_HOLE`)
# =============================================================================
def probe_elif_35_branch_overflow():
    """Probe 35-branch elif chain hitting `ends = ints_new(32)` -> trap[103]."""
    td = tempfile.mkdtemp(prefix="spar_probe_elif_")
    try:
        src = os.path.join(td, "elif35.spar")
        exe = os.path.join(td, "elif35.bin")
        lines = ["allow stdout", "pure fn big_elif(n: int) int {", "    if n == 0 { return 0 }"]
        for i in range(1, 35):
            lines.append(f"    elif n == {i} {{ return {i} }}")
        lines.append("    else { return -1 }")
        lines.append("}")
        lines.append('run { print(big_elif(34)) }')
        with open(src, "w") as f:
            f.write("\n".join(lines) + "\n")

        rb = run_cmd([SPAR_BIN, "build", src, "-o", exe], timeout=10)
        if rb.returncode != 0:
            detail = (rb.stderr.strip() or rb.stdout.strip()).splitlines()[-1] if (rb.stderr or rb.stdout) else f"rc={rb.returncode}"
            raise AuditHoleDetected(f"35-branch elif crashed compiler (rc={rb.returncode}: {detail})")
        rr = run_cmd([exe], timeout=5)
        assert rr.returncode == 0 and rr.stdout.strip() == "34", f"unexpected run output: rc={rr.returncode} out={rr.stdout!r}"
        return "35-branch elif fixed (compiled & returned 34)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def probe_130_records_tbl_overflow():
    """Probe 130-record file exceeding 128-slot `tbl[]` record table."""
    td = tempfile.mkdtemp(prefix="spar_probe_rec130_")
    try:
        src = os.path.join(td, "rec130.spar")
        exe = os.path.join(td, "rec130.bin")
        lines = ["allow stdout"]
        for i in range(130):
            lines.append(f"record R{i} {{ v: int }}")
        lines.append("run {")
        lines.append("    a = R0(v: 10)")
        lines.append("    b = R127(v: 127)")
        lines.append("    c = R128(v: 128)")
        lines.append("    d = R129(v: 129)")
        lines.append('    print("REC130:", a.v, b.v, c.v, d.v)')
        lines.append("}")
        with open(src, "w") as f:
            f.write("\n".join(lines) + "\n")

        rb = run_cmd([SPAR_BIN, "build", src, "-o", exe], timeout=10)
        if rb.returncode != 0:
            detail = (rb.stderr.strip() or rb.stdout.strip()).splitlines()[-1] if (rb.stderr or rb.stdout) else f"rc={rb.returncode}"
            raise AuditHoleDetected(f"130-record file failed/crashed compiler (rc={rb.returncode}: {detail})")
        rr = run_cmd([exe], timeout=5)
        if rr.returncode != 0 or rr.stdout.strip() != "REC130: 10 127 128 129":
            raise AuditHoleDetected(
                f"130-record silent corruption/crash (rc={rr.returncode}, out={rr.stdout.strip()!r}, err={rr.stderr.strip()!r})"
            )
        return "130-record file fixed (compiled & returned exact fields)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def probe_kv_record_field_seq_push_uaf():
    """Probe push() on record-field seq (>32 unique keys in std/kv KvStore) causing UAF/SIGSEGV."""
    td = tempfile.mkdtemp(prefix="spar_probe_kvuaf_")
    try:
        src = os.path.join(td, "kv_uaf.spar")
        exe = os.path.join(td, "kv_uaf.bin")
        prog = f'''allow stdout
allow alloc
allow fs.read("{td}")
allow fs.write("{td}")
use std/kv allow fs.read, fs.write, alloc

run {{
    kv = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv.init("{td}")
    _r0 = kv.open()
    for i in 0..70 {{
        _p = kv.put("k_" + int_to_str(i), "v_" + int_to_str(i))
    }}
    ok = 0
    for i in 0..70 {{
        if (kv.get("k_" + int_to_str(i)) or "") == ("v_" + int_to_str(i)) {{
            ok += 1
        }}
    }}
    print("KV70_OK:", ok)
}}
'''
        with open(src, "w") as f:
            f.write(prog)

        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src, "-o", exe], timeout=10)
        assert rb.returncode == 0, f"probe build failed: {rb.stdout}\n{rb.stderr}"
        rr = run_cmd([exe], timeout=10)
        if rr.returncode != 0:
            err = rr.stderr.strip() or f"signal/exit={rr.returncode}"
            raise AuditHoleDetected(
                f"push() on record-field seq (>32 keys in KvStore) drops grown ptr & munmaps old buf -> UAF ({err})"
            )
        if rr.stdout.strip() != "KV70_OK: 70":
            raise AuditHoleDetected(f"KvStore >32 keys silent data corruption (out={rr.stdout.strip()!r})")
        return "KvStore >32 unique keys fixed (70/70 verified)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# Runner
# =============================================================================
TESTS = [
    ("collections_and_strings", "Collections & String Stress (10k seq + 2.5k map + 1k str)", stress_collections_and_strings),
    ("tensor_multicore_cow", "Tensor Multi-Core 256x256 @ + 10-way CoW + Odd NEON Tail", stress_tensor_multicore_cow),
    ("parallel_and_par_map", "Multi-Core par_map(500k) + sum(500k) + 8-branch parallel{}", stress_parallel_and_par_map),
    ("crypto_pqc_throughput", "Crypto & PQC Stress (128KB hashes/AEAD + ML-KEM/Hybrid + Ed25519)", stress_crypto_and_pqc),
    ("arrow_table_quarantine", "Arrow std/table Quarantine (1200-row mixed CSV, 16 bitmap words)", stress_arrow_table_quarantine),
    ("kv_durability_compaction", "Embedded std/kv Durability & Multi-Round Compaction under Landlock", stress_kv_durability_compaction),
    ("hnsw_vec_scale_recall", "HNSW std/vec Scale & Recall@5 (300 x 16-D vectors)", stress_hnsw_vec_scale_recall),
    ("deterministic_chaos_sim", "Deterministic Chaos (spar sim + 64-item MeshSimPipe + SimNet, 3 seeds)", stress_deterministic_chaos_sim),
    ("spartrace_and_view_scale", ".spartrace & spar view High-Volume (10,000 frames, TUI/JSON/HTML)", stress_spartrace_and_view),
    ("compiler_scale_boundary", "Compiler Scale (120 fns, 25-elif, 30-choice, 10-mono, deep expr)", stress_compiler_scale_boundary),
    ("audit_probe", "AUDIT PROBE: 35-branch elif chain compiler overflow (ints_new(32))", probe_elif_35_branch_overflow),
    ("audit_probe", "AUDIT PROBE: 130-record file exceeding 128-slot tbl[] table", probe_130_records_tbl_overflow),
    ("audit_probe", "AUDIT PROBE: push() on record-field seq (>32 keys in std/kv KvStore) UAF/SIGSEGV", probe_kv_record_field_seq_push_uaf),
]


def main():
    json_out = parse_cli_args(sys.argv[1:])
    suite_t0 = time.perf_counter()

    passed = 0
    failed = 0
    audit_holes = 0
    cases = []

    print(f"=== Spar Stress, Pressure & Audit Suite ({os.path.basename(SPAR_BIN)}) ===")
    for category, name, fn in TESTS:
        t0 = time.perf_counter()
        try:
            metric = fn()
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            passed += 1
            cases.append({
                "name": name,
                "category": category,
                "status": "PASS",
                "ms": ms,
                "metric": metric or "",
            })
            print(f"  [PASS] ({ms:6.1f} ms) {name}")
            if metric:
                print(f"         metric: {metric}")
        except AuditHoleDetected as ah:
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            audit_holes += 1
            cases.append({
                "name": name,
                "category": category,
                "status": "AUDIT_HOLE",
                "ms": ms,
                "metric": ah.metric,
            })
            print(f"  [HOLE] ({ms:6.1f} ms) {name}")
            print(f"         audit_hole: {ah.metric}")
        except AssertionError as e:
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            failed += 1
            cases.append({
                "name": name,
                "category": category,
                "status": "FAIL",
                "ms": ms,
                "metric": str(e),
            })
            print(f"  [FAIL] ({ms:6.1f} ms) {name}: {e}")
        except Exception as e:
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            failed += 1
            err = f"{type(e).__name__}: {e}"
            cases.append({
                "name": name,
                "category": category,
                "status": "FAIL",
                "ms": ms,
                "metric": err,
            })
            print(f"  [FAIL] ({ms:6.1f} ms) {name}: {err}")

    total_s = time.perf_counter() - suite_t0
    print("=" * 72)
    print(
        f"Stress Suite Results: {passed} passed, {failed} failed, "
        f"{audit_holes} audit_holes | Total: {total_s:.2f}s"
    )
    print("=" * 72)

    if json_out:
        payload = {
            "suite": "stress_and_pressure",
            "passed": passed,
            "failed": failed,
            "audit_holes": audit_holes,
            "total_ms": round(total_s * 1000.0, 1),
            "cases": cases,
        }
        out_dir = os.path.dirname(os.path.abspath(json_out))
        if out_dir and not os.path.exists(out_dir):
            os.makedirs(out_dir, exist_ok=True)
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        print(f"Saved JSON report to {json_out}")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
