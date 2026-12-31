#!/usr/bin/env python3
"""
Suite #60 (V2b): Reference Twin Differential Proofs (`@refines` + `spar prove --twin`)

Proves bit-for-bit equivalence across 512 adversarial + PRNG inputs per pair for:
  1. ARMv8 HW `bytes_crc32_update` vs pure scalar bit-by-bit IEEE 802.3 CRC-32
  2. NEON `bytes_dot_i8` vs pure scalar signed int8*int8 -> int64 dot product
  3. NEON `bytes_find_byte` & `bytes_find_json_esc` vs pure scalar scanners
  4. `std/net_wire` `ipv4_parse` & QUIC `varint` encode/decode vs independent references
  5. ARMv8 HW `sha256_bytes` (`std/crypto`) vs pure scalar FIPS 180-4 SHA-256
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

TWIN_SPAR = r"""allow alloc
use std/net_wire
use std/mem
use std/crypto allow alloc

# 1. HW CRC-32 (`bytes_crc32_update`) vs pure scalar IEEE 802.3 polynomial 0xEDB88320 (with chained seed + slice!)
pure fn ref_crc32(buf: bytes, seed: int) int {
    crc = (seed & 0xFFFFFFFF) ^ 0xFFFFFFFF
    n = len(buf)
    lo = 0
    if n > 3 { lo = (seed & 3) }
    for i in lo..n {
        crc = crc ^ bytes_get(buf, i)
        for _b in 0..8 {
            if (crc & 1) != 0 {
                crc = ((crc >> 1) & 0x7FFFFFFF) ^ 0xEDB88320
            } else {
                crc = (crc >> 1) & 0x7FFFFFFF
            }
        }
    }
    return crc ^ 0xFFFFFFFF
}

@refines(ref_crc32)
pure fn fast_crc32(buf: bytes, seed: int) int {
    n = len(buf)
    lo = 0
    if n > 3 { lo = (seed & 3) }
    return bytes_crc32_update(seed & 0xFFFFFFFF, buf, lo, n)
}

# 2. NEON `bytes_dot_i8` vs pure scalar signed int8*int8 -> int64 dot product
pure fn ref_dot_i8(a: bytes, b: bytes) int {
    n = len(a)
    if len(b) < n { n = len(b) }
    acc = 0
    for i in 0..n {
        va = bytes_get(a, i)
        if va >= 128 { va = va - 256 }
        vb = bytes_get(b, i)
        if vb >= 128 { vb = vb - 256 }
        acc += va * vb
    }
    return acc
}

@refines(ref_dot_i8)
pure fn fast_dot_i8(a: bytes, b: bytes) int {
    n = len(a)
    if len(b) < n { n = len(b) }
    return bytes_dot_i8(a, 0, b, 0, n)
}

# 3. NEON `bytes_find_byte` vs pure scalar linear search
pure fn ref_find_byte(buf: bytes, target: int) int {
    want = target & 255
    n = len(buf)
    for i in 0..n {
        if bytes_get(buf, i) == want { return i }
    }
    return -1
}

@refines(ref_find_byte)
pure fn fast_find_byte(buf: bytes, target: int) int {
    return bytes_find_byte(buf, target & 255, 0)
}

# 4. NEON `bytes_find_json_esc` vs pure scalar JSON escape scan (< 32, '"', '\')
pure fn ref_find_json_esc(buf: bytes) int {
    n = len(buf)
    for i in 0..n {
        c = bytes_get(buf, i)
        if (c < 32 or c == 34) or c == 92 { return i }
    }
    return -1
}

@refines(ref_find_json_esc)
pure fn fast_find_json_esc(buf: bytes) int {
    return bytes_find_json_esc(buf, 0)
}

# 5. `std/net_wire` `ipv4_parse` vs independent strict decimal dotted-quad reference
pure fn ref_ipv4_parse(s: str) int {
    n = len(s)
    if n < 7 or n > 15 { return -1 }
    pos = 0
    o0 = 0; o1 = 0; o2 = 0; o3 = 0
    for part in 0..4 {
        if pos >= n { return -1 }
        dlen = 0
        val = 0
        first_c = str_byte(s, pos)
        for pos < n {
            c = str_byte(s, pos)
            if c == 46 { break }
            if c < 48 or c > 57 { return -1 }
            val = (val * 10) + (c - 48)
            dlen += 1
            pos += 1
            if dlen > 3 or val > 255 { return -1 }
        }
        if dlen == 0 { return -1 }
        if dlen > 1 and first_c == 48 { return -1 }
        if part < 3 {
            if pos >= n or str_byte(s, pos) != 46 { return -1 }
            pos += 1
        } else {
            if pos != n { return -1 }
        }
        if part == 0 { o0 = val }
        elif part == 1 { o1 = val }
        elif part == 2 { o2 = val }
        else { o3 = val }
    }
    return o0 | (o1 << 8) | (o2 << 16) | (o3 << 24)
}

@refines(ref_ipv4_parse)
pure fn fast_ipv4_parse(s: str) int {
    return ipv4_parse(s)
}

# 6. `std/net_wire` QUIC varint RFC 9000 wire length + prefix bits + round-trip vs independent reference
pure fn ref_quic_varint_rt(v: int) int {
    x = v & 0x3FFFFFFFFFFFFFFF
    exp_len = 8
    if x < 64 { exp_len = 1 }
    elif x < 16384 { exp_len = 2 }
    elif x < 1073741824 { exp_len = 4 }
    exp_pfx = 3
    if exp_len == 1 { exp_pfx = 0 }
    elif exp_len == 2 { exp_pfx = 1 }
    elif exp_len == 4 { exp_pfx = 2 }
    return (x ^ (exp_len << 40)) ^ (exp_pfx << 48)
}

@refines(ref_quic_varint_rt)
fn fast_quic_varint_rt(v: int) int {
    x = v & 0x3FFFFFFFFFFFFFFF
    b = bytes_new(16)
    enc_n = quic_varint_encode(b, x)
    pfx = (bytes_get(b, 0) >> 6) & 3
    out_vl = [0, 0]
    rc = quic_varint_decode(b, 0, out_vl)
    if rc < 0 or out_vl[1] != enc_n { return -1 }
    return (out_vl[0] ^ (enc_n << 40)) ^ (pfx << 48)
}

# 7. HW `sha256_bytes` (`std/crypto`) vs pure scalar FIPS 180-4 SHA-256 reference
pure fn _s_rotr32(x: int, k: int) int {
    u = x & 0xFFFFFFFF
    return ((u >> k) | ((u << (32 - k)) & 0xFFFFFFFF)) & 0xFFFFFFFF
}

pure fn _s_k(i: int) int {
    if i == 0 { return 0x428a2f98 } elif i == 1 { return 0x71374491 } elif i == 2 { return 0xb5c0fbcf } elif i == 3 { return 0xe9b5dba5 }
    elif i == 4 { return 0x3956c25b } elif i == 5 { return 0x59f111f1 } elif i == 6 { return 0x923f82a4 } elif i == 7 { return 0xab1c5ed5 }
    elif i == 8 { return 0xd807aa98 } elif i == 9 { return 0x12835b01 } elif i == 10 { return 0x243185be } elif i == 11 { return 0x550c7dc3 }
    elif i == 12 { return 0x72be5d74 } elif i == 13 { return 0x80deb1fe } elif i == 14 { return 0x9bdc06a7 } elif i == 15 { return 0xc19bf174 }
    elif i == 16 { return 0xe49b69c1 } elif i == 17 { return 0xefbe4786 } elif i == 18 { return 0x0fc19dc6 } elif i == 19 { return 0x240ca1cc }
    elif i == 20 { return 0x2de92c6f } elif i == 21 { return 0x4a7484aa } elif i == 22 { return 0x5cb0a9dc } elif i == 23 { return 0x76f988da }
    elif i == 24 { return 0x983e5152 } elif i == 25 { return 0xa831c66d } elif i == 26 { return 0xb00327c8 } elif i == 27 { return 0xbf597fc7 }
    elif i == 28 { return 0xc6e00bf3 } elif i == 29 { return 0xd5a79147 } elif i == 30 { return 0x06ca6351 } elif i == 31 { return 0x14292967 }
    elif i == 32 { return 0x27b70a85 } elif i == 33 { return 0x2e1b2138 } elif i == 34 { return 0x4d2c6dfc } elif i == 35 { return 0x53380d13 }
    elif i == 36 { return 0x650a7354 } elif i == 37 { return 0x766a0abb } elif i == 38 { return 0x81c2c92e } elif i == 39 { return 0x92722c85 }
    elif i == 40 { return 0xa2bfe8a1 } elif i == 41 { return 0xa81a664b } elif i == 42 { return 0xc24b8b70 } elif i == 43 { return 0xc76c51a3 }
    elif i == 44 { return 0xd192e819 } elif i == 45 { return 0xd6990624 } elif i == 46 { return 0xf40e3585 } elif i == 47 { return 0x106aa070 }
    elif i == 48 { return 0x19a4c116 } elif i == 49 { return 0x1e376c08 } elif i == 50 { return 0x2748774c } elif i == 51 { return 0x34b0bcb5 }
    elif i == 52 { return 0x391c0cb3 } elif i == 53 { return 0x4ed8aa4a } elif i == 54 { return 0x5b9cca4f } elif i == 55 { return 0x682e6ff3 }
    elif i == 56 { return 0x748f82ee } elif i == 57 { return 0x78a5636f } elif i == 58 { return 0x84c87814 } elif i == 59 { return 0x8cc70208 }
    elif i == 60 { return 0x90befffa } elif i == 61 { return 0xa4506ceb } elif i == 62 { return 0xbef9a3f7 }
    return 0xc67178f2
}

pure fn ref_sha256_digest_fold(buf: bytes) int {
    # Pure scalar FIPS 180-4 SHA-256 returning full 8-word non-commutative digest commitment (zero alloc!)
    n = len(buf)
    h0 = 0x6a09e667; h1 = 0xbb67ae85; h2 = 0x3c6ef372; h3 = 0xa54ff53a
    h4 = 0x510e527f; h5 = 0x9b05688c; h6 = 0x1f83d9ab; h7 = 0x5be0cd19
    total_len = ((n + 9 + 63) / 64) * 64
    bit_len = n * 8
    # Note: pure fn cannot allocate arrays; delegate block padding via byte getter
    blk = 0
    for blk < total_len {
        w0 = 0; w1 = 0; w2 = 0; w3 = 0; w4 = 0; w5 = 0; w6 = 0; w7 = 0
        w8 = 0; w9 = 0; w10 = 0; w11 = 0; w12 = 0; w13 = 0; w14 = 0; w15 = 0
        for wi in 0..16 {
            w = 0
            for bj in 0..4 {
                idx = blk + (wi * 4) + bj
                bv = 0
                if idx < n { bv = bytes_get(buf, idx) }
                elif idx == n { bv = 0x80 }
                elif idx >= (total_len - 8) {
                    sh = (7 - (idx - (total_len - 8))) * 8
                    bv = (bit_len >> sh) & 255
                }
                w = (w << 8) | bv
            }
            if wi == 0 { w0 = w } elif wi == 1 { w1 = w } elif wi == 2 { w2 = w } elif wi == 3 { w3 = w }
            elif wi == 4 { w4 = w } elif wi == 5 { w5 = w } elif wi == 6 { w6 = w } elif wi == 7 { w7 = w }
            elif wi == 8 { w8 = w } elif wi == 9 { w9 = w } elif wi == 10 { w10 = w } elif wi == 11 { w11 = w }
            elif wi == 12 { w12 = w } elif wi == 13 { w13 = w } elif wi == 14 { w14 = w } else { w15 = w }
        }
        a = h0; b = h1; c = h2; d = h3; e = h4; f = h5; g = h6; hh = h7
        for t in 0..64 {
            wt = w0
            if t >= 16 {
                s0 = (_s_rotr32(w1, 7) ^ _s_rotr32(w1, 18)) ^ ((w1 >> 3) & 0x1FFFFFFF)
                s1 = (_s_rotr32(w14, 17) ^ _s_rotr32(w14, 19)) ^ ((w14 >> 10) & 0x003FFFFF)
                nw = (w0 + s0 + w9 + s1) & 0xFFFFFFFF
                w0 = w1; w1 = w2; w2 = w3; w3 = w4; w4 = w5; w5 = w6; w6 = w7; w7 = w8
                w8 = w9; w9 = w10; w10 = w11; w11 = w12; w12 = w13; w13 = w14; w14 = w15; w15 = nw
                wt = nw
            } else {
                if t == 0 { wt = w0 } elif t == 1 { wt = w1 } elif t == 2 { wt = w2 } elif t == 3 { wt = w3 }
                elif t == 4 { wt = w4 } elif t == 5 { wt = w5 } elif t == 6 { wt = w6 } elif t == 7 { wt = w7 }
                elif t == 8 { wt = w8 } elif t == 9 { wt = w9 } elif t == 10 { wt = w10 } elif t == 11 { wt = w11 }
                elif t == 12 { wt = w12 } elif t == 13 { wt = w13 } elif t == 14 { wt = w14 } else { wt = w15 }
            }
            S1 = (_s_rotr32(e, 6) ^ _s_rotr32(e, 11)) ^ _s_rotr32(e, 25)
            ch = (e & f) ^ (((e ^ 0xFFFFFFFF) & g) & 0xFFFFFFFF)
            t1 = (hh + S1 + ch + _s_k(t) + wt) & 0xFFFFFFFF
            S0 = (_s_rotr32(a, 2) ^ _s_rotr32(a, 13)) ^ _s_rotr32(a, 22)
            maj = ((a & b) ^ (a & c)) ^ (b & c)
            t2 = (S0 + maj) & 0xFFFFFFFF
            hh = g; g = f; f = e; e = (d + t1) & 0xFFFFFFFF
            d = c; c = b; b = a; a = (t1 + t2) & 0xFFFFFFFF
        }
        h0 = (h0 + a) & 0xFFFFFFFF; h1 = (h1 + b) & 0xFFFFFFFF; h2 = (h2 + c) & 0xFFFFFFFF; h3 = (h3 + d) & 0xFFFFFFFF
        h4 = (h4 + e) & 0xFFFFFFFF; h5 = (h5 + f) & 0xFFFFFFFF; h6 = (h6 + g) & 0xFFFFFFFF; h7 = (h7 + hh) & 0xFFFFFFFF
        blk += 64
    }
    return (((h0 *% 1315423911) ^ (h1 *% 2654435761)) ^ ((h2 *% 2246822519) ^ (h3 *% 3266489917))) ^ (((h4 *% 668265263) ^ (h5 *% 374761393)) ^ ((h6 *% 1103515245) ^ (h7 *% 6364136223846793005)))
}

@refines(ref_sha256_digest_fold)
fn fast_sha256_digest_fold(buf: bytes) int {
    d = sha256_bytes(buf)
    h0 = (bytes_get(d, 0) << 24) | (bytes_get(d, 1) << 16) | (bytes_get(d, 2) << 8) | bytes_get(d, 3)
    h1 = (bytes_get(d, 4) << 24) | (bytes_get(d, 5) << 16) | (bytes_get(d, 6) << 8) | bytes_get(d, 7)
    h2 = (bytes_get(d, 8) << 24) | (bytes_get(d, 9) << 16) | (bytes_get(d, 10) << 8) | bytes_get(d, 11)
    h3 = (bytes_get(d, 12) << 24) | (bytes_get(d, 13) << 16) | (bytes_get(d, 14) << 8) | bytes_get(d, 15)
    h4 = (bytes_get(d, 16) << 24) | (bytes_get(d, 17) << 16) | (bytes_get(d, 18) << 8) | bytes_get(d, 19)
    h5 = (bytes_get(d, 20) << 24) | (bytes_get(d, 21) << 16) | (bytes_get(d, 22) << 8) | bytes_get(d, 23)
    h6 = (bytes_get(d, 24) << 24) | (bytes_get(d, 25) << 16) | (bytes_get(d, 26) << 8) | bytes_get(d, 27)
    h7 = (bytes_get(d, 28) << 24) | (bytes_get(d, 29) << 16) | (bytes_get(d, 30) << 8) | bytes_get(d, 31)
    return (((h0 *% 1315423911) ^ (h1 *% 2654435761)) ^ ((h2 *% 2246822519) ^ (h3 *% 3266489917))) ^ (((h4 *% 668265263) ^ (h5 *% 374761393)) ^ ((h6 *% 1103515245) ^ (h7 *% 6364136223846793005)))
}

# 8. NEON `bytes_dot_f32` vs pure scalar IEEE-754 f32 dot product (normal finite f32 values)
pure fn _make_f32_elem(raw: int) float {
    # Map any byte to exact dyadic rational in [-8.0, 7.9375] (exact in binary32 & f64 -> zero rounding drift!)
    s = (raw & 255) - 128
    return (s as float) * 0.0625
}

pure fn ref_dot_f32_exact(a: bytes, b: bytes) float {
    n = len(a)
    if len(b) < n { n = len(b) }
    acc = 0.0
    for i in 0..n {
        va = _make_f32_elem(bytes_get(a, i))
        vb = _make_f32_elem(bytes_get(b, i))
        acc = acc + (va * vb)
    }
    return acc
}

@refines(ref_dot_f32_exact)
fn fast_dot_f32_exact(a: bytes, b: bytes) float {
    n = len(a)
    if len(b) < n { n = len(b) }
    fa = bytes_zeroed((n * 4) + 4)
    fb = bytes_zeroed((n * 4) + 4)
    for i in 0..n {
        mem_write_f32_le(fa, i * 4, _make_f32_elem(bytes_get(a, i)))
        mem_write_f32_le(fb, i * 4, _make_f32_elem(bytes_get(b, i)))
    }
    return bytes_dot_f32(fa, 0, fb, 0, n)
}
"""


def main():
    print("Suite #60 (V2b): Reference Twin Differential Proofs (@refines + spar prove --twin, 8 pairs x 512 samples)")
    with tempfile.TemporaryDirectory(prefix="spar_v2b_twins_") as td:
        sp = os.path.join(td, "v2b_twins.spar")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(TWIN_SPAR)
        r = subprocess.run([SPAR, "prove", "--twin", "--samples=512", "--json", sp], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"  [FAIL] spar prove --twin failed (rc={r.returncode}):\n{r.stdout}\n{r.stderr}")
            sys.exit(1)
        data = json.loads(r.stdout.strip())
        assert data["ok"] is True and data["pairs"] == 8 and data["checks"] == 8 * 512 and data["divergences"] == 0, data
        print(f"  [PASS] 8/8 hardware/SIMD/codec @refines pairs verified: {data['checks']} differential checks, 0 divergences!")
        print("         Pairs: HW CRC-32, NEON bytes_dot_i8, NEON bytes_find_byte, NEON bytes_find_json_esc, std/net_wire ipv4_parse, QUIC varint, HW SHA-256, NEON bytes_dot_f32")
        print("Summary: 8 passed, 0 failed")


if __name__ == "__main__":
    main()
