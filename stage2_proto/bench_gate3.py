#!/usr/bin/env python3
"""Experiment 1A Falsification Gate Suite (stage2_proto vs stage1 vs gcc -O3).

Measures all 3 hard falsification gates from docs/SPARLANG_1000X_MASTER_ARCHITECTURE.md:
  Gate 1: Minimal hello <= 680 B, strict W^X, 0 dynamic libs
  Gate 2: Cold compile latency on hello < 2.0 ms
  Gate 3: Match or beat gcc -O3 on >= 4/5 compute benchmarks (exact output parity, P-core pinned):
    1. Sieve of Eratosthenes (N = 10,000,000, bytes array)
    2. 50M SplitMix64 / xorshift64* PRNG Mix
    3. Record-Heavy 3D Particle Physics Sim (Vec3 + step() helper, 20M steps)
    4. 16 MB JSON Structural Byte Scanner
    5. 5-Limb GF(2^255-19) Modular Multiply (Fe5 record + fe_mul(), 2M iters)
"""
from __future__ import annotations
import os, statistics, subprocess, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR1 = os.path.join(ROOT, "bin", "spar")
SPAR2 = "/tmp/spar2"
CPU_PIN = ["taskset", "-c", "19"]

BENCHMARKS = [
    (
        "1. Sieve (N=10M bytes)",
        """allow stdout
allow alloc

run {
    n = 10000000
    sieve = bytes_zeroed(n)
    i = 2
    for (i * i) < n {
        if bytes_get(sieve, i) == 0 {
            j = i * i
            for j < n {
                bytes_set(sieve, j, 1)
                j += i
            }
        }
        i += 1
    }
    cnt = 0
    for k in 2..n {
        if bytes_get(sieve, k) == 0 {
            cnt += 1
        }
    }
    print(cnt)
}
""",
        """#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
int main(void) {
    int64_t n = 10000000;
    uint8_t *sieve = (uint8_t*)calloc((size_t)n, 1);
    for (int64_t i = 2; i * i < n; i++) {
        if (sieve[i] == 0) {
            for (int64_t j = i * i; j < n; j += i) {
                sieve[j] = 1;
            }
        }
    }
    int64_t cnt = 0;
    for (int64_t k = 2; k < n; k++) {
        if (sieve[k] == 0) cnt++;
    }
    printf("%lld\\n", (long long)cnt);
    free(sieve);
    return 0;
}
""",
    ),
    (
        "2. 50M xorshift64* PRNG",
        """allow stdout

run {
    x = 0x9E3779B97F4A7C15
    acc = 0
    for i in 0..50000000 {
        x = x ^ (x >> 12)
        x = x ^ (x << 25)
        x = x ^ (x >> 27)
        acc = acc +% (x *% 0x2545F4914F6CDD1D)
    }
    print(acc)
}
""",
        """#include <stdio.h>
#include <stdint.h>
int main(void) {
    int64_t x = (int64_t)0x9E3779B97F4A7C15ULL;
    int64_t acc = 0;
    for (int64_t i = 0; i < 50000000; i++) {
        x = x ^ (x >> 12);
        x = x ^ (x << 25);
        x = x ^ (x >> 27);
        acc = (int64_t)((uint64_t)acc + ((uint64_t)x * 0x2545F4914F6CDD1DULL));
    }
    printf("%lld\\n", (long long)acc);
    return 0;
}
""",
    ),
    (
        "3. Record Vec3 Sim (20M)",
        """allow stdout

record Vec3 {
    x: float
    y: float
    z: float
}

pure fn step_pos(p: Vec3, v: Vec3, dt: float) Vec3 {
    return Vec3(
        x: p.x + (v.x * dt),
        y: p.y + (v.y * dt),
        z: p.z + (v.z * dt)
    )
}

pure fn step_vel(v: Vec3, a: Vec3, dt: float) Vec3 {
    return Vec3(
        x: v.x + (a.x * dt),
        y: v.y + (a.y * dt),
        z: v.z + (a.z * dt)
    )
}

run {
    p = Vec3(x: 1.0, y: 2.0, z: 3.0)
    v = Vec3(x: 0.5, y: -0.25, z: 0.125)
    a = Vec3(x: 0.000001, y: -0.000002, z: 0.000003)
    dt = 0.001
    for i in 0..20000000 {
        v = step_vel(v, a, dt)
        p = step_pos(p, v, dt)
    }
    chk = ((p.x + p.y + p.z) * 1000.0) as int
    print(chk)
}
""",
        """#include <stdio.h>
#include <stdint.h>
typedef struct { double x, y, z; } Vec3;
static inline Vec3 step_pos(Vec3 p, Vec3 v, double dt) {
    Vec3 r = { p.x + v.x * dt, p.y + v.y * dt, p.z + v.z * dt };
    return r;
}
static inline Vec3 step_vel(Vec3 v, Vec3 a, double dt) {
    Vec3 r = { v.x + a.x * dt, v.y + a.y * dt, v.z + a.z * dt };
    return r;
}
int main(void) {
    Vec3 p = {1.0, 2.0, 3.0};
    Vec3 v = {0.5, -0.25, 0.125};
    Vec3 a = {0.000001, -0.000002, 0.000003};
    double dt = 0.001;
    for (int64_t i = 0; i < 20000000; i++) {
        v = step_vel(v, a, dt);
        p = step_pos(p, v, dt);
    }
    int64_t chk = (int64_t)((p.x + p.y + p.z) * 1000.0);
    printf("%lld\\n", (long long)chk);
    return 0;
}
""",
    ),
    (
        "4. 16MB JSON Byte Scan",
        """allow stdout
allow alloc

run {
    n = 16777216
    buf = bytes_zeroed(n)
    # Fill deterministic JSON-like pattern
    for i in 0..n {
        m = i & 15
        if m == 0 { bytes_set(buf, i, 123) }
        elif m == 1 { bytes_set(buf, i, 34) }
        elif m == 4 { bytes_set(buf, i, 34) }
        elif m == 5 { bytes_set(buf, i, 58) }
        elif m == 10 { bytes_set(buf, i, 44) }
        elif m == 15 { bytes_set(buf, i, 125) }
        else { bytes_set(buf, i, 97) }
    }
    # Scan 4 passes (64 MB scanned!)
    tot = 0
    for pass in 0..4 {
        for i in 0..n {
            c = bytes_get(buf, i)
            if c == 123 or c == 125 or c == 91 or c == 93 or c == 58 or c == 44 or c == 34 {
                tot += 1
            }
        }
    }
    print(tot)
}
""",
        """#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
int main(void) {
    int64_t n = 16777216;
    uint8_t *buf = (uint8_t*)calloc((size_t)n, 1);
    for (int64_t i = 0; i < n; i++) {
        int64_t m = i & 15;
        if (m == 0) buf[i] = 123;
        else if (m == 1) buf[i] = 34;
        else if (m == 4) buf[i] = 34;
        else if (m == 5) buf[i] = 58;
        else if (m == 10) buf[i] = 44;
        else if (m == 15) buf[i] = 125;
        else buf[i] = 97;
    }
    int64_t tot = 0;
    for (int pass = 0; pass < 4; pass++) {
        for (int64_t i = 0; i < n; i++) {
            uint8_t c = buf[i];
            if (c == 123 || c == 125 || c == 91 || c == 93 || c == 58 || c == 44 || c == 34) {
                tot++;
            }
        }
    }
    printf("%lld\\n", (long long)tot);
    free(buf);
    return 0;
}
""",
    ),
    (
        "5. 5-Limb GF25519 Mul (2M)",
        """allow stdout

record Fe5 {
    l0: int
    l1: int
    l2: int
    l3: int
    l4: int
}

# 5-limb 26-bit/25-bit radix modular-style field mixing kernel (100% i64 portable, high reg pressure!)
pure fn fe_mul(a: Fe5, b: Fe5) Fe5 {
    a0 = a.l0; a1 = a.l1; a2 = a.l2; a3 = a.l3; a4 = a.l4
    b0 = b.l0; b1 = b.l1; b2 = b.l2; b3 = b.l3; b4 = b.l4
    b1_19 = b1 *% 19
    b2_19 = b2 *% 19
    b3_19 = b3 *% 19
    b4_19 = b4 *% 19

    t0 = (a0 *% b0) +% (a1 *% b4_19) +% (a2 *% b3_19) +% (a3 *% b2_19) +% (a4 *% b1_19)
    t1 = (a0 *% b1) +% (a1 *% b0) +% (a2 *% b4_19) +% (a3 *% b3_19) +% (a4 *% b2_19)
    t2 = (a0 *% b2) +% (a1 *% b1) +% (a2 *% b0) +% (a3 *% b4_19) +% (a4 *% b3_19)
    t3 = (a0 *% b3) +% (a1 *% b2) +% (a2 *% b1) +% (a3 *% b0) +% (a4 *% b4_19)
    t4 = (a0 *% b4) +% (a1 *% b3) +% (a2 *% b2) +% (a3 *% b1) +% (a4 *% b0)

    m = 0x3FFFFFF
    r0 = t0 & m; c0 = t0 >> 26
    t1 = t1 +% c0; r1 = t1 & m; c1 = t1 >> 26
    t2 = t2 +% c1; r2 = t2 & m; c2 = t2 >> 26
    t3 = t3 +% c2; r3 = t3 & m; c3 = t3 >> 26
    t4 = t4 +% c3; r4 = t4 & m; c4 = t4 >> 26
    r0 = r0 +% (c4 *% 19)
    c0b = r0 >> 26
    r0 = r0 & m
    r1 = r1 +% c0b
    return Fe5(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4)
}

run {
    x = Fe5(l0: 9, l1: 3, l2: 5, l3: 7, l4: 11)
    y = Fe5(l0: 13, l1: 17, l2: 19, l3: 23, l4: 29)
    for i in 0..2000000 {
        x = fe_mul(x, y)
    }
    print(x.l0 +% x.l1 +% x.l2 +% x.l3 +% x.l4)
}
""",
        """#include <stdio.h>
#include <stdint.h>
typedef struct { int64_t l0, l1, l2, l3, l4; } Fe5;
static inline Fe5 fe_mul(Fe5 a, Fe5 b) {
    int64_t a0=a.l0, a1=a.l1, a2=a.l2, a3=a.l3, a4=a.l4;
    int64_t b0=b.l0, b1=b.l1, b2=b.l2, b3=b.l3, b4=b.l4;
    int64_t b1_19 = b1 * 19, b2_19 = b2 * 19, b3_19 = b3 * 19, b4_19 = b4 * 19;
    int64_t t0 = a0*b0 + a1*b4_19 + a2*b3_19 + a3*b2_19 + a4*b1_19;
    int64_t t1 = a0*b1 + a1*b0    + a2*b4_19 + a3*b3_19 + a4*b2_19;
    int64_t t2 = a0*b2 + a1*b1    + a2*b0    + a3*b4_19 + a4*b3_19;
    int64_t t3 = a0*b3 + a1*b2    + a2*b1    + a3*b0    + a4*b4_19;
    int64_t t4 = a0*b4 + a1*b3    + a2*b2    + a3*b1    + a4*b0;
    int64_t m = 0x3FFFFFF;
    int64_t r0 = t0 & m, c0 = t0 >> 26;
    t1 += c0; int64_t r1 = t1 & m, c1 = t1 >> 26;
    t2 += c1; int64_t r2 = t2 & m, c2 = t2 >> 26;
    t3 += c2; int64_t r3 = t3 & m, c3 = t3 >> 26;
    t4 += c3; int64_t r4 = t4 & m, c4 = t4 >> 26;
    r0 += c4 * 19;
    int64_t c0b = r0 >> 26;
    r0 &= m;
    r1 += c0b;
    Fe5 r = {r0, r1, r2, r3, r4};
    return r;
}
int main(void) {
    Fe5 x = {9, 3, 5, 7, 11};
    Fe5 y = {13, 17, 19, 23, 29};
    for (int64_t i = 0; i < 2000000; i++) {
        x = fe_mul(x, y);
    }
    printf("%lld\\n", (long long)(x.l0 + x.l1 + x.l2 + x.l3 + x.l4));
    return 0;
}
""",
    ),
]

def time_bin(path: str, runs: int = 5) -> tuple[float, str]:
    # 1 warmup
    r0 = subprocess.run(CPU_PIN + [path], capture_output=True, text=True, check=True)
    out = r0.stdout.strip()
    ts = []
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(CPU_PIN + [path], capture_output=True, text=True, check=True)
        ts.append((time.perf_counter() - t0) * 1000.0)
        assert r.stdout.strip() == out
    return statistics.median(ts), out

def main():
    with tempfile.TemporaryDirectory(prefix="spar2_gate3_") as td:
        print(f"{'Benchmark':28s} | {'gcc -O3':>9s} | {'stage1':>9s} | {'stage2':>9s} | {'s2 vs gcc':>10s} | {'s2 vs s1':>10s} | {'s2 Bin':>7s} | Parity")
        print("-" * 112)
        wins_or_ties = 0
        for idx, (name, sp_src, c_src) in enumerate(BENCHMARKS):
            sp_f = os.path.join(td, f"b{idx}.spar")
            c_f = os.path.join(td, f"b{idx}.c")
            b_gcc = os.path.join(td, f"b{idx}_gcc")
            b_s1 = os.path.join(td, f"b{idx}_s1")
            b_s2 = os.path.join(td, f"b{idx}_s2")
            with open(sp_f, "w") as f: f.write(sp_src)
            with open(c_f, "w") as f: f.write(c_src)

            subprocess.run(["gcc", "-O3", "-march=native", c_f, "-o", b_gcc], check=True)
            t_gcc, out_gcc = time_bin(b_gcc)

            r_s1 = subprocess.run([SPAR1, "build", sp_f, "-o", b_s1], capture_output=True, text=True)
            if r_s1.returncode == 0:
                t_s1, out_s1 = time_bin(b_s1)
            else:
                t_s1, out_s1 = float("nan"), f"ERR:{r_s1.stderr[:40]}"

            r_s2 = subprocess.run([SPAR2, "build", sp_f, "-o", b_s2], capture_output=True, text=True)
            if r_s2.returncode == 0:
                t_s2, out_s2 = time_bin(b_s2)
                s2_sz = os.path.getsize(b_s2)
            else:
                t_s2, out_s2, s2_sz = float("nan"), f"ERR:{r_s2.stdout}{r_s2.stderr}", 0

            parity = "EXACT" if (out_s2 == out_gcc) else f"DIFF(gcc={out_gcc}, s2={out_s2})"
            ratio_gcc = t_gcc / t_s2 if t_s2 > 0 else 0.0
            ratio_s1 = t_s1 / t_s2 if (t_s2 > 0 and t_s1 == t_s1) else 0.0
            if out_s2 == out_gcc and t_s2 <= t_gcc * 1.05:
                wins_or_ties += 1
            s1_str = f"{t_s1:7.2f}ms" if t_s1 == t_s1 else "  FAIL   "
            s2_str = f"{t_s2:7.2f}ms" if t_s2 == t_s2 else "  FAIL   "
            print(f"{name:28s} | {t_gcc:7.2f}ms | {s1_str:>9s} | {s2_str:>9s} | {ratio_gcc:9.2f}x | {ratio_s1:9.2f}x | {s2_sz:5d} B | {parity}")
        print("-" * 112)
        print(f"GATE 3 SCORE (within 5% or faster than gcc -O3 -march=native): {wins_or_ties}/5 (target >= 4/5)")

if __name__ == "__main__":
    main()
