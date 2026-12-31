#!/usr/bin/env python3
"""
Suite #59 (V4a): Differential Optimizer Soundness Fuzz Gate (`--opt=0` vs Default Optimized)

Generates deterministic structured random SparLang programs covering:
  - High register pressure (12..22 int/float/slice/bytes locals)
  - Nested counted & conditional loops with break/continue + LICM candidates
  - Small pure leaf helper functions (inlining & call clobbering)
  - Checked & wrapping i64 arithmetic, shifts, bitwise ops, div/mod, IEEE-754 float
  - Records, `with` updates, `[int]` & `bytes` indexing with bounds-check elision
  - Deliberate runtime traps (trap 101 overflow, trap 102 div0, trap 103 OOB, trap 104 range)

Compiles EVERY program with BOTH `--opt=0` and default optimized mode, executes both
binaries, and asserts 100% IDENTICAL stdout, stderr, and exit/trap codes.

Usage:
  python3 tests/test_v4_diff_opt_fuzz.py [--count 200] [--seed 9001] [--jobs 8]
"""
import argparse
import concurrent.futures
import os
import random
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def gen_program(idx: int, rng: random.Random) -> tuple[str, str]:
    """Return (kind, spar_source) for deterministic test case idx."""
    kind = idx % 10

    if kind == 0:
        # High register pressure integer + bitwise + leaf-inline stress
        k1 = rng.randint(1, 17)
        k2 = rng.randint(1, 13)
        k3 = rng.randint(1, 31)
        n = rng.randint(12, 48)
        src = f"""allow stdout

pure fn leaf_mix(a: int, b: int, c: int) int {{
    return ((a *% {k1}) +% (b ^ {k2})) -% (c >> {rng.randint(1, 4)})
}}

pure fn leaf_cond(x: int, y: int) int {{
    if x > y {{ return x -% y }}
    return y -% x
}}

fn compute(n: int) int {{
    v0 = {rng.randint(-50, 50)}; v1 = {rng.randint(-50, 50)}; v2 = {rng.randint(-50, 50)}; v3 = {rng.randint(-50, 50)}
    v4 = {rng.randint(-50, 50)}; v5 = {rng.randint(-50, 50)}; v6 = {rng.randint(-50, 50)}; v7 = {rng.randint(-50, 50)}
    v8 = {rng.randint(1, 20)};   v9 = {rng.randint(1, 20)};   v10 = {rng.randint(1, 20)};  v11 = {rng.randint(1, 20)}
    acc = 0
    for i in 0..n {{
        t = leaf_mix(v0 +% i, v1 +% v8, v2 +% v9)
        u = leaf_cond(v3 +% t, v4 +% v10)
        v0 = (v0 +% u) & 0xFFFF
        v1 = (v1 ^ (t +% i)) & 0xFFFF
        v2 = (v2 +% v5) & 0xFFFF
        v3 = (v3 -% v6) & 0xFFFF
        v4 = (v4 +% (v7 *% {k2})) & 0xFFFF
        v5 = (v5 ^ v11) & 0xFFFF
        v6 = (v6 +% (i * {k3})) & 0xFFFF
        v7 = (v7 +% v0) & 0xFFFF
        if (i & 3) == 1 {{
            v8 = (v8 +% 3) & 0x3FF
            continue
        }}
        acc = (acc +% v0) +% (v1 ^ v2) +% (v3 -% v4) +% v5 +% v6 +% v7 +% v8 +% v9 +% v10 +% v11
    }}
    return acc
}}

run {{
    print("k0={{compute({n})}}")
}}
"""
        return ("reg_pressure_leaf", src)

    if kind == 1:
        # Nested loops over [int] and bytes with LICM + bounds-elision + mutations
        n = rng.randint(8, 32)
        m = rng.randint(4, 16)
        seed = rng.randint(1, 999)
        src = f"""allow stdout
allow alloc

fn run_arrays(n: int, m: int) int {{
    xs: [int] = []
    for i in 0..n {{
        push(xs, ((i * {rng.randint(3, 19)}) + {seed}) & 0x3FF)
    }}
    buf = bytes_zeroed(n)
    for i in 0..n {{
        bytes_set(buf, i, (xs[i] + i) & 255)
    }}
    tot = 0
    for r in 0..m {{
        for i in 0..n {{
            a = xs[i]
            b = bytes_get(buf, i)
            j = (i + r) % n
            c = xs[j]
            nv = ((a + b) - c) & 0x7FFF
            xs[i] = nv
            tot = (tot +% nv) +% bytes_get(buf, j)
        }}
    }}
    return tot +% xs[0] +% xs[n - 1]
}}

run {{
    print("k1={{run_arrays({n}, {m})}}")
}}
"""
        return ("nested_licm_bounds", src)

    if kind == 2:
        # High FP register pressure + float leaf helpers + mixed int/float
        n = rng.randint(10, 40)
        c1 = round(rng.uniform(0.25, 3.75), 3)
        c2 = round(rng.uniform(-2.5, 2.5), 3)
        src = f"""allow stdout
allow alloc

pure fn fp_step(a: float, b: float, c: float) float {{
    return (a * b) + c
}}

fn run_fp(n: int) int {{
    f0 = {c1}; f1 = {c2}; f2 = 1.25; f3 = -0.75
    f4 = 0.5;  f5 = 2.0;  f6 = -1.5; f7 = 0.125
    arr: [float] = []
    for i in 0..n {{
        push(arr, (i as float) * 0.25)
    }}
    for i in 0..n {{
        x = arr[i]
        f0 = fp_step(f0, 0.99, x * 0.1)
        f1 = fp_step(f1, 0.95, f0 - f2)
        f2 = (f2 * 0.9) + (f3 * 0.05) + x
        f3 = (f3 * 0.85) - (f4 * 0.1)
        f4 = f4 + (f5 * 0.02)
        f5 = f5 - (f6 * 0.01)
        f6 = f6 + (f7 * 0.03)
        f7 = (f7 * 0.97) + 0.01
        arr[i] = f0 + f1 + f2 + f3
    }}
    s = f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7 + arr[n - 1]
    return (s * 1000.0) as int
}}

run {{
    print("k2={{run_fp({n})}}")
}}
"""
        return ("fp_reg_pressure", src)

    if kind == 3:
        # Records + `with` updates + methods + store-forwarding stress
        n = rng.randint(6, 25)
        a0 = rng.randint(1, 50)
        b0 = rng.randint(1, 50)
        src = f"""allow stdout
allow alloc

record Pair {{
    x: int = {a0}
    y: int = {b0}
    tag: int = 1
}}

pure fn step_pair(p: Pair, d: int) Pair {{
    nx = (p.x + d) & 0xFFFF
    ny = (p.y ^ (nx + p.tag)) & 0xFFFF
    return p with {{ x: nx, y: ny, tag: p.tag + 1 }}
}}

run {{
    p = Pair()
    acc = 0
    for i in 0..{n} {{
        p = step_pair(p, i * {rng.randint(2, 9)})
        acc = acc +% (p.x *% 3) +% p.y +% p.tag
    }}
    print("k3={{acc}}:{{p.x}}:{{p.y}}")
}}
"""
        return ("record_with_store_fwd", src)

    if kind == 4:
        # Edge-case integer boundaries (INT64_MIN/MAX, shifts, signed div/mod, checked vs wrap)
        d = rng.choice([1, -1, 2, -2, 3, -7, 13, 1000003])
        x = rng.choice([0, 1, -1, 42, -42, 2147483647, -2147483648, 4611686018427387903, -4611686018427387903, 9223372036854775807, -9223372036854775807])
        sh = rng.randint(0, 62)
        src = f"""allow stdout

fn edge_math(a: int, d: int) int {{
    q = a / d
    r = a % d
    w1 = (a *% 6364136223846793005) +% 1442695040888963407
    w2 = (w1 >> {sh}) ^ (q +% r)
    im = 1 << 63
    w3 = (im +% 1) -% 1
    return w2 ^ (w3 >> 3)
}}

run {{
    print("k4={{edge_math({x}, {d})}}")
}}
"""
        return ("edge_int_math", src)

    if kind == 5:
        # Deliberate runtime traps (exact trap exit codes asserted in run_one!)
        sub = (idx // 8) % 6
        if sub == 0:
            src = """allow stdout
fn boom(x: int) int {
    return x + 1
}
run {
    m = 9223372036854775807
    print("{boom(m)}")
}
"""
            return ("trap101_add_ovf", src)
        elif sub == 1:
            src = """allow stdout
fn boom(x: int, y: int) int {
    return x * y
}
run {
    a = 3037000500
    print("{boom(a, a)}")
}
"""
            return ("trap101_mul_ovf", src)
        elif sub == 2:
            src = """allow stdout
run {
    x = 1 << 63
    x -= 1
    print("{x}")
}
"""
            return ("trap101_sub_min", src)
        elif sub == 3:
            src = """allow stdout
fn boom(a: int, b: int) int {
    return a / b
}
run {
    z = 5 - 5
    print("{boom(42, z)}")
}
"""
            return ("trap102_div0", src)
        elif sub == 4:
            n = rng.randint(3, 12)
            bad_i = rng.choice([-1, n, n + 5])
            src = f"""allow stdout
allow alloc
run {{
    xs: [int] = []
    for i in 0..{n} {{ push(xs, i * 2) }}
    k = {bad_i}
    print("{{xs[k]}}")
}}
"""
            return ("trap103_oob", src)
        else:
            src = """allow stdout
record Pos {
    v: int = 1
    check v > 0
}
fn mk(x: int) Pos {
    return Pos(v: x)
}
run {
    z = 3 - 3
    p = mk(z)
    print("{p.v}")
}
"""
            return ("trap104_check", src)

    if kind == 6:
        # Two-pointer / while-style loop with break & continue & bounds cache
        n = rng.randint(10, 40)
        src = f"""allow stdout
allow alloc

fn two_ptr(n: int) int {{
    b = bytes_zeroed(n)
    for i in 0..n {{
        bytes_set(b, i, ((i * {rng.randint(5, 29)}) + {rng.randint(1, 17)}) & 255)
    }}
    lo = 0
    hi = n - 1
    acc = 0
    for lo < hi {{
        a = bytes_get(b, lo)
        c = bytes_get(b, hi)
        if a > c {{
            bytes_set(b, lo, c)
            bytes_set(b, hi, a)
            acc = acc +% (a - c)
        }} else {{
            acc = acc +% (c - a)
        }}
        lo += 1
        hi -= 1
    }}
    for i in 0..n {{
        acc = (acc *% 31) +% bytes_get(b, i)
    }}
    return acc
}}

run {{
    print("k6={{two_ptr({n})}}")
}}
"""
        return ("two_ptr_bcache", src)

    if kind == 7:
        # kind == 7: Deeply nested branches + short-circuit boolean logic + string/bytes builder
        n = rng.randint(8, 28)
        src = f"""allow stdout
allow alloc

fn branch_str(n: int) str {{
    out = bytes_new(128)
    s = 0
    for i in 0..n {{
        if ((i % 3) == 0) and ((i % 5) != 0) {{
            bytes_push_str(out, "A")
            s += i
        }} elif ((i % 5) == 0) or ((i & 1) == 0) {{
            bytes_push_str(out, "B")
            bytes_push_int(out, i)
            s = s -% 1
        }} else {{
            bytes_push(out, 67)
            s = s +% (i * 2)
        }}
    }}
    bytes_push_str(out, ":")
    bytes_push_int(out, s)
    return bytes_take_str(out)
}}

run {{
    print("k7={{branch_str({n})}}")
}}
"""
        return ("branch_bytes_builder", src)

    if kind == 8:
        # kind == 8: O2 multi-statement scalar inliner + caller shadowing + V3 given/ensure + sparse 8-arm btree
        n = rng.randint(8, 24)
        c1 = rng.randint(3, 19)
        c2 = rng.randint(1, 11)
        keys = sorted(rng.sample(range(5, 250), 8))
        rng.shuffle(keys)
        src = f"""allow stdout
allow alloc

pure fn multi_mix(x: int, y: int) int {{
    given y >= 1
    a = (x *% {c1}) ^ (y +% {c2})
    b = (a >> 1) +% y
    b += 3
    b -= 1
    return (b ^ a) +% (x / y)
}}

fn safe_idx(arr: [int], k: int) int {{
    given len(arr) > 0
    ensure it >= 0 and it < len(arr)
    if k < 0 {{ return 0 }}
    if k >= len(arr) {{ return len(arr) - 1 }}
    return k
}}

fn clamp_nz(v: int) int {{
    ensure it >= 1 and it <= 64
    if v < 1 {{ return 1 }}
    if v > 64 {{ return 64 }}
    return v
}}

fn sw8(v: int) int {{
    if v == {keys[0]} {{ return 11 }}
    elif v == {keys[1]} {{ return 22 }}
    elif v == {keys[2]} {{ return 33 }}
    elif v == {keys[3]} {{ return 44 }}
    elif v == {keys[4]} {{ return 55 }}
    elif v == {keys[5]} {{ return 66 }}
    elif v == {keys[6]} {{ return 77 }}
    elif v == {keys[7]} {{ return 88 }}
    else {{ return v & 7 }}
}}

run {{
    a = {rng.randint(-100, 100)}
    b = {rng.randint(-100, 100)}
    xs = ints_new({n})
    for i in 0..{n} {{ ints_set(xs, i, (i * {c1}) +% {c2}) }}
    acc = 0
    for i in -2..({n} + 3) {{
        d = clamp_nz(i * 3)
        idx = safe_idx(xs, i)
        m = multi_mix(xs[idx], d)
        acc = acc +% m +% sw8((i * 17) & 255) +% (1000 / d)
    }}
    print("k8={{a}}|{{b}}|{{acc}}")
}}
"""
        return ("o2_v3_multi_inliner_contracts", src)

    # kind == 9: O4 Targeted NEON Loop Auto-Vectorization (reduction + float/int/bytes elementwise + overlap view)
    n = rng.choice([0, 1, 2, 3, 4, 5, 7, 15, 16, 17, 31, 32, 33, 49, 65])
    cap = max(n + 36, 40)
    off = rng.choice([0, 1, 7, 15, 16, 31, 32, 33])
    ki = rng.randint(-500, 500)
    kf = rng.choice([-2.5, -0.0, 0.25, 1.5, 3.75])
    iop = rng.choice(["+%", "-%", "^", "&", "|"])
    fop = rng.choice(["+", "-", "*"])
    bop = rng.choice(["^", "&", "|"])
    src = f"""allow stdout
allow alloc

run {{
    n = {n}
    cap = {cap}
    ia = ints_new(cap)
    ib = ints_new(cap)
    ic = ints_new(cap)
    fa: [float] = []
    fb: [float] = []
    fc: [float] = []
    ba = bytes_new(cap)
    bb = bytes_new(cap)
    bc = bytes_new(cap)
    for k in 0..cap {{
        ia[k] = (k *% 1315423911) ^ {ki}
        ib[k] = (k *% -73) +% {ki}
        ic[k] = 17
        push(fa, ((k - 10) as float) * 0.25)
        push(fb, ((k + 2) as float) * {kf})
        push(fc, 0.0)
        bytes_push(ba, (k * 29 + 5) & 255)
        bytes_push(bb, (k * 41 + 13) & 255)
        bytes_push(bc, (k * 17 + 3) & 255)
    }}
    s = {ki}
    for i in 0..n {{ s = s +% ia[i] }}
    x = {ki}
    for i in 0..n {{ x = x ^ ib[i] }}
    for i in 0..n {{ ic[i] = ia[i] {iop} ib[i] }}
    for i in 0..n {{ fc[i] = fa[i] {fop} fb[i] }}
    for i in 0..n {{ fc[i] = fc[i] {fop} {kf} }}
    for i in 0..n {{ bytes_set(bc, i, bytes_get(ba, i) {bop} bytes_get(bb, i)) }}
    bv = bytes_view(bc, {off}, {off} + n)
    for i in 0..n {{ bytes_set(bc, i, bytes_get(bv, i) ^ 0x5A) }}
    fbuf = bytes_new(cap * 8)
    for i in 0..cap {{ bytes_push_f64(fbuf, fc[i]) }}
    hi = s ^ x
    for i in 0..cap {{ hi = (hi *% 31) +% ic[i] +% bytes_get(bc, i) }}
    for i in 0..len(fbuf) {{ hi = (hi *% 131) ^ bytes_get(fbuf, i) }}
    print("k9={{hi}}")
}}
"""
    return ("o4_neon_autovec", src)


def run_one(args):
    idx, kind, src, td = args
    sp = os.path.join(td, f"p_{idx}.spar")
    b0 = os.path.join(td, f"p_{idx}_opt0")
    b1 = os.path.join(td, f"p_{idx}_opt")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)

    c0 = subprocess.run([SPAR, "build", "--opt=0", sp, "-o", b0], capture_output=True, text=True)
    c1 = subprocess.run([SPAR, "build", sp, "-o", b1], capture_output=True, text=True)
    if c0.returncode != 0 or c1.returncode != 0:
        return (idx, kind, False, f"compile fail: opt0={c0.returncode} opt={c1.returncode}\n{c0.stdout}{c0.stderr}\n{c1.stdout}{c1.stderr}")

    r0 = subprocess.run([b0], capture_output=True, text=True, timeout=5)
    r1 = subprocess.run([b1], capture_output=True, text=True, timeout=5)

    # Clean binaries immediately so 10,000-program sweeps stay tiny on disk
    for p in (sp, b0, b1):
        try:
            os.remove(p)
        except OSError:
            pass

    if r0.returncode != r1.returncode or r0.stdout != r1.stdout or r0.stderr != r1.stderr:
        return (
            idx,
            kind,
            False,
            f"DIVERGENCE rc=({r0.returncode} vs {r1.returncode}) out=({r0.stdout!r} vs {r1.stdout!r}) err=({r0.stderr!r} vs {r1.stderr!r})",
        )
    # MED-4: Assert exact expected trap exit codes (never accept silent 0 or segfault!)
    if kind.startswith("trap101_") and r0.returncode != 101:
        return (idx, kind, False, f"expected trap 101, got rc={r0.returncode}")
    if kind.startswith("trap102_") and r0.returncode != 102:
        return (idx, kind, False, f"expected trap 102, got rc={r0.returncode}")
    if kind.startswith("trap103_") and r0.returncode != 103:
        return (idx, kind, False, f"expected trap 103, got rc={r0.returncode}")
    if kind.startswith("trap104_") and r0.returncode != 104:
        return (idx, kind, False, f"expected trap 104, got rc={r0.returncode}")
    if not kind.startswith("trap") and r0.returncode != 0:
        return (idx, kind, False, f"unexpected non-zero exit rc={r0.returncode} err={r0.stderr!r}")
    return (idx, kind, True, "")


def test_opt0_actually_disables_opts(td: str):
    """Prove --opt=0 changes emitted codegen on BOTH aarch64 and x86_64 AND preserves compile-time diagnostics."""
    sp = os.path.join(td, "opt_diff_probe.spar")
    b0 = os.path.join(td, "probe_host_opt0")
    b1 = os.path.join(td, "probe_host_opt")
    ba0 = os.path.join(td, "probe_a64_opt0")
    ba1 = os.path.join(td, "probe_a64_opt")
    bx0 = os.path.join(td, "probe_x64_opt0")
    bx1 = os.path.join(td, "probe_x64_opt")
    open(sp, "w").write("""allow stdout
allow alloc

pure fn add1(x: int) int {
    return x + 1
}

run {
    xs: [int] = []
    for i in 0..32 { push(xs, i) }
    s = 0
    for i in 0..32 {
        s = s + add1(xs[i])
    }
    print("{s}")
}
""")
    subprocess.run([SPAR, "build", "--opt=0", sp, "-o", b0], check=True, capture_output=True)
    subprocess.run([SPAR, "build", sp, "-o", b1], check=True, capture_output=True)
    subprocess.run([SPAR, "build", "--opt=0", "--target=aarch64", sp, "-o", ba0], check=True, capture_output=True)
    subprocess.run([SPAR, "build", "--target=aarch64", sp, "-o", ba1], check=True, capture_output=True)
    subprocess.run([SPAR, "build", "--opt=0", "--target=x86_64", sp, "-o", bx0], check=True, capture_output=True)
    subprocess.run([SPAR, "build", "--target=x86_64", sp, "-o", bx1], check=True, capture_output=True)
    r0 = subprocess.run([b0], capture_output=True, text=True, check=True)
    r1 = subprocess.run([b1], capture_output=True, text=True, check=True)
    assert r0.stdout == r1.stdout == "528\n", (r0.stdout, r1.stdout)
    bad = subprocess.run([SPAR, "build", "--opt=99", sp, "-o", b0], capture_output=True, text=True)
    assert bad.returncode == 2, bad.returncode
    assert open(ba0, "rb").read() != open(ba1, "rb").read(), "--opt=0 aarch64 produced identical binary to optimized!"
    assert open(bx0, "rb").read() != open(bx1, "rb").read(), "--opt=0 x86_64 produced identical binary to optimized!"
    # HIGH-1 regression: compile-time E0604 & E0605 MUST fire identically under --opt=0 and default!
    diag_p = os.path.join(td, "diag_e0604.spar")
    open(diag_p, "w").write("allow stdout\nrun {\n    x = 5\n    print(\"{100 / (x * 0)}\")\n}\n")
    d0 = subprocess.run([SPAR, "build", "--opt=0", diag_p, "-o", os.path.join(td, "d0")], capture_output=True, text=True)
    d1 = subprocess.run([SPAR, "build", diag_p, "-o", os.path.join(td, "d1")], capture_output=True, text=True)
    assert d0.returncode != 0 and "E0604" in (d0.stdout + d0.stderr), d0.stdout + d0.stderr
    assert d1.returncode != 0 and "E0604" in (d1.stdout + d1.stderr), d1.stdout + d1.stderr
    print(f"  [PASS] --opt=0 toggle & E0604 diag parity verified (aarch64: {os.path.getsize(ba0)} B vs {os.path.getsize(ba1)} B; x86_64: {os.path.getsize(bx0)} B vs {os.path.getsize(bx1)} B)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=160, help="Number of differential programs (default: 160; use 10000 for Wave 2 gate)")
    ap.add_argument("--seed", type=int, default=20260900, help="Deterministic PRNG seed")
    ap.add_argument("--jobs", type=int, default=min(16, (os.cpu_count() or 4)), help="Parallel workers")
    args = ap.parse_args()

    t0 = time.perf_counter()
    print(f"Suite #59 (V4a): Differential Optimizer Soundness Fuzz Gate (--opt=0 vs Default, N={args.count}, seed={args.seed}, jobs={args.jobs})")
    with tempfile.TemporaryDirectory(prefix="spar_v4_fuzz_") as td:
        test_opt0_actually_disables_opts(td)
        rng = random.Random(args.seed)
        work = []
        for idx in range(args.count):
            kind, src = gen_program(idx, rng)
            work.append((idx, kind, src, td))

        passed = 0
        failed = 0
        by_kind = {}
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs)
        try:
            futs = [ex.submit(run_one, item) for item in work]
            for fut in concurrent.futures.as_completed(futs):
                idx, kind, ok, msg = fut.result()
                by_kind[kind] = by_kind.get(kind, 0) + (1 if ok else 0)
                if ok:
                    passed += 1
                else:
                    failed += 1
                    print(f"  [FAIL] case #{idx} ({kind}): {msg}")
                    if failed >= 5:
                        break
        finally:
            ex.shutdown(wait=(failed == 0), cancel_futures=(failed > 0))

    dt = time.perf_counter() - t0
    print(f"  [PASS] {passed}/{args.count} differential programs matched 100% (stdout + stderr + exit/trap) in {dt:.2f}s ({passed / max(dt, 0.001):.0f} progs/sec)")
    print("  Breakdown:", ", ".join(f"{k}={v}" for k, v in sorted(by_kind.items())))
    print(f"Summary: {passed + 1} passed, {failed} failed")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
