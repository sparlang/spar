#!/usr/bin/env python3
"""Comprehensive Zero-C SIMD f64 / Tensor Builtins Test Suite (Track A).

Verifies all 6 tree-shaken Zero-C SIMD builtins across all 4 targets:
  - f64_dot(a: [float], a_off: int, b: [float], b_off: int, n: int) float
  - f64_l2_sq(a: [float], a_off: int, b: [float], b_off: int, n: int) float
  - f64_axpy(y: [float], y_off: int, x: [float], x_off: int, alpha: float, n: int)
  - f64_gemm(a: [float], b: [float], c: [float], m: int, k: int, n: int,
             trans_a: int, trans_b: int, accum: int)
  - tensor_dot_row(t_a: Tensor, row_a: int, t_b: Tensor, row_b: int) float
  - tensor_l2_sq_row(t_a: Tensor, row_a: int, t_b: Tensor, row_b: int) float

Tests:
  1. Exact numerical accuracy across every SIMD/tail alignment length:
     0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 63, 64, 65, 257 + non-zero offsets.
  2. All 4 f64_gemm transpose modes (NN, NT, TN, TT) with accum=0 and accum=1,
     non-square shapes, k=0 zeroing, m=0/n=0 early exit, a==b aliasing, sentinels.
  3. tensor_dot_row & tensor_l2_sq_row across multi-row Tensors & column widths.
  4. Upfront O(1) overflow-safe bounds & aliasing traps (trap 103) — 20 edge cases!
  5. Compile-time E0301, E0311, E0402, E0407, E0501, E0503 on both aarch64 & x86_64,
     plus 0-allow pure fn & parallel { ... } acceptance.
  6. 4-target cross-compile (aarch64, x86_64, macos-arm64, windows-x86_64),
     exact binary floors, W^X, 0 svc #0 on macOS, AArch64 NEON fmla verification,
     and libLLVM 0-invalid disassembly of x86_64 ELF64 + Windows PE32+ (AVX2/FMA + SSE2).
"""

import ctypes
import glob
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def run_cmd(args, cwd=ROOT, timeout=30):
    return subprocess.run(args, cwd=cwd, capture_output=True, timeout=timeout)


def write_file(td: str, name: str, content: str) -> str:
    p = os.path.join(td, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(content)
    return p


def build_and_run(td: str, name: str, src: str, flags=None):
    sp = write_file(td, f"{name}.spar", src)
    bp = os.path.join(td, name)
    cmd = [SPAR_BIN, "build", sp] + (flags or []) + ["-o", bp]
    rb = run_cmd(cmd)
    assert rb.returncode == 0, f"build failed for {name}:\n{rb.stdout.decode()}\n{rb.stderr.decode()}"
    rr = run_cmd([bp])
    return rb, rr, bp


def check_expect_err(td: str, name: str, src: str, err_code: str):
    sp = write_file(td, f"{name}.spar", src)
    for tgt in ("aarch64", "x86_64"):
        r = run_cmd([SPAR_BIN, "check", f"--target={tgt}", sp])
        out = r.stdout.decode() + r.stderr.decode()
        assert r.returncode != 0, f"expected {err_code} on check {tgt} for {name}, but succeeded:\n{out}"
        assert err_code in out, f"expected {err_code} on check {tgt} for {name}, got:\n{out}"
        ob = os.path.join(td, f"err_{name}_{tgt}")
        rb = run_cmd([SPAR_BIN, "build", f"--target={tgt}", sp, "-o", ob])
        bout = rb.stdout.decode() + rb.stderr.decode()
        assert rb.returncode != 0, f"expected {err_code} on build {tgt} for {name}, but succeeded:\n{bout}"
        assert err_code in bout, f"expected {err_code} on build {tgt} for {name}, got:\n{bout}"


def check_expect_ok(td: str, name: str, src: str):
    sp = write_file(td, f"{name}.spar", src)
    for tgt in ("aarch64", "x86_64"):
        r = run_cmd([SPAR_BIN, "check", f"--target={tgt}", sp])
        out = r.stdout.decode() + r.stderr.decode()
        assert r.returncode == 0, f"expected OK on check {tgt} for {name}, failed:\n{out}"
        ob = os.path.join(td, f"ok_{name}_{tgt}")
        rb = run_cmd([SPAR_BIN, "build", f"--target={tgt}", sp, "-o", ob])
        bout = rb.stdout.decode() + rb.stderr.decode()
        assert rb.returncode == 0, f"expected OK on build {tgt} for {name}, failed:\n{bout}"


def load_llvm():
    libs = sorted(glob.glob("/lib/*/libLLVM*.so*") + glob.glob("/usr/lib/*/libLLVM*.so*"), reverse=True)
    if not libs:
        return None
    llvm = ctypes.CDLL(libs[0])
    llvm.LLVMInitializeX86TargetInfo()
    llvm.LLVMInitializeX86TargetMC()
    llvm.LLVMInitializeX86Disassembler()
    llvm.LLVMInitializeAArch64TargetInfo()
    llvm.LLVMInitializeAArch64TargetMC()
    llvm.LLVMInitializeAArch64Disassembler()
    llvm.LLVMCreateDisasm.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    llvm.LLVMCreateDisasm.restype = ctypes.c_void_p
    llvm.LLVMDisasmInstruction.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t
    ]
    llvm.LLVMDisasmInstruction.restype = ctypes.c_size_t
    return llvm


def disasm_region(llvm, triple: bytes, data: bytes, base_addr: int, align4: bool = False):
    dc = llvm.LLVMCreateDisasm(triple, None, 0, None, None)
    buf = ctypes.create_string_buffer(256)
    insns = []
    off = 0
    while off < len(data):
        n = llvm.LLVMDisasmInstruction(dc, data[off:], len(data) - off, base_addr + off, buf, 256)
        assert n > 0, f"invalid insn for {triple.decode()} at +{hex(off)}: {data[off:off+8].hex()}"
        if align4:
            assert n == 4
        insns.append(buf.value.decode().strip())
        off += n
    return insns


# =============================================================================
# 1. f64_dot & f64_l2_sq: All Tail Lengths (0..257), Offsets, Pure fn (0 allow)
# =============================================================================

def test_1_dot_l2_lengths_and_offsets(td: str):
    src = """
allow stdout
allow alloc

fn make_vec_a(n: int) [float] {
    xs: [float] = []
    for i in 0..n {
        v = ((((i * 7 + 3) % 29) - 14) as float) * 0.25
        push(xs, v)
    }
    return xs
}

fn make_vec_b(n: int) [float] {
    xs: [float] = []
    for i in 0..n {
        v = ((((i * 11 + 5) % 31) - 15) as float) * 0.125
        push(xs, v)
    }
    return xs
}

pure fn ref_dot(a: [float], ao: int, b: [float], bo: int, n: int) float {
    s = 0.0
    for i in 0..n {
        s = s + a[ao + i] * b[bo + i]
    }
    return s
}

pure fn ref_l2(a: [float], ao: int, b: [float], bo: int, n: int) float {
    s = 0.0
    for i in 0..n {
        d = a[ao + i] - b[bo + i]
        s = s + d * d
    }
    return s
}

pure fn verify_pair_pure(a: [float], ao: int, b: [float], bo: int, n: int) int {
    gd = f64_dot(a, ao, b, bo, n)
    rd = ref_dot(a, ao, b, bo, n)
    if f64_abs(gd - rd) > 0.0000000001 { return 1 }
    gl = f64_l2_sq(a, ao, b, bo, n)
    rl = ref_l2(a, ao, b, bo, n)
    if f64_abs(gl - rl) > 0.0000000001 { return 2 }
    if f64_l2_sq(a, ao, a, ao, n) != 0.0 { return 3 }
    ds = f64_dot(a, ao, a, ao, n)
    rs = ref_dot(a, ao, a, ao, n)
    if f64_abs(ds - rs) > 0.0000000001 { return 4 }
    return 0
}

fn check_all_dot_l2() int {
    lens = [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 63, 64, 65, 257]
    a = make_vec_a(300)
    b = make_vec_b(300)

    for li in 0..len(lens) {
        n = lens[li]
        r0 = verify_pair_pure(a, 0, b, 0, n)
        if r0 != 0 { return 100 + li * 10 + r0 }
        ao = (li * 3 + 1) % 19
        bo = (li * 5 + 2) % 23
        r1 = verify_pair_pure(a, ao, b, bo, n)
        if r1 != 0 { return 400 + li * 10 + r1 }
    }

    # Exact end-of-slice empty range (off == len, n == 0)
    if f64_dot(a, 300, b, 300, 0) != 0.0 { return 701 }
    if f64_l2_sq(a, 300, b, 300, 0) != 0.0 { return 702 }

    # Empty list (len == 0)
    empty: [float] = []
    if f64_dot(empty, 0, empty, 0, 0) != 0.0 { return 703 }
    if f64_l2_sq(empty, 0, empty, 0, 0) != 0.0 { return 704 }

    return 0
}

run {
    print(check_all_dot_l2())
}
"""
    _, rr, _ = build_and_run(td, "dot_l2_all", src)
    assert rr.returncode == 0, f"dot_l2_all failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "0", f"dot_l2_all returned {rr.stdout.decode().strip()}"
    return "16 tail lengths (0..257) x zero/unaligned offsets x self-alias x empty slices in pure fn"


# =============================================================================
# 2. f64_axpy: All Tail Lengths, Param Mutation, Sentinels, 0 allow
# =============================================================================

def test_2_axpy_lengths_offsets_and_sentinels(td: str):
    src = """
allow stdout
allow alloc

fn axpy_param_helper(y: [float], yo: int, x: [float], xo: int, alpha: float, n: int) {
    # Non-pure fn mutating [float] parameter (0 allow!)
    f64_axpy(y, yo, x, xo, alpha, n)
}

fn run_tests() int {
    lens = [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 63, 64, 65, 257]
    for li in 0..len(lens) {
        n = lens[li]
        yo = (li % 5) + 1
        xo = (li % 7) + 1
        sz = n + 16
        y: [float] = []
        yref: [float] = []
        x: [float] = []
        for i in 0..sz {
            yv = ((i * 3 - 10) as float) * 0.5
            xv = ((i * 5 + 1) as float) * 0.25
            push(y, yv)
            push(yref, yv)
            push(x, xv)
        }
        alpha = -1.75
        if (li % 2) == 0 { alpha = 2.375 }
        axpy_param_helper(y, yo, x, xo, alpha, n)
        for i in 0..n {
            yref[yo + i] = yref[yo + i] + alpha * x[xo + i]
        }
        # Check EVERY element including sentinels before yo and after yo+n!
        for i in 0..sz {
            if f64_abs(y[i] - yref[i]) > 0.0000000001 { return 1000 + li * 10 + (i % 10) }
        }
    }

    # Same-buffer disjoint slices (y_off=0, x_off=8, n=8) & reverse (y_off=8, x_off=0, n=8)
    buf16: [float] = []
    for i in 0..16 {
        push(buf16, (i + 1) as float)
    }
    f64_axpy(buf16, 0, buf16, 8, 2.0, 8)
    for i in 0..8 {
        exp = ((i + 1) as float) + 2.0 * ((i + 9) as float)
        if f64_abs(buf16[i] - exp) > 0.0000000001 { return 801 }
        if f64_abs(buf16[8 + i] - ((i + 9) as float)) > 0.0000000001 { return 802 }
    }
    f64_axpy(buf16, 8, buf16, 0, 0.5, 8)
    for i in 0..8 {
        lo_v = ((i + 1) as float) + 2.0 * ((i + 9) as float)
        exp_hi = ((i + 9) as float) + 0.5 * lo_v
        if f64_abs(buf16[8 + i] - exp_hi) > 0.0000000001 { return 803 }
    }
    # Exact self-scaling (y_off=2, x_off=2, n=6) is ALLOWED and deterministic across all ISAs!
    bufs: [float] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]
    f64_axpy(bufs, 2, bufs, 2, 1.5, 6)
    if f64_abs(bufs[1] - 2.0) > 0.0000000001 or f64_abs(bufs[8] - 9.0) > 0.0000000001 { return 804 }
    for i in 0..6 {
        exp_s = ((i + 3) as float) * 2.5
        if f64_abs(bufs[2 + i] - exp_s) > 0.0000000001 { return 805 }
    }
    # n == 0 with differing offsets in same buffer is a no-op (ALLOWED, diff=1 >= n=0)
    f64_axpy(bufs, 1, bufs, 0, 3.0, 0)
    if f64_abs(bufs[1] - 2.0) > 0.0000000001 { return 806 }
    return 0
}

run {
    print(run_tests())
}
"""
    _, rr, _ = build_and_run(td, "axpy_all", src)
    assert rr.returncode == 0, f"axpy_all failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "0", f"axpy_all returned {rr.stdout.decode().strip()}"
    return "16 tail lengths (0..257) + param mutation + sentinel guard + same-buffer slices"


# =============================================================================
# 3. f64_gemm: All 4 Transpose Modes (NN/NT/TN/TT), accum=0/1, Non-Square, k=0
# =============================================================================

def test_3_gemm_all_modes_and_shapes(td: str):
    src = """
allow stdout
allow alloc

fn make_mat(sz: int, seed: int) [float] {
    xs: [float] = []
    for i in 0..sz {
        v = ((((i * seed + 7) % 23) - 11) as float) * 0.25
        push(xs, v)
    }
    return xs
}

fn ref_gemm(a: [float], b: [float], c: [float], m: int, k: int, n: int, ta: int, tb: int, acc: int) {
    if acc == 0 {
        for idx in 0..(m * n) {
            c[idx] = 0.0
        }
    }
    for i in 0..m {
        for j in 0..n {
            s = 0.0
            for p in 0..k {
                av = 0.0
                if ta == 0 { av = a[i * k + p] } else { av = a[p * m + i] }
                bv = 0.0
                if tb == 0 { bv = b[p * n + j] } else { bv = b[j * k + p] }
                s = s + av * bv
            }
            c[i * n + j] = c[i * n + j] + s
        }
    }
}

fn check_shape(m: int, k: int, n: int, tag: int) int {
    a = make_mat(m * k + 3, 5)
    b = make_mat(k * n + 3, 13)
    for ta in 0..2 {
        for tb in 0..2 {
            for acc in 0..2 {
                c = make_mat(m * n + 4, 17)
                cref = make_mat(m * n + 4, 17)
                # Use non-1 truthy values for flags on acc==1 to verify !=0 normalization
                ta_arg = ta
                tb_arg = tb
                acc_arg = acc
                if acc == 1 {
                    ta_arg = ta * 3
                    tb_arg = tb * -2
                    acc_arg = 9
                }
                f64_gemm(a, b, c, m, k, n, ta_arg, tb_arg, acc_arg)
                ref_gemm(a, b, cref, m, k, n, ta, tb, acc)
                for idx in 0..(m * n + 4) {
                    if f64_abs(c[idx] - cref[idx]) > 0.000000001 {
                        return tag * 100 + ta * 10 + tb * 2 + acc
                    }
                }
            }
        }
    }
    return 0
}

fn run_gemm_suite() int {
    r = check_shape(3, 5, 7, 1)
    if r != 0 { return r }
    r = check_shape(1, 17, 1, 2)
    if r != 0 { return r }
    r = check_shape(16, 32, 12, 3)
    if r != 0 { return r }
    r = check_shape(7, 9, 11, 4)
    if r != 0 { return r }
    r = check_shape(1, 1, 1, 5)
    if r != 0 { return r }
    r = check_shape(5, 1, 6, 6)
    if r != 0 { return r }
    # k == 0: accum==0 MUST zero C[0..m*n], accum==1 MUST preserve C, sentinels untouched!
    r = check_shape(4, 0, 5, 7)
    if r != 0 { return r }
    # m == 0 and n == 0: early return, sentinels untouched!
    r = check_shape(0, 5, 4, 8)
    if r != 0 { return r }
    r = check_shape(4, 5, 0, 9)
    if r != 0 { return r }

    # a == b aliasing is ALLOWED (A @ A^T): 4x9 @ 9x4
    a = make_mat(36, 7)
    c = make_mat(16, 3)
    cref = make_mat(16, 3)
    f64_gemm(a, a, c, 4, 9, 4, 0, 1, 0)
    ref_gemm(a, a, cref, 4, 9, 4, 0, 1, 0)
    for i in 0..16 {
        if f64_abs(c[i] - cref[i]) > 0.000000001 { return 901 }
    }
    return 0
}

run {
    print(run_gemm_suite())
}
"""
    _, rr, _ = build_and_run(td, "gemm_all", src)
    assert rr.returncode == 0, f"gemm_all failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "0", f"gemm_all returned {rr.stdout.decode().strip()}"
    return "NN/NT/TN/TT x accum=0/1 x 9 shapes (3x5x7, 1x17x1, 16x32x12, k=0 zero, m/n=0, A@A^T)"


# =============================================================================
# 4. tensor_dot_row & tensor_l2_sq_row: Multi-Row Tensors, Pure fn (0 allow)
# =============================================================================

def test_4_tensor_row_reduce(td: str):
    src = """
allow stdout
allow alloc

pure fn check_rows_pure(vecs: Tensor, q: Tensor, r1: int, r2: int, cols: int) int {
    gd = tensor_dot_row(vecs, r1, q, r2)
    gl = tensor_l2_sq_row(vecs, r1, q, r2)
    rd = 0.0
    rl = 0.0
    for c in 0..cols {
        va = tensor_get(vecs, r1, c)
        vb = tensor_get(q, r2, c)
        rd = rd + va * vb
        d = va - vb
        rl = rl + d * d
    }
    if f64_abs(gd - rd) > 0.0000000001 { return 1 }
    if f64_abs(gl - rl) > 0.0000000001 { return 2 }
    if tensor_l2_sq_row(vecs, r1, vecs, r1) != 0.0 { return 3 }
    return 0
}

fn run_tensor_tests() int {
    widths = [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 63, 64, 65, 128]
    for wi in 0..len(widths) {
        cols = widths[wi]
        vecs = tensor_zeros(5, cols)
        q = tensor_zeros(3, cols)
        for r in 0..5 {
            for c in 0..cols {
                tensor_set(vecs, r, c, ((((r * 13 + c * 7 + 1) % 29) - 14) as float) * 0.25)
            }
        }
        for r in 0..3 {
            for c in 0..cols {
                tensor_set(q, r, c, ((((r * 17 + c * 5 + 3) % 23) - 11) as float) * 0.125)
            }
        }
        for r1 in 0..5 {
            for r2 in 0..3 {
                rc = check_rows_pure(vecs, q, r1, r2, cols)
                if rc != 0 { return wi * 100 + r1 * 10 + rc }
            }
        }
        # Same-tensor cross-row distance
        rc2 = check_rows_pure(vecs, vecs, 0, 4, cols)
        if rc2 != 0 { return 9000 + wi }
        tensor_free(vecs)
        tensor_free(q)
    }
    return 0
}

run {
    print(run_tensor_tests())
}
"""
    _, rr, _ = build_and_run(td, "tensor_row_all", src)
    assert rr.returncode == 0, f"tensor_row_all failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "0", f"tensor_row_all returned {rr.stdout.decode().strip()}"
    return "16 col widths (0..128) x multi-row Tensors + same-Tensor rows inside pure fn"


# =============================================================================
# 5. Runtime O(1) Bounds, Overflow & Aliasing Traps (trap 103)
# =============================================================================

def test_5_runtime_traps_103(td: str):
    cases = [
        ("dot_neg_n", "a = [1.0, 2.0]\n_ = f64_dot(a, 0, a, 0, -1)"),
        ("dot_neg_aoff", "a = [1.0, 2.0]\n_ = f64_dot(a, -1, a, 0, 0)"),
        ("dot_neg_boff", "a = [1.0, 2.0]\n_ = f64_dot(a, 0, a, -1, 0)"),
        ("dot_aoff_gt_len_n0", "a = [1.0, 2.0]\n_ = f64_dot(a, 3, a, 0, 0)"),
        ("dot_a_oob", "a = [1.0, 2.0]\n_ = f64_dot(a, 1, a, 0, 2)"),
        ("dot_b_oob", "a = [1.0, 2.0, 3.0]\nb = [1.0]\n_ = f64_dot(a, 0, b, 0, 2)"),
        ("dot_off_n_ovf1", "a = [1.0, 2.0]\n_ = f64_dot(a, 1, a, 0, 9223372036854775807)"),
        ("dot_off_n_ovf2", "a = [1.0, 2.0]\n_ = f64_dot(a, 9223372036854775807, a, 0, 1)"),
        ("l2_neg_n", "a = [1.0, 2.0]\n_ = f64_l2_sq(a, 0, a, 0, -2)"),
        ("l2_b_oob", "a = [1.0, 2.0]\nb = [1.0]\n_ = f64_l2_sq(a, 0, b, 1, 1)"),
        ("axpy_neg_n", "a = [1.0, 2.0]\nf64_axpy(a, 0, a, 0, 1.0, -1)"),
        ("axpy_y_oob", "a = [1.0, 2.0]\nf64_axpy(a, 1, a, 0, 1.0, 2)"),
        ("axpy_neg_xoff", "a = [1.0, 2.0]\nf64_axpy(a, 0, a, -1, 1.0, 1)"),
        ("axpy_overlap_pos", "a = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]\nf64_axpy(a, 1, a, 0, 2.0, 8)"),
        ("axpy_overlap_neg", "a = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]\nf64_axpy(a, 0, a, 1, 2.0, 8)"),
        ("axpy_overlap_edge_pos", "a = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0]\nf64_axpy(a, 7, a, 0, 2.0, 8)"),
        ("axpy_overlap_edge_neg", "a = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0]\nf64_axpy(a, 0, a, 7, 2.0, 8)"),
        ("gemm_alias_ca", "a = [1.0, 2.0, 3.0, 4.0]\nb = [1.0, 2.0, 3.0, 4.0]\nf64_gemm(a, b, a, 2, 2, 2, 0, 0, 0)"),
        ("gemm_alias_cb", "a = [1.0, 2.0, 3.0, 4.0]\nb = [1.0, 2.0, 3.0, 4.0]\nf64_gemm(a, b, b, 2, 2, 2, 0, 0, 0)"),
        ("gemm_neg_m", "a = [1.0]\nb = [1.0]\nc = [1.0]\nf64_gemm(a, b, c, -1, 1, 1, 0, 0, 0)"),
        ("gemm_neg_k", "a = [1.0]\nb = [1.0]\nc = [1.0]\nf64_gemm(a, b, c, 1, -1, 1, 0, 0, 0)"),
        ("gemm_neg_n", "a = [1.0]\nb = [1.0]\nc = [1.0]\nf64_gemm(a, b, c, 1, 1, -1, 0, 0, 0)"),
        ("gemm_a_short", "a = [1.0, 2.0]\nb = [1.0, 2.0, 3.0, 4.0]\nc = [1.0, 2.0, 3.0, 4.0]\nf64_gemm(a, b, c, 2, 2, 2, 0, 0, 0)"),
        ("gemm_ovf_hi", "a = [1.0]\nb = [1.0]\nc = [1.0]\nf64_gemm(a, b, c, 1099511627776, 1099511627776, 0, 0, 0, 0)"),
        ("gemm_ovf_sign", "a = [1.0]\nb = [1.0]\nc = [1.0]\nf64_gemm(a, b, c, 4294967296, 2147483648, 0, 0, 0, 0)"),
        ("trow_neg_ra", "t = tensor_zeros(2, 4)\n_ = tensor_dot_row(t, -1, t, 0)"),
        ("trow_oob_ra", "t = tensor_zeros(2, 4)\n_ = tensor_dot_row(t, 2, t, 0)"),
        ("trow_oob_rb", "t = tensor_zeros(2, 4)\n_ = tensor_l2_sq_row(t, 0, t, 2)"),
        ("trow_col_mismatch", "t1 = tensor_zeros(2, 4)\nt2 = tensor_zeros(2, 5)\n_ = tensor_dot_row(t1, 0, t2, 0)"),
    ]
    null_helpers = (
        "fn null_floats(f: bool) [float] {\n  if f { return [1.0] }\n}\n"
        "fn null_tensor(f: bool) Tensor {\n  if f { return tensor_zeros(1, 1) }\n}\n"
    )
    null_cases = [
        ("dot_null_a_n0", "z = null_floats(false)\na = [1.0]\n_ = f64_dot(z, 0, a, 0, 0)"),
        ("dot_null_b_n0", "z = null_floats(false)\na = [1.0]\n_ = f64_dot(a, 0, z, 0, 0)"),
        ("l2_null_a_n0", "z = null_floats(false)\na = [1.0]\n_ = f64_l2_sq(z, 0, a, 0, 0)"),
        ("l2_null_b_n0", "z = null_floats(false)\na = [1.0]\n_ = f64_l2_sq(a, 0, z, 0, 0)"),
        ("axpy_null_y_n0", "z = null_floats(false)\na = [1.0]\nf64_axpy(z, 0, a, 0, 1.0, 0)"),
        ("axpy_null_x_n0", "z = null_floats(false)\na = [1.0]\nf64_axpy(a, 0, z, 0, 1.0, 0)"),
        ("gemm_null_a_m0", "z = null_floats(false)\nb = [1.0]\nc = [1.0]\nf64_gemm(z, b, c, 0, 1, 1, 0, 0, 0)"),
        ("gemm_null_b_m0", "z = null_floats(false)\na = [1.0]\nc = [1.0]\nf64_gemm(a, z, c, 0, 1, 1, 0, 0, 0)"),
        ("gemm_null_c_n0", "z = null_floats(false)\na = [1.0]\nb = [1.0]\nf64_gemm(a, b, z, 1, 1, 0, 0, 0, 0)"),
        ("trow_null_a", "zt = null_tensor(false)\nt = tensor_zeros(1, 2)\n_ = tensor_dot_row(zt, 0, t, 0)"),
        ("trow_null_b", "zt = null_tensor(false)\nt = tensor_zeros(1, 2)\n_ = tensor_l2_sq_row(t, 0, zt, 0)"),
    ]
    for cname, body in cases:
        src = f"allow alloc\nrun {{\n{body}\n}}\n"
        _, rr, _ = build_and_run(td, f"trap_{cname}", src)
        assert rr.returncode == 103, f"expected trap 103 for {cname}, got rc={rr.returncode} err={rr.stderr.decode()}"
    for cname, body in null_cases:
        src = f"allow alloc\n{null_helpers}run {{\n{body}\n}}\n"
        _, rr, _ = build_and_run(td, f"trap_{cname}", src)
        assert rr.returncode == 103, f"expected trap 103 for {cname}, got rc={rr.returncode} err={rr.stderr.decode()}"
    total = len(cases) + len(null_cases)
    return f"{total}/{total} runtime trap 103 cases verified (bounds, 64-bit overflow, AXPY partial overlap, NULL [float]/Tensor, GEMM aliasing)"


# =============================================================================
# 6. Compile-Time Safety Checks (E0301, E0311, E0402, E0407, E0501, E0503, 0 allow)
# =============================================================================

def test_6_compile_time_safety_both_targets(td: str):
    # E0301 type checks
    check_expect_err(td, "e301_dot_int_list", "fn f(a: [int], b: [float]) float { return f64_dot(a, 0, b, 0, 1) }\nrun { }\n", "E0301")
    check_expect_err(td, "e301_dot_float_n", "fn f(a: [float], b: [float]) float { return f64_dot(a, 0, b, 0, 1.0) }\nrun { }\n", "E0301")
    check_expect_err(td, "e301_axpy_int_alpha", "fn f(y: [float], x: [float]) { f64_axpy(y, 0, x, 0, 2, 1) }\nrun { }\n", "E0301")
    check_expect_err(td, "e301_gemm_bad_c", "fn f(a: [float], b: [float], c: [int]) { f64_gemm(a, b, c, 1, 1, 1, 0, 0, 0) }\nrun { }\n", "E0301")
    check_expect_err(td, "e301_trow_str", 'fn f(t: Tensor) float { return tensor_dot_row("bad", 0, t, 0) }\nrun { }\n', "E0301")

    # E0311 arity checks
    check_expect_err(td, "e311_dot", "fn f(a: [float], b: [float]) float { return f64_dot(a, 0, b, 0) }\nrun { }\n", "E0311")
    check_expect_err(td, "e311_l2", "fn f(a: [float], b: [float]) float { return f64_l2_sq(a, 0, b, 0, 1, 2) }\nrun { }\n", "E0311")
    check_expect_err(td, "e311_axpy", "fn f(y: [float], x: [float]) { f64_axpy(y, 0, x, 0, 1.0) }\nrun { }\n", "E0311")
    check_expect_err(td, "e311_gemm", "fn f(a: [float], b: [float], c: [float]) { f64_gemm(a, b, c, 1, 1, 1, 0, 0) }\nrun { }\n", "E0311")
    check_expect_err(td, "e311_trow", "fn f(t: Tensor) float { return tensor_dot_row(t, 0, t) }\nrun { }\n", "E0311")

    # E0402 pure fn rejects f64_axpy & f64_gemm (directly and transitively!)
    check_expect_err(td, "e402_axpy_pure", "pure fn f(y: [float], x: [float]) { f64_axpy(y, 0, x, 0, 1.0, 1) }\nrun { }\n", "E0402")
    check_expect_err(td, "e402_gemm_pure", "pure fn f(a: [float], b: [float], c: [float]) { f64_gemm(a, b, c, 1, 1, 1, 0, 0, 0) }\nrun { }\n", "E0402")
    check_expect_err(td, "e402_axpy_trans", "fn h(y: [float], x: [float]) { f64_axpy(y, 0, x, 0, 1.0, 1) }\npure fn f(y: [float], x: [float]) { h(y, x) }\nrun { }\n", "E0402")

    # E0501 read-only param mutation in pure fn
    check_expect_err(td, "e501_axpy_param", "pure fn f(y: [float], x: [float]) { f64_axpy(y, 0, x, 0, 1.0, 1) }\nrun { }\n", "E0501")
    check_expect_err(td, "e501_gemm_param", "pure fn f(a: [float], b: [float], c: [float]) { f64_gemm(a, b, c, 1, 1, 1, 0, 0, 0) }\nrun { }\n", "E0501")

    # E0407 Secret rejection
    check_expect_err(td, "e407_dot", "fn f(s: Secret, b: [float]) float { return f64_dot(s, 0, b, 0, 1) }\nrun { }\n", "E0407")
    check_expect_err(td, "e407_axpy", "fn f(y: [float], x: [float], s: Secret) { f64_axpy(y, 0, x, 0, s, 1) }\nrun { }\n", "E0407")
    check_expect_err(td, "e407_gemm", "fn f(a: [float], b: [float], c: [float], s: Secret) { f64_gemm(a, b, c, s, 1, 1, 0, 0, 0) }\nrun { }\n", "E0407")
    check_expect_err(td, "e407_trow", "fn f(s: Secret, t: Tensor) float { return tensor_l2_sq_row(s, 0, t, 0) }\nrun { }\n", "E0407")

    # E0503 parallel block rejection for mutating f64_axpy / f64_gemm (direct and via helper fn!)
    check_expect_err(td, "e503_axpy", "allow alloc\nrun {\n  y = [1.0, 2.0]\n  x = [3.0, 4.0]\n  parallel {\n    r1 = f64_axpy(y, 0, x, 0, 1.0, 2)\n    r2 = f64_dot(x, 0, x, 0, 2)\n  }\n}\n", "E0503")
    check_expect_err(td, "e503_gemm", "allow alloc\nrun {\n  a = [1.0]\n  b = [2.0]\n  c = [0.0]\n  parallel {\n    r1 = f64_gemm(a, b, c, 1, 1, 1, 0, 0, 0)\n    r2 = f64_dot(a, 0, b, 0, 1)\n  }\n}\n", "E0503")
    check_expect_err(td, "e503_axpy_fn_b0", "allow alloc\nfn do_axpy(y: [float], x: [float]) int { f64_axpy(y, 0, x, 0, 1.0, 2)\n return 0 }\nrun {\n  y = [1.0, 2.0]\n  x = [3.0, 4.0]\n  parallel {\n    r1 = do_axpy(y, x)\n    r2 = f64_dot(x, 0, x, 0, 2)\n  }\n}\n", "E0503")
    check_expect_err(td, "e503_gemm_fn_3arg", "allow alloc\nfn do_gemm(a: [float], b: [float], c: [float]) int { f64_gemm(a, b, c, 1, 1, 1, 0, 0, 0)\n return 0 }\nrun {\n  a = [1.0]\n  b = [2.0]\n  c = [0.0]\n  parallel {\n    r1 = f64_dot(a, 0, b, 0, 1)\n    r2 = do_gemm(a, b, c)\n  }\n}\n", "E0503")
    check_expect_err(td, "e503_gemm_fn_b0", "allow alloc\nfn do_gemm(a: [float], b: [float], c: [float]) int { f64_gemm(a, b, c, 1, 1, 1, 0, 0, 0)\n return 0 }\nrun {\n  a = [1.0]\n  b = [2.0]\n  c = [0.0]\n  parallel {\n    r1 = do_gemm(a, b, c)\n    r2 = f64_dot(a, 0, b, 0, 1)\n  }\n}\n", "E0503")

    # 0-allow acceptance: pure reads in pure fn & parallel, and mutating f64_axpy/f64_gemm in non-pure fn with 0 allow!
    check_expect_ok(td, "ok_zero_allow", """
pure fn pure_reads(a: [float], b: [float], t: Tensor) float {
    d1 = f64_dot(a, 0, b, 0, 4)
    d2 = f64_l2_sq(a, 0, b, 0, 4)
    d3 = tensor_dot_row(t, 0, t, 0)
    d4 = tensor_l2_sq_row(t, 0, t, 0)
    return d1 + d2 + d3 + d4
}

fn impure_zero_allow(a: [float], b: [float], c: [float]) {
    f64_axpy(c, 0, a, 0, 2.0, 4)
    f64_gemm(a, b, c, 2, 2, 2, 0, 0, 1)
}

run { }
""")
    return "23 compile-time error checks (E0301/E0311/E0402/E0407/E0501/E0503) + 0-allow acceptance on check & build (a64+x64)"


# =============================================================================
# 7. 4-Target Cross-Compile, Disassembly Audit (NEON + AVX2/FMA + SSE2) & Floors
# =============================================================================

def test_7_four_target_cross_compile_and_disasm(td: str):
    all_simd_src = """
allow stdout
allow alloc

pure fn calc_pure(a: [float], b: [float], t: Tensor) float {
    return f64_dot(a, 0, b, 0, 8) + f64_l2_sq(a, 0, b, 0, 8) + tensor_dot_row(t, 0, t, 1) + tensor_l2_sq_row(t, 0, t, 1)
}

run {
    a = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]
    b = [8.0, 7.0, 6.0, 5.0, 4.0, 3.0, 2.0, 1.0]
    c = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    f64_axpy(c, 0, a, 0, 2.5, 8)
    f64_gemm(a, b, c, 2, 4, 2, 0, 0, 0)
    t = tensor_zeros(2, 8)
    r = calc_pure(a, b, t) + c[0]
    print(r)
}
"""
    sp = write_file(td, "simd_4t.spar", all_simd_src)
    llvm = load_llvm()

    # 7a. Linux AArch64 ELF64 + W^X + NEON fmla verification
    out_a64 = os.path.join(td, "simd_a64")
    r = run_cmd([SPAR_BIN, "build", "--target=aarch64", sp, "-o", out_a64])
    assert r.returncode == 0, f"aarch64 build failed: {r.stderr.decode()}"
    # Verify ELF W^X and 0 dynamic libs (pure Python, works on Linux & macOS without readelf)
    a64_bytes = open(out_a64, "rb").read()
    assert len(a64_bytes) >= 64 and a64_bytes[:4] == b"\x7fELF" and a64_bytes[4] == 2 and a64_bytes[5] == 1
    assert struct.unpack_from("<H", a64_bytes, 18)[0] == 183, "expected EM_AARCH64"
    e_phoff, e_phentsize, e_phnum = (
        struct.unpack_from("<Q", a64_bytes, 32)[0],
        *struct.unpack_from("<HH", a64_bytes, 54),
    )
    assert e_phnum > 0 and e_phentsize >= 56 and e_phoff + e_phnum * e_phentsize <= len(a64_bytes)
    a64_loads = 0
    for pi in range(e_phnum):
        pt, pf = struct.unpack_from("<II", a64_bytes, e_phoff + pi * e_phentsize)
        assert pt not in (2, 3), f"unexpected PT_DYNAMIC/PT_INTERP ({pt})"
        if pt == 1:
            a64_loads += 1
            assert (pf & 3) != 3, f"W^X violation in a64 PT_LOAD[{pi}]"
    assert a64_loads >= 1, "missing a64 PT_LOAD segments"
    # Verify NEON fmla.2d + fsub.2d + faddp in machine code (stop before trailing .rodata strings)
    p_filesz = struct.unpack_from("<Q", a64_bytes, 64 + 32)[0]
    ro_idx = a64_bytes.find(b"trap[101]:", 0x100, p_filesz)
    a64_end = (ro_idx & ~3) if ro_idx > 0x100 else p_filesz
    a64_text = a64_bytes[0x100:a64_end]
    if llvm is not None:
        a64_insns = disasm_region(llvm, b"aarch64-linux-gnu", a64_text, 0x400100, align4=True)
        joined_a64 = "\n".join(a64_insns)
        assert "fmla" in joined_a64 and "v0.2d" in joined_a64, "missing AArch64 NEON fmla v0.2d"
        assert "fsub" in joined_a64 and "faddp" in joined_a64, "missing AArch64 NEON fsub/faddp"
        a64_info = f"a64 {len(a64_insns)} insns (NEON fmla/fsub/faddp OK)"
    else:
        a64_info = "a64 ELF W^X OK"

    # 7b. Linux x86_64 ELF64 + W^X + libLLVM 0-invalid disassembly (AVX2+FMA + SSE2)
    out_x64 = os.path.join(td, "simd_x64")
    r = run_cmd([SPAR_BIN, "build", "--target=x86_64", sp, "-o", out_x64])
    assert r.returncode == 0, f"x86_64 build failed: {r.stderr.decode()}"
    x64_bytes = open(out_x64, "rb").read()
    assert len(x64_bytes) >= 64 and x64_bytes[:4] == b"\x7fELF" and x64_bytes[4] == 2 and x64_bytes[5] == 1
    assert struct.unpack_from("<H", x64_bytes, 18)[0] == 62, "expected EM_X86_64"
    x_phoff, x_phentsize, x_phnum = (
        struct.unpack_from("<Q", x64_bytes, 32)[0],
        *struct.unpack_from("<HH", x64_bytes, 54),
    )
    assert x_phnum > 0 and x_phentsize >= 56 and x_phoff + x_phnum * x_phentsize <= len(x64_bytes)
    x64_loads = 0
    for pi in range(x_phnum):
        pt, pf = struct.unpack_from("<II", x64_bytes, x_phoff + pi * x_phentsize)
        assert pt not in (2, 3), f"unexpected PT_DYNAMIC/PT_INTERP ({pt})"
        if pt == 1:
            x64_loads += 1
            assert (pf & 3) != 3, f"W^X violation in x64 PT_LOAD[{pi}]"
    assert x64_loads >= 1, "missing x64 PT_LOAD segments"
    x64_filesz = struct.unpack_from("<Q", x64_bytes, 64 + 32)[0]
    x64_ro = x64_bytes.find(b"trap[101]:", 0x100, x64_filesz)
    x64_end = x64_ro if x64_ro > 0x100 else x64_filesz
    # Trim 8-byte alignment NUL padding between the final retq and .rodata strings
    while x64_end > 0x100 and x64_bytes[x64_end - 1] == 0:
        x64_end -= 1
    if llvm is not None:
        x64_insns = disasm_region(llvm, b"x86_64-unknown-linux-gnu", x64_bytes[0x100:x64_end], 0x400100)
        joined_x64 = "\n".join(x64_insns)
        for mn in ("vfmadd231pd", "vsubpd", "vbroadcastsd", "vextractf128", "vzeroupper", "mulpd", "addpd", "movhlps"):
            assert mn in joined_x64, f"missing {mn} in x86_64 disassembly"
        x64_info = f"x64 {len(x64_insns)} valid / 0 invalid (AVX2+FMA+SSE2 OK)"
    else:
        x64_info = "x64 ELF W^X OK"

    # 7c. macOS ARM64 Mach-O 64 + 0 svc #0 + LC_CODE_SIGNATURE
    out_mac = os.path.join(td, "simd_mac")
    r = run_cmd([SPAR_BIN, "build", "--target=macos-arm64", sp, "-o", out_mac])
    assert r.returncode == 0, f"macos-arm64 build failed: {r.stderr.decode()}"
    mdata = open(out_mac, "rb").read()
    magic, cputype = struct.unpack_from("<II", mdata, 0)
    assert magic == 0xFEEDFACF and cputype == 0x0100000C
    ncmds = struct.unpack_from("<I", mdata, 16)[0]
    off = 32
    found_cs = False
    text_end = 16384
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", mdata, off)
        if cmd == 0x1D:
            found_cs = True
        elif cmd == 0x19:
            seg = mdata[off + 8 : off + 24].split(b"\x00", 1)[0]
            if seg == b"__TEXT":
                text_end = struct.unpack_from("<Q", mdata, off + 48)[0]
        off += cmdsize
    assert found_cs, "missing LC_CODE_SIGNATURE"
    for pos in range(0, min(len(mdata), text_end), 4):
        assert struct.unpack_from("<I", mdata, pos)[0] != 0xD4000001, f"raw svc #0 at {hex(pos)}"
    if platform.system() == "Darwin" and platform.machine() == "arm64":
        # Zero-Xcode safe: use otool -tv when Xcode CLT is present; otherwise scan Mach-O __text NEON opcodes directly
        has_clt = subprocess.run(["xcode-select", "-p"], capture_output=True).returncode == 0
        if has_clt and shutil.which("otool"):
            mac_dis = subprocess.run(["otool", "-tv", out_mac], capture_output=True, text=True, check=True).stdout
            for mn in ("fmla.2d", "fsub.2d", "faddp"):
                assert mn in mac_dis, f"missing macOS ARM64 NEON instruction {mn!r} in disassembly"
        else:
            # Parse __TEXT,__text file offset dynamically (0x500 packed since v0.7.1)
            text_foff = 0x500
            moff = 32
            for _ in range(ncmds):
                mc, msz = struct.unpack_from("<II", mdata, moff)
                if mc == 0x19 and mdata[moff + 8 : moff + 14] == b"__TEXT":
                    mnsects = struct.unpack_from("<I", mdata, moff + 64)[0]
                    if mnsects >= 1:
                        text_foff = struct.unpack_from("<I", mdata, moff + 72 + 48)[0]
                    break
                moff += msz
            found_neon = set()
            for pos in range(text_foff, min(len(mdata), text_end), 4):
                w = struct.unpack_from("<I", mdata, pos)[0]
                if (w & 0xFFE0FC00) == 0x4E60CC00: found_neon.add("fmla.2d")
                elif (w & 0xFFE0FC00) == 0x4EE0D400: found_neon.add("fsub.2d")
                elif (w & 0xFFFFFC00) == 0x7E70D800 or (w & 0xFFE0FC00) == 0x6E60D400: found_neon.add("faddp")
            for mn in ("fmla.2d", "fsub.2d", "faddp"):
                assert mn in found_neon, f"missing macOS ARM64 NEON opcode {mn!r} in __text"

    # 7d. Windows x86_64 PE32+ + ASLR/DEP + libLLVM 0-invalid disassembly (AVX2+FMA + SSE2)
    out_win = os.path.join(td, "simd_win.exe")
    r = run_cmd([SPAR_BIN, "build", "--target=windows-x86_64", sp, "-o", out_win])
    assert r.returncode == 0, f"windows-x86_64 build failed: {r.stderr.decode()}"
    wdata = open(out_win, "rb").read()
    assert wdata[:2] == b"MZ"
    pe_off = struct.unpack_from("<I", wdata, 0x3C)[0]
    assert wdata[pe_off : pe_off + 4] == b"PE\x00\x00"
    assert struct.unpack_from("<H", wdata, pe_off + 4)[0] == 0x8664
    opt_sz = struct.unpack_from("<H", wdata, pe_off + 20)[0]
    dll_chars = struct.unpack_from("<H", wdata, pe_off + 24 + 70)[0]
    assert (dll_chars & 0x8160) == 0x8160
    if llvm is not None:
        sec_off = pe_off + 24 + opt_sz
        vsz, rva, _rsz, rptr = struct.unpack_from("<IIII", wdata, sec_off + 8)
        win_insns = disasm_region(llvm, b"x86_64-pc-windows-msvc", wdata[rptr : rptr + vsz], 0x140000000 + rva)
        joined_win = "\n".join(win_insns)
        for mn in ("vfmadd231pd", "vsubpd", "vbroadcastsd", "vextractf128", "vzeroupper", "mulpd", "addpd", "movhlps"):
            assert mn in joined_win, f"missing {mn} in Windows PE32+ disassembly"
        win_info = f"win64 {len(win_insns)} valid / 0 invalid"
    else:
        win_info = "win64 PE32+ OK"

    # 7e. Exact 4-platform binary floors (0 B bloat when SIMD unused!)
    hello = write_file(td, "hello_floor.spar", 'allow stdout\nrun {\n    print("hello")\n}\n')
    floors = [
        (["--target=aarch64"], 680),
        (["--target=aarch64", "--sandbox"], 928),
        (["--target=x86_64"], 568),
        (["--target=macos-arm64"], 33300),
        (["--target=macos-arm64", "--sandbox"], 33332),
        (["--target=windows-x86_64"], 2048),
        (["--target=windows-x86_64", "--sandbox"], 4096),
    ]
    for i, (fl, exp) in enumerate(floors):
        ob = os.path.join(td, f"fl_{i}")
        rb = run_cmd([SPAR_BIN, "build", hello] + fl + ["-o", ob])
        assert rb.returncode == 0, f"floor build {fl} failed: {rb.stderr.decode()}"
        got = os.path.getsize(ob)
        assert got == exp, f"binary floor regression for {fl}: got {got} B, expected {exp} B"

    return f"{a64_info}; {x64_info}; macos-arm64 0 svc #0; {win_info}; 7/7 binary floors exact"


# =============================================================================
# 8. Red-Team Regression Gate: INT64_MIN, NaN/Inf, parallel reads & Win64 ABI
# =============================================================================

def test_8_redteam_edge_cases(td: str):
    # 8a. INT64_MIN traps across dot, axpy, gemm, tensor_dot_row
    int64_min_cases = [
        ("dot_imin_n", "a = [1.0]\nimin = -9223372036854775807 - 1\n_ = f64_dot(a, 0, a, 0, imin)"),
        ("dot_imin_off", "a = [1.0]\nimin = -9223372036854775807 - 1\n_ = f64_dot(a, imin, a, 0, 0)"),
        ("axpy_imin_n", "a = [1.0]\nimin = -9223372036854775807 - 1\nf64_axpy(a, 0, a, 0, 1.0, imin)"),
        ("gemm_imin_m", "a = [1.0]\nb = [1.0]\nc = [1.0]\nimin = -9223372036854775807 - 1\nf64_gemm(a, b, c, imin, 1, 1, 0, 0, 0)"),
        ("trow_imin_r", "t = tensor_zeros(2, 4)\nimin = -9223372036854775807 - 1\n_ = tensor_dot_row(t, imin, t, 0)"),
    ]
    for cname, body in int64_min_cases:
        _, rr, _ = build_and_run(td, f"rt_{cname}", f"allow alloc\nrun {{\n{body}\n}}\n")
        assert rr.returncode == 103, f"expected trap 103 for {cname}, got rc={rr.returncode}"

    # 8b. IEEE-754 NaN/Inf propagation + parallel pure reads live execution
    rt_src = """
allow stdout
allow alloc

run {
    nan = 0.0 / 0.0
    inf = 1.0 / 0.0
    a = [1.0, 2.0, nan, 4.0, 5.0]
    b = [1.0, 2.0, 3.0, 4.0, 5.0]
    d = f64_dot(a, 0, b, 0, 5)
    if d == d { exit(1) }
    l = f64_l2_sq(a, 0, b, 0, 5)
    if l == l { exit(2) }
    # Inf - Inf -> NaN
    ia = [inf, 1.0]
    ib = [inf, 1.0]
    li = f64_l2_sq(ia, 0, ib, 0, 2)
    if li == li { exit(3) }
    # GEMM with alpha=0.0 and NaN in B MUST produce NaN (never skip 0*NaN)
    ga = [0.0]
    gb = [nan]
    gc = [0.0]
    f64_gemm(ga, gb, gc, 1, 1, 1, 0, 0, 0)
    if gc[0] == gc[0] { exit(4) }
    # Live parallel { ... } pure SIMD reads (0 allow inside kernels!)
    u = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]
    v = [8.0, 7.0, 6.0, 5.0, 4.0, 3.0, 2.0, 1.0]
    parallel {
        p1 = f64_dot(u, 0, v, 0, 8)
        p2 = f64_l2_sq(u, 0, v, 0, 8)
    }
    if f64_abs(p1 - 120.0) > 0.0000000001 { exit(5) }
    if f64_abs(p2 - 168.0) > 0.0000000001 { exit(6) }
    print("OK")
}
"""
    _, rr, _ = build_and_run(td, "rt_ieee_par", rt_src)
    assert rr.returncode == 0, f"rt_ieee_par failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "OK"

    # 8c. Win64 ABI audit: 0 xmm6..15/ymm6..15 & .bss present for standalone f64_dot/l2/axpy/gemm PE32+
    llvm = load_llvm()
    if llvm is not None:
        import re
        for nm, body in [
            ("win_dot", "a = [1.0, 2.0]\n_ = f64_dot(a, 0, a, 0, 2)"),
            ("win_l2", "a = [1.0, 2.0]\n_ = f64_l2_sq(a, 0, a, 0, 2)"),
            ("win_axpy", "a = [1.0, 2.0]\nf64_axpy(a, 0, a, 0, 1.5, 2)"),
            ("win_gemm", "a = [1.0]\nb = [2.0]\nc = [0.0]\nf64_gemm(a, b, c, 1, 1, 1, 0, 0, 0)"),
        ]:
            sp = write_file(td, f"{nm}.spar", f"allow alloc\nrun {{\n{body}\n}}\n")
            ob = os.path.join(td, f"{nm}.exe")
            rb = run_cmd([SPAR_BIN, "build", "--target=windows-x86_64", sp, "-o", ob])
            assert rb.returncode == 0, f"{nm} win64 build failed: {rb.stderr.decode()}"
            wdata = open(ob, "rb").read()
            pe_off = struct.unpack_from("<I", wdata, 0x3C)[0]
            nsect = struct.unpack_from("<H", wdata, pe_off + 6)[0]
            opt_sz = struct.unpack_from("<H", wdata, pe_off + 20)[0]
            sec_off = pe_off + 24 + opt_sz
            sects = []
            text = b""
            rva = 0
            for i in range(nsect):
                s = sec_off + i * 40
                sn = wdata[s : s + 8].split(b"\x00", 1)[0].decode()
                sects.append(sn)
                if sn == ".text":
                    vsz, rva, _, rptr = struct.unpack_from("<IIII", wdata, s + 8)
                    text = wdata[rptr : rptr + vsz]
            assert ".bss" in sects, f"{nm} missing .bss: {sects}"
            insns = disasm_region(llvm, b"x86_64-pc-windows-msvc", text, 0x140000000 + rva)
            bad = [l for l in insns if re.search(r"%[xy]mm([6-9]|1[0-5])\b", l)]
            assert not bad, f"Win64 ABI violation in {nm}: {bad[:3]}"

    return "5/5 INT64_MIN trap 103 + NaN/Inf/0*NaN + live parallel pure reads + Win64 0 xmm6..15 & .bss audit"


# =============================================================================
# 9. Stack Sequence Literal Header Safety (push() on [] / [a,b] after dirty stack)
# =============================================================================

def test_9_stack_seq_literal_push_safety(td: str):
    src = """
allow stdout
allow alloc

fn dirty_stack(seed: int) int {
    a = [seed + 111, seed + 222, seed + 333, seed + 444, seed + 555, seed + 666, seed + 777, seed + 888,
         seed + 999, seed + 1000, seed + 1111, seed + 1222, seed + 1333, seed + 1444, seed + 1555, seed + 1666]
    return a[0] + a[15]
}

fn build_from_empty_int(n: int) [int] {
    xs: [int] = []
    for i in 0..n {
        push(xs, i * 10 + 1)
    }
    return xs
}

fn build_from_empty_float(n: int) [float] {
    xs: [float] = []
    for i in 0..n {
        push(xs, (i as float) * 0.5)
    }
    return xs
}

fn build_from_nonempty_int() [int] {
    xs = [100, 200, 300]
    push(xs, 400)
    push(xs, 500)
    push(xs, 600)
    push(xs, 700)
    push(xs, 800)
    return xs
}

fn recurse_depth(depth: int) int {
    if depth <= 0 {
        _ = dirty_stack(77)
        xs = build_from_empty_float(18)
        _ = dirty_stack(99)
        if len(xs) != 18 { return 1 }
        if f64_abs(xs[17] - 8.5) > 0.0000001 { return 2 }
        return 0
    }
    return recurse_depth(depth - 1)
}

run {
    _ = dirty_stack(0)
    yi = build_from_empty_int(20)
    yf = build_from_empty_float(16)
    zn = build_from_nonempty_int()
    _ = dirty_stack(500)
    if len(yi) != 20 or yi[0] != 1 or yi[19] != 191 { exit(11) }
    if len(yf) != 16 or f64_abs(yf[15] - 7.5) > 0.0000001 { exit(12) }
    if len(zn) != 8 or zn[0] != 100 or zn[7] != 800 { exit(13) }

    # Sweep stack alignments via recursion depth 0..32
    for d in 0..32 {
        rc = recurse_depth(d)
        if rc != 0 { exit(20 + rc) }
    }

    # Arena-scoped push on stack literal []
    arena {
        _ = dirty_stack(123)
        ax: [int] = []
        for i in 0..10 {
            push(ax, i * 3)
        }
        if len(ax) != 10 or ax[9] != 27 { exit(31) }
    }

    print("OK")
}
"""
    _, rr, _ = build_and_run(td, "stack_seq_push_safety", src)
    assert rr.returncode == 0, f"stack_seq_push_safety failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "OK", f"unexpected output: {rr.stdout.decode()!r}"

    # Verify cross-compile on all 5 native targets
    sp = os.path.join(td, "stack_seq_push_safety.spar")
    for tgt, ext in [
        ("aarch64", "a64"),
        ("x86_64", "x64"),
        ("macos-arm64", "macho"),
        ("windows-x86_64", "win64.exe"),
        ("windows-arm64", "wina64.exe"),
    ]:
        ob = os.path.join(td, f"stack_seq_{ext}")
        rb = run_cmd([SPAR_BIN, "build", f"--target={tgt}", sp, "-o", ob])
        assert rb.returncode == 0, f"{tgt} build failed: {rb.stderr.decode()}"
    return "dirty-stack [] & [a,b,c] push + 32 stack-alignment depths + arena + 5 targets"


# =============================================================================
# 10. 4x8 Register-Blocked NEON & Multi-Core Tensor `@` Matmul Exhaustive Shapes
# =============================================================================

def test_10_tensor_matmul_4x8_neon_and_multicore(td: str):
    src = """
allow stdout
allow alloc

fn check_shape(m: int, k: int, n: int) int {
    a = tensor_zeros(m, k)
    b = tensor_zeros(k, n)
    for i in 0..m {
        for p in 0..k {
            tensor_set(a, i, p, (((((i * 13) + (p * 7)) % 19) - 9) as float) * 0.25)
        }
    }
    for p in 0..k {
        for j in 0..n {
            tensor_set(b, p, j, (((((p * 11) + (j * 5)) % 17) - 8) as float) * 0.125)
        }
    }
    c = a @ b
    for i in 0..m {
        for j in 0..n {
            acc = 0.0
            for p in 0..k {
                acc = f64_fma(tensor_get(a, i, p), tensor_get(b, p, j), acc)
            }
            got = tensor_get(c, i, j)
            if f64_abs(got - acc) > 0.0000000001 {
                tensor_free(c)
                tensor_free(a)
                tensor_free(b)
                return 1
            }
        }
    }
    tensor_free(c)
    tensor_free(a)
    tensor_free(b)
    return 0
}

run {
    # All micro-kernel paths: 1x1, 1x2, 1x8, 4x1, 4x2, 4x8, odd tails, K=0, multi-core thresholds
    if check_shape(1, 1, 1) != 0 { exit(11) }
    if check_shape(3, 5, 7) != 0 { exit(12) }
    if check_shape(3, 9, 13) != 0 { exit(13) }
    if check_shape(4, 5, 1) != 0 { exit(14) }
    if check_shape(4, 5, 2) != 0 { exit(15) }
    if check_shape(4, 5, 8) != 0 { exit(16) }
    if check_shape(4, 5, 11) != 0 { exit(17) }
    if check_shape(7, 13, 19) != 0 { exit(18) }
    if check_shape(33, 37, 41) != 0 { exit(19) }
    if check_shape(67, 65, 71) != 0 { exit(20) }
    if check_shape(131, 33, 65) != 0 { exit(21) }
    # Exercise BOTH multi-core pthread/clone thresholds (M*K >= 16384 AND M*K < 16384 w/ M*K*N >= 524288)
    if check_shape(131, 129, 41) != 0 { exit(22) }
    if check_shape(35, 131, 131) != 0 { exit(23) }
    if check_shape(256, 64, 72) != 0 { exit(24) }
    # K == 0, M == 0, and N == 0 zero-output guards
    z0 = tensor_zeros(4, 0) @ tensor_zeros(0, 8)
    if tensor_rows(z0) != 4 or tensor_cols(z0) != 8 { exit(25) }
    if tensor_get(z0, 3, 7) != 0.0 { exit(26) }
    tensor_free(z0)
    z1 = tensor_zeros(0, 5) @ tensor_zeros(5, 8)
    if tensor_rows(z1) != 0 or tensor_cols(z1) != 8 { exit(27) }
    tensor_free(z1)
    z2 = tensor_zeros(4, 5) @ tensor_zeros(5, 0)
    if tensor_rows(z2) != 4 or tensor_cols(z2) != 0 { exit(28) }
    tensor_free(z2)
    print("MM_OK")
}
"""
    # Default build & live run
    _, rr, _ = build_and_run(td, "tensor_mm_4x8_mc", src)
    assert rr.returncode == 0, f"tensor_mm_4x8_mc failed: rc={rr.returncode} err={rr.stderr.decode()}"
    assert rr.stdout.decode().strip() == "MM_OK", f"unexpected output: {rr.stdout.decode()!r}"

    # Live --sandbox build & run (verifies Seatbelt/Landlock + multi-core pthread/clone matmul!)
    sp = os.path.join(td, "tensor_mm_4x8_mc.spar")
    sb_bin = os.path.join(td, "tensor_mm_4x8_mc_sb")
    rb_sb = run_cmd([SPAR_BIN, "build", "--sandbox", sp, "-o", sb_bin])
    assert rb_sb.returncode == 0, f"--sandbox build failed: {rb_sb.stderr.decode()}"
    rr_sb = run_cmd([sb_bin])
    assert rr_sb.returncode == 0, f"--sandbox run failed: rc={rr_sb.returncode} err={rr_sb.stderr.decode()}"
    assert rr_sb.stdout.decode().strip() == "MM_OK", f"unexpected --sandbox output: {rr_sb.stdout.decode()!r}"

    # Verify cross-compile on aarch64, macos-arm64, windows-arm64 + scan for 0 svc & indexed fmla.2d
    for tgt, ext in [("aarch64", "a64"), ("macos-arm64", "macho"), ("windows-arm64", "wina64.exe")]:
        ob = os.path.join(td, f"tensor_mm_{ext}")
        rb = run_cmd([SPAR_BIN, "build", f"--target={tgt}", sp, "-o", ob])
        assert rb.returncode == 0, f"{tgt} build failed: {rb.stderr.decode()}"
        with open(ob, "rb") as fh:
            raw = fh.read()
        code_sec = b""
        if tgt == "macos-arm64":
            ncmds = struct.unpack_from("<I", raw, 16)[0]
            off = 32
            for _ in range(ncmds):
                cmd, csz = struct.unpack_from("<II", raw, off)
                if cmd == 0x19:
                    seg = raw[off + 8 : off + 24].split(b"\x00", 1)[0]
                    nsects = struct.unpack_from("<I", raw, off + 64)[0]
                    for si in range(nsects):
                        so = off + 72 + si * 80
                        sname = raw[so : so + 16].split(b"\x00", 1)[0]
                        if seg == b"__TEXT" and sname == b"__text":
                            ssz = struct.unpack_from("<Q", raw, so + 40)[0]
                            soff = struct.unpack_from("<I", raw, so + 48)[0]
                            code_sec = raw[soff : soff + ssz]
                off += csz
        elif tgt == "windows-arm64":
            pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
            nsect = struct.unpack_from("<H", raw, pe_off + 6)[0]
            opt_sz = struct.unpack_from("<H", raw, pe_off + 20)[0]
            sec_off = pe_off + 24 + opt_sz
            for si in range(nsect):
                s = sec_off + si * 40
                if raw[s : s + 8].split(b"\x00", 1)[0] == b".text":
                    vsz, _, _, rptr = struct.unpack_from("<IIII", raw, s + 8)
                    code_sec = raw[rptr : rptr + vsz]
        if code_sec:
            fmla_idx_cnt = 0
            for ioff in range(0, len(code_sec) & ~3, 4):
                w = struct.unpack_from("<I", code_sec, ioff)[0]
                assert (w & 0xFFE0001F) != 0xD4000001, f"{tgt}: raw svc ({w:#010x}) at {ioff:#x}"
                if (w & 0xFFF0FC00) == 0x4FC01000:
                    fmla_idx_cnt += 1
            assert fmla_idx_cnt >= 16, f"{tgt}: expected >=16 indexed fmla.2d in 4x8 kernel, got {fmla_idx_cnt}"
    return "17 shapes (1x1..256x64x72 + M/K/N=0, both MC thresholds) bit-exact + live --sandbox + 0 svc & 4x8 fmla.2d verified"


def main():
    tests = [
        ("1. f64_dot & f64_l2_sq (16 lengths 0..257 + offsets + pure fn)", test_1_dot_l2_lengths_and_offsets),
        ("2. f64_axpy (16 lengths 0..257 + param mut + sentinels)", test_2_axpy_lengths_offsets_and_sentinels),
        ("3. f64_gemm (NN/NT/TN/TT x accum=0/1 x 9 shapes + A@A^T)", test_3_gemm_all_modes_and_shapes),
        ("4. tensor_dot_row & tensor_l2_sq_row (16 widths + multi-row)", test_4_tensor_row_reduce),
        ("5. Runtime trap 103 (40 bounds, overflow, overlap, NULL & Tensor)", test_5_runtime_traps_103),
        ("6. Compile-time E0301/E0311/E0402/E0407/E0501/E0503 (a64+x64)", test_6_compile_time_safety_both_targets),
        ("7. 4-target cross-compile, NEON/AVX2/SSE2 disasm & binary floors", test_7_four_target_cross_compile_and_disasm),
        ("8. Red-Team: INT64_MIN, NaN/Inf, parallel reads & Win64 ABI", test_8_redteam_edge_cases),
        ("9. Stack seq literal [-8] header safety (dirty stack + 32 depths)", test_9_stack_seq_literal_push_safety),
        ("10. 4x8 NEON & multi-core Tensor @ matmul shapes + --sandbox", test_10_tensor_matmul_4x8_neon_and_multicore),
    ]
    passed = 0
    failed = 0
    print(f"=== SparLang Zero-C SIMD f64/Tensor Kernel Suite ({SPAR_BIN}, host={platform.machine()}) ===")
    with tempfile.TemporaryDirectory(prefix="spar_simd_f64_") as td:
        for label, fn in tests:
            try:
                info = fn(td)
                print(f"  [PASS] {label} -> {info}")
                passed += 1
            except Exception as exc:
                print(f"  [FAIL] {label} -> {exc}")
                failed += 1
    print(f"\nSUMMARY: {passed} PASS, {failed} FAIL (total {len(tests)})")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
