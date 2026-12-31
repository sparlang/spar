#!/usr/bin/env python3
"""Comprehensive accuracy, finite-difference gradient check, convergence,
adversarial fail-closed & 4-target cross-compilation test suite for std/ml.spar.

Supports SPAR_BIN env var (defaults to ./bin/spar).
"""

import json
import math
import os
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

_passed = 0
_failed = 0
_cases = []


def run_test(group, name, fn):
    global _passed, _failed
    t0 = time.monotonic()
    try:
        detail = fn() or "ok"
        ms = int((time.monotonic() - t0) * 1000)
        _passed += 1
        _cases.append({"group": group, "name": name, "status": "PASS", "ms": ms, "detail": str(detail)})
        print(f"  [PASS] ({group}) {name} ({ms}ms) — {detail}")
    except AssertionError as e:
        ms = int((time.monotonic() - t0) * 1000)
        _failed += 1
        _cases.append({"group": group, "name": name, "status": "FAIL", "ms": ms, "detail": str(e)})
        print(f"  [FAIL] ({group}) {name} ({ms}ms): {e}")
    except Exception as e:
        ms = int((time.monotonic() - t0) * 1000)
        _failed += 1
        _cases.append({"group": group, "name": name, "status": "FAIL", "ms": ms, "detail": f"{type(e).__name__}: {e}"})
        print(f"  [FAIL] ({group}) {name} ({ms}ms): {type(e).__name__}: {e}")


def run_cmd(args, cwd=ROOT):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True)


def build_and_run_spar(src, extra_build_args=None):
    with tempfile.TemporaryDirectory() as d:
        sp = os.path.join(d, "prog.spar")
        bp = os.path.join(d, "prog")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(src)
        cmd = [SPAR_BIN, "build", sp, "-o", bp]
        if extra_build_args:
            cmd.extend(extra_build_args)
        r_build = run_cmd(cmd)
        assert r_build.returncode == 0, f"build failed:\nSTDOUT: {r_build.stdout}\nSTDERR: {r_build.stderr}"
        r_run = subprocess.run([bp], cwd=d, capture_output=True, text=True, timeout=60)
        assert r_run.returncode == 0, f"run failed (rc={r_run.returncode}):\nSTDOUT: {r_run.stdout}\nSTDERR: {r_run.stderr}"
        return r_run.stdout


def build_and_read_f64_stream(src):
    """Compile a Spar program that writes IEEE-754 f64 values to __OUT_BIN__ and returns (vals, stdout)."""
    with tempfile.TemporaryDirectory() as d:
        sp = os.path.join(d, "prog.spar")
        bp = os.path.join(d, "prog")
        out_bin = os.path.join(d, "out.bin")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(src.replace("__OUT_BIN__", out_bin))
        r_build = run_cmd([SPAR_BIN, "build", sp, "-o", bp])
        assert r_build.returncode == 0, f"build failed:\nSTDOUT: {r_build.stdout}\nSTDERR: {r_build.stderr}"
        r_run = subprocess.run([bp], cwd=d, capture_output=True, text=True, timeout=60)
        assert r_run.returncode == 0, f"run failed (rc={r_run.returncode}):\nSTDOUT: {r_run.stdout}\nSTDERR: {r_run.stderr}"
        raw = open(out_bin, "rb").read()
        assert len(raw) % 8 == 0, f"expected multiple of 8 bytes, got {len(raw)}"
        vals = list(struct.unpack(f"<{len(raw) // 8}d", raw))
        return vals, r_run.stdout


def assert_close(label, actual, expected, tol=1e-9):
    assert math.isfinite(actual), f"{label}: actual={actual!r} is not finite (expected {expected!r})"
    diff = abs(actual - expected)
    assert diff <= tol, f"{label}: actual={actual:.12g} expected={expected:.12g} diff={diff:.3e} > tol={tol:.3e}"


# =============================================================================
# 1. Static Contract Checks (fmt, check --strict, inspect --json)
# =============================================================================

def test_static_contract():
    ml_path = os.path.join(ROOT, "std", "ml.spar")

    r_fmt = run_cmd([SPAR_BIN, "fmt", "--check", ml_path])
    assert r_fmt.returncode == 0, f"fmt --check failed:\n{r_fmt.stdout}\n{r_fmt.stderr}"

    r_chk = run_cmd([SPAR_BIN, "check", "--strict", ml_path])
    assert r_chk.returncode == 0, f"check --strict failed:\n{r_chk.stdout}\n{r_chk.stderr}"
    assert "warning[" not in r_chk.stdout and "warning[" not in r_chk.stderr, \
        f"strict check emitted warnings:\n{r_chk.stdout}\n{r_chk.stderr}"

    r_ins = run_cmd([SPAR_BIN, "inspect", "--json", ml_path])
    assert r_ins.returncode == 0, f"inspect --json failed:\n{r_ins.stderr}"
    meta = json.loads(r_ins.stdout)
    assert meta["allowed"] == "alloc", f"expected allowed=='alloc', got {meta['allowed']!r}"
    assert meta["ffi_libs"] == [], f"expected no ffi_libs, got {meta['ffi_libs']!r}"
    assert meta["proc_bins"] == [], f"expected no proc_bins, got {meta['proc_bins']!r}"

    rec_names = {r["name"] for r in meta["records"]}
    expected_recs = {
        "StandardScaler", "MinMaxScaler", "SplitIndices", "AdamWState",
        "LinearModel", "LogisticModel", "KMeansModel", "DecisionTree", "LoraAdapter",
    }
    missing_recs = expected_recs - rec_names
    assert not missing_recs, f"missing records: {missing_recs}"

    fn_names = {f["name"] for f in meta["functions"]}
    expected_fns = {
        "ml_scaler_fit", "ml_scaler_transform", "ml_scaler_fit_transform",
        "ml_minmax_fit", "ml_minmax_transform", "ml_train_test_split", "ml_one_hot",
        "ml_ridge_fit", "ml_linear_predict",
        "ml_logistic_fit", "ml_logistic_predict_proba", "ml_logistic_predict",
        "ml_kmeans_fit", "ml_kmeans_predict", "ml_knn_predict_class",
        "ml_tree_fit", "ml_tree_predict",
        "ml_mse", "ml_rmse", "ml_mae", "ml_r2_score",
        "ml_accuracy", "ml_precision_binary", "ml_recall_binary", "ml_f1_binary",
        "ml_confusion_matrix", "ml_cross_entropy_loss",
        "ml_adamw_new", "ml_adamw_step", "ml_clip_grad_norm", "ml_cosine_lr",
        "ml_linear_forward", "ml_linear_backward",
        "ml_relu_forward", "ml_relu_backward",
        "ml_gelu_forward", "ml_gelu_backward",
        "ml_silu_forward", "ml_silu_backward",
        "ml_rmsnorm_forward", "ml_rmsnorm_backward",
        "ml_softmax_ce_forward_backward",
        "ml_lora_new", "ml_lora_forward", "ml_lora_backward", "ml_lora_merge",
        "ml_dpo_loss", "ml_dpo_grad",
        "ml_allreduce_mean", "ml_init_xavier",
    }
    missing_fns = expected_fns - fn_names
    assert not missing_fns, f"missing public functions: {missing_fns}"
    return f"fmt=OK, strict=0 warnings, allowed='alloc', {len(expected_recs)} records, {len(expected_fns)} public fns"


# =============================================================================
# 2. Preprocessing & Splitting
# =============================================================================

def test_preprocessing_and_splitting():
    src = """allow alloc
allow stdout
allow fs.write

use std/math
use std/ml allow alloc

fn run_suite() int ! str {
    # 4 samples x 3 features (col 2 is constant = 7.0 -> std/range fallback to 1.0 -> scaled 0.0)
    x: [float] = [
        10.0, 2.0, 7.0,
        20.0, 4.0, 7.0,
        30.0, 6.0, 7.0,
        40.0, 8.0, 7.0
    ]
    sc = try ml_scaler_fit(x, 4, 3)
    xs = try ml_scaler_transform(sc, x, 4)
    xs2 = try ml_scaler_fit_transform(x, 4, 3)
    for i in 0..12 {
        if abs(xs[i] - xs2[i]) > 0.000000000001 {
            fail "fit_transform mismatch"
        }
    }
    # Test unseen sample [25.0, 5.0, 7.0] -> exact [0.0, 0.0, 0.0]
    x_new: [float] = [25.0, 5.0, 7.0]
    xs_new = try ml_scaler_transform(sc, x_new, 1)

    mm = try ml_minmax_fit(x, 4, 3)
    xm = try ml_minmax_transform(mm, x, 4)
    xm_new = try ml_minmax_transform(mm, x_new, 1)

    # Train/test split determinism & bijection
    sp1 = try ml_train_test_split(20, 0.25, 42)
    sp2 = try ml_train_test_split(20, 0.25, 42)
    sp3 = try ml_train_test_split(20, 0.25, 99)
    if (len(sp1.train_idx) != 15) or (len(sp1.test_idx) != 5) {
        fail "bad split sizes"
    }
    for i in 0..15 {
        if sp1.train_idx[i] != sp2.train_idx[i] {
            fail "split not deterministic"
        }
    }
    diff_cnt = 0
    for i in 0..15 {
        if sp1.train_idx[i] != sp3.train_idx[i] {
            diff_cnt += 1
        }
    }
    if diff_cnt == 0 {
        fail "different seeds produced identical split"
    }
    seen: [int] = seq_new(20)
    for i in 0..20 { push(seen, 0) }
    for i in 0..len(sp1.train_idx) { seen[sp1.train_idx[i]] = seen[sp1.train_idx[i]] + 1 }
    for i in 0..len(sp1.test_idx) { seen[sp1.test_idx[i]] = seen[sp1.test_idx[i]] + 1 }
    for i in 0..20 {
        if seen[i] != 1 { fail "split not a bijection" }
    }

    # One-hot encoding
    oh = try ml_one_hot([2, 0, 1, 2], 3)

    b = bytes_new(512)
    # 0..2: scaler means, 3..5: scaler stds, 6..8: xs_new
    for j in 0..3 { bytes_push_f64(b, sc.means[j]) }
    for j in 0..3 { bytes_push_f64(b, sc.stds[j]) }
    for j in 0..3 { bytes_push_f64(b, xs_new[j]) }
    # 9..11: xs row 0, 12..14: xm row 0, 15..17: xm row 3, 18..20: xm_new
    for j in 0..3 { bytes_push_f64(b, xs[j]) }
    for j in 0..3 { bytes_push_f64(b, xm[j]) }
    for j in 0..3 { bytes_push_f64(b, xm[9 + j]) }
    for j in 0..3 { bytes_push_f64(b, xm_new[j]) }
    # 21..32: one-hot (12 values)
    for i in 0..12 { bytes_push_f64(b, oh[i]) }
    fs_write_file("__OUT_BIN__", b)
    return 0
}

run {
    rc = run_suite() or 1
    if rc != 0 { exit(rc) }
}
"""
    vals, _ = build_and_read_f64_stream(src)
    # Expected means = [25, 5, 7], stds = [sqrt(125), sqrt(5), 1.0]
    assert_close("mean0", vals[0], 25.0)
    assert_close("mean1", vals[1], 5.0)
    assert_close("mean2", vals[2], 7.0)
    assert_close("std0", vals[3], math.sqrt(125.0))
    assert_close("std1", vals[4], math.sqrt(5.0))
    assert_close("std2", vals[5], 1.0)
    assert_close("xs_new0", vals[6], 0.0)
    assert_close("xs_new1", vals[7], 0.0)
    assert_close("xs_new2", vals[8], 0.0)
    assert_close("xs0_0", vals[9], -15.0 / math.sqrt(125.0))
    assert_close("xs0_2", vals[11], 0.0)
    assert_close("xm0_0", vals[12], 0.0)
    assert_close("xm0_2", vals[14], 0.0)
    assert_close("xm3_0", vals[15], 1.0)
    assert_close("xm3_1", vals[16], 1.0)
    assert_close("xm3_2", vals[17], 0.0)
    assert_close("xm_new0", vals[18], 0.5)
    assert_close("xm_new1", vals[19], 0.5)
    assert_close("xm_new2", vals[20], 0.0)
    expected_oh = [0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0]
    for i, ev in enumerate(expected_oh):
        assert_close(f"oh[{i}]", vals[21 + i], ev)
    return "StandardScaler + MinMaxScaler + deterministic split + one_hot exact"


# =============================================================================
# 3. Classical ML Models (Ridge, Logistic, KMeans++, kNN, CART Tree)
# =============================================================================

def test_classical_ml_models():
    src = """allow alloc
allow stdout
allow fs.write

use std/math
use std/ml allow alloc

fn run_suite() int ! str {
    # --- A. Ridge Regression: y = 2.5*x0 - 1.5*x1 + 0.8*x2 + 4.0 ---
    n_reg = 60
    xr: [float] = seq_new(n_reg * 3)
    yr: [float] = seq_new(n_reg)
    for i in 0..n_reg {
        x0 = (((i % 10) as float) - 4.5) * 0.4
        x1 = ((((i * 3) % 11) as float) - 5.0) * 0.35
        x2 = ((((i * 7) % 9) as float) - 4.0) * 0.5
        push(xr, x0)
        push(xr, x1)
        push(xr, x2)
        push(yr, ((2.5 * x0) - (1.5 * x1)) + ((0.8 * x2) + 4.0))
    }
    m_low = try ml_ridge_fit(xr, n_reg, 3, yr, 0.0001, 0.05, 600)
    m_hi = try ml_ridge_fit(xr, n_reg, 3, yr, 2.0, 0.05, 600)
    pred_r = try ml_linear_predict(m_low, xr, n_reg)
    r2_ridge = try ml_r2_score(yr, pred_r)
    w_norm_low = (m_low.weights[0] * m_low.weights[0]) + ((m_low.weights[1] * m_low.weights[1]) + (m_low.weights[2] * m_low.weights[2]))
    w_norm_hi = (m_hi.weights[0] * m_hi.weights[0]) + ((m_hi.weights[1] * m_hi.weights[1]) + (m_hi.weights[2] * m_hi.weights[2]))

    # --- B. Binary Logistic Regression (separable 2D clusters) ---
    n_log = 40
    xl: [float] = seq_new(n_log * 2)
    yl_f: [float] = seq_new(n_log)
    yl_i: [int] = seq_new(n_log)
    for i in 0..20 {
        f = (i as float) * 0.05
        push(xl, -2.5 + f)
        push(xl, -2.0 + (0.5 * f))
        push(yl_f, 0.0)
        push(yl_i, 0)
    }
    for i in 0..20 {
        f = (i as float) * 0.05
        push(xl, 2.0 + f)
        push(xl, 2.5 - (0.5 * f))
        push(yl_f, 1.0)
        push(yl_i, 1)
    }
    lmod = try ml_logistic_fit(xl, n_log, 2, yl_f, 0.001, 0.08, 300)
    lprobs = try ml_logistic_predict_proba(lmod, xl, n_log)
    lpreds = try ml_logistic_predict(lmod, xl, n_log, 0.5)
    acc_log = try ml_accuracy(yl_i, lpreds)
    # Check probabilities are well-separated
    p_neg_max = 0.0
    for i in 0..20 {
        if lprobs[i] > p_neg_max { p_neg_max = lprobs[i] }
    }
    p_pos_min = 1.0
    for i in 20..40 {
        if lprobs[i] < p_pos_min { p_pos_min = lprobs[i] }
    }

    # --- C. K-Means++ Clustering (3 well-separated clusters in 2D) ---
    xk: [float] = [
        -10.0, -10.0, -9.8, -10.2, -10.2, -9.9, -9.9, -10.1,
        10.0, -10.0, 10.2, -9.8, 9.8, -10.1, 10.1, -10.2,
        0.0, 12.0, 0.2, 11.8, -0.2, 12.1, 0.1, 12.2
    ]
    km1 = try ml_kmeans_fit(xk, 12, 2, 1, 50, 7)
    km3 = try ml_kmeans_fit(xk, 12, 2, 3, 50, 7)
    km3_dup = try ml_kmeans_fit(xk, 12, 2, 3, 50, 7)
    if abs(km3.inertia - km3_dup.inertia) > 0.000000000001 {
        fail "kmeans not deterministic"
    }
    kpreds = try ml_kmeans_predict(km3, xk, 12)
    # Verify purity: points 0..3 share 1 cluster, 4..7 share a distinct 2nd, 8..11 share a distinct 3rd
    c0 = kpreds[0]
    c1 = kpreds[4]
    c2 = kpreds[8]
    km_pure = 1.0
    if ((c0 == c1) or (c0 == c2)) or (c1 == c2) { km_pure = 0.0 }
    for i in 0..4 { if kpreds[i] != c0 { km_pure = 0.0 } }
    for i in 4..8 { if kpreds[i] != c1 { km_pure = 0.0 } }
    for i in 8..12 { if kpreds[i] != c2 { km_pure = 0.0 } }

    # Empty-cluster / duplicate points resilience
    x_dup: [float] = [1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0]
    km_dup = try ml_kmeans_fit(x_dup, 6, 2, 3, 20, 123)

    # --- D. k-Nearest Neighbors (3 classes) ---
    yk: [int] = [0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2]
    xq: [float] = [-9.95, -10.05, 10.05, -9.95, 0.05, 11.95]
    yq_true: [int] = [0, 1, 2]
    knn1 = try ml_knn_predict_class(xk, yk, 12, 2, xq, 3, 1, 3)
    knn3 = try ml_knn_predict_class(xk, yk, 12, 2, xq, 3, 3, 3)
    acc_knn1 = try ml_accuracy(yq_true, knn1)
    acc_knn3 = try ml_accuracy(yq_true, knn3)

    # --- E. CART Decision Tree (non-linear 2D XOR / 4-quadrant dataset!) ---
    xxor: [float] = [
        -2.0, -2.0, -1.5, -1.0, -1.0, -2.5, -0.5, -0.8,
        2.0, 2.0, 1.5, 1.0, 1.0, 2.5, 0.5, 0.8,
        -2.0, 2.0, -1.5, 1.0, -1.0, 2.5, -0.5, 0.8,
        2.0, -2.0, 1.5, -1.0, 1.0, -2.5, 0.5, -0.8
    ]
    yxor: [int] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1]
    tree = try ml_tree_fit(xxor, 16, 2, yxor, 2, 4, 2)
    tpreds = try ml_tree_predict(tree, xxor, 16)
    acc_xor = try ml_accuracy(yxor, tpreds)
    # Test unseen XOR points in all 4 quadrants
    xxor_test: [float] = [-3.0, -3.0, 3.0, 3.0, -3.0, 3.0, 3.0, -3.0]
    yxor_test: [int] = [0, 0, 1, 1]
    tpreds_test = try ml_tree_predict(tree, xxor_test, 4)
    acc_xor_test = try ml_accuracy(yxor_test, tpreds_test)
    # Depth-0 stump returns majority class
    stump = try ml_tree_fit(xxor, 16, 2, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1], 2, 0, 2)
    spreds = try ml_tree_predict(stump, xxor_test, 4)
    stump_ok = 1.0
    for i in 0..4 { if spreds[i] != 0 { stump_ok = 0.0 } }

    b = bytes_new(256)
    bytes_push_f64(b, r2_ridge)
    bytes_push_f64(b, w_norm_low)
    bytes_push_f64(b, w_norm_hi)
    bytes_push_f64(b, acc_log)
    bytes_push_f64(b, p_neg_max)
    bytes_push_f64(b, p_pos_min)
    bytes_push_f64(b, km1.inertia)
    bytes_push_f64(b, km3.inertia)
    bytes_push_f64(b, km_pure)
    bytes_push_f64(b, km_dup.inertia)
    bytes_push_f64(b, acc_knn1)
    bytes_push_f64(b, acc_knn3)
    bytes_push_f64(b, acc_xor)
    bytes_push_f64(b, acc_xor_test)
    bytes_push_f64(b, stump_ok)
    fs_write_file("__OUT_BIN__", b)
    return 0
}

run {
    rc = run_suite() or 1
    if rc != 0 { exit(rc) }
}
"""
    vals, _ = build_and_read_f64_stream(src)
    r2_ridge, wn_lo, wn_hi, acc_log, p_neg, p_pos, km1_in, km3_in, km_pure, km_dup_in, knn1, knn3, xor_tr, xor_te, stump_ok = vals
    assert r2_ridge > 0.999, f"Ridge R2 too low: {r2_ridge}"
    assert wn_hi < wn_lo, f"Ridge L2 shrinkage failed: hi={wn_hi} >= lo={wn_lo}"
    assert acc_log >= 0.95, f"Logistic accuracy too low: {acc_log}"
    assert p_neg < 0.2 and p_pos > 0.8, f"Logistic probas poorly calibrated: p_neg={p_neg}, p_pos={p_pos}"
    assert km3_in < 0.01 * km1_in, f"KMeans inertia did not drop: k1={km1_in}, k3={km3_in}"
    assert km_pure == 1.0, f"KMeans cluster purity failed: {km_pure}"
    assert_close("km_dup_inertia", km_dup_in, 0.0, 1e-9)
    assert knn1 == 1.0 and knn3 == 1.0, f"kNN accuracy failed: k1={knn1}, k3={knn3}"
    assert xor_tr == 1.0 and xor_te == 1.0, f"CART XOR accuracy failed: train={xor_tr}, test={xor_te}"
    assert stump_ok == 1.0, "CART depth-0 stump failed"
    return f"Ridge R2={r2_ridge:.6f}, Logistic acc={acc_log:.2f}, KMeans3 inertia={km3_in:.3f} (100% pure), kNN=100%, CART XOR=100%"


# =============================================================================
# 4. Evaluation Metrics (Exact Analytical Formulas)
# =============================================================================

def test_evaluation_metrics():
    src = """allow alloc
allow stdout
allow fs.write

use std/math
use std/ml allow alloc

fn run_suite() int ! str {
    yt: [float] = [3.0, -0.5, 2.0, 7.0]
    yp: [float] = [2.5, 0.0, 2.0, 8.0]
    mse_v = try ml_mse(yt, yp)
    rmse_v = try ml_rmse(yt, yp)
    mae_v = try ml_mae(yt, yp)
    r2_v = try ml_r2_score(yt, yp)

    # Binary classification: TP=2, FP=1, FN=1, TN=2
    bt: [int] = [1, 1, 1, 0, 0, 0]
    bp: [int] = [1, 1, 0, 1, 0, 0]
    acc_v = try ml_accuracy(bt, bp)
    prec_v = try ml_precision_binary(bt, bp)
    rec_v = try ml_recall_binary(bt, bp)
    f1_v = try ml_f1_binary(bt, bp)

    # Zero-division safe cases (all 0 predictions / all 0 labels)
    z0: [int] = [0, 0, 0]
    prec_z = try ml_precision_binary(z0, z0)
    rec_z = try ml_recall_binary(z0, z0)
    f1_z = try ml_f1_binary(z0, z0)

    # 3-class confusion matrix
    mt: [int] = [0, 0, 1, 1, 2, 2]
    mp: [int] = [0, 1, 1, 2, 2, 0]
    cm = try ml_confusion_matrix(mt, mp, 3)

    # Cross-entropy loss
    probs: [float] = [0.7, 0.2, 0.1, 0.1, 0.8, 0.1]
    targs: [int] = [0, 1]
    ce_v = try ml_cross_entropy_loss(probs, targs, 2, 3)

    b = bytes_new(256)
    bytes_push_f64(b, mse_v)
    bytes_push_f64(b, rmse_v)
    bytes_push_f64(b, mae_v)
    bytes_push_f64(b, r2_v)
    bytes_push_f64(b, acc_v)
    bytes_push_f64(b, prec_v)
    bytes_push_f64(b, rec_v)
    bytes_push_f64(b, f1_v)
    bytes_push_f64(b, prec_z)
    bytes_push_f64(b, rec_z)
    bytes_push_f64(b, f1_z)
    bytes_push_f64(b, ce_v)
    for i in 0..9 { bytes_push_f64(b, cm[i] as float) }
    fs_write_file("__OUT_BIN__", b)
    return 0
}

run {
    rc = run_suite() or 1
    if rc != 0 { exit(rc) }
}
"""
    vals, _ = build_and_read_f64_stream(src)
    # yt=[3,-0.5,2,7], yp=[2.5,0,2,8]: diffs=[0.5,-0.5,0,-1], sq=[0.25,0.25,0,1] -> mse=1.5/4=0.375
    assert_close("mse", vals[0], 0.375)
    assert_close("rmse", vals[1], math.sqrt(0.375))
    assert_close("mae", vals[2], 0.5)
    mean_y = (3.0 - 0.5 + 2.0 + 7.0) / 4.0
    ss_tot = sum((v - mean_y) ** 2 for v in [3.0, -0.5, 2.0, 7.0])
    assert_close("r2", vals[3], 1.0 - 1.5 / ss_tot)
    assert_close("acc", vals[4], 4.0 / 6.0)
    assert_close("prec", vals[5], 2.0 / 3.0)
    assert_close("rec", vals[6], 2.0 / 3.0)
    assert_close("f1", vals[7], 2.0 / 3.0)
    assert_close("prec_z", vals[8], 0.0)
    assert_close("rec_z", vals[9], 0.0)
    assert_close("f1_z", vals[10], 0.0)
    assert_close("ce", vals[11], -0.5 * (math.log(0.7) + math.log(0.8)), 1e-12)
    # cm rows: [1,1,0], [0,1,1], [1,0,1]
    expected_cm = [1, 1, 0, 0, 1, 1, 1, 0, 1]
    for i, ev in enumerate(expected_cm):
        assert_close(f"cm[{i}]", vals[12 + i], float(ev))
    return "all 10 evaluation metrics match exact analytical values"


# =============================================================================
# 5. Finite-Difference Gradient Checks (ALL 8 Differentiable Ops, tol < 1e-6!)
# =============================================================================

def test_all_finite_difference_gradients():
    src = """allow alloc
allow stdout
allow fs.write

use std/math
use std/ml allow alloc

pure fn dot_vec(a: [float], b: [float]) float {
    acc = 0.0
    for i in 0..len(a) {
        acc = acc + (a[i] * b[i])
    }
    return acc
}

fn run_suite() int ! str {
    h = 0.000001
    inv_2h = 0.5 / h

    # --- 1. ml_linear_backward (batch=2, in_d=3, out_d=2) ---
    x: [float] = [0.3, -1.2, 0.7, -0.5, 0.9, 1.4]
    w: [float] = [0.4, -0.3, 0.8, 0.2, -0.6, 0.5]
    bias: [float] = [0.1, -0.2]
    dout: [float] = [0.7, -0.4, 0.3, 1.1]
    dx: [float] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    dw: [float] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    db: [float] = [0.0, 0.0]
    ok1 = try ml_linear_backward(x, w, dout, 2, 3, 2, dx, dw, db)
    if not ok1 { fail "linear_backward failed" }

    max_err_lin = 0.0
    for i in 0..len(x) {
        orig = x[i]
        x[i] = orig + h
        fp = dot_vec(try ml_linear_forward(x, w, bias, 2, 3, 2), dout)
        x[i] = orig - h
        fm = dot_vec(try ml_linear_forward(x, w, bias, 2, 3, 2), dout)
        x[i] = orig
        err = abs(dx[i] - ((fp - fm) * inv_2h))
        if err > max_err_lin { max_err_lin = err }
    }
    for i in 0..len(w) {
        orig = w[i]
        w[i] = orig + h
        fp = dot_vec(try ml_linear_forward(x, w, bias, 2, 3, 2), dout)
        w[i] = orig - h
        fm = dot_vec(try ml_linear_forward(x, w, bias, 2, 3, 2), dout)
        w[i] = orig
        err = abs(dw[i] - ((fp - fm) * inv_2h))
        if err > max_err_lin { max_err_lin = err }
    }
    for i in 0..len(bias) {
        orig = bias[i]
        bias[i] = orig + h
        fp = dot_vec(try ml_linear_forward(x, w, bias, 2, 3, 2), dout)
        bias[i] = orig - h
        fm = dot_vec(try ml_linear_forward(x, w, bias, 2, 3, 2), dout)
        bias[i] = orig
        err = abs(db[i] - ((fp - fm) * inv_2h))
        if err > max_err_lin { max_err_lin = err }
    }

    # --- 2. ml_relu_backward (avoid kink at 0.0) ---
    xr: [float] = [-2.1, -0.35, 0.42, 1.7, -0.8, 3.2]
    dr: [float] = [0.5, -1.2, 0.9, -0.4, 0.6, 1.3]
    dx_relu = try ml_relu_backward(xr, dr)
    max_err_relu = 0.0
    for i in 0..len(xr) {
        orig = xr[i]
        xr[i] = orig + h
        fp = dot_vec(ml_relu_forward(xr), dr)
        xr[i] = orig - h
        fm = dot_vec(ml_relu_forward(xr), dr)
        xr[i] = orig
        err = abs(dx_relu[i] - ((fp - fm) * inv_2h))
        if err > max_err_relu { max_err_relu = err }
    }

    # --- 3. ml_gelu_backward ---
    xg: [float] = [-2.5, -0.7, 0.0, 0.45, 1.3, 2.8]
    dg: [float] = [0.8, -0.6, 1.1, -0.5, 0.9, -0.3]
    dx_gelu = try ml_gelu_backward(xg, dg)
    max_err_gelu = 0.0
    for i in 0..len(xg) {
        orig = xg[i]
        xg[i] = orig + h
        fp = dot_vec(ml_gelu_forward(xg), dg)
        xg[i] = orig - h
        fm = dot_vec(ml_gelu_forward(xg), dg)
        xg[i] = orig
        err = abs(dx_gelu[i] - ((fp - fm) * inv_2h))
        if err > max_err_gelu { max_err_gelu = err }
    }

    # --- 4. ml_silu_backward ---
    xs: [float] = [-3.0, -0.8, 0.0, 0.6, 1.5, 3.1]
    ds: [float] = [-0.7, 1.2, 0.4, -0.9, 0.5, 0.8]
    dx_silu = try ml_silu_backward(xs, ds)
    max_err_silu = 0.0
    for i in 0..len(xs) {
        orig = xs[i]
        xs[i] = orig + h
        fp = dot_vec(ml_silu_forward(xs), ds)
        xs[i] = orig - h
        fm = dot_vec(ml_silu_forward(xs), ds)
        xs[i] = orig
        err = abs(dx_silu[i] - ((fp - fm) * inv_2h))
        if err > max_err_silu { max_err_silu = err }
    }

    # --- 5. ml_rmsnorm_backward (batch=2, dim=4) ---
    xrn: [float] = [0.4, -1.1, 0.8, 1.5, -0.6, 0.3, -1.4, 0.9]
    wrn: [float] = [1.1, 0.8, 1.3, 0.6]
    drn: [float] = [0.5, -0.3, 0.9, -0.7, 0.4, 1.2, -0.5, 0.6]
    dx_rn: [float] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    dw_rn: [float] = [0.0, 0.0, 0.0, 0.0]
    eps_rn = 0.00001
    ok5 = try ml_rmsnorm_backward(xrn, wrn, drn, 2, 4, eps_rn, dx_rn, dw_rn)
    if not ok5 { fail "rmsnorm_backward failed" }
    max_err_rms = 0.0
    for i in 0..len(xrn) {
        orig = xrn[i]
        xrn[i] = orig + h
        fp = dot_vec(try ml_rmsnorm_forward(xrn, wrn, 2, 4, eps_rn), drn)
        xrn[i] = orig - h
        fm = dot_vec(try ml_rmsnorm_forward(xrn, wrn, 2, 4, eps_rn), drn)
        xrn[i] = orig
        err = abs(dx_rn[i] - ((fp - fm) * inv_2h))
        if err > max_err_rms { max_err_rms = err }
    }
    for i in 0..len(wrn) {
        orig = wrn[i]
        wrn[i] = orig + h
        fp = dot_vec(try ml_rmsnorm_forward(xrn, wrn, 2, 4, eps_rn), drn)
        wrn[i] = orig - h
        fm = dot_vec(try ml_rmsnorm_forward(xrn, wrn, 2, 4, eps_rn), drn)
        wrn[i] = orig
        err = abs(dw_rn[i] - ((fp - fm) * inv_2h))
        if err > max_err_rms { max_err_rms = err }
    }

    # --- 6. ml_softmax_ce_forward_backward (batch=2, vocab=4) ---
    logits: [float] = [1.2, -0.5, 0.3, 2.1, -1.0, 0.7, 1.5, -0.2]
    targs: [int] = [3, 1]
    dlogits: [float] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    dtmp: [float] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    ce_loss = try ml_softmax_ce_forward_backward(logits, targs, 2, 4, dlogits)
    max_err_ce = 0.0
    for i in 0..len(logits) {
        orig = logits[i]
        logits[i] = orig + h
        fp = try ml_softmax_ce_forward_backward(logits, targs, 2, 4, dtmp)
        logits[i] = orig - h
        fm = try ml_softmax_ce_forward_backward(logits, targs, 2, 4, dtmp)
        logits[i] = orig
        err = abs(dlogits[i] - ((fp - fm) * inv_2h))
        if err > max_err_ce { max_err_ce = err }
    }

    # --- 7. ml_lora_backward + ml_lora_merge equivalence ---
    ad = try ml_lora_new(3, 4, 2, 4.0, 77)
    # Set non-zero B so all gradients (dx, da, db) are non-trivial!
    b_init = ad.b
    b_init[0] = 0.25
    b_init[1] = -0.4
    b_init[2] = 0.3
    b_init[3] = 0.15
    b_init[4] = -0.2
    b_init[5] = 0.5
    b_init[6] = -0.35
    b_init[7] = 0.45
    xlora: [float] = [0.6, -0.9, 1.1, -0.3, 0.8, 0.5]
    dlora: [float] = [0.4, -0.7, 0.2, 0.9, -0.5, 0.3, 0.8, -0.6]
    dx_l: [float] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    da_l: [float] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    db_l: [float] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    ok7 = try ml_lora_backward(ad, xlora, dlora, 2, dx_l, da_l, db_l)
    if not ok7 { fail "lora_backward failed" }
    max_err_lora = 0.0
    for i in 0..len(xlora) {
        orig = xlora[i]
        xlora[i] = orig + h
        fp = dot_vec(try ml_lora_forward(ad, xlora, 2), dlora)
        xlora[i] = orig - h
        fm = dot_vec(try ml_lora_forward(ad, xlora, 2), dlora)
        xlora[i] = orig
        err = abs(dx_l[i] - ((fp - fm) * inv_2h))
        if err > max_err_lora { max_err_lora = err }
    }
    a_ref = ad.a
    for i in 0..len(a_ref) {
        orig = a_ref[i]
        a_ref[i] = orig + h
        fp = dot_vec(try ml_lora_forward(ad, xlora, 2), dlora)
        a_ref[i] = orig - h
        fm = dot_vec(try ml_lora_forward(ad, xlora, 2), dlora)
        a_ref[i] = orig
        err = abs(da_l[i] - ((fp - fm) * inv_2h))
        if err > max_err_lora { max_err_lora = err }
    }
    for i in 0..len(b_init) {
        orig = b_init[i]
        b_init[i] = orig + h
        fp = dot_vec(try ml_lora_forward(ad, xlora, 2), dlora)
        b_init[i] = orig - h
        fm = dot_vec(try ml_lora_forward(ad, xlora, 2), dlora)
        b_init[i] = orig
        err = abs(db_l[i] - ((fp - fm) * inv_2h))
        if err > max_err_lora { max_err_lora = err }
    }
    # Merge equivalence: x @ merge(base_w, ad) == x @ base_w + ml_lora_forward(ad, x)
    base_w: [float] = [0.1, -0.2, 0.3, 0.4, -0.5, 0.6, -0.7, 0.8, 0.9, -0.1, 0.2, -0.3]
    z_bias: [float] = [0.0, 0.0, 0.0, 0.0]
    merged_w = try ml_lora_merge(ad, base_w)
    y_merged = try ml_linear_forward(xlora, merged_w, z_bias, 2, 3, 4)
    y_base = try ml_linear_forward(xlora, base_w, z_bias, 2, 3, 4)
    y_ad = try ml_lora_forward(ad, xlora, 2)
    max_err_merge = 0.0
    for i in 0..len(y_merged) {
        err = abs(y_merged[i] - (y_base[i] + y_ad[i]))
        if err > max_err_merge { max_err_merge = err }
    }

    # --- 8. ml_dpo_grad + extreme margin overflow safety ---
    pi_c = -1.25
    pi_r = -2.40
    ref_c = -1.60
    ref_r = -2.10
    beta = 0.25
    og: [float] = [0.0, 0.0]
    dpo_l = try ml_dpo_grad(pi_c, pi_r, ref_c, ref_r, beta, og)
    dpo_l_chk = try ml_dpo_loss(pi_c, pi_r, ref_c, ref_r, beta)
    if abs(dpo_l - dpo_l_chk) > 0.000000000001 { fail "dpo loss mismatch" }
    fp_c = try ml_dpo_loss(pi_c + h, pi_r, ref_c, ref_r, beta)
    fm_c = try ml_dpo_loss(pi_c - h, pi_r, ref_c, ref_r, beta)
    fp_r = try ml_dpo_loss(pi_c, pi_r + h, ref_c, ref_r, beta)
    fm_r = try ml_dpo_loss(pi_c, pi_r - h, ref_c, ref_r, beta)
    max_err_dpo = abs(og[0] - ((fp_c - fm_c) * inv_2h))
    e_r = abs(og[1] - ((fp_r - fm_r) * inv_2h))
    if e_r > max_err_dpo { max_err_dpo = e_r }
    # Extreme margin: z = -1000.0 -> loss == 1000.0 (no exp overflow!)
    dpo_ext_neg = try ml_dpo_loss(-1000.0, 0.0, 0.0, 0.0, 1.0)
    dpo_ext_pos = try ml_dpo_loss(1000.0, 0.0, 0.0, 0.0, 1.0)

    b = bytes_new(256)
    bytes_push_f64(b, max_err_lin)
    bytes_push_f64(b, max_err_relu)
    bytes_push_f64(b, max_err_gelu)
    bytes_push_f64(b, max_err_silu)
    bytes_push_f64(b, max_err_rms)
    bytes_push_f64(b, max_err_ce)
    bytes_push_f64(b, max_err_lora)
    bytes_push_f64(b, max_err_merge)
    bytes_push_f64(b, max_err_dpo)
    bytes_push_f64(b, dpo_ext_neg)
    bytes_push_f64(b, dpo_ext_pos)
    bytes_push_f64(b, ce_loss)
    fs_write_file("__OUT_BIN__", b)
    return 0
}

run {
    rc = run_suite() or 1
    if rc != 0 { exit(rc) }
}
"""
    vals, _ = build_and_read_f64_stream(src)
    names = ["linear", "relu", "gelu", "silu", "rmsnorm", "softmax_ce", "lora", "lora_merge", "dpo"]
    for i, nm in enumerate(names):
        assert math.isfinite(vals[i]) and vals[i] < 1e-6, f"gradcheck {nm} failed: max_err={vals[i]:.3e}"
    assert_close("dpo_ext_neg", vals[9], 1000.0, 1e-9)
    assert_close("dpo_ext_pos", vals[10], 0.0, 1e-12)
    worst = max(vals[:9])
    return f"all 8 differentiable ops + lora_merge passed FD check (worst err={worst:.2e} < 1e-6)"


# =============================================================================
# 6. Optimizers, Cosine LR, Clip Grad Norm, Xavier Init & AllReduce
# =============================================================================

def test_optimizers_scheduler_and_allreduce():
    src = """allow alloc
allow stdout
allow fs.write

use std/math
use std/ml allow alloc

fn run_suite() int ! str {
    # Exact 2-step AdamW verification
    st = try ml_adamw_new(2)
    p: [float] = [1.0, -2.0]
    g1: [float] = [0.5, -0.25]
    g2: [float] = [0.25, 0.5]
    st = try ml_adamw_step(st, p, g1, 0.1, 0.9, 0.999, 0.00000001, 0.01)
    st = try ml_adamw_step(st, p, g2, 0.1, 0.9, 0.999, 0.00000001, 0.01)
    if st.step != 2 { fail "adamw step count wrong" }

    # Grad clipping: norm = 5.0 -> clip to 2.0 -> new norm = 2.0
    gc: [float] = [3.0, 4.0]
    orig_n = try ml_clip_grad_norm(gc, 2.0)
    # Below threshold: untouched
    gc2: [float] = [0.6, 0.8]
    orig_n2 = try ml_clip_grad_norm(gc2, 2.0)

    # Cosine LR schedule
    lr0 = try ml_cosine_lr(0, 10, 110, 0.01, 0.001)
    lr5 = try ml_cosine_lr(5, 10, 110, 0.01, 0.001)
    lr10 = try ml_cosine_lr(10, 10, 110, 0.01, 0.001)
    lr60 = try ml_cosine_lr(60, 10, 110, 0.01, 0.001)
    lr110 = try ml_cosine_lr(110, 10, 110, 0.01, 0.001)
    lr200 = try ml_cosine_lr(200, 10, 110, 0.01, 0.001)

    # Xavier init determinism & bounds
    xv1 = try ml_init_xavier(64, 64, 1234)
    xv2 = try ml_init_xavier(64, 64, 1234)
    lim = math_sqrt(6.0 / 128.0)
    xv_ok = 1.0
    for i in 0..len(xv1) {
        if xv1[i] != xv2[i] { xv_ok = 0.0 }
        if abs(xv1[i]) > lim { xv_ok = 0.0 }
    }

    # Distributed AllReduce mean (3 workers x 4 params)
    wg: [float] = [
        1.0, 2.0, 3.0, 4.0,
        4.0, 5.0, 6.0, 7.0,
        7.0, 8.0, 9.0, 10.0
    ]
    ar = try ml_allreduce_mean(wg, 3, 4)

    b = bytes_new(256)
    bytes_push_f64(b, p[0])
    bytes_push_f64(b, p[1])
    bytes_push_f64(b, orig_n)
    bytes_push_f64(b, gc[0])
    bytes_push_f64(b, gc[1])
    bytes_push_f64(b, orig_n2)
    bytes_push_f64(b, gc2[0])
    bytes_push_f64(b, lr0)
    bytes_push_f64(b, lr5)
    bytes_push_f64(b, lr10)
    bytes_push_f64(b, lr60)
    bytes_push_f64(b, lr110)
    bytes_push_f64(b, lr200)
    bytes_push_f64(b, xv_ok)
    for i in 0..4 { bytes_push_f64(b, ar[i]) }
    fs_write_file("__OUT_BIN__", b)
    return 0
}

run {
    rc = run_suite() or 1
    if rc != 0 { exit(rc) }
}
"""
    vals, _ = build_and_read_f64_stream(src)

    # Exact Python reference for 2-step AdamW
    p_ref = [1.0, -2.0]
    m_ref = [0.0, 0.0]
    v_ref = [0.0, 0.0]
    for step, g in enumerate([[0.5, -0.25], [0.25, 0.5]], start=1):
        bc1 = 1.0 - 0.9 ** step
        bc2 = 1.0 - 0.999 ** step
        for i in range(2):
            m_ref[i] = 0.9 * m_ref[i] + 0.1 * g[i]
            v_ref[i] = 0.999 * v_ref[i] + 0.001 * g[i] * g[i]
            p_ref[i] = p_ref[i] * (1.0 - 0.1 * 0.01) - (0.1 / bc1) * (m_ref[i] / (math.sqrt(v_ref[i] / bc2) + 1e-8))

    assert_close("adamw_p0", vals[0], p_ref[0], 1e-11)
    assert_close("adamw_p1", vals[1], p_ref[1], 1e-11)
    assert_close("clip_orig_n", vals[2], 5.0)
    assert_close("clip_gc0", vals[3], 1.2)
    assert_close("clip_gc1", vals[4], 1.6)
    assert_close("clip_orig_n2", vals[5], 1.0)
    assert_close("clip_gc2_0", vals[6], 0.6)
    assert_close("lr0", vals[7], 0.0)
    assert_close("lr5", vals[8], 0.005)
    assert_close("lr10", vals[9], 0.01)
    assert_close("lr60", vals[10], 0.0055)
    assert_close("lr110", vals[11], 0.001)
    assert_close("lr200", vals[12], 0.001)
    assert vals[13] == 1.0, "Xavier init determinism/bounds failed"
    for i, ev in enumerate([4.0, 5.0, 6.0, 7.0]):
        assert_close(f"allreduce[{i}]", vals[14 + i], ev)
    return "AdamW + clip_grad_norm + cosine_lr + xavier + allreduce exact"


# =============================================================================
# 7. End-to-End 2-Layer MLP + LoRA + AdamW + Cosine LR + AllReduce Convergence
# =============================================================================

def test_e2e_mlp_lora_distributed_convergence():
    src = """allow alloc
allow stdout
allow fs.write

use std/math
use std/ml allow alloc

fn run_suite() int ! str {
    # 3-class non-linear 2D dataset split across 2 data-parallel workers (6 samples per worker)
    # Class 0: around (-2, -2) and (2, 2); Class 1: around (-2, 2); Class 2: around (2, -2)
    xw0: [float] = [
        -2.0, -2.0, 2.0, 2.0,
        -2.0, 2.0, -1.7, 2.2,
        2.0, -2.0, 1.8, -2.1
    ]
    yw0: [int] = [0, 0, 1, 1, 2, 2]

    xw1: [float] = [
        -1.8, -2.2, 2.2, 1.9,
        -2.3, 1.8, -1.9, 2.1,
        2.1, -1.8, 1.9, -2.3
    ]
    yw1: [int] = [0, 0, 1, 1, 2, 2]

    in_d = 2
    hid = 8
    out_d = 3
    rank = 2
    b_w = 6

    w1 = try ml_init_xavier(in_d, hid, 11)
    b1: [float] = seq_new(hid)
    for i in 0..hid { push(b1, 0.0) }
    rn_w: [float] = seq_new(hid)
    for i in 0..hid { push(rn_w, 1.0) }
    w2 = try ml_init_xavier(hid, out_d, 22)
    b2: [float] = seq_new(out_d)
    for i in 0..out_d { push(b2, 0.0) }
    lora = try ml_lora_new(hid, out_d, rank, 2.0, 33)

    opt_w1 = try ml_adamw_new(len(w1))
    opt_b1 = try ml_adamw_new(len(b1))
    opt_rn = try ml_adamw_new(len(rn_w))
    opt_w2 = try ml_adamw_new(len(w2))
    opt_b2 = try ml_adamw_new(len(b2))
    opt_la = try ml_adamw_new(len(lora.a))
    opt_lb = try ml_adamw_new(len(lora.b))

    # Scratch buffers
    dx1: [float] = seq_new(b_w * in_d)
    for i in 0..(b_w * in_d) { push(dx1, 0.0) }
    dx_rn: [float] = seq_new(b_w * hid)
    for i in 0..(b_w * hid) { push(dx_rn, 0.0) }
    dx2: [float] = seq_new(b_w * hid)
    for i in 0..(b_w * hid) { push(dx2, 0.0) }
    dx_l: [float] = seq_new(b_w * hid)
    for i in 0..(b_w * hid) { push(dx_l, 0.0) }
    dlog: [float] = seq_new(b_w * out_d)
    for i in 0..(b_w * out_d) { push(dlog, 0.0) }

    dw1_0: [float] = seq_new(len(w1))
    dw1_1: [float] = seq_new(len(w1))
    for i in 0..len(w1) { push(dw1_0, 0.0); push(dw1_1, 0.0) }
    db1_0: [float] = seq_new(len(b1))
    db1_1: [float] = seq_new(len(b1))
    for i in 0..len(b1) { push(db1_0, 0.0); push(db1_1, 0.0) }
    drn_0: [float] = seq_new(len(rn_w))
    drn_1: [float] = seq_new(len(rn_w))
    for i in 0..len(rn_w) { push(drn_0, 0.0); push(drn_1, 0.0) }
    dw2_0: [float] = seq_new(len(w2))
    dw2_1: [float] = seq_new(len(w2))
    for i in 0..len(w2) { push(dw2_0, 0.0); push(dw2_1, 0.0) }
    db2_0: [float] = seq_new(len(b2))
    db2_1: [float] = seq_new(len(b2))
    for i in 0..len(b2) { push(db2_0, 0.0); push(db2_1, 0.0) }
    dla_0: [float] = seq_new(len(lora.a))
    dla_1: [float] = seq_new(len(lora.a))
    for i in 0..len(lora.a) { push(dla_0, 0.0); push(dla_1, 0.0) }
    dlb_0: [float] = seq_new(len(lora.b))
    dlb_1: [float] = seq_new(len(lora.b))
    for i in 0..len(lora.b) { push(dlb_0, 0.0); push(dlb_1, 0.0) }

    total_steps = 120
    loss_start = 0.0
    loss_end = 0.0

    for step in 0..total_steps {
        # Worker 0 forward/backward
        h1_0 = try ml_linear_forward(xw0, w1, b1, b_w, in_d, hid)
        rn_0 = try ml_rmsnorm_forward(h1_0, rn_w, b_w, hid, 0.00001)
        act_0 = ml_silu_forward(rn_0)
        base_0 = try ml_linear_forward(act_0, w2, b2, b_w, hid, out_d)
        lad_0 = try ml_lora_forward(lora, act_0, b_w)
        for i in 0..len(base_0) { base_0[i] = base_0[i] + lad_0[i] }
        l0 = try ml_softmax_ce_forward_backward(base_0, yw0, b_w, out_d, dlog)
        ok = try ml_linear_backward(act_0, w2, dlog, b_w, hid, out_d, dx2, dw2_0, db2_0)
        ok = try ml_lora_backward(lora, act_0, dlog, b_w, dx_l, dla_0, dlb_0)
        for i in 0..len(dx2) { dx2[i] = dx2[i] + dx_l[i] }
        dact_0 = try ml_silu_backward(rn_0, dx2)
        ok = try ml_rmsnorm_backward(h1_0, rn_w, dact_0, b_w, hid, 0.00001, dx_rn, drn_0)
        ok = try ml_linear_backward(xw0, w1, dx_rn, b_w, in_d, hid, dx1, dw1_0, db1_0)

        # Worker 1 forward/backward
        h1_1 = try ml_linear_forward(xw1, w1, b1, b_w, in_d, hid)
        rn_1 = try ml_rmsnorm_forward(h1_1, rn_w, b_w, hid, 0.00001)
        act_1 = ml_silu_forward(rn_1)
        base_1 = try ml_linear_forward(act_1, w2, b2, b_w, hid, out_d)
        lad_1 = try ml_lora_forward(lora, act_1, b_w)
        for i in 0..len(base_1) { base_1[i] = base_1[i] + lad_1[i] }
        l1 = try ml_softmax_ce_forward_backward(base_1, yw1, b_w, out_d, dlog)
        ok = try ml_linear_backward(act_1, w2, dlog, b_w, hid, out_d, dx2, dw2_1, db2_1)
        ok = try ml_lora_backward(lora, act_1, dlog, b_w, dx_l, dla_1, dlb_1)
        for i in 0..len(dx2) { dx2[i] = dx2[i] + dx_l[i] }
        dact_1 = try ml_silu_backward(rn_1, dx2)
        ok = try ml_rmsnorm_backward(h1_1, rn_w, dact_1, b_w, hid, 0.00001, dx_rn, drn_1)
        ok = try ml_linear_backward(xw1, w1, dx_rn, b_w, in_d, hid, dx1, dw1_1, db1_1)
        if not ok { fail "backward failed" }

        avg_loss = 0.5 * (l0 + l1)
        if step == 0 { loss_start = avg_loss }
        loss_end = avg_loss

        # AllReduce mean across the 2 workers for every parameter tensor
        flat_w1: [float] = seq_new(2 * len(w1))
        for i in 0..len(w1) { push(flat_w1, dw1_0[i]) }
        for i in 0..len(w1) { push(flat_w1, dw1_1[i]) }
        gw1 = try ml_allreduce_mean(flat_w1, 2, len(w1))

        flat_b1: [float] = seq_new(2 * len(b1))
        for i in 0..len(b1) { push(flat_b1, db1_0[i]) }
        for i in 0..len(b1) { push(flat_b1, db1_1[i]) }
        gb1 = try ml_allreduce_mean(flat_b1, 2, len(b1))

        flat_rn: [float] = seq_new(2 * len(rn_w))
        for i in 0..len(rn_w) { push(flat_rn, drn_0[i]) }
        for i in 0..len(rn_w) { push(flat_rn, drn_1[i]) }
        grn = try ml_allreduce_mean(flat_rn, 2, len(rn_w))

        flat_w2: [float] = seq_new(2 * len(w2))
        for i in 0..len(w2) { push(flat_w2, dw2_0[i]) }
        for i in 0..len(w2) { push(flat_w2, dw2_1[i]) }
        gw2 = try ml_allreduce_mean(flat_w2, 2, len(w2))

        flat_b2: [float] = seq_new(2 * len(b2))
        for i in 0..len(b2) { push(flat_b2, db2_0[i]) }
        for i in 0..len(b2) { push(flat_b2, db2_1[i]) }
        gb2 = try ml_allreduce_mean(flat_b2, 2, len(b2))

        flat_la: [float] = seq_new(2 * len(lora.a))
        for i in 0..len(lora.a) { push(flat_la, dla_0[i]) }
        for i in 0..len(lora.a) { push(flat_la, dla_1[i]) }
        gla = try ml_allreduce_mean(flat_la, 2, len(lora.a))

        flat_lb: [float] = seq_new(2 * len(lora.b))
        for i in 0..len(lora.b) { push(flat_lb, dlb_0[i]) }
        for i in 0..len(lora.b) { push(flat_lb, dlb_1[i]) }
        glb = try ml_allreduce_mean(flat_lb, 2, len(lora.b))

        # Clip gradients & step with Cosine LR + AdamW
        n1 = try ml_clip_grad_norm(gw1, 5.0)
        n2 = try ml_clip_grad_norm(gw2, 5.0)
        if (n1 < 0.0) or (n2 < 0.0) { fail "bad grad norm" }
        lr = try ml_cosine_lr(step + 1, 10, total_steps, 0.05, 0.005)
        opt_w1 = try ml_adamw_step(opt_w1, w1, gw1, lr, 0.9, 0.999, 0.00000001, 0.001)
        opt_b1 = try ml_adamw_step(opt_b1, b1, gb1, lr, 0.9, 0.999, 0.00000001, 0.0)
        opt_rn = try ml_adamw_step(opt_rn, rn_w, grn, lr, 0.9, 0.999, 0.00000001, 0.0)
        opt_w2 = try ml_adamw_step(opt_w2, w2, gw2, lr, 0.9, 0.999, 0.00000001, 0.001)
        opt_b2 = try ml_adamw_step(opt_b2, b2, gb2, lr, 0.9, 0.999, 0.00000001, 0.0)
        opt_la = try ml_adamw_step(opt_la, lora.a, gla, lr, 0.9, 0.999, 0.00000001, 0.0)
        opt_lb = try ml_adamw_step(opt_lb, lora.b, glb, lr, 0.9, 0.999, 0.00000001, 0.0)
    }

    # Evaluate accuracy using merged LoRA weights!
    w2_merged = try ml_lora_merge(lora, w2)
    h1_e = try ml_linear_forward(xw0, w1, b1, b_w, in_d, hid)
    rn_e = try ml_rmsnorm_forward(h1_e, rn_w, b_w, hid, 0.00001)
    act_e = ml_silu_forward(rn_e)
    logits_e = try ml_linear_forward(act_e, w2_merged, b2, b_w, hid, out_d)
    preds: [int] = seq_new(b_w)
    for r in 0..b_w {
        off = r * out_d
        bi = 0
        bv = logits_e[off]
        for c in 1..out_d {
            if logits_e[off + c] > bv {
                bv = logits_e[off + c]
                bi = c
            }
        }
        push(preds, bi)
    }
    acc = try ml_accuracy(yw0, preds)

    b = bytes_new(64)
    bytes_push_f64(b, loss_start)
    bytes_push_f64(b, loss_end)
    bytes_push_f64(b, acc)
    fs_write_file("__OUT_BIN__", b)
    return 0
}

run {
    rc = run_suite() or 1
    if rc != 0 { exit(rc) }
}
"""
    vals, _ = build_and_read_f64_stream(src)
    loss_start, loss_end, acc = vals
    drop_pct = 100.0 * (1.0 - loss_end / loss_start)
    assert loss_end < 0.2 * loss_start, f"loss did not decrease >80%: start={loss_start:.4f}, end={loss_end:.4f} ({drop_pct:.1f}%)"
    assert acc == 1.0, f"merged MLP+LoRA accuracy={acc} != 1.0"
    return f"loss {loss_start:.4f} -> {loss_end:.4f} (-{drop_pct:.1f}%), merged LoRA acc={acc*100:.0f}%"


# =============================================================================
# 8. Adversarial & Fail-Closed Error Tests (Zero Crashes / Zero Traps!)
# =============================================================================

def test_fail_closed_adversarial():
    src = """allow alloc
allow stdout

use std/math
use std/ml allow alloc

run {
    empty_f: [float] = seq_new(0)
    empty_i: [int] = seq_new(0)
    nan_v = math_nan()
    inf_v = math_inf()
    good2: [float] = [1.0, 2.0]
    good4: [float] = [1.0, 2.0, 3.0, 4.0]
    nan4: [float] = [1.0, nan_v, 3.0, 4.0]
    inf4: [float] = [1.0, inf_v, 3.0, 4.0]
    const3: [float] = [5.0, 5.0, 5.0]

    # 1..6: Scalers bad shape, NaN, Inf, zero-std/range manual state
    print(is_err(ml_scaler_fit(empty_f, 0, 2)))
    print(is_err(ml_scaler_fit(good2, 2, 2)))
    print(is_err(ml_scaler_fit(nan4, 2, 2)))
    print(is_err(ml_scaler_fit(inf4, 2, 2)))
    bad_sc = StandardScaler(means: [0.0], stds: [0.0], n_features: 1)
    print(is_err(ml_scaler_transform(bad_sc, [1.0], 1)))
    bad_mm = MinMaxScaler(mins: [0.0], ranges: [-1.0], n_features: 1)
    print(is_err(ml_minmax_transform(bad_mm, [1.0], 1)))

    # 7..11: Split & one-hot errors
    print(is_err(ml_train_test_split(1, 0.2, 1)))
    print(is_err(ml_train_test_split(10, 0.0, 1)))
    print(is_err(ml_train_test_split(10, 1.0, 1)))
    print(is_err(ml_one_hot(empty_i, 3)))
    print(is_err(ml_one_hot([0, 3], 3)))

    # 12..17: Classical ML invalid hyperparams / shapes / NaN
    print(is_err(ml_ridge_fit(good4, 2, 2, good2, -0.1, 0.01, 10)))
    print(is_err(ml_logistic_fit(good4, 2, 2, [0.0, 2.0], 0.0, 0.01, 10)))
    print(is_err(ml_kmeans_fit(good4, 2, 2, 0, 10, 1)))
    print(is_err(ml_kmeans_fit(good4, 2, 2, 3, 10, 1)))
    print(is_err(ml_knn_predict_class(good4, [0, 1], 2, 2, good2, 1, 0, 2)))
    print(is_err(ml_knn_predict_class(good4, [0, 5], 2, 2, good2, 1, 1, 2)))

    # 18..21: CART Tree invalid depth / min_samples / cyclic corrupted tree
    print(is_err(ml_tree_fit(good4, 2, 2, [0, 1], 2, 17, 2)))
    print(is_err(ml_tree_fit(good4, 2, 2, [0, 1], 2, -1, 2)))
    print(is_err(ml_tree_fit(good4, 2, 2, [0, 1], 2, 2, 1)))
    cyc_tree = DecisionTree(feat: [0], thresh: [1.0], left: [0], right: [0], leaf_class: [0], n_features: 1, n_classes: 2)
    print(is_err(ml_tree_predict(cyc_tree, [0.5], 1)))

    # 22..29: Metrics zero-variance, NaN, bad binary labels, bad probs
    print(is_err(ml_r2_score(const3, const3)))
    print(is_err(ml_mse(nan4, good4)))
    print(is_err(ml_mae(good2, good4)))
    print(is_err(ml_precision_binary([0, 2], [0, 1])))
    print(is_err(ml_recall_binary([0, 1], [-1, 1])))
    print(is_err(ml_f1_binary(empty_i, empty_i)))
    print(is_err(ml_confusion_matrix([0, 1], [0, 2], 2)))
    print(is_err(ml_cross_entropy_loss([-0.1, 1.1], [0], 1, 2)))

    # 30..39: Optimizers, layers, LoRA, DPO, AllReduce fail-closed
    bad_opt = AdamWState(m: [0.0], v: [-1.0], step: 0)
    print(is_err(ml_adamw_step(bad_opt, [1.0], [0.1], 0.01, 0.9, 0.999, 0.00000001, 0.0)))
    print(is_err(ml_clip_grad_norm(nan4, 1.0)))
    print(is_err(ml_clip_grad_norm(good2, 0.0)))
    print(is_err(ml_cosine_lr(-1, 5, 10, 0.01, 0.001)))
    print(is_err(ml_cosine_lr(1, 5, 10, 0.001, 0.01)))
    print(is_err(ml_rmsnorm_forward(good4, good2, 2, 2, 0.0)))
    print(is_err(ml_softmax_ce_forward_backward(good4, [0, 5], 2, 2, [0.0, 0.0, 0.0, 0.0])))
    print(is_err(ml_lora_new(4, 4, 0, 1.0, 1)))
    print(is_err(ml_dpo_loss(0.0, 0.0, 0.0, 0.0, 0.0)))
    print(is_err(ml_dpo_grad(0.0, 0.0, 0.0, 0.0, 0.1, [0.0])))
    print(is_err(ml_allreduce_mean(inf4, 2, 2)))
}
"""
    out = build_and_run_spar(src)
    lines = out.strip().splitlines()
    assert len(lines) == 40, f"expected 40 checks, got {len(lines)}: {lines}"
    bad = [i + 1 for i, ln in enumerate(lines) if ln.strip() != "true"]
    assert not bad, f"fail-closed error checks returned false at indices: {bad}"
    return "40/40 fail-closed adversarial error checks passed with 0 traps"


def test_red_team_edge_regressions():
    """Red-team regressions: INT64_MIN seeds, dirty backward buffers, extreme 1e308/1e200 scales, n=1 edges."""
    src = """allow alloc
allow stdout
allow fs.write

use std/math
use std/ml allow alloc

fn run_suite() int ! str {
    # 1. Extreme 64-bit seeds (0, -1, INT64_MIN, INT64_MAX) -> zero Trap 101!
    i64_max = 9223372036854775807
    i64_min = (-9223372036854775807) - 1
    sp_min = try ml_train_test_split(10, 0.3, i64_min)
    sp_max = try ml_train_test_split(10, 0.3, i64_max)
    sp_z = try ml_train_test_split(10, 0.3, 0)
    sp_neg = try ml_train_test_split(10, 0.3, -1)
    xv_min = try ml_init_xavier(4, 4, i64_min)
    la_min = try ml_lora_new(4, 4, 2, 2.0, i64_min)
    if ((len(sp_min.train_idx) + len(sp_max.train_idx)) + (len(sp_z.train_idx) + len(sp_neg.train_idx))) != 28 {
        fail "extreme seed split bad size"
    }
    if (len(xv_min) != 16) or (len(la_min.a) != 8) {
        fail "extreme seed init bad size"
    }

    # 2. Dirty pre-filled backward buffers MUST be overwritten cleanly
    dx_dirty: [float] = [999.0, 999.0]
    dw_dirty: [float] = [999.0, 999.0]
    db_dirty: [float] = [999.0]
    ok_l = try ml_linear_backward([1.0, 2.0], [3.0, 4.0], [5.0], 1, 2, 1, dx_dirty, dw_dirty, db_dirty)
    if not ok_l { fail "linear dirty failed" }
    # Expected: dx=[15, 20], dw=[5, 10], db=[5]
    if ((abs(dx_dirty[0] - 15.0) > 0.000001) or (abs(dw_dirty[1] - 10.0) > 0.000001)) or (abs(db_dirty[0] - 5.0) > 0.000001) {
        fail "linear_backward did not zero dirty buffers"
    }
    dx_rn: [float] = [999.0, 999.0]
    dw_rn: [float] = [999.0, 999.0]
    ok_r = try ml_rmsnorm_backward([1.0, 1.0], [1.0, 1.0], [0.0, 0.0], 1, 2, 0.00001, dx_rn, dw_rn)
    if (not ok_r) or ((abs(dx_rn[0]) > 0.000001) or (abs(dw_rn[0]) > 0.000001)) {
        fail "rmsnorm_backward did not zero dirty buffers"
    }

    # 3. Extreme 1e308 allreduce overflow-safe fallback & CART +-1e308 midpoint split
    big_p = math_pow(10.0, 308.0)
    big_n = 0.0 - big_p
    ar_ext = try ml_allreduce_mean([big_p, big_n, big_p, big_n], 2, 2)
    tr_ext = try ml_tree_fit([big_n, big_p], 2, 1, [0, 1], 2, 2, 2)
    tp_ext = try ml_tree_predict(tr_ext, [big_n, big_p], 2)
    if (tp_ext[0] != 0) or (tp_ext[1] != 1) {
        fail "CART extreme +-1e308 split failed"
    }

    # 4. kNN distance overflow & AdamW step overflow fail closed
    e200 = math_pow(10.0, 200.0)
    knn_ovf = is_err(ml_knn_predict_class([0.0 - e200], [1], 1, 1, [e200], 1, 1, 2))
    st_ovf = AdamWState(m: [0.0], v: [0.0], step: 2147483647)
    adam_ovf = is_err(ml_adamw_step(st_ovf, [1.0], [0.1], 0.01, 0.9, 0.999, 0.00000001, 0.0))
    if (not knn_ovf) or (not adam_ovf) {
        fail "overflow fail-closed check missed"
    }

    # 5. Activations on +Inf, -Inf, NaN
    spec: [float] = [math_inf(), 0.0 - math_inf(), math_nan()]
    r_s = ml_relu_forward(spec)
    g_s = ml_gelu_forward(spec)
    s_s = ml_silu_forward(spec)
    if (not math_is_inf(r_s[0])) or ((r_s[1] != 0.0) or (not math_is_nan(r_s[2]))) {
        fail "relu special values wrong"
    }
    if (not math_is_inf(g_s[0])) or ((g_s[1] != 0.0) or (not math_is_nan(g_s[2]))) {
        fail "gelu special values wrong"
    }
    if (not math_is_inf(s_s[0])) or ((s_s[1] != 0.0) or (not math_is_nan(s_s[2]))) {
        fail "silu special values wrong"
    }

    # 6. Single-sample (n=1) edge cases
    sc1 = try ml_scaler_fit([42.0], 1, 1)
    xs1 = try ml_scaler_transform(sc1, [42.0], 1)
    mm1 = try ml_minmax_fit([42.0], 1, 1)
    xm1 = try ml_minmax_transform(mm1, [42.0], 1)
    km1 = try ml_kmeans_fit([42.0], 1, 1, 1, 5, 1)
    tr1 = try ml_tree_fit([42.0], 1, 1, [0], 2, 4, 2)
    tp1 = try ml_tree_predict(tr1, [42.0], 1)
    if ((xs1[0] != 0.0) or (xm1[0] != 0.0)) or ((km1.inertia != 0.0) or (tp1[0] != 0)) {
        fail "single-sample n=1 edge failed"
    }

    b = bytes_new(32)
    bytes_push_f64(b, ar_ext[0])
    bytes_push_f64(b, ar_ext[1])
    bytes_push_f64(b, big_p)
    fs_write_file("__OUT_BIN__", b)
    return 0
}

run {
    rc = run_suite() or 1
    if rc != 0 { exit(rc) }
}
"""
    vals, _ = build_and_read_f64_stream(src)
    big_p = vals[2]
    assert math.isfinite(vals[0]) and vals[0] == big_p, f"allreduce +1e308 failed: got={vals[0]} expected={big_p}"
    assert math.isfinite(vals[1]) and vals[1] == -big_p, f"allreduce -1e308 failed: got={vals[1]} expected={-big_p}"
    return "INT64_MIN seeds, dirty grad buffers, +-1e308 CART/allreduce, kNN/AdamW overflow guards, +-Inf/NaN, n=1 edges PASS"


def test_red_team_16b_regressions():
    """Round-16B red-team regressions (RT-02..RT-09, RT-11..RT-14)."""
    src = """allow alloc
allow stdout
allow fs.write

use std/math
use std/ml allow alloc

pure fn make_dbl_max() float {
    p32 = 4294967296.0
    p64 = p32 * p32
    p128 = p64 * p64
    p256 = p128 * p128
    p512 = p256 * p256
    p511 = p512 * 0.5
    m52 = 1.0 / (p32 * 1048576.0)
    return ((2.0 - m52) * p511) * p512
}

fn run_suite() int ! str {
    e308 = math_pow(10.0, 308.0)
    e200 = math_pow(10.0, 200.0)
    e100 = math_pow(10.0, 100.0)
    e_m20 = math_pow(10.0, -20.0)
    e_m160 = math_pow(10.0, -160.0)
    e_m200 = math_pow(10.0, -200.0)
    subn = math_pow(10.0, -310.0)
    dmax = make_dbl_max()

    # RT-02: ml_softmax_ce_forward_backward cancellation & atomic fail-closed
    dl_ok: [float] = [0.0, 0.0]
    ce_big = try ml_softmax_ce_forward_backward([e308, e308], [0], 1, 2, dl_ok)
    dl_guard: [float] = [42.0, -7.0]
    ce_ovf_err = is_err(ml_softmax_ce_forward_backward([e308, 0.0 - e308], [1], 1, 2, dl_guard))
    if (not ce_ovf_err) or ((dl_guard[0] != 42.0) or (dl_guard[1] != -7.0)) {
        fail "RT-02: softmax_ce failed to fail closed atomically"
    }

    # RT-03: ml_adamw_step atomic fail-closed (no +Inf moment poisoning or partial write)
    aw_p: [float] = [3.0, 4.0]
    aw_m: [float] = [0.5, 0.6]
    aw_v: [float] = [0.1, 0.2]
    aw_st = AdamWState(m: aw_m, v: aw_v, step: 0)
    aw_err1 = is_err(ml_adamw_step(aw_st, aw_p, [1.0, e200], 0.01, 0.9, 0.999, 0.00000001, 0.0))
    if (not aw_err1) or (((aw_p[0] != 3.0) or (aw_p[1] != 4.0)) or ((aw_m[0] != 0.5) or (aw_v[1] != 0.2))) {
        fail "RT-03: adamw g=1e200 mutated state or failed to reject"
    }
    aw_err2 = is_err(ml_adamw_step(aw_st, aw_p, [0.1, 0.1], e308, 0.9, 0.999, 0.00000001, e100))
    if (not aw_err2) or (aw_p[0] != 3.0) {
        fail "RT-03: adamw decay overflow failed to reject atomically"
    }

    # RT-04: ml_rmsnorm_forward & backward scale-normalized for x=[1e200, 1e200] + finite check
    rn_fwd = try ml_rmsnorm_forward([e200, e200], [2.0, 3.0], 1, 2, 0.00001)
    rn_dx: [float] = [0.0, 0.0]
    rn_dw: [float] = [0.0, 0.0]
    rn_bwd_ok = try ml_rmsnorm_backward([e200, e200], [2.0, 3.0], [1.0, -1.0], 1, 2, 0.00001, rn_dx, rn_dw)
    if not rn_bwd_ok { fail "RT-04: rmsnorm_backward on 1e200 failed" }
    rn_dx_guard: [float] = [11.0, 22.0]
    rn_dw_guard: [float] = [33.0, 44.0]
    rn_bwd_ovf = is_err(ml_rmsnorm_backward([1.0, 1.0], [e200, e200], [e200, e200], 1, 2, 0.00001, rn_dx_guard, rn_dw_guard))
    if (not rn_bwd_ovf) or ((rn_dx_guard[0] != 11.0) or (rn_dw_guard[0] != 33.0)) {
        fail "RT-04: rmsnorm_backward overflow did not fail closed atomically"
    }

    # RT-05: ml_clip_grad_norm [1e308] clipped to 1e-20 -> [1e-20]
    gc_ext: [float] = [e308]
    gc_norm = try ml_clip_grad_norm(gc_ext, e_m20)

    # RT-06: subnormal positive std/range 1e-310 scales cleanly to 1.0
    sc_sub = StandardScaler(means: [0.0], stds: [subn], n_features: 1)
    xs_sub = try ml_scaler_transform(sc_sub, [subn, 0.0], 2)
    mm_sub = MinMaxScaler(mins: [0.0], ranges: [subn], n_features: 1)
    xm_sub = try ml_minmax_transform(mm_sub, [subn, 0.0], 2)

    # RT-07: ml_logistic_predict_proba fails closed on logit overflow
    lm_big = LogisticModel(weights: [e200], bias: 0.0, n_features: 1)
    lm_err = is_err(ml_logistic_predict_proba(lm_big, [e200], 1))
    if not lm_err { fail "RT-07: logistic_predict_proba did not fail on logit overflow" }

    # RT-08: ml_kmeans_predict & fit fail closed on d2 overflow + online mean on [1e308, 1e308]
    km_big = KMeansModel(centroids: [0.0, 1.0], k: 2, n_dims: 1, inertia: 0.0, iters: 1)
    km_pred_ovf = is_err(ml_kmeans_predict(km_big, [e200], 1))
    km_fit_ovf = is_err(ml_kmeans_fit([e200, 0.0 - e200], 2, 1, 1, 5, 1))
    if (not km_pred_ovf) or (not km_fit_ovf) {
        fail "RT-08: kmeans did not fail closed on d2 overflow"
    }
    km_same = try ml_kmeans_fit([e308, e308], 2, 1, 1, 5, 1)

    # RT-09: linear & lora forward/backward/merge fail closed on output overflow
    lin_f_ovf = is_err(ml_linear_forward([e200], [e200], [0.0], 1, 1, 1))
    lin_b_ovf = is_err(ml_linear_backward([e200], [e200], [e200], 1, 1, 1, [0.0], [0.0], [0.0]))
    la_ovf = LoraAdapter(a: [e200], b: [e200], in_d: 1, out_d: 1, rank: 1, alpha: 1.0)
    lora_f_ovf = is_err(ml_lora_forward(la_ovf, [e200], 1))
    lora_b_ovf = is_err(ml_lora_backward(la_ovf, [1.0], [e200], 1, [0.0], [0.0], [0.0]))
    lora_m_ovf = is_err(ml_lora_merge(la_ovf, [0.0]))
    if ((not lin_f_ovf) or (not lin_b_ovf)) or (((not lora_f_ovf) or (not lora_b_ovf)) or (not lora_m_ovf)) {
        fail "RT-09: linear/lora did not fail closed on output overflow"
    }

    # RT-11: ml_allreduce_mean with n_workers=11 x [DBL_MAX] stays finite DBL_MAX
    wg11_p: [float] = seq_new(11)
    wg11_n: [float] = seq_new(11)
    for w in 0..11 {
        push(wg11_p, dmax)
        push(wg11_n, 0.0 - dmax)
    }
    ar11_p = try ml_allreduce_mean(wg11_p, 11, 1)
    ar11_n = try ml_allreduce_mean(wg11_n, 11, 1)

    # RT-12: ml_r2_score splits ss_tot overflow vs zero variance + checks R2 overflow
    r2_tot_msg = ""
    _r2a = ml_r2_score([0.0, e200], [0.0, e200]) catch err {
        r2_tot_msg = err
        0.0
    }
    r2_zero_msg = ""
    _r2b = ml_r2_score([5.0, 5.0], [5.0, 5.0]) catch err {
        r2_zero_msg = err
        0.0
    }
    r2_ovf_msg = ""
    _r2c = ml_r2_score([0.0, e_m160], [e100, e100]) catch err {
        r2_ovf_msg = err
        0.0
    }
    if (str_index_of(r2_tot_msg, "total sum overflow") < 0) or ((str_index_of(r2_zero_msg, "zero variance") < 0) or (str_index_of(r2_ovf_msg, "R2 overflow") < 0)) {
        fail "RT-12: ml_r2_score diagnostic split mismatch"
    }

    # RT-13: _ml_check_lora rejects alpha <= 0.0
    la_zero = LoraAdapter(a: [1.0], b: [1.0], in_d: 1, out_d: 1, rank: 1, alpha: 0.0)
    la_neg = LoraAdapter(a: [1.0], b: [1.0], in_d: 1, out_d: 1, rank: 1, alpha: -2.0)
    if ((not is_err(ml_lora_forward(la_zero, [1.0], 1))) or (not is_err(ml_lora_backward(la_neg, [1.0], [1.0], 1, [0.0], [0.0], [0.0])))) or (not is_err(ml_lora_merge(la_neg, [1.0]))) {
        fail "RT-13: _ml_check_lora failed to reject alpha <= 0"
    }

    # RT-14: ml_rmse max-abs scaled for 1e200 and 1e-200
    rmse_hi = try ml_rmse([e200], [0.0])
    rmse_lo = try ml_rmse([e_m200], [0.0])

    b = bytes_new(256)
    bytes_push_f64(b, ce_big)
    bytes_push_f64(b, dl_ok[0])
    bytes_push_f64(b, dl_ok[1])
    bytes_push_f64(b, rn_fwd[0])
    bytes_push_f64(b, rn_fwd[1])
    bytes_push_f64(b, rn_dw[0])
    bytes_push_f64(b, rn_dw[1])
    bytes_push_f64(b, rn_dx[0] * e200)
    bytes_push_f64(b, rn_dx[1] * e200)
    bytes_push_f64(b, gc_norm)
    bytes_push_f64(b, gc_ext[0])
    bytes_push_f64(b, xs_sub[0])
    bytes_push_f64(b, xs_sub[1])
    bytes_push_f64(b, xm_sub[0])
    bytes_push_f64(b, xm_sub[1])
    bytes_push_f64(b, km_same.centroids[0])
    bytes_push_f64(b, km_same.inertia)
    bytes_push_f64(b, ar11_p[0])
    bytes_push_f64(b, ar11_n[0])
    bytes_push_f64(b, dmax)
    bytes_push_f64(b, rmse_hi / e200)
    bytes_push_f64(b, rmse_lo / e_m200)
    bytes_push_f64(b, e308)
    bytes_push_f64(b, e_m20)
    fs_write_file("__OUT_BIN__", b)
    return 0
}

run {
    rc = run_suite() or 1
    if rc != 0 { exit(rc) }
}
"""
    vals, _ = build_and_read_f64_stream(src)
    (
        ce_big, dl0, dl1, rn_f0, rn_f1, rn_dw0, rn_dw1, rn_dx0_s, rn_dx1_s,
        gc_norm, gc_v, xs_s0, xs_s1, xm_s0, xm_s1, km_c0, km_in,
        ar11_p, ar11_n, dmax, rmse_hi_r, rmse_lo_r, e308, e_m20
    ) = vals
    assert_close("RT-02 ce_big", ce_big, math.log(2.0), 1e-12)
    assert_close("RT-02 dl0", dl0, -0.5, 1e-12)
    assert_close("RT-02 dl1", dl1, 0.5, 1e-12)
    assert_close("RT-04 rn_fwd[0]", rn_f0, 2.0, 1e-12)
    assert_close("RT-04 rn_fwd[1]", rn_f1, 3.0, 1e-12)
    assert_close("RT-04 rn_dw[0]", rn_dw0, 1.0, 1e-12)
    assert_close("RT-04 rn_dw[1]", rn_dw1, -1.0, 1e-12)
    assert_close("RT-04 rn_dx[0]*1e200", rn_dx0_s, 2.5, 1e-12)
    assert_close("RT-04 rn_dx[1]*1e200", rn_dx1_s, -2.5, 1e-12)
    assert math.isfinite(gc_norm) and abs(gc_norm - e308) / e308 < 1e-12
    assert_close("RT-05 clip_grad_norm [1e308]->1e-20", gc_v, e_m20, 1e-32)
    assert_close("RT-06 scaler subn[0]", xs_s0, 1.0, 1e-12)
    assert_close("RT-06 scaler subn[1]", xs_s1, 0.0, 1e-12)
    assert_close("RT-06 minmax subn[0]", xm_s0, 1.0, 1e-12)
    assert_close("RT-06 minmax subn[1]", xm_s1, 0.0, 1e-12)
    assert math.isfinite(km_c0) and km_c0 == e308, f"RT-08 kmeans [1e308, 1e308] centroid={km_c0}"
    assert_close("RT-08 km_same inertia", km_in, 0.0, 1e-12)
    assert math.isfinite(ar11_p) and ar11_p == dmax, f"RT-11 allreduce 11xDBL_MAX={ar11_p}"
    assert math.isfinite(ar11_n) and ar11_n == -dmax, f"RT-11 allreduce 11x-DBL_MAX={ar11_n}"
    assert_close("RT-14 rmse_hi/1e200", rmse_hi_r, 1.0, 1e-12)
    assert_close("RT-14 rmse_lo/1e-200", rmse_lo_r, 1.0, 1e-12)
    return "all 12 Round-16B std/ml regressions (RT-02..RT-09, RT-11..RT-14) PASS"


# =============================================================================
# 9. Cross-Target Compilation Matrix (aarch64, x86_64, macos-arm64, windows-x86_64)
# =============================================================================

def test_cross_target_builds():
    src = """allow alloc
allow stdout

use std/math
use std/ml allow alloc

fn smoke() int ! str {
    x: [float] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]
    xs = try ml_scaler_fit_transform(x, 3, 2)
    mm = try ml_minmax_fit(x, 3, 2)
    xm = try ml_minmax_transform(mm, x, 3)
    sp = try ml_train_test_split(6, 0.33, 42)
    oh = try ml_one_hot([0, 1, 2], 3)
    rm = try ml_ridge_fit(x, 3, 2, [1.0, 2.0, 3.0], 0.01, 0.05, 5)
    rp = try ml_linear_predict(rm, x, 3)
    lm = try ml_logistic_fit(x, 3, 2, [0.0, 0.0, 1.0], 0.01, 0.05, 5)
    lp = try ml_logistic_predict(lm, x, 3, 0.5)
    km = try ml_kmeans_fit(x, 3, 2, 2, 5, 7)
    kp = try ml_kmeans_predict(km, x, 3)
    kn = try ml_knn_predict_class(x, [0, 1, 1], 3, 2, [1.5, 2.5], 1, 1, 2)
    tr = try ml_tree_fit(x, 3, 2, [0, 1, 1], 2, 2, 2)
    tp = try ml_tree_predict(tr, x, 3)
    mse = try ml_mse(rp, [1.0, 2.0, 3.0])
    ad = try ml_lora_new(2, 2, 1, 1.0, 9)
    lf = try ml_lora_forward(ad, xs, 3)
    dpo = try ml_dpo_loss(-1.0, -2.0, -1.5, -1.8, 0.1)
    ar = try ml_allreduce_mean([1.0, 2.0, 3.0, 4.0], 2, 2)
    xv = try ml_init_xavier(2, 2, 5)
    if ((((len(xm) + len(sp.train_idx)) + (len(oh) + len(lp))) + ((len(kp) + len(kn)) + (len(tp) + len(lf)))) + (len(ar) + len(xv))) > 0 {
        if (mse >= 0.0) and (dpo >= 0.0) {
            return 0
        }
    }
    return 1
}

run {
    rc = smoke() or 1
    if rc == 0 { print("XCOMPILE_OK") } else { exit(rc) }
}
"""
    targets = [
        ("aarch64", b"\x7fELF"),
        ("x86_64", b"\x7fELF"),
        ("macos-arm64", b"\xcf\xfa\xed\xfe"),
        ("windows-x86_64", b"MZ"),
    ]
    sizes = []
    with tempfile.TemporaryDirectory() as d:
        sp = os.path.join(d, "ml_smoke.spar")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(src)
        for tgt, magic in targets:
            outp = os.path.join(d, f"ml_smoke_{tgt}")
            r = run_cmd([SPAR_BIN, "build", sp, f"--target={tgt}", "-o", outp])
            assert r.returncode == 0, f"cross-compile --target={tgt} failed:\n{r.stdout}\n{r.stderr}"
            raw = open(outp, "rb").read()
            assert raw.startswith(magic), f"bad magic for {tgt}: {raw[:4]!r} != {magic!r}"
            sizes.append(f"{tgt}={len(raw)//1024}KB")
            if tgt == "aarch64" and os.uname().machine == "aarch64":
                rr = subprocess.run([outp], capture_output=True, text=True, timeout=30)
                assert rr.returncode == 0 and rr.stdout.strip() == "XCOMPILE_OK", \
                    f"native smoke run failed: rc={rr.returncode} out={rr.stdout!r}"
    return ", ".join(sizes)


def main():
    print(f"=== std/ml.spar Comprehensive Test Suite (SPAR_BIN={SPAR_BIN}) ===")
    run_test("static", "fmt_strict_inspect_alloc_only", test_static_contract)
    run_test("preprocess", "scalers_split_onehot", test_preprocessing_and_splitting)
    run_test("classical", "ridge_logistic_kmeans_knn_cart", test_classical_ml_models)
    run_test("metrics", "all_10_evaluation_metrics", test_evaluation_metrics)
    run_test("autograd", "finite_difference_all_8_ops", test_all_finite_difference_gradients)
    run_test("optim", "adamw_clip_cosine_xavier_allreduce", test_optimizers_scheduler_and_allreduce)
    run_test("e2e", "2layer_mlp_lora_adamw_cosine_allreduce_convergence", test_e2e_mlp_lora_distributed_convergence)
    run_test("security", "40_fail_closed_adversarial_checks", test_fail_closed_adversarial)
    run_test("redteam", "extreme_seeds_dirty_buffers_1e308_overflow_n1", test_red_team_edge_regressions)
    run_test("redteam16b", "rt02_to_rt14_atomicity_scaling_overflow_checks", test_red_team_16b_regressions)
    run_test("xcompile", "4_target_matrix_a64_x64_macos_win64", test_cross_target_builds)

    print(f"\nSUMMARY: {_passed} PASS, {_failed} FAIL (total {_passed + _failed})")
    sys.exit(0 if _failed == 0 else 1)


if __name__ == "__main__":
    main()
