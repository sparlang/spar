#!/usr/bin/env python3
"""
Honest, Reproducible, Checksum-Verified AI/ML Multi-Language Benchmark Suite for SparLang.

Compares SparLang's zero-C AI/ML runtime & stdlib (default + `--sandbox` with full safety
traps & W^X) against up to 5 external ecosystems:
  - Rust (`rustc --edition=2021 -C opt-level=3`)
  - Go (`go build`)
  - C (`gcc -O3 -lm`)
  - Python + NumPy (`numpy`)
  - Pure Python (`python3` stdlib only)

Workloads:
  Core Tensor & Vector Search:
    1. tensor_matmul            — 256x256x3 dense f64 matmul (`Tensor` `@` NEON/AVX2 parallel kernel)
    2. vec_hnsw                 — `std/vec` HNSW cosine index (1,000 x 32-dim inserts + 200 top-5 queries)
  `std/ml` Classical ML, Pre-Training, Post-Training & Distributed Sync:
    3. ml_kmeans                — K-Means++ clustering (1,500 points x 16 dims x 8 clusters x 15 iters)
    4. ml_logreg_adamw          — Binary Logistic Regression + AdamW (1,000 samples x 24 features x 40 epochs)
    5. ml_mlp_lora_dpo          — 2-layer MLP + LoRA (rank=8) fwd/bwd + Softmax CE + DPO + AdamW (25 steps)
    6. ml_distributed_allreduce — 4-worker AllReduce + grad-clip + Cosine LR + AdamW (16,384 params x 25 steps)

Methodology:
  - 1 warmup run + N measured runs (default N=5), reporting median wall-clock ms.
  - All 6/6 benchmarks pass `./bin/spar check --strict` (0 warnings) and run both
    default and `--sandbox` (Landlock + Seccomp-BPF on Linux / Seatbelt on macOS).
  - Exact bit-for-bit identical stdout checksum required across EVERY language.
"""

import argparse
import ctypes
import datetime
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
IS_WINDOWS = sys.platform == "win32"
EXE_EXT = ".exe" if IS_WINDOWS else ""

ALL_WORKLOADS = [
    "tensor_matmul",
    "vec_hnsw",
    "infer_transformer",
    "ml_kmeans",
    "ml_logreg_adamw",
    "ml_mlp_lora_dpo",
    "ml_distributed_allreduce",
]


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_uint32),
        ("dwMemoryLoad", ctypes.c_uint32),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


# =============================================================================
# Toolchain Discovery & System Helpers
# =============================================================================


def find_executable(name, extra_paths):
    found = shutil.which(name)
    if found:
        return found
    for p in extra_paths:
        ep = os.path.expanduser(p)
        if os.path.isfile(ep) and (IS_WINDOWS or os.access(ep, os.X_OK)):
            return ep
    return None


def discover_toolchains(spar_override=None):
    override = spar_override or os.environ.get("SPAR_BIN")
    if override:
        cand = os.path.abspath(override)
        spar_bin = cand if (os.path.isfile(cand) and (IS_WINDOWS or os.access(cand, os.X_OK))) else None
    elif IS_WINDOWS:
        spar_bin = None
        for cand in (
            os.path.join(ROOT, "bin", "spar.exe"),
            os.path.join(ROOT, "bin", "spar-windows-x86_64.exe"),
            os.path.join(ROOT, "win_ci_artifacts", "spar-windows-x86_64.exe"),
            shutil.which("spar"),
        ):
            if cand and os.path.isfile(cand):
                spar_bin = os.path.abspath(cand)
                break
    else:
        cand = os.path.join(ROOT, "bin", "spar")
        spar_bin = cand if (os.path.isfile(cand) and os.access(cand, os.X_OK)) else None

    rustc_extra = ["~/.cargo/bin/rustc.exe"] if IS_WINDOWS else ["~/.cargo/bin/rustc", "/usr/local/bin/rustc"]
    go_extra = [r"C:\Program Files\Go\bin\go.exe"] if IS_WINDOWS else ["~/.local/go/bin/go", "/usr/local/go/bin/go", "/opt/homebrew/bin/go"]
    gcc_extra = [] if IS_WINDOWS else ["/usr/bin/gcc", "/usr/local/bin/gcc"]

    rustc_bin = find_executable("rustc", rustc_extra)
    go_bin = find_executable("go", go_extra)
    gcc_bin = find_executable("gcc", gcc_extra)
    py_bin = sys.executable

    numpy_ver = None
    try:
        r = subprocess.run(
            [py_bin, "-c", "import numpy; print(numpy.__version__)"],
            capture_output=True,
            text=True,
            check=True,
        )
        numpy_ver = r.stdout.strip()
    except Exception:
        numpy_ver = None

    tc = {
        "spar": spar_bin,
        "rustc": rustc_bin,
        "go": go_bin,
        "gcc": gcc_bin,
        "python3": py_bin,
        "numpy": py_bin if numpy_ver else None,
    }

    versions = {}

    def first_line(cmd):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=True)
            out = (r.stdout or r.stderr).strip()
            return out.splitlines()[0] if out else "unknown"
        except Exception:
            return "unknown"

    if spar_bin:
        versions["Spar"] = first_line([spar_bin, "--version"])
    if rustc_bin:
        versions["Rust"] = first_line([rustc_bin, "--version"]) + " (-C opt-level=3)"
    if go_bin:
        versions["Go"] = first_line([go_bin, "version"])
    if gcc_bin:
        versions["C (gcc -O3)"] = first_line([gcc_bin, "--version"]) + " (-O3)"
    if numpy_ver:
        versions["Python + NumPy"] = f"{first_line([py_bin, '--version'])} + NumPy {numpy_ver}"
    if py_bin:
        versions["Pure Python"] = first_line([py_bin, "--version"])

    return tc, versions


def collect_metadata(versions, warmup, runs):
    uname = platform.uname()
    ram_gb = None
    if os.path.isfile("/proc/meminfo"):
        with open("/proc/meminfo") as f:
            for ln in f:
                if ln.startswith("MemTotal:"):
                    ram_gb = round(int(ln.split()[1]) / (1024.0 * 1024.0), 1)
                    break
    elif uname.system == "Darwin":
        try:
            out = subprocess.run(
                ["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, check=True
            ).stdout
            ram_gb = round(int(out.strip()) / (1024.0 ** 3), 1)
        except Exception:
            ram_gb = None
    elif uname.system == "Windows":
        try:
            ms = MEMORYSTATUSEX()
            ms.dwLength = ctypes.sizeof(ms)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                ram_gb = round(ms.ullTotalPhys / (1024.0 ** 3), 1)
        except Exception:
            ram_gb = None

    return {
        "run_date": datetime.date.today().isoformat(),
        "os": f"{uname.system} {uname.release}",
        "arch": uname.machine,
        "cpu_cores": os.cpu_count(),
        "ram_gb": ram_gb,
        "warmup_runs": warmup,
        "measured_runs": runs,
        "methodology": (
            f"Median of {runs} runs after {warmup} warmup run; exact stdout checksum "
            "verification across every language; all 6/6 benchmarks pass `spar check --strict` "
            "(0 warnings); verified both default and `--sandbox`."
        ),
        "toolchains": versions,
    }


def count_sloc(source, comment_prefix):
    n = 0
    for ln in source.splitlines():
        s = ln.strip()
        if not s or s.startswith(comment_prefix):
            continue
        n += 1
    return n


def run_capture(cmd, cwd=ROOT, env=None):
    t0 = time.perf_counter()
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=cwd, env=env)
    t1 = time.perf_counter()
    if r.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={r.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
        )
    return (t1 - t0) * 1000.0, r.stdout.strip()


def measure_rss_kb(cmd, cwd=ROOT):
    system = platform.system()
    if system == "Linux" and os.path.isfile("/usr/bin/time"):
        r = subprocess.run(["/usr/bin/time", "-f", "%M", *cmd], capture_output=True, text=True, cwd=cwd)
        if r.returncode == 0:
            lines = [ln.strip() for ln in r.stderr.strip().splitlines() if ln.strip()]
            if lines:
                try:
                    return int(lines[-1])
                except ValueError:
                    pass
    elif system == "Darwin" and os.path.isfile("/usr/bin/time"):
        r = subprocess.run(["/usr/bin/time", "-l", *cmd], capture_output=True, text=True, cwd=cwd)
        if r.returncode == 0:
            m = re.search(r"(\d+)\s+maximum resident set size", r.stderr)
            if m:
                return int(round(int(m.group(1)) / 1024.0))
    elif system == "Windows":
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=cwd,
            )
            proc.communicate()
            if proc.returncode == 0:
                k32 = ctypes.windll.kernel32
                pmc = PROCESS_MEMORY_COUNTERS()
                pmc.cb = ctypes.sizeof(pmc)
                if k32.K32GetProcessMemoryInfo(
                    ctypes.c_void_p(int(proc._handle)),
                    ctypes.byref(pmc),
                    pmc.cb,
                ):
                    return int(pmc.PeakWorkingSetSize // 1024)
        except Exception:
            pass
    return None


def bench_runs(cmd, warmup, runs, cwd=ROOT):
    for _ in range(warmup):
        run_capture(cmd, cwd=cwd)
    samples = []
    last_out = None
    for _ in range(runs):
        ms, out = run_capture(cmd, cwd=cwd)
        if last_out is not None and out != last_out:
            raise RuntimeError(f"Non-deterministic output for {cmd}: {out!r} != {last_out!r}")
        last_out = out
        samples.append(ms)
    return statistics.median(samples), samples, last_out


def bench_compile(src_path, source_text, comment_prefix, build_fn, td, tag, compile_runs=3):
    """Measure clean compile time (1 warmup + compile_runs with unique comment tags)."""
    ext = os.path.splitext(src_path)[1]

    def run_one(suffix):
        s_tmp = os.path.join(td, f"cmp_{tag}_{suffix}{ext}")
        o_tmp = os.path.join(td, f"bin_{tag}_{suffix}{EXE_EXT}")
        with open(s_tmp, "w", encoding="utf-8") as f:
            f.write(source_text + f"\n{comment_prefix} bench_tag_{suffix}\n")
        ms, _ = run_capture(build_fn(s_tmp, o_tmp))
        return ms, o_tmp

    run_one("warmup")
    samples = []
    last_bin = None
    for r in range(compile_runs):
        ms, b = run_one(f"r{r}")
        samples.append(ms)
        last_bin = b
    return statistics.median(samples), os.path.getsize(last_bin), last_bin


# =============================================================================
# Workload 1: tensor_matmul (256 x 256 x 3 Dense f64 Matrix Multiply)
# Exact dyadic 1/8 entries guarantee exact 1/64 products -> 0 rounding drift
# across NEON, AVX2, OpenBLAS, scalar C/Rust/Go, and Pure Python!
# =============================================================================

MATMUL_SPAR = r'''allow stdout
allow alloc

use std/math

run {
    n = 256
    a = tensor_zeros(n, n)
    b = tensor_zeros(n, n)
    for r in 0..n {
        for c in 0..n {
            va = (((((r * 17) + (c * 31)) % 15) - 7) as float) * 0.125
            vb = (((((r * 13) + (c * 29)) % 15) - 7) as float) * 0.125
            tensor_set(a, r, c, va)
            tensor_set(b, r, c, vb)
        }
    }

    acc = 0.0
    for p in 0..3 {
        cur = tensor_get(b, p, p)
        tensor_set(b, p, p, cur + 0.125)
        cmat = a @ b
        for r in 0..n {
            for c in 0..n {
                acc = acc + tensor_get(cmat, r, c)
            }
        }
        tensor_free(cmat)
    }
    tensor_free(a)
    tensor_free(b)

    ck = math_round(acc * 64.0) as int
    print("MATMUL=" + int_to_str(ck))
}
'''

MATMUL_C = r'''#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#define N 256

int main(void) {
    double *a = (double *)calloc((size_t)N * N, sizeof(double));
    double *b = (double *)calloc((size_t)N * N, sizeof(double));
    double *c = (double *)calloc((size_t)N * N, sizeof(double));
    for (int r = 0; r < N; r++) {
        for (int col = 0; col < N; col++) {
            a[r * N + col] = (double)(((r * 17 + col * 31) % 15) - 7) * 0.125;
            b[r * N + col] = (double)(((r * 13 + col * 29) % 15) - 7) * 0.125;
        }
    }
    double acc = 0.0;
    for (int p = 0; p < 3; p++) {
        b[p * N + p] += 0.125;
        for (int i = 0; i < N * N; i++) c[i] = 0.0;
        for (int i = 0; i < N; i++) {
            for (int k = 0; k < N; k++) {
                double aik = a[i * N + k];
                const double *bk = &b[k * N];
                double *ci = &c[i * N];
                for (int j = 0; j < N; j++) {
                    ci[j] += aik * bk[j];
                }
            }
        }
        for (int i = 0; i < N * N; i++) acc += c[i];
    }
    long long ck = llround(acc * 64.0);
    printf("MATMUL=%lld\n", ck);
    free(a);
    free(b);
    free(c);
    return 0;
}
'''

MATMUL_RUST = r'''fn main() {
    const N: usize = 256;
    let mut a = vec![0.0_f64; N * N];
    let mut b = vec![0.0_f64; N * N];
    let mut c = vec![0.0_f64; N * N];
    for r in 0..N {
        for col in 0..N {
            a[r * N + col] = (((r * 17 + col * 31) % 15) as i64 - 7) as f64 * 0.125;
            b[r * N + col] = (((r * 13 + col * 29) % 15) as i64 - 7) as f64 * 0.125;
        }
    }
    let mut acc = 0.0_f64;
    for p in 0..3 {
        b[p * N + p] += 0.125;
        c.fill(0.0);
        for i in 0..N {
            let ci = &mut c[i * N..(i + 1) * N];
            for k in 0..N {
                let aik = a[i * N + k];
                let bk = &b[k * N..(k + 1) * N];
                for j in 0..N {
                    ci[j] += aik * bk[j];
                }
            }
        }
        for &v in &c {
            acc += v;
        }
    }
    let ck = (acc * 64.0).round() as i64;
    println!("MATMUL={}", ck);
}
'''

MATMUL_GO = r'''package main

import (
	"fmt"
	"math"
)

const N = 256

func main() {
	a := make([]float64, N*N)
	b := make([]float64, N*N)
	c := make([]float64, N*N)
	for r := 0; r < N; r++ {
		for col := 0; col < N; col++ {
			a[r*N+col] = float64(((r*17+col*31)%15)-7) * 0.125
			b[r*N+col] = float64(((r*13+col*29)%15)-7) * 0.125
		}
	}
	acc := 0.0
	for p := 0; p < 3; p++ {
		b[p*N+p] += 0.125
		for i := range c {
			c[i] = 0.0
		}
		for i := 0; i < N; i++ {
			ci := c[i*N : (i+1)*N]
			for k := 0; k < N; k++ {
				aik := a[i*N+k]
				bk := b[k*N : (k+1)*N]
				for j := 0; j < N; j++ {
					ci[j] += aik * bk[j]
				}
			}
		}
		for _, v := range c {
			acc += v
		}
	}
	ck := int64(math.Round(acc * 64.0))
	fmt.Printf("MATMUL=%d\n", ck)
}
'''

MATMUL_NUMPY = r'''import numpy as np

def main():
    n = 256
    r = np.arange(n, dtype=np.int64)[:, None]
    c = np.arange(n, dtype=np.int64)[None, :]
    a = (((r * 17 + c * 31) % 15) - 7).astype(np.float64) * 0.125
    b = (((r * 13 + c * 29) % 15) - 7).astype(np.float64) * 0.125
    acc = 0.0
    for p in range(3):
        b[p, p] += 0.125
        cmat = a @ b
        acc += float(cmat.sum())
    ck = int(round(acc * 64.0))
    print(f"MATMUL={ck}")

if __name__ == "__main__":
    main()
'''

MATMUL_PY = r'''import operator

def main():
    n = 256
    a = [[(((r * 17 + c * 31) % 15) - 7) * 0.125 for c in range(n)] for r in range(n)]
    b = [[(((r * 13 + c * 29) % 15) - 7) * 0.125 for c in range(n)] for r in range(n)]
    mul = operator.mul
    acc = 0.0
    for p in range(3):
        b[p][p] += 0.125
        bt = [list(col) for col in zip(*b)]
        for row in a:
            for col in bt:
                acc += sum(map(mul, row, col))
    ck = int(round(acc * 64.0))
    print(f"MATMUL={ck}")

if __name__ == "__main__":
    main()
'''


# =============================================================================
# Workload 2: vec_hnsw (`std/vec` HNSW Cosine Index: 1,000 x 32-dim + 200 top-5)
# Exact algorithmic mirror of `std/vec.spar` HnswIndex (4 layers, m=12, ef=32,
# deterministic xorshift64 0x123456789ABCDEF level assignment, cosine distance).
# =============================================================================

HNSW_SPAR = r'''allow stdout
allow alloc

use std/math
use std/vec allow alloc

fn fill_unit_vec(v: Tensor, seed_id: int, dim: int) {
    cluster = seed_id % 16
    sq = 0.0
    for d in 0..dim {
        raw = ((((seed_id * 37) + (d * 53)) + ((seed_id % 13) * (d + 3))) % 199) - 99
        if (d == (cluster * 2)) or (d == ((cluster * 2) + 1)) {
            raw += 120
        }
        val = (raw as float) * 0.01
        tensor_set(v, 0, d, val)
        sq = sq + (val * val)
    }
    inv_n = 1.0 / math_sqrt(sq)
    for d in 0..dim {
        tensor_set(v, 0, d, tensor_get(v, 0, d) * inv_n)
    }
}

run {
    dim = 32
    n_vecs = 1000
    n_queries = 200
    k = 5

    idx = HnswIndex(
        dim: 0, max_n: 0, m_cap: 0, ef_search: 0, metric: 1,
        count: 0, entry_node: -1, top_layer: 0, rng_state: 1,
        vecs: tensor_zeros(1, 1), adj: ints_new(1), deg: ints_new(1), node_lvl: ints_new(1)
    )
    idx.init(dim, n_vecs, 12, 32, 1)

    v = tensor_zeros(1, dim)
    for i in 0..n_vecs {
        fill_unit_vec(v, i, dim)
        _nid = idx.insert(v)
    }

    out_ids = ints_new(k)
    out_dists = tensor_zeros(1, k)
    id_hash = 0
    dist_sum = 0.0
    for q in 0..n_queries {
        fill_unit_vec(v, 5000 + q, dim)
        got = idx.search_topk(v, k, out_ids, out_dists)
        for j in 0..got {
            id_hash += out_ids[j] * (j + 1)
            dist_sum = dist_sum + tensor_get(out_dists, 0, j)
        }
    }

    tensor_free(v)
    tensor_free(out_dists)
    idx.destroy()

    d_ck = math_round(dist_sum * 10000.0) as int
    print(("HNSW=" + int_to_str(id_hash)) + ("|" + int_to_str(d_ck)))
}
'''

HNSW_RUST = r'''fn fill_unit_vec(v: &mut [f64], seed_id: usize) {
    let dim = v.len();
    let cluster = seed_id % 16;
    let mut sq = 0.0_f64;
    for d in 0..dim {
        let mut raw = (((seed_id * 37 + d * 53 + (seed_id % 13) * (d + 3)) % 199) as i64) - 99;
        if d == cluster * 2 || d == cluster * 2 + 1 {
            raw += 120;
        }
        let val = (raw as f64) * 0.01;
        v[d] = val;
        sq += val * val;
    }
    let inv_n = 1.0 / sq.sqrt();
    for x in v.iter_mut() {
        *x *= inv_n;
    }
}

fn cosine_dist(a: &[f64], b: &[f64]) -> f64 {
    let mut dot = 0.0_f64;
    let mut na = 0.0_f64;
    let mut nb = 0.0_f64;
    for i in 0..a.len() {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    1.0 - dot / (na.sqrt() * nb.sqrt())
}

struct Hnsw {
    dim: usize,
    max_n: usize,
    m_cap: usize,
    ef_search: usize,
    count: usize,
    entry_node: isize,
    top_layer: usize,
    rng_state: u64,
    vecs: Vec<f64>,
    adj: Vec<usize>,
    deg: Vec<usize>,
}

impl Hnsw {
    fn new(dim: usize, max_n: usize, m_cap: usize, ef_search: usize) -> Self {
        Self {
            dim,
            max_n,
            m_cap,
            ef_search,
            count: 0,
            entry_node: -1,
            top_layer: 0,
            rng_state: 0x123456789ABCDEF,
            vecs: vec![0.0; max_n * dim],
            adj: vec![0; 4 * max_n * m_cap],
            deg: vec![0; 4 * max_n],
        }
    }

    fn next_level(&mut self) -> usize {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= (x >> 17) & 0x00007FFFFFFFFFFF;
        x ^= x << 5;
        self.rng_state = x & 0x7FFFFFFFFFFFFFFF;
        if self.rng_state == 0 {
            self.rng_state = 1;
        }
        let r = self.rng_state & 255;
        if r < 4 { 3 } else if r < 16 { 2 } else if r < 64 { 1 } else { 0 }
    }

    fn dist_nodes(&self, a: usize, b: usize) -> f64 {
        cosine_dist(&self.vecs[a * self.dim..(a + 1) * self.dim], &self.vecs[b * self.dim..(b + 1) * self.dim])
    }

    fn dist_query(&self, a: usize, q: &[f64]) -> f64 {
        cosine_dist(&self.vecs[a * self.dim..(a + 1) * self.dim], q)
    }

    fn add_edge(&mut self, layer: usize, u: usize, v: usize) {
        if u == v { return; }
        let idx_d = layer * self.max_n + u;
        let d_cur = self.deg[idx_d];
        let base = idx_d * self.m_cap;
        for i in 0..d_cur {
            if self.adj[base + i] == v { return; }
        }
        if d_cur < self.m_cap {
            self.adj[base + d_cur] = v;
            self.deg[idx_d] = d_cur + 1;
            return;
        }
        let dv = self.dist_nodes(u, v);
        let mut worst_i: isize = -1;
        let mut worst_d = dv;
        for i in 0..self.m_cap {
            let dn = self.dist_nodes(u, self.adj[base + i]);
            if dn > worst_d {
                worst_d = dn;
                worst_i = i as isize;
            }
        }
        if worst_i >= 0 {
            self.adj[base + worst_i as usize] = v;
        }
    }

    fn greedy_descend_node(&self, mut cur: usize, target: usize, layer: usize) -> usize {
        let mut cur_d = self.dist_nodes(cur, target);
        loop {
            let mut improved = false;
            let idx_d = layer * self.max_n + cur;
            let d_cur = self.deg[idx_d];
            let base = idx_d * self.m_cap;
            for i in 0..d_cur {
                let nb = self.adj[base + i];
                let dn = self.dist_nodes(nb, target);
                if dn < cur_d {
                    cur = nb;
                    cur_d = dn;
                    improved = true;
                }
            }
            if !improved { break; }
        }
        cur
    }

    fn greedy_descend_query(&self, mut cur: usize, q: &[f64], layer: usize) -> usize {
        let mut cur_d = self.dist_query(cur, q);
        loop {
            let mut improved = false;
            let idx_d = layer * self.max_n + cur;
            let d_cur = self.deg[idx_d];
            let base = idx_d * self.m_cap;
            for i in 0..d_cur {
                let nb = self.adj[base + i];
                let dn = self.dist_query(nb, q);
                if dn < cur_d {
                    cur = nb;
                    cur_d = dn;
                    improved = true;
                }
            }
            if !improved { break; }
        }
        cur
    }

    fn insert(&mut self, q: &[f64]) {
        let nid = self.count;
        self.count += 1;
        self.vecs[nid * self.dim..(nid + 1) * self.dim].copy_from_slice(q);
        let lvl = self.next_level();
        if self.entry_node < 0 {
            self.entry_node = nid as isize;
            self.top_layer = lvl;
            return;
        }
        let mut ep = self.entry_node as usize;
        let mut l = self.top_layer;
        while l > lvl {
            ep = self.greedy_descend_node(ep, nid, l);
            l -= 1;
        }
        let start_l = lvl.min(self.top_layer);
        let mut cands = [0usize; 64];
        let mut cdist = [0.0f64; 64];
        for layer in (0..=start_l).rev() {
            ep = self.greedy_descend_node(ep, nid, layer);
            cands[0] = ep;
            cdist[0] = self.dist_nodes(nid, ep);
            let mut ccnt = 1usize;
            let idx_e = layer * self.max_n + ep;
            let de = self.deg[idx_e];
            let be = idx_e * self.m_cap;
            for i in 0..de {
                if ccnt >= 64 { break; }
                let nb = self.adj[be + i];
                cands[ccnt] = nb;
                cdist[ccnt] = self.dist_nodes(nid, nb);
                ccnt += 1;
            }
            for i in 1..ccnt {
                let ki = cands[i];
                let kd = cdist[i];
                let mut j = i;
                while j > 0 && cdist[j - 1] > kd {
                    cands[j] = cands[j - 1];
                    cdist[j] = cdist[j - 1];
                    j -= 1;
                }
                cands[j] = ki;
                cdist[j] = kd;
            }
            let take = self.m_cap.min(ccnt);
            for i in 0..take {
                let nb = cands[i];
                self.add_edge(layer, nid, nb);
                self.add_edge(layer, nb, nid);
            }
        }
        if lvl > self.top_layer {
            self.top_layer = lvl;
            self.entry_node = nid as isize;
        }
    }

    fn search_topk(&self, q: &[f64], k: usize, out_ids: &mut [usize], out_dists: &mut [f64]) -> usize {
        let mut ep = self.entry_node as usize;
        for layer in (1..=self.top_layer).rev() {
            ep = self.greedy_descend_query(ep, q, layer);
        }
        let mut vis = vec![false; self.count];
        let ef = self.ef_search.max(k).min(128);
        let mut beam_id = [0usize; 128];
        let mut beam_exp = [false; 128];
        let mut beam_d = [0.0f64; 128];
        let mut bcnt = 1usize;
        beam_id[0] = ep;
        beam_d[0] = self.dist_query(ep, q);
        vis[ep] = true;

        for _ in 0..(ef * 4) {
            let mut pick: isize = -1;
            for i in 0..bcnt {
                if !beam_exp[i] {
                    pick = i as isize;
                    break;
                }
            }
            if pick < 0 { break; }
            let pi = pick as usize;
            beam_exp[pi] = true;
            let u = beam_id[pi];
            let du = self.deg[u];
            let bu = u * self.m_cap;
            for i in 0..du {
                let nb = self.adj[bu + i];
                if vis[nb] { continue; }
                vis[nb] = true;
                let dn = self.dist_query(nb, q);
                if bcnt < ef || dn < beam_d[bcnt - 1] {
                    let ins = if bcnt < ef {
                        let p = bcnt;
                        bcnt += 1;
                        p
                    } else {
                        ef - 1
                    };
                    beam_id[ins] = nb;
                    beam_exp[ins] = false;
                    beam_d[ins] = dn;
                    let mut j = ins;
                    while j > 0 && beam_d[j] < beam_d[j - 1] {
                        beam_id.swap(j, j - 1);
                        beam_exp.swap(j, j - 1);
                        beam_d.swap(j, j - 1);
                        j -= 1;
                    }
                }
            }
        }
        let ret_k = k.min(bcnt);
        for i in 0..ret_k {
            out_ids[i] = beam_id[i];
            out_dists[i] = beam_d[i];
        }
        ret_k
    }
}

fn main() {
    let dim = 32;
    let n_vecs = 1000;
    let n_queries = 200;
    let k = 5;
    let mut idx = Hnsw::new(dim, n_vecs, 12, 32);
    let mut v = vec![0.0_f64; dim];
    for i in 0..n_vecs {
        fill_unit_vec(&mut v, i);
        idx.insert(&v);
    }
    let mut out_ids = [0usize; 5];
    let mut out_dists = [0.0f64; 5];
    let mut id_hash: i64 = 0;
    let mut dist_sum = 0.0_f64;
    for q in 0..n_queries {
        fill_unit_vec(&mut v, 5000 + q);
        let got = idx.search_topk(&v, k, &mut out_ids, &mut out_dists);
        for j in 0..got {
            id_hash += (out_ids[j] as i64) * ((j + 1) as i64);
            dist_sum += out_dists[j];
        }
    }
    let d_ck = (dist_sum * 10000.0).round() as i64;
    println!("HNSW={}|{}", id_hash, d_ck);
}
'''

HNSW_GO = r'''package main

import (
	"fmt"
	"math"
)

func fillUnitVec(v []float64, seedID int) {
	dim := len(v)
	cluster := seedID % 16
	sq := 0.0
	for d := 0; d < dim; d++ {
		raw := ((seedID*37 + d*53 + (seedID%13)*(d+3)) % 199) - 99
		if d == cluster*2 || d == cluster*2+1 {
			raw += 120
		}
		val := float64(raw) * 0.01
		v[d] = val
		sq += val * val
	}
	invN := 1.0 / math.Sqrt(sq)
	for d := 0; d < dim; d++ {
		v[d] *= invN
	}
}

func cosineDist(a, b []float64) float64 {
	dot, na, nb := 0.0, 0.0, 0.0
	for i := range a {
		dot += a[i] * b[i]
		na += a[i] * a[i]
		nb += b[i] * b[i]
	}
	return 1.0 - dot/(math.Sqrt(na)*math.Sqrt(nb))
}

type Hnsw struct {
	dim, maxN, mCap, efSearch, count, entryNode, topLayer int
	rngState                                               uint64
	vecs                                                   []float64
	adj, deg                                               []int
}

func newHnsw(dim, maxN, mCap, ef int) *Hnsw {
	return &Hnsw{
		dim: dim, maxN: maxN, mCap: mCap, efSearch: ef,
		entryNode: -1, rngState: 0x123456789ABCDEF,
		vecs: make([]float64, maxN*dim),
		adj:  make([]int, 4*maxN*mCap),
		deg:  make([]int, 4*maxN),
	}
}

func (h *Hnsw) nextLevel() int {
	x := h.rngState
	x ^= x << 13
	x ^= (x >> 17) & 0x00007FFFFFFFFFFF
	x ^= x << 5
	h.rngState = x & 0x7FFFFFFFFFFFFFFF
	if h.rngState == 0 {
		h.rngState = 1
	}
	r := h.rngState & 255
	if r < 4 {
		return 3
	}
	if r < 16 {
		return 2
	}
	if r < 64 {
		return 1
	}
	return 0
}

func (h *Hnsw) distNodes(a, b int) float64 {
	return cosineDist(h.vecs[a*h.dim:(a+1)*h.dim], h.vecs[b*h.dim:(b+1)*h.dim])
}

func (h *Hnsw) distQuery(a int, q []float64) float64 {
	return cosineDist(h.vecs[a*h.dim:(a+1)*h.dim], q)
}

func (h *Hnsw) addEdge(layer, u, v int) {
	if u == v {
		return
	}
	idxD := layer*h.maxN + u
	dCur := h.deg[idxD]
	base := idxD * h.mCap
	for i := 0; i < dCur; i++ {
		if h.adj[base+i] == v {
			return
		}
	}
	if dCur < h.mCap {
		h.adj[base+dCur] = v
		h.deg[idxD] = dCur + 1
		return
	}
	dv := h.distNodes(u, v)
	worstI, worstD := -1, dv
	for i := 0; i < h.mCap; i++ {
		dn := h.distNodes(u, h.adj[base+i])
		if dn > worstD {
			worstD = dn
			worstI = i
		}
	}
	if worstI >= 0 {
		h.adj[base+worstI] = v
	}
}

func (h *Hnsw) greedyDescendNode(cur, target, layer int) int {
	curD := h.distNodes(cur, target)
	for {
		improved := false
		idxD := layer*h.maxN + cur
		dCur := h.deg[idxD]
		base := idxD * h.mCap
		for i := 0; i < dCur; i++ {
			nb := h.adj[base+i]
			dn := h.distNodes(nb, target)
			if dn < curD {
				cur = nb
				curD = dn
				improved = true
			}
		}
		if !improved {
			break
		}
	}
	return cur
}

func (h *Hnsw) greedyDescendQuery(cur int, q []float64, layer int) int {
	curD := h.distQuery(cur, q)
	for {
		improved := false
		idxD := layer*h.maxN + cur
		dCur := h.deg[idxD]
		base := idxD * h.mCap
		for i := 0; i < dCur; i++ {
			nb := h.adj[base+i]
			dn := h.distQuery(nb, q)
			if dn < curD {
				cur = nb
				curD = dn
				improved = true
			}
		}
		if !improved {
			break
		}
	}
	return cur
}

func (h *Hnsw) insert(q []float64) {
	nid := h.count
	h.count++
	copy(h.vecs[nid*h.dim:(nid+1)*h.dim], q)
	lvl := h.nextLevel()
	if h.entryNode < 0 {
		h.entryNode = nid
		h.topLayer = lvl
		return
	}
	ep := h.entryNode
	for l := h.topLayer; l > lvl; l-- {
		ep = h.greedyDescendNode(ep, nid, l)
	}
	startL := lvl
	if h.topLayer < startL {
		startL = h.topLayer
	}
	var cands [64]int
	var cdist [64]float64
	for l := startL; l >= 0; l-- {
		ep = h.greedyDescendNode(ep, nid, l)
		cands[0] = ep
		cdist[0] = h.distNodes(nid, ep)
		ccnt := 1
		idxE := l*h.maxN + ep
		de := h.deg[idxE]
		be := idxE * h.mCap
		for i := 0; i < de && ccnt < 64; i++ {
			nb := h.adj[be+i]
			cands[ccnt] = nb
			cdist[ccnt] = h.distNodes(nid, nb)
			ccnt++
		}
		for i := 1; i < ccnt; i++ {
			ki, kd := cands[i], cdist[i]
			j := i
			for j > 0 && cdist[j-1] > kd {
				cands[j] = cands[j-1]
				cdist[j] = cdist[j-1]
				j--
			}
			cands[j], cdist[j] = ki, kd
		}
		take := h.mCap
		if ccnt < take {
			take = ccnt
		}
		for i := 0; i < take; i++ {
			nb := cands[i]
			h.addEdge(l, nid, nb)
			h.addEdge(l, nb, nid)
		}
	}
	if lvl > h.topLayer {
		h.topLayer = lvl
		h.entryNode = nid
	}
}

func (h *Hnsw) searchTopK(q []float64, k int, outIDs []int, outDists []float64) int {
	ep := h.entryNode
	for l := h.topLayer; l > 0; l-- {
		ep = h.greedyDescendQuery(ep, q, l)
	}
	vis := make([]bool, h.count)
	ef := h.efSearch
	if k > ef {
		ef = k
	}
	if ef > 128 {
		ef = 128
	}
	var beamID [128]int
	var beamExp [128]bool
	var beamD [128]float64
	bcnt := 1
	beamID[0] = ep
	beamD[0] = h.distQuery(ep, q)
	vis[ep] = true
	for s := 0; s < ef*4; s++ {
		pick := -1
		for i := 0; i < bcnt; i++ {
			if !beamExp[i] {
				pick = i
				break
			}
		}
		if pick < 0 {
			break
		}
		beamExp[pick] = true
		u := beamID[pick]
		du := h.deg[u]
		bu := u * h.mCap
		for i := 0; i < du; i++ {
			nb := h.adj[bu+i]
			if vis[nb] {
				continue
			}
			vis[nb] = true
			dn := h.distQuery(nb, q)
			if bcnt < ef || dn < beamD[bcnt-1] {
				ins := bcnt
				if bcnt < ef {
					bcnt++
				} else {
					ins = ef - 1
				}
				beamID[ins] = nb
				beamExp[ins] = false
				beamD[ins] = dn
				for j := ins; j > 0 && beamD[j] < beamD[j-1]; j-- {
					beamID[j], beamID[j-1] = beamID[j-1], beamID[j]
					beamExp[j], beamExp[j-1] = beamExp[j-1], beamExp[j]
					beamD[j], beamD[j-1] = beamD[j-1], beamD[j]
				}
			}
		}
	}
	retK := k
	if bcnt < retK {
		retK = bcnt
	}
	for i := 0; i < retK; i++ {
		outIDs[i] = beamID[i]
		outDists[i] = beamD[i]
	}
	return retK
}

func main() {
	const dim, nVecs, nQueries, k = 32, 1000, 200, 5
	idx := newHnsw(dim, nVecs, 12, 32)
	v := make([]float64, dim)
	for i := 0; i < nVecs; i++ {
		fillUnitVec(v, i)
		idx.insert(v)
	}
	outIDs := make([]int, k)
	outDists := make([]float64, k)
	var idHash int64
	distSum := 0.0
	for q := 0; q < nQueries; q++ {
		fillUnitVec(v, 5000+q)
		got := idx.searchTopK(v, k, outIDs, outDists)
		for j := 0; j < got; j++ {
			idHash += int64(outIDs[j] * (j + 1))
			distSum += outDists[j]
		}
	}
	dCk := int64(math.Round(distSum * 10000.0))
	fmt.Printf("HNSW=%d|%d\n", idHash, dCk)
}
'''

HNSW_NUMPY = r'''import numpy as np

def make_unit_vec(seed_id, dim):
    cluster = seed_id % 16
    d = np.arange(dim, dtype=np.int64)
    raw = ((seed_id * 37 + d * 53 + (seed_id % 13) * (d + 3)) % 199) - 99
    raw[cluster * 2] += 120
    raw[cluster * 2 + 1] += 120
    v = raw.astype(np.float64) * 0.01
    return v / np.linalg.norm(v)

class HnswNumPy:
    def __init__(self, dim, max_n, m_cap, ef_search):
        self.dim = dim
        self.max_n = max_n
        self.m_cap = m_cap
        self.ef_search = ef_search
        self.count = 0
        self.entry_node = -1
        self.top_layer = 0
        self.rng_state = 0x123456789ABCDEF
        self.vecs = np.zeros((max_n, dim), dtype=np.float64)
        self.adj = [[[] for _ in range(max_n)] for _ in range(4)]

    def next_level(self):
        x = self.rng_state
        x = (x ^ ((x << 13) & 0xFFFFFFFFFFFFFFFF))
        x = x ^ ((x >> 17) & 0x00007FFFFFFFFFFF)
        x = (x ^ ((x << 5) & 0xFFFFFFFFFFFFFFFF))
        self.rng_state = x & 0x7FFFFFFFFFFFFFFF
        if self.rng_state == 0:
            self.rng_state = 1
        r = self.rng_state & 255
        if r < 4: return 3
        if r < 16: return 2
        if r < 64: return 1
        return 0

    def dist_nodes(self, a, b):
        return float(1.0 - np.dot(self.vecs[a], self.vecs[b]))

    def dist_query(self, a, q):
        return float(1.0 - np.dot(self.vecs[a], q))

    def add_edge(self, layer, u, v):
        if u == v:
            return
        nbs = self.adj[layer][u]
        if v in nbs:
            return
        if len(nbs) < self.m_cap:
            nbs.append(v)
            return
        dv = self.dist_nodes(u, v)
        dists = 1.0 - self.vecs[nbs] @ self.vecs[u]
        wi = int(np.argmax(dists))
        if float(dists[wi]) > dv:
            nbs[wi] = v

    def greedy_descend_node(self, cur, target, layer):
        tv = self.vecs[target]
        cur_d = float(1.0 - np.dot(self.vecs[cur], tv))
        adj_l = self.adj[layer]
        while True:
            nbs = adj_l[cur]
            if not nbs:
                break
            dists = 1.0 - self.vecs[nbs] @ tv
            bi = int(np.argmin(dists))
            bd = float(dists[bi])
            if bd < cur_d:
                cur = nbs[bi]
                cur_d = bd
            else:
                break
        return cur

    def greedy_descend_query(self, cur, q, layer):
        cur_d = float(1.0 - np.dot(self.vecs[cur], q))
        adj_l = self.adj[layer]
        while True:
            nbs = adj_l[cur]
            if not nbs:
                break
            dists = 1.0 - self.vecs[nbs] @ q
            bi = int(np.argmin(dists))
            bd = float(dists[bi])
            if bd < cur_d:
                cur = nbs[bi]
                cur_d = bd
            else:
                break
        return cur

    def insert(self, q):
        nid = self.count
        self.count += 1
        self.vecs[nid] = q
        lvl = self.next_level()
        if self.entry_node < 0:
            self.entry_node = nid
            self.top_layer = lvl
            return
        ep = self.entry_node
        for l in range(self.top_layer, lvl, -1):
            ep = self.greedy_descend_node(ep, nid, l)
        start_l = min(lvl, self.top_layer)
        for l in range(start_l, -1, -1):
            ep = self.greedy_descend_node(ep, nid, l)
            cands = [ep] + self.adj[l][ep][:63]
            dists = 1.0 - self.vecs[cands] @ q
            order = np.argsort(dists, kind="mergesort")
            for idx in order[:self.m_cap]:
                nb = cands[int(idx)]
                self.add_edge(l, nid, nb)
                self.add_edge(l, nb, nid)
        if lvl > self.top_layer:
            self.top_layer = lvl
            self.entry_node = nid

    def search_topk(self, q, k):
        ep = self.entry_node
        for l in range(self.top_layer, 0, -1):
            ep = self.greedy_descend_query(ep, q, l)
        vis = bytearray(self.count)
        ef = min(128, max(self.ef_search, k))
        beam = [[self.dist_query(ep, q), ep, False]]
        vis[ep] = 1
        adj0 = self.adj[0]
        for _ in range(ef * 4):
            pick = -1
            for i, item in enumerate(beam):
                if not item[2]:
                    pick = i
                    break
            if pick < 0:
                break
            beam[pick][2] = True
            u = beam[pick][1]
            unseen = [nb for nb in adj0[u] if not vis[nb]]
            if not unseen:
                continue
            for nb in unseen:
                vis[nb] = 1
            dists = 1.0 - self.vecs[unseen] @ q
            for nb, dn in zip(unseen, dists):
                dnf = float(dn)
                if len(beam) < ef or dnf < beam[-1][0]:
                    if len(beam) < ef:
                        beam.append([dnf, nb, False])
                    else:
                        beam[-1] = [dnf, nb, False]
                    j = len(beam) - 1
                    while j > 0 and beam[j][0] < beam[j - 1][0]:
                        beam[j], beam[j - 1] = beam[j - 1], beam[j]
                        j -= 1
        return [(item[1], item[0]) for item in beam[:k]]

def main():
    dim, n_vecs, n_queries, k = 32, 1000, 200, 5
    idx = HnswNumPy(dim, n_vecs, 12, 32)
    for i in range(n_vecs):
        idx.insert(make_unit_vec(i, dim))
    id_hash = 0
    dist_sum = 0.0
    for q in range(n_queries):
        res = idx.search_topk(make_unit_vec(5000 + q, dim), k)
        for j, (nid, d) in enumerate(res):
            id_hash += nid * (j + 1)
            dist_sum += d
    d_ck = int(round(dist_sum * 10000.0))
    print(f"HNSW={id_hash}|{d_ck}")

if __name__ == "__main__":
    main()
'''

HNSW_PY = r'''import math
import operator

mul = operator.mul

def make_unit_vec(seed_id, dim):
    cluster = seed_id % 16
    c0 = cluster * 2
    c1 = c0 + 1
    m13 = seed_id % 13
    s37 = seed_id * 37
    v = [0.0] * dim
    sq = 0.0
    for d in range(dim):
        raw = ((s37 + d * 53 + m13 * (d + 3)) % 199) - 99
        if d == c0 or d == c1:
            raw += 120
        val = raw * 0.01
        v[d] = val
        sq += val * val
    inv_n = 1.0 / math.sqrt(sq)
    return [x * inv_n for x in v]

def cosine_dist(a, b):
    return 1.0 - sum(map(mul, a, b))

class HnswPy:
    def __init__(self, dim, max_n, m_cap, ef_search):
        self.dim = dim
        self.max_n = max_n
        self.m_cap = m_cap
        self.ef_search = ef_search
        self.count = 0
        self.entry_node = -1
        self.top_layer = 0
        self.rng_state = 0x123456789ABCDEF
        self.vecs = [None] * max_n
        self.adj = [[[] for _ in range(max_n)] for _ in range(4)]

    def next_level(self):
        x = self.rng_state
        x = (x ^ ((x << 13) & 0xFFFFFFFFFFFFFFFF))
        x = x ^ ((x >> 17) & 0x00007FFFFFFFFFFF)
        x = (x ^ ((x << 5) & 0xFFFFFFFFFFFFFFFF))
        self.rng_state = x & 0x7FFFFFFFFFFFFFFF
        if self.rng_state == 0:
            self.rng_state = 1
        r = self.rng_state & 255
        if r < 4: return 3
        if r < 16: return 2
        if r < 64: return 1
        return 0

    def add_edge(self, layer, u, v):
        if u == v:
            return
        nbs = self.adj[layer][u]
        if v in nbs:
            return
        if len(nbs) < self.m_cap:
            nbs.append(v)
            return
        vu = self.vecs[u]
        dv = cosine_dist(vu, self.vecs[v])
        worst_i = -1
        worst_d = dv
        for i, nb in enumerate(nbs):
            dn = cosine_dist(vu, self.vecs[nb])
            if dn > worst_d:
                worst_d = dn
                worst_i = i
        if worst_i >= 0:
            nbs[worst_i] = v

    def greedy_descend(self, cur, target_v, layer):
        vecs = self.vecs
        adj_l = self.adj[layer]
        cur_d = cosine_dist(vecs[cur], target_v)
        while True:
            improved = False
            for nb in adj_l[cur]:
                dn = cosine_dist(vecs[nb], target_v)
                if dn < cur_d:
                    cur = nb
                    cur_d = dn
                    improved = True
            if not improved:
                break
        return cur

    def insert(self, q):
        nid = self.count
        self.count += 1
        self.vecs[nid] = q
        lvl = self.next_level()
        if self.entry_node < 0:
            self.entry_node = nid
            self.top_layer = lvl
            return
        ep = self.entry_node
        for l in range(self.top_layer, lvl, -1):
            ep = self.greedy_descend(ep, q, l)
        start_l = min(lvl, self.top_layer)
        for l in range(start_l, -1, -1):
            ep = self.greedy_descend(ep, q, l)
            cands = [(cosine_dist(q, self.vecs[ep]), ep)]
            for nb in self.adj[l][ep][:63]:
                cands.append((cosine_dist(q, self.vecs[nb]), nb))
            cands.sort(key=lambda t: t[0])
            for _, nb in cands[:self.m_cap]:
                self.add_edge(l, nid, nb)
                self.add_edge(l, nb, nid)
        if lvl > self.top_layer:
            self.top_layer = lvl
            self.entry_node = nid

    def search_topk(self, q, k):
        ep = self.entry_node
        for l in range(self.top_layer, 0, -1):
            ep = self.greedy_descend(ep, q, l)
        vis = bytearray(self.count)
        ef = min(128, max(self.ef_search, k))
        beam = [[cosine_dist(self.vecs[ep], q), ep, False]]
        vis[ep] = 1
        adj0 = self.adj[0]
        vecs = self.vecs
        for _ in range(ef * 4):
            pick = -1
            for i, item in enumerate(beam):
                if not item[2]:
                    pick = i
                    break
            if pick < 0:
                break
            beam[pick][2] = True
            u = beam[pick][1]
            for nb in adj0[u]:
                if vis[nb]:
                    continue
                vis[nb] = 1
                dn = cosine_dist(vecs[nb], q)
                if len(beam) < ef or dn < beam[-1][0]:
                    if len(beam) < ef:
                        beam.append([dn, nb, False])
                    else:
                        beam[-1] = [dn, nb, False]
                    j = len(beam) - 1
                    while j > 0 and beam[j][0] < beam[j - 1][0]:
                        beam[j], beam[j - 1] = beam[j - 1], beam[j]
                        j -= 1
        return [(item[1], item[0]) for item in beam[:k]]

def main():
    dim, n_vecs, n_queries, k = 32, 1000, 200, 5
    idx = HnswPy(dim, n_vecs, 12, 32)
    for i in range(n_vecs):
        idx.insert(make_unit_vec(i, dim))
    id_hash = 0
    dist_sum = 0.0
    for q in range(n_queries):
        res = idx.search_topk(make_unit_vec(5000 + q, dim), k)
        for j, (nid, d) in enumerate(res):
            id_hash += nid * (j + 1)
            dist_sum += d
    d_ck = int(round(dist_sum * 10000.0))
    print(f"HNSW={id_hash}|{d_ck}")

if __name__ == "__main__":
    main()
'''


# =============================================================================
# Workload 4: ml_kmeans (K-Means++ Clustering: 1,500 x 16-dim x 8 clusters x 15)
# Exact mirror of `std/ml.spar` K-Means++ seeding & Lloyd iterations.
# =============================================================================

KMEANS_SPAR = r'''allow stdout
allow alloc

use std/math
use std/ml allow alloc

fn bench_kmeans() str ! str {
    n = 1500
    d = 16
    k = 8
    x: [float] = seq_new(n * d)
    for i in 0..n {
        cl = i % k
        for j in 0..d {
            v = (((((i * 37) + (j * 19)) + 7) % 101) - 50) as float
            fv = v * 0.04
            if j == (cl * 2) { fv = fv + 2.5 }
            if j == ((cl * 2) + 1) { fv = fv - 2.5 }
            push(x, fv)
        }
    }
    m = try ml_kmeans_fit(x, n, d, k, 15, 42)
    preds = try ml_kmeans_predict(m, x, n)
    ah = 0
    for i in 0..n {
        ah += preds[i] * ((i % 17) + 1)
    }
    inert_ck = math_round(m.inertia * 100.0) as int
    return ((("KMEANS=" + int_to_str(m.iters)) + "|") + (int_to_str(ah) + "|")) + int_to_str(inert_ck)
}

run {
    out = bench_kmeans() or "KMEANS=ERR"
    print(out)
}
'''

KMEANS_RUST = r'''fn rng_next(mut x: u64) -> u64 {
    if x == 0 { x = 0x2545F4914F6CDD1D; }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x
}

fn rng_seed(seed: u64) -> u64 {
    let mut s = seed ^ 0x517CC1B727220A95;
    if s == 0 { s = 0x2545F4914F6CDD1D; }
    s = rng_next(s);
    s = rng_next(s);
    s = rng_next(s);
    rng_next(s)
}

fn rng_u53(state: u64) -> u64 {
    let lo = state & 0x7FFFFFFF;
    let hi = (state >> 31) & 0x7FFFFFFF;
    let m1 = lo.wrapping_mul(0x4F6CDD1D);
    let m2 = hi.wrapping_mul(0x2545F491);
    let mixed = (m1 ^ (m2 << 11)) ^ (m2 >> 17);
    (mixed >> 11) & 0x001FFFFFFFFFFFFF
}

fn rng_f01(state: u64) -> f64 {
    (rng_u53(state) as f64) / 9007199254740992.0
}

fn sq_dist(a: &[f64], b: &[f64]) -> f64 {
    let mut acc = 0.0;
    for i in 0..a.len() {
        let diff = a[i] - b[i];
        acc += diff * diff;
    }
    acc
}

fn main() {
    let (n, d, k, max_iters) = (1500usize, 16usize, 8usize, 15usize);
    let mut x = vec![0.0_f64; n * d];
    for i in 0..n {
        let cl = i % k;
        for j in 0..d {
            let mut fv = ((((i * 37 + j * 19 + 7) % 101) as i64 - 50) as f64) * 0.04;
            if j == cl * 2 { fv += 2.5; }
            if j == cl * 2 + 1 { fv -= 2.5; }
            x[i * d + j] = fv;
        }
    }
    let mut centroids = vec![0.0_f64; k * d];
    let mut rng = rng_seed(42);
    rng = rng_next(rng);
    let c0 = (rng_u53(rng) as usize) % n;
    centroids[0..d].copy_from_slice(&x[c0 * d..(c0 + 1) * d]);
    let mut min_d2: Vec<f64> = (0..n).map(|i| sq_dist(&x[i * d..(i + 1) * d], &centroids[0..d])).collect();
    for c in 1..k {
        let total_d2: f64 = min_d2.iter().sum();
        rng = rng_next(rng);
        let chosen = if total_d2 <= 0.0 {
            (rng_u53(rng) as usize) % n
        } else {
            let target = rng_f01(rng) * total_d2;
            let mut cum = 0.0;
            let mut ch = n - 1;
            for i in 0..n {
                cum += min_d2[i];
                if cum >= target { ch = i; break; }
            }
            ch
        };
        centroids[c * d..(c + 1) * d].copy_from_slice(&x[chosen * d..(chosen + 1) * d]);
        for i in 0..n {
            let d2 = sq_dist(&x[i * d..(i + 1) * d], &centroids[c * d..(c + 1) * d]);
            if d2 < min_d2[i] { min_d2[i] = d2; }
        }
    }
    let mut assign = vec![-1isize; n];
    let mut sums = vec![0.0_f64; k * d];
    let mut counts = vec![0usize; k];
    let mut iters = 0usize;
    for it in 0..max_iters {
        iters = it + 1;
        let mut changed = false;
        sums.fill(0.0);
        counts.fill(0);
        for i in 0..n {
            let xi = &x[i * d..(i + 1) * d];
            let mut best_c = 0;
            let mut best_d2 = sq_dist(xi, &centroids[0..d]);
            for c in 1..k {
                let d2 = sq_dist(xi, &centroids[c * d..(c + 1) * d]);
                if d2 < best_d2 { best_d2 = d2; best_c = c; }
            }
            min_d2[i] = best_d2;
            if assign[i] != best_c as isize {
                assign[i] = best_c as isize;
                changed = true;
            }
            counts[best_c] += 1;
            for j in 0..d { sums[best_c * d + j] += xi[j]; }
        }
        for c in 0..k {
            if counts[c] == 0 {
                let mut far_i = 0;
                for i in 1..n { if min_d2[i] > min_d2[far_i] { far_i = i; } }
                min_d2[far_i] = -1.0;
                centroids[c * d..(c + 1) * d].copy_from_slice(&x[far_i * d..(far_i + 1) * d]);
                changed = true;
            } else {
                let inv_c = 1.0 / (counts[c] as f64);
                for j in 0..d { centroids[c * d + j] = sums[c * d + j] * inv_c; }
            }
        }
        if !changed && it > 0 { break; }
    }
    let mut inertia = 0.0;
    let mut ah: i64 = 0;
    for i in 0..n {
        let xi = &x[i * d..(i + 1) * d];
        let mut best_c = 0;
        let mut best_d2 = sq_dist(xi, &centroids[0..d]);
        for c in 1..k {
            let d2 = sq_dist(xi, &centroids[c * d..(c + 1) * d]);
            if d2 < best_d2 { best_d2 = d2; best_c = c; }
        }
        inertia += best_d2;
        ah += (best_c as i64) * (((i % 17) + 1) as i64);
    }
    println!("KMEANS={}|{}|{}", iters, ah, (inertia * 100.0).round() as i64);
}
'''

KMEANS_GO = r'''package main

import (
	"fmt"
	"math"
)

func rngNext(x uint64) uint64 {
	if x == 0 {
		x = 0x2545F4914F6CDD1D
	}
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

func rngSeed(seed uint64) uint64 {
	s := seed ^ 0x517CC1B727220A95
	if s == 0 {
		s = 0x2545F4914F6CDD1D
	}
	s = rngNext(s)
	s = rngNext(s)
	s = rngNext(s)
	return rngNext(s)
}

func rngU53(state uint64) uint64 {
	lo := state & 0x7FFFFFFF
	hi := (state >> 31) & 0x7FFFFFFF
	m1 := lo * 0x4F6CDD1D
	m2 := hi * 0x2545F491
	mixed := (m1 ^ (m2 << 11)) ^ (m2 >> 17)
	return (mixed >> 11) & 0x001FFFFFFFFFFFFF
}

func rngF01(state uint64) float64 {
	return float64(rngU53(state)) / 9007199254740992.0
}

func sqDist(a, b []float64) float64 {
	acc := 0.0
	for i := range a {
		diff := a[i] - b[i]
		acc += diff * diff
	}
	return acc
}

func main() {
	const n, d, k, maxIters = 1500, 16, 8, 15
	x := make([]float64, n*d)
	for i := 0; i < n; i++ {
		cl := i % k
		for j := 0; j < d; j++ {
			fv := float64(((i*37+j*19+7)%101)-50) * 0.04
			if j == cl*2 {
				fv += 2.5
			}
			if j == cl*2+1 {
				fv -= 2.5
			}
			x[i*d+j] = fv
		}
	}
	centroids := make([]float64, k*d)
	rng := rngSeed(42)
	rng = rngNext(rng)
	c0 := int(rngU53(rng) % uint64(n))
	copy(centroids[0:d], x[c0*d:(c0+1)*d])
	minD2 := make([]float64, n)
	for i := 0; i < n; i++ {
		minD2[i] = sqDist(x[i*d:(i+1)*d], centroids[0:d])
	}
	for c := 1; c < k; c++ {
		totalD2 := 0.0
		for _, v := range minD2 {
			totalD2 += v
		}
		rng = rngNext(rng)
		chosen := n - 1
		if totalD2 <= 0.0 {
			chosen = int(rngU53(rng) % uint64(n))
		} else {
			target := rngF01(rng) * totalD2
			cum := 0.0
			for i := 0; i < n; i++ {
				cum += minD2[i]
				if cum >= target {
					chosen = i
					break
				}
			}
		}
		copy(centroids[c*d:(c+1)*d], x[chosen*d:(chosen+1)*d])
		for i := 0; i < n; i++ {
			d2 := sqDist(x[i*d:(i+1)*d], centroids[c*d:(c+1)*d])
			if d2 < minD2[i] {
				minD2[i] = d2
			}
		}
	}
	assign := make([]int, n)
	for i := range assign {
		assign[i] = -1
	}
	sums := make([]float64, k*d)
	counts := make([]int, k)
	iters := 0
	for it := 0; it < maxIters; it++ {
		iters = it + 1
		changed := false
		for i := range sums {
			sums[i] = 0.0
		}
		for c := range counts {
			counts[c] = 0
		}
		for i := 0; i < n; i++ {
			xi := x[i*d : (i+1)*d]
			bestC := 0
			bestD2 := sqDist(xi, centroids[0:d])
			for c := 1; c < k; c++ {
				d2 := sqDist(xi, centroids[c*d:(c+1)*d])
				if d2 < bestD2 {
					bestD2 = d2
					bestC = c
				}
			}
			minD2[i] = bestD2
			if assign[i] != bestC {
				assign[i] = bestC
				changed = true
			}
			counts[bestC]++
			for j := 0; j < d; j++ {
				sums[bestC*d+j] += xi[j]
			}
		}
		for c := 0; c < k; c++ {
			if counts[c] == 0 {
				farI := 0
				for i := 1; i < n; i++ {
					if minD2[i] > minD2[farI] {
						farI = i
					}
				}
				minD2[farI] = -1.0
				copy(centroids[c*d:(c+1)*d], x[farI*d:(farI+1)*d])
				changed = true
			} else {
				invC := 1.0 / float64(counts[c])
				for j := 0; j < d; j++ {
					centroids[c*d+j] = sums[c*d+j] * invC
				}
			}
		}
		if !changed && it > 0 {
			break
		}
	}
	inertia := 0.0
	var ah int64
	for i := 0; i < n; i++ {
		xi := x[i*d : (i+1)*d]
		bestC := 0
		bestD2 := sqDist(xi, centroids[0:d])
		for c := 1; c < k; c++ {
			d2 := sqDist(xi, centroids[c*d:(c+1)*d])
			if d2 < bestD2 {
				bestD2 = d2
				bestC = c
			}
		}
		inertia += bestD2
		ah += int64(bestC * ((i % 17) + 1))
	}
	fmt.Printf("KMEANS=%d|%d|%d\n", iters, ah, int64(math.Round(inertia*100.0)))
}
'''

KMEANS_NUMPY = r'''import numpy as np

MASK64 = 0xFFFFFFFFFFFFFFFF

def rng_next(x):
    if x == 0:
        x = 0x2545F4914F6CDD1D
    x = (x ^ ((x << 13) & MASK64)) & MASK64
    x = (x ^ (x >> 7)) & MASK64
    x = (x ^ ((x << 17) & MASK64)) & MASK64
    return x

def rng_seed(seed):
    s = (seed ^ 0x517CC1B727220A95) & MASK64
    if s == 0:
        s = 0x2545F4914F6CDD1D
    for _ in range(4):
        s = rng_next(s)
    return s

def rng_u53(state):
    lo = state & 0x7FFFFFFF
    hi = (state >> 31) & 0x7FFFFFFF
    m1 = (lo * 0x4F6CDD1D) & MASK64
    m2 = (hi * 0x2545F491) & MASK64
    mixed = ((m1 ^ ((m2 << 11) & MASK64)) ^ (m2 >> 17)) & MASK64
    return (mixed >> 11) & 0x001FFFFFFFFFFFFF

def main():
    n, d, k, max_iters = 1500, 16, 8, 15
    ii = np.arange(n, dtype=np.int64)[:, None]
    jj = np.arange(d, dtype=np.int64)[None, :]
    x = ((((ii * 37 + jj * 19 + 7) % 101) - 50).astype(np.float64)) * 0.04
    cl = ii[:, 0] % k
    x[np.arange(n), cl * 2] += 2.5
    x[np.arange(n), cl * 2 + 1] -= 2.5

    centroids = np.zeros((k, d), dtype=np.float64)
    rng = rng_seed(42)
    rng = rng_next(rng)
    c0 = rng_u53(rng) % n
    centroids[0] = x[c0]
    min_d2 = np.sum((x - centroids[0]) ** 2, axis=1)
    for c in range(1, k):
        total_d2 = float(min_d2.sum())
        rng = rng_next(rng)
        if total_d2 <= 0.0:
            chosen = rng_u53(rng) % n
        else:
            target = (rng_u53(rng) / 9007199254740992.0) * total_d2
            cs = np.cumsum(min_d2)
            idx = int(np.searchsorted(cs, target, side="left"))
            chosen = min(idx, n - 1)
        centroids[c] = x[chosen]
        d2 = np.sum((x - centroids[c]) ** 2, axis=1)
        min_d2 = np.minimum(min_d2, d2)

    assign = np.full(n, -1, dtype=np.int64)
    iters = 0
    for it in range(max_iters):
        iters = it + 1
        diff = x[:, None, :] - centroids[None, :, :]
        dists = np.sum(diff * diff, axis=2)
        new_assign = np.argmin(dists, axis=1)
        min_d2 = dists[np.arange(n), new_assign]
        changed = bool(np.any(new_assign != assign))
        assign = new_assign
        for c in range(k):
            mask = assign == c
            cnt = int(mask.sum())
            if cnt == 0:
                far_i = int(np.argmax(min_d2))
                min_d2[far_i] = -1.0
                centroids[c] = x[far_i]
                changed = True
            else:
                centroids[c] = x[mask].mean(axis=0)
        if not changed and it > 0:
            break

    diff = x[:, None, :] - centroids[None, :, :]
    dists = np.sum(diff * diff, axis=2)
    preds = np.argmin(dists, axis=1)
    inertia = float(dists[np.arange(n), preds].sum())
    weights = (np.arange(n, dtype=np.int64) % 17) + 1
    ah = int(np.dot(preds, weights))
    print(f"KMEANS={iters}|{ah}|{int(round(inertia * 100.0))}")

if __name__ == "__main__":
    main()
'''

KMEANS_PY = r'''MASK64 = 0xFFFFFFFFFFFFFFFF

def rng_next(x):
    if x == 0:
        x = 0x2545F4914F6CDD1D
    x = (x ^ ((x << 13) & MASK64)) & MASK64
    x = (x ^ (x >> 7)) & MASK64
    x = (x ^ ((x << 17) & MASK64)) & MASK64
    return x

def rng_seed(seed):
    s = (seed ^ 0x517CC1B727220A95) & MASK64
    if s == 0:
        s = 0x2545F4914F6CDD1D
    for _ in range(4):
        s = rng_next(s)
    return s

def rng_u53(state):
    lo = state & 0x7FFFFFFF
    hi = (state >> 31) & 0x7FFFFFFF
    m1 = (lo * 0x4F6CDD1D) & MASK64
    m2 = (hi * 0x2545F491) & MASK64
    mixed = ((m1 ^ ((m2 << 11) & MASK64)) ^ (m2 >> 17)) & MASK64
    return (mixed >> 11) & 0x001FFFFFFFFFFFFF

def sq_dist(a, b):
    acc = 0.0
    for x, y in zip(a, b):
        diff = x - y
        acc += diff * diff
    return acc

def main():
    n, d, k, max_iters = 1500, 16, 8, 15
    x = []
    for i in range(n):
        cl = i % k
        row = [(((i * 37 + j * 19 + 7) % 101) - 50) * 0.04 for j in range(d)]
        row[cl * 2] += 2.5
        row[cl * 2 + 1] -= 2.5
        x.append(row)

    centroids = [None] * k
    rng = rng_seed(42)
    rng = rng_next(rng)
    c0 = rng_u53(rng) % n
    centroids[0] = list(x[c0])
    min_d2 = [sq_dist(row, centroids[0]) for row in x]
    for c in range(1, k):
        total_d2 = sum(min_d2)
        rng = rng_next(rng)
        if total_d2 <= 0.0:
            chosen = rng_u53(rng) % n
        else:
            target = (rng_u53(rng) / 9007199254740992.0) * total_d2
            cum = 0.0
            chosen = n - 1
            for i, dv in enumerate(min_d2):
                cum += dv
                if cum >= target:
                    chosen = i
                    break
        centroids[c] = list(x[chosen])
        cc = centroids[c]
        for i in range(n):
            d2 = sq_dist(x[i], cc)
            if d2 < min_d2[i]:
                min_d2[i] = d2

    assign = [-1] * n
    iters = 0
    for it in range(max_iters):
        iters = it + 1
        changed = False
        sums = [[0.0] * d for _ in range(k)]
        counts = [0] * k
        for i in range(n):
            xi = x[i]
            best_c = 0
            best_d2 = sq_dist(xi, centroids[0])
            for c in range(1, k):
                d2 = sq_dist(xi, centroids[c])
                if d2 < best_d2:
                    best_d2 = d2
                    best_c = c
            min_d2[i] = best_d2
            if assign[i] != best_c:
                assign[i] = best_c
                changed = True
            counts[best_c] += 1
            sc = sums[best_c]
            for j in range(d):
                sc[j] += xi[j]
        for c in range(k):
            if counts[c] == 0:
                far_i = max(range(n), key=min_d2.__getitem__)
                min_d2[far_i] = -1.0
                centroids[c] = list(x[far_i])
                changed = True
            else:
                inv_c = 1.0 / counts[c]
                centroids[c] = [v * inv_c for v in sums[c]]
        if not changed and it > 0:
            break

    inertia = 0.0
    ah = 0
    for i in range(n):
        xi = x[i]
        best_c = 0
        best_d2 = sq_dist(xi, centroids[0])
        for c in range(1, k):
            d2 = sq_dist(xi, centroids[c])
            if d2 < best_d2:
                best_d2 = d2
                best_c = c
        inertia += best_d2
        ah += best_c * ((i % 17) + 1)
    print(f"KMEANS={iters}|{ah}|{int(round(inertia * 100.0))}")

if __name__ == "__main__":
    main()
'''


# =============================================================================
# Workload 5: ml_logreg_adamw (Binary Logistic Regression + AdamW)
# 1,000 samples x 24 features x 40 epochs (`l2_alpha=0.01`, `lr=0.05`).
# =============================================================================

LOGREG_SPAR = r'''allow stdout
allow alloc

use std/math
use std/ml allow alloc

fn bench_logreg() str ! str {
    n = 1000
    d = 24
    x: [float] = seq_new(n * d)
    y: [float] = seq_new(n)
    y_int: [int] = seq_new(n)
    for i in 0..n {
        score = 0.0
        for j in 0..d {
            xv = ((((((i * 29) + (j * 43)) + 11) % 199) - 99) as float) * 0.02
            tw = ((((j % 5) - 2) as float) * 0.4) + 0.15
            push(x, xv)
            score = score + (xv * tw)
        }
        if score > 0.1 {
            push(y, 1.0)
            push(y_int, 1)
        } else {
            push(y, 0.0)
            push(y_int, 0)
        }
    }
    m = try ml_logistic_fit(x, n, d, y, 0.01, 0.05, 40)
    probs = try ml_logistic_predict_proba(m, x, n)
    preds = try ml_logistic_predict(m, x, n, 0.5)
    acc = try ml_accuracy(y_int, preds)
    psum = 0.0
    for i in 0..n {
        psum = psum + probs[i]
    }
    acc_bp = math_round(acc * 10000.0) as int
    p_ck = math_round(psum * 1000.0) as int
    b_ck = math_round(m.bias * 10000.0) as int
    return ((("LOGREG=" + int_to_str(acc_bp)) + "|") + (int_to_str(p_ck) + "|")) + int_to_str(b_ck)
}

run {
    out = bench_logreg() or "LOGREG=ERR"
    print(out)
}
'''

LOGREG_RUST = r'''fn sigmoid(z: f64) -> f64 {
    if z >= 0.0 {
        1.0 / (1.0 + (-z).exp())
    } else {
        let ez = z.exp();
        ez / (1.0 + ez)
    }
}

fn adamw_step(params: &mut [f64], grads: &[f64], m: &mut [f64], v: &mut [f64], step: usize, lr: f64, wd: f64) {
    let bc1 = 1.0 - 0.9_f64.powi(step as i32);
    let bc2 = 1.0 - 0.999_f64.powi(step as i32);
    let step_size = lr / bc1;
    let inv_sqrt_bc2 = 1.0 / bc2.sqrt();
    let decay = 1.0 - lr * wd;
    for i in 0..params.len() {
        let g = grads[i];
        m[i] = 0.9 * m[i] + 0.1 * g;
        v[i] = 0.999 * v[i] + 0.001 * g * g;
        let denom = v[i].sqrt() * inv_sqrt_bc2 + 1e-8;
        params[i] = params[i] * decay - step_size * (m[i] / denom);
    }
}

fn main() {
    let (n, d, epochs) = (1000usize, 24usize, 40usize);
    let mut x = vec![0.0_f64; n * d];
    let mut y = vec![0.0_f64; n];
    for i in 0..n {
        let mut score = 0.0;
        for j in 0..d {
            let xv = ((((i * 29 + j * 43 + 11) % 199) as i64 - 99) as f64) * 0.02;
            let tw = (((j % 5) as i64 - 2) as f64) * 0.4 + 0.15;
            x[i * d + j] = xv;
            score += xv * tw;
        }
        y[i] = if score > 0.1 { 1.0 } else { 0.0 };
    }
    let mut w = vec![0.0_f64; d];
    let mut gw = vec![0.0_f64; d];
    let mut mw = vec![0.0_f64; d];
    let mut vw = vec![0.0_f64; d];
    let mut b = [0.0_f64; 1];
    let mut gb = [0.0_f64; 1];
    let mut mb = [0.0_f64; 1];
    let mut vb = [0.0_f64; 1];
    let inv_n = 1.0 / (n as f64);
    for ep in 1..=epochs {
        gw.fill(0.0);
        let mut gb_acc = 0.0;
        let bias = b[0];
        for i in 0..n {
            let base = i * d;
            let mut z = bias;
            for j in 0..d { z += x[base + j] * w[j]; }
            let err = (sigmoid(z) - y[i]) * inv_n;
            for j in 0..d { gw[j] += err * x[base + j]; }
            gb_acc += err;
        }
        gb[0] = gb_acc;
        adamw_step(&mut w, &gw, &mut mw, &mut vw, ep, 0.05, 0.01);
        adamw_step(&mut b, &gb, &mut mb, &mut vb, ep, 0.05, 0.0);
    }
    let mut hits = 0usize;
    let mut psum = 0.0_f64;
    for i in 0..n {
        let base = i * d;
        let mut z = b[0];
        for j in 0..d { z += x[base + j] * w[j]; }
        let p = sigmoid(z);
        psum += p;
        let pred = if p >= 0.5 { 1.0 } else { 0.0 };
        if pred == y[i] { hits += 1; }
    }
    let acc_bp = (((hits as f64) / (n as f64)) * 10000.0).round() as i64;
    println!("LOGREG={}|{}|{}", acc_bp, (psum * 1000.0).round() as i64, (b[0] * 10000.0).round() as i64);
}
'''

LOGREG_GO = r'''package main

import (
	"fmt"
	"math"
)

func sigmoid(z float64) float64 {
	if z >= 0.0 {
		return 1.0 / (1.0 + math.Exp(-z))
	}
	ez := math.Exp(z)
	return ez / (1.0 + ez)
}

func adamwStep(params, grads, m, v []float64, step int, lr, wd float64) {
	bc1 := 1.0 - math.Pow(0.9, float64(step))
	bc2 := 1.0 - math.Pow(0.999, float64(step))
	stepSize := lr / bc1
	invSqrtBc2 := 1.0 / math.Sqrt(bc2)
	decay := 1.0 - lr*wd
	for i := range params {
		g := grads[i]
		m[i] = 0.9*m[i] + 0.1*g
		v[i] = 0.999*v[i] + 0.001*g*g
		denom := math.Sqrt(v[i])*invSqrtBc2 + 1e-8
		params[i] = params[i]*decay - stepSize*(m[i]/denom)
	}
}

func main() {
	const n, d, epochs = 1000, 24, 40
	x := make([]float64, n*d)
	y := make([]float64, n)
	for i := 0; i < n; i++ {
		score := 0.0
		for j := 0; j < d; j++ {
			xv := float64(((i*29+j*43+11)%199)-99) * 0.02
			tw := float64((j%5)-2)*0.4 + 0.15
			x[i*d+j] = xv
			score += xv * tw
		}
		if score > 0.1 {
			y[i] = 1.0
		}
	}
	w, gw, mw, vw := make([]float64, d), make([]float64, d), make([]float64, d), make([]float64, d)
	b, gb, mb, vb := make([]float64, 1), make([]float64, 1), make([]float64, 1), make([]float64, 1)
	invN := 1.0 / float64(n)
	for ep := 1; ep <= epochs; ep++ {
		for j := 0; j < d; j++ {
			gw[j] = 0.0
		}
		gbAcc := 0.0
		bias := b[0]
		for i := 0; i < n; i++ {
			base := i * d
			z := bias
			for j := 0; j < d; j++ {
				z += x[base+j] * w[j]
			}
			err := (sigmoid(z) - y[i]) * invN
			for j := 0; j < d; j++ {
				gw[j] += err * x[base+j]
			}
			gbAcc += err
		}
		gb[0] = gbAcc
		adamwStep(w, gw, mw, vw, ep, 0.05, 0.01)
		adamwStep(b, gb, mb, vb, ep, 0.05, 0.0)
	}
	hits := 0
	psum := 0.0
	for i := 0; i < n; i++ {
		base := i * d
		z := b[0]
		for j := 0; j < d; j++ {
			z += x[base+j] * w[j]
		}
		p := sigmoid(z)
		psum += p
		pred := 0.0
		if p >= 0.5 {
			pred = 1.0
		}
		if pred == y[i] {
			hits++
		}
	}
	accBp := int64(math.Round((float64(hits) / float64(n)) * 10000.0))
	fmt.Printf("LOGREG=%d|%d|%d\n", accBp, int64(math.Round(psum*1000.0)), int64(math.Round(b[0]*10000.0)))
}
'''

LOGREG_NUMPY = r'''import numpy as np

def adamw_step(params, grads, m, v, step, lr, wd):
    bc1 = 1.0 - (0.9 ** step)
    bc2 = 1.0 - (0.999 ** step)
    m[:] = 0.9 * m + 0.1 * grads
    v[:] = 0.999 * v + 0.001 * (grads * grads)
    denom = np.sqrt(v) / np.sqrt(bc2) + 1e-8
    params[:] = params * (1.0 - lr * wd) - (lr / bc1) * (m / denom)

def main():
    n, d, epochs = 1000, 24, 40
    ii = np.arange(n, dtype=np.int64)[:, None]
    jj = np.arange(d, dtype=np.int64)[None, :]
    x = ((((ii * 29 + jj * 43 + 11) % 199) - 99).astype(np.float64)) * 0.02
    tw = (((np.arange(d) % 5) - 2).astype(np.float64)) * 0.4 + 0.15
    y = ((x @ tw) > 0.1).astype(np.float64)

    w = np.zeros(d, dtype=np.float64)
    mw = np.zeros(d, dtype=np.float64)
    vw = np.zeros(d, dtype=np.float64)
    b = np.zeros(1, dtype=np.float64)
    mb = np.zeros(1, dtype=np.float64)
    vb = np.zeros(1, dtype=np.float64)
    inv_n = 1.0 / n
    for ep in range(1, epochs + 1):
        z = x @ w + b[0]
        p = 1.0 / (1.0 + np.exp(-z))
        err = (p - y) * inv_n
        gw = x.T @ err
        gb = np.array([err.sum()], dtype=np.float64)
        adamw_step(w, gw, mw, vw, ep, 0.05, 0.01)
        adamw_step(b, gb, mb, vb, ep, 0.05, 0.0)

    probs = 1.0 / (1.0 + np.exp(-(x @ w + b[0])))
    preds = (probs >= 0.5).astype(np.float64)
    acc_bp = int(round(float((preds == y).mean()) * 10000.0))
    print(f"LOGREG={acc_bp}|{int(round(float(probs.sum()) * 1000.0))}|{int(round(float(b[0]) * 10000.0))}")

if __name__ == "__main__":
    main()
'''

LOGREG_PY = r'''import math
import operator

mul = operator.mul

def sigmoid(z):
    if z >= 0.0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)

def adamw_step(params, grads, m, v, step, lr, wd):
    bc1 = 1.0 - (0.9 ** step)
    bc2 = 1.0 - (0.999 ** step)
    step_size = lr / bc1
    inv_sqrt_bc2 = 1.0 / math.sqrt(bc2)
    decay = 1.0 - lr * wd
    for i in range(len(params)):
        g = grads[i]
        m[i] = 0.9 * m[i] + 0.1 * g
        v[i] = 0.999 * v[i] + 0.001 * g * g
        denom = math.sqrt(v[i]) * inv_sqrt_bc2 + 1e-8
        params[i] = params[i] * decay - step_size * (m[i] / denom)

def main():
    n, d, epochs = 1000, 24, 40
    tw = [((j % 5) - 2) * 0.4 + 0.15 for j in range(d)]
    x = []
    y = []
    for i in range(n):
        row = [(((i * 29 + j * 43 + 11) % 199) - 99) * 0.02 for j in range(d)]
        x.append(row)
        y.append(1.0 if sum(map(mul, row, tw)) > 0.1 else 0.0)
    w = [0.0] * d
    mw = [0.0] * d
    vw = [0.0] * d
    b = [0.0]
    mb = [0.0]
    vb = [0.0]
    inv_n = 1.0 / n
    for ep in range(1, epochs + 1):
        gw = [0.0] * d
        gb_acc = 0.0
        bias = b[0]
        for i in range(n):
            row = x[i]
            z = bias + sum(map(mul, row, w))
            err = (sigmoid(z) - y[i]) * inv_n
            for j in range(d):
                gw[j] += err * row[j]
            gb_acc += err
        adamw_step(w, gw, mw, vw, ep, 0.05, 0.01)
        adamw_step(b, [gb_acc], mb, vb, ep, 0.05, 0.0)
    hits = 0
    psum = 0.0
    bias = b[0]
    for i in range(n):
        p = sigmoid(bias + sum(map(mul, x[i], w)))
        psum += p
        if (1.0 if p >= 0.5 else 0.0) == y[i]:
            hits += 1
    acc_bp = int(round((hits / n) * 10000.0))
    print(f"LOGREG={acc_bp}|{int(round(psum * 1000.0))}|{int(round(b[0] * 10000.0))}")

if __name__ == "__main__":
    main()
'''


# =============================================================================
# Workload 6: ml_mlp_lora_dpo (2-Layer MLP + LoRA rank=8 + Softmax-CE + DPO + AdamW)
# Real pre-training + post-training alignment workload:
#   batch=32, in=32 -> hid=64 (+ LoRA rank=8, alpha=16.0) -> SiLU -> out=16
#   Softmax Cross-Entropy fwd/bwd + DPO alignment gradient + GradClip + Cosine LR + AdamW (25 steps)
# =============================================================================

MLPLORA_SPAR = r'''allow stdout
allow alloc

use std/math
use std/ml allow alloc

fn mk_zeros(n: int)[float] {
    out: [float] = seq_new(n)
    for i in 0..n {
        push(out, 0.0)
    }
    return out
}

fn bench_mlp_lora_dpo() str ! str {
    batch = 32
    in_d = 32
    hid_d = 64
    out_d = 16
    rank = 8
    steps = 25

    x: [float] = seq_new(batch * in_d)
    targets: [int] = seq_new(batch)
    for b in 0..batch {
        t = ((b * 5) + 3) % out_d
        push(targets, t)
        for j in 0..in_d {
            v = (((((b * 19) + (j * 37)) + 11) % 101) - 50) as float
            fv = v * 0.02
            if (j % out_d) == t { fv = fv + 0.6 }
            push(x, fv)
        }
    }

    w1 = try ml_init_xavier(in_d, hid_d, 101)
    b1 = mk_zeros(hid_d)
    w2 = try ml_init_xavier(hid_d, out_d, 202)
    b2 = mk_zeros(out_d)
    ad0 = try ml_lora_new(in_d, hid_d, rank, 16.0, 303)
    lora = LoraAdapter(a: ad0.a, b: ad0.b, in_d: ad0.in_d, out_d: ad0.out_d, rank: ad0.rank, alpha: ad0.alpha)

    ow1_0 = try ml_adamw_new(in_d * hid_d)
    ob1_0 = try ml_adamw_new(hid_d)
    ow2_0 = try ml_adamw_new(hid_d * out_d)
    ob2_0 = try ml_adamw_new(out_d)
    oa_0 = try ml_adamw_new(in_d * rank)
    ob_0 = try ml_adamw_new(rank * hid_d)
    ow1 = AdamWState(m: ow1_0.m, v: ow1_0.v, step: ow1_0.step)
    ob1 = AdamWState(m: ob1_0.m, v: ob1_0.v, step: ob1_0.step)
    ow2 = AdamWState(m: ow2_0.m, v: ow2_0.v, step: ow2_0.step)
    ob2 = AdamWState(m: ob2_0.m, v: ob2_0.v, step: ob2_0.step)
    oa = AdamWState(m: oa_0.m, v: oa_0.v, step: oa_0.step)
    ob = AdamWState(m: ob_0.m, v: ob_0.v, step: ob_0.step)

    dlogits = mk_zeros(batch * out_d)
    dh1 = mk_zeros(batch * hid_d)
    dw2 = mk_zeros(hid_d * out_d)
    db2 = mk_zeros(out_d)
    dx1 = mk_zeros(batch * in_d)
    dw1 = mk_zeros(in_d * hid_d)
    db1 = mk_zeros(hid_d)
    dx_l = mk_zeros(batch * in_d)
    da = mk_zeros(in_d * rank)
    db_l = mk_zeros(rank * hid_d)
    dpo_g = mk_zeros(2)

    last_ce = 0.0
    last_dpo = 0.0
    for st in 0..steps {
        lin1 = try ml_linear_forward(x, w1, b1, batch, in_d, hid_d)
        lout = try ml_lora_forward(lora, x, batch)
        for i in 0..(batch * hid_d) {
            lin1[i] = lin1[i] + lout[i]
        }
        h1 = ml_silu_forward(lin1)
        logits = try ml_linear_forward(h1, w2, b2, batch, hid_d, out_d)

        last_ce = try ml_softmax_ce_forward_backward(logits, targets, batch, out_d, dlogits)

        # Post-training DPO preference step on sample 0 (chosen = targets[0], rejected = (targets[0] + 1) % out_d)
        tc = targets[0]
        tr = (tc + 1) % out_d
        mx0 = logits[0]
        for c in 1..out_d {
            if logits[c] > mx0 { mx0 = logits[c] }
        }
        se0 = 0.0
        for c in 0..out_d {
            se0 = se0 + math_exp(logits[c] - mx0)
        }
        lse0 = mx0 + math_ln(se0)
        pi_c = logits[tc] - lse0
        pi_r = logits[tr] - lse0
        last_dpo = try ml_dpo_grad(pi_c, pi_r, -2.75, -2.80, 0.1, dpo_g)
        dlogits[tc] = dlogits[tc] + (0.25 * dpo_g[0])
        dlogits[tr] = dlogits[tr] + (0.25 * dpo_g[1])

        _b2 = try ml_linear_backward(h1, w2, dlogits, batch, hid_d, out_d, dh1, dw2, db2)
        dlin1 = try ml_silu_backward(lin1, dh1)
        _b1 = try ml_linear_backward(x, w1, dlin1, batch, in_d, hid_d, dx1, dw1, db1)
        _bl = try ml_lora_backward(lora, x, dlin1, batch, dx_l, da, db_l)

        _c1 = try ml_clip_grad_norm(dw1, 2.0)
        _c2 = try ml_clip_grad_norm(dw2, 2.0)
        lr = try ml_cosine_lr(st, 4, steps, 0.02, 0.002)

        ow1_n = try ml_adamw_step(ow1, w1, dw1, lr, 0.9, 0.999, 0.00000001, 0.01)
        ob1_n = try ml_adamw_step(ob1, b1, db1, lr, 0.9, 0.999, 0.00000001, 0.0)
        ow2_n = try ml_adamw_step(ow2, w2, dw2, lr, 0.9, 0.999, 0.00000001, 0.01)
        ob2_n = try ml_adamw_step(ob2, b2, db2, lr, 0.9, 0.999, 0.00000001, 0.0)
        oa_n = try ml_adamw_step(oa, lora.a, da, lr, 0.9, 0.999, 0.00000001, 0.0)
        ob_n = try ml_adamw_step(ob, lora.b, db_l, lr, 0.9, 0.999, 0.00000001, 0.0)
        ow1 = AdamWState(m: ow1_n.m, v: ow1_n.v, step: ow1_n.step)
        ob1 = AdamWState(m: ob1_n.m, v: ob1_n.v, step: ob1_n.step)
        ow2 = AdamWState(m: ow2_n.m, v: ow2_n.v, step: ow2_n.step)
        ob2 = AdamWState(m: ob2_n.m, v: ob2_n.v, step: ob2_n.step)
        oa = AdamWState(m: oa_n.m, v: oa_n.v, step: oa_n.step)
        ob = AdamWState(m: ob_n.m, v: ob_n.v, step: ob_n.step)
    }

    merged = try ml_lora_merge(lora, w1)
    wnorm = 0.0
    for i in 0..len(merged) {
        wnorm = wnorm + (merged[i] * merged[i])
    }
    ce_ck = math_round(last_ce * 10000.0) as int
    dpo_ck = math_round(last_dpo * 10000.0) as int
    w_ck = math_round(math_sqrt(wnorm) * 1000.0) as int
    return ((("MLPLORA=" + int_to_str(ce_ck)) + "|") + (int_to_str(dpo_ck) + "|")) + int_to_str(w_ck)
}

run {
    out = bench_mlp_lora_dpo() or "MLPLORA=ERR"
    print(out)
}
'''

MLPLORA_RUST = r'''fn rng_next(mut x: u64) -> u64 {
    if x == 0 { x = 0x2545F4914F6CDD1D; }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x
}

fn rng_seed(seed: u64) -> u64 {
    let mut s = seed ^ 0x517CC1B727220A95;
    if s == 0 { s = 0x2545F4914F6CDD1D; }
    s = rng_next(s); s = rng_next(s); s = rng_next(s); rng_next(s)
}

fn rng_u53(state: u64) -> u64 {
    let lo = state & 0x7FFFFFFF;
    let hi = (state >> 31) & 0x7FFFFFFF;
    let m1 = lo.wrapping_mul(0x4F6CDD1D);
    let m2 = hi.wrapping_mul(0x2545F491);
    let mixed = (m1 ^ (m2 << 11)) ^ (m2 >> 17);
    (mixed >> 11) & 0x001FFFFFFFFFFFFF
}

fn rng_f01(state: u64) -> f64 { (rng_u53(state) as f64) / 9007199254740992.0 }

fn rng_normal(s1: u64, s2: u64) -> f64 {
    let u1 = ((rng_u53(s1) as f64) + 0.5) / 9007199254740992.0;
    let u2 = rng_f01(s2);
    (-2.0 * u1.ln()).sqrt() * (6.283185307179586 * u2).cos()
}

fn init_xavier(n_in: usize, n_out: usize, seed: u64) -> Vec<f64> {
    let limit = (6.0 / ((n_in + n_out) as f64)).sqrt();
    let mut rng = rng_seed(seed);
    let mut out = Vec::with_capacity(n_in * n_out);
    for _ in 0..(n_in * n_out) {
        rng = rng_next(rng);
        out.push((2.0 * rng_f01(rng) - 1.0) * limit);
    }
    out
}

fn init_lora_a(in_d: usize, rank: usize, seed: u64) -> Vec<f64> {
    let std_a = 1.0 / (in_d as f64).sqrt();
    let mut rng = rng_seed(seed);
    let mut a = Vec::with_capacity(in_d * rank);
    for _ in 0..(in_d * rank) {
        rng = rng_next(rng); let s1 = rng;
        rng = rng_next(rng); let s2 = rng;
        a.push(rng_normal(s1, s2) * std_a);
    }
    a
}

fn sigmoid(v: f64) -> f64 {
    if v >= 0.0 { 1.0 / (1.0 + (-v).exp()) } else { let e = v.exp(); e / (1.0 + e) }
}

fn softplus(u: f64) -> f64 {
    if u > 35.0 { u } else if u < -35.0 { u.exp() } else { (1.0 + u.exp()).ln() }
}

fn clip_grad(grads: &mut [f64], max_norm: f64) {
    let norm = grads.iter().map(|&g| g * g).sum::<f64>().sqrt();
    if norm > max_norm {
        let sc = max_norm / norm;
        for g in grads.iter_mut() { *g *= sc; }
    }
}

fn cosine_lr(step: usize, warmup: usize, total: usize, max_lr: f64, min_lr: f64) -> f64 {
    if step < warmup { return max_lr * (step as f64) / (warmup as f64); }
    let prog = ((step - warmup) as f64) / ((total - warmup) as f64);
    min_lr + (max_lr - min_lr) * 0.5 * (1.0 + (std::f64::consts::PI * prog).cos())
}

fn adamw_step(params: &mut [f64], grads: &[f64], m: &mut [f64], v: &mut [f64], step: usize, lr: f64, wd: f64) {
    let bc1 = 1.0 - 0.9_f64.powi(step as i32);
    let bc2 = 1.0 - 0.999_f64.powi(step as i32);
    let ss = lr / bc1;
    let inv_bc2 = 1.0 / bc2.sqrt();
    let decay = 1.0 - lr * wd;
    for i in 0..params.len() {
        let g = grads[i];
        m[i] = 0.9 * m[i] + 0.1 * g;
        v[i] = 0.999 * v[i] + 0.001 * g * g;
        params[i] = params[i] * decay - ss * (m[i] / (v[i].sqrt() * inv_bc2 + 1e-8));
    }
}

fn main() {
    let (batch, in_d, hid_d, out_d, rank, steps) = (32usize, 32usize, 64usize, 16usize, 8usize, 25usize);
    let scale = 16.0 / (rank as f64);
    let mut x = vec![0.0_f64; batch * in_d];
    let mut targets = vec![0usize; batch];
    for b in 0..batch {
        let t = (b * 5 + 3) % out_d;
        targets[b] = t;
        for j in 0..in_d {
            let mut fv = ((((b * 19 + j * 37 + 11) % 101) as i64 - 50) as f64) * 0.02;
            if j % out_d == t { fv += 0.6; }
            x[b * in_d + j] = fv;
        }
    }
    let mut w1 = init_xavier(in_d, hid_d, 101);
    let mut b1 = vec![0.0_f64; hid_d];
    let mut w2 = init_xavier(hid_d, out_d, 202);
    let mut b2 = vec![0.0_f64; out_d];
    let mut la = init_lora_a(in_d, rank, 303);
    let mut lb = vec![0.0_f64; rank * hid_d];

    let (mut mw1, mut vw1) = (vec![0.0; w1.len()], vec![0.0; w1.len()]);
    let (mut mb1, mut vb1) = (vec![0.0; b1.len()], vec![0.0; b1.len()]);
    let (mut mw2, mut vw2) = (vec![0.0; w2.len()], vec![0.0; w2.len()]);
    let (mut mb2, mut vb2) = (vec![0.0; b2.len()], vec![0.0; b2.len()]);
    let (mut mla, mut vla) = (vec![0.0; la.len()], vec![0.0; la.len()]);
    let (mut mlb, mut vlb) = (vec![0.0; lb.len()], vec![0.0; lb.len()]);

    let mut lin1 = vec![0.0; batch * hid_d];
    let mut h1 = vec![0.0; batch * hid_d];
    let mut logits = vec![0.0; batch * out_d];
    let mut dlogits = vec![0.0; batch * out_d];
    let mut dh1 = vec![0.0; batch * hid_d];
    let mut dlin1 = vec![0.0; batch * hid_d];
    let mut dw2 = vec![0.0; hid_d * out_d];
    let mut db2 = vec![0.0; out_d];
    let mut dw1 = vec![0.0; in_d * hid_d];
    let mut db1 = vec![0.0; hid_d];
    let mut lh = vec![0.0; batch * rank];
    let mut dlh = vec![0.0; batch * rank];
    let mut da = vec![0.0; in_d * rank];
    let mut db_l = vec![0.0; rank * hid_d];

    let mut last_ce = 0.0;
    let mut last_dpo = 0.0;
    for st in 0..steps {
        for n in 0..batch {
            for o in 0..hid_d { lin1[n * hid_d + o] = b1[o]; }
            for k in 0..in_d {
                let xv = x[n * in_d + k];
                for o in 0..hid_d { lin1[n * hid_d + o] += xv * w1[k * hid_d + o]; }
            }
        }
        lh.fill(0.0);
        for n in 0..batch {
            for i in 0..in_d {
                let xv = x[n * in_d + i];
                for r in 0..rank { lh[n * rank + r] += xv * la[i * rank + r]; }
            }
            for r in 0..rank {
                let hv = lh[n * rank + r] * scale;
                for o in 0..hid_d { lin1[n * hid_d + o] += hv * lb[r * hid_d + o]; }
            }
        }
        for i in 0..lin1.len() {
            let v = lin1[i];
            h1[i] = v * sigmoid(v);
        }
        for n in 0..batch {
            for o in 0..out_d { logits[n * out_d + o] = b2[o]; }
            for k in 0..hid_d {
                let hv = h1[n * hid_d + k];
                for o in 0..out_d { logits[n * out_d + o] += hv * w2[k * out_d + o]; }
            }
        }
        let inv_b = 1.0 / (batch as f64);
        let mut tot_loss = 0.0;
        for b in 0..batch {
            let off = b * out_d;
            let mut mx = logits[off];
            for v in 1..out_d { if logits[off + v] > mx { mx = logits[off + v]; } }
            let mut se = 0.0;
            for v in 0..out_d {
                let ev = (logits[off + v] - mx).exp();
                dlogits[off + v] = ev;
                se += ev;
            }
            let t = targets[b];
            tot_loss += (mx + se.ln()) - logits[off + t];
            let inv_s = 1.0 / se;
            for v in 0..out_d {
                let mut p = dlogits[off + v] * inv_s;
                if v == t { p -= 1.0; }
                dlogits[off + v] = p * inv_b;
            }
        }
        last_ce = tot_loss * inv_b;

        let tc = targets[0];
        let tr = (tc + 1) % out_d;
        let mut mx0 = logits[0];
        for c in 1..out_d { if logits[c] > mx0 { mx0 = logits[c]; } }
        let se0: f64 = (0..out_d).map(|c| (logits[c] - mx0).exp()).sum();
        let lse0 = mx0 + se0.ln();
        let z_dpo = 0.1 * ((logits[tc] - lse0 - (-2.75)) - (logits[tr] - lse0 - (-2.80)));
        last_dpo = softplus(-z_dpo);
        let sig_neg = sigmoid(-z_dpo);
        dlogits[tc] += 0.25 * (-0.1 * sig_neg);
        dlogits[tr] += 0.25 * (0.1 * sig_neg);

        dh1.fill(0.0); dw2.fill(0.0); db2.fill(0.0);
        for n in 0..batch {
            for o in 0..out_d { db2[o] += dlogits[n * out_d + o]; }
            for k in 0..hid_d {
                let hv = h1[n * hid_d + k];
                let mut ax = 0.0;
                for o in 0..out_d {
                    let dv = dlogits[n * out_d + o];
                    ax += dv * w2[k * out_d + o];
                    dw2[k * out_d + o] += hv * dv;
                }
                dh1[n * hid_d + k] = ax;
            }
        }
        for i in 0..lin1.len() {
            let v = lin1[i];
            let s = sigmoid(v);
            dlin1[i] = dh1[i] * (s * (1.0 + v * (1.0 - s)));
        }
        dw1.fill(0.0); db1.fill(0.0);
        for n in 0..batch {
            for o in 0..hid_d { db1[o] += dlin1[n * hid_d + o]; }
            for k in 0..in_d {
                let xv = x[n * in_d + k];
                for o in 0..hid_d { dw1[k * hid_d + o] += xv * dlin1[n * hid_d + o]; }
            }
        }
        da.fill(0.0); db_l.fill(0.0); dlh.fill(0.0);
        for n in 0..batch {
            for r in 0..rank {
                let hv = lh[n * rank + r] * scale;
                let mut ah = 0.0;
                for o in 0..hid_d {
                    let dv = dlin1[n * hid_d + o];
                    db_l[r * hid_d + o] += hv * dv;
                    ah += dv * lb[r * hid_d + o];
                }
                dlh[n * rank + r] = ah * scale;
            }
            for i in 0..in_d {
                let xv = x[n * in_d + i];
                for r in 0..rank { da[i * rank + r] += xv * dlh[n * rank + r]; }
            }
        }
        clip_grad(&mut dw1, 2.0);
        clip_grad(&mut dw2, 2.0);
        let lr = cosine_lr(st, 4, steps, 0.02, 0.002);
        let ep = st + 1;
        adamw_step(&mut w1, &dw1, &mut mw1, &mut vw1, ep, lr, 0.01);
        adamw_step(&mut b1, &db1, &mut mb1, &mut vb1, ep, lr, 0.0);
        adamw_step(&mut w2, &dw2, &mut mw2, &mut vw2, ep, lr, 0.01);
        adamw_step(&mut b2, &db2, &mut mb2, &mut vb2, ep, lr, 0.0);
        adamw_step(&mut la, &da, &mut mla, &mut vla, ep, lr, 0.0);
        adamw_step(&mut lb, &db_l, &mut mlb, &mut vlb, ep, lr, 0.0);
    }
    let mut merged = w1.clone();
    for i in 0..in_d {
        for r in 0..rank {
            let av = la[i * rank + r] * scale;
            for o in 0..hid_d { merged[i * hid_d + o] += av * lb[r * hid_d + o]; }
        }
    }
    let wnorm = merged.iter().map(|&v| v * v).sum::<f64>().sqrt();
    println!("MLPLORA={}|{}|{}", (last_ce * 10000.0).round() as i64, (last_dpo * 10000.0).round() as i64, (wnorm * 1000.0).round() as i64);
}
'''

MLPLORA_GO = r'''package main

import (
	"fmt"
	"math"
)

func rngNext(x uint64) uint64 {
	if x == 0 {
		x = 0x2545F4914F6CDD1D
	}
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

func rngSeed(seed uint64) uint64 {
	s := seed ^ 0x517CC1B727220A95
	if s == 0 {
		s = 0x2545F4914F6CDD1D
	}
	s = rngNext(s)
	s = rngNext(s)
	s = rngNext(s)
	return rngNext(s)
}

func rngU53(state uint64) uint64 {
	lo := state & 0x7FFFFFFF
	hi := (state >> 31) & 0x7FFFFFFF
	m1 := lo * 0x4F6CDD1D
	m2 := hi * 0x2545F491
	mixed := (m1 ^ (m2 << 11)) ^ (m2 >> 17)
	return (mixed >> 11) & 0x001FFFFFFFFFFFFF
}

func rngF01(state uint64) float64 { return float64(rngU53(state)) / 9007199254740992.0 }

func rngNormal(s1, s2 uint64) float64 {
	u1 := (float64(rngU53(s1)) + 0.5) / 9007199254740992.0
	u2 := rngF01(s2)
	return math.Sqrt(-2.0*math.Log(u1)) * math.Cos(6.283185307179586*u2)
}

func initXavier(nIn, nOut int, seed uint64) []float64 {
	limit := math.Sqrt(6.0 / float64(nIn+nOut))
	rng := rngSeed(seed)
	out := make([]float64, nIn*nOut)
	for i := range out {
		rng = rngNext(rng)
		out[i] = (2.0*rngF01(rng) - 1.0) * limit
	}
	return out
}

func initLoraA(inD, rank int, seed uint64) []float64 {
	stdA := 1.0 / math.Sqrt(float64(inD))
	rng := rngSeed(seed)
	out := make([]float64, inD*rank)
	for i := range out {
		rng = rngNext(rng)
		s1 := rng
		rng = rngNext(rng)
		s2 := rng
		out[i] = rngNormal(s1, s2) * stdA
	}
	return out
}

func sigmoid(v float64) float64 {
	if v >= 0.0 {
		return 1.0 / (1.0 + math.Exp(-v))
	}
	e := math.Exp(v)
	return e / (1.0 + e)
}

func softplus(u float64) float64 {
	if u > 35.0 {
		return u
	}
	if u < -35.0 {
		return math.Exp(u)
	}
	return math.Log(1.0 + math.Exp(u))
}

func clipGrad(grads []float64, maxNorm float64) {
	ss := 0.0
	for _, g := range grads {
		ss += g * g
	}
	norm := math.Sqrt(ss)
	if norm > maxNorm {
		sc := maxNorm / norm
		for i := range grads {
			grads[i] *= sc
		}
	}
}

func cosineLR(step, warmup, total int, maxLR, minLR float64) float64 {
	if step < warmup {
		return maxLR * float64(step) / float64(warmup)
	}
	prog := float64(step-warmup) / float64(total-warmup)
	return minLR + (maxLR-minLR)*0.5*(1.0+math.Cos(math.Pi*prog))
}

func adamwStep(params, grads, m, v []float64, step int, lr, wd float64) {
	bc1 := 1.0 - math.Pow(0.9, float64(step))
	bc2 := 1.0 - math.Pow(0.999, float64(step))
	ss := lr / bc1
	invBc2 := 1.0 / math.Sqrt(bc2)
	decay := 1.0 - lr*wd
	for i := range params {
		g := grads[i]
		m[i] = 0.9*m[i] + 0.1*g
		v[i] = 0.999*v[i] + 0.001*g*g
		params[i] = params[i]*decay - ss*(m[i]/(math.Sqrt(v[i])*invBc2+1e-8))
	}
}

func main() {
	const batch, inD, hidD, outD, rank, steps = 32, 32, 64, 16, 8, 25
	scale := 16.0 / float64(rank)
	x := make([]float64, batch*inD)
	targets := make([]int, batch)
	for b := 0; b < batch; b++ {
		t := (b*5 + 3) % outD
		targets[b] = t
		for j := 0; j < inD; j++ {
			fv := float64(((b*19+j*37+11)%101)-50) * 0.02
			if j%outD == t {
				fv += 0.6
			}
			x[b*inD+j] = fv
		}
	}
	w1 := initXavier(inD, hidD, 101)
	b1 := make([]float64, hidD)
	w2 := initXavier(hidD, outD, 202)
	b2 := make([]float64, outD)
	la := initLoraA(inD, rank, 303)
	lb := make([]float64, rank*hidD)

	mw1, vw1 := make([]float64, len(w1)), make([]float64, len(w1))
	mb1, vb1 := make([]float64, len(b1)), make([]float64, len(b1))
	mw2, vw2 := make([]float64, len(w2)), make([]float64, len(w2))
	mb2, vb2 := make([]float64, len(b2)), make([]float64, len(b2))
	mla, vla := make([]float64, len(la)), make([]float64, len(la))
	mlb, vlb := make([]float64, len(lb)), make([]float64, len(lb))

	lin1, h1 := make([]float64, batch*hidD), make([]float64, batch*hidD)
	logits, dlogits := make([]float64, batch*outD), make([]float64, batch*outD)
	dh1, dlin1 := make([]float64, batch*hidD), make([]float64, batch*hidD)
	dw2, db2 := make([]float64, hidD*outD), make([]float64, outD)
	dw1, db1 := make([]float64, inD*hidD), make([]float64, hidD)
	lh, dlh := make([]float64, batch*rank), make([]float64, batch*rank)
	da, dbL := make([]float64, inD*rank), make([]float64, rank*hidD)

	lastCE, lastDPO := 0.0, 0.0
	for st := 0; st < steps; st++ {
		for n := 0; n < batch; n++ {
			for o := 0; o < hidD; o++ {
				lin1[n*hidD+o] = b1[o]
			}
			for k := 0; k < inD; k++ {
				xv := x[n*inD+k]
				for o := 0; o < hidD; o++ {
					lin1[n*hidD+o] += xv * w1[k*hidD+o]
				}
			}
		}
		for i := range lh {
			lh[i] = 0.0
		}
		for n := 0; n < batch; n++ {
			for i := 0; i < inD; i++ {
				xv := x[n*inD+i]
				for r := 0; r < rank; r++ {
					lh[n*rank+r] += xv * la[i*rank+r]
				}
			}
			for r := 0; r < rank; r++ {
				hv := lh[n*rank+r] * scale
				for o := 0; o < hidD; o++ {
					lin1[n*hidD+o] += hv * lb[r*hidD+o]
				}
			}
		}
		for i, v := range lin1 {
			h1[i] = v * sigmoid(v)
		}
		for n := 0; n < batch; n++ {
			for o := 0; o < outD; o++ {
				logits[n*outD+o] = b2[o]
			}
			for k := 0; k < hidD; k++ {
				hv := h1[n*hidD+k]
				for o := 0; o < outD; o++ {
					logits[n*outD+o] += hv * w2[k*outD+o]
				}
			}
		}
		invB := 1.0 / float64(batch)
		totLoss := 0.0
		for b := 0; b < batch; b++ {
			off := b * outD
			mx := logits[off]
			for v := 1; v < outD; v++ {
				if logits[off+v] > mx {
					mx = logits[off+v]
				}
			}
			se := 0.0
			for v := 0; v < outD; v++ {
				ev := math.Exp(logits[off+v] - mx)
				dlogits[off+v] = ev
				se += ev
			}
			t := targets[b]
			totLoss += (mx + math.Log(se)) - logits[off+t]
			invS := 1.0 / se
			for v := 0; v < outD; v++ {
				p := dlogits[off+v] * invS
				if v == t {
					p -= 1.0
				}
				dlogits[off+v] = p * invB
			}
		}
		lastCE = totLoss * invB

		tc := targets[0]
		tr := (tc + 1) % outD
		mx0 := logits[0]
		for c := 1; c < outD; c++ {
			if logits[c] > mx0 {
				mx0 = logits[c]
			}
		}
		se0 := 0.0
		for c := 0; c < outD; c++ {
			se0 += math.Exp(logits[c] - mx0)
		}
		lse0 := mx0 + math.Log(se0)
		zDpo := 0.1 * ((logits[tc] - lse0 - (-2.75)) - (logits[tr] - lse0 - (-2.80)))
		lastDPO = softplus(-zDpo)
		sigNeg := sigmoid(-zDpo)
		dlogits[tc] += 0.25 * (-0.1 * sigNeg)
		dlogits[tr] += 0.25 * (0.1 * sigNeg)

		for i := range dh1 { dh1[i] = 0.0 }
		for i := range dw2 { dw2[i] = 0.0 }
		for i := range db2 { db2[i] = 0.0 }
		for n := 0; n < batch; n++ {
			for o := 0; o < outD; o++ {
				db2[o] += dlogits[n*outD+o]
			}
			for k := 0; k < hidD; k++ {
				hv := h1[n*hidD+k]
				ax := 0.0
				for o := 0; o < outD; o++ {
					dv := dlogits[n*outD+o]
					ax += dv * w2[k*outD+o]
					dw2[k*outD+o] += hv * dv
				}
				dh1[n*hidD+k] = ax
			}
		}
		for i, v := range lin1 {
			s := sigmoid(v)
			dlin1[i] = dh1[i] * (s * (1.0 + v*(1.0-s)))
		}
		for i := range dw1 { dw1[i] = 0.0 }
		for i := range db1 { db1[i] = 0.0 }
		for n := 0; n < batch; n++ {
			for o := 0; o < hidD; o++ {
				db1[o] += dlin1[n*hidD+o]
			}
			for k := 0; k < inD; k++ {
				xv := x[n*inD+k]
				for o := 0; o < hidD; o++ {
					dw1[k*hidD+o] += xv * dlin1[n*hidD+o]
				}
			}
		}
		for i := range da { da[i] = 0.0 }
		for i := range dbL { dbL[i] = 0.0 }
		for i := range dlh { dlh[i] = 0.0 }
		for n := 0; n < batch; n++ {
			for r := 0; r < rank; r++ {
				hv := lh[n*rank+r] * scale
				ah := 0.0
				for o := 0; o < hidD; o++ {
					dv := dlin1[n*hidD+o]
					dbL[r*hidD+o] += hv * dv
					ah += dv * lb[r*hidD+o]
				}
				dlh[n*rank+r] = ah * scale
			}
			for i := 0; i < inD; i++ {
				xv := x[n*inD+i]
				for r := 0; r < rank; r++ {
					da[i*rank+r] += xv * dlh[n*rank+r]
				}
			}
		}
		clipGrad(dw1, 2.0)
		clipGrad(dw2, 2.0)
		lr := cosineLR(st, 4, steps, 0.02, 0.002)
		ep := st + 1
		adamwStep(w1, dw1, mw1, vw1, ep, lr, 0.01)
		adamwStep(b1, db1, mb1, vb1, ep, lr, 0.0)
		adamwStep(w2, dw2, mw2, vw2, ep, lr, 0.01)
		adamwStep(b2, db2, mb2, vb2, ep, lr, 0.0)
		adamwStep(la, da, mla, vla, ep, lr, 0.0)
		adamwStep(lb, dbL, mlb, vlb, ep, lr, 0.0)
	}
	merged := make([]float64, len(w1))
	copy(merged, w1)
	for i := 0; i < inD; i++ {
		for r := 0; r < rank; r++ {
			av := la[i*rank+r] * scale
			for o := 0; o < hidD; o++ {
				merged[i*hidD+o] += av * lb[r*hidD+o]
			}
		}
	}
	wnorm := 0.0
	for _, v := range merged {
		wnorm += v * v
	}
	fmt.Printf("MLPLORA=%d|%d|%d\n", int64(math.Round(lastCE*10000.0)), int64(math.Round(lastDPO*10000.0)), int64(math.Round(math.Sqrt(wnorm)*1000.0)))
}
'''

MLPLORA_NUMPY = r'''import math
import numpy as np

MASK64 = 0xFFFFFFFFFFFFFFFF

def rng_next(x):
    if x == 0:
        x = 0x2545F4914F6CDD1D
    x = (x ^ ((x << 13) & MASK64)) & MASK64
    x = (x ^ (x >> 7)) & MASK64
    x = (x ^ ((x << 17) & MASK64)) & MASK64
    return x

def rng_seed(seed):
    s = (seed ^ 0x517CC1B727220A95) & MASK64
    if s == 0:
        s = 0x2545F4914F6CDD1D
    for _ in range(4):
        s = rng_next(s)
    return s

def rng_u53(state):
    lo = state & 0x7FFFFFFF
    hi = (state >> 31) & 0x7FFFFFFF
    m1 = (lo * 0x4F6CDD1D) & MASK64
    m2 = (hi * 0x2545F491) & MASK64
    mixed = ((m1 ^ ((m2 << 11) & MASK64)) ^ (m2 >> 17)) & MASK64
    return (mixed >> 11) & 0x001FFFFFFFFFFFFF

def init_xavier(n_in, n_out, seed):
    limit = math.sqrt(6.0 / (n_in + n_out))
    rng = rng_seed(seed)
    vals = []
    for _ in range(n_in * n_out):
        rng = rng_next(rng)
        vals.append((2.0 * (rng_u53(rng) / 9007199254740992.0) - 1.0) * limit)
    return np.array(vals, dtype=np.float64).reshape(n_in, n_out)

def init_lora_a(in_d, rank, seed):
    std_a = 1.0 / math.sqrt(in_d)
    rng = rng_seed(seed)
    vals = []
    for _ in range(in_d * rank):
        rng = rng_next(rng); s1 = rng
        rng = rng_next(rng); s2 = rng
        u1 = (rng_u53(s1) + 0.5) / 9007199254740992.0
        u2 = rng_u53(s2) / 9007199254740992.0
        vals.append(math.sqrt(-2.0 * math.log(u1)) * math.cos(6.283185307179586 * u2) * std_a)
    return np.array(vals, dtype=np.float64).reshape(in_d, rank)

def adamw_step(p, g, m, v, step, lr, wd):
    bc1 = 1.0 - (0.9 ** step)
    bc2 = 1.0 - (0.999 ** step)
    m[:] = 0.9 * m + 0.1 * g
    v[:] = 0.999 * v + 0.001 * (g * g)
    p[:] = p * (1.0 - lr * wd) - (lr / bc1) * (m / (np.sqrt(v) / math.sqrt(bc2) + 1e-8))

def main():
    batch, in_d, hid_d, out_d, rank, steps = 32, 32, 64, 16, 8, 25
    scale = 16.0 / rank
    bb = np.arange(batch, dtype=np.int64)
    targets = (bb * 5 + 3) % out_d
    jj = np.arange(in_d, dtype=np.int64)[None, :]
    x = ((((bb[:, None] * 19 + jj * 37 + 11) % 101) - 50).astype(np.float64)) * 0.02
    x += ((jj % out_d) == targets[:, None]).astype(np.float64) * 0.6

    w1 = init_xavier(in_d, hid_d, 101)
    b1 = np.zeros(hid_d, dtype=np.float64)
    w2 = init_xavier(hid_d, out_d, 202)
    b2 = np.zeros(out_d, dtype=np.float64)
    la = init_lora_a(in_d, rank, 303)
    lb = np.zeros((rank, hid_d), dtype=np.float64)

    states = [(np.zeros_like(p), np.zeros_like(p)) for p in (w1, b1, w2, b2, la, lb)]
    last_ce, last_dpo = 0.0, 0.0
    for st in range(steps):
        lh = x @ la
        lin1 = (x @ w1 + b1) + scale * (lh @ lb)
        sig = 1.0 / (1.0 + np.exp(-lin1))
        h1 = lin1 * sig
        logits = h1 @ w2 + b2

        mx = logits.max(axis=1, keepdims=True)
        ex = np.exp(logits - mx)
        se = ex.sum(axis=1, keepdims=True)
        probs = ex / se
        last_ce = float(np.mean(mx[:, 0] + np.log(se[:, 0]) - logits[bb, targets]))
        dlogits = probs.copy()
        dlogits[bb, targets] -= 1.0
        dlogits /= batch

        tc = int(targets[0])
        tr = (tc + 1) % out_d
        lse0 = float(mx[0, 0] + math.log(float(se[0, 0])))
        z_dpo = 0.1 * ((float(logits[0, tc]) - lse0 - (-2.75)) - (float(logits[0, tr]) - lse0 - (-2.80)))
        last_dpo = math.log1p(math.exp(-z_dpo))
        sig_neg = 1.0 / (1.0 + math.exp(z_dpo))
        dlogits[0, tc] += 0.25 * (-0.1 * sig_neg)
        dlogits[0, tr] += 0.25 * (0.1 * sig_neg)

        db2 = dlogits.sum(axis=0)
        dw2 = h1.T @ dlogits
        dh1 = dlogits @ w2.T
        dlin1 = dh1 * (sig * (1.0 + lin1 * (1.0 - sig)))
        db1 = dlin1.sum(axis=0)
        dw1 = x.T @ dlin1
        db_l = (scale * lh).T @ dlin1
        dlh = scale * (dlin1 @ lb.T)
        da = x.T @ dlh

        for g in (dw1, dw2):
            nm = float(np.linalg.norm(g))
            if nm > 2.0:
                g *= 2.0 / nm

        if st < 4:
            lr = 0.02 * (st / 4.0)
        else:
            lr = 0.002 + (0.02 - 0.002) * 0.5 * (1.0 + math.cos(math.pi * (st - 4) / (steps - 4)))
        ep = st + 1
        for (p, g, wd), (m, v) in zip([(w1, dw1, 0.01), (b1, db1, 0.0), (w2, dw2, 0.01), (b2, db2, 0.0), (la, da, 0.0), (lb, db_l, 0.0)], states):
            adamw_step(p, g, m, v, ep, lr, wd)

    merged = w1 + scale * (la @ lb)
    wnorm = float(np.linalg.norm(merged))
    print(f"MLPLORA={int(round(last_ce * 10000.0))}|{int(round(last_dpo * 10000.0))}|{int(round(wnorm * 1000.0))}")

if __name__ == "__main__":
    main()
'''

MLPLORA_PY = r'''import math

MASK64 = 0xFFFFFFFFFFFFFFFF

def rng_next(x):
    if x == 0:
        x = 0x2545F4914F6CDD1D
    x = (x ^ ((x << 13) & MASK64)) & MASK64
    x = (x ^ (x >> 7)) & MASK64
    x = (x ^ ((x << 17) & MASK64)) & MASK64
    return x

def rng_seed(seed):
    s = (seed ^ 0x517CC1B727220A95) & MASK64
    if s == 0:
        s = 0x2545F4914F6CDD1D
    for _ in range(4):
        s = rng_next(s)
    return s

def rng_u53(state):
    lo = state & 0x7FFFFFFF
    hi = (state >> 31) & 0x7FFFFFFF
    m1 = (lo * 0x4F6CDD1D) & MASK64
    m2 = (hi * 0x2545F491) & MASK64
    mixed = ((m1 ^ ((m2 << 11) & MASK64)) ^ (m2 >> 17)) & MASK64
    return (mixed >> 11) & 0x001FFFFFFFFFFFFF

def init_xavier(n_in, n_out, seed):
    limit = math.sqrt(6.0 / (n_in + n_out))
    rng = rng_seed(seed)
    out = [0.0] * (n_in * n_out)
    for i in range(n_in * n_out):
        rng = rng_next(rng)
        out[i] = (2.0 * (rng_u53(rng) / 9007199254740992.0) - 1.0) * limit
    return out

def init_lora_a(in_d, rank, seed):
    std_a = 1.0 / math.sqrt(in_d)
    rng = rng_seed(seed)
    out = [0.0] * (in_d * rank)
    for i in range(in_d * rank):
        rng = rng_next(rng); s1 = rng
        rng = rng_next(rng); s2 = rng
        u1 = (rng_u53(s1) + 0.5) / 9007199254740992.0
        u2 = rng_u53(s2) / 9007199254740992.0
        out[i] = math.sqrt(-2.0 * math.log(u1)) * math.cos(6.283185307179586 * u2) * std_a
    return out

def sigmoid(v):
    if v >= 0.0:
        return 1.0 / (1.0 + math.exp(-v))
    e = math.exp(v)
    return e / (1.0 + e)

def clip_grad(grads, max_norm):
    nm = math.sqrt(sum(g * g for g in grads))
    if nm > max_norm:
        sc = max_norm / nm
        for i in range(len(grads)):
            grads[i] *= sc

def adamw_step(p, g, m, v, step, lr, wd):
    bc1 = 1.0 - (0.9 ** step)
    bc2 = 1.0 - (0.999 ** step)
    ss = lr / bc1
    inv_bc2 = 1.0 / math.sqrt(bc2)
    decay = 1.0 - lr * wd
    for i in range(len(p)):
        gi = g[i]
        m[i] = 0.9 * m[i] + 0.1 * gi
        v[i] = 0.999 * v[i] + 0.001 * gi * gi
        p[i] = p[i] * decay - ss * (m[i] / (math.sqrt(v[i]) * inv_bc2 + 1e-8))

def main():
    batch, in_d, hid_d, out_d, rank, steps = 32, 32, 64, 16, 8, 25
    scale = 16.0 / rank
    x = [0.0] * (batch * in_d)
    targets = [0] * batch
    for b in range(batch):
        t = (b * 5 + 3) % out_d
        targets[b] = t
        for j in range(in_d):
            fv = (((b * 19 + j * 37 + 11) % 101) - 50) * 0.02
            if j % out_d == t:
                fv += 0.6
            x[b * in_d + j] = fv

    w1 = init_xavier(in_d, hid_d, 101)
    b1 = [0.0] * hid_d
    w2 = init_xavier(hid_d, out_d, 202)
    b2 = [0.0] * out_d
    la = init_lora_a(in_d, rank, 303)
    lb = [0.0] * (rank * hid_d)
    states = [([0.0] * len(p), [0.0] * len(p)) for p in (w1, b1, w2, b2, la, lb)]

    last_ce = 0.0
    last_dpo = 0.0
    for st in range(steps):
        lin1 = [0.0] * (batch * hid_d)
        for n in range(batch):
            o_off = n * hid_d
            x_off = n * in_d
            for o in range(hid_d):
                lin1[o_off + o] = b1[o]
            for k in range(in_d):
                xv = x[x_off + k]
                w_off = k * hid_d
                for o in range(hid_d):
                    lin1[o_off + o] += xv * w1[w_off + o]
        lh = [0.0] * (batch * rank)
        for n in range(batch):
            x_off = n * in_d
            h_off = n * rank
            o_off = n * hid_d
            for i in range(in_d):
                xv = x[x_off + i]
                a_off = i * rank
                for r in range(rank):
                    lh[h_off + r] += xv * la[a_off + r]
            for r in range(rank):
                hv = lh[h_off + r] * scale
                b_off = r * hid_d
                for o in range(hid_d):
                    lin1[o_off + o] += hv * lb[b_off + o]
        sigs = [sigmoid(v) for v in lin1]
        h1 = [v * s for v, s in zip(lin1, sigs)]
        logits = [0.0] * (batch * out_d)
        for n in range(batch):
            o_off = n * out_d
            h_off = n * hid_d
            for o in range(out_d):
                logits[o_off + o] = b2[o]
            for k in range(hid_d):
                hv = h1[h_off + k]
                w_off = k * out_d
                for o in range(out_d):
                    logits[o_off + o] += hv * w2[w_off + o]

        dlogits = [0.0] * (batch * out_d)
        inv_b = 1.0 / batch
        tot_loss = 0.0
        for b in range(batch):
            off = b * out_d
            row = logits[off:off + out_d]
            mx = max(row)
            ex = [math.exp(v - mx) for v in row]
            se = sum(ex)
            t = targets[b]
            tot_loss += (mx + math.log(se)) - logits[off + t]
            inv_s = 1.0 / se
            for v in range(out_d):
                p = ex[v] * inv_s
                if v == t:
                    p -= 1.0
                dlogits[off + v] = p * inv_b
        last_ce = tot_loss * inv_b

        tc = targets[0]
        tr = (tc + 1) % out_d
        mx0 = max(logits[:out_d])
        se0 = sum(math.exp(logits[c] - mx0) for c in range(out_d))
        lse0 = mx0 + math.log(se0)
        z_dpo = 0.1 * ((logits[tc] - lse0 - (-2.75)) - (logits[tr] - lse0 - (-2.80)))
        last_dpo = math.log1p(math.exp(-z_dpo))
        sig_neg = sigmoid(-z_dpo)
        dlogits[tc] += 0.25 * (-0.1 * sig_neg)
        dlogits[tr] += 0.25 * (0.1 * sig_neg)

        dh1 = [0.0] * (batch * hid_d)
        dw2 = [0.0] * (hid_d * out_d)
        db2 = [0.0] * out_d
        for n in range(batch):
            o_off = n * out_d
            h_off = n * hid_d
            for o in range(out_d):
                db2[o] += dlogits[o_off + o]
            for k in range(hid_d):
                hv = h1[h_off + k]
                w_off = k * out_d
                ax = 0.0
                for o in range(out_d):
                    dv = dlogits[o_off + o]
                    ax += dv * w2[w_off + o]
                    dw2[w_off + o] += hv * dv
                dh1[h_off + k] = ax
        dlin1 = [dh1[i] * (sigs[i] * (1.0 + lin1[i] * (1.0 - sigs[i]))) for i in range(len(lin1))]
        dw1 = [0.0] * (in_d * hid_d)
        db1 = [0.0] * hid_d
        for n in range(batch):
            o_off = n * hid_d
            x_off = n * in_d
            for o in range(hid_d):
                db1[o] += dlin1[o_off + o]
            for k in range(in_d):
                xv = x[x_off + k]
                w_off = k * hid_d
                for o in range(hid_d):
                    dw1[w_off + o] += xv * dlin1[o_off + o]
        da = [0.0] * (in_d * rank)
        db_l = [0.0] * (rank * hid_d)
        dlh = [0.0] * (batch * rank)
        for n in range(batch):
            h_off = n * rank
            o_off = n * hid_d
            x_off = n * in_d
            for r in range(rank):
                hv = lh[h_off + r] * scale
                b_off = r * hid_d
                ah = 0.0
                for o in range(hid_d):
                    dv = dlin1[o_off + o]
                    db_l[b_off + o] += hv * dv
                    ah += dv * lb[b_off + o]
                dlh[h_off + r] = ah * scale
            for i in range(in_d):
                xv = x[x_off + i]
                a_off = i * rank
                for r in range(rank):
                    da[a_off + r] += xv * dlh[h_off + r]
        clip_grad(dw1, 2.0)
        clip_grad(dw2, 2.0)
        lr = 0.02 * (st / 4.0) if st < 4 else 0.002 + (0.02 - 0.002) * 0.5 * (1.0 + math.cos(math.pi * (st - 4) / (steps - 4)))
        ep = st + 1
        for (p, g, wd), (m, v) in zip([(w1, dw1, 0.01), (b1, db1, 0.0), (w2, dw2, 0.01), (b2, db2, 0.0), (la, da, 0.0), (lb, db_l, 0.0)], states):
            adamw_step(p, g, m, v, ep, lr, wd)

    merged = list(w1)
    for i in range(in_d):
        for r in range(rank):
            av = la[i * rank + r] * scale
            for o in range(hid_d):
                merged[i * hid_d + o] += av * lb[r * hid_d + o]
    wnorm = math.sqrt(sum(v * v for v in merged))
    print(f"MLPLORA={int(round(last_ce * 10000.0))}|{int(round(last_dpo * 10000.0))}|{int(round(wnorm * 1000.0))}")

if __name__ == "__main__":
    main()
'''


# =============================================================================
# Workload 7: ml_distributed_allreduce (4-Worker Data-Parallel Sync + AdamW)
# 4 workers x 16,384 parameters x 25 steps: AllReduce mean + grad-clip + Cosine LR + AdamW.
# =============================================================================

ALLREDUCE_SPAR = r'''allow stdout
allow alloc

use std/math
use std/ml allow alloc

fn bench_allreduce() str ! str {
    n_workers = 4
    n_params = 16384
    steps = 25

    params: [float] = seq_new(n_params)
    for p in 0..n_params {
        push(params, (((p % 97) - 48) as float) * 0.01)
    }
    wgrads: [float] = seq_new(n_workers * n_params)
    for i in 0..(n_workers * n_params) {
        push(wgrads, 0.0)
    }

    opt0 = try ml_adamw_new(n_params)
    opt = AdamWState(m: opt0.m, v: opt0.v, step: opt0.step)
    gnorm_sum = 0.0

    for st in 0..steps {
        for w in 0..n_workers {
            off = w * n_params
            for p in 0..n_params {
                noise = ((((((p * 7) + (w * 31)) + (st * 13)) % 101) - 50) as float) * 0.004
                wgrads[off + p] = (params[p] * 0.15) + noise
            }
        }
        avg_g = try ml_allreduce_mean(wgrads, n_workers, n_params)
        gn = try ml_clip_grad_norm(avg_g, 1.5)
        gnorm_sum = gnorm_sum + gn
        lr = try ml_cosine_lr(st, 5, steps, 0.01, 0.001)
        opt_n = try ml_adamw_step(opt, params, avg_g, lr, 0.9, 0.999, 0.00000001, 0.01)
        opt = AdamWState(m: opt_n.m, v: opt_n.v, step: opt_n.step)
    }

    psum = 0.0
    for p in 0..n_params {
        psum = psum + (params[p] * (((p % 11) + 1) as float))
    }
    gn_ck = math_round(gnorm_sum * 1000.0) as int
    p_ck = math_round(psum * 1000.0) as int
    return (("ALLREDUCE=" + int_to_str(gn_ck)) + "|") + int_to_str(p_ck)
}

run {
    out = bench_allreduce() or "ALLREDUCE=ERR"
    print(out)
}
'''

ALLREDUCE_RUST = r'''fn main() {
    let (n_workers, n_params, steps) = (4usize, 16384usize, 25usize);
    let mut params: Vec<f64> = (0..n_params).map(|p| (((p % 97) as i64 - 48) as f64) * 0.01).collect();
    let mut wgrads = vec![0.0_f64; n_workers * n_params];
    let mut avg_g = vec![0.0_f64; n_params];
    let mut m = vec![0.0_f64; n_params];
    let mut v = vec![0.0_f64; n_params];
    let mut gnorm_sum = 0.0_f64;

    for st in 0..steps {
        for w in 0..n_workers {
            let off = w * n_params;
            for p in 0..n_params {
                let noise = ((((p * 7 + w * 31 + st * 13) % 101) as i64 - 50) as f64) * 0.004;
                wgrads[off + p] = params[p] * 0.15 + noise;
            }
        }
        avg_g.fill(0.0);
        for w in 0..n_workers {
            let off = w * n_params;
            for p in 0..n_params { avg_g[p] += wgrads[off + p]; }
        }
        let inv_w = 1.0 / (n_workers as f64);
        let mut ss = 0.0_f64;
        for g in avg_g.iter_mut() {
            *g *= inv_w;
            ss += *g * *g;
        }
        let gn = ss.sqrt();
        gnorm_sum += gn;
        if gn > 1.5 {
            let sc = 1.5 / gn;
            for g in avg_g.iter_mut() { *g *= sc; }
        }
        let lr = if st < 5 {
            0.01 * (st as f64) / 5.0
        } else {
            let prog = ((st - 5) as f64) / ((steps - 5) as f64);
            0.001 + (0.01 - 0.001) * 0.5 * (1.0 + (std::f64::consts::PI * prog).cos())
        };
        let ep = (st + 1) as i32;
        let bc1 = 1.0 - 0.9_f64.powi(ep);
        let bc2 = 1.0 - 0.999_f64.powi(ep);
        let ss_lr = lr / bc1;
        let inv_bc2 = 1.0 / bc2.sqrt();
        let decay = 1.0 - lr * 0.01;
        for p in 0..n_params {
            let g = avg_g[p];
            m[p] = 0.9 * m[p] + 0.1 * g;
            v[p] = 0.999 * v[p] + 0.001 * g * g;
            params[p] = params[p] * decay - ss_lr * (m[p] / (v[p].sqrt() * inv_bc2 + 1e-8));
        }
    }
    let psum: f64 = (0..n_params).map(|p| params[p] * (((p % 11) + 1) as f64)).sum();
    println!("ALLREDUCE={}|{}", (gnorm_sum * 1000.0).round() as i64, (psum * 1000.0).round() as i64);
}
'''

ALLREDUCE_GO = r'''package main

import (
	"fmt"
	"math"
)

func main() {
	const nWorkers, nParams, steps = 4, 16384, 25
	params := make([]float64, nParams)
	for p := 0; p < nParams; p++ {
		params[p] = float64((p%97)-48) * 0.01
	}
	wgrads := make([]float64, nWorkers*nParams)
	avgG := make([]float64, nParams)
	m := make([]float64, nParams)
	v := make([]float64, nParams)
	gnormSum := 0.0
	invW := 1.0 / float64(nWorkers)

	for st := 0; st < steps; st++ {
		for w := 0; w < nWorkers; w++ {
			off := w * nParams
			for p := 0; p < nParams; p++ {
				noise := float64(((p*7+w*31+st*13)%101)-50) * 0.004
				wgrads[off+p] = params[p]*0.15 + noise
			}
		}
		for p := 0; p < nParams; p++ {
			avgG[p] = 0.0
		}
		for w := 0; w < nWorkers; w++ {
			off := w * nParams
			for p := 0; p < nParams; p++ {
				avgG[p] += wgrads[off+p]
			}
		}
		ss := 0.0
		for p := 0; p < nParams; p++ {
			avgG[p] *= invW
			ss += avgG[p] * avgG[p]
		}
		gn := math.Sqrt(ss)
		gnormSum += gn
		if gn > 1.5 {
			sc := 1.5 / gn
			for p := 0; p < nParams; p++ {
				avgG[p] *= sc
			}
		}
		var lr float64
		if st < 5 {
			lr = 0.01 * float64(st) / 5.0
		} else {
			prog := float64(st-5) / float64(steps-5)
			lr = 0.001 + (0.01-0.001)*0.5*(1.0+math.Cos(math.Pi*prog))
		}
		ep := float64(st + 1)
		bc1 := 1.0 - math.Pow(0.9, ep)
		bc2 := 1.0 - math.Pow(0.999, ep)
		ssLR := lr / bc1
		invBc2 := 1.0 / math.Sqrt(bc2)
		decay := 1.0 - lr*0.01
		for p := 0; p < nParams; p++ {
			g := avgG[p]
			m[p] = 0.9*m[p] + 0.1*g
			v[p] = 0.999*v[p] + 0.001*g*g
			params[p] = params[p]*decay - ssLR*(m[p]/(math.Sqrt(v[p])*invBc2+1e-8))
		}
	}
	psum := 0.0
	for p := 0; p < nParams; p++ {
		psum += params[p] * float64((p%11)+1)
	}
	fmt.Printf("ALLREDUCE=%d|%d\n", int64(math.Round(gnormSum*1000.0)), int64(math.Round(psum*1000.0)))
}
'''

ALLREDUCE_NUMPY = r'''import math
import numpy as np

def main():
    n_workers, n_params, steps = 4, 16384, 25
    pp = np.arange(n_params, dtype=np.int64)
    ww = np.arange(n_workers, dtype=np.int64)[:, None]
    params = (((pp % 97) - 48).astype(np.float64)) * 0.01
    m = np.zeros(n_params, dtype=np.float64)
    v = np.zeros(n_params, dtype=np.float64)
    base_idx = pp[None, :] * 7 + ww * 31
    gnorm_sum = 0.0

    for st in range(steps):
        noise = ((((base_idx + st * 13) % 101) - 50).astype(np.float64)) * 0.004
        wgrads = params[None, :] * 0.15 + noise
        avg_g = wgrads.mean(axis=0)
        gn = float(np.linalg.norm(avg_g))
        gnorm_sum += gn
        if gn > 1.5:
            avg_g = avg_g * (1.5 / gn)
        if st < 5:
            lr = 0.01 * (st / 5.0)
        else:
            lr = 0.001 + (0.01 - 0.001) * 0.5 * (1.0 + math.cos(math.pi * (st - 5) / (steps - 5)))
        ep = st + 1
        bc1 = 1.0 - (0.9 ** ep)
        bc2 = 1.0 - (0.999 ** ep)
        m[:] = 0.9 * m + 0.1 * avg_g
        v[:] = 0.999 * v + 0.001 * (avg_g * avg_g)
        params[:] = params * (1.0 - lr * 0.01) - (lr / bc1) * (m / (np.sqrt(v) / math.sqrt(bc2) + 1e-8))

    psum = float(np.dot(params, ((pp % 11) + 1).astype(np.float64)))
    print(f"ALLREDUCE={int(round(gnorm_sum * 1000.0))}|{int(round(psum * 1000.0))}")

if __name__ == "__main__":
    main()
'''

ALLREDUCE_PY = r'''import math

def main():
    n_workers, n_params, steps = 4, 16384, 25
    params = [((p % 97) - 48) * 0.01 for p in range(n_params)]
    m = [0.0] * n_params
    v = [0.0] * n_params
    gnorm_sum = 0.0
    inv_w = 1.0 / n_workers

    for st in range(steps):
        avg_g = [0.0] * n_params
        s13 = st * 13
        for w in range(n_workers):
            w31 = w * 31 + s13
            for p in range(n_params):
                noise = (((p * 7 + w31) % 101) - 50) * 0.004
                avg_g[p] += params[p] * 0.15 + noise
        ss = 0.0
        for p in range(n_params):
            g = avg_g[p] * inv_w
            avg_g[p] = g
            ss += g * g
        gn = math.sqrt(ss)
        gnorm_sum += gn
        if gn > 1.5:
            sc = 1.5 / gn
            for p in range(n_params):
                avg_g[p] *= sc
        if st < 5:
            lr = 0.01 * (st / 5.0)
        else:
            lr = 0.001 + (0.01 - 0.001) * 0.5 * (1.0 + math.cos(math.pi * (st - 5) / (steps - 5)))
        ep = st + 1
        bc1 = 1.0 - (0.9 ** ep)
        bc2 = 1.0 - (0.999 ** ep)
        ss_lr = lr / bc1
        inv_bc2 = 1.0 / math.sqrt(bc2)
        decay = 1.0 - lr * 0.01
        sqrt = math.sqrt
        for p in range(n_params):
            g = avg_g[p]
            mp = 0.9 * m[p] + 0.1 * g
            vp = 0.999 * v[p] + 0.001 * g * g
            m[p] = mp
            v[p] = vp
            params[p] = params[p] * decay - ss_lr * (mp / (sqrt(vp) * inv_bc2 + 1e-8))

    psum = sum(params[p] * ((p % 11) + 1) for p in range(n_params))
    print(f"ALLREDUCE={int(round(gnorm_sum * 1000.0))}|{int(round(psum * 1000.0))}")

if __name__ == "__main__":
    main()
'''


# =============================================================================
# Workload Registry
# =============================================================================

WORKLOAD_SPECS = {
    "tensor_matmul": {
        "title": "Dense Tensor Matmul (256x256 f64 x 3)",
        "spar_module": "Tensor @ (NEON/AVX2)",
        "spar_stdlib_purity": "builtin Tensor + std/math",
        "spar_manifest": "allow stdout, alloc",
        "sources": {
            "Spar": ("bench_matmul.spar", MATMUL_SPAR, "#", "Tensor `@` NEON/AVX2 parallel kernel"),
            "Rust": ("bench_matmul.rs", MATMUL_RUST, "//", "idiomatic ikj f64 loop (-C opt-level=3)"),
            "Go": ("bench_matmul.go", MATMUL_GO, "//", "idiomatic ikj f64 loop"),
            "C (gcc -O3)": ("bench_matmul.c", MATMUL_C, "//", "gcc -O3 ikj f64 auto-vectorized"),
            "Python + NumPy": ("bench_matmul_np.py", MATMUL_NUMPY, "#", "NumPy `@` (C/OpenBLAS DGEMM)"),
            "Pure Python": ("bench_matmul_py.py", MATMUL_PY, "#", "pure Python transposed dot loop"),
        },
        "c_extra_flags": ["-lm"],
    },
    "vec_hnsw": {
        "title": "HNSW Vector Search (1K x 32-dim + 200 top-5)",
        "spar_module": "std/vec",
        "spar_stdlib_purity": "allow alloc",
        "spar_manifest": "allow stdout, alloc",
        "sources": {
            "Spar": ("bench_hnsw.spar", HNSW_SPAR, "#", "std/vec HnswIndex (Tensor-backed)"),
            "Rust": ("bench_hnsw.rs", HNSW_RUST, "//", "zero-dep HNSW mirror (-C opt-level=3)"),
            "Go": ("bench_hnsw.go", HNSW_GO, "//", "zero-dep HNSW mirror"),
            "Python + NumPy": ("bench_hnsw_np.py", HNSW_NUMPY, "#", "NumPy vectorized cosine HNSW"),
            "Pure Python": ("bench_hnsw_py.py", HNSW_PY, "#", "pure Python HNSW"),
        },
        "c_extra_flags": [],
    },
    "ml_kmeans": {
        "title": "K-Means++ Clustering (1,500 x 16-dim x 8 clusters x 15)",
        "spar_module": "std/ml",
        "spar_stdlib_purity": "allow alloc",
        "spar_manifest": "allow stdout, alloc",
        "sources": {
            "Spar": ("bench_kmeans.spar", KMEANS_SPAR, "#", "std/ml ml_kmeans_fit + ml_kmeans_predict"),
            "Rust": ("bench_kmeans.rs", KMEANS_RUST, "//", "zero-dep K-Means++ (-C opt-level=3)"),
            "Go": ("bench_kmeans.go", KMEANS_GO, "//", "zero-dep K-Means++"),
            "Python + NumPy": ("bench_kmeans_np.py", KMEANS_NUMPY, "#", "NumPy vectorized K-Means++"),
            "Pure Python": ("bench_kmeans_py.py", KMEANS_PY, "#", "pure Python K-Means++"),
        },
        "c_extra_flags": [],
    },
    "ml_logreg_adamw": {
        "title": "Binary Logistic Regression + AdamW (1K x 24 x 40 epochs)",
        "spar_module": "std/ml",
        "spar_stdlib_purity": "allow alloc",
        "spar_manifest": "allow stdout, alloc",
        "sources": {
            "Spar": ("bench_logreg.spar", LOGREG_SPAR, "#", "std/ml ml_logistic_fit (AdamW)"),
            "Rust": ("bench_logreg.rs", LOGREG_RUST, "//", "zero-dep LogReg+AdamW (-C opt-level=3)"),
            "Go": ("bench_logreg.go", LOGREG_GO, "//", "zero-dep LogReg+AdamW"),
            "Python + NumPy": ("bench_logreg_np.py", LOGREG_NUMPY, "#", "NumPy BLAS LogReg+AdamW"),
            "Pure Python": ("bench_logreg_py.py", LOGREG_PY, "#", "pure Python LogReg+AdamW"),
        },
        "c_extra_flags": [],
    },
    "ml_mlp_lora_dpo": {
        "title": "2-Layer MLP + LoRA (r=8) + Softmax-CE + DPO + AdamW (25 steps)",
        "spar_module": "std/ml",
        "spar_stdlib_purity": "allow alloc",
        "spar_manifest": "allow stdout, alloc",
        "sources": {
            "Spar": ("bench_mlplora.spar", MLPLORA_SPAR, "#", "std/ml MLP + LoRA + DPO + AdamW"),
            "Rust": ("bench_mlplora.rs", MLPLORA_RUST, "//", "zero-dep MLP+LoRA+DPO (-C opt-level=3)"),
            "Go": ("bench_mlplora.go", MLPLORA_GO, "//", "zero-dep MLP+LoRA+DPO"),
            "Python + NumPy": ("bench_mlplora_np.py", MLPLORA_NUMPY, "#", "NumPy BLAS MLP+LoRA+DPO"),
            "Pure Python": ("bench_mlplora_py.py", MLPLORA_PY, "#", "pure Python MLP+LoRA+DPO"),
        },
        "c_extra_flags": [],
    },
    "ml_distributed_allreduce": {
        "title": "4-Worker AllReduce + GradClip + Cosine LR + AdamW (16K x 25)",
        "spar_module": "std/ml",
        "spar_stdlib_purity": "allow alloc",
        "spar_manifest": "allow stdout, alloc",
        "sources": {
            "Spar": ("bench_allreduce.spar", ALLREDUCE_SPAR, "#", "std/ml AllReduce + GradClip + AdamW"),
            "Rust": ("bench_allreduce.rs", ALLREDUCE_RUST, "//", "zero-dep AllReduce+AdamW (-C opt-level=3)"),
            "Go": ("bench_allreduce.go", ALLREDUCE_GO, "//", "zero-dep AllReduce+AdamW"),
            "Python + NumPy": ("bench_allreduce_np.py", ALLREDUCE_NUMPY, "#", "NumPy AllReduce+AdamW"),
            "Pure Python": ("bench_allreduce_py.py", ALLREDUCE_PY, "#", "pure Python AllReduce+AdamW"),
        },
        "c_extra_flags": [],
    },
}


# =============================================================================
# Benchmark Runner
# =============================================================================


def run_workload(name, spec, tc, td, warmup, runs):
    print(f"\n=== Workload: {name} — {spec['title']} ===", flush=True)
    w_dir = os.path.join(td, name)
    os.makedirs(w_dir, exist_ok=True)

    results = {}
    ref_checksum = None

    def verify_checksum(lang, out):
        nonlocal ref_checksum
        if ref_checksum is None:
            ref_checksum = out
        elif out != ref_checksum:
            raise AssertionError(
                f"CHECKSUM MISMATCH on workload '{name}' for {lang}: "
                f"got {out!r}, expected {ref_checksum!r}"
            )

    for lang, (fname, code, cprefix, note) in spec["sources"].items():
        if IS_WINDOWS and lang == "Spar":
            code = code.replace('allow fs.read("/tmp")', 'allow fs.read("C:\\\\Windows\\\\Temp")')
            code = code.replace('allow fs.write("/tmp")', 'allow fs.write("C:\\\\Windows\\\\Temp")')
        src_path = os.path.join(w_dir, fname)
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(code)
        sloc = count_sloc(code, cprefix)

        if lang == "Spar":
            if not tc["spar"]:
                print(f"  [SKIP] {lang}: bin/spar not found", flush=True)
                continue
            spar_bin = tc["spar"]

            # 1. Strict check (0 warnings)
            if spec.get("allow_transitive_w1004"):
                _, chk_out = run_capture([spar_bin, "check", src_path])
                for ln in chk_out.splitlines():
                    if ("warning[" in ln.lower() or "warn" in ln.lower()) and "W1004" not in ln:
                        raise RuntimeError(f"spar check emitted unexpected warning on {name}:\n{chk_out}")
            else:
                _, chk_out = run_capture([spar_bin, "check", "--strict", src_path])
                if "WARN" in chk_out or "warning" in chk_out.lower():
                    raise RuntimeError(f"spar check --strict emitted warnings on {name}:\n{chk_out}")

            # 2. Build default + measure compile time
            target_flags = ["--target=windows-x86_64"] if IS_WINDOWS else []
            cmp_ms, bin_sz, bin_path = bench_compile(
                src_path, code, "#",
                lambda s, o: [spar_bin, "build", *target_flags, s, "-o", o],
                w_dir, "spar_def", compile_runs=min(runs, 3),
            )
            med_ms, samples, out = bench_runs([bin_path], warmup, runs)
            verify_checksum("Spar", out)
            rss_kb = measure_rss_kb([bin_path])
            results["Spar"] = {
                "median_ms": round(med_ms, 2),
                "samples_ms": [round(x, 2) for x in samples],
                "peak_rss_kb": rss_kb,
                "binary_bytes": bin_sz,
                "compile_ms": round(cmp_ms, 2),
                "sloc": sloc,
                "checksum": out,
                "note": note,
            }
            print(
                f"  {'Spar':18s}: {med_ms:8.2f} ms  RSS={str(rss_kb):>7s} KB  "
                f"bin={bin_sz:9,d} B  cmp={cmp_ms:6.2f} ms  sloc={sloc:3d}  [{out}]",
                flush=True,
            )

            # 3. Build --sandbox + verify identical checksum & overhead
            sb_cmp_ms, sb_sz, sb_path = bench_compile(
                src_path, code, "#",
                lambda s, o: [spar_bin, "build", *target_flags, "--sandbox", s, "-o", o],
                w_dir, "spar_sb", compile_runs=min(runs, 3),
            )
            sb_ms, sb_samples, sb_out = bench_runs([sb_path], warmup, runs)
            verify_checksum("Spar (--sandbox)", sb_out)
            sb_rss_kb = measure_rss_kb([sb_path])
            results["Spar (--sandbox)"] = {
                "median_ms": round(sb_ms, 2),
                "samples_ms": [round(x, 2) for x in sb_samples],
                "peak_rss_kb": sb_rss_kb,
                "binary_bytes": sb_sz,
                "compile_ms": round(sb_cmp_ms, 2),
                "sloc": sloc,
                "checksum": sb_out,
                "note": note + " [--sandbox]",
            }
            print(
                f"  {'Spar (--sandbox)':18s}: {sb_ms:8.2f} ms  RSS={str(sb_rss_kb):>7s} KB  "
                f"bin={sb_sz:9,d} B  cmp={sb_cmp_ms:6.2f} ms  sloc={sloc:3d}  [{sb_out}]",
                flush=True,
            )

        elif lang == "Rust":
            if not tc["rustc"]:
                print(f"  [SKIP] {lang}: rustc not found", flush=True)
                continue
            rustc_bin = tc["rustc"]
            cmp_ms, bin_sz, bin_path = bench_compile(
                src_path, code, "//",
                lambda s, o: [rustc_bin, "--edition=2021", "-C", "opt-level=3", s, "-o", o],
                w_dir, "rust", compile_runs=min(runs, 3),
            )
            med_ms, samples, out = bench_runs([bin_path], warmup, runs)
            verify_checksum("Rust", out)
            rss_kb = measure_rss_kb([bin_path])
            results["Rust"] = {
                "median_ms": round(med_ms, 2),
                "samples_ms": [round(x, 2) for x in samples],
                "peak_rss_kb": rss_kb,
                "binary_bytes": bin_sz,
                "compile_ms": round(cmp_ms, 2),
                "sloc": sloc,
                "checksum": out,
                "note": note,
            }
            print(
                f"  {'Rust':18s}: {med_ms:8.2f} ms  RSS={str(rss_kb):>7s} KB  "
                f"bin={bin_sz:9,d} B  cmp={cmp_ms:6.2f} ms  sloc={sloc:3d}  [{out}]",
                flush=True,
            )

        elif lang == "Go":
            if not tc["go"]:
                print(f"  [SKIP] {lang}: go not found", flush=True)
                continue
            go_bin = tc["go"]
            cmp_ms, bin_sz, bin_path = bench_compile(
                src_path, code, "//",
                lambda s, o: [go_bin, "build", "-o", o, s],
                w_dir, "go", compile_runs=min(runs, 3),
            )
            med_ms, samples, out = bench_runs([bin_path], warmup, runs)
            verify_checksum("Go", out)
            rss_kb = measure_rss_kb([bin_path])
            results["Go"] = {
                "median_ms": round(med_ms, 2),
                "samples_ms": [round(x, 2) for x in samples],
                "peak_rss_kb": rss_kb,
                "binary_bytes": bin_sz,
                "compile_ms": round(cmp_ms, 2),
                "sloc": sloc,
                "checksum": out,
                "note": note,
            }
            print(
                f"  {'Go':18s}: {med_ms:8.2f} ms  RSS={str(rss_kb):>7s} KB  "
                f"bin={bin_sz:9,d} B  cmp={cmp_ms:6.2f} ms  sloc={sloc:3d}  [{out}]",
                flush=True,
            )

        elif lang == "C (gcc -O3)":
            if not tc["gcc"]:
                print(f"  [SKIP] {lang}: gcc not found", flush=True)
                continue
            gcc_bin = tc["gcc"]
            extra = spec.get("c_extra_flags", [])
            cmp_ms, bin_sz, bin_path = bench_compile(
                src_path, code, "//",
                lambda s, o: [gcc_bin, "-O3", s, "-o", o, *extra],
                w_dir, "c", compile_runs=min(runs, 3),
            )
            med_ms, samples, out = bench_runs([bin_path], warmup, runs)
            verify_checksum("C (gcc -O3)", out)
            rss_kb = measure_rss_kb([bin_path])
            results["C (gcc -O3)"] = {
                "median_ms": round(med_ms, 2),
                "samples_ms": [round(x, 2) for x in samples],
                "peak_rss_kb": rss_kb,
                "binary_bytes": bin_sz,
                "compile_ms": round(cmp_ms, 2),
                "sloc": sloc,
                "checksum": out,
                "note": note,
            }
            print(
                f"  {'C (gcc -O3)':18s}: {med_ms:8.2f} ms  RSS={str(rss_kb):>7s} KB  "
                f"bin={bin_sz:9,d} B  cmp={cmp_ms:6.2f} ms  sloc={sloc:3d}  [{out}]",
                flush=True,
            )

        elif lang == "Python + NumPy":
            if not tc["numpy"]:
                print(f"  [SKIP] {lang}: numpy not installed", flush=True)
                continue
            py_bin = tc["numpy"]
            med_ms, samples, out = bench_runs([py_bin, src_path], warmup, runs)
            verify_checksum("Python + NumPy", out)
            rss_kb = measure_rss_kb([py_bin, src_path])
            results["Python + NumPy"] = {
                "median_ms": round(med_ms, 2),
                "samples_ms": [round(x, 2) for x in samples],
                "peak_rss_kb": rss_kb,
                "binary_bytes": None,
                "compile_ms": None,
                "sloc": sloc,
                "checksum": out,
                "note": note,
            }
            print(
                f"  {'Python + NumPy':18s}: {med_ms:8.2f} ms  RSS={str(rss_kb):>7s} KB  "
                f"bin={'N/A':>11s}  cmp={'N/A':>9s}  sloc={sloc:3d}  [{out}]",
                flush=True,
            )

        elif lang == "Pure Python":
            py_bin = tc["python3"]
            med_ms, samples, out = bench_runs([py_bin, src_path], warmup, runs)
            verify_checksum("Pure Python", out)
            rss_kb = measure_rss_kb([py_bin, src_path])
            results["Pure Python"] = {
                "median_ms": round(med_ms, 2),
                "samples_ms": [round(x, 2) for x in samples],
                "peak_rss_kb": rss_kb,
                "binary_bytes": None,
                "compile_ms": None,
                "sloc": sloc,
                "checksum": out,
                "note": note,
            }
            print(
                f"  {'Pure Python':18s}: {med_ms:8.2f} ms  RSS={str(rss_kb):>7s} KB  "
                f"bin={'N/A':>11s}  cmp={'N/A':>9s}  sloc={sloc:3d}  [{out}]",
                flush=True,
            )

    spar_manifest = spec["spar_manifest"]
    if IS_WINDOWS and '"/tmp"' in spar_manifest:
        spar_manifest = spar_manifest.replace('"/tmp"', '"C:\\\\Windows\\\\Temp"')

    return {
        "title": spec["title"],
        "spar_module": spec["spar_module"],
        "spar_stdlib_purity": spec["spar_stdlib_purity"],
        "spar_manifest": spar_manifest,
        "verified_checksum": ref_checksum,
        "results": results,
    }


# =============================================================================
# Markdown Summary Tables
# =============================================================================


def fmt_ms(v):
    return f"{v:.2f} ms" if v is not None else "—"


def fmt_kb(v):
    return f"{v:,d} KB" if v is not None else "—"


def fmt_bytes(v):
    if v is None:
        return "—"
    if v >= 1024 * 1024:
        return f"{v / (1024.0 * 1024.0):.2f} MB ({v:,d} B)"
    if v >= 1024:
        return f"{v / 1024.0:.1f} KB ({v:,d} B)"
    return f"{v:,d} B"


def print_markdown_tables(all_results, selected):
    print("\n\n## Table 1: AI/ML Wall-Clock Latency (Median ms) & Speedups\n")
    print(
        "| Workload | Spar | Spar (`--sandbox`) | Rust (`-O3`) | Go | C (`gcc -O3`) | "
        "Python + NumPy | Pure Python | Spar vs Pure Py | Spar vs NumPy |"
    )
    print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for w in selected:
        if w not in all_results:
            continue
        r = all_results[w]["results"]
        sp = r.get("Spar", {}).get("median_ms")
        sb = r.get("Spar (--sandbox)", {}).get("median_ms")
        rs = r.get("Rust", {}).get("median_ms")
        go = r.get("Go", {}).get("median_ms")
        cc = r.get("C (gcc -O3)", {}).get("median_ms")
        np_ms = r.get("Python + NumPy", {}).get("median_ms")
        py = r.get("Pure Python", {}).get("median_ms")
        vs_py = f"**{py / sp:.1f}x**" if (sp and py and sp > 0) else "—"
        vs_np = f"{np_ms / sp:.2f}x" if (sp and np_ms and sp > 0) else "—"
        print(
            f"| `{w}` ({all_results[w]['spar_module']}) | **{fmt_ms(sp)}** | {fmt_ms(sb)} | "
            f"{fmt_ms(rs)} | {fmt_ms(go)} | {fmt_ms(cc)} | {fmt_ms(np_ms)} | {fmt_ms(py)} | "
            f"{vs_py} | {vs_np} |"
        )

    print("\n## Table 2: Peak RSS, Binary Size, Cold Compile Time & SLOC\n")
    print("| Workload | Language | Implementation | Peak RSS | Binary Size | Compile Time | SLOC |")
    print("| :--- | :--- | :--- | ---: | ---: | ---: | ---: |")
    for w in selected:
        if w not in all_results:
            continue
        r = all_results[w]["results"]
        for lang in ["Spar", "Rust", "Go", "C (gcc -O3)", "Python + NumPy", "Pure Python"]:
            if lang not in r:
                continue
            d = r[lang]
            print(
                f"| `{w}` | {lang} | {d['note']} | {fmt_kb(d['peak_rss_kb'])} | "
                f"{fmt_bytes(d['binary_bytes'])} | {fmt_ms(d['compile_ms'])} | {d['sloc']} |"
            )

    print("\n## Table 3: SparLang `--sandbox` Overhead & Capability Footprint\n")
    print(
        "| Workload | Module | Purity / Deps | Binary Manifest | Default | `--sandbox` | "
        "Time Delta | Default Size | `--sandbox` Size | Size Delta | Peak RSS |"
    )
    print("| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for w in selected:
        if w not in all_results:
            continue
        r = all_results[w]["results"]
        if "Spar" not in r or "Spar (--sandbox)" not in r:
            continue
        d0 = r["Spar"]
        d1 = r["Spar (--sandbox)"]
        t_delta = d1["median_ms"] - d0["median_ms"]
        t_pct = (t_delta / d0["median_ms"] * 100.0) if d0["median_ms"] > 0 else 0.0
        b_delta = d1["binary_bytes"] - d0["binary_bytes"]
        print(
            f"| `{w}` | `{all_results[w]['spar_module']}` | `{all_results[w]['spar_stdlib_purity']}` | "
            f"`{all_results[w]['spar_manifest']}` | {d0['median_ms']:.2f} ms | {d1['median_ms']:.2f} ms | "
            f"{t_delta:+.2f} ms ({t_pct:+.1f}%) | {d0['binary_bytes']:,d} B | {d1['binary_bytes']:,d} B | "
            f"{b_delta:+,d} B | {fmt_kb(d1['peak_rss_kb'])} |"
        )

    print("\n**Notes:**")
    print(
        "- `vec_hnsw`: SparLang's `std/vec` uses a 2-pass NaN-checked, scale-normalized "
        "cosine distance to guard against extreme-magnitude overflow, while reference mirrors "
        "use a single-pass unscaled dot product."
    )
    print(
        "- `ml_mlp_lora_dpo`: All languages run the identical full-backward parity workload "
        "(including `dx` propagation through Layer 1 and LoRA) for an apples-to-apples comparison."
    )


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="SparLang AI/ML Multi-Language Benchmark Suite")
    parser.add_argument("--runs", type=int, default=5, help="Measured runs per target (default: 5)")
    parser.add_argument("--warmup", type=int, default=1, help="Warmup runs per target (default: 1)")
    parser.add_argument("--json-out", help="Write full benchmark JSON results to path")
    parser.add_argument(
        "--only",
        help=f"Comma-separated workload subset ({','.join(ALL_WORKLOADS)})",
    )
    parser.add_argument("--spar", help="Path to spar compiler binary (default: ./bin/spar)")
    args = parser.parse_args()

    if args.only:
        selected = [x.strip() for x in args.only.split(",") if x.strip()]
        unknown = [x for x in selected if x not in WORKLOAD_SPECS]
        if unknown:
            parser.error(f"Unknown workload(s): {unknown}. Valid: {ALL_WORKLOADS}")
    else:
        selected = list(ALL_WORKLOADS)

    tc, versions = discover_toolchains(args.spar)
    meta = collect_metadata(versions, args.warmup, args.runs)

    print("SparLang AI/ML Multi-Language Benchmark Suite")
    print(f"Host: {meta['os']} ({meta['arch']}, {meta['cpu_cores']} cores, {meta['ram_gb']} GB RAM)")
    print("Discovered toolchains:")
    for k, v in versions.items():
        print(f"  - {k:15s}: {v}")

    all_results = {}
    with tempfile.TemporaryDirectory(prefix="spar_ai_ml_bench_") as td:
        for w in selected:
            all_results[w] = run_workload(w, WORKLOAD_SPECS[w], tc, td, args.warmup, args.runs)

    print_markdown_tables(all_results, selected)

    if args.json_out:
        payload = {
            "metadata": meta,
            "workloads": all_results,
        }
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        print(f"\nWrote JSON results to {args.json_out}", flush=True)


if __name__ == "__main__":
    main()
