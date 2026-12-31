#!/usr/bin/env python3
"""
Honest, Reproducible, Checksum-Verified Stdlib Benchmark Suite for SparLang.

Compares SparLang's zero-C stdlib (default + `--sandbox` with full safety traps & W^X)
against Rust (`rustc -C opt-level=3`), Go (`go build`), C (`gcc -O3`, where stdlib exists),
and Python 3 (`python3`) across 6 everyday stdlib workloads + a linear-time ReDoS probe:

  1. math        — Transcendentals (std/math [0 allow] vs libm / Rust / Go / Python)
  2. stats       — Descriptive & OLS stats + Softmax (std/stats vs Rust / Go / Python statistics)
  3. time        — RFC 3339 parse, calendar math & format (std/time [0 allow] vs Go / Python / Rust)
  4. regex       — Log extraction NFA (std/regex vs Go regexp / Python re / C POSIX regex.h)
  4b. regex_redos — Adversarial `(a+)+b` ReDoS probe (Thompson NFA vs backtracking)
  5. csv         — RFC 4180 parse, filter, group-sum & sort (std/csv vs Go / Python / Rust)
  6. router      — HTTP/1.1 parse, :param/*wild route match, query decode & response build
                   (std/router + arena vs Go net/http / Python urllib.parse / Rust)

Methodology:
  - 1 warmup run + N measured runs (default N=5), reporting median wall-clock ms.
  - Every SparLang benchmark passes `./bin/spar check --strict` (0 warnings) and runs
    both default and `--sandbox` (Landlock + Seccomp-BPF on Linux, Seatbelt on macOS,
    3-layer kernel Job/Mitigations/Low-IL sandbox on Windows).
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

ALL_WORKLOADS = ["math", "stats", "time", "regex", "regex_redos", "csv", "router"]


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
    spar_override = spar_override or os.environ.get("SPAR_BIN")
    if spar_override:
        cand = os.path.abspath(spar_override)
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

    tc = {
        "spar": spar_bin,
        "rustc": rustc_bin,
        "go": go_bin,
        "gcc": gcc_bin,
        "python3": py_bin,
    }

    versions = {}

    def first_line(cmd):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, check=True)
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
    if py_bin:
        versions["Python 3"] = first_line([py_bin, "--version"])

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
            out = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, check=True).stdout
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
            "verification across every language; SparLang checked with `spar check --strict` "
            "and verified both default and `--sandbox`."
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
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, env=env)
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
                cwd=cwd,
            )
            proc.communicate()
            if proc.returncode == 0:
                k32 = ctypes.windll.kernel32
                pmc = PROCESS_MEMORY_COUNTERS()
                pmc.cb = ctypes.sizeof(pmc)
                # proc._handle remains valid until Popen.__del__ closes it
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
    """Measure clean compile time (1 warmup + compile_runs with unique comment tags so caches don't skew Go)."""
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
# Workload 1: math (Transcendentals — 200,000 iterations)
# =============================================================================

MATH_SPAR = r'''allow stdout

use std/math

run {
    acc = 0.0
    for i in 0..200000 {
        x = ((i as float) * 0.01) + 0.1
        t1 = math_sin(x) * math_cos(x)
        t2 = math_exp(0.0 - (x * 0.001))
        t3 = math_ln(x + 1.0)
        t4 = math_sqrt(x + 1.0)
        t5 = math_atan2(x, 1.5)
        t6 = math_tanh(x * 0.002)
        acc = acc + (((t1 + t2) + (t3 + t4)) + (t5 + t6))
    }
    ck = math_round(acc * 1000.0) as int
    print("MATH=" + int_to_str(ck))
}
'''

MATH_C = r'''#include <math.h>
#include <stdio.h>

int main(void) {
    double acc = 0.0;
    for (int i = 0; i < 200000; i++) {
        double x = ((double)i * 0.01) + 0.1;
        double t1 = sin(x) * cos(x);
        double t2 = exp(-(x * 0.001));
        double t3 = log(x + 1.0);
        double t4 = sqrt(x + 1.0);
        double t5 = atan2(x, 1.5);
        double t6 = tanh(x * 0.002);
        acc += ((t1 + t2) + (t3 + t4)) + (t5 + t6);
    }
    long long ck = llround(acc * 1000.0);
    printf("MATH=%lld\n", ck);
    return 0;
}
'''

MATH_RUST = r'''fn main() {
    let mut acc: f64 = 0.0;
    for i in 0..200_000 {
        let x = (i as f64) * 0.01 + 0.1;
        let t1 = x.sin() * x.cos();
        let t2 = (-(x * 0.001)).exp();
        let t3 = (x + 1.0).ln();
        let t4 = (x + 1.0).sqrt();
        let t5 = x.atan2(1.5);
        let t6 = (x * 0.002).tanh();
        acc += ((t1 + t2) + (t3 + t4)) + (t5 + t6);
    }
    let ck = (acc * 1000.0).round() as i64;
    println!("MATH={}", ck);
}
'''

MATH_GO = r'''package main

import (
	"fmt"
	"math"
)

func main() {
	acc := 0.0
	for i := 0; i < 200000; i++ {
		x := float64(i)*0.01 + 0.1
		t1 := math.Sin(x) * math.Cos(x)
		t2 := math.Exp(-(x * 0.001))
		t3 := math.Log(x + 1.0)
		t4 := math.Sqrt(x + 1.0)
		t5 := math.Atan2(x, 1.5)
		t6 := math.Tanh(x * 0.002)
		acc += ((t1 + t2) + (t3 + t4)) + (t5 + t6)
	}
	ck := int64(math.Round(acc * 1000.0))
	fmt.Printf("MATH=%d\n", ck)
}
'''

MATH_PY = r'''import math

def main():
    acc = 0.0
    sin = math.sin
    cos = math.cos
    exp = math.exp
    log = math.log
    sqrt = math.sqrt
    atan2 = math.atan2
    tanh = math.tanh
    for i in range(200000):
        x = (i * 0.01) + 0.1
        t1 = sin(x) * cos(x)
        t2 = exp(-(x * 0.001))
        t3 = log(x + 1.0)
        t4 = sqrt(x + 1.0)
        t5 = atan2(x, 1.5)
        t6 = tanh(x * 0.002)
        acc += ((t1 + t2) + (t3 + t4)) + (t5 + t6)
    ck = int(round(acc * 1000.0))
    print(f"MATH={ck}")

if __name__ == "__main__":
    main()
'''


# =============================================================================
# Workload 2: stats (Descriptive & OLS Stats + Softmax — 25,000 elements x 5)
# =============================================================================

STATS_SPAR = r'''allow stdout
allow alloc

use std/math
use std/stats allow alloc

fn bench_stats() int ! str {
    n = 25000
    xs: [float] = seq_new(n)
    ys: [float] = seq_new(n)
    for i in 0..n {
        a = ((i * 37) + 17) % 997
        b = ((i * 53) + 29) % 991
        x = (((a as float) * 0.13) + (((i % 23) as float) * 0.07)) - 50.0
        y = ((x * 1.75) - 12.5) + (((b - 495) as float) * 0.04)
        push(xs, x)
        push(ys, y)
    }
    zs: [float] = seq_new(500)
    for j in 0..500 {
        z = (((((j * 19) + 7) % 101) as float) * 0.05) - 2.5
        push(zs, z)
    }

    total = 0.0
    arena 1048576 {
        for _rep in 0..5 {
            m = try stats_mean(xs)
            v = try stats_variance(xs)
            sd = try stats_stddev(xs)
            med = try stats_median(xs)
            q95 = try stats_quantile(xs, 0.95)
            r = try stats_pearson(xs, ys)
            sl = try stats_ols_slope(xs, ys)
            ic = try stats_ols_intercept(xs, ys)
            sm = try stats_softmax(zs)
            sm_s = (sm[0] + sm[250]) + sm[499]
            total = total + (((m + (v * 0.01)) + (sd + med)) + ((q95 + (r * 100.0)) + ((sl * 10.0) + (ic + (sm_s * 1000.0)))))
            arena_reset()
        }
    }
    return math_round(total * 100.0) as int
}

run {
    ck = bench_stats() or -999999999
    print("STATS=" + int_to_str(ck))
}
'''

STATS_RUST = r'''fn mean(xs: &[f64]) -> f64 {
    let mut s = 0.0;
    let mut c = 0.0;
    for &v in xs {
        let t = s + v;
        if s.abs() >= v.abs() {
            c += (s - t) + v;
        } else {
            c += (v - t) + s;
        }
        s = t;
    }
    (s + c) / (xs.len() as f64)
}

fn pvariance(xs: &[f64]) -> f64 {
    let mut m = 0.0;
    let mut m2 = 0.0;
    for (i, &v) in xs.iter().enumerate() {
        let k = (i + 1) as f64;
        let d = v - m;
        m += d / k;
        let d2 = v - m;
        m2 += d * d2;
    }
    m2 / (xs.len() as f64)
}

fn median(xs: &[f64]) -> f64 {
    let mut s = xs.to_vec();
    s.sort_by(f64::total_cmp);
    let n = s.len();
    if n % 2 == 1 {
        s[n / 2]
    } else {
        0.5 * s[n / 2 - 1] + 0.5 * s[n / 2]
    }
}

fn quantile(xs: &[f64], q: f64) -> f64 {
    let mut s = xs.to_vec();
    s.sort_by(f64::total_cmp);
    let n = s.len();
    let pos = q * ((n - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = lo + 1;
    if hi >= n {
        return s[n - 1];
    }
    let frac = pos - (lo as f64);
    (1.0 - frac) * s[lo] + frac * s[hi]
}

fn pearson_and_ols(xs: &[f64], ys: &[f64]) -> (f64, f64, f64) {
    let mx = mean(xs);
    let my = mean(ys);
    let mut sxy = 0.0;
    let mut sxx = 0.0;
    let mut syy = 0.0;
    for i in 0..xs.len() {
        let dx = xs[i] - mx;
        let dy = ys[i] - my;
        sxy += dx * dy;
        sxx += dx * dx;
        syy += dy * dy;
    }
    let r = (sxy / (sxx.sqrt() * syy.sqrt())).clamp(-1.0, 1.0);
    let slope = sxy / sxx;
    let intercept = my - slope * mx;
    (r, slope, intercept)
}

fn softmax(zs: &[f64]) -> Vec<f64> {
    let mut mx = f64::NEG_INFINITY;
    for &z in zs {
        if z > mx {
            mx = z;
        }
    }
    let mut out = Vec::with_capacity(zs.len());
    let mut sum_e = 0.0;
    for &z in zs {
        let e = (z - mx).exp();
        out.push(e);
        sum_e += e;
    }
    for v in &mut out {
        *v /= sum_e;
    }
    out
}

fn main() {
    let n = 25_000usize;
    let mut xs = Vec::with_capacity(n);
    let mut ys = Vec::with_capacity(n);
    for i in 0..n {
        let a = ((i * 37) + 17) % 997;
        let b = ((i * 53) + 29) % 991;
        let x = ((a as f64) * 0.13) + (((i % 23) as f64) * 0.07) - 50.0;
        let y = (x * 1.75) - 12.5 + (((b as isize - 495) as f64) * 0.04);
        xs.push(x);
        ys.push(y);
    }
    let mut zs = Vec::with_capacity(500);
    for j in 0..500usize {
        let z = ((((j * 19) + 7) % 101) as f64) * 0.05 - 2.5;
        zs.push(z);
    }

    let mut total = 0.0;
    for _ in 0..5 {
        let m = mean(&xs);
        let v = pvariance(&xs);
        let sd = pvariance(&xs).sqrt();
        let med = median(&xs);
        let q95 = quantile(&xs, 0.95);
        let (r, sl, ic) = pearson_and_ols(&xs, &ys);
        let sm = softmax(&zs);
        let sm_s = sm[0] + sm[250] + sm[499];
        total += ((m + (v * 0.01)) + (sd + med)) + ((q95 + (r * 100.0)) + ((sl * 10.0) + (ic + (sm_s * 1000.0))));
    }
    let ck = (total * 100.0).round() as i64;
    println!("STATS={}", ck);
}
'''

STATS_GO = r'''package main

import (
	"fmt"
	"math"
	"slices"
)

func mean(xs []float64) float64 {
	s, c := 0.0, 0.0
	for _, v := range xs {
		t := s + v
		if math.Abs(s) >= math.Abs(v) {
			c += (s - t) + v
		} else {
			c += (v - t) + s
		}
		s = t
	}
	return (s + c) / float64(len(xs))
}

func pvariance(xs []float64) float64 {
	m, m2 := 0.0, 0.0
	for i, v := range xs {
		k := float64(i + 1)
		d := v - m
		m += d / k
		d2 := v - m
		m2 += d * d2
	}
	return m2 / float64(len(xs))
}

func median(xs []float64) float64 {
	s := make([]float64, len(xs))
	copy(s, xs)
	slices.Sort(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return 0.5*s[n/2-1] + 0.5*s[n/2]
}

func quantile(xs []float64, q float64) float64 {
	s := make([]float64, len(xs))
	copy(s, xs)
	slices.Sort(s)
	n := len(s)
	pos := q * float64(n-1)
	lo := int(math.Floor(pos))
	hi := lo + 1
	if hi >= n {
		return s[n-1]
	}
	frac := pos - float64(lo)
	return (1.0-frac)*s[lo] + frac*s[hi]
}

func pearsonAndOLS(xs, ys []float64) (float64, float64, float64) {
	mx := mean(xs)
	my := mean(ys)
	sxy, sxx, syy := 0.0, 0.0, 0.0
	for i := range xs {
		dx := xs[i] - mx
		dy := ys[i] - my
		sxy += dx * dy
		sxx += dx * dx
		syy += dy * dy
	}
	r := sxy / (math.Sqrt(sxx) * math.Sqrt(syy))
	if r < -1.0 {
		r = -1.0
	} else if r > 1.0 {
		r = 1.0
	}
	slope := sxy / sxx
	intercept := my - slope*mx
	return r, slope, intercept
}

func softmax(zs []float64) []float64 {
	mx := math.Inf(-1)
	for _, z := range zs {
		if z > mx {
			mx = z
		}
	}
	out := make([]float64, len(zs))
	sumE := 0.0
	for i, z := range zs {
		e := math.Exp(z - mx)
		out[i] = e
		sumE += e
	}
	for i := range out {
		out[i] /= sumE
	}
	return out
}

func main() {
	const n = 25000
	xs := make([]float64, n)
	ys := make([]float64, n)
	for i := 0; i < n; i++ {
		a := ((i * 37) + 17) % 997
		b := ((i * 53) + 29) % 991
		x := float64(a)*0.13 + float64(i%23)*0.07 - 50.0
		y := x*1.75 - 12.5 + float64(b-495)*0.04
		xs[i] = x
		ys[i] = y
	}
	zs := make([]float64, 500)
	for j := 0; j < 500; j++ {
		zs[j] = float64(((j*19)+7)%101)*0.05 - 2.5
	}

	total := 0.0
	for rep := 0; rep < 5; rep++ {
		m := mean(xs)
		v := pvariance(xs)
		sd := math.Sqrt(pvariance(xs))
		med := median(xs)
		q95 := quantile(xs, 0.95)
		r, sl, ic := pearsonAndOLS(xs, ys)
		sm := softmax(zs)
		smS := sm[0] + sm[250] + sm[499]
		total += ((m + (v * 0.01)) + (sd + med)) + ((q95 + (r * 100.0)) + ((sl * 10.0) + (ic + (smS * 1000.0))))
	}
	ck := int64(math.Round(total * 100.0))
	fmt.Printf("STATS=%d\n", ck)
}
'''

STATS_PY = r'''import math
import statistics

def softmax(zs):
    mx = max(zs)
    exps = [math.exp(z - mx) for z in zs]
    s = sum(exps)
    return [e / s for e in exps]

def main():
    n = 25000
    xs = [0.0] * n
    ys = [0.0] * n
    for i in range(n):
        a = ((i * 37) + 17) % 997
        b = ((i * 53) + 29) % 991
        x = (a * 0.13) + ((i % 23) * 0.07) - 50.0
        y = (x * 1.75) - 12.5 + ((b - 495) * 0.04)
        xs[i] = x
        ys[i] = y
    zs = [((((j * 19) + 7) % 101) * 0.05) - 2.5 for j in range(500)]

    total = 0.0
    for _ in range(5):
        m = statistics.mean(xs)
        v = statistics.pvariance(xs)
        sd = statistics.pstdev(xs)
        med = statistics.median(xs)
        q95 = statistics.quantiles(xs, n=20, method="inclusive")[18]
        r = statistics.correlation(xs, ys)
        lr = statistics.linear_regression(xs, ys)
        sm = softmax(zs)
        sm_s = sm[0] + sm[250] + sm[499]
        total += ((m + (v * 0.01)) + (sd + med)) + ((q95 + (r * 100.0)) + ((lr.slope * 10.0) + (lr.intercept + (sm_s * 1000.0))))
    ck = int(round(total * 100.0))
    print(f"STATS={ck}")

if __name__ == "__main__":
    main()
'''


# =============================================================================
# Workload 3: time (RFC 3339 Parse, Calendar Math & Format — 50,000 iterations)
# =============================================================================

TIME_SPAR = r'''allow stdout

use std/time

pure fn sample_ts(idx: int) str {
    if idx == 0 { return "2024-02-29T23:59:58+05:30" }
    if idx == 1 { return "1969-07-20T20:17:40Z" }
    if idx == 2 { return "2038-01-19T03:14:07-08:00" }
    if idx == 3 { return "2000-02-29T12:00:00Z" }
    if idx == 4 { return "1999-12-31T23:59:59+00:00" }
    if idx == 5 { return "2026-12-11T08:45:12-05:00" }
    if idx == 6 { return "1970-01-01T00:00:00Z" }
    return "2100-02-28T23:00:00+02:00"
}

pure fn bench_time() str ! str {
    epoch_sum = 0
    byte_sum = 0
    for i in 0..50000 {
        dt = try time_parse_rfc3339(sample_ts(i % 8))
        u = (try time_to_unix(dt)) + 86461
        dt2 = time_from_unix(u)
        s = try time_format_rfc3339(dt2)
        epoch_sum += u
        slen = len(s)
        for j in 0..slen {
            byte_sum += str_byte(s, j)
        }
    }
    return ("TIME=" + int_to_str(epoch_sum)) + ("|" + int_to_str(byte_sum))
}

run {
    out = bench_time() or "TIME=ERR"
    print(out)
}
'''

TIME_GO = r'''package main

import (
	"fmt"
	"time"
)

func main() {
	samples := [8]string{
		"2024-02-29T23:59:58+05:30",
		"1969-07-20T20:17:40Z",
		"2038-01-19T03:14:07-08:00",
		"2000-02-29T12:00:00Z",
		"1999-12-31T23:59:59+00:00",
		"2026-12-11T08:45:12-05:00",
		"1970-01-01T00:00:00Z",
		"2100-02-28T23:00:00+02:00",
	}
	var epochSum int64
	var byteSum int64
	for i := 0; i < 50000; i++ {
		t, err := time.Parse(time.RFC3339, samples[i%8])
		if err != nil {
			panic(err)
		}
		u := t.Unix() + 86461
		s := time.Unix(u, 0).UTC().Format(time.RFC3339)
		epochSum += u
		for j := 0; j < len(s); j++ {
			byteSum += int64(s[j])
		}
	}
	fmt.Printf("TIME=%d|%d\n", epochSum, byteSum)
}
'''

TIME_PY = r'''import sys
from datetime import datetime, timedelta, timezone

SAMPLES = (
    "2024-02-29T23:59:58+05:30",
    "1969-07-20T20:17:40Z",
    "2038-01-19T03:14:07-08:00",
    "2000-02-29T12:00:00Z",
    "1999-12-31T23:59:59+00:00",
    "2026-12-11T08:45:12-05:00",
    "1970-01-01T00:00:00Z",
    "2100-02-28T23:00:00+02:00",
)

def main():
    epoch_sum = 0
    byte_sum = 0
    fromiso = datetime.fromisoformat
    utc = timezone.utc
    if sys.platform == "win32":
        # Windows CRT rejects negative time_t (1969 pre-epoch) in datetime.fromtimestamp
        epoch = datetime(1970, 1, 1, tzinfo=utc)
        for i in range(50000):
            dt = fromiso(SAMPLES[i % 8])
            u = int((dt - epoch).total_seconds()) + 86461
            s = (epoch + timedelta(seconds=u)).strftime("%Y-%m-%dT%H:%M:%SZ")
            epoch_sum += u
            byte_sum += sum(s.encode("ascii"))
    else:
        fromts = datetime.fromtimestamp
        for i in range(50000):
            dt = fromiso(SAMPLES[i % 8])
            u = int(dt.timestamp()) + 86461
            s = fromts(u, utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            epoch_sum += u
            byte_sum += sum(s.encode("ascii"))
    print(f"TIME={epoch_sum}|{byte_sum}")

if __name__ == "__main__":
    main()
'''

TIME_RUST = r'''fn days_from_civil(y_in: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y_in - 1 } else { y_in };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_unix(unix: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = unix.div_euclid(86400);
    let sod = unix.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    let hh = sod / 3600;
    let rem = sod % 3600;
    let mm = rem / 60;
    let ss = rem % 60;
    (y, m, d, hh, mm, ss)
}

fn parse_digits(b: &[u8], off: usize, cnt: usize) -> i64 {
    let mut acc = 0i64;
    for i in 0..cnt {
        acc = acc * 10 + (b[off + i] - b'0') as i64;
    }
    acc
}

fn parse_rfc3339_to_unix(s: &str) -> i64 {
    let b = s.as_bytes();
    let y = parse_digits(b, 0, 4);
    let m = parse_digits(b, 5, 2);
    let d = parse_digits(b, 8, 2);
    let hh = parse_digits(b, 11, 2);
    let mm = parse_digits(b, 14, 2);
    let ss = parse_digits(b, 17, 2);
    let tz = b[19];
    let offset = if tz == b'Z' || tz == b'z' {
        0
    } else {
        let oh = parse_digits(b, 20, 2);
        let om = parse_digits(b, 23, 2);
        let sec = oh * 3600 + om * 60;
        if tz == b'-' { -sec } else { sec }
    };
    let days = days_from_civil(y, m, d);
    days * 86400 + hh * 3600 + mm * 60 + ss - offset
}

fn format_rfc3339_utc(unix: i64, buf: &mut [u8; 20]) {
    let (y, m, d, hh, mm, ss) = civil_from_unix(unix);
    buf[0] = b'0' + ((y / 1000) % 10) as u8;
    buf[1] = b'0' + ((y / 100) % 10) as u8;
    buf[2] = b'0' + ((y / 10) % 10) as u8;
    buf[3] = b'0' + (y % 10) as u8;
    buf[4] = b'-';
    buf[5] = b'0' + (m / 10) as u8;
    buf[6] = b'0' + (m % 10) as u8;
    buf[7] = b'-';
    buf[8] = b'0' + (d / 10) as u8;
    buf[9] = b'0' + (d % 10) as u8;
    buf[10] = b'T';
    buf[11] = b'0' + (hh / 10) as u8;
    buf[12] = b'0' + (hh % 10) as u8;
    buf[13] = b':';
    buf[14] = b'0' + (mm / 10) as u8;
    buf[15] = b'0' + (mm % 10) as u8;
    buf[16] = b':';
    buf[17] = b'0' + (ss / 10) as u8;
    buf[18] = b'0' + (ss % 10) as u8;
    buf[19] = b'Z';
}

fn main() {
    let samples = [
        "2024-02-29T23:59:58+05:30",
        "1969-07-20T20:17:40Z",
        "2038-01-19T03:14:07-08:00",
        "2000-02-29T12:00:00Z",
        "1999-12-31T23:59:59+00:00",
        "2026-12-11T08:45:12-05:00",
        "1970-01-01T00:00:00Z",
        "2100-02-28T23:00:00+02:00",
    ];
    let mut epoch_sum: i64 = 0;
    let mut byte_sum: i64 = 0;
    let mut buf = [0u8; 20];
    for i in 0..50_000usize {
        let u = parse_rfc3339_to_unix(samples[i % 8]) + 86461;
        format_rfc3339_utc(u, &mut buf);
        epoch_sum += u;
        for &b in &buf {
            byte_sum += b as i64;
        }
    }
    println!("TIME={}|{}", epoch_sum, byte_sum);
}
'''


# =============================================================================
# Workload 4a: regex (Log Extraction NFA — 2,000 log lines x 3 patterns)
# =============================================================================

REGEX_SPAR = r'''allow stdout
allow alloc

use std/regex allow alloc

pure fn pad2(n: int) str {
    if n < 10 {
        return "0" + int_to_str(n)
    }
    return int_to_str(n)
}

pure fn level_name(idx: int) str {
    if idx == 0 { return "info" }
    if idx == 1 { return "warn" }
    if idx == 2 { return "error" }
    if idx == 3 { return "debug" }
    return "crit"
}

fn buf_push_str(buf: bytes, s: str) {
    n = len(s)
    for i in 0..n {
        bytes_push(buf, str_byte(s, i))
    }
}

fn bench_regex() str ! str {
    r1 = try regex_compile("[0-9]\{4\}-[0-9]\{2\}-[0-9]\{2\}")
    r2 = try regex_compile("error|warn|crit")
    r3 = try regex_compile("[a-z]+=[0-9]+")
    # Pin compiled Regex handles on the stack across >128 KB of B10 match-list returns
    p1 = Regex(pattern: r1.pattern, op: r1.op, arg1: r1.arg1, out1: r1.out1, out2: r1.out2, cc_words: r1.cc_words, start: r1.start, nstates: r1.nstates)
    p2 = Regex(pattern: r2.pattern, op: r2.op, arg1: r2.arg1, out1: r2.out1, out2: r2.out2, cc_words: r2.cc_words, start: r2.start, nstates: r2.nstates)
    p3 = Regex(pattern: r3.pattern, op: r3.op, arg1: r3.arg1, out1: r3.out1, out2: r3.out2, cc_words: r3.cc_words, start: r3.start, nstates: r3.nstates)

    nlines = 2000
    lines: [str] = seq_new(nlines)
    lbuf = bytes_new(220000)
    for i in 0..nlines {
        bstart = len(lbuf)
        yr = 2024 + (i % 3)
        mo = (i % 12) + 1
        dy = (i % 28) + 1
        mn = i % 60
        lvl = level_name(i % 5)
        st = 200
        if (i % 5) == 2 {
            st = 503
        }
        buf_push_str(lbuf, int_to_str(yr))
        bytes_push(lbuf, 45)
        buf_push_str(lbuf, pad2(mo))
        bytes_push(lbuf, 45)
        buf_push_str(lbuf, pad2(dy))
        buf_push_str(lbuf, "T12:")
        buf_push_str(lbuf, pad2(mn))
        buf_push_str(lbuf, ":00Z [")
        buf_push_str(lbuf, lvl)
        buf_push_str(lbuf, "] req=")
        buf_push_str(lbuf, int_to_str(1000 + i))
        buf_push_str(lbuf, " latency=")
        buf_push_str(lbuf, int_to_str(10 + ((i * 7) % 250)))
        buf_push_str(lbuf, " status=")
        buf_push_str(lbuf, int_to_str(st))
        buf_push_str(lbuf, " msg=ok")
        push(lines, str_slice(lbuf, bstart, len(lbuf)))
    }

    total_matches = 0
    span_sum = 0
    arena 131072 {
        for i in 0..nlines {
            ln = lines[i]
            m1 = regex_find_all(p1, ln)
            total_matches += m1.count
            for k in 0..m1.count {
                span_sum += m1.starts[k] + m1.ends[k]
            }
            m2 = regex_find_all(p2, ln)
            total_matches += m2.count
            for k in 0..m2.count {
                span_sum += m2.starts[k] + m2.ends[k]
            }
            m3 = regex_find_all(p3, ln)
            total_matches += m3.count
            for k in 0..m3.count {
                span_sum += m3.starts[k] + m3.ends[k]
            }
            arena_reset()
        }
    }
    return ("REGEX=" + int_to_str(total_matches)) + ("|" + int_to_str(span_sum))
}

run {
    out = bench_regex() or "REGEX=ERR"
    print(out)
}
'''

REGEX_GO = r'''package main

import (
	"fmt"
	"regexp"
)

func main() {
	r1 := regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}`)
	r2 := regexp.MustCompile(`error|warn|crit`)
	r3 := regexp.MustCompile(`[a-z]+=[0-9]+`)

	levels := [5]string{"info", "warn", "error", "debug", "crit"}
	const nlines = 2000
	lines := make([]string, nlines)
	for i := 0; i < nlines; i++ {
		st := 200
		if i%5 == 2 {
			st = 503
		}
		lines[i] = fmt.Sprintf(
			"%04d-%02d-%02dT12:%02d:00Z [%s] req=%d latency=%d status=%d msg=ok",
			2024+(i%3), (i%12)+1, (i%28)+1, i%60, levels[i%5], 1000+i, 10+((i*7)%250), st,
		)
	}

	totalMatches := 0
	spanSum := 0
	for _, ln := range lines {
		for _, loc := range r1.FindAllStringIndex(ln, -1) {
			totalMatches++
			spanSum += loc[0] + loc[1]
		}
		for _, loc := range r2.FindAllStringIndex(ln, -1) {
			totalMatches++
			spanSum += loc[0] + loc[1]
		}
		for _, loc := range r3.FindAllStringIndex(ln, -1) {
			totalMatches++
			spanSum += loc[0] + loc[1]
		}
	}
	fmt.Printf("REGEX=%d|%d\n", totalMatches, spanSum)
}
'''

REGEX_PY = r'''import re

def main():
    r1 = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
    r2 = re.compile(r"error|warn|crit")
    r3 = re.compile(r"[a-z]+=[0-9]+")

    levels = ("info", "warn", "error", "debug", "crit")
    lines = []
    for i in range(2000):
        st = 503 if (i % 5) == 2 else 200
        lines.append(
            f"{2024 + (i % 3):04d}-{(i % 12) + 1:02d}-{(i % 28) + 1:02d}T12:{i % 60:02d}:00Z "
            f"[{levels[i % 5]}] req={1000 + i} latency={10 + ((i * 7) % 250)} status={st} msg=ok"
        )

    total_matches = 0
    span_sum = 0
    for ln in lines:
        for m in r1.finditer(ln):
            total_matches += 1
            span_sum += m.start() + m.end()
        for m in r2.finditer(ln):
            total_matches += 1
            span_sum += m.start() + m.end()
        for m in r3.finditer(ln):
            total_matches += 1
            span_sum += m.start() + m.end()
    print(f"REGEX={total_matches}|{span_sum}")

if __name__ == "__main__":
    main()
'''

REGEX_C = r'''#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void run_find_all(const regex_t *re, const char *s, long long *cnt, long long *ssum) {
    size_t len = strlen(s);
    size_t off = 0;
    regmatch_t pm;
    while (off <= len) {
        int rc = regexec(re, s + off, 1, &pm, off > 0 ? REG_NOTBOL : 0);
        if (rc != 0) break;
        long long ms = (long long)off + (long long)pm.rm_so;
        long long me = (long long)off + (long long)pm.rm_eo;
        *cnt += 1;
        *ssum += ms + me;
        if (me == ms) {
            off = (size_t)me + 1;
        } else {
            off = (size_t)me;
        }
    }
}

int main(void) {
    regex_t r1, r2, r3;
    if (regcomp(&r1, "[0-9]{4}-[0-9]{2}-[0-9]{2}", REG_EXTENDED) != 0) return 1;
    if (regcomp(&r2, "error|warn|crit", REG_EXTENDED) != 0) return 1;
    if (regcomp(&r3, "[a-z]+=[0-9]+", REG_EXTENDED) != 0) return 1;

    const char *levels[5] = {"info", "warn", "error", "debug", "crit"};
    char *lines[2000];
    for (int i = 0; i < 2000; i++) {
        lines[i] = (char *)malloc(128);
        int st = (i % 5 == 2) ? 503 : 200;
        snprintf(
            lines[i], 128,
            "%04d-%02d-%02dT12:%02d:00Z [%s] req=%d latency=%d status=%d msg=ok",
            2024 + (i % 3), (i % 12) + 1, (i % 28) + 1, i % 60, levels[i % 5],
            1000 + i, 10 + ((i * 7) % 250), st
        );
    }

    long long total_matches = 0;
    long long span_sum = 0;
    for (int i = 0; i < 2000; i++) {
        run_find_all(&r1, lines[i], &total_matches, &span_sum);
        run_find_all(&r2, lines[i], &total_matches, &span_sum);
        run_find_all(&r3, lines[i], &total_matches, &span_sum);
        free(lines[i]);
    }

    regfree(&r1);
    regfree(&r2);
    regfree(&r3);
    printf("REGEX=%lld|%lld\n", total_matches, span_sum);
    return 0;
}
'''


# =============================================================================
# Workload 4b: regex_redos (Adversarial `(a+)+b` on `"a"*24 + "c"`)
# =============================================================================

REDOS_SPAR = r'''allow stdout
allow alloc

use std/regex allow alloc

fn bench_redos() int ! str {
    re = try regex_compile("(a+)+b")
    hit = regex_is_match(re, "aaaaaaaaaaaaaaaaaaaaaaaac")
    if hit {
        return 1
    }
    return 0
}

run {
    v = bench_redos() or -1
    print("REDOS=" + int_to_str(v))
}
'''

REDOS_GO = r'''package main

import (
	"fmt"
	"regexp"
)

func main() {
	re := regexp.MustCompile(`(a+)+b`)
	hit := 0
	if re.MatchString("aaaaaaaaaaaaaaaaaaaaaaaac") {
		hit = 1
	}
	fmt.Printf("REDOS=%d\n", hit)
}
'''

REDOS_PY = r'''import re

def main():
    re_pat = re.compile(r"(a+)+b")
    hit = 1 if re_pat.search("a" * 24 + "c") else 0
    print(f"REDOS={hit}")

if __name__ == "__main__":
    main()
'''

REDOS_C = r'''#include <regex.h>
#include <stdio.h>

int main(void) {
    regex_t re;
    if (regcomp(&re, "(a+)+b", REG_EXTENDED) != 0) return 1;
    int hit = (regexec(&re, "aaaaaaaaaaaaaaaaaaaaaaaac", 0, NULL, 0) == 0) ? 1 : 0;
    regfree(&re);
    printf("REDOS=%d\n", hit);
    return 0;
}
'''


# =============================================================================
# Workload 5: csv (RFC 4180 Parse, Filter, Group-Sum & Sort — 5,000 rows)
# =============================================================================

CSV_SPAR = r'''allow stdout
allow alloc

use std/csv allow alloc

pure fn csv_company(idx: int) str {
    if idx == 0 { return "\"Acme, Inc.\"" }
    if idx == 1 { return "Globex Corp" }
    if idx == 2 { return "\"Initech, LLC\"" }
    return "\"Umbrella, Co.\""
}

pure fn csv_plan(idx: int) str {
    if idx == 0 { return "\"Pro \"\"Max\"\" Plan\"" }
    if idx == 1 { return "Starter" }
    return "\"Enterprise \"\"Plus\"\"\""
}

pure fn csv_region(idx: int) str {
    if idx == 0 { return "us" }
    if idx == 1 { return "eu" }
    return "apac"
}

fn buf_append(buf: bytes, s: str) {
    n = len(s)
    for i in 0..n {
        bytes_push(buf, str_byte(s, i))
    }
}

fn bench_csv() str ! str {
    buf = bytes_new(400000)
    buf_append(buf, "id,company,plan,region,status,amount\n")
    for i in 0..5000 {
        buf_append(buf, int_to_str(10000 + i))
        bytes_push(buf, 44)
        buf_append(buf, csv_company(i % 4))
        bytes_push(buf, 44)
        buf_append(buf, csv_plan(i % 3))
        bytes_push(buf, 44)
        buf_append(buf, csv_region(i % 3))
        bytes_push(buf, 44)
        if (i % 5) == 0 {
            buf_append(buf, "churned,")
        } else {
            buf_append(buf, "active,")
        }
        amt = 100 + (((i * 7919) + 104729) % 9900)
        buf_append(buf, int_to_str(amt))
        bytes_push(buf, 10)
    }
    raw = str_slice(buf, 0, len(buf))

    tbl = try csv_parse_table(raw)
    active = try csv_table_filter_eq(tbl, "status", "active")
    sums: {str: int} = {}
    _ng = try csv_table_group_sum_int(active, "region", "amount", sums)
    sorted = try csv_table_sort_by_int(active, "amount", false)

    amt_col = csv_table_col_index(sorted, "amount")
    top_amt = csv_table_get(sorted, 0, amt_col)
    comp_col = csv_table_col_index(sorted, "company")
    plan_col = csv_table_col_index(sorted, "plan")
    text_bytes = 0
    for r in 0..sorted.nrows {
        text_bytes += len(csv_table_get(sorted, r, comp_col)) + len(csv_table_get(sorted, r, plan_col))
    }

    s_us = sums["us"] or 0
    s_eu = sums["eu"] or 0
    s_ap = sums["apac"] or 0
    return (((((("CSV=" + int_to_str(active.nrows)) + "|") + int_to_str(s_us)) + "|") + int_to_str(s_eu)) + "|") +
        ((((int_to_str(s_ap) + "|") + top_amt) + "|") + int_to_str(text_bytes))
}

run {
    out = bench_csv() or "CSV=ERR"
    print(out)
}
'''

CSV_GO = r'''package main

import (
	"encoding/csv"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type Row struct {
	company string
	plan    string
	region  string
	amount  int64
}

func main() {
	companies := [4]string{`"Acme, Inc."`, `Globex Corp`, `"Initech, LLC"`, `"Umbrella, Co."`}
	plans := [3]string{`"Pro ""Max"" Plan"`, `Starter`, `"Enterprise ""Plus"""`}
	regions := [3]string{"us", "eu", "apac"}

	var sb strings.Builder
	sb.Grow(380000)
	sb.WriteString("id,company,plan,region,status,amount\n")
	for i := 0; i < 5000; i++ {
		st := "active"
		if i%5 == 0 {
			st = "churned"
		}
		amt := 100 + (((i * 7919) + 104729) % 9900)
		sb.WriteString(strconv.Itoa(10000 + i))
		sb.WriteByte(',')
		sb.WriteString(companies[i%4])
		sb.WriteByte(',')
		sb.WriteString(plans[i%3])
		sb.WriteByte(',')
		sb.WriteString(regions[i%3])
		sb.WriteByte(',')
		sb.WriteString(st)
		sb.WriteByte(',')
		sb.WriteString(strconv.Itoa(amt))
		sb.WriteByte('\n')
	}

	r := csv.NewReader(strings.NewReader(sb.String()))
	records, err := r.ReadAll()
	if err != nil {
		panic(err)
	}

	sums := map[string]int64{}
	active := make([]Row, 0, 4096)
	for _, rec := range records[1:] {
		if rec[4] == "active" {
			amt, err := strconv.ParseInt(rec[5], 10, 64)
			if err != nil {
				panic(err)
			}
			sums[rec[3]] += amt
			active = append(active, Row{
				company: rec[1],
				plan:    rec[2],
				region:  rec[3],
				amount:  amt,
			})
		}
	}

	slices.SortStableFunc(active, func(a, b Row) int {
		if a.amount > b.amount {
			return -1
		}
		if a.amount < b.amount {
			return 1
		}
		return 0
	})

	textBytes := 0
	for _, row := range active {
		textBytes += len(row.company) + len(row.plan)
	}

	fmt.Printf("CSV=%d|%d|%d|%d|%d|%d\n",
		len(active), sums["us"], sums["eu"], sums["apac"], active[0].amount, textBytes)
}
'''

CSV_PY = r'''import csv
import io

def main():
    companies = ('"Acme, Inc."', 'Globex Corp', '"Initech, LLC"', '"Umbrella, Co."')
    plans = ('"Pro ""Max"" Plan"', 'Starter', '"Enterprise ""Plus"""')
    regions = ("us", "eu", "apac")

    lines = ["id,company,plan,region,status,amount\n"]
    for i in range(5000):
        st = "churned" if (i % 5) == 0 else "active"
        amt = 100 + (((i * 7919) + 104729) % 9900)
        lines.append(f"{10000 + i},{companies[i % 4]},{plans[i % 3]},{regions[i % 3]},{st},{amt}\n")
    raw = "".join(lines)

    reader = csv.reader(io.StringIO(raw))
    _header = next(reader)
    sums = {"us": 0, "eu": 0, "apac": 0}
    active = []
    for rec in reader:
        if rec[4] == "active":
            amt = int(rec[5])
            sums[rec[3]] += amt
            active.append((amt, rec[1], rec[2]))

    active.sort(key=lambda r: r[0], reverse=True)
    text_bytes = sum(len(r[1]) + len(r[2]) for r in active)
    print(f"CSV={len(active)}|{sums['us']}|{sums['eu']}|{sums['apac']}|{active[0][0]}|{text_bytes}")

if __name__ == "__main__":
    main()
'''

CSV_RUST = r'''use std::collections::HashMap;
use std::fmt::Write as _;

fn parse_rfc4180(raw: &str) -> Vec<Vec<String>> {
    let b = raw.as_bytes();
    let n = b.len();
    let mut rows: Vec<Vec<String>> = Vec::with_capacity(5002);
    let mut row: Vec<String> = Vec::with_capacity(6);
    let mut pos = 0usize;
    while pos < n {
        if b[pos] == b'"' {
            pos += 1;
            let mut field = String::new();
            while pos < n {
                if b[pos] == b'"' {
                    if pos + 1 < n && b[pos + 1] == b'"' {
                        field.push('"');
                        pos += 2;
                        continue;
                    }
                    pos += 1;
                    break;
                }
                field.push(b[pos] as char);
                pos += 1;
            }
            row.push(field);
        } else {
            let start = pos;
            while pos < n && b[pos] != b',' && b[pos] != b'\n' && b[pos] != b'\r' {
                pos += 1;
            }
            row.push(raw[start..pos].to_string());
        }
        if pos >= n {
            rows.push(std::mem::take(&mut row));
            break;
        }
        if b[pos] == b',' {
            pos += 1;
        } else if b[pos] == b'\n' {
            pos += 1;
            rows.push(std::mem::take(&mut row));
        } else if b[pos] == b'\r' && pos + 1 < n && b[pos + 1] == b'\n' {
            pos += 2;
            rows.push(std::mem::take(&mut row));
        }
    }
    rows
}

fn main() {
    let companies = ["\"Acme, Inc.\"", "Globex Corp", "\"Initech, LLC\"", "\"Umbrella, Co.\""];
    let plans = ["\"Pro \"\"Max\"\" Plan\"", "Starter", "\"Enterprise \"\"Plus\"\"\""];
    let regions = ["us", "eu", "apac"];

    let mut raw = String::with_capacity(380_000);
    raw.push_str("id,company,plan,region,status,amount\n");
    for i in 0..5000usize {
        let st = if i % 5 == 0 { "churned" } else { "active" };
        let amt = 100 + (((i * 7919) + 104729) % 9900);
        let _ = writeln!(
            raw,
            "{},{},{},{},{},{}",
            10000 + i,
            companies[i % 4],
            plans[i % 3],
            regions[i % 3],
            st,
            amt
        );
    }

    let rows = parse_rfc4180(&raw);
    let mut sums: HashMap<&str, i64> = HashMap::new();
    let mut active: Vec<(i64, &str, &str)> = Vec::with_capacity(4096);
    for rec in rows.iter().skip(1) {
        if rec[4] == "active" {
            let amt: i64 = rec[5].parse().unwrap();
            *sums.entry(rec[3].as_str()).or_insert(0) += amt;
            active.push((amt, rec[1].as_str(), rec[2].as_str()));
        }
    }
    active.sort_by(|a, b| b.0.cmp(&a.0));
    let text_bytes: usize = active.iter().map(|r| r.1.len() + r.2.len()).sum();
    println!(
        "CSV={}|{}|{}|{}|{}|{}",
        active.len(),
        sums.get("us").copied().unwrap_or(0),
        sums.get("eu").copied().unwrap_or(0),
        sums.get("apac").copied().unwrap_or(0),
        active[0].0,
        text_bytes
    );
}
'''


# =============================================================================
# Workload 6: router (HTTP/1.1 Parse, Route Match, Query Decode & Response — 20,000 iters)
# =============================================================================

ROUTER_SPAR = r'''allow stdout
allow alloc

use std/router allow alloc

pure fn raw_req(idx: int) str {
    if idx == 0 {
        return "GET /api/v1/users/42?sort=desc&tag=zero%20copy&limit=25 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n"
    }
    if idx == 1 {
        return "GET /api/v1/users/77/posts/901?sort=asc&tag=fast+path&limit=10 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n"
    }
    if idx == 2 {
        return "GET /static/assets/js/app.bundle.js?v=42&tag=cdn%2Fedge HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: */*\r\n\r\n"
    }
    return "GET /api/v1/search?sort=desc&tag=zero%20copy&limit=50 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n"
}

fn bench_router() str ! str {
    r0 = http_router_new()
    # Pin HttpRouter handle on the stack across >128 KB of B10 request/match returns
    r = HttpRouter(methods: r0.methods, patterns: r0.patterns, handler_ids: r0.handler_ids)
    _a1 = http_route_add(r, "GET", "/health", 1)
    _a2 = http_route_add(r, "GET", "/api/v1/status", 2)
    _a3 = http_route_add(r, "POST", "/api/v1/login", 3)
    _a4 = http_route_add(r, "GET", "/api/v1/users", 4)
    _a5 = http_route_add(r, "GET", "/api/v1/users/:id", 5)
    _a6 = http_route_add(r, "PUT", "/api/v1/users/:id", 6)
    _a7 = http_route_add(r, "GET", "/api/v1/users/:id/posts/:post_id", 7)
    _a8 = http_route_add(r, "DELETE", "/api/v1/users/:id/posts/:post_id", 8)
    _a9 = http_route_add(r, "GET", "/api/v1/search", 9)
    _a10 = http_route_add(r, "GET", "/static/*filepath", 10)

    total_bytes = 0
    handler_sum = 0
    arena 262144 {
        for i in 0..20000 {
            req = try http_parse_server_request(raw_req(i % 4))
            m = http_route_match(r, req.method, req.path)
            if not m.matched {
                fail "unmatched route"
            }
            q = try http_parse_query(req.query)
            tag = query_get(q, "tag")
            lim = query_get(q, "limit")
            p = ""
            if m.handler_id == 5 {
                p = route_param(m, "id")
            } elif m.handler_id == 7 {
                p = (route_param(m, "id") + ":") + route_param(m, "post_id")
            } elif m.handler_id == 10 {
                p = route_param(m, "filepath")
            }
            body = ((((((("\{\"h\":" + int_to_str(m.handler_id)) + ",\"p\":\"") + p) + "\",\"tag\":\"") + tag) + "\",\"limit\":\"") + lim) + "\"\}"
            resp = http_res_json(200, body)
            total_bytes += len(resp)
            handler_sum += m.handler_id
            arena_reset()
        }
    }
    return ("ROUTER=" + int_to_str(total_bytes)) + ("|" + int_to_str(handler_sum))
}

run {
    out = bench_router() or "ROUTER=ERR"
    print(out)
}
'''

ROUTER_GO = r'''package main

import (
	"bufio"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

type nullWriter struct {
	hdr  http.Header
	body string
	hid  int
}

func (w *nullWriter) Header() http.Header         { return w.hdr }
func (w *nullWriter) Write(b []byte) (int, error) { w.body = string(b); return len(b), nil }
func (w *nullWriter) WriteHeader(int)             {}

func buildHTTPResp(body string) string {
	return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body
}

func main() {
	reqs := [4]string{
		"GET /api/v1/users/42?sort=desc&tag=zero%20copy&limit=25 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n",
		"GET /api/v1/users/77/posts/901?sort=asc&tag=fast+path&limit=10 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n",
		"GET /static/assets/js/app.bundle.js?v=42&tag=cdn%2Fedge HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: */*\r\n\r\n",
		"GET /api/v1/search?sort=desc&tag=zero%20copy&limit=50 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n",
	}

	mux := http.NewServeMux()
	makeHandler := func(hid int, paramFn func(*http.Request) string) http.HandlerFunc {
		return func(w http.ResponseWriter, req *http.Request) {
			nw := w.(*nullWriter)
			nw.hid = hid
			q := req.URL.Query()
			tag := q.Get("tag")
			lim := q.Get("limit")
			p := paramFn(req)
			body := `{"h":` + strconv.Itoa(hid) + `,"p":"` + p + `","tag":"` + tag + `","limit":"` + lim + `"}`
			nw.body = buildHTTPResp(body)
		}
	}

	nop := func(*http.Request) string { return "" }
	mux.HandleFunc("GET /health", makeHandler(1, nop))
	mux.HandleFunc("GET /api/v1/status", makeHandler(2, nop))
	mux.HandleFunc("POST /api/v1/login", makeHandler(3, nop))
	mux.HandleFunc("GET /api/v1/users", makeHandler(4, nop))
	mux.HandleFunc("GET /api/v1/users/{id}", makeHandler(5, func(r *http.Request) string { return r.PathValue("id") }))
	mux.HandleFunc("PUT /api/v1/users/{id}", makeHandler(6, func(r *http.Request) string { return r.PathValue("id") }))
	mux.HandleFunc("GET /api/v1/users/{id}/posts/{post_id}", makeHandler(7, func(r *http.Request) string {
		return r.PathValue("id") + ":" + r.PathValue("post_id")
	}))
	mux.HandleFunc("DELETE /api/v1/users/{id}/posts/{post_id}", makeHandler(8, func(r *http.Request) string {
		return r.PathValue("id") + ":" + r.PathValue("post_id")
	}))
	mux.HandleFunc("GET /api/v1/search", makeHandler(9, nop))
	mux.HandleFunc("GET /static/{filepath...}", makeHandler(10, func(r *http.Request) string { return r.PathValue("filepath") }))

	var totalBytes int64
	var handlerSum int64
	nw := &nullWriter{hdr: make(http.Header)}
	var sr strings.Reader
	br := bufio.NewReader(&sr)

	for i := 0; i < 20000; i++ {
		sr.Reset(reqs[i%4])
		br.Reset(&sr)
		req, err := http.ReadRequest(br)
		if err != nil {
			panic(err)
		}
		nw.hid = 0
		nw.body = ""
		mux.ServeHTTP(nw, req)
		totalBytes += int64(len(nw.body))
		handlerSum += int64(nw.hid)
	}
	fmt.Printf("ROUTER=%d|%d\n", totalBytes, handlerSum)
}
'''

ROUTER_PY = r'''import re
from urllib.parse import parse_qs

REQS = (
    "GET /api/v1/users/42?sort=desc&tag=zero%20copy&limit=25 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n",
    "GET /api/v1/users/77/posts/901?sort=asc&tag=fast+path&limit=10 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n",
    "GET /static/assets/js/app.bundle.js?v=42&tag=cdn%2Fedge HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: */*\r\n\r\n",
    "GET /api/v1/search?sort=desc&tag=zero%20copy&limit=50 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n",
)

ROUTES = (
    ("GET", re.compile(r"^/health$"), 1),
    ("GET", re.compile(r"^/api/v1/status$"), 2),
    ("POST", re.compile(r"^/api/v1/login$"), 3),
    ("GET", re.compile(r"^/api/v1/users$"), 4),
    ("GET", re.compile(r"^/api/v1/users/(?P<id>[^/]+)$"), 5),
    ("PUT", re.compile(r"^/api/v1/users/(?P<id>[^/]+)$"), 6),
    ("GET", re.compile(r"^/api/v1/users/(?P<id>[^/]+)/posts/(?P<post_id>[^/]+)$"), 7),
    ("DELETE", re.compile(r"^/api/v1/users/(?P<id>[^/]+)/posts/(?P<post_id>[^/]+)$"), 8),
    ("GET", re.compile(r"^/api/v1/search$"), 9),
    ("GET", re.compile(r"^/static/(?P<filepath>.*)$"), 10),
)

def parse_request(raw):
    head, _body = raw.split("\r\n\r\n", 1)
    lines = head.split("\r\n")
    method, target, _ver = lines[0].split(" ", 2)
    headers = {}
    for ln in lines[1:]:
        k, v = ln.split(":", 1)
        headers[k.lower()] = v.strip()
    if "?" in target:
        path, query = target.split("?", 1)
    else:
        path, query = target, ""
    return method, path, query, headers

def main():
    total_bytes = 0
    handler_sum = 0
    for i in range(20000):
        method, path, query, _headers = parse_request(REQS[i % 4])
        hid = -1
        params = {}
        for rm, pat, h in ROUTES:
            if rm == method:
                m = pat.match(path)
                if m is not None:
                    hid = h
                    params = m.groupdict()
                    break
        qs = parse_qs(query, keep_blank_values=True)
        tag = qs.get("tag", [""])[-1]
        lim = qs.get("limit", [""])[-1]
        if hid == 5:
            p = params["id"]
        elif hid == 7:
            p = f"{params['id']}:{params['post_id']}"
        elif hid == 10:
            p = params["filepath"]
        else:
            p = ""
        body = f'{{"h":{hid},"p":"{p}","tag":"{tag}","limit":"{lim}"}}'
        resp = (
            f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}"
        )
        total_bytes += len(resp)
        handler_sum += hid
    print(f"ROUTER={total_bytes}|{handler_sum}")

if __name__ == "__main__":
    main()
'''

ROUTER_RUST = r'''use std::fmt::Write as _;

struct Route {
    method: &'static str,
    pattern: &'static str,
    hid: i64,
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(b[i]);
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn parse_request(raw: &str) -> (&str, &str, &str, Vec<(String, &str)>) {
    let hdr_end = raw.find("\r\n\r\n").unwrap();
    let head = &raw[..hdr_end];
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap();
    let mut parts = req_line.split(' ');
    let method = parts.next().unwrap();
    let target = parts.next().unwrap();
    let _ver = parts.next().unwrap();
    let mut headers = Vec::with_capacity(4);
    for ln in lines {
        if let Some(c) = ln.find(':') {
            headers.push((ln[..c].to_ascii_lowercase(), ln[c + 1..].trim()));
        }
    }
    let (path, query) = match target.find('?') {
        Some(q) => (&target[..q], &target[q + 1..]),
        None => (target, ""),
    };
    (method, path, query, headers)
}

fn match_pattern<'a>(pattern: &'static str, path: &'a str, params: &mut Vec<(&'static str, &'a str)>) -> bool {
    params.clear();
    let mut pi = 1usize;
    let mut ti = 1usize;
    let pb = pattern.as_bytes();
    let tb = path.as_bytes();
    while pi < pb.len() {
        let mut psl = pi;
        while psl < pb.len() && pb[psl] != b'/' {
            psl += 1;
        }
        if pb[pi] == b'*' {
            if ti > tb.len() {
                return false;
            }
            params.push((&pattern[pi + 1..psl], &path[ti..]));
            return true;
        }
        if ti >= tb.len() {
            return false;
        }
        let mut tsl = ti;
        while tsl < tb.len() && tb[tsl] != b'/' {
            tsl += 1;
        }
        if pb[pi] == b':' {
            params.push((&pattern[pi + 1..psl], &path[ti..tsl]));
        } else if &pb[pi..psl] != &tb[ti..tsl] {
            return false;
        }
        pi = psl + 1;
        ti = tsl + 1;
        if pi < pb.len() && tsl == tb.len() {
            return false;
        }
    }
    ti > tb.len()
}

fn main() {
    let reqs = [
        "GET /api/v1/users/42?sort=desc&tag=zero%20copy&limit=25 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n",
        "GET /api/v1/users/77/posts/901?sort=asc&tag=fast+path&limit=10 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n",
        "GET /static/assets/js/app.bundle.js?v=42&tag=cdn%2Fedge HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: */*\r\n\r\n",
        "GET /api/v1/search?sort=desc&tag=zero%20copy&limit=50 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: spar-bench/1.0\r\nAccept: application/json\r\n\r\n",
    ];
    let routes = [
        Route { method: "GET", pattern: "/health", hid: 1 },
        Route { method: "GET", pattern: "/api/v1/status", hid: 2 },
        Route { method: "POST", pattern: "/api/v1/login", hid: 3 },
        Route { method: "GET", pattern: "/api/v1/users", hid: 4 },
        Route { method: "GET", pattern: "/api/v1/users/:id", hid: 5 },
        Route { method: "PUT", pattern: "/api/v1/users/:id", hid: 6 },
        Route { method: "GET", pattern: "/api/v1/users/:id/posts/:post_id", hid: 7 },
        Route { method: "DELETE", pattern: "/api/v1/users/:id/posts/:post_id", hid: 8 },
        Route { method: "GET", pattern: "/api/v1/search", hid: 9 },
        Route { method: "GET", pattern: "/static/*filepath", hid: 10 },
    ];

    let mut total_bytes: i64 = 0;
    let mut handler_sum: i64 = 0;
    let mut params: Vec<(&'static str, &str)> = Vec::with_capacity(4);
    let mut body = String::with_capacity(128);
    let mut resp = String::with_capacity(256);

    for i in 0..20_000usize {
        let (method, path, query, _headers) = parse_request(reqs[i % 4]);
        let mut hid = -1i64;
        for rt in &routes {
            if rt.method == method && match_pattern(rt.pattern, path, &mut params) {
                hid = rt.hid;
                break;
            }
        }
        let mut tag = String::new();
        let mut lim = String::new();
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.find('=') {
                Some(eq) => (&pair[..eq], &pair[eq + 1..]),
                None => (pair, ""),
            };
            let dk = url_decode(k);
            let dv = url_decode(v);
            if dk == "tag" {
                tag = dv;
            } else if dk == "limit" {
                lim = dv;
            }
        }
        let mut p_buf = String::new();
        if hid == 5 {
            for &(k, v) in &params {
                if k == "id" { p_buf.push_str(v); }
            }
        } else if hid == 7 {
            let mut id_v = "";
            let mut post_v = "";
            for &(k, v) in &params {
                if k == "id" { id_v = v; }
                if k == "post_id" { post_v = v; }
            }
            p_buf.push_str(id_v);
            p_buf.push(':');
            p_buf.push_str(post_v);
        } else if hid == 10 {
            for &(k, v) in &params {
                if k == "filepath" { p_buf.push_str(v); }
            }
        }
        body.clear();
        let _ = write!(body, "{{\"h\":{},\"p\":\"{}\",\"tag\":\"{}\",\"limit\":\"{}\"}}", hid, p_buf, tag, lim);
        resp.clear();
        let _ = write!(
            resp,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        total_bytes += resp.len() as i64;
        handler_sum += hid;
    }
    println!("ROUTER={}|{}", total_bytes, handler_sum);
}
'''


# =============================================================================
# Workload Registry
# =============================================================================

WORKLOAD_SPECS = {
    "math": {
        "title": "Transcendentals (200K x 7 ops)",
        "spar_module": "std/math",
        "spar_stdlib_purity": "0 allow (pure)",
        "spar_manifest": "allow stdout",
        "sources": {
            "Spar": ("bench_math.spar", MATH_SPAR, "#", "std/math (0 allow pure IEEE-754 f64)"),
            "C (gcc -O3)": ("bench_math.c", MATH_C, "//", "libm (-lm) -O3"),
            "Rust": ("bench_math.rs", MATH_RUST, "//", "std f64 (-C opt-level=3)"),
            "Go": ("bench_math.go", MATH_GO, "//", "stdlib math"),
            "Python 3": ("bench_math.py", MATH_PY, "#", "stdlib math (C libm)"),
        },
        "c_extra_flags": ["-lm"],
    },
    "stats": {
        "title": "Descriptive, OLS & Softmax (25K x 5)",
        "spar_module": "std/stats",
        "spar_stdlib_purity": "allow alloc",
        "spar_manifest": "allow stdout, alloc",
        "sources": {
            "Spar": ("bench_stats.spar", STATS_SPAR, "#", "std/stats + arena 1 MiB"),
            "Rust": ("bench_stats.rs", STATS_RUST, "//", "stdlib + idiomatic (no std::stats)"),
            "Go": ("bench_stats.go", STATS_GO, "//", "stdlib + idiomatic (no stdlib stats)"),
            "Python 3": ("bench_stats.py", STATS_PY, "#", "stdlib statistics + math.exp"),
        },
        "c_extra_flags": [],
    },
    "time": {
        "title": "RFC 3339 Parse/Calc/Format (50K)",
        "spar_module": "std/time",
        "spar_stdlib_purity": "0 allow (pure)",
        "spar_manifest": "allow stdout",
        "sources": {
            "Spar": ("bench_time.spar", TIME_SPAR, "#", "std/time (0 allow pure Howard Hinnant)"),
            "Rust": ("bench_time.rs", TIME_RUST, "//", "zero-dep Howard Hinnant (no stdlib RFC 3339)"),
            "Go": ("bench_time.go", TIME_GO, "//", "stdlib time.Parse/Format(RFC3339)"),
            "Python 3": ("bench_time.py", TIME_PY, "#", "stdlib datetime.fromisoformat/strftime"),
        },
        "c_extra_flags": [],
    },
    "regex": {
        "title": "Log Extraction NFA (2K lines x 3 pats)",
        "spar_module": "std/regex",
        "spar_stdlib_purity": "allow alloc",
        "spar_manifest": "allow stdout, alloc",
        "sources": {
            "Spar": ("bench_regex.spar", REGEX_SPAR, "#", "std/regex Thompson NFA + arena 128 KiB"),
            "Go": ("bench_regex.go", REGEX_GO, "//", "stdlib regexp (RE2 Thompson NFA)"),
            "C (gcc -O3)": ("bench_regex.c", REGEX_C, "//", "POSIX regex.h (REG_EXTENDED)"),
            "Python 3": ("bench_regex.py", REGEX_PY, "#", "stdlib re (C backtracking engine)"),
        },
        "c_extra_flags": [],
    },
    "regex_redos": {
        "title": "ReDoS Probe: (a+)+b on 'a'*24+'c'",
        "spar_module": "std/regex",
        "spar_stdlib_purity": "allow alloc",
        "spar_manifest": "allow stdout, alloc",
        "sources": {
            "Spar": ("bench_redos.spar", REDOS_SPAR, "#", "Thompson NFA (O(N*M) linear)"),
            "Go": ("bench_redos.go", REDOS_GO, "//", "RE2 Thompson NFA (O(N*M) linear)"),
            "C (gcc -O3)": ("bench_redos.c", REDOS_C, "//", "glibc POSIX regex.h (DFA/NFA hybrid)"),
            "Python 3": ("bench_redos.py", REDOS_PY, "#", "C backtracking engine (O(2^N) exponential)"),
        },
        "c_extra_flags": [],
    },
    "csv": {
        "title": "RFC 4180 Parse/Filter/Sum/Sort (5K rows)",
        "spar_module": "std/csv",
        "spar_stdlib_purity": "allow alloc",
        "spar_manifest": "allow stdout, alloc",
        "sources": {
            "Spar": ("bench_csv.spar", CSV_SPAR, "#", "std/csv (RFC 4180 + merge sort)"),
            "Rust": ("bench_csv.rs", CSV_RUST, "//", "zero-dep RFC 4180 parser (no stdlib csv)"),
            "Go": ("bench_csv.go", CSV_GO, "//", "stdlib encoding/csv + slices.SortStableFunc"),
            "Python 3": ("bench_csv.py", CSV_PY, "#", "stdlib csv.reader (C _csv) + list.sort"),
        },
        "c_extra_flags": [],
    },
    "router": {
        "title": "HTTP/1.1 Parse/Route/Query/Resp (20K)",
        "spar_module": "std/router",
        "spar_stdlib_purity": "allow alloc",
        "spar_manifest": "allow stdout, alloc",
        "sources": {
            "Spar": ("bench_router.spar", ROUTER_SPAR, "#", "std/router + arena 256 KiB"),
            "Rust": ("bench_router.rs", ROUTER_RUST, "//", "zero-dep HTTP/1.1 parser & router"),
            "Go": ("bench_router.go", ROUTER_GO, "//", "stdlib net/http ReadRequest + ServeMux"),
            "Python 3": ("bench_router.py", ROUTER_PY, "#", "stdlib urllib.parse.parse_qs + re"),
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
        src_path = os.path.join(w_dir, fname)
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(code)
        sloc = count_sloc(code, cprefix)

        if lang == "Spar":
            if not tc["spar"]:
                print(f"  [SKIP] {lang}: spar compiler binary not found", flush=True)
                continue
            spar_bin = tc["spar"]
            spar_target_flags = ["--target=windows-x86_64"] if IS_WINDOWS else []

            # 1. Strict check (0 warnings)
            _, chk_out = run_capture([spar_bin, "check", "--strict", src_path])
            if "WARN" in chk_out or "warning" in chk_out.lower():
                raise RuntimeError(f"spar check --strict emitted warnings on {name}:\n{chk_out}")

            # 2. Build default + measure compile time
            cmp_ms, bin_sz, bin_path = bench_compile(
                src_path, code, "#",
                lambda s, o: [spar_bin, "build", *spar_target_flags, s, "-o", o],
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
                f"  {'Spar':18s}: {med_ms:8.2f} ms  RSS={str(rss_kb):>6s} KB  "
                f"bin={bin_sz:9,d} B  cmp={cmp_ms:6.2f} ms  sloc={sloc:3d}  [{out}]",
                flush=True,
            )

            # 3. Build --sandbox + verify identical checksum & overhead
            sb_cmp_ms, sb_sz, sb_path = bench_compile(
                src_path, code, "#",
                lambda s, o: [spar_bin, "build", *spar_target_flags, "--sandbox", s, "-o", o],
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
                f"  {'Spar (--sandbox)':18s}: {sb_ms:8.2f} ms  RSS={str(sb_rss_kb):>6s} KB  "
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
                f"  {'Rust':18s}: {med_ms:8.2f} ms  RSS={str(rss_kb):>6s} KB  "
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
                f"  {'Go':18s}: {med_ms:8.2f} ms  RSS={str(rss_kb):>6s} KB  "
                f"bin={bin_sz:9,d} B  cmp={cmp_ms:6.2f} ms  sloc={sloc:3d}  [{out}]",
                flush=True,
            )

        elif lang == "C (gcc -O3)":
            if not tc["gcc"]:
                print(f"  [SKIP] {lang}: gcc not found", flush=True)
                continue
            if IS_WINDOWS and "#include <regex.h>" in code:
                print(f"  [SKIP] {lang}: POSIX <regex.h> unavailable on Windows", flush=True)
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
                f"  {'C (gcc -O3)':18s}: {med_ms:8.2f} ms  RSS={str(rss_kb):>6s} KB  "
                f"bin={bin_sz:9,d} B  cmp={cmp_ms:6.2f} ms  sloc={sloc:3d}  [{out}]",
                flush=True,
            )

        elif lang == "Python 3":
            py_bin = tc["python3"]
            med_ms, samples, out = bench_runs([py_bin, src_path], warmup, runs)
            verify_checksum("Python 3", out)
            rss_kb = measure_rss_kb([py_bin, src_path])
            results["Python 3"] = {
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
                f"  {'Python 3':18s}: {med_ms:8.2f} ms  RSS={str(rss_kb):>6s} KB  "
                f"bin={'N/A':>11s}  cmp={'N/A':>9s}  sloc={sloc:3d}  [{out}]",
                flush=True,
            )

    return {
        "title": spec["title"],
        "spar_module": spec["spar_module"],
        "spar_stdlib_purity": spec["spar_stdlib_purity"],
        "spar_manifest": spec["spar_manifest"],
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
    core = [w for w in selected if w != "regex_redos" and w in all_results]

    print("\n\n## Table 1: Wall-Clock Latency (Median ms) & Speedup vs Python 3\n")
    print("| Workload | Spar | Spar (`--sandbox`) | Rust (`-O3`) | Go | C (`gcc -O3`) | Python 3 | Spar vs Python |")
    print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for w in core:
        r = all_results[w]["results"]
        sp = r.get("Spar", {}).get("median_ms")
        sb = r.get("Spar (--sandbox)", {}).get("median_ms")
        rs = r.get("Rust", {}).get("median_ms")
        go = r.get("Go", {}).get("median_ms")
        cc = r.get("C (gcc -O3)", {}).get("median_ms")
        py = r.get("Python 3", {}).get("median_ms")
        speedup = f"**{py / sp:.1f}x**" if (sp and py and sp > 0) else "—"
        print(
            f"| `{w}` ({all_results[w]['spar_module']}) | **{fmt_ms(sp)}** | {fmt_ms(sb)} | "
            f"{fmt_ms(rs)} | {fmt_ms(go)} | {fmt_ms(cc)} | {fmt_ms(py)} | {speedup} |"
        )

    print("\n## Table 2: Peak RSS, Binary Size, Cold Compile Time & SLOC\n")
    print("| Workload | Language | Implementation | Peak RSS | Binary Size | Compile Time | SLOC |")
    print("| :--- | :--- | :--- | ---: | ---: | ---: | ---: |")
    for w in core:
        r = all_results[w]["results"]
        for lang in ["Spar", "Rust", "Go", "C (gcc -O3)", "Python 3"]:
            if lang not in r:
                continue
            d = r[lang]
            print(
                f"| `{w}` | {lang} | {d['note']} | {fmt_kb(d['peak_rss_kb'])} | "
                f"{fmt_bytes(d['binary_bytes'])} | {fmt_ms(d['compile_ms'])} | {d['sloc']} |"
            )

    print("\n## Table 3: SparLang `--sandbox` Overhead & Capability Footprint\n")
    print("| Workload | Stdlib Module | Stdlib Purity | Binary Manifest | Default | `--sandbox` | Time Delta | Default Size | `--sandbox` Size | Size Delta | Peak RSS |")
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

    if "regex_redos" in all_results:
        print("\n## Table 4: ReDoS Adversarial Probe (`(a+)+b` on `\"a\" * 24 + \"c\"`)\n")
        print("| Engine | Algorithm | Median Latency | Peak RSS | Binary Size | Verified Output |")
        print("| :--- | :--- | ---: | ---: | ---: | :--- |")
        r = all_results["regex_redos"]["results"]
        for lang in ["Spar", "Spar (--sandbox)", "Go", "C (gcc -O3)", "Python 3"]:
            if lang not in r:
                continue
            d = r[lang]
            print(
                f"| {lang} | {d['note']} | **{d['median_ms']:.2f} ms** | {fmt_kb(d['peak_rss_kb'])} | "
                f"{fmt_bytes(d['binary_bytes'])} | `{d['checksum']}` |"
            )


def main():
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = argparse.ArgumentParser(description="SparLang Stdlib Multi-Language Benchmark Suite")
    parser.add_argument("--runs", type=int, default=5, help="Measured runs per target (default: 5)")
    parser.add_argument("--warmup", type=int, default=1, help="Warmup runs per target (default: 1)")
    parser.add_argument("--json-out", help="Write full benchmark JSON results to path")
    parser.add_argument("--only", help="Comma-separated workload subset (math,stats,time,regex,regex_redos,csv,router)")
    parser.add_argument("--spar", help="Path to spar compiler binary (default: ./bin/spar or ./bin/spar.exe on Windows)")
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

    print("SparLang Stdlib Benchmark Suite")
    print(f"Host: {meta['os']} ({meta['arch']}, {meta['cpu_cores']} cores, {meta['ram_gb']} GB RAM)")
    print("Discovered toolchains:")
    for k, v in versions.items():
        print(f"  - {k:12s}: {v}")

    all_results = {}
    with tempfile.TemporaryDirectory(prefix="spar_stdlib_bench_") as td:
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
