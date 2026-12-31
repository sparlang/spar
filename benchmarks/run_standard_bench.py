#!/usr/bin/env python3
"""
Industry-Standard Cross-Language Benchmark Suite for SparLang (`make bench-standard`).

Implements 10 iconic benchmarks from `docs/programming_language_benchmarks.md` across
SparLang (default + `--sandbox`), Rust (`-C opt-level=3`), Go, C (`gcc -O3`), Node.js,
and Python 3:

  Pack 1 — CPU & Algorithmic (CLBG, kostya/benchmarks, Sharkbench):
    1. leibniz_pi      — Sharkbench Computation: 100M-term Leibniz pi scalar FP loop
    2. nbody           — CLBG n-body: 5-body Solar System symplectic integrator (1M steps)
    3. spectral_norm   — CLBG spectral-norm: N=1000 power iteration (A^T A v)
    4. mandelbrot      — CLBG mandelbrot (Multi-Core): 1280x1280 8-worker bit-packed PBM
    5. binary_trees    — CLBG binary-trees: depth 4..14 + stretch (arena vs malloc/Box/GC)
    6. fannkuch_redux  — CLBG fannkuch-redux: N=9 (362,880 perms), array/bounds/regalloc
    7. knucleotide     — CLBG k-nucleotide: 200K-bp DNA 1..4-mer {str:int} map throughput
    8. brainfuck       — kostya/benchmarks: Brainfuck VM (~20M ops), dispatch & byte indexing

  Pack 2 — Zero-GC Network & Tail Latency (TechEmpower + TCP Proxy):
    9. techempower_http — Concurrent HTTP/1.1 /plaintext + /json server (16 conns x 1,000 reqs):
                          req/s, p50 / p99 / p99.9 latency (us), Peak RSS, Binary Size
   10. tcp_proxy_tail   — Concurrent TCP relay proxy (8 conns x 2,000 128B msgs = 16,000 RTTs):
                          msg/s, p50 / p99 / p99.9 / p99.99 tail latency (us), Peak RSS

Methodology:
  - 1 warmup run + N measured runs (default N=5; N=3 for Python on heavy CPU tasks if >2s).
  - Every SparLang benchmark passes `./bin/spar check --strict` and runs both default
    and `--sandbox` (Landlock + Seccomp-BPF on Linux, Seatbelt on macOS, 3-layer on Windows).
  - Exact bit-for-bit identical output checksum verified across EVERY language.
  - Optional `--energy` flag reads Linux Intel/AMD RAPL (`powercap`) counters when exposed.
"""

import argparse
import datetime
import json
import os
import platform
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
IS_DARWIN = platform.system() == "Darwin"
IS_WINDOWS = sys.platform == "win32"

CPU_WORKLOADS = [
    "leibniz_pi",
    "nbody",
    "spectral_norm",
    "mandelbrot",
    "binary_trees",
    "fannkuch_redux",
    "knucleotide",
    "brainfuck",
]
NET_WORKLOADS = [
    "techempower_http",
    "tcp_proxy_tail",
]
ALL_WORKLOADS = CPU_WORKLOADS + NET_WORKLOADS

RAPL_PATH = "/sys/class/powercap/intel-rapl:0/energy_uj"


# =============================================================================
# Toolchain Discovery & Measurement Helpers
# =============================================================================


def find_exec(name, extras):
    p = shutil.which(name)
    if p:
        return p
    for e in extras:
        ep = os.path.expanduser(e)
        if os.path.isfile(ep) and (IS_WINDOWS or os.access(ep, os.X_OK)):
            return ep
    return None


def discover_toolchains():
    tc = {}
    spar = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
    if os.path.isfile(spar):
        r = subprocess.run([spar, "--version"], capture_output=True, text=True)
        tc["spar"] = {"bin": spar, "ver": r.stdout.strip().splitlines()[0] if r.stdout else "spar"}
    rustc = find_exec("rustc", ["~/.cargo/bin/rustc"])
    if rustc:
        r = subprocess.run([rustc, "--version"], capture_output=True, text=True)
        tc["rust"] = {"bin": rustc, "ver": r.stdout.strip()}
    go = find_exec("go", ["/usr/local/go/bin/go", "/opt/homebrew/bin/go", "~/.local/go/bin/go"])
    if go:
        r = subprocess.run([go, "version"], capture_output=True, text=True)
        tc["go"] = {"bin": go, "ver": r.stdout.strip()}
    gcc = find_exec("clang" if IS_DARWIN else "gcc", ["/usr/bin/gcc", "/usr/bin/clang"])
    if gcc:
        r = subprocess.run([gcc, "--version"], capture_output=True, text=True)
        tc["c"] = {"bin": gcc, "ver": r.stdout.strip().splitlines()[0] if r.stdout else "gcc"}
    node = find_exec("node", ["~/.nvm/current/bin/node"])
    if node:
        r = subprocess.run([node, "--version"], capture_output=True, text=True)
        tc["node"] = {"bin": node, "ver": "Node.js " + r.stdout.strip()}
    py = sys.executable or find_exec("python3", ["/usr/bin/python3"])
    if py:
        r = subprocess.run([py, "--version"], capture_output=True, text=True)
        tc["python"] = {"bin": py, "ver": r.stdout.strip()}
    return tc


def read_rapl_uj():
    try:
        with open(RAPL_PATH, "r", encoding="utf-8") as fh:
            return int(fh.read().strip())
    except OSError:
        return None


def run_timed(cmd, env=None, measure_energy=False):
    e0 = read_rapl_uj() if measure_energy else None
    t0 = time.perf_counter()
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    t1 = time.perf_counter()
    e1 = read_rapl_uj() if measure_energy else None
    if r.returncode != 0:
        raise RuntimeError(f"Command failed (rc={r.returncode}): {cmd}\nstdout: {r.stdout}\nstderr: {r.stderr}")
    ej = None
    if e0 is not None and e1 is not None and e1 >= e0:
        ej = (e1 - e0) / 1e6
    return (t1 - t0) * 1000.0, r.stdout.strip(), ej


def measure_rss_kb(cmd, env=None):
    if IS_DARWIN:
        r = subprocess.run(["/usr/bin/time", "-l", *cmd], capture_output=True, text=True, env=env)
        for ln in r.stderr.splitlines():
            if "maximum resident set size" in ln:
                return int(ln.strip().split()[0]) // 1024
        return 0
    if os.path.isfile("/usr/bin/time"):
        r = subprocess.run(["/usr/bin/time", "-f", "%M", *cmd], capture_output=True, text=True, env=env)
        lines = [ln.strip() for ln in r.stderr.strip().splitlines() if ln.strip()]
        if lines:
            try:
                return int(lines[-1])
            except ValueError:
                pass
    return 0


def count_sloc(src):
    n = 0
    for ln in src.splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or s.startswith("//") or s.startswith("/*") or s.startswith("*"):
            continue
        n += 1
    return n


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port_ready(port, timeout_s=5.0):
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return True
        except OSError:
            time.sleep(0.01)
    return False


def proc_peak_rss_kb(pid):
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
            for ln in fh:
                if ln.startswith("VmHWM:"):
                    return int(ln.split()[1])
    except OSError:
        pass
    if sys.platform == "darwin":
        try:
            r = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, timeout=2)
            val = r.stdout.strip()
            if val.isdigit():
                return int(val)
        except Exception:
            pass
    return 0


def fmt_size(b):
    if b is None:
        return "—"
    if b < 1024:
        return f"{b} B"
    if b < 1024 * 1024:
        return f"{b / 1024.0:.1f} KB"
    return f"{b / (1024.0 * 1024.0):.2f} MB"


# =============================================================================
# PACK 1: 8 CPU & ALGORITHMIC BENCHMARKS (CLBG, kostya, Sharkbench)
# =============================================================================

CPU_SPECS = {
    # -------------------------------------------------------------------------
    # 1. Sharkbench: Leibniz pi (100,000,000 iterations, pure scalar FP)
    # -------------------------------------------------------------------------
    "leibniz_pi": {
        "title": "Leibniz Pi (50M terms, Sharkbench)",
        "origin": "Sharkbench (CPU)",
        "spar": """allow stdout

run {
    n = 50000000
    s = 0.0
    sign = 1.0
    denom = 1.0
    for i in 0..n {
        s = s + (sign / denom)
        sign = 0.0 - sign
        denom = denom + 2.0
    }
    pi = s * 4.0
    chk = (pi * 1000000000.0) as int
    print("LEIBNIZ={chk}")
}
""",
        "c": """#include <stdio.h>
#include <stdint.h>
int main(void) {
    const int n = 50000000;
    double s = 0.0, sign = 1.0, denom = 1.0;
    for (int i = 0; i < n; i++) {
        s += sign / denom;
        sign = -sign;
        denom += 2.0;
    }
    double pi = s * 4.0;
    printf("LEIBNIZ=%lld\\n", (long long)(pi * 1000000000.0));
    return 0;
}
""",
        "rust": """fn main() {
    let n: usize = 50_000_000;
    let mut s = 0.0_f64;
    let mut sign = 1.0_f64;
    let mut denom = 1.0_f64;
    for _ in 0..n {
        s += sign / denom;
        sign = -sign;
        denom += 2.0;
    }
    let pi = s * 4.0;
    println!("LEIBNIZ={}", (pi * 1_000_000_000.0) as i64);
}
""",
        "go": """package main
import "fmt"
func main() {
    const n = 50000000
    s := 0.0
    sign := 1.0
    denom := 1.0
    for i := 0; i < n; i++ {
        s += sign / denom
        sign = -sign
        denom += 2.0
    }
    pi := s * 4.0
    fmt.Printf("LEIBNIZ=%d\\n", int64(pi*1000000000.0))
}
""",
        "node": """const n = 50000000;
let s = 0.0, sign = 1.0, denom = 1.0;
for (let i = 0; i < n; i++) {
  s += sign / denom;
  sign = -sign;
  denom += 2.0;
}
const pi = s * 4.0;
console.log("LEIBNIZ=" + Math.trunc(pi * 1000000000.0));
""",
        "python": """n = 50_000_000
s = 0.0
sign = 1.0
denom = 1.0
for _ in range(n):
    s += sign / denom
    sign = -sign
    denom += 2.0
pi = s * 4.0
print(f"LEIBNIZ={int(pi * 1_000_000_000.0)}")
""",
    },

    # -------------------------------------------------------------------------
    # 2. CLBG n-body: 5-body Solar System symplectic integrator (1,000,000 steps)
    # -------------------------------------------------------------------------
    "nbody": {
        "title": "N-Body Solar System (1M steps, CLBG)",
        "origin": "CLBG (n-body)",
        "spar": """allow stdout

pure fn energy(x: [float], y: [float], z: [float], vx: [float], vy: [float], vz: [float], m: [float]) float {
    e = 0.0
    for i in 0..5 {
        e = e + (0.5 * m[i] * (((vx[i] * vx[i]) + (vy[i] * vy[i])) + (vz[i] * vz[i])))
        for j in (i + 1)..5 {
            dx = x[i] - x[j]
            dy = y[i] - y[j]
            dz = z[i] - z[j]
            dist = f64_sqrt(((dx * dx) + (dy * dy)) + (dz * dz))
            e = e - ((m[i] * m[j]) / dist)
        }
    }
    return e
}

run {
    pi = 3.141592653589793
    sm = 4.0 * pi * pi
    dy = 365.24

    x = [0.0, 4.84143144246472090, 8.34336671824457987, 12.8943695621391310, 15.3796971148509165]
    y = [0.0, -1.16032004402742839, 4.12479856412430479, -15.1111514016986312, -25.9193146099879641]
    z = [0.0, -0.103622044471123109, -0.403523417114321381, -0.223307578892655734, 0.179258772950371181]
    vx = [0.0, 1.66007664274403694e-03 * dy, -2.76742510726862411e-03 * dy, 2.96460137564761618e-03 * dy, 2.68067772490389322e-03 * dy]
    vy = [0.0, 7.69901118419740425e-03 * dy, 4.99852801234917238e-03 * dy, 2.37847173959480950e-03 * dy, 1.62824170038242295e-03 * dy]
    vz = [0.0, -6.90460016972063023e-05 * dy, 2.30417297573763929e-05 * dy, -2.96589568540237556e-05 * dy, -9.51592254519715870e-05 * dy]
    m = [sm, 9.54791938424326609e-04 * sm, 2.85885980666130812e-04 * sm, 4.36624404335156298e-05 * sm, 5.15138902046611451e-05 * sm]

    px = 0.0
    py = 0.0
    pz = 0.0
    for i in 0..5 {
        px = px + (vx[i] * m[i])
        py = py + (vy[i] * m[i])
        pz = pz + (vz[i] * m[i])
    }
    vx[0] = (0.0 - px) / sm
    vy[0] = (0.0 - py) / sm
    vz[0] = (0.0 - pz) / sm

    e0 = energy(x, y, z, vx, vy, vz, m)
    dt = 0.01
    for _step in 0..1000000 {
        for i in 0..5 {
            xi = x[i]
            yi = y[i]
            zi = z[i]
            vxi = vx[i]
            vyi = vy[i]
            vzi = vz[i]
            mi = m[i]
            for j in (i + 1)..5 {
                dx = xi - x[j]
                dy2 = yi - y[j]
                dz = zi - z[j]
                d2 = ((dx * dx) + (dy2 * dy2)) + (dz * dz)
                mag = dt / (d2 * f64_sqrt(d2))
                mj_mag = m[j] * mag
                mi_mag = mi * mag
                vxi = vxi - (dx * mj_mag)
                vyi = vyi - (dy2 * mj_mag)
                vzi = vzi - (dz * mj_mag)
                vx[j] = vx[j] + (dx * mi_mag)
                vy[j] = vy[j] + (dy2 * mi_mag)
                vz[j] = vz[j] + (dz * mi_mag)
            }
            vx[i] = vxi
            vy[i] = vyi
            vz[i] = vzi
        }
        for i in 0..5 {
            x[i] = x[i] + (dt * vx[i])
            y[i] = y[i] + (dt * vy[i])
            z[i] = z[i] + (dt * vz[i])
        }
    }
    e1 = energy(x, y, z, vx, vy, vz, m)
    c0 = (e0 * 100000000.0) as int
    c1 = (e1 * 100000000.0) as int
    print("NBODY={c0}|{c1}")
}
""",
        "c": """#include <math.h>
#include <stdio.h>
static double energy(double *x, double *y, double *z, double *vx, double *vy, double *vz, double *m) {
    double e = 0.0;
    for (int i = 0; i < 5; i++) {
        e += 0.5 * m[i] * (vx[i]*vx[i] + vy[i]*vy[i] + vz[i]*vz[i]);
        for (int j = i + 1; j < 5; j++) {
            double dx = x[i]-x[j], dy = y[i]-y[j], dz = z[i]-z[j];
            e -= (m[i] * m[j]) / sqrt(dx*dx + dy*dy + dz*dz);
        }
    }
    return e;
}
int main(void) {
    const double pi = 3.141592653589793, sm = 4.0 * pi * pi, dy = 365.24;
    double x[5] = {0.0, 4.84143144246472090, 8.34336671824457987, 12.8943695621391310, 15.3796971148509165};
    double y[5] = {0.0, -1.16032004402742839, 4.12479856412430479, -15.1111514016986312, -25.9193146099879641};
    double z[5] = {0.0, -0.103622044471123109, -0.403523417114321381, -0.223307578892655734, 0.179258772950371181};
    double vx[5] = {0.0, 1.66007664274403694e-03*dy, -2.76742510726862411e-03*dy, 2.96460137564761618e-03*dy, 2.68067772490389322e-03*dy};
    double vy[5] = {0.0, 7.69901118419740425e-03*dy, 4.99852801234917238e-03*dy, 2.37847173959480950e-03*dy, 1.62824170038242295e-03*dy};
    double vz[5] = {0.0, -6.90460016972063023e-05*dy, 2.30417297573763929e-05*dy, -2.96589568540237556e-05*dy, -9.51592254519715870e-05*dy};
    double m[5] = {sm, 9.54791938424326609e-04*sm, 2.85885980666130812e-04*sm, 4.36624404335156298e-05*sm, 5.15138902046611451e-05*sm};
    double px=0, py=0, pz=0;
    for (int i=0; i<5; i++) { px+=vx[i]*m[i]; py+=vy[i]*m[i]; pz+=vz[i]*m[i]; }
    vx[0] = -px/sm; vy[0] = -py/sm; vz[0] = -pz/sm;
    double e0 = energy(x,y,z,vx,vy,vz,m);
    const double dt = 0.01;
    for (int step = 0; step < 1000000; step++) {
        for (int i = 0; i < 5; i++) {
            for (int j = i + 1; j < 5; j++) {
                double dx = x[i]-x[j], dy2 = y[i]-y[j], dz = z[i]-z[j];
                double d2 = dx*dx + dy2*dy2 + dz*dz;
                double mag = dt / (d2 * sqrt(d2));
                vx[i] -= dx * m[j] * mag; vy[i] -= dy2 * m[j] * mag; vz[i] -= dz * m[j] * mag;
                vx[j] += dx * m[i] * mag; vy[j] += dy2 * m[i] * mag; vz[j] += dz * m[i] * mag;
            }
        }
        for (int i = 0; i < 5; i++) { x[i] += dt*vx[i]; y[i] += dt*vy[i]; z[i] += dt*vz[i]; }
    }
    double e1 = energy(x,y,z,vx,vy,vz,m);
    printf("NBODY=%lld|%lld\\n", (long long)(e0*100000000.0), (long long)(e1*100000000.0));
    return 0;
}
""",
        "rust": """fn energy(x: &[f64; 5], y: &[f64; 5], z: &[f64; 5], vx: &[f64; 5], vy: &[f64; 5], vz: &[f64; 5], m: &[f64; 5]) -> f64 {
    let mut e = 0.0;
    for i in 0..5 {
        e += 0.5 * m[i] * (vx[i]*vx[i] + vy[i]*vy[i] + vz[i]*vz[i]);
        for j in (i+1)..5 {
            let (dx, dy, dz) = (x[i]-x[j], y[i]-y[j], z[i]-z[j]);
            e -= (m[i]*m[j]) / (dx*dx + dy*dy + dz*dz).sqrt();
        }
    }
    e
}
fn main() {
    let pi = 3.141592653589793_f64;
    let sm = 4.0 * pi * pi;
    let dy = 365.24_f64;
    let mut x = [0.0, 4.84143144246472090, 8.34336671824457987, 12.8943695621391310, 15.3796971148509165];
    let mut y = [0.0, -1.16032004402742839, 4.12479856412430479, -15.1111514016986312, -25.9193146099879641];
    let mut z = [0.0, -0.103622044471123109, -0.403523417114321381, -0.223307578892655734, 0.179258772950371181];
    let mut vx = [0.0, 1.66007664274403694e-03*dy, -2.76742510726862411e-03*dy, 2.96460137564761618e-03*dy, 2.68067772490389322e-03*dy];
    let mut vy = [0.0, 7.69901118419740425e-03*dy, 4.99852801234917238e-03*dy, 2.37847173959480950e-03*dy, 1.62824170038242295e-03*dy];
    let mut vz = [0.0, -6.90460016972063023e-05*dy, 2.30417297573763929e-05*dy, -2.96589568540237556e-05*dy, -9.51592254519715870e-05*dy];
    let m = [sm, 9.54791938424326609e-04*sm, 2.85885980666130812e-04*sm, 4.36624404335156298e-05*sm, 5.15138902046611451e-05*sm];
    let (mut px, mut py, mut pz) = (0.0, 0.0, 0.0);
    for i in 0..5 { px += vx[i]*m[i]; py += vy[i]*m[i]; pz += vz[i]*m[i]; }
    vx[0] = -px/sm; vy[0] = -py/sm; vz[0] = -pz/sm;
    let e0 = energy(&x,&y,&z,&vx,&vy,&vz,&m);
    let dt = 0.01_f64;
    for _ in 0..1_000_000 {
        for i in 0..5 {
            for j in (i+1)..5 {
                let (dx, dy2, dz) = (x[i]-x[j], y[i]-y[j], z[i]-z[j]);
                let d2 = dx*dx + dy2*dy2 + dz*dz;
                let mag = dt / (d2 * d2.sqrt());
                vx[i] -= dx*m[j]*mag; vy[i] -= dy2*m[j]*mag; vz[i] -= dz*m[j]*mag;
                vx[j] += dx*m[i]*mag; vy[j] += dy2*m[i]*mag; vz[j] += dz*m[i]*mag;
            }
        }
        for i in 0..5 { x[i] += dt*vx[i]; y[i] += dt*vy[i]; z[i] += dt*vz[i]; }
    }
    let e1 = energy(&x,&y,&z,&vx,&vy,&vz,&m);
    println!("NBODY={}|{}", (e0*1e8) as i64, (e1*1e8) as i64);
}
""",
        "go": """package main
import ("fmt"; "math")
func energy(x, y, z, vx, vy, vz, m *[5]float64) float64 {
    e := 0.0
    for i := 0; i < 5; i++ {
        e += 0.5 * m[i] * (vx[i]*vx[i] + vy[i]*vy[i] + vz[i]*vz[i])
        for j := i + 1; j < 5; j++ {
            dx, dy, dz := x[i]-x[j], y[i]-y[j], z[i]-z[j]
            e -= (m[i]*m[j]) / math.Sqrt(dx*dx+dy*dy+dz*dz)
        }
    }
    return e
}
func main() {
    const pi = 3.141592653589793
    sm := 4.0 * pi * pi
    dy := 365.24
    x := [5]float64{0.0, 4.84143144246472090, 8.34336671824457987, 12.8943695621391310, 15.3796971148509165}
    y := [5]float64{0.0, -1.16032004402742839, 4.12479856412430479, -15.1111514016986312, -25.9193146099879641}
    z := [5]float64{0.0, -0.103622044471123109, -0.403523417114321381, -0.223307578892655734, 0.179258772950371181}
    vx := [5]float64{0.0, 1.66007664274403694e-03*dy, -2.76742510726862411e-03*dy, 2.96460137564761618e-03*dy, 2.68067772490389322e-03*dy}
    vy := [5]float64{0.0, 7.69901118419740425e-03*dy, 4.99852801234917238e-03*dy, 2.37847173959480950e-03*dy, 1.62824170038242295e-03*dy}
    vz := [5]float64{0.0, -6.90460016972063023e-05*dy, 2.30417297573763929e-05*dy, -2.96589568540237556e-05*dy, -9.51592254519715870e-05*dy}
    m := [5]float64{sm, 9.54791938424326609e-04*sm, 2.85885980666130812e-04*sm, 4.36624404335156298e-05*sm, 5.15138902046611451e-05*sm}
    px, py, pz := 0.0, 0.0, 0.0
    for i := 0; i < 5; i++ { px += vx[i]*m[i]; py += vy[i]*m[i]; pz += vz[i]*m[i] }
    vx[0] = -px/sm; vy[0] = -py/sm; vz[0] = -pz/sm
    e0 := energy(&x,&y,&z,&vx,&vy,&vz,&m)
    const dt = 0.01
    for step := 0; step < 1000000; step++ {
        for i := 0; i < 5; i++ {
            for j := i + 1; j < 5; j++ {
                dx, dy2, dz := x[i]-x[j], y[i]-y[j], z[i]-z[j]
                d2 := dx*dx + dy2*dy2 + dz*dz
                mag := dt / (d2 * math.Sqrt(d2))
                vx[i] -= dx*m[j]*mag; vy[i] -= dy2*m[j]*mag; vz[i] -= dz*m[j]*mag
                vx[j] += dx*m[i]*mag; vy[j] += dy2*m[i]*mag; vz[j] += dz*m[i]*mag
            }
        }
        for i := 0; i < 5; i++ { x[i] += dt*vx[i]; y[i] += dt*vy[i]; z[i] += dt*vz[i] }
    }
    e1 := energy(&x,&y,&z,&vx,&vy,&vz,&m)
    fmt.Printf("NBODY=%d|%d\\n", int64(e0*1e8), int64(e1*1e8))
}
""",
        "node": """function energy(x, y, z, vx, vy, vz, m) {
  let e = 0.0;
  for (let i = 0; i < 5; i++) {
    e += 0.5 * m[i] * (vx[i]*vx[i] + vy[i]*vy[i] + vz[i]*vz[i]);
    for (let j = i + 1; j < 5; j++) {
      const dx = x[i]-x[j], dy = y[i]-y[j], dz = z[i]-z[j];
      e -= (m[i]*m[j]) / Math.sqrt(dx*dx + dy*dy + dz*dz);
    }
  }
  return e;
}
const pi = 3.141592653589793, sm = 4.0 * pi * pi, dy = 365.24;
const x = new Float64Array([0.0, 4.84143144246472090, 8.34336671824457987, 12.8943695621391310, 15.3796971148509165]);
const y = new Float64Array([0.0, -1.16032004402742839, 4.12479856412430479, -15.1111514016986312, -25.9193146099879641]);
const z = new Float64Array([0.0, -0.103622044471123109, -0.403523417114321381, -0.223307578892655734, 0.179258772950371181]);
const vx = new Float64Array([0.0, 1.66007664274403694e-03*dy, -2.76742510726862411e-03*dy, 2.96460137564761618e-03*dy, 2.68067772490389322e-03*dy]);
const vy = new Float64Array([0.0, 7.69901118419740425e-03*dy, 4.99852801234917238e-03*dy, 2.37847173959480950e-03*dy, 1.62824170038242295e-03*dy]);
const vz = new Float64Array([0.0, -6.90460016972063023e-05*dy, 2.30417297573763929e-05*dy, -2.96589568540237556e-05*dy, -9.51592254519715870e-05*dy]);
const m = new Float64Array([sm, 9.54791938424326609e-04*sm, 2.85885980666130812e-04*sm, 4.36624404335156298e-05*sm, 5.15138902046611451e-05*sm]);
let px=0, py=0, pz=0;
for (let i=0; i<5; i++) { px+=vx[i]*m[i]; py+=vy[i]*m[i]; pz+=vz[i]*m[i]; }
vx[0] = -px/sm; vy[0] = -py/sm; vz[0] = -pz/sm;
const e0 = energy(x,y,z,vx,vy,vz,m);
const dt = 0.01;
for (let step = 0; step < 1000000; step++) {
  for (let i = 0; i < 5; i++) {
    for (let j = i + 1; j < 5; j++) {
      const dx = x[i]-x[j], dy2 = y[i]-y[j], dz = z[i]-z[j];
      const d2 = dx*dx + dy2*dy2 + dz*dz;
      const mag = dt / (d2 * Math.sqrt(d2));
      vx[i] -= dx*m[j]*mag; vy[i] -= dy2*m[j]*mag; vz[i] -= dz*m[j]*mag;
      vx[j] += dx*m[i]*mag; vy[j] += dy2*m[i]*mag; vz[j] += dz*m[i]*mag;
    }
  }
  for (let i = 0; i < 5; i++) { x[i] += dt*vx[i]; y[i] += dt*vy[i]; z[i] += dt*vz[i]; }
}
const e1 = energy(x,y,z,vx,vy,vz,m);
console.log(`NBODY=${Math.trunc(e0*1e8)}|${Math.trunc(e1*1e8)}`);
""",
        "python": """import math
def energy(x, y, z, vx, vy, vz, m):
    e = 0.0
    for i in range(5):
        e += 0.5 * m[i] * (vx[i]*vx[i] + vy[i]*vy[i] + vz[i]*vz[i])
        for j in range(i + 1, 5):
            dx, dy, dz = x[i]-x[j], y[i]-y[j], z[i]-z[j]
            e -= (m[i]*m[j]) / math.sqrt(dx*dx + dy*dy + dz*dz)
    return e
pi = 3.141592653589793
sm = 4.0 * pi * pi
dy = 365.24
x = [0.0, 4.84143144246472090, 8.34336671824457987, 12.8943695621391310, 15.3796971148509165]
y = [0.0, -1.16032004402742839, 4.12479856412430479, -15.1111514016986312, -25.9193146099879641]
z = [0.0, -0.103622044471123109, -0.403523417114321381, -0.223307578892655734, 0.179258772950371181]
vx = [0.0, 1.66007664274403694e-03*dy, -2.76742510726862411e-03*dy, 2.96460137564761618e-03*dy, 2.68067772490389322e-03*dy]
vy = [0.0, 7.69901118419740425e-03*dy, 4.99852801234917238e-03*dy, 2.37847173959480950e-03*dy, 1.62824170038242295e-03*dy]
vz = [0.0, -6.90460016972063023e-05*dy, 2.30417297573763929e-05*dy, -2.96589568540237556e-05*dy, -9.51592254519715870e-05*dy]
m = [sm, 9.54791938424326609e-04*sm, 2.85885980666130812e-04*sm, 4.36624404335156298e-05*sm, 5.15138902046611451e-05*sm]
px = sum(vx[i]*m[i] for i in range(5))
py = sum(vy[i]*m[i] for i in range(5))
pz = sum(vz[i]*m[i] for i in range(5))
vx[0], vy[0], vz[0] = -px/sm, -py/sm, -pz/sm
e0 = energy(x,y,z,vx,vy,vz,m)
dt = 0.01
sqrt = math.sqrt
pairs = [(i, j) for i in range(5) for j in range(i+1, 5)]
for _ in range(1_000_000):
    for i, j in pairs:
        dx, dy2, dz = x[i]-x[j], y[i]-y[j], z[i]-z[j]
        d2 = dx*dx + dy2*dy2 + dz*dz
        mag = dt / (d2 * sqrt(d2))
        vx[i] -= dx*m[j]*mag; vy[i] -= dy2*m[j]*mag; vz[i] -= dz*m[j]*mag
        vx[j] += dx*m[i]*mag; vy[j] += dy2*m[i]*mag; vz[j] += dz*m[i]*mag
    for i in range(5):
        x[i] += dt*vx[i]; y[i] += dt*vy[i]; z[i] += dt*vz[i]
e1 = energy(x,y,z,vx,vy,vz,m)
print(f"NBODY={int(e0*1e8)}|{int(e1*1e8)}")
""",
    },

    # -------------------------------------------------------------------------
    # 3. CLBG spectral-norm: N=1000, 10 power iterations
    # -------------------------------------------------------------------------
    "spectral_norm": {
        "title": "Spectral Norm (N=1000, CLBG)",
        "origin": "CLBG (spectral-norm)",
        "spar": """allow stdout
allow alloc 4MB

pure fn eval_a(i: int, j: int) float {
    ij = i + j
    return 1.0 / ((((ij * (ij + 1)) >> 1) + i + 1) as float)
}

pure fn mult_av(n: int, v: [float], out: [float]) {
    for i in 0..n {
        s = 0.0
        for j in 0..n {
            s = s + (eval_a(i, j) * v[j])
        }
        out[i] = s
    }
}

pure fn mult_atv(n: int, v: [float], out: [float]) {
    for i in 0..n {
        s = 0.0
        for j in 0..n {
            s = s + (eval_a(j, i) * v[j])
        }
        out[i] = s
    }
}

run {
    n = 1000
    u: [float] = []
    v: [float] = []
    tmp: [float] = []
    for _i in 0..n {
        push(u, 1.0)
        push(v, 0.0)
        push(tmp, 0.0)
    }
    for _it in 0..10 {
        mult_av(n, u, tmp)
        mult_atv(n, tmp, v)
        mult_av(n, v, tmp)
        mult_atv(n, tmp, u)
    }
    vbv = 0.0
    vv = 0.0
    for i in 0..n {
        vbv = vbv + (u[i] * v[i])
        vv = vv + (v[i] * v[i])
    }
    ans = (f64_sqrt(vbv / vv) * 1000000000.0) as int
    print("SPECTRAL={ans}")
}
""",
        "c": """#include <math.h>
#include <stdio.h>
static inline double eval_a(int i, int j) {
    int ij = i + j;
    return 1.0 / (double)(((ij * (ij + 1)) >> 1) + i + 1);
}
static void mult_av(int n, const double *v, double *out) {
    for (int i = 0; i < n; i++) {
        double s = 0.0;
        for (int j = 0; j < n; j++) s += eval_a(i, j) * v[j];
        out[i] = s;
    }
}
static void mult_atv(int n, const double *v, double *out) {
    for (int i = 0; i < n; i++) {
        double s = 0.0;
        for (int j = 0; j < n; j++) s += eval_a(j, i) * v[j];
        out[i] = s;
    }
}
int main(void) {
    const int n = 1000;
    static double u[1000], v[1000], tmp[1000];
    for (int i = 0; i < n; i++) u[i] = 1.0;
    for (int it = 0; it < 10; it++) {
        mult_av(n, u, tmp); mult_atv(n, tmp, v);
        mult_av(n, v, tmp); mult_atv(n, tmp, u);
    }
    double vbv = 0.0, vv = 0.0;
    for (int i = 0; i < n; i++) { vbv += u[i]*v[i]; vv += v[i]*v[i]; }
    printf("SPECTRAL=%lld\\n", (long long)(sqrt(vbv / vv) * 1e9));
    return 0;
}
""",
        "rust": """#[inline(always)]
fn eval_a(i: usize, j: usize) -> f64 {
    let ij = i + j;
    1.0 / (((ij * (ij + 1)) >> 1) + i + 1) as f64
}
fn mult_av(v: &[f64], out: &mut [f64]) {
    let n = v.len();
    for i in 0..n {
        let mut s = 0.0;
        for j in 0..n { s += eval_a(i, j) * v[j]; }
        out[i] = s;
    }
}
fn mult_atv(v: &[f64], out: &mut [f64]) {
    let n = v.len();
    for i in 0..n {
        let mut s = 0.0;
        for j in 0..n { s += eval_a(j, i) * v[j]; }
        out[i] = s;
    }
}
fn main() {
    let n = 1000;
    let mut u = vec![1.0_f64; n];
    let mut v = vec![0.0_f64; n];
    let mut tmp = vec![0.0_f64; n];
    for _ in 0..10 {
        mult_av(&u, &mut tmp); mult_atv(&tmp, &mut v);
        mult_av(&v, &mut tmp); mult_atv(&tmp, &mut u);
    }
    let (mut vbv, mut vv) = (0.0, 0.0);
    for i in 0..n { vbv += u[i]*v[i]; vv += v[i]*v[i]; }
    println!("SPECTRAL={}", ((vbv / vv).sqrt() * 1e9) as i64);
}
""",
        "go": """package main
import ("fmt"; "math")
func evalA(i, j int) float64 {
    ij := i + j
    return 1.0 / float64(((ij*(ij+1))>>1)+i+1)
}
func multAv(v, out []float64) {
    n := len(v)
    for i := 0; i < n; i++ {
        s := 0.0
        for j := 0; j < n; j++ { s += evalA(i, j) * v[j] }
        out[i] = s
    }
}
func multAtv(v, out []float64) {
    n := len(v)
    for i := 0; i < n; i++ {
        s := 0.0
        for j := 0; j < n; j++ { s += evalA(j, i) * v[j] }
        out[i] = s
    }
}
func main() {
    const n = 1000
    u := make([]float64, n)
    v := make([]float64, n)
    tmp := make([]float64, n)
    for i := range u { u[i] = 1.0 }
    for it := 0; it < 10; it++ {
        multAv(u, tmp); multAtv(tmp, v)
        multAv(v, tmp); multAtv(tmp, u)
    }
    vbv, vv := 0.0, 0.0
    for i := 0; i < n; i++ { vbv += u[i]*v[i]; vv += v[i]*v[i] }
    fmt.Printf("SPECTRAL=%d\\n", int64(math.Sqrt(vbv/vv)*1e9))
}
""",
        "node": """const n = 1000;
function evalA(i, j) { const ij = i + j; return 1.0 / (((ij * (ij + 1)) >> 1) + i + 1); }
function multAv(v, out) {
  for (let i = 0; i < n; i++) {
    let s = 0.0;
    for (let j = 0; j < n; j++) s += evalA(i, j) * v[j];
    out[i] = s;
  }
}
function multAtv(v, out) {
  for (let i = 0; i < n; i++) {
    let s = 0.0;
    for (let j = 0; j < n; j++) s += evalA(j, i) * v[j];
    out[i] = s;
  }
}
const u = new Float64Array(n).fill(1.0);
const v = new Float64Array(n);
const tmp = new Float64Array(n);
for (let it = 0; it < 10; it++) {
  multAv(u, tmp); multAtv(tmp, v);
  multAv(v, tmp); multAtv(tmp, u);
}
let vbv = 0.0, vv = 0.0;
for (let i = 0; i < n; i++) { vbv += u[i]*v[i]; vv += v[i]*v[i]; }
console.log("SPECTRAL=" + Math.trunc(Math.sqrt(vbv / vv) * 1e9));
""",
        "python": """import math
n = 1000
def mult_av(v):
    out = [0.0] * n
    for i in range(n):
        s = 0.0
        for j in range(n):
            ij = i + j
            s += v[j] / (((ij * (ij + 1)) >> 1) + i + 1)
        out[i] = s
    return out
def mult_atv(v):
    out = [0.0] * n
    for i in range(n):
        s = 0.0
        for j in range(n):
            ij = i + j
            s += v[j] / (((ij * (ij + 1)) >> 1) + j + 1)
        out[i] = s
    return out
u = [1.0] * n
for _ in range(10):
    v = mult_atv(mult_av(u))
    u = mult_atv(mult_av(v))
vbv = sum(a * b for a, b in zip(u, v))
vv = sum(b * b for b in v)
print(f"SPECTRAL={int(math.sqrt(vbv / vv) * 1e9)}")
""",
    },

    # -------------------------------------------------------------------------
    # 4. CLBG mandelbrot (Multi-Core 8 workers): 1280x1280 bit-packed PBM
    # -------------------------------------------------------------------------
    "mandelbrot": {
        "title": "Mandelbrot 1280x1280 (8-Core, CLBG)",
        "origin": "CLBG (mandelbrot)",
        "spar": """allow stdout
allow alloc 4MB

pure fn mandel_rows(y0: int, y1: int, n: int, out: bytes) int {
    inv_n = 2.0 / (n as float)
    row_bytes = n >> 3
    chk = 0
    for y in y0..y1 {
        ci = ((y as float) * inv_n) - 1.0
        byte_acc = 0
        bit_num = 0
        row_off = y * row_bytes
        bx = 0
        for x in 0..n {
            cr = ((x as float) * inv_n) - 1.5
            zr = 0.0
            zi = 0.0
            tr = 0.0
            ti = 0.0
            escaped = 0
            for _k in 0..50 {
                zi = (2.0 * zr * zi) + ci
                zr = (tr - ti) + cr
                tr = zr * zr
                ti = zi * zi
                if (tr + ti) > 4.0 {
                    escaped = 1
                    break
                }
            }
            byte_acc = byte_acc << 1
            if escaped == 0 {
                byte_acc = byte_acc | 1
            }
            bit_num += 1
            if bit_num == 8 {
                bytes_set(out, row_off + bx, byte_acc)
                chk = chk +% (byte_acc * ((row_off + bx) + 1))
                byte_acc = 0
                bit_num = 0
                bx += 1
            }
        }
    }
    return chk
}

run {
    n = 1280
    out = bytes_zeroed((n * n) >> 3)
    s = n >> 3
    parallel {
        c0 = mandel_rows(0, s, n, out)
        c1 = mandel_rows(s, s * 2, n, out)
        c2 = mandel_rows(s * 2, s * 3, n, out)
        c3 = mandel_rows(s * 3, s * 4, n, out)
        c4 = mandel_rows(s * 4, s * 5, n, out)
        c5 = mandel_rows(s * 5, s * 6, n, out)
        c6 = mandel_rows(s * 6, s * 7, n, out)
        c7 = mandel_rows(s * 7, n, n, out)
    }
    tot = (((c0 +% c1) +% (c2 +% c3)) +% ((c4 +% c5) +% (c6 +% c7))) & 0x7FFFFFFF
    print("MANDEL={tot}")
}
""",
        "c": """#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#define N 1280
static uint8_t out[(N * N) >> 3];
typedef struct { int y0, y1; uint64_t chk; } Task;
static void *worker(void *arg) {
    Task *t = (Task *)arg;
    const double inv_n = 2.0 / (double)N;
    const int row_bytes = N >> 3;
    uint64_t chk = 0;
    for (int y = t->y0; y < t->y1; y++) {
        double ci = (double)y * inv_n - 1.0;
        int byte_acc = 0, bit_num = 0, row_off = y * row_bytes, bx = 0;
        for (int x = 0; x < N; x++) {
            double cr = (double)x * inv_n - 1.5, zr = 0, zi = 0, tr = 0, ti = 0;
            int escaped = 0;
            for (int k = 0; k < 50; k++) {
                zi = 2.0 * zr * zi + ci;
                zr = tr - ti + cr;
                tr = zr * zr; ti = zi * zi;
                if (tr + ti > 4.0) { escaped = 1; break; }
            }
            byte_acc = (byte_acc << 1) | (escaped == 0 ? 1 : 0);
            if (++bit_num == 8) {
                out[row_off + bx] = (uint8_t)byte_acc;
                chk += (uint64_t)byte_acc * (uint64_t)(row_off + bx + 1);
                byte_acc = 0; bit_num = 0; bx++;
            }
        }
    }
    t->chk = chk;
    return NULL;
}
int main(void) {
    pthread_t th[8];
    Task tasks[8];
    int s = N / 8;
    for (int i = 0; i < 8; i++) {
        tasks[i].y0 = i * s; tasks[i].y1 = (i + 1) * s; tasks[i].chk = 0;
        pthread_create(&th[i], NULL, worker, &tasks[i]);
    }
    uint64_t tot = 0;
    for (int i = 0; i < 8; i++) { pthread_join(th[i], NULL); tot += tasks[i].chk; }
    printf("MANDEL=%llu\\n", (unsigned long long)(tot & 0x7FFFFFFFULL));
    return 0;
}
""",
        "rust": """use std::thread;
const N: usize = 1280;
fn mandel_rows(y0: usize, y1: usize, out: &mut [u8]) -> u64 {
    let inv_n = 2.0 / N as f64;
    let row_bytes = N >> 3;
    let mut chk: u64 = 0;
    for y in y0..y1 {
        let ci = y as f64 * inv_n - 1.0;
        let mut byte_acc: u8 = 0;
        let mut bit_num = 0;
        let local_off = (y - y0) * row_bytes;
        let global_off = y * row_bytes;
        let mut bx = 0;
        for x in 0..N {
            let cr = x as f64 * inv_n - 1.5;
            let (mut zr, mut zi, mut tr, mut ti) = (0.0, 0.0, 0.0, 0.0);
            let mut escaped = false;
            for _ in 0..50 {
                zi = 2.0 * zr * zi + ci;
                zr = tr - ti + cr;
                tr = zr * zr; ti = zi * zi;
                if tr + ti > 4.0 { escaped = true; break; }
            }
            byte_acc = (byte_acc << 1) | if escaped { 0 } else { 1 };
            bit_num += 1;
            if bit_num == 8 {
                out[local_off + bx] = byte_acc;
                chk = chk.wrapping_add(byte_acc as u64 * (global_off + bx + 1) as u64);
                byte_acc = 0; bit_num = 0; bx += 1;
            }
        }
    }
    chk
}
fn main() {
    let mut buf = vec![0u8; (N * N) >> 3];
    let chunk_bytes = ((N / 8) * N) >> 3;
    let mut tot: u64 = 0;
    thread::scope(|s| {
        let mut handles = Vec::new();
        for (i, slice) in buf.chunks_mut(chunk_bytes).enumerate() {
            let y0 = i * (N / 8);
            let y1 = y0 + (N / 8);
            handles.push(s.spawn(move || mandel_rows(y0, y1, slice)));
        }
        for h in handles { tot = tot.wrapping_add(h.join().unwrap()); }
    });
    println!("MANDEL={}", tot & 0x7FFFFFFF);
}
""",
        "go": """package main
import ("fmt"; "sync")
const N = 1280
func main() {
    out := make([]byte, (N*N)>>3)
    var wg sync.WaitGroup
    chks := make([]uint64, 8)
    s := N / 8
    invN := 2.0 / float64(N)
    rowBytes := N >> 3
    for w := 0; w < 8; w++ {
        wg.Add(1)
        go func(id int) {
            defer wg.Done()
            y0, y1 := id*s, (id+1)*s
            var chk uint64
            for y := y0; y < y1; y++ {
                ci := float64(y)*invN - 1.0
                byteAcc, bitNum, rowOff, bx := 0, 0, y*rowBytes, 0
                for x := 0; x < N; x++ {
                    cr := float64(x)*invN - 1.5
                    zr, zi, tr, ti := 0.0, 0.0, 0.0, 0.0
                    escaped := false
                    for k := 0; k < 50; k++ {
                        zi = 2.0*zr*zi + ci
                        zr = tr - ti + cr
                        tr = zr * zr; ti = zi * zi
                        if tr+ti > 4.0 { escaped = true; break }
                    }
                    byteAcc <<= 1
                    if !escaped { byteAcc |= 1 }
                    bitNum++
                    if bitNum == 8 {
                        out[rowOff+bx] = byte(byteAcc)
                        chk += uint64(byteAcc) * uint64(rowOff+bx+1)
                        byteAcc, bitNum = 0, 0
                        bx++
                    }
                }
            }
            chks[id] = chk
        }(w)
    }
    wg.Wait()
    var tot uint64
    for _, c := range chks { tot += c }
    fmt.Printf("MANDEL=%d\\n", tot&0x7FFFFFFF)
}
""",
        "node": """const N = 1280;
const invN = 2.0 / N;
const rowBytes = N >> 3;
const out = new Uint8Array((N * N) >> 3);
let chk = 0n;
for (let y = 0; y < N; y++) {
  const ci = y * invN - 1.0;
  let byteAcc = 0, bitNum = 0, rowOff = y * rowBytes, bx = 0;
  for (let x = 0; x < N; x++) {
    const cr = x * invN - 1.5;
    let zr = 0.0, zi = 0.0, tr = 0.0, ti = 0.0, escaped = 0;
    for (let k = 0; k < 50; k++) {
      zi = 2.0 * zr * zi + ci;
      zr = tr - ti + cr;
      tr = zr * zr; ti = zi * zi;
      if (tr + ti > 4.0) { escaped = 1; break; }
    }
    byteAcc = (byteAcc << 1) | (escaped === 0 ? 1 : 0);
    bitNum++;
    if (bitNum === 8) {
      out[rowOff + bx] = byteAcc;
      chk += BigInt(byteAcc) * BigInt(rowOff + bx + 1);
      byteAcc = 0; bitNum = 0; bx++;
    }
  }
}
console.log("MANDEL=" + (chk & 0x7FFFFFFFn).toString());
""",
        "python": """N = 1280
inv_n = 2.0 / N
row_bytes = N >> 3
out = bytearray((N * N) >> 3)
chk = 0
for y in range(N):
    ci = y * inv_n - 1.0
    byte_acc = 0
    bit_num = 0
    row_off = y * row_bytes
    bx = 0
    for x in range(N):
        cr = x * inv_n - 1.5
        zr = zi = tr = ti = 0.0
        escaped = 0
        for _ in range(50):
            zi = 2.0 * zr * zi + ci
            zr = tr - ti + cr
            tr = zr * zr
            ti = zi * zi
            if tr + ti > 4.0:
                escaped = 1
                break
        byte_acc = (byte_acc << 1) | (0 if escaped else 1)
        bit_num += 1
        if bit_num == 8:
            out[row_off + bx] = byte_acc
            chk += byte_acc * (row_off + bx + 1)
            byte_acc = 0
            bit_num = 0
            bx += 1
print(f"MANDEL={chk & 0x7FFFFFFF}")
""",
    },

    # -------------------------------------------------------------------------
    # 5. CLBG binary-trees: depth 4..14 + stretch=15 (arena vs malloc/Box/GC)
    # -------------------------------------------------------------------------
    "binary_trees": {
        "title": "Binary Trees (depth 14, CLBG)",
        "origin": "CLBG (binary-trees)",
        "spar": """allow stdout
allow alloc 16MB

pure fn make_tree(depth: int, left: [int], right: [int], cursor: [int]) int {
    id = cursor[0]
    ints_set(cursor, 0, id + 1)
    if depth <= 0 {
        ints_set(left, id, -1)
        ints_set(right, id, -1)
        return id
    }
    l = make_tree(depth - 1, left, right, cursor)
    r = make_tree(depth - 1, left, right, cursor)
    ints_set(left, id, l)
    ints_set(right, id, r)
    return id
}

pure fn check_tree(id: int, left: [int], right: [int]) int {
    l = left[id]
    if l < 0 { return 1 }
    return (1 + check_tree(l, left, right)) + check_tree(right[id], left, right)
}

run {
    min_d = 4
    max_d = 14
    stretch_d = max_d + 1
    stretch_chk = 0
    arena 2097152 {
        cap_s = (1 << (stretch_d + 1)) + 4
        ls = ints_new(cap_s)
        rs = ints_new(cap_s)
        cs = ints_new(1)
        root_s = make_tree(stretch_d, ls, rs, cs)
        stretch_chk = check_tree(root_s, ls, rs)
    }

    cap_ll = (1 << (max_d + 1)) + 4
    ll_l = ints_new(cap_ll)
    ll_r = ints_new(cap_ll)
    ll_c = ints_new(1)
    ll_root = make_tree(max_d, ll_l, ll_r, ll_c)

    total = stretch_chk
    d = min_d
    arena 2097152 {
        for d <= max_d {
            iters = 1 << ((max_d - d) + min_d)
            chk = 0
            cap_d = (1 << (d + 1)) + 4
            for _i in 0..iters {
                arena_reset()
                ld = ints_new(cap_d)
                rd = ints_new(cap_d)
                cd = ints_new(1)
                rt = make_tree(d, ld, rd, cd)
                chk += check_tree(rt, ld, rd)
            }
            total += chk
            d += 2
        }
    }
    ll_chk = check_tree(ll_root, ll_l, ll_r)
    print("BTREES={stretch_chk}|{total}|{ll_chk}")
}
""",
        "c": """#include <stdio.h>
#include <stdlib.h>
typedef struct Node { struct Node *l, *r; } Node;
static Node *make_tree(int d) {
    Node *n = (Node *)malloc(sizeof(Node));
    if (d <= 0) { n->l = n->r = NULL; return n; }
    n->l = make_tree(d - 1);
    n->r = make_tree(d - 1);
    return n;
}
static long check_tree(const Node *n) {
    if (!n->l) return 1;
    return 1 + check_tree(n->l) + check_tree(n->r);
}
static void free_tree(Node *n) {
    if (n->l) { free_tree(n->l); free_tree(n->r); }
    free(n);
}
int main(void) {
    const int min_d = 4, max_d = 14, stretch_d = max_d + 1;
    Node *st = make_tree(stretch_d);
    long stretch_chk = check_tree(st);
    free_tree(st);
    Node *ll = make_tree(max_d);
    long total = stretch_chk;
    for (int d = min_d; d <= max_d; d += 2) {
        int iters = 1 << (max_d - d + min_d);
        long chk = 0;
        for (int i = 0; i < iters; i++) {
            Node *t = make_tree(d);
            chk += check_tree(t);
            free_tree(t);
        }
        total += chk;
    }
    long ll_chk = check_tree(ll);
    free_tree(ll);
    printf("BTREES=%ld|%ld|%ld\\n", stretch_chk, total, ll_chk);
    return 0;
}
""",
        "rust": """struct Node { l: Option<Box<Node>>, r: Option<Box<Node>> }
fn make_tree(d: i32) -> Box<Node> {
    if d <= 0 { Box::new(Node { l: None, r: None }) }
    else { Box::new(Node { l: Some(make_tree(d - 1)), r: Some(make_tree(d - 1)) }) }
}
fn check_tree(n: &Node) -> i64 {
    match (&n.l, &n.r) {
        (Some(l), Some(r)) => 1 + check_tree(l) + check_tree(r),
        _ => 1,
    }
}
fn main() {
    let (min_d, max_d) = (4, 14);
    let stretch_chk = check_tree(&make_tree(max_d + 1));
    let ll = make_tree(max_d);
    let mut total = stretch_chk;
    let mut d = min_d;
    while d <= max_d {
        let iters = 1 << (max_d - d + min_d);
        let mut chk = 0;
        for _ in 0..iters { chk += check_tree(&make_tree(d)); }
        total += chk;
        d += 2;
    }
    let ll_chk = check_tree(&ll);
    println!("BTREES={}|{}|{}", stretch_chk, total, ll_chk);
}
""",
        "go": """package main
import "fmt"
type Node struct { l, r *Node }
func makeTree(d int) *Node {
    if d <= 0 { return &Node{} }
    return &Node{l: makeTree(d - 1), r: makeTree(d - 1)}
}
func checkTree(n *Node) int64 {
    if n.l == nil { return 1 }
    return 1 + checkTree(n.l) + checkTree(n.r)
}
func main() {
    const minD, maxD = 4, 14
    stretchChk := checkTree(makeTree(maxD + 1))
    ll := makeTree(maxD)
    total := stretchChk
    for d := minD; d <= maxD; d += 2 {
        iters := 1 << (maxD - d + minD)
        var chk int64
        for i := 0; i < iters; i++ { chk += checkTree(makeTree(d)) }
        total += chk
    }
    llChk := checkTree(ll)
    fmt.Printf("BTREES=%d|%d|%d\\n", stretchChk, total, llChk)
}
""",
        "node": """function makeTree(d) {
  if (d <= 0) return { l: null, r: null };
  return { l: makeTree(d - 1), r: makeTree(d - 1) };
}
function checkTree(n) {
  if (n.l === null) return 1;
  return 1 + checkTree(n.l) + checkTree(n.r);
}
const minD = 4, maxD = 14;
const stretchChk = checkTree(makeTree(maxD + 1));
const ll = makeTree(maxD);
let total = stretchChk;
for (let d = minD; d <= maxD; d += 2) {
  const iters = 1 << (maxD - d + minD);
  let chk = 0;
  for (let i = 0; i < iters; i++) chk += checkTree(makeTree(d));
  total += chk;
}
console.log(`BTREES=${stretchChk}|${total}|${checkTree(ll)}`);
""",
        "python": """def make_tree(d):
    if d <= 0:
        return (None, None)
    return (make_tree(d - 1), make_tree(d - 1))
def check_tree(n):
    l, r = n
    if l is None:
        return 1
    return 1 + check_tree(l) + check_tree(r)
min_d, max_d = 4, 14
stretch_chk = check_tree(make_tree(max_d + 1))
ll = make_tree(max_d)
total = stretch_chk
for d in range(min_d, max_d + 1, 2):
    iters = 1 << (max_d - d + min_d)
    chk = 0
    for _ in range(iters):
        chk += check_tree(make_tree(d))
    total += chk
print(f"BTREES={stretch_chk}|{total}|{check_tree(ll)}")
""",
    },

    # -------------------------------------------------------------------------
    # 6. CLBG fannkuch-redux: N=9 (362,880 permutations)
    # -------------------------------------------------------------------------
    "fannkuch_redux": {
        "title": "Fannkuch-Redux (N=9, CLBG)",
        "origin": "CLBG (fannkuch-redux)",
        "spar": """allow stdout
allow alloc 4MB

run {
    n = 9
    perm = ints_new(n)
    perm1 = ints_new(n)
    count = ints_new(n)
    for i in 0..n {
        ints_set(perm1, i, i)
    }
    max_flips = 0
    checksum = 0
    r = n
    sign = 1
    for {
        for r != 1 {
            ints_set(count, r - 1, r)
            r -= 1
        }
        p0 = perm1[0]
        if p0 != 0 {
            for i in 0..n {
                ints_set(perm, i, perm1[i])
            }
            flips = 0
            k = perm[0]
            for k != 0 {
                lo = 0
                hi = k
                for lo < hi {
                    t = perm[lo]
                    ints_set(perm, lo, perm[hi])
                    ints_set(perm, hi, t)
                    lo += 1
                    hi -= 1
                }
                flips += 1
                k = perm[0]
            }
            if flips > max_flips { max_flips = flips }
            if sign == 1 { checksum += flips }
            else { checksum -= flips }
        }
        if sign == 1 {
            t = perm1[0]
            ints_set(perm1, 0, perm1[1])
            ints_set(perm1, 1, t)
            sign = 0
        } else {
            t = perm1[1]
            ints_set(perm1, 1, perm1[2])
            ints_set(perm1, 2, t)
            sign = 1
            done = 1
            for i in 2..n {
                if count[i] > 1 {
                    ints_set(count, i, count[i] - 1)
                    r = i
                    done = 0
                    break
                }
                if i == (n - 1) {
                    done = 1
                    break
                }
                ints_set(count, i, i + 1)
                t0 = perm1[0]
                for j in 0..(i + 1) {
                    ints_set(perm1, j, perm1[j + 1])
                }
                ints_set(perm1, i + 1, t0)
            }
            if done == 1 { break }
        }
    }
    print("FANNKUCH={checksum}|{max_flips}")
}
""",
        "c": """#include <stdio.h>
int main(void) {
    const int n = 9;
    int perm[9], perm1[9], count[9];
    for (int i = 0; i < n; i++) perm1[i] = i;
    int max_flips = 0, checksum = 0, r = n, sign = 1;
    for (;;) {
        while (r != 1) { count[r - 1] = r; r--; }
        if (perm1[0] != 0) {
            for (int i = 0; i < n; i++) perm[i] = perm1[i];
            int flips = 0, k = perm[0];
            while (k != 0) {
                for (int lo = 0, hi = k; lo < hi; lo++, hi--) {
                    int t = perm[lo]; perm[lo] = perm[hi]; perm[hi] = t;
                }
                flips++;
                k = perm[0];
            }
            if (flips > max_flips) max_flips = flips;
            checksum += sign ? flips : -flips;
        }
        if (sign) {
            int t = perm1[0]; perm1[0] = perm1[1]; perm1[1] = t;
            sign = 0;
        } else {
            int t = perm1[1]; perm1[1] = perm1[2]; perm1[2] = t;
            sign = 1;
            int done = 1;
            for (int i = 2; i < n; i++) {
                if (count[i] > 1) { count[i]--; r = i; done = 0; break; }
                if (i == n - 1) { done = 1; break; }
                count[i] = i + 1;
                int t0 = perm1[0];
                for (int j = 0; j <= i; j++) perm1[j] = perm1[j + 1];
                perm1[i + 1] = t0;
            }
            if (done) break;
        }
    }
    printf("FANNKUCH=%d|%d\\n", checksum, max_flips);
    return 0;
}
""",
        "rust": """fn main() {
    const N: usize = 9;
    let mut perm = [0usize; N];
    let mut perm1 = [0usize; N];
    let mut count = [0usize; N];
    for i in 0..N { perm1[i] = i; }
    let (mut max_flips, mut checksum, mut r, mut sign) = (0i32, 0i32, N, true);
    loop {
        while r != 1 { count[r - 1] = r; r -= 1; }
        if perm1[0] != 0 {
            perm = perm1;
            let mut flips = 0;
            let mut k = perm[0];
            while k != 0 {
                let (mut lo, mut hi) = (0, k);
                while lo < hi { perm.swap(lo, hi); lo += 1; hi -= 1; }
                flips += 1;
                k = perm[0];
            }
            if flips > max_flips { max_flips = flips; }
            checksum += if sign { flips } else { -flips };
        }
        if sign {
            perm1.swap(0, 1);
            sign = false;
        } else {
            perm1.swap(1, 2);
            sign = true;
            let mut done = true;
            for i in 2..N {
                if count[i] > 1 { count[i] -= 1; r = i; done = false; break; }
                if i == N - 1 { done = true; break; }
                count[i] = i + 1;
                let t0 = perm1[0];
                for j in 0..=i { perm1[j] = perm1[j + 1]; }
                perm1[i + 1] = t0;
            }
            if done { break; }
        }
    }
    println!("FANNKUCH={}|{}", checksum, max_flips);
}
""",
        "go": """package main
import "fmt"
func main() {
    const n = 9
    var perm, perm1, count [n]int
    for i := 0; i < n; i++ { perm1[i] = i }
    maxFlips, checksum, r, sign := 0, 0, n, true
    for {
        for r != 1 { count[r-1] = r; r-- }
        if perm1[0] != 0 {
            perm = perm1
            flips := 0
            for k := perm[0]; k != 0; k = perm[0] {
                for lo, hi := 0, k; lo < hi; lo, hi = lo+1, hi-1 {
                    perm[lo], perm[hi] = perm[hi], perm[lo]
                }
                flips++
            }
            if flips > maxFlips { maxFlips = flips }
            if sign { checksum += flips } else { checksum -= flips }
        }
        if sign {
            perm1[0], perm1[1] = perm1[1], perm1[0]
            sign = false
        } else {
            perm1[1], perm1[2] = perm1[2], perm1[1]
            sign = true
            done := true
            for i := 2; i < n; i++ {
                if count[i] > 1 { count[i]--; r = i; done = false; break }
                if i == n-1 { done = true; break }
                count[i] = i + 1
                t0 := perm1[0]
                for j := 0; j <= i; j++ { perm1[j] = perm1[j+1] }
                perm1[i+1] = t0
            }
            if done { break }
        }
    }
    fmt.Printf("FANNKUCH=%d|%d\\n", checksum, maxFlips)
}
""",
        "node": """const n = 9;
const perm = new Int32Array(n), perm1 = new Int32Array(n), count = new Int32Array(n);
for (let i = 0; i < n; i++) perm1[i] = i;
let maxFlips = 0, checksum = 0, r = n, sign = 1;
for (;;) {
  while (r !== 1) { count[r - 1] = r; r--; }
  if (perm1[0] !== 0) {
    perm.set(perm1);
    let flips = 0, k = perm[0];
    while (k !== 0) {
      for (let lo = 0, hi = k; lo < hi; lo++, hi--) {
        const t = perm[lo]; perm[lo] = perm[hi]; perm[hi] = t;
      }
      flips++;
      k = perm[0];
    }
    if (flips > maxFlips) maxFlips = flips;
    checksum += sign ? flips : -flips;
  }
  if (sign) {
    const t = perm1[0]; perm1[0] = perm1[1]; perm1[1] = t;
    sign = 0;
  } else {
    const t = perm1[1]; perm1[1] = perm1[2]; perm1[2] = t;
    sign = 1;
    let done = 1;
    for (let i = 2; i < n; i++) {
      if (count[i] > 1) { count[i]--; r = i; done = 0; break; }
      if (i === n - 1) { done = 1; break; }
      count[i] = i + 1;
      const t0 = perm1[0];
      for (let j = 0; j <= i; j++) perm1[j] = perm1[j + 1];
      perm1[i + 1] = t0;
    }
    if (done) break;
  }
}
console.log(`FANNKUCH=${checksum}|${maxFlips}`);
""",
        "python": """n = 9
perm1 = list(range(n))
count = [0] * n
max_flips = 0
checksum = 0
r = n
sign = 1
while True:
    while r != 1:
        count[r - 1] = r
        r -= 1
    if perm1[0] != 0:
        perm = perm1[:]
        flips = 0
        k = perm[0]
        while k != 0:
            perm[:k + 1] = perm[k::-1]
            flips += 1
            k = perm[0]
        if flips > max_flips:
            max_flips = flips
        checksum += flips if sign else -flips
    if sign:
        perm1[0], perm1[1] = perm1[1], perm1[0]
        sign = 0
    else:
        perm1[1], perm1[2] = perm1[2], perm1[1]
        sign = 1
        done = True
        for i in range(2, n):
            if count[i] > 1:
                count[i] -= 1
                r = i
                done = False
                break
            if i == n - 1:
                done = True
                break
            count[i] = i + 1
            t0 = perm1[0]
            perm1[0:i + 1] = perm1[1:i + 2]
            perm1[i + 1] = t0
        if done:
            break
print(f"FANNKUCH={checksum}|{max_flips}")
""",
    },

    # -------------------------------------------------------------------------
    # 7. CLBG k-nucleotide: 200K-bp DNA 1..4-mer {str: int} map frequency counts
    # -------------------------------------------------------------------------
    "knucleotide": {
        "title": "K-Nucleotide 200K-bp (CLBG)",
        "origin": "CLBG (k-nucleotide)",
        "spar": """allow stdout
allow alloc 32MB

run {
    n = 200000
    dna_b = bytes_zeroed(n)
    st = 42
    for i in 0..n {
        st = ((st *% 1103515245) +% 12345) & 0x7FFFFFFF
        b = (st >> 16) & 3
        ch = 65
        if b == 1 { ch = 67 }
        elif b == 2 { ch = 71 }
        elif b == 3 { ch = 84 }
        bytes_set(dna_b, i, ch)
    }
    dna = str_slice(dna_b, 0, n)
    c_a = 0
    c_ggt = 0
    c_ggta = 0
    tot_keys = 0
    arena 16777216 {
        for k in 1..5 {
            arena_reset()
            m: {str: int} = {}
            lim = (n - k) + 1
            for i in 0..lim {
                sub = str_slice(dna, i, i + k)
                m[sub] = (m[sub] or 0) + 1
            }
            tot_keys += len(m)
            if k == 1 { c_a = m["A"] or 0 }
            elif k == 3 { c_ggt = m["GGT"] or 0 }
            elif k == 4 { c_ggta = m["GGTA"] or 0 }
        }
    }
    print("KNUC={c_a}|{c_ggt}|{c_ggta}|{tot_keys}")
}
""",
        "c": """#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define N 200000
#define CAP 1024
typedef struct { uint32_t key; int val; int used; } Ent;
static int count_k(const char *dna, int k, uint32_t probe, int *out_keys) {
    Ent tab[CAP];
    memset(tab, 0, sizeof(tab));
    int keys = 0;
    for (int i = 0; i <= N - k; i++) {
        uint32_t h = 0;
        for (int j = 0; j < k; j++) h = (h << 8) | (uint8_t)dna[i + j];
        uint32_t idx = (h * 2654435761u) & (CAP - 1);
        while (tab[idx].used && tab[idx].key != h) idx = (idx + 1) & (CAP - 1);
        if (!tab[idx].used) { tab[idx].used = 1; tab[idx].key = h; tab[idx].val = 1; keys++; }
        else tab[idx].val++;
    }
    *out_keys = keys;
    uint32_t idx = (probe * 2654435761u) & (CAP - 1);
    while (tab[idx].used && tab[idx].key != probe) idx = (idx + 1) & (CAP - 1);
    return tab[idx].used ? tab[idx].val : 0;
}
int main(void) {
    static char dna[N + 1];
    uint32_t st = 42;
    const char bases[4] = {'A','C','G','T'};
    for (int i = 0; i < N; i++) {
        st = (st * 1103515245u + 12345u) & 0x7FFFFFFFu;
        dna[i] = bases[(st >> 16) & 3];
    }
    int k1, k2, k3, k4;
    int c_a = count_k(dna, 1, 'A', &k1);
    count_k(dna, 2, 0, &k2);
    int c_ggt = count_k(dna, 3, ('G'<<16)|('G'<<8)|'T', &k3);
    int c_ggta = count_k(dna, 4, ('G'<<24)|('G'<<16)|('T'<<8)|'A', &k4);
    printf("KNUC=%d|%d|%d|%d\\n", c_a, c_ggt, c_ggta, k1 + k2 + k3 + k4);
    return 0;
}
""",
        "rust": """use std::collections::HashMap;
fn main() {
    const N: usize = 200_000;
    let mut dna = vec![0u8; N];
    let mut st: u32 = 42;
    let bases = [b'A', b'C', b'G', b'T'];
    for i in 0..N {
        st = st.wrapping_mul(1103515245).wrapping_add(12345) & 0x7FFFFFFF;
        dna[i] = bases[((st >> 16) & 3) as usize];
    }
    let s = std::str::from_utf8(&dna).unwrap();
    let (mut c_a, mut c_ggt, mut c_ggta, mut tot_keys) = (0usize, 0usize, 0usize, 0usize);
    for k in 1..=4 {
        let mut m: HashMap<&str, usize> = HashMap::new();
        for i in 0..=(N - k) {
            *m.entry(&s[i..i + k]).or_insert(0) += 1;
        }
        tot_keys += m.len();
        if k == 1 { c_a = *m.get("A").unwrap_or(&0); }
        else if k == 3 { c_ggt = *m.get("GGT").unwrap_or(&0); }
        else if k == 4 { c_ggta = *m.get("GGTA").unwrap_or(&0); }
    }
    println!("KNUC={}|{}|{}|{}", c_a, c_ggt, c_ggta, tot_keys);
}
""",
        "go": """package main
import "fmt"
func main() {
    const n = 200000
    buf := make([]byte, n)
    var st uint32 = 42
    bases := [4]byte{'A', 'C', 'G', 'T'}
    for i := 0; i < n; i++ {
        st = (st*1103515245 + 12345) & 0x7FFFFFFF
        buf[i] = bases[(st>>16)&3]
    }
    dna := string(buf)
    cA, cGGT, cGGTA, totKeys := 0, 0, 0, 0
    for k := 1; k <= 4; k++ {
        m := make(map[string]int, 256)
        lim := n - k + 1
        for i := 0; i < lim; i++ {
            m[dna[i:i+k]]++
        }
        totKeys += len(m)
        if k == 1 { cA = m["A"] } else if k == 3 { cGGT = m["GGT"] } else if k == 4 { cGGTA = m["GGTA"] }
    }
    fmt.Printf("KNUC=%d|%d|%d|%d\\n", cA, cGGT, cGGTA, totKeys)
}
""",
        "node": """const n = 200000;
const bases = ['A', 'C', 'G', 'T'];
const arr = new Array(n);
let st = 42;
for (let i = 0; i < n; i++) {
  st = (Math.imul(st, 1103515245) + 12345) & 0x7FFFFFFF;
  arr[i] = bases[(st >>> 16) & 3];
}
const dna = arr.join('');
let cA = 0, cGGT = 0, cGGTA = 0, totKeys = 0;
for (let k = 1; k <= 4; k++) {
  const m = new Map();
  const lim = n - k + 1;
  for (let i = 0; i < lim; i++) {
    const sub = dna.slice(i, i + k);
    m.set(sub, (m.get(sub) || 0) + 1);
  }
  totKeys += m.size;
  if (k === 1) cA = m.get('A') || 0;
  else if (k === 3) cGGT = m.get('GGT') || 0;
  else if (k === 4) cGGTA = m.get('GGTA') || 0;
}
console.log(`KNUC=${cA}|${cGGT}|${cGGTA}|${totKeys}`);
""",
        "python": """n = 200_000
bases = b"ACGT"
buf = bytearray(n)
st = 42
for i in range(n):
    st = (st * 1103515245 + 12345) & 0x7FFFFFFF
    buf[i] = bases[(st >> 16) & 3]
dna = buf.decode("ascii")
c_a = c_ggt = c_ggta = tot_keys = 0
for k in range(1, 5):
    m = {}
    for i in range(n - k + 1):
        sub = dna[i:i + k]
        m[sub] = m.get(sub, 0) + 1
    tot_keys += len(m)
    if k == 1: c_a = m.get("A", 0)
    elif k == 3: c_ggt = m.get("GGT", 0)
    elif k == 4: c_ggta = m.get("GGTA", 0)
print(f"KNUC={c_a}|{c_ggt}|{c_ggta}|{tot_keys}")
""",
    },

    # -------------------------------------------------------------------------
    # 8. kostya/benchmarks: Brainfuck VM (~20M BF ops: nested counter + ASCII emit)
    # -------------------------------------------------------------------------
    "brainfuck": {
        "title": "Brainfuck VM (8.6M ops, kostya)",
        "origin": "kostya/benchmarks",
        # BF program: 100 * (100 * (250 inner ops) + output byte) ~= 20M BF ops, 100 output bytes
        "spar": """allow stdout
allow alloc 4MB

run {
    # Outer=100, Mid=200, Inner=125 -> ~20M BF instructions + 100 emitted bytes
    prog = "++++++++++++++++++++[>++++++++++<-]>[>++++++++++++++++++++++++++++++++++++++++++++++++++[>++++++++++[>++++++++++<-]>[-<+>]<[-]<-]<.-]"
    plen = len(prog)
    jumps = ints_new(plen)
    stk = ints_new(plen)
    sp = 0
    for i in 0..plen {
        c = str_byte(prog, i)
        if c == 91 {
            ints_set(stk, sp, i)
            sp += 1
        } elif c == 93 {
            sp -= 1
            j = stk[sp]
            ints_set(jumps, j, i)
            ints_set(jumps, i, j)
        }
    }
    tape = bytes_zeroed(4096)
    pc = 0
    dp = 0
    ops = 0
    out_cnt = 0
    out_hash = 2166136261
    for pc < plen {
        c = str_byte(prog, pc)
        ops += 1
        if c == 43 {
            bytes_set(tape, dp, (bytes_get(tape, dp) + 1) & 255)
        } elif c == 45 {
            bytes_set(tape, dp, (bytes_get(tape, dp) - 1) & 255)
        } elif c == 62 {
            dp += 1
        } elif c == 60 {
            dp -= 1
        } elif c == 91 {
            if bytes_get(tape, dp) == 0 {
                pc = jumps[pc]
            }
        } elif c == 93 {
            if bytes_get(tape, dp) != 0 {
                pc = jumps[pc]
            }
        } elif c == 46 {
            out_cnt += 1
            out_hash = ((out_hash ^ bytes_get(tape, dp)) *% 16777619) & 0x7FFFFFFF
        }
        pc += 1
    }
    print("BF={ops}|{out_cnt}|{out_hash}")
}
""",
        "c": """#include <stdint.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    const char *prog = "++++++++++++++++++++[>++++++++++<-]>[>++++++++++++++++++++++++++++++++++++++++++++++++++[>++++++++++[>++++++++++<-]>[-<+>]<[-]<-]<.-]";
    int plen = (int)strlen(prog);
    int jumps[256] = {0}, stk[256], sp = 0;
    for (int i = 0; i < plen; i++) {
        if (prog[i] == '[') stk[sp++] = i;
        else if (prog[i] == ']') { int j = stk[--sp]; jumps[j] = i; jumps[i] = j; }
    }
    uint8_t tape[4096] = {0};
    int pc = 0, dp = 0, out_cnt = 0;
    long long ops = 0;
    uint32_t out_hash = 2166136261u;
    while (pc < plen) {
        char c = prog[pc];
        ops++;
        if (c == '+') tape[dp]++;
        else if (c == '-') tape[dp]--;
        else if (c == '>') dp++;
        else if (c == '<') dp--;
        else if (c == '[') { if (tape[dp] == 0) pc = jumps[pc]; }
        else if (c == ']') { if (tape[dp] != 0) pc = jumps[pc]; }
        else if (c == '.') { out_cnt++; out_hash = ((out_hash ^ tape[dp]) * 16777619u) & 0x7FFFFFFFu; }
        pc++;
    }
    printf("BF=%lld|%d|%u\\n", ops, out_cnt, out_hash);
    return 0;
}
""",
        "rust": """fn main() {
    let prog = b"++++++++++++++++++++[>++++++++++<-]>[>++++++++++++++++++++++++++++++++++++++++++++++++++[>++++++++++[>++++++++++<-]>[-<+>]<[-]<-]<.-]";
    let plen = prog.len();
    let mut jumps = vec![0usize; plen];
    let mut stk = Vec::new();
    for (i, &c) in prog.iter().enumerate() {
        if c == b'[' { stk.push(i); }
        else if c == b']' { let j = stk.pop().unwrap(); jumps[j] = i; jumps[i] = j; }
    }
    let mut tape = vec![0u8; 4096];
    let (mut pc, mut dp, mut out_cnt) = (0usize, 0usize, 0usize);
    let mut ops: u64 = 0;
    let mut out_hash: u32 = 2166136261;
    while pc < plen {
        let c = prog[pc];
        ops += 1;
        match c {
            b'+' => tape[dp] = tape[dp].wrapping_add(1),
            b'-' => tape[dp] = tape[dp].wrapping_sub(1),
            b'>' => dp += 1,
            b'<' => dp -= 1,
            b'[' => if tape[dp] == 0 { pc = jumps[pc]; },
            b']' => if tape[dp] != 0 { pc = jumps[pc]; },
            b'.' => { out_cnt += 1; out_hash = (out_hash ^ tape[dp] as u32).wrapping_mul(16777619) & 0x7FFFFFFF; },
            _ => {}
        }
        pc += 1;
    }
    println!("BF={}|{}|{}", ops, out_cnt, out_hash);
}
""",
        "go": """package main
import "fmt"
func main() {
    prog := []byte("++++++++++++++++++++[>++++++++++<-]>[>++++++++++++++++++++++++++++++++++++++++++++++++++[>++++++++++[>++++++++++<-]>[-<+>]<[-]<-]<.-]")
    plen := len(prog)
    jumps := make([]int, plen)
    stk := make([]int, 0, plen)
    for i, c := range prog {
        if c == '[' { stk = append(stk, i) } else if c == ']' {
            j := stk[len(stk)-1]; stk = stk[:len(stk)-1]
            jumps[j] = i; jumps[i] = j
        }
    }
    tape := make([]byte, 4096)
    pc, dp, outCnt := 0, 0, 0
    var ops int64
    var outHash uint32 = 2166136261
    for pc < plen {
        c := prog[pc]
        ops++
        switch c {
        case '+': tape[dp]++
        case '-': tape[dp]--
        case '>': dp++
        case '<': dp--
        case '[': if tape[dp] == 0 { pc = jumps[pc] }
        case ']': if tape[dp] != 0 { pc = jumps[pc] }
        case '.': outCnt++; outHash = ((outHash ^ uint32(tape[dp])) * 16777619) & 0x7FFFFFFF
        }
        pc++
    }
    fmt.Printf("BF=%d|%d|%d\\n", ops, outCnt, outHash)
}
""",
        "node": """const prog = Buffer.from("++++++++++++++++++++[>++++++++++<-]>[>++++++++++++++++++++++++++++++++++++++++++++++++++[>++++++++++[>++++++++++<-]>[-<+>]<[-]<-]<.-]");
const plen = prog.length;
const jumps = new Int32Array(plen);
const stk = [];
for (let i = 0; i < plen; i++) {
  if (prog[i] === 91) stk.push(i);
  else if (prog[i] === 93) { const j = stk.pop(); jumps[j] = i; jumps[i] = j; }
}
const tape = new Uint8Array(4096);
let pc = 0, dp = 0, ops = 0, outCnt = 0, outHash = 2166136261 >>> 0;
while (pc < plen) {
  const c = prog[pc];
  ops++;
  if (c === 43) tape[dp] = (tape[dp] + 1) & 255;
  else if (c === 45) tape[dp] = (tape[dp] - 1) & 255;
  else if (c === 62) dp++;
  else if (c === 60) dp--;
  else if (c === 91) { if (tape[dp] === 0) pc = jumps[pc]; }
  else if (c === 93) { if (tape[dp] !== 0) pc = jumps[pc]; }
  else if (c === 46) { outCnt++; outHash = (Math.imul(outHash ^ tape[dp], 16777619) >>> 0) & 0x7FFFFFFF; }
  pc++;
}
console.log(`BF=${ops}|${outCnt}|${outHash}`);
""",
        "python": """prog = b"++++++++++++++++++++[>++++++++++<-]>[>++++++++++++++++++++++++++++++++++++++++++++++++++[>++++++++++[>++++++++++<-]>[-<+>]<[-]<-]<.-]"
plen = len(prog)
jumps = [0] * plen
stk = []
for i, c in enumerate(prog):
    if c == 91:
        stk.append(i)
    elif c == 93:
        j = stk.pop()
        jumps[j] = i
        jumps[i] = j
tape = bytearray(4096)
pc = dp = ops = out_cnt = 0
out_hash = 2166136261
while pc < plen:
    c = prog[pc]
    ops += 1
    if c == 43:
        tape[dp] = (tape[dp] + 1) & 255
    elif c == 45:
        tape[dp] = (tape[dp] - 1) & 255
    elif c == 62:
        dp += 1
    elif c == 60:
        dp -= 1
    elif c == 91:
        if tape[dp] == 0:
            pc = jumps[pc]
    elif c == 93:
        if tape[dp] != 0:
            pc = jumps[pc]
    elif c == 46:
        out_cnt += 1
        out_hash = ((out_hash ^ tape[dp]) * 16777619) & 0x7FFFFFFF
    pc += 1
print(f"BF={ops}|{out_cnt}|{out_hash}")
""",
    },
}


# =============================================================================
# PACK 2: NETWORK & TAIL-LATENCY BENCHMARKS (TechEmpower HTTP + TCP Proxy)
# =============================================================================

# Shared high-precision compiled C load generator for HTTP/1.1 keep-alive (TechEmpower)
C_HTTP_DRIVER = r"""
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int port;
    int reqs;
    int id;
    double *lats_us;
    int ok;
} WorkerArg;

static inline double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static int recv_http_resp(int fd, char *buf, int cap) {
    int got = 0;
    int hdr_end = -1;
    int content_len = -1;
    while (got < cap - 1) {
        ssize_t n = recv(fd, buf + got, cap - 1 - got, 0);
        if (n <= 0) return -1;
        got += (int)n;
        buf[got] = 0;
        if (hdr_end < 0) {
            char *p = strstr(buf, "\r\n\r\n");
            if (p) {
                hdr_end = (int)(p - buf) + 4;
                char *cl = strstr(buf, "Content-Length:");
                if (!cl) cl = strstr(buf, "content-length:");
                if (cl && cl < p) content_len = atoi(cl + 15);
                else content_len = 0;
            }
        }
        if (hdr_end >= 0 && got >= hdr_end + content_len) {
            return got;
        }
    }
    return -1;
}

static void *worker(void *arg) {
    WorkerArg *w = (WorkerArg *)arg;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)w->port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return NULL;
    }
    const char *req_pt = "GET /plaintext HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
    const char *req_js = "GET /json HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
    size_t len_pt = strlen(req_pt), len_js = strlen(req_js);
    char buf[1024];
    int ok = 0;
    for (int i = 0; i < w->reqs; i++) {
        const char *rq = (i & 1) ? req_js : req_pt;
        size_t rql = (i & 1) ? len_js : len_pt;
        double t0 = now_us();
        if (send(fd, rq, rql, 0) != (ssize_t)rql) break;
        int n = recv_http_resp(fd, buf, sizeof(buf));
        double t1 = now_us();
        if (n <= 0) break;
        if (!strstr(buf, "Hello, World!")) break;
        w->lats_us[ok++] = t1 - t0;
    }
    close(fd);
    w->ok = ok;
    return NULL;
}

static int cmp_dbl(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    int port = atoi(argv[1]);
    int conns = atoi(argv[2]);
    int reqs = atoi(argv[3]);
    pthread_t *ths = calloc(conns, sizeof(pthread_t));
    WorkerArg *args = calloc(conns, sizeof(WorkerArg));
    double *all = calloc((size_t)conns * (size_t)reqs, sizeof(double));
    double t0 = now_us();
    for (int i = 0; i < conns; i++) {
        args[i].port = port;
        args[i].reqs = reqs;
        args[i].id = i;
        args[i].lats_us = all + (size_t)i * (size_t)reqs;
        pthread_create(&ths[i], NULL, worker, &args[i]);
    }
    int total = 0;
    for (int i = 0; i < conns; i++) {
        pthread_join(ths[i], NULL);
        total += args[i].ok;
    }
    double elapsed_s = (now_us() - t0) / 1e6;
    if (total != conns * reqs) {
        fprintf(stderr, "HTTP_INCOMPLETE %d/%d\n", total, conns * reqs);
        return 1;
    }
    qsort(all, (size_t)total, sizeof(double), cmp_dbl);
    double p50 = all[(size_t)(total * 0.50)];
    double p99 = all[(size_t)(total * 0.99)];
    double p999 = all[(size_t)(total * 0.999)];
    double rps = (double)total / elapsed_s;
    printf("RPS=%.1f P50=%.1f P99=%.1f P999=%.1f TOTAL=%d\n", rps, p50, p99, p999, total);
    return 0;
}
"""

# Shared C backend echo server + C tail-latency proxy driver
C_ECHO_BACKEND = r"""
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static void *conn_loop(void *arg) {
    int fd = *(int *)arg;
    free(arg);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    char buf[4096];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        ssize_t sent = 0;
        while (sent < n) {
            ssize_t w = send(fd, buf + sent, (size_t)(n - sent), 0);
            if (w <= 0) goto done;
            sent += w;
        }
    }
done:
    close(fd);
    return NULL;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    int port = atoi(argv[1]);
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(srv, 128) != 0) return 1;
    for (;;) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) continue;
        int *p = malloc(sizeof(int));
        *p = cfd;
        pthread_t th;
        pthread_create(&th, NULL, conn_loop, p);
        pthread_detach(th);
    }
}
"""

C_PROXY_DRIVER = r"""
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int port;
    int msgs;
    double *lats_us;
    int ok;
} WorkerArg;

static inline double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static int recv_exact(int fd, char *buf, int need) {
    int got = 0;
    while (got < need) {
        ssize_t n = recv(fd, buf + got, (size_t)(need - got), 0);
        if (n <= 0) return -1;
        got += (int)n;
    }
    return got;
}

static void *worker(void *arg) {
    WorkerArg *w = (WorkerArg *)arg;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)w->port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return NULL;
    }
    char req[128], resp[128];
    memset(req, 'A', sizeof(req));
    int ok = 0;
    for (int i = 0; i < w->msgs; i++) {
        req[0] = (char)('0' + (i % 10));
        req[127] = '\n';
        double t0 = now_us();
        if (send(fd, req, 128, 0) != 128) break;
        if (recv_exact(fd, resp, 128) != 128) break;
        double t1 = now_us();
        if (resp[0] != req[0] || resp[127] != '\n') break;
        w->lats_us[ok++] = t1 - t0;
    }
    close(fd);
    w->ok = ok;
    return NULL;
}

static int cmp_dbl(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

int main(int argc, char **argv) {
    int port = atoi(argv[1]);
    int conns = atoi(argv[2]);
    int msgs = atoi(argv[3]);
    pthread_t *ths = calloc(conns, sizeof(pthread_t));
    WorkerArg *args = calloc(conns, sizeof(WorkerArg));
    double *all = calloc((size_t)conns * (size_t)msgs, sizeof(double));
    double t0 = now_us();
    for (int i = 0; i < conns; i++) {
        args[i].port = port;
        args[i].msgs = msgs;
        args[i].lats_us = all + (size_t)i * (size_t)msgs;
        pthread_create(&ths[i], NULL, worker, &args[i]);
    }
    int total = 0;
    for (int i = 0; i < conns; i++) {
        pthread_join(ths[i], NULL);
        total += args[i].ok;
    }
    double elapsed_s = (now_us() - t0) / 1e6;
    if (total != conns * msgs) {
        fprintf(stderr, "PROXY_INCOMPLETE %d/%d\n", total, conns * msgs);
        return 1;
    }
    qsort(all, (size_t)total, sizeof(double), cmp_dbl);
    double p50 = all[(size_t)(total * 0.50)];
    double p99 = all[(size_t)(total * 0.99)];
    double p999 = all[(size_t)(total * 0.999)];
    double p9999 = all[(size_t)(total * 0.9999)];
    double mps = (double)total / elapsed_s;
    printf("MPS=%.1f P50=%.1f P99=%.1f P999=%.1f P9999=%.1f TOTAL=%d\n", mps, p50, p99, p999, p9999, total);
    return 0;
}
"""

HTTP_SERVER_SRCS = {
    "spar": """allow alloc 8MB
allow env
allow net.listen

fn http_worker(port: int) int {
    srv = tcp_listen_reuseport(port)
    if srv < 0 { return -1 }
    ep = epoll_new()
    _a = epoll_add(ep, srv, 1)
    evs = ints_new(128)
    rbuf = bytes_new(2048)
    jbuf = bytes_new(256)
    resp_pt = "HTTP/1.1 200 OK\\r\\nContent-Type: text/plain\\r\\nContent-Length: 13\\r\\nConnection: keep-alive\\r\\n\\r\\nHello, World!"
    jbody = "\\{\\"message\\":\\"Hello, World!\\"\\}"
    for {
        n = epoll_wait(ep, evs, 5000)
        if n <= 0 { continue }
        for i in 0..n {
            fd = evs[i]
            if fd == srv {
                cfd = tcp_accept(srv)
                if cfd >= 0 {
                    _c = epoll_add(ep, cfd, 1)
                }
            } else {
                bytes_clear(rbuf)
                nr = tcp_read_into(fd, rbuf, 1024)
                if nr <= 0 {
                    _d = epoll_del(ep, fd)
                    _cl = tcp_close(fd)
                } else {
                    if bytes_starts_with(rbuf, "GET /json") {
                        bytes_clear(jbuf)
                        bytes_push_str(jbuf, "HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: ")
                        bytes_push_int(jbuf, len(jbody))
                        bytes_push_str(jbuf, "\\r\\nConnection: keep-alive\\r\\n\\r\\n")
                        bytes_push_str(jbuf, jbody)
                        _w = tcp_write_bytes(fd, jbuf)
                    } else {
                        _w = tcp_write(fd, resp_pt)
                    }
                }
            }
        }
    }
    return 0
}

run {
    port = str_to_int(env_get("BENCH_PORT") or "18080") or 18080
    w0 = 0
    w1 = 0
    w2 = 0
    w3 = 0
    w4 = 0
    w5 = 0
    w6 = 0
    w7 = 0
    parallel {
        w0 = http_worker(port)
        w1 = http_worker(port)
        w2 = http_worker(port)
        w3 = http_worker(port)
        w4 = http_worker(port)
        w5 = http_worker(port)
        w6 = http_worker(port)
        w7 = http_worker(port)
    }
    if (w0 + w1 + w2 + w3 + w4 + w5 + w6 + w7) < 0 { exit(1) }
}
""",
    "c": r"""
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    int port = atoi(getenv("BENCH_PORT"));
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(srv, 128) != 0) return 1;
    int ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = srv };
    epoll_ctl(ep, EPOLL_CTL_ADD, srv, &ev);
    struct epoll_event evs[64];
    const char *resp_pt = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: keep-alive\r\n\r\nHello, World!";
    size_t len_pt = strlen(resp_pt);
    char buf[1024], out[256];
    for (;;) {
        int n = epoll_wait(ep, evs, 64, 5000);
        for (int i = 0; i < n; i++) {
            int fd = evs[i].data.fd;
            if (fd == srv) {
                int cfd = accept(srv, NULL, NULL);
                if (cfd >= 0) {
                    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                    struct epoll_event cev = { .events = EPOLLIN, .data.fd = cfd };
                    epoll_ctl(ep, EPOLL_CTL_ADD, cfd, &cev);
                }
            } else {
                ssize_t r = recv(fd, buf, sizeof(buf) - 1, 0);
                if (r <= 0) {
                    epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
                    close(fd);
                } else {
                    buf[r] = 0;
                    if (strncmp(buf, "GET /json", 9) == 0) {
                        const char *body = "{\"message\":\"Hello, World!\"}";
                        int m = snprintf(out, sizeof(out),
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: keep-alive\r\n\r\n%s",
                            strlen(body), body);
                        (void)send(fd, out, (size_t)m, 0);
                    } else {
                        (void)send(fd, resp_pt, len_pt, 0);
                    }
                }
            }
        }
    }
}
""",
    "rust": r"""
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

fn handle(mut s: TcpStream) {
    let _ = s.set_nodelay(true);
    let mut buf = [0u8; 1024];
    let resp_pt = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: keep-alive\r\n\r\nHello, World!";
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if buf[..n].starts_with(b"GET /json") {
                    let body = "{\"message\":\"Hello, World!\"}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        body.len(), body
                    );
                    if s.write_all(resp.as_bytes()).is_err() { break; }
                } else {
                    if s.write_all(resp_pt).is_err() { break; }
                }
            }
        }
    }
}

fn main() {
    let port = std::env::var("BENCH_PORT").unwrap_or_else(|_| "18080".into());
    let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
    for stream in listener.incoming().flatten() {
        thread::spawn(move || handle(stream));
    }
}
""",
    "go": r"""package main
import (
    "encoding/json"
    "net/http"
    "os"
)
type msg struct { Message string `json:"message"` }
func main() {
    mux := http.NewServeMux()
    pt := []byte("Hello, World!")
    mux.HandleFunc("/plaintext", func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Type", "text/plain")
        w.Write(pt)
    })
    mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Type", "application/json")
        b, _ := json.Marshal(msg{Message: "Hello, World!"})
        w.Write(b)
    })
    _ = http.ListenAndServe("127.0.0.1:"+os.Getenv("BENCH_PORT"), mux)
}
""",
    "node": r"""
const http = require("http");
const port = parseInt(process.env.BENCH_PORT, 10);
const server = http.createServer((req, res) => {
  if (req.url === "/json") {
    const body = JSON.stringify({ message: "Hello, World!" });
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
    res.end(body);
  } else {
    res.writeHead(200, { "Content-Type": "text/plain", "Content-Length": 13 });
    res.end("Hello, World!");
  }
});
server.listen(port, "127.0.0.1");
""",
    "python": r"""
import json, os, socket, threading

port = int(os.environ["BENCH_PORT"])
RESP_PT = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: keep-alive\r\n\r\nHello, World!"

def handle(conn):
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        while True:
            data = conn.recv(1024)
            if not data:
                break
            if data.startswith(b"GET /json"):
                body = json.dumps({"message": "Hello, World!"}).encode()
                hdr = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode()
                conn.sendall(hdr + body)
            else:
                conn.sendall(RESP_PT)
    finally:
        conn.close()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(128)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
""",
}

TCP_PROXY_SRCS = {
    "spar": """allow alloc 8MB
allow env
allow net.listen
allow net.connect

fn proxy_worker(port: int, bport: int) int {
    srv = tcp_listen_reuseport(port)
    if srv < 0 { return -1 }
    ep = epoll_new()
    _a = epoll_add(ep, srv, 1)
    evs = ints_new(128)
    peers = ints_new(65536)
    buf = bytes_new(4096)
    for {
        n = epoll_wait(ep, evs, 5000)
        if n <= 0 { continue }
        for i in 0..n {
            fd = evs[i]
            if fd == srv {
                cfd = tcp_accept(srv)
                if cfd >= 0 {
                    bfd = tcp_connect(bport)
                    if bfd >= 0 and cfd < 65536 and bfd < 65536 {
                        ints_set(peers, cfd, bfd)
                        ints_set(peers, bfd, cfd)
                        _e1 = epoll_add(ep, cfd, 1)
                        _e2 = epoll_add(ep, bfd, 1)
                    } else {
                        if bfd >= 0 { _cb = tcp_close(bfd) }
                        _cl = tcp_close(cfd)
                    }
                }
            } else {
                pfd = 0
                if fd >= 0 and fd < 65536 { pfd = peers[fd] }
                bytes_clear(buf)
                nr = tcp_read_into(fd, buf, 4096)
                if nr <= 0 or pfd <= 0 {
                    _d1 = epoll_del(ep, fd)
                    _c1 = tcp_close(fd)
                    if fd >= 0 and fd < 65536 { ints_set(peers, fd, 0) }
                    if pfd > 0 {
                        _d2 = epoll_del(ep, pfd)
                        _c2 = tcp_close(pfd)
                        if pfd < 65536 { ints_set(peers, pfd, 0) }
                    }
                } else {
                    _w = tcp_write_bytes(pfd, buf)
                }
            }
        }
    }
    return 0
}

run {
    port = str_to_int(env_get("BENCH_PORT") or "18081") or 18081
    bport = str_to_int(env_get("BENCH_BACK_PORT") or "18082") or 18082
    w0 = 0
    w1 = 0
    w2 = 0
    w3 = 0
    parallel {
        w0 = proxy_worker(port, bport)
        w1 = proxy_worker(port, bport)
        w2 = proxy_worker(port, bport)
        w3 = proxy_worker(port, bport)
    }
    if (w0 + w1 + w2 + w3) < 0 { exit(1) }
}
""",
    "c": r"""
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static int peers[65536];

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    int port = atoi(getenv("BENCH_PORT"));
    int bport = atoi(getenv("BENCH_BACK_PORT"));
    for (int i = 0; i < 65536; i++) peers[i] = -1;
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(srv, 128) != 0) return 1;
    int ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = srv };
    epoll_ctl(ep, EPOLL_CTL_ADD, srv, &ev);
    struct epoll_event evs[64];
    char buf[4096];
    for (;;) {
        int n = epoll_wait(ep, evs, 64, 5000);
        for (int i = 0; i < n; i++) {
            int fd = evs[i].data.fd;
            if (fd == srv) {
                int cfd = accept(srv, NULL, NULL);
                if (cfd >= 0) {
                    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                    int bfd = socket(AF_INET, SOCK_STREAM, 0);
                    setsockopt(bfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                    struct sockaddr_in bsa = {0};
                    bsa.sin_family = AF_INET;
                    bsa.sin_port = htons((uint16_t)bport);
                    bsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    if (connect(bfd, (struct sockaddr *)&bsa, sizeof(bsa)) == 0) {
                        peers[cfd] = bfd; peers[bfd] = cfd;
                        struct epoll_event e1 = { .events = EPOLLIN, .data.fd = cfd };
                        struct epoll_event e2 = { .events = EPOLLIN, .data.fd = bfd };
                        epoll_ctl(ep, EPOLL_CTL_ADD, cfd, &e1);
                        epoll_ctl(ep, EPOLL_CTL_ADD, bfd, &e2);
                    } else { close(bfd); close(cfd); }
                }
            } else {
                int pfd = peers[fd];
                ssize_t r = recv(fd, buf, sizeof(buf), 0);
                if (r <= 0 || pfd < 0) {
                    epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL); close(fd); peers[fd] = -1;
                    if (pfd >= 0) { epoll_ctl(ep, EPOLL_CTL_DEL, pfd, NULL); close(pfd); peers[pfd] = -1; }
                } else {
                    (void)send(pfd, buf, (size_t)r, 0);
                }
            }
        }
    }
}
""",
    "rust": r"""
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

fn relay(mut src: TcpStream, mut dst: TcpStream) {
    let mut buf = [0u8; 4096];
    loop {
        match src.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => if dst.write_all(&buf[..n]).is_err() { break; },
        }
    }
}

fn main() {
    let port = std::env::var("BENCH_PORT").unwrap();
    let bport = std::env::var("BENCH_BACK_PORT").unwrap();
    let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
    for c in listener.incoming().flatten() {
        let bp = bport.clone();
        thread::spawn(move || {
            let _ = c.set_nodelay(true);
            if let Ok(b) = TcpStream::connect(format!("127.0.0.1:{}", bp)) {
                let _ = b.set_nodelay(true);
                let (c2, b2) = (c.try_clone().unwrap(), b.try_clone().unwrap());
                let h = thread::spawn(move || relay(b2, c2));
                relay(c, b);
                let _ = h.join();
            }
        });
    }
}
""",
    "go": r"""package main
import (
    "io"
    "net"
    "os"
)
func main() {
    ln, err := net.Listen("tcp", "127.0.0.1:"+os.Getenv("BENCH_PORT"))
    if err != nil { os.Exit(1) }
    baddr := "127.0.0.1:" + os.Getenv("BENCH_BACK_PORT")
    for {
        c, err := ln.Accept()
        if err != nil { continue }
        go func(c net.Conn) {
            defer c.Close()
            if tc, ok := c.(*net.TCPConn); ok { _ = tc.SetNoDelay(true) }
            b, err := net.Dial("tcp", baddr)
            if err != nil { return }
            defer b.Close()
            if tb, ok := b.(*net.TCPConn); ok { _ = tb.SetNoDelay(true) }
            done := make(chan struct{}, 1)
            go func() { _, _ = io.Copy(c, b); done <- struct{}{} }()
            _, _ = io.Copy(b, c)
            <-done
        }(c)
    }
}
""",
    "node": r"""
const net = require("net");
const port = parseInt(process.env.BENCH_PORT, 10);
const bport = parseInt(process.env.BENCH_BACK_PORT, 10);
const srv = net.createServer((c) => {
  c.setNoDelay(true);
  const b = net.createConnection({ host: "127.0.0.1", port: bport });
  b.setNoDelay(true);
  c.pipe(b);
  b.pipe(c);
  c.on("error", () => b.destroy());
  b.on("error", () => c.destroy());
});
srv.listen(port, "127.0.0.1");
""",
    "python": r"""
import os, socket, threading

port = int(os.environ["BENCH_PORT"])
bport = int(os.environ["BENCH_BACK_PORT"])

def pipe(src, dst):
    try:
        while True:
            data = src.recv(4096)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try: src.close()
        except OSError: pass
        try: dst.close()
        except OSError: pass

def handle(c):
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    b = socket.create_connection(("127.0.0.1", bport))
    b.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    threading.Thread(target=pipe, args=(b, c), daemon=True).start()
    pipe(c, b)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(128)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
""",
}


# =============================================================================
# Build & Execution Engine
# =============================================================================


def build_lang(td, name, lang, src, tc, sandbox=False, extra_c_flags=None):
    if lang == "spar":
        sp = os.path.join(td, f"{name}.spar")
        with open(sp, "w", encoding="utf-8") as fh:
            fh.write(src)
        chk = subprocess.run([tc["spar"]["bin"], "check", "--strict", sp], capture_output=True, text=True)
        if chk.returncode != 0:
            raise RuntimeError(f"spar check --strict failed on {name}:\n{chk.stdout}\n{chk.stderr}")
        out = os.path.join(td, f"{name}_spar" + ("_sb" if sandbox else ""))
        cmd = [tc["spar"]["bin"], "build"] + (["--sandbox"] if sandbox else []) + [sp, "-o", out]
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, text=True)
        cmp_ms = (time.perf_counter() - t0) * 1000.0
        if r.returncode != 0:
            raise RuntimeError(f"spar build failed on {name}:\n{r.stdout}\n{r.stderr}")
        return [out], os.path.getsize(out), cmp_ms
    if lang == "c":
        sp = os.path.join(td, f"{name}.c")
        with open(sp, "w", encoding="utf-8") as fh:
            fh.write(src)
        out = os.path.join(td, f"{name}_c")
        flags = ["-O3"] + (["-D_DARWIN_C_SOURCE"] if sys.platform == "darwin" else []) + (extra_c_flags or [])
        t0 = time.perf_counter()
        r = subprocess.run([tc["c"]["bin"], *flags, sp, "-o", out, "-lm", "-pthread"], capture_output=True, text=True)
        cmp_ms = (time.perf_counter() - t0) * 1000.0
        if r.returncode != 0:
            raise RuntimeError(f"gcc failed on {name}:\n{r.stderr}")
        return [out], os.path.getsize(out), cmp_ms
    if lang == "rust":
        sp = os.path.join(td, f"{name}.rs")
        with open(sp, "w", encoding="utf-8") as fh:
            fh.write(src)
        out = os.path.join(td, f"{name}_rs")
        t0 = time.perf_counter()
        r = subprocess.run([tc["rust"]["bin"], "-C", "opt-level=3", sp, "-o", out], capture_output=True, text=True)
        cmp_ms = (time.perf_counter() - t0) * 1000.0
        if r.returncode != 0:
            raise RuntimeError(f"rustc failed on {name}:\n{r.stderr}")
        return [out], os.path.getsize(out), cmp_ms
    if lang == "go":
        gdir = os.path.join(td, f"go_{name}")
        os.makedirs(gdir, exist_ok=True)
        sp = os.path.join(gdir, "main.go")
        with open(sp, "w", encoding="utf-8") as fh:
            fh.write(src)
        out = os.path.join(td, f"{name}_go")
        t0 = time.perf_counter()
        r = subprocess.run([tc["go"]["bin"], "build", "-o", out, sp], capture_output=True, text=True)
        cmp_ms = (time.perf_counter() - t0) * 1000.0
        if r.returncode != 0:
            raise RuntimeError(f"go build failed on {name}:\n{r.stderr}")
        return [out], os.path.getsize(out), cmp_ms
    if lang == "node":
        sp = os.path.join(td, f"{name}.js")
        with open(sp, "w", encoding="utf-8") as fh:
            fh.write(src)
        return [tc["node"]["bin"], sp], None, None
    if lang == "python":
        sp = os.path.join(td, f"{name}.py")
        with open(sp, "w", encoding="utf-8") as fh:
            fh.write(src)
        return [tc["python"]["bin"], sp], None, None
    raise ValueError(lang)


def detect_hetero_cores():
    """Detect fastest P-core and slowest E-core on heterogeneous Linux CPUs via cpufreq."""
    if platform.system() != "Linux" or not shutil.which("taskset"):
        return None
    freqs = []
    cpu_root = "/sys/devices/system/cpu"
    try:
        for entry in os.listdir(cpu_root):
            if not entry.startswith("cpu") or not entry[3:].isdigit():
                continue
            cid = int(entry[3:])
            fp = os.path.join(cpu_root, entry, "cpufreq", "cpuinfo_max_freq")
            if os.path.exists(fp):
                khz = int(open(fp, "r", encoding="utf-8").read().strip())
                freqs.append((khz, cid))
    except Exception:
        return None
    if len(freqs) < 2:
        return None
    freqs.sort()
    min_khz, e_cpu = freqs[0]
    max_khz, p_cpu = freqs[-1]
    if max_khz <= int(min_khz * 1.05):
        return None
    return {
        "p_cpu": p_cpu,
        "p_ghz": round(max_khz / 1_000_000.0, 2),
        "e_cpu": e_cpu,
        "e_ghz": round(min_khz / 1_000_000.0, 2),
    }


def pin_cmd(cmd, cpu_id):
    if cpu_id is None:
        return cmd
    return ["taskset", "-c", str(cpu_id), *cmd]


def run_cpu_workload(td, wname, tc, runs, measure_energy, pin_cpu=None, tier_label=""):
    spec = CPU_SPECS[wname]
    pin_tag = f" [{tier_label}]" if tier_label else (f" [CPU {pin_cpu}]" if pin_cpu is not None else "")
    print(f"\n=== CPU Workload: {wname}{pin_tag} — {spec['title']} ===")
    order = [
        ("Spar", "spar", False),
        ("Spar (--sandbox)", "spar", True),
        ("Rust", "rust", False),
        ("Go", "go", False),
        ("C (gcc -O3)", "c", False),
        ("Node.js", "node", False),
        ("Python 3", "python", False),
    ]
    expected = None
    results = {}
    for label, lang, sb in order:
        if lang not in tc or lang not in spec:
            continue
        base_cmd, bsz, cmp_ms = build_lang(td, wname, lang, spec[lang], tc, sandbox=sb)
        cmd = pin_cmd(base_cmd, pin_cpu)
        # 1 warmup
        w_ms, out0, _ = run_timed(cmd)
        if expected is None:
            expected = out0
        elif out0 != expected:
            raise RuntimeError(f"CHECKSUM MISMATCH on {wname} [{label}]: got {out0!r}, expected {expected!r}")
        # Cap slow interpreted runs to 3 if warmup > 1500 ms so suite stays crisp
        n_runs = min(runs, 3) if (lang == "python" and w_ms > 1500.0) else runs
        samples = []
        energies = []
        for _ in range(n_runs):
            ms, out, ej = run_timed(cmd, measure_energy=measure_energy)
            if out != expected:
                raise RuntimeError(f"CHECKSUM DRIFT on {wname} [{label}]: {out!r}")
            samples.append(ms)
            if ej is not None:
                energies.append(ej)
        med = statistics.median(samples)
        rss = measure_rss_kb(cmd)
        sloc = count_sloc(spec[lang])
        ej_med = statistics.median(energies) if energies else None
        results[label] = {
            "median_ms": med,
            "samples": [round(x, 2) for x in samples],
            "rss_kb": rss,
            "bin_bytes": bsz,
            "compile_ms": cmp_ms,
            "sloc": sloc,
            "energy_j": ej_med,
            "checksum": expected,
        }
        bsz_s = f"{bsz:>10,d} B" if bsz is not None else "         N/A"
        cmp_s = f"{cmp_ms:6.2f} ms" if cmp_ms is not None else "      N/A"
        e_s = f"  E={ej_med:.3f}J" if ej_med is not None else ""
        print(f"  {label:<18}: {med:8.2f} ms  RSS={rss:7d} KB  bin={bsz_s}  cmp={cmp_s}  sloc={sloc:3d}{e_s}  [{expected}]")
    return results


def parse_kv_line(line):
    d = {}
    for tok in line.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            d[k] = float(v)
    return d


def run_net_workload(td, wname, tc, conns, iters):
    if "c" not in tc:
        print(f"\n[SKIP] {wname}: C compiler required for shared high-precision load driver")
        return {}
    is_http = wname == "techempower_http"
    title = (
        f"TechEmpower HTTP/1.1 (/plaintext + /json, {conns} conns x {iters} reqs = {conns*iters:,})"
        if is_http
        else f"TCP Relay Proxy Tail Latency ({conns} conns x {iters} 128B msgs = {conns*iters:,})"
    )
    print(f"\n=== Network Workload: {wname} — {title} ===")

    # Build shared C driver (and echo backend for proxy)
    drv_src = C_HTTP_DRIVER if is_http else C_PROXY_DRIVER
    drv_cmd, _, _ = build_lang(td, f"drv_{wname}", "c", drv_src, tc)

    back_proc = None
    back_port = None
    if not is_http:
        back_cmd, _, _ = build_lang(td, "echo_backend", "c", C_ECHO_BACKEND, tc)
        back_port = free_port()
        back_proc = subprocess.Popen([*back_cmd, str(back_port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_port_ready(back_port):
            back_proc.terminate()
            raise RuntimeError("echo backend failed to start")

    srcs = HTTP_SERVER_SRCS if is_http else TCP_PROXY_SRCS
    order = [
        ("Spar", "spar", False),
        ("Spar (--sandbox)", "spar", True),
        ("Rust", "rust", False),
        ("Go", "go", False),
        ("C (gcc -O3)", "c", False),
        ("Node.js", "node", False),
        ("Python 3", "python", False),
    ]
    results = {}
    # Run 4 counterbalanced bursts (A/B, B/A, A/B, B/A) for network servers so warm-state
    # run order never biases plain vs --sandbox comparisons; report median + min..max dispersion.
    net_rounds = 4
    per_label_runs = {}
    per_label_meta = {}
    try:
        for rnd in range(net_rounds):
            round_order = list(order)
            # Counterbalance Spar vs Spar (--sandbox) on odd rounds (A/B, B/A, A/B)
            if (rnd % 2 == 1) and len(round_order) >= 2:
                round_order[0], round_order[1] = round_order[1], round_order[0]
            for label, lang, sb in round_order:
                if lang not in tc or lang not in srcs:
                    continue
                if lang == "c" and sys.platform == "darwin":
                    # C network servers use Linux sys/epoll.h; skip on Darwin so macOS runs complete cleanly.
                    continue
                if label not in per_label_meta:
                    srv_cmd, bsz, cmp_ms = build_lang(td, f"{wname}_{lang}", lang, srcs[lang], tc, sandbox=sb)
                    per_label_meta[label] = (srv_cmd, bsz, cmp_ms, count_sloc(srcs[lang]))
                    per_label_runs[label] = []
                srv_cmd, bsz, cmp_ms, sloc = per_label_meta[label]
                port = free_port()
                env = os.environ.copy()
                env["BENCH_PORT"] = str(port)
                if back_port is not None:
                    env["BENCH_BACK_PORT"] = str(back_port)
                srv = subprocess.Popen(srv_cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                try:
                    if not wait_port_ready(port, timeout_s=5.0):
                        err = srv.stderr.read().decode(errors="replace") if srv.stderr else ""
                        raise RuntimeError(f"{wname} server [{label}] failed to listen on {port}: {err}")
                    # Warmup (small burst)
                    subprocess.run([*drv_cmd, str(port), "4", "100"], capture_output=True, text=True, check=True)
                    # Measured burst
                    r = subprocess.run([*drv_cmd, str(port), str(conns), str(iters)], capture_output=True, text=True, check=True)
                    kv = parse_kv_line(r.stdout)
                    rss = proc_peak_rss_kb(srv.pid)
                    per_label_runs[label].append((kv, rss))
                finally:
                    srv.terminate()
                    try:
                        srv.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        srv.kill()
                        srv.wait()

        rate_key = "RPS" if is_http else "MPS"
        for label, lang, sb in order:
            if label not in per_label_runs or not per_label_runs[label]:
                continue
            runs = per_label_runs[label]
            srv_cmd, bsz, cmp_ms, sloc = per_label_meta[label]
            rates = [kv[rate_key] for kv, _ in runs]
            p50s = [kv["P50"] for kv, _ in runs]
            p99s = [kv["P99"] for kv, _ in runs]
            p999s = [kv["P999"] for kv, _ in runs]
            rss_vals = [rss for _, rss in runs]
            med_kv = {
                rate_key: statistics.median(rates),
                f"{rate_key}_MIN": min(rates),
                f"{rate_key}_MAX": max(rates),
                "P50": statistics.median(p50s),
                "P99": statistics.median(p99s),
                "P99_MIN": min(p99s),
                "P99_MAX": max(p99s),
                "P999": statistics.median(p999s),
            }
            if not is_http and "P9999" in runs[0][0]:
                med_kv["P9999"] = statistics.median([kv["P9999"] for kv, _ in runs])
            rss = int(statistics.median(rss_vals))
            results[label] = {
                **med_kv,
                "bursts": net_rounds,
                "counterbalanced": True,
                "rss_kb": rss,
                "bin_bytes": bsz,
                "compile_ms": cmp_ms,
                "sloc": sloc,
            }
            if is_http:
                print(
                    f"  {label:<18}: {med_kv['RPS']:9.1f} req/s [{med_kv['RPS_MIN']:.0f}..{med_kv['RPS_MAX']:.0f}]  "
                    f"p50={med_kv['P50']:6.1f}us  p99={med_kv['P99']:7.1f}us [{med_kv['P99_MIN']:.1f}..{med_kv['P99_MAX']:.1f}]  "
                    f"p99.9={med_kv['P999']:7.1f}us  RSS={rss:6d} KB  bin={fmt_size(bsz):>8}"
                )
            else:
                print(
                    f"  {label:<18}: {med_kv['MPS']:9.1f} msg/s [{med_kv['MPS_MIN']:.0f}..{med_kv['MPS_MAX']:.0f}]  "
                    f"p50={med_kv['P50']:6.1f}us  p99={med_kv['P99']:7.1f}us [{med_kv['P99_MIN']:.1f}..{med_kv['P99_MAX']:.1f}]  "
                    f"p99.9={med_kv['P999']:7.1f}us  p99.99={med_kv['P9999']:7.1f}us  RSS={rss:6d} KB  bin={fmt_size(bsz):>8}"
                )
    finally:
        if back_proc is not None:
            back_proc.terminate()
            try:
                back_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                back_proc.kill()
                back_proc.wait()
    return results


def _print_cpu_table(title, cpu_res):
    if not cpu_res:
        return
    print(f"\n## {title}\n")
    print("| Workload | Origin | Spar | Spar (`--sandbox`) | Rust (`-O3`) | Go | C (`gcc -O3`) | Node.js | Python 3 | Spar vs Py |")
    print("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for w, res in cpu_res.items():
        def g(k):
            return f"{res[k]['median_ms']:.2f} ms" if k in res else "—"
        sp = res["Spar"]["median_ms"]
        py = res["Python 3"]["median_ms"] if "Python 3" in res else None
        spd = f"**{py / sp:.1f}x**" if py else "—"
        print(
            f"| `{w}` | {CPU_SPECS[w]['origin']} | **{g('Spar')}** | {g('Spar (--sandbox)')} | "
            f"{g('Rust')} | {g('Go')} | {g('C (gcc -O3)')} | {g('Node.js')} | {g('Python 3')} | {spd} |"
        )


def print_summary(cpu_res, net_res, cpu_e_res=None, hetero=None, pin_cpu=None):
    if cpu_e_res and hetero:
        _print_cpu_table(
            f"Table 1A: Industry-Standard CPU Benchmarks — P-Core (CPU {hetero['p_cpu']} @ {hetero['p_ghz']} GHz, all runtimes pinned identically)",
            cpu_res,
        )
        _print_cpu_table(
            f"Table 1B: Industry-Standard CPU Benchmarks — E-Core (CPU {hetero['e_cpu']} @ {hetero['e_ghz']} GHz, all runtimes pinned identically)",
            cpu_e_res,
        )
    else:
        pin_note = f" — Pinned CPU {pin_cpu}" if pin_cpu is not None else ""
        _print_cpu_table(f"Table 1: Industry-Standard CPU Benchmarks (Median ms — CLBG / kostya / Sharkbench{pin_note})", cpu_res)

    if "techempower_http" in net_res and net_res["techempower_http"]:
        print("\n## Table 2: TechEmpower-Style Concurrent HTTP/1.1 (`/plaintext` + `/json`)\n")
        print("| Runtime | Throughput (req/s) | p50 (us) | p99 (us) | p99.9 (us) | Peak RSS | Binary Size | Compile |")
        print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for label, d in net_res["techempower_http"].items():
            cmp_s = f"{d['compile_ms']:.2f} ms" if d["compile_ms"] is not None else "—"
            print(
                f"| {label} | **{d['RPS']:,.1f}** | {d['P50']:.1f} | {d['P99']:.1f} | {d['P999']:.1f} | "
                f"{d['rss_kb']:,} KB | {fmt_size(d['bin_bytes'])} | {cmp_s} |"
            )

    if "tcp_proxy_tail" in net_res and net_res["tcp_proxy_tail"]:
        print("\n## Table 3: Low-Level TCP Relay Proxy Tail Latency (128B Framed Round-Trips)\n")
        print("| Runtime | Throughput (msg/s) | p50 (us) | p99 (us) | p99.9 (us) | p99.99 (us) | Peak RSS | Binary Size |")
        print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for label, d in net_res["tcp_proxy_tail"].items():
            print(
                f"| {label} | **{d['MPS']:,.1f}** | {d['P50']:.1f} | {d['P99']:.1f} | {d['P999']:.1f} | "
                f"**{d['P9999']:.1f}** | {d['rss_kb']:,} KB | {fmt_size(d['bin_bytes'])} |"
            )


def main():
    ap = argparse.ArgumentParser(description="SparLang Industry-Standard Benchmark Suite")
    ap.add_argument("--runs", type=int, default=5, help="Measured runs per CPU workload (default: 5)")
    ap.add_argument("--only", type=str, default="", help="Comma-separated workload names")
    ap.add_argument("--json", type=str, default="", help="Optional JSON output path")
    ap.add_argument("--energy", action="store_true", help="Measure Linux RAPL CPU energy (when exposed)")
    ap.add_argument("--dual-core", action="store_true", help="Run single-thread CPU workloads on BOTH P-core and E-core (auto-enabled on heterogeneous Linux CPUs)")
    ap.add_argument("--pin-cpu", type=int, default=None, help="Pin single-thread CPU workloads to one specific CPU ID")
    ap.add_argument("--no-pin", action="store_true", help="Disable automatic P-core/E-core pinning on heterogeneous CPUs")
    ap.add_argument("--http-conns", type=int, default=16)
    ap.add_argument("--http-reqs", type=int, default=1000)
    ap.add_argument("--proxy-conns", type=int, default=8)
    ap.add_argument("--proxy-msgs", type=int, default=2000)
    args = ap.parse_args()

    tc = discover_toolchains()
    selected = [w.strip() for w in args.only.split(",") if w.strip()] if args.only else ALL_WORKLOADS
    hetero = detect_hetero_cores()
    use_dual = (not args.no_pin) and (args.pin_cpu is None) and (hetero is not None)

    print("SparLang Industry-Standard Benchmark Suite (CLBG + kostya + Sharkbench + TechEmpower + TCP Proxy)")
    print(f"Host: {platform.system()} {platform.release()} ({platform.machine()}, {os.cpu_count()} cores)")
    if use_dual:
        print(f"Core pinning: DUAL-CORE apples-to-apples (P-core CPU {hetero['p_cpu']} @ {hetero['p_ghz']} GHz + E-core CPU {hetero['e_cpu']} @ {hetero['e_ghz']} GHz)")
    elif args.pin_cpu is not None:
        print(f"Core pinning: pinned to CPU {args.pin_cpu}")
    if args.energy:
        print(f"RAPL energy counter: {'AVAILABLE' if read_rapl_uj() is not None else 'N/A (not exposed on host)'}")
    print("Discovered toolchains:")
    for k, v in tc.items():
        print(f"  - {k:<8}: {v['ver']}")

    cpu_res = {}
    cpu_e_res = {}
    net_res = {}
    with tempfile.TemporaryDirectory(prefix="spar_std_bench_") as td:
        for w in selected:
            if w in CPU_SPECS:
                if use_dual:
                    cpu_res[w] = run_cpu_workload(
                        td, w, tc, args.runs, args.energy,
                        pin_cpu=hetero["p_cpu"],
                        tier_label=f"P-core CPU {hetero['p_cpu']} @ {hetero['p_ghz']} GHz",
                    )
                    cpu_e_res[w] = run_cpu_workload(
                        td, w, tc, args.runs, args.energy,
                        pin_cpu=hetero["e_cpu"],
                        tier_label=f"E-core CPU {hetero['e_cpu']} @ {hetero['e_ghz']} GHz",
                    )
                else:
                    cpu_res[w] = run_cpu_workload(td, w, tc, args.runs, args.energy, pin_cpu=args.pin_cpu)
            elif w == "techempower_http":
                net_res[w] = run_net_workload(td, w, tc, args.http_conns, args.http_reqs)
            elif w == "tcp_proxy_tail":
                net_res[w] = run_net_workload(td, w, tc, args.proxy_conns, args.proxy_msgs)
            else:
                raise SystemExit(f"Unknown workload: {w}")

    print_summary(cpu_res, net_res, cpu_e_res=cpu_e_res if use_dual else None, hetero=hetero, pin_cpu=args.pin_cpu)
    if args.json:
        payload = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "host": {"os": platform.system(), "arch": platform.machine(), "cores": os.cpu_count(), "hetero": hetero},
            "toolchains": {k: v["ver"] for k, v in tc.items()},
            "cpu": cpu_res,
            "cpu_ecore": cpu_e_res if use_dual else None,
            "net": net_res,
        }
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"\nSaved JSON report -> {args.json}")


if __name__ == "__main__":
    main()
