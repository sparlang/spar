#!/usr/bin/env python3
"""Run apples-to-apples comparison: Spar vs GCC (-O2, -O3 -fopenmp) vs Python 3 (pure & NumPy)."""

import os
import statistics
import subprocess
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SPAR_BIN = os.path.join(ROOT, "bin", "spar")

SPAR_SRC = os.path.join(HERE, "pipeline.spar")
C_SRC = os.path.join(HERE, "pipeline.c")
PY_SRC = os.path.join(HERE, "pipeline.py")


def time_cmd(cmd, runs=3):
    times = []
    out = ""
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, text=True, check=True)
        t1 = time.perf_counter()
        times.append((t1 - t0) * 1000.0)
        out = r.stdout.strip()
    return statistics.median(times), out


def parse_output(out):
    checks = None
    timings = None
    for line in out.splitlines():
        parts = line.strip().split()
        if not parts:
            continue
        if parts[0] == "CHECKSUMS":
            checks = [int(x) for x in parts[1:]]
        elif parts[0] == "TIMINGS_US":
            timings = [int(x) / 1000.0 for x in parts[1:]]
    return checks, timings


def ldd_deps(bin_path):
    r = subprocess.run(["ldd", bin_path], capture_output=True, text=True)
    txt = (r.stdout + r.stderr).strip()
    if "not a dynamic executable" in txt or "statically linked" in txt:
        return "0 (static zero-libc)"
    libs = [ln.strip().split()[0] for ln in txt.splitlines() if "=>" in ln]
    return f"{len(libs)} ({', '.join(libs[:3])})"


def measure_rss_kb(cmd):
    r = subprocess.run(["/usr/bin/time", "-f", "%M", *cmd], capture_output=True, text=True)
    lines = [ln.strip() for ln in r.stderr.strip().splitlines() if ln.strip()]
    try:
        return int(lines[-1])
    except Exception:
        return -1


def main():
    with tempfile.TemporaryDirectory(prefix="spar_cmp_") as td:
        b_spar = os.path.join(td, "pipeline_spar")
        b_c_o2 = os.path.join(td, "pipeline_c_o2")
        b_c_o3_omp = os.path.join(td, "pipeline_c_o3_omp")

        t_build_spar, _ = time_cmd([SPAR_BIN, "build", SPAR_SRC, "-o", b_spar], runs=3)
        t_build_o2, _ = time_cmd(["gcc", "-O2", C_SRC, "-o", b_c_o2], runs=3)
        t_build_o3, _ = time_cmd(["gcc", "-O3", "-march=native", "-fopenmp", C_SRC, "-o", b_c_o3_omp], runs=3)

        targets = [
            ("Spar (bin/spar)", [b_spar], os.path.getsize(b_spar), t_build_spar, ldd_deps(b_spar), 5),
            ("C (gcc -O2)", [b_c_o2], os.path.getsize(b_c_o2), t_build_o2, ldd_deps(b_c_o2), 5),
            ("C (gcc -O3 -march=native -fopenmp)", [b_c_o3_omp], os.path.getsize(b_c_o3_omp), t_build_o3, ldd_deps(b_c_o3_omp), 5),
            ("Python 3.12 + NumPy", ["python3", PY_SRC, "--numpy"], 0, 0.0, "CPython + OpenBLAS", 3),
            ("Python 3.12 (pure)", ["python3", PY_SRC], 0, 0.0, "CPython 3.12", 1),
        ]

        ref_checks = None
        results = []
        for name, cmd, sz, ct, deps, runs in targets:
            stage_samples = []
            wall_samples = []
            checks = None
            for _ in range(runs):
                t0 = time.perf_counter()
                r = subprocess.run(cmd, capture_output=True, text=True, check=True)
                t1 = time.perf_counter()
                wall_samples.append((t1 - t0) * 1000.0)
                c, tm = parse_output(r.stdout)
                checks = c
                stage_samples.append(tm)
            if ref_checks is None:
                ref_checks = checks
            else:
                assert checks == ref_checks, f"CHECKSUM MISMATCH for {name}: {checks} != {ref_checks}"
            med_stages = [statistics.median([s[k] for s in stage_samples]) for k in range(5)]
            med_wall = statistics.median(wall_samples)
            rss = measure_rss_kb(cmd)
            results.append((name, sz, ct, deps, rss, med_wall, med_stages))

        print(f"VERIFIED EXACT CHECKSUMS ACROSS ALL 5 TARGETS: {ref_checks}\n")
        print("| Target | Binary Size | Compile Time | Dynamic Deps | Peak RSS | S1: Sieve 2M | S2: 500K ModPow | S3: 256x256x3 MatMul | S4: 100K Telemetry+FNV | Total Wall |")
        print("| :--- | ---: | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for name, sz, ct, deps, rss, wall, st in results:
            sz_s = f"{sz:,} B" if sz else "runtime"
            ct_s = f"{ct:.1f} ms" if ct else "n/a"
            rss_s = f"{rss:,} KB" if rss >= 0 else "n/a"
            print(
                f"| {name} | {sz_s} | {ct_s} | {deps} | {rss_s} | "
                f"{st[0]:.2f} ms | {st[1]:.2f} ms | {st[2]:.2f} ms | {st[3]:.2f} ms | **{wall:.2f} ms** |"
            )


if __name__ == "__main__":
    main()
