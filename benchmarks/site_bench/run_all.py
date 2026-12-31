#!/usr/bin/env python3
"""
Reproducible 7-Language Benchmark Suite for Spar (6 Workloads)
Languages: Spar, C (gcc -O2), C (gcc -O3 -march=native [-fopenmp]), Rust (-C opt-level=3),
           Go (go1.27.5), Node.js (v22), Python (3.12) [+ Python+NumPy on Compute].
Methodology: 1 warmup run + 5 measured runs (median), verifying exact checksums across all targets.
"""

import argparse
import json
import os
import platform
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
IS_DARWIN = platform.system() == "Darwin"
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
RUSTC_BIN = shutil.which("rustc") or os.path.expanduser("~/.cargo/bin/rustc")
GO_BIN = (
    shutil.which("go")
    or ("/opt/homebrew/bin/go" if os.path.exists("/opt/homebrew/bin/go") else None)
    or os.path.expanduser("~/.local/go/bin/go")
)
GCC_BIN = shutil.which("clang" if IS_DARWIN else "gcc") or "/usr/bin/gcc"
NODE_BIN = shutil.which("node") or "node"
PY_BIN = sys.executable or shutil.which("python3") or "python3"

WARMUP_RUNS = 1
MEASURED_RUNS = 5


def c_o3_flags(with_openmp=False):
    flags = ["-O3", "-mcpu=native" if (IS_DARWIN and platform.machine() == "arm64") else "-march=native"]
    if with_openmp:
        if IS_DARWIN:
            for prefix in ("/opt/homebrew/opt/libomp", "/usr/local/opt/libomp"):
                if os.path.isdir(prefix):
                    flags.extend([
                        "-Xpreprocessor", "-fopenmp",
                        f"-I{prefix}/include",
                        f"-L{prefix}/lib",
                        "-lomp",
                    ])
                    break
        else:
            flags.append("-fopenmp")
    return flags


def run_capture(cmd, env=None):
    t0 = time.perf_counter()
    r = subprocess.run(cmd, capture_output=True, text=True, check=True, env=env)
    t1 = time.perf_counter()
    return (t1 - t0) * 1000.0, r.stdout


def measure_rss_kb(cmd):
    if IS_DARWIN:
        r = subprocess.run(["/usr/bin/time", "-l", *cmd], capture_output=True, text=True, check=True)
        for ln in r.stderr.splitlines():
            if "maximum resident set size" in ln:
                return int(ln.strip().split()[0]) // 1024
        return 0
    r = subprocess.run(["/usr/bin/time", "-f", "%M", *cmd], capture_output=True, text=True, check=True)
    lines = [ln.strip() for ln in r.stderr.strip().splitlines() if ln.strip()]
    return int(lines[-1])


def ldd_info(bin_path):
    if IS_DARWIN:
        r = subprocess.run(["otool", "-L", bin_path], capture_output=True, text=True)
        if r.returncode != 0:
            return None, "otool unavailable"
        libs = []
        for ln in r.stdout.splitlines()[1:]:
            tok = ln.strip().split()[0] if ln.strip() else ""
            if tok:
                libs.append(os.path.basename(tok))
        if not libs:
            return 0, "0 (static)"
        return len(libs), f"{len(libs)} ({', '.join(libs[:3])})"
    r = subprocess.run(["ldd", bin_path], capture_output=True, text=True)
    txt = (r.stdout + r.stderr).strip()
    if "not a dynamic executable" in txt or "statically linked" in txt:
        return 0, "0 (static)"
    libs = [ln.strip().split()[0] for ln in txt.splitlines() if "=>" in ln]
    return len(libs), f"{len(libs)} ({', '.join(libs[:3])})"


def parse_kv(stdout):
    out = {}
    for ln in stdout.splitlines():
        parts = ln.strip().split()
        if len(parts) >= 2:
            out[parts[0]] = parts[1:]
    return out


def bench_runs(cmd, parse_fn, warmup=WARMUP_RUNS, runs=MEASURED_RUNS):
    for _ in range(warmup):
        _, out = run_capture(cmd)
        parse_fn(out)
    wall_ms = []
    parsed = []
    for _ in range(runs):
        w, out = run_capture(cmd)
        wall_ms.append(w)
        parsed.append(parse_fn(out))
    return wall_ms, parsed


def bench_compile_runs(build_fn, warmup=WARMUP_RUNS, runs=MEASURED_RUNS):
    for w in range(warmup):
        build_fn(f"warmup_{w}")
    times = []
    for r in range(runs):
        times.append(build_fn(f"run_{r}"))
    return times


def collect_metadata():
    def cmd_out(cmd):
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()

    uname = platform.uname()
    if IS_DARWIN:
        mem_bytes = int(cmd_out(["sysctl", "-n", "hw.memsize"]))
        mem_gb = round(mem_bytes / (1024.0 * 1024.0 * 1024.0), 1)
    else:
        with open("/proc/meminfo") as f:
            mem_kb = 0
            for ln in f:
                if ln.startswith("MemTotal:"):
                    mem_kb = int(ln.split()[1])
                    break
        mem_gb = round(mem_kb / (1024.0 * 1024.0), 1)
    spar_size = os.path.getsize(SPAR_BIN)
    with open(os.path.join(ROOT, "stage1", "spar1.spar")) as f:
        spar_loc = sum(1 for _ in f)
    py_ver = cmd_out([PY_BIN, "--version"])
    try:
        np_ver = cmd_out([PY_BIN, "-c", "import numpy; print(numpy.__version__)"])
        py_np_str = f"{py_ver} + NumPy {np_ver}"
    except Exception:
        py_np_str = f"{py_ver} (no NumPy)"

    return {
        "run_date": time.strftime("%Y-%m-%d"),
        "os": f"{uname.system} {uname.release}",
        "arch": uname.machine,
        "cpu_cores": os.cpu_count(),
        "ram_gb": mem_gb,
        "methodology": f"Median of {MEASURED_RUNS} runs after {WARMUP_RUNS} warmup run; bit-for-bit checksum verification across all languages",
        "warmup_runs": WARMUP_RUNS,
        "measured_runs": MEASURED_RUNS,
        "toolchains": {
            "Spar": f"{os.path.basename(SPAR_BIN)} (self-hosted zero-C, {spar_size:,} B, {spar_loc:,} LOC)",
            "C (gcc -O2)": cmd_out([GCC_BIN, "--version"]).splitlines()[0],
            "C (gcc -O3)": cmd_out([GCC_BIN, "--version"]).splitlines()[0] + " (" + " ".join(c_o3_flags(with_openmp=True)) + ")",
            "Rust": cmd_out([RUSTC_BIN, "--version"]) + " (-C opt-level=3)",
            "Go": cmd_out([GO_BIN, "version"]),
            "Node.js": "Node.js " + cmd_out([NODE_BIN, "--version"]),
            "Python": py_ver,
            "Python+NumPy": py_np_str,
        },
    }


def run_workload1_and_5(td):
    print("\n=== Workload 1 (4-Stage Compute Pipeline) & Workload 5 (Cold Compile Time) ===", flush=True)
    c_dir = os.path.join(HERE, "compute")
    src_spar = os.path.join(c_dir, "pipeline.spar")
    src_c = os.path.join(c_dir, "pipeline.c")
    src_rs = os.path.join(c_dir, "pipeline.rs")
    src_go = os.path.join(c_dir, "pipeline.go")
    src_js = os.path.join(c_dir, "pipeline.js")
    src_py = os.path.join(c_dir, "pipeline.py")

    # Workload 5: Cold Compile Time (compile fresh copy of pipeline source to new binary each run)
    compile_results = {}

    def make_temp_src(src_path, tag, comment_prefix):
        ext = os.path.splitext(src_path)[1]
        dst = os.path.join(td, f"cmp_{tag}{ext}")
        with open(src_path, "r") as f:
            data = f.read()
        with open(dst, "w") as f:
            f.write(data + f"\n{comment_prefix} build_tag {tag}\n")
        return dst

    def time_spar_build(tag):
        s = make_temp_src(src_spar, f"spar_{tag}", "#")
        o = os.path.join(td, f"out_spar_{tag}")
        ms, _ = run_capture([SPAR_BIN, "build", s, "-o", o])
        return ms

    def time_c_o2_build(tag):
        s = make_temp_src(src_c, f"co2_{tag}", "//")
        o = os.path.join(td, f"out_co2_{tag}")
        ms, _ = run_capture([GCC_BIN, "-O2", s, "-o", o])
        return ms

    def time_c_o3_build(tag):
        s = make_temp_src(src_c, f"co3_{tag}", "//")
        o = os.path.join(td, f"out_co3_{tag}")
        ms, _ = run_capture([GCC_BIN, *c_o3_flags(with_openmp=True), s, "-o", o])
        return ms

    def time_rs_build(tag):
        s = make_temp_src(src_rs, f"rs_{tag}", "//")
        o = os.path.join(td, f"out_rs_{tag}")
        ms, _ = run_capture([RUSTC_BIN, "--edition=2021", "-C", "opt-level=3", s, "-o", o])
        return ms

    def time_go_build(tag):
        s = make_temp_src(src_go, f"go_{tag}", "//")
        o = os.path.join(td, f"out_go_{tag}")
        ms, _ = run_capture([GO_BIN, "build", "-o", o, s])
        return ms

    for name, fn in [
        ("Spar", time_spar_build),
        ("C (gcc -O2)", time_c_o2_build),
        ("C (gcc -O3)", time_c_o3_build),
        ("Go", time_go_build),
        ("Rust", time_rs_build),
    ]:
        samples = bench_compile_runs(fn)
        med = statistics.median(samples)
        compile_results[name] = {
            "median_ms": round(med, 2),
            "samples_ms": [round(x, 2) for x in samples],
        }
        print(f"  Compile {name:14s}: {med:7.2f} ms  (samples={[round(x,2) for x in samples]})", flush=True)

    # Build final binaries for Workload 1 execution
    b_spar = os.path.join(td, "w1_spar")
    b_c_o2 = os.path.join(td, "w1_c_o2")
    b_c_o3 = os.path.join(td, "w1_c_o3")
    b_rs = os.path.join(td, "w1_rs")
    b_go = os.path.join(td, "w1_go")

    run_capture([SPAR_BIN, "build", src_spar, "-o", b_spar])
    run_capture([GCC_BIN, "-O2", src_c, "-o", b_c_o2])
    run_capture([GCC_BIN, *c_o3_flags(with_openmp=True), src_c, "-o", b_c_o3])
    run_capture([RUSTC_BIN, "--edition=2021", "-C", "opt-level=3", src_rs, "-o", b_rs])
    run_capture([GO_BIN, "build", "-o", b_go, src_go])

    ncores = os.cpu_count() or 1
    omp_flags = c_o3_flags(with_openmp=True)
    has_omp = "-fopenmp" in omp_flags
    c_o3_note = f"-O3 native + OpenMP ({ncores} cores)" if has_omp else "-O3 native (single-threaded, no libomp)"
    has_numpy = subprocess.run([PY_BIN, "-c", "import numpy"], capture_output=True).returncode == 0
    targets = [
        ("Spar", [b_spar], b_spar, "par_map + multi-core NEON @"),
        ("C (gcc -O2)", [b_c_o2], b_c_o2, "single-threaded -O2"),
        ("C (gcc -O3)", [b_c_o3], b_c_o3, c_o3_note),
        ("Rust", [b_rs], b_rs, f"-C opt-level=3 + std::thread::scope ({ncores} cores)"),
        ("Go", [b_go], b_go, f"go + goroutines ({ncores} cores)"),
        ("Node.js", [NODE_BIN, src_js], None, "V8 single-threaded"),
    ]
    if has_numpy:
        targets.append(("Python+NumPy", [PY_BIN, src_py, "--numpy"], None, "CPython + OpenBLAS (S3)"))
    targets.append(("Python", [PY_BIN, src_py], None, "CPython pure"))

    expected_checks = [148933434674, 16379563605, 41490316, 1171426558]

    def parse_w1(out):
        kv = parse_kv(out)
        checks = [int(x) for x in kv["CHECKSUMS"]]
        timings_ms = [int(x) / 1000.0 for x in kv["TIMINGS_US"]]
        assert checks == expected_checks, f"CHECKSUM MISMATCH: {checks} != {expected_checks}"
        return checks, timings_ms

    compute_results = {}
    for name, cmd, bpath, note in targets:
        walls, parsed = bench_runs(cmd, parse_w1)
        med_wall = statistics.median(walls)
        med_stages = [round(statistics.median([p[1][k] for p in parsed]), 2) for k in range(5)]
        rss = measure_rss_kb(cmd)
        sz = os.path.getsize(bpath) if bpath else None
        deps_n, deps_s = ldd_info(bpath) if bpath else (None, "runtime")
        compute_results[name] = {
            "median_wall_ms": round(med_wall, 2),
            "median_internal_ms": med_stages[4],
            "stages_ms": {
                "s1_sieve_2m": med_stages[0],
                "s2_modpow_500k": med_stages[1],
                "s3_matmul_256x3": med_stages[2],
                "s4_telemetry_100k": med_stages[3],
            },
            "samples_wall_ms": [round(x, 2) for x in walls],
            "peak_rss_kb": rss,
            "binary_bytes": sz,
            "dynamic_deps": deps_s,
            "note": note,
        }
        print(
            f"  Compute {name:14s}: wall={med_wall:7.2f} ms (S1={med_stages[0]:.2f}, S2={med_stages[1]:.2f}, "
            f"S3={med_stages[2]:.2f}, S4={med_stages[3]:.2f}) RSS={rss} KB",
            flush=True,
        )

    return compute_results, compile_results, expected_checks


def run_workload2_json(td):
    print("\n=== Workload 2 (JSON Parse & Field Extract — 5,000 objects) ===", flush=True)
    j_dir = os.path.join(HERE, "json_bench")
    b_spar = os.path.join(td, "w2_spar")
    b_c_o2 = os.path.join(td, "w2_c_o2")
    b_c_o3 = os.path.join(td, "w2_c_o3")
    b_rs = os.path.join(td, "w2_rs")
    b_go = os.path.join(td, "w2_go")

    run_capture([SPAR_BIN, "build", os.path.join(j_dir, "json_bench.spar"), "-o", b_spar])
    run_capture([GCC_BIN, "-O2", os.path.join(j_dir, "json_bench.c"), "-o", b_c_o2])
    run_capture([GCC_BIN, *c_o3_flags(), os.path.join(j_dir, "json_bench.c"), "-o", b_c_o3])
    run_capture([RUSTC_BIN, "--edition=2021", "-C", "opt-level=3", os.path.join(j_dir, "json_bench.rs"), "-o", b_rs])
    run_capture([GO_BIN, "build", "-o", b_go, os.path.join(j_dir, "json_bench.go")])

    targets = [
        ("Spar", [b_spar], b_spar, "std/json.spar (pure zero-allow stateless extractor; re-validates per field)"),
        ("C (gcc -O2)", [b_c_o2], b_c_o2, "zero-dep recursive-descent RFC 8259 parser (-O2)"),
        ("C (gcc -O3)", [b_c_o3], b_c_o3, "zero-dep recursive-descent RFC 8259 parser (-O3 -march=native)"),
        ("Rust", [b_rs], b_rs, "zero-dep recursive-descent RFC 8259 parser (-C opt-level=3)"),
        ("Go", [b_go], b_go, "stdlib encoding/json (json.Unmarshal)"),
        ("Node.js", [NODE_BIN, os.path.join(j_dir, "json_bench.js")], None, "V8 native JSON.parse"),
        ("Python", [PY_BIN, os.path.join(j_dir, "json_bench.py")], None, "CPython stdlib json.loads (C _json)"),
    ]

    ref_in_bytes = None
    ref_checksum = None

    def parse_w2(out):
        kv = parse_kv(out)
        ib = int(kv["INPUT_BYTES"][0])
        ck = int(kv["CHECKSUM"][0])
        el_ms = int(kv["ELAPSED_US"][0]) / 1000.0
        return ib, ck, el_ms

    results = {}
    for name, cmd, bpath, note in targets:
        walls, parsed = bench_runs(cmd, parse_w2)
        for ib, ck, _ in parsed:
            if ref_in_bytes is None:
                ref_in_bytes, ref_checksum = ib, ck
            else:
                assert ib == ref_in_bytes and ck == ref_checksum, f"JSON MISMATCH {name}: {(ib, ck)} != {(ref_in_bytes, ref_checksum)}"
        med_parse_ms = statistics.median([p[2] for p in parsed])
        med_wall_ms = statistics.median(walls)
        rss = measure_rss_kb(cmd)
        sz = os.path.getsize(bpath) if bpath else None
        results[name] = {
            "median_parse_ms": round(med_parse_ms, 2),
            "median_wall_ms": round(med_wall_ms, 2),
            "throughput_mb_s": round((ref_in_bytes / 1e6) / (med_parse_ms / 1000.0), 1),
            "samples_parse_ms": [round(p[2], 2) for p in parsed],
            "peak_rss_kb": rss,
            "binary_bytes": sz,
            "note": note,
        }
        print(
            f"  JSON    {name:14s}: parse={med_parse_ms:6.2f} ms  wall={med_wall_ms:6.2f} ms  RSS={rss} KB",
            flush=True,
        )
    return results, {"input_bytes": ref_in_bytes, "checksum": ref_checksum, "objects": 5000}


def run_workload3_http(td):
    print("\n=== Workload 3 (HTTP/1.1 Loopback Client — 200 sequential GET /health, Connection: close) ===", flush=True)
    h_dir = os.path.join(HERE, "http_bench")
    b_srv = os.path.join(td, "w3_srv")
    b_spar = os.path.join(td, "w3_spar")
    b_c_o2 = os.path.join(td, "w3_c_o2")
    b_c_o3 = os.path.join(td, "w3_c_o3")
    b_rs = os.path.join(td, "w3_rs")
    b_go = os.path.join(td, "w3_go")

    run_capture([GCC_BIN, "-O2", os.path.join(h_dir, "http_server.c"), "-o", b_srv])
    run_capture([SPAR_BIN, "build", os.path.join(h_dir, "http_client.spar"), "-o", b_spar])
    run_capture([GCC_BIN, "-O2", os.path.join(h_dir, "http_client.c"), "-o", b_c_o2])
    run_capture([GCC_BIN, *c_o3_flags(), os.path.join(h_dir, "http_client.c"), "-o", b_c_o3])
    run_capture([RUSTC_BIN, "--edition=2021", "-C", "opt-level=3", os.path.join(h_dir, "http_client.rs"), "-o", b_rs])
    run_capture([GO_BIN, "build", "-o", b_go, os.path.join(h_dir, "http_client.go")])

    srv_proc = subprocess.Popen([b_srv, "0"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        ready_line = srv_proc.stdout.readline().strip()
        assert ready_line.startswith("READY "), f"Server failed to start: {ready_line}"
        port = ready_line.split()[1]
        print(f"  Shared local C HTTP/1.1 server listening on 127.0.0.1:{port}", flush=True)

        targets = [
            ("Spar", [b_spar, port], b_spar, "std/http.spar zero-libc + arena 524288"),
            ("C (gcc -O2)", [b_c_o2, port], b_c_o2, "POSIX sockets (-O2)"),
            ("C (gcc -O3)", [b_c_o3, port], b_c_o3, "POSIX sockets (-O3 -march=native)"),
            ("Rust", [b_rs, port], b_rs, "std::net::TcpStream (-C opt-level=3)"),
            ("Go", [b_go, port], b_go, "net/http (DisableKeepAlives: true)"),
            ("Node.js", [NODE_BIN, os.path.join(h_dir, "http_client.js"), port], None, "http.request (agent: false)"),
            ("Python", [PY_BIN, os.path.join(h_dir, "http_client.py"), port], None, "http.client.HTTPConnection"),
        ]

        ref_bytes = None
        ref_ck = None

        def parse_w3(out):
            kv = parse_kv(out)
            tb = int(kv["TOTAL_BYTES"][0])
            ck = int(kv["CHECKSUM"][0])
            el_ms = int(kv["ELAPSED_US"][0]) / 1000.0
            return tb, ck, el_ms

        results = {}
        for name, cmd, bpath, note in targets:
            walls, parsed = bench_runs(cmd, parse_w3)
            for tb, ck, _ in parsed:
                if ref_bytes is None:
                    ref_bytes, ref_ck = tb, ck
                else:
                    assert tb == ref_bytes and ck == ref_ck, f"HTTP MISMATCH {name}: {(tb, ck)} != {(ref_bytes, ref_ck)}"
            med_ms = statistics.median([p[2] for p in parsed])
            med_wall = statistics.median(walls)
            rss = measure_rss_kb(cmd)
            sz = os.path.getsize(bpath) if bpath else None
            results[name] = {
                "median_client_ms": round(med_ms, 2),
                "median_wall_ms": round(med_wall, 2),
                "req_per_sec": round(200.0 / (med_ms / 1000.0), 0),
                "samples_client_ms": [round(p[2], 2) for p in parsed],
                "peak_rss_kb": rss,
                "binary_bytes": sz,
                "note": note,
            }
            print(
                f"  HTTP    {name:14s}: client={med_ms:6.2f} ms ({200.0/(med_ms/1000.0):7.0f} req/s)  RSS={rss} KB",
                flush=True,
            )
        return results, {"requests": 200, "total_bytes": ref_bytes, "checksum": ref_ck}
    finally:
        srv_proc.terminate()
        try:
            srv_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            srv_proc.kill()


def run_workload4_arena(td):
    print("\n=== Workload 4 (50,000-Request Deterministic Arena / Request Loop) ===", flush=True)
    a_dir = os.path.join(HERE, "arena_bench")
    b_spar = os.path.join(td, "w4_spar")
    b_c_o2 = os.path.join(td, "w4_c_o2")
    b_c_o3 = os.path.join(td, "w4_c_o3")
    b_rs = os.path.join(td, "w4_rs")
    b_go = os.path.join(td, "w4_go")

    run_capture([SPAR_BIN, "build", os.path.join(a_dir, "arena_loop.spar"), "-o", b_spar])
    run_capture([GCC_BIN, "-O2", os.path.join(a_dir, "arena_loop.c"), "-o", b_c_o2])
    run_capture([GCC_BIN, *c_o3_flags(), os.path.join(a_dir, "arena_loop.c"), "-o", b_c_o3])
    run_capture([RUSTC_BIN, "--edition=2021", "-C", "opt-level=3", os.path.join(a_dir, "arena_loop.rs"), "-o", b_rs])
    run_capture([GO_BIN, "build", "-o", b_go, os.path.join(a_dir, "arena_loop.go")])

    targets = [
        ("Spar", [b_spar], b_spar, "arena 65536 zero-GC bump-reclaim (1 mmap, 0 brk)"),
        ("C (gcc -O2)", [b_c_o2], b_c_o2, "malloc/calloc/free (-O2)"),
        ("C (gcc -O3)", [b_c_o3], b_c_o3, "malloc/calloc/free (-O3 -march=native)"),
        ("Rust", [b_rs], b_rs, "Vec + String drop per iteration (-C opt-level=3)"),
        ("Go", [b_go], b_go, "slice + GC heap"),
        ("Node.js", [NODE_BIN, os.path.join(a_dir, "arena_loop.js")], None, "V8 TypedArray + GC heap"),
        ("Python", [PY_BIN, os.path.join(a_dir, "arena_loop.py")], None, "CPython bytearray/list + GC heap"),
    ]

    expected_ck = 1629579082

    def parse_w4(out):
        kv = parse_kv(out)
        ck = int(kv["CHECKSUM"][0])
        el_ms = int(kv["ELAPSED_US"][0]) / 1000.0
        assert ck == expected_ck, f"ARENA CHECKSUM MISMATCH: {ck} != {expected_ck}"
        return ck, el_ms

    results = {}
    for name, cmd, bpath, note in targets:
        walls, parsed = bench_runs(cmd, parse_w4)
        med_wall = statistics.median(walls)
        med_int = statistics.median([p[1] for p in parsed])
        rss = measure_rss_kb(cmd)
        sz = os.path.getsize(bpath) if bpath else None
        results[name] = {
            "median_wall_ms": round(med_wall, 2),
            "median_internal_ms": round(med_int, 2),
            "samples_wall_ms": [round(x, 2) for x in walls],
            "peak_rss_kb": rss,
            "binary_bytes": sz,
            "note": note,
        }
        print(
            f"  Arena   {name:14s}: wall={med_wall:7.2f} ms  RSS={rss:6d} KB",
            flush=True,
        )
    return results, {"iterations": 50000, "checksum": expected_ck}


def run_workload6_hello(td):
    print("\n=== Workload 6 (Minimal Hello World — Binary Size & Cold Startup Latency) ===", flush=True)
    h_dir = os.path.join(HERE, "hello_bench")
    b_spar = os.path.join(td, "w6_spar")
    b_spar_sb = os.path.join(td, "w6_spar_sb")
    b_c_o2 = os.path.join(td, "w6_c_o2")
    b_c_stat = os.path.join(td, "w6_c_static")
    b_rs = os.path.join(td, "w6_rs")
    b_go = os.path.join(td, "w6_go")

    run_capture([SPAR_BIN, "build", os.path.join(h_dir, "hello.spar"), "-o", b_spar])
    run_capture([SPAR_BIN, "build", os.path.join(h_dir, "hello.spar"), "--sandbox", "-o", b_spar_sb])
    run_capture([GCC_BIN, "-O2", os.path.join(h_dir, "hello.c"), "-o", b_c_o2])
    if not IS_DARWIN:
        run_capture([GCC_BIN, "-O2", "-static", os.path.join(h_dir, "hello.c"), "-o", b_c_stat])
    run_capture([RUSTC_BIN, "--edition=2021", "-C", "opt-level=3", os.path.join(h_dir, "hello.rs"), "-o", b_rs])
    run_capture([GO_BIN, "build", "-ldflags=-s -w", "-o", b_go, os.path.join(h_dir, "hello.go")])

    node_real = os.path.realpath(NODE_BIN)
    py_real = os.path.realpath(PY_BIN)

    if IS_DARWIN:
        targets = [
            ("Spar", [b_spar], b_spar, "zero-Xcode W^X Mach-O 64 (libSystem-only)"),
            ("Spar (--sandbox)", [b_spar_sb], b_spar_sb, "W^X Mach-O 64 + Darwin Seatbelt SBPL"),
            ("C (gcc -O2)", [b_c_o2], b_c_o2, "Apple clang -O2 Mach-O 64"),
            ("Rust", [b_rs], b_rs, "rustc -C opt-level=3 Mach-O 64"),
            ("Go", [b_go], b_go, "go build -ldflags=\"-s -w\" Mach-O 64"),
            ("Node.js", [NODE_BIN, os.path.join(h_dir, "hello.js")], node_real, "V8 runtime binary size"),
            ("Python", [PY_BIN, os.path.join(h_dir, "hello.py")], py_real, "CPython runtime binary size"),
        ]
    else:
        targets = [
            ("Spar", [b_spar], b_spar, "static zero-libc W^X ELF64"),
            ("Spar (--sandbox)", [b_spar_sb], b_spar_sb, "static zero-libc + Landlock + Seccomp-BPF"),
            ("C (gcc -O2)", [b_c_o2], b_c_o2, "dynamic glibc ELF64"),
            ("C (gcc -O2 -static)", [b_c_stat], b_c_stat, "static glibc ELF64"),
            ("Rust", [b_rs], b_rs, "rustc -C opt-level=3 (default dynamic glibc)"),
            ("Go", [b_go], b_go, "go build -ldflags=\"-s -w\""),
            ("Node.js", [NODE_BIN, os.path.join(h_dir, "hello.js")], node_real, "V8 runtime binary size"),
            ("Python", [PY_BIN, os.path.join(h_dir, "hello.py")], py_real, "CPython runtime binary size"),
        ]

    def parse_w6(out):
        assert out.strip() == "hello", f"Unexpected hello output: {out!r}"
        return out.strip()

    results = {}
    for name, cmd, sz_path, note in targets:
        walls, _ = bench_runs(cmd, parse_w6)
        med_ms = statistics.median(walls)
        rss = measure_rss_kb(cmd)
        sz = os.path.getsize(sz_path)
        deps_n, deps_s = ldd_info(sz_path)
        results[name] = {
            "binary_bytes": sz,
            "is_runtime_size": name in ("Node.js", "Python"),
            "median_startup_ms": round(med_ms, 2),
            "samples_startup_ms": [round(x, 2) for x in walls],
            "peak_rss_kb": rss,
            "dynamic_deps_count": deps_n,
            "dynamic_deps": deps_s,
            "note": note,
        }
        print(
            f"  Hello   {name:20s}: size={sz:12,d} B  startup={med_ms:6.2f} ms  RSS={rss:6d} KB  deps={deps_s}",
            flush=True,
        )
    return results


def main():
    global SPAR_BIN
    parser = argparse.ArgumentParser()
    parser.add_argument("--spar", default=SPAR_BIN, help="Path to spar compiler binary")
    parser.add_argument("--json-out", help="Write raw benchmark results to JSON file")
    args = parser.parse_args()
    SPAR_BIN = os.path.abspath(args.spar)

    meta = collect_metadata()
    with tempfile.TemporaryDirectory(prefix="spar_site_bench_") as td:
        w1, w5, w1_checks = run_workload1_and_5(td)
        w2, w2_meta = run_workload2_json(td)
        w3, w3_meta = run_workload3_http(td)
        w4, w4_meta = run_workload4_arena(td)
        w6 = run_workload6_hello(td)

    payload = {
        "metadata": meta,
        "raw": {
            "compute_pipeline": {"verified_checksums": w1_checks, "results": w1},
            "json_parse": {"verified": w2_meta, "results": w2},
            "http_loopback": {"verified": w3_meta, "results": w3},
            "arena_loop": {"verified": w4_meta, "results": w4},
            "cold_compile": {"workload": "4-Stage Compute Pipeline", "results": w5},
            "hello_startup": {"verified_output": "hello", "results": w6},
        },
    }

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(payload, f, indent=2)
        print(f"\nWrote raw benchmark JSON to {args.json_out}", flush=True)


if __name__ == "__main__":
    main()
