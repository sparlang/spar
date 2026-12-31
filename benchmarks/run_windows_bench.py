#!/usr/bin/env python3
"""
Native Windows x86_64 Reproducible Benchmark Suite for SparLang (6 Workloads).

Compiles and runs the canonical `benchmarks/site_bench/` workloads directly on Windows
using `spar-windows-x86_64.exe` (zero MSVC / zero MinGW / zero WSL / zero CRT DLLs),
comparing SparLang PE32+ (and `--sandbox`) head-to-head against Rust, Go, Node.js,
and Python on the exact same Windows machine with bit-for-bit checksum verification
and native Win32 `K32GetProcessMemoryInfo` Peak Working Set measurement.
"""

import argparse
import ctypes
import json
import os
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SITE_BENCH = os.path.join(HERE, "site_bench")

WARMUP_RUNS = 1
MEASURED_RUNS = 5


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


def run_with_peak_rss(cmd, env=None):
    """Run command on Windows and return (wall_ms, stdout, peak_working_set_kb)."""
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    out, err = proc.communicate()
    t1 = time.perf_counter()
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {cmd}\nSTDOUT:\n{out}\nSTDERR:\n{err}"
        )
    peak_kb = 0
    if os.name == "nt":
        try:
            k32 = ctypes.windll.kernel32
            pmc = PROCESS_MEMORY_COUNTERS()
            pmc.cb = ctypes.sizeof(pmc)
            # proc._handle is still valid until Popen.__del__ closes it
            if k32.K32GetProcessMemoryInfo(
                ctypes.c_void_p(int(proc._handle)),
                ctypes.byref(pmc),
                pmc.cb,
            ):
                peak_kb = int(pmc.PeakWorkingSetSize // 1024)
        except Exception:
            peak_kb = 0
    return (t1 - t0) * 1000.0, out, peak_kb


def parse_kv(stdout):
    res = {}
    for ln in stdout.splitlines():
        parts = ln.strip().split()
        if len(parts) >= 2:
            res[parts[0]] = parts[1:]
    return res


def bench_cmd(cmd, parse_fn, warmup=WARMUP_RUNS, runs=MEASURED_RUNS):
    for _ in range(warmup):
        _, out, _ = run_with_peak_rss(cmd)
        parse_fn(out)
    walls = []
    rss_vals = []
    parsed = []
    for _ in range(runs):
        w, out, rss = run_with_peak_rss(cmd)
        walls.append(w)
        rss_vals.append(rss)
        parsed.append(parse_fn(out))
    return {
        "median_wall_ms": round(statistics.median(walls), 2),
        "min_wall_ms": round(min(walls), 2),
        "peak_rss_kb": int(statistics.median(rss_vals)) if rss_vals else 0,
        "parsed": parsed,
    }


def start_loopback_http_server():
    """Start a lightweight Windows loopback HTTP/1.1 server matching http_server.c."""
    body = b'{"status":"ok","service":"spar-bench","v":1}'
    resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
        b"Connection: close\r\n\r\n" + body
    )
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(128)
    port = srv.getsockname()[1]
    stop_evt = threading.Event()
    srv.settimeout(0.2)

    def serve():
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 2048:
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    buf += chunk
                conn.sendall(resp)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
        try:
            srv.close()
        except OSError:
            pass

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    return port, stop_evt, th


def find_tools(spar_bin):
    tools = {
        "spar": os.path.abspath(spar_bin),
        "rustc": shutil.which("rustc"),
        "go": shutil.which("go"),
        "node": shutil.which("node"),
        "python": sys.executable,
    }
    return tools


def tool_version(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        line = (r.stdout or r.stderr).strip().splitlines()[0]
        return line.strip()
    except Exception:
        return "unavailable"


def main():
    ap = argparse.ArgumentParser(description="Native Windows x86_64 SparLang Benchmark Suite")
    ap.add_argument("--spar", required=True, help="Path to spar-windows-x86_64.exe")
    ap.add_argument("--runs", type=int, default=MEASURED_RUNS, help="Measured runs per benchmark")
    ap.add_argument("--json-out", default="", help="Optional JSON output path")
    args = ap.parse_args()

    runs = max(1, args.runs)
    tools = find_tools(args.spar)
    if not os.path.isfile(tools["spar"]):
        sys.exit(f"error: spar binary not found: {tools['spar']}")

    print("# Native Windows x86_64 Benchmark Suite (SparLang PE32+)\n")
    print(f"- **Host:** `{platform.platform()}` (`{platform.machine()}`, `{os.cpu_count()}` logical CPUs)")
    print(f"- **SparLang:** `{tool_version([tools['spar'], '--version'])}`")
    if tools["rustc"]:
        print(f"- **Rust:** `{tool_version([tools['rustc'], '--version'])}` (`-C opt-level=3`)")
    if tools["go"]:
        print(f"- **Go:** `{tool_version([tools['go'], 'version'])}`")
    if tools["node"]:
        print(f"- **Node.js:** `{tool_version([tools['node'], '--version'])}`")
    print(f"- **Python:** `{tool_version([tools['python'], '--version'])}`")
    print(f"- **Methodology:** Median of `{runs}` runs after `{WARMUP_RUNS}` warmup; exact bit-for-bit checksum verification.\n")

    results = {
        "host": {
            "platform": platform.platform(),
            "arch": platform.machine(),
            "cpus": os.cpu_count(),
        },
        "workloads": {},
    }

    with tempfile.TemporaryDirectory(prefix="spar_win_bench_") as td:
        # ------------------------------------------------------------------
        # Workload 1 & 5: 4-Stage Compute Pipeline + Cold Compile Time
        # ------------------------------------------------------------------
        c_dir = os.path.join(SITE_BENCH, "compute")
        compile_rows = {}

        def make_tagged_copy(src_path, tag, comment):
            ext = os.path.splitext(src_path)[1]
            dst = os.path.join(td, f"cmp_{tag}{ext}")
            with open(src_path, "r", encoding="utf-8") as f:
                data = f.read()
            with open(dst, "w", encoding="utf-8") as f:
                f.write(data + f"\n{comment} tag {tag}\n")
            return dst

        def bench_compile(fn):
            fn("warm")
            ts = [fn(f"r{i}") for i in range(runs)]
            return round(statistics.median(ts), 2)

        def build_spar_compute(tag):
            s = make_tagged_copy(os.path.join(c_dir, "pipeline.spar"), f"spar_{tag}", "#")
            o = os.path.join(td, f"compute_spar_{tag}.exe")
            w, _, _ = run_with_peak_rss([tools["spar"], "build", s, "--target=windows-x86_64", "-o", o])
            return w

        compile_rows["SparLang (PE32+)"] = bench_compile(build_spar_compute)

        spar_compute = os.path.join(td, "compute_spar.exe")
        run_with_peak_rss([tools["spar"], "build", os.path.join(c_dir, "pipeline.spar"), "--target=windows-x86_64", "-o", spar_compute])

        compute_targets = [("SparLang (PE32+)", [spar_compute], os.path.getsize(spar_compute))]

        if tools["rustc"]:
            def build_rs_compute(tag):
                s = make_tagged_copy(os.path.join(c_dir, "pipeline.rs"), f"rs_{tag}", "//")
                o = os.path.join(td, f"compute_rs_{tag}.exe")
                w, _, _ = run_with_peak_rss([tools["rustc"], "-C", "opt-level=3", s, "-o", o])
                return w
            compile_rows["Rust (-C opt-level=3)"] = bench_compile(build_rs_compute)
            rs_compute = os.path.join(td, "compute_rs.exe")
            run_with_peak_rss([tools["rustc"], "-C", "opt-level=3", os.path.join(c_dir, "pipeline.rs"), "-o", rs_compute])
            compute_targets.append(("Rust (-C opt-level=3)", [rs_compute], os.path.getsize(rs_compute)))

        if tools["go"]:
            def build_go_compute(tag):
                s = make_tagged_copy(os.path.join(c_dir, "pipeline.go"), f"go_{tag}", "//")
                o = os.path.join(td, f"compute_go_{tag}.exe")
                w, _, _ = run_with_peak_rss([tools["go"], "build", "-o", o, s])
                return w
            compile_rows["Go"] = bench_compile(build_go_compute)
            go_compute = os.path.join(td, "compute_go.exe")
            run_with_peak_rss([tools["go"], "build", "-o", go_compute, os.path.join(c_dir, "pipeline.go")])
            compute_targets.append(("Go", [go_compute], os.path.getsize(go_compute)))

        if tools["node"]:
            compute_targets.append(("Node.js", [tools["node"], os.path.join(c_dir, "pipeline.js")], 0))
        compute_targets.append(("Python", [tools["python"], os.path.join(c_dir, "pipeline.py")], 0))

        def parse_compute(out):
            kv = parse_kv(out)
            ck = tuple(kv["CHECKSUMS"][:4])
            tm = [int(x) for x in kv["TIMINGS_US"][:5]]
            return {"checksums": ck, "timings_us": tm}

        compute_res = {}
        ref_ck = None
        for name, cmd, bsz in compute_targets:
            # Python compute pipeline takes several seconds; cap measured runs at 2 for Python to keep CI brisk
            r_cnt = min(runs, 2) if name == "Python" else runs
            b = bench_cmd(cmd, parse_compute, warmup=1, runs=r_cnt)
            ck = b["parsed"][0]["checksums"]
            if ref_ck is None:
                ref_ck = ck
            else:
                assert ck == ref_ck, f"Compute checksum mismatch for {name}: {ck} != {ref_ck}"
            med_stages = [
                round(statistics.median([p["timings_us"][i] for p in b["parsed"]]) / 1000.0, 2)
                for i in range(5)
            ]
            compute_res[name] = {
                "sieve_ms": med_stages[0],
                "par_crypto_ms": med_stages[1],
                "matmul_ms": med_stages[2],
                "telemetry_ms": med_stages[3],
                "total_ms": med_stages[4],
                "wall_ms": b["median_wall_ms"],
                "peak_rss_kb": b["peak_rss_kb"],
                "binary_bytes": bsz,
            }
        results["workloads"]["compute"] = compute_res
        results["workloads"]["compile_ms"] = compile_rows

        # ------------------------------------------------------------------
        # Workload 2: 50,000-Iteration Deterministic Arena Loop
        # ------------------------------------------------------------------
        a_dir = os.path.join(SITE_BENCH, "arena_bench")
        spar_arena = os.path.join(td, "arena_spar.exe")
        run_with_peak_rss([tools["spar"], "build", os.path.join(a_dir, "arena_loop.spar"), "--target=windows-x86_64", "-o", spar_arena])
        arena_targets = [("SparLang (arena)", [spar_arena], os.path.getsize(spar_arena))]

        if tools["rustc"]:
            rs_arena = os.path.join(td, "arena_rs.exe")
            run_with_peak_rss([tools["rustc"], "-C", "opt-level=3", os.path.join(a_dir, "arena_loop.rs"), "-o", rs_arena])
            arena_targets.append(("Rust (-C opt-level=3)", [rs_arena], os.path.getsize(rs_arena)))
        if tools["go"]:
            go_arena = os.path.join(td, "arena_go.exe")
            run_with_peak_rss([tools["go"], "build", "-o", go_arena, os.path.join(a_dir, "arena_loop.go")])
            arena_targets.append(("Go", [go_arena], os.path.getsize(go_arena)))
        if tools["node"]:
            arena_targets.append(("Node.js", [tools["node"], os.path.join(a_dir, "arena_loop.js")], 0))
        arena_targets.append(("Python", [tools["python"], os.path.join(a_dir, "arena_loop.py")], 0))

        def parse_arena(out):
            kv = parse_kv(out)
            return {"checksum": kv["CHECKSUM"][0], "elapsed_us": int(kv["ELAPSED_US"][0])}

        arena_res = {}
        ref_ack = None
        for name, cmd, bsz in arena_targets:
            r_cnt = min(runs, 2) if name == "Python" else runs
            b = bench_cmd(cmd, parse_arena, warmup=1, runs=r_cnt)
            ck = b["parsed"][0]["checksum"]
            if ref_ack is None:
                ref_ack = ck
            else:
                assert ck == ref_ack, f"Arena checksum mismatch for {name}: {ck} != {ref_ack}"
            arena_res[name] = {
                "elapsed_ms": round(statistics.median([p["elapsed_us"] for p in b["parsed"]]) / 1000.0, 2),
                "wall_ms": b["median_wall_ms"],
                "peak_rss_kb": b["peak_rss_kb"],
                "binary_bytes": bsz,
            }
        results["workloads"]["arena"] = arena_res

        # ------------------------------------------------------------------
        # Workload 3: Schema-Validated JSON Decode (5,000 docs)
        # ------------------------------------------------------------------
        j_dir = os.path.join(SITE_BENCH, "json_bench")
        spar_json = os.path.join(td, "json_spar.exe")
        run_with_peak_rss([tools["spar"], "build", os.path.join(j_dir, "json_bench.spar"), "--target=windows-x86_64", "-o", spar_json])
        json_targets = [("SparLang (json_decode<T>)", [spar_json], os.path.getsize(spar_json))]

        if tools["rustc"]:
            rs_json = os.path.join(td, "json_rs.exe")
            run_with_peak_rss([tools["rustc"], "-C", "opt-level=3", os.path.join(j_dir, "json_bench.rs"), "-o", rs_json])
            json_targets.append(("Rust (-C opt-level=3)", [rs_json], os.path.getsize(rs_json)))
        if tools["go"]:
            go_json = os.path.join(td, "json_go.exe")
            run_with_peak_rss([tools["go"], "build", "-o", go_json, os.path.join(j_dir, "json_bench.go")])
            json_targets.append(("Go", [go_json], os.path.getsize(go_json)))
        if tools["node"]:
            json_targets.append(("Node.js", [tools["node"], os.path.join(j_dir, "json_bench.js")], 0))
        json_targets.append(("Python", [tools["python"], os.path.join(j_dir, "json_bench.py")], 0))

        def parse_json(out):
            kv = parse_kv(out)
            return {
                "checksum": kv["CHECKSUM"][0],
                "elapsed_us": int(kv["ELAPSED_US"][0]),
                "input_bytes": int(kv["INPUT_BYTES"][0]),
            }

        json_res = {}
        ref_jck = None
        for name, cmd, bsz in json_targets:
            b = bench_cmd(cmd, parse_json, warmup=1, runs=runs)
            ck = b["parsed"][0]["checksum"]
            if ref_jck is None:
                ref_jck = ck
            else:
                assert ck == ref_jck, f"JSON checksum mismatch for {name}: {ck} != {ref_jck}"
            med_us = statistics.median([p["elapsed_us"] for p in b["parsed"]])
            in_b = b["parsed"][0]["input_bytes"]
            mb_s = round((in_b / (1024.0 * 1024.0)) / max(med_us / 1e6, 1e-9), 1)
            json_res[name] = {
                "elapsed_ms": round(med_us / 1000.0, 2),
                "throughput_mbs": mb_s,
                "peak_rss_kb": b["peak_rss_kb"],
                "binary_bytes": bsz,
            }
        results["workloads"]["json"] = json_res

        # ------------------------------------------------------------------
        # Workload 4: Minimal Binary Size, Cold Start & --sandbox Overhead
        # ------------------------------------------------------------------
        h_dir = os.path.join(SITE_BENCH, "hello_bench")
        spar_hello = os.path.join(td, "hello_spar.exe")
        spar_hello_sb = os.path.join(td, "hello_spar_sandbox.exe")
        run_with_peak_rss([tools["spar"], "build", os.path.join(h_dir, "hello.spar"), "--target=windows-x86_64", "-o", spar_hello])
        run_with_peak_rss([tools["spar"], "build", os.path.join(h_dir, "hello.spar"), "--target=windows-x86_64", "--sandbox", "-o", spar_hello_sb])
        hello_targets = [
            ("SparLang (PE32+)", [spar_hello], os.path.getsize(spar_hello)),
            ("SparLang (--sandbox)", [spar_hello_sb], os.path.getsize(spar_hello_sb)),
        ]
        if tools["rustc"]:
            rs_hello = os.path.join(td, "hello_rs.exe")
            run_with_peak_rss([tools["rustc"], "-C", "opt-level=3", os.path.join(h_dir, "hello.rs"), "-o", rs_hello])
            hello_targets.append(("Rust (-C opt-level=3)", [rs_hello], os.path.getsize(rs_hello)))
        if tools["go"]:
            go_hello = os.path.join(td, "hello_go.exe")
            run_with_peak_rss([tools["go"], "build", "-o", go_hello, os.path.join(h_dir, "hello.go")])
            hello_targets.append(("Go", [go_hello], os.path.getsize(go_hello)))
        if tools["node"]:
            hello_targets.append(("Node.js", [tools["node"], os.path.join(h_dir, "hello.js")], 0))
        hello_targets.append(("Python", [tools["python"], os.path.join(h_dir, "hello.py")], 0))

        def parse_hello(out):
            assert out.strip() == "hello", f"unexpected hello output: {out!r}"
            return True

        hello_res = {}
        for name, cmd, bsz in hello_targets:
            b = bench_cmd(cmd, parse_hello, warmup=2, runs=max(runs, 7))
            hello_res[name] = {
                "binary_bytes": bsz,
                "cold_start_ms": b["median_wall_ms"],
                "peak_rss_kb": b["peak_rss_kb"],
            }
        results["workloads"]["hello"] = hello_res

        # ------------------------------------------------------------------
        # Workload 6: Live Loopback HTTP/1.1 Client (200 reqs over ws2_32.dll)
        # ------------------------------------------------------------------
        http_dir = os.path.join(SITE_BENCH, "http_bench")
        spar_http = os.path.join(td, "http_spar.exe")
        run_with_peak_rss([tools["spar"], "build", os.path.join(http_dir, "http_client.spar"), "--target=windows-x86_64", "-o", spar_http])
        port, stop_evt, th = start_loopback_http_server()
        try:
            http_targets = [("SparLang (ws2_32)", [spar_http, str(port)], os.path.getsize(spar_http))]
            if tools["rustc"]:
                rs_http = os.path.join(td, "http_rs.exe")
                run_with_peak_rss([tools["rustc"], "-C", "opt-level=3", os.path.join(http_dir, "http_client.rs"), "-o", rs_http])
                http_targets.append(("Rust (-C opt-level=3)", [rs_http, str(port)], os.path.getsize(rs_http)))
            if tools["go"]:
                go_http = os.path.join(td, "http_go.exe")
                run_with_peak_rss([tools["go"], "build", "-o", go_http, os.path.join(http_dir, "http_client.go")])
                http_targets.append(("Go", [go_http, str(port)], os.path.getsize(go_http)))
            if tools["node"]:
                http_targets.append(("Node.js", [tools["node"], os.path.join(http_dir, "http_client.js"), str(port)], 0))
            http_targets.append(("Python", [tools["python"], os.path.join(http_dir, "http_client.py"), str(port)], 0))

            def parse_http(out):
                kv = parse_kv(out)
                return {
                    "checksum": kv["CHECKSUM"][0],
                    "total_bytes": int(kv["TOTAL_BYTES"][0]),
                    "elapsed_us": int(kv["ELAPSED_US"][0]),
                }

            http_res = {}
            ref_hck = None
            for name, cmd, bsz in http_targets:
                b = bench_cmd(cmd, parse_http, warmup=1, runs=3)
                ck = (b["parsed"][0]["checksum"], b["parsed"][0]["total_bytes"])
                if ref_hck is None:
                    ref_hck = ck
                else:
                    assert ck == ref_hck, f"HTTP checksum mismatch for {name}: {ck} != {ref_hck}"
                med_ms = round(statistics.median([p["elapsed_us"] for p in b["parsed"]]) / 1000.0, 2)
                http_res[name] = {
                    "elapsed_ms": med_ms,
                    "req_per_sec": round(200.0 / max(med_ms / 1000.0, 1e-6), 0),
                    "peak_rss_kb": b["peak_rss_kb"],
                    "binary_bytes": bsz,
                }
            results["workloads"]["http"] = http_res
        finally:
            stop_evt.set()
            th.join(timeout=2.0)

    # ------------------------------------------------------------------
    # Print Markdown Scorecard Tables
    # ------------------------------------------------------------------
    print("## 1. 4-Stage Compute Pipeline (Sieve 2M + CreateThread par_map 500K + AVX2/FMA Matmul + Telemetry)\n")
    print("| Language | Sieve (ms) | Parallel Crypto (ms) | Matmul 256x256x3 (ms) | Telemetry (ms) | Total (ms) | Peak RSS (KB) | Binary Size |")
    print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for name, d in results["workloads"]["compute"].items():
        bs = f"{d['binary_bytes']:,} B" if d["binary_bytes"] else "interpreted"
        print(f"| **{name}** | {d['sieve_ms']} | {d['par_crypto_ms']} | {d['matmul_ms']} | {d['telemetry_ms']} | **{d['total_ms']}** | {d['peak_rss_kb']:,} | {bs} |")

    print("\n## 2. Deterministic Arena Loop (50,000 Iterations)\n")
    print("| Language | Elapsed (ms) | Wall (ms) | Peak RSS (KB) | Binary Size |")
    print("| :--- | ---: | ---: | ---: | ---: |")
    for name, d in results["workloads"]["arena"].items():
        bs = f"{d['binary_bytes']:,} B" if d["binary_bytes"] else "interpreted"
        print(f"| **{name}** | **{d['elapsed_ms']}** | {d['wall_ms']} | {d['peak_rss_kb']:,} | {bs} |")

    print("\n## 3. Schema-Validated JSON Decode (5,000 Documents)\n")
    print("| Language | Elapsed (ms) | Throughput (MB/s) | Peak RSS (KB) | Binary Size |")
    print("| :--- | ---: | ---: | ---: | ---: |")
    for name, d in results["workloads"]["json"].items():
        bs = f"{d['binary_bytes']:,} B" if d["binary_bytes"] else "interpreted"
        print(f"| **{name}** | **{d['elapsed_ms']}** | {d['throughput_mbs']} | {d['peak_rss_kb']:,} | {bs} |")

    print("\n## 4. Minimal Binary Size, Cold Startup & Native `--sandbox` Overhead\n")
    print("| Target | Binary Size | Cold Start (ms) | Peak RSS (KB) |")
    print("| :--- | ---: | ---: | ---: |")
    for name, d in results["workloads"]["hello"].items():
        bs = f"{d['binary_bytes']:,} B" if d["binary_bytes"] else "interpreted"
        print(f"| **{name}** | **{bs}** | {d['cold_start_ms']} | {d['peak_rss_kb']:,} |")

    print("\n## 5. Native Windows Cold Compile Speed (`compute/pipeline`)\n")
    print("| Compiler | Median Compile Time (ms) |")
    print("| :--- | ---: |")
    for name, ms in results["workloads"]["compile_ms"].items():
        print(f"| **{name}** | **{ms}** |")

    print("\n## 6. Live Loopback HTTP/1.1 Client (200 Requests)\n")
    print("| Language | Elapsed (ms) | Throughput (req/s) | Peak RSS (KB) | Binary Size |")
    print("| :--- | ---: | ---: | ---: | ---: |")
    for name, d in results["workloads"]["http"].items():
        bs = f"{d['binary_bytes']:,} B" if d["binary_bytes"] else "interpreted"
        print(f"| **{name}** | **{d['elapsed_ms']}** | {d['req_per_sec']:.0f} | {d['peak_rss_kb']:,} | {bs} |")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        print(f"\nWrote JSON results to {args.json_out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
