# SparLang Live `main` Benchmarks (Linux `aarch64` / ARM64)

> **Historical `v0.9.1` Linux ARM64 Benchmark Snapshot — Measured live on `sparlang/spar` `main` (`a5cbd9f`)**
> - **Methodology note:** The checked-in tables and JSON artifacts below are historical **`v0.9.1`** Linux ARM64 measurements where the network suites (Tables 2C & 2D) ran **1 measured burst** per server. The current [`benchmarks/run_standard_bench.py`](run_standard_bench.py) harness now runs **4 counterbalanced bursts** per server for lower variance.
> - **Host:** Linux `7.0.0-1025-nvidia` (`aarch64`, 20 cores — P-core CPU 19 @ `3.9 GHz`, E-core CPU 0 @ `2.81 GHz`)
> - **Toolchains:**
>   - **SparLang:** `spar` (self-hosted zero-C, default + `--sandbox` Landlock & Seccomp-BPF)
>   - **Rust:** `rustc 1.100.1` (`-C opt-level=3`)
>   - **Go:** `go1.27.5 linux/arm64`
>   - **C:** `gcc 13.3.0` (`-O2` / `-O3 -march=native`)
>   - **Node.js:** `v22.23.5`
>   - **Python:** `3.12.3`
> - **Methodology:**
>   - **Site & CPU suites (Sections 1, 2A, 2B):** 1 warmup + **5 measured runs (median)** for compiled runtimes & Node.js; **3 measured runs (median)** for slower multi-second Python 3 CPU rows (`leibniz_pi`, `nbody`, `spectral_norm`, `mandelbrot`, plus E-core `brainfuck`). Exact bit-for-bit output checksum parity verified across all languages.
>   - **Network suites (Tables 2C & 2D):** **1 measured burst** per server after warmup (`16 conns × 1,000 reqs` HTTP/1.1; `128 B` framed round-trips TCP relay).
>   - **Fairness & architecture disclosures:**
>     - `binary_trees`: Spar uses scoped `arena` bump-and-reset allocation, whereas the reference Rust (`Box::new`), C (`malloc`/`free`), and Go (GC heap) implementations allocate per-node on the heap.
>     - Table 2C (HTTP/1.1): Spar uses 8 `SO_REUSEPORT` `epoll` workers, Rust spawns a `std::thread` per connection, Go uses `net/http` goroutines, and C uses a single-threaded `epoll` loop — throughput therefore reflects both runtime efficiency and server concurrency architecture.
>   - Raw JSON reports saved alongside this file in [`results_main_site_aarch64.json`](results_main_site_aarch64.json) and [`results_main_standard_aarch64.json`](results_main_standard_aarch64.json).

---

## 1. 7-Language Site Benchmark Suite (`benchmarks/site_bench/run_all.py`)

### Minimal Hello World — Binary Size, Startup & Dependencies

| Runtime | Binary Size | Cold Startup | Peak RSS | Dynamic Deps |
| :--- | ---: | ---: | ---: | :--- |
| **SparLang** | **`680 B`** | **`0.19 ms`** | **`192 KB`** | `0` (static) |
| **SparLang (`--sandbox`)** | **`928 B`** | **`0.60 ms`** | **`192 KB`** | `0` (static) |
| C (`gcc -O2`) | `70,312 B` | `0.60 ms` | `1,064 KB` | `1` (`libc.so.6`) |
| C (`gcc -O2 -static`) | `639,760 B` | `0.45 ms` | `388 KB` | `0` (static) |
| Go (`go1.27.5`) | `1,573,024 B` | `1.49 ms` | `1,840 KB` | `0` (static) |
| Rust (`-O3`) | `4,576,960 B` | `0.49 ms` | `1,692 KB` | `2` (`libgcc_s`, `libc`) |
| Python `3.12` | `7,845,064 B` | `15.80 ms` | `9,740 KB` | `4` |
| Node.js `v22` | `122,295,568 B` | `22.22 ms` | `43,704 KB` | `6` |

### Cold Compile Time, Compute, JSON, HTTP Loopback & Arena Loop

| Workload | SparLang | C (`gcc -O2`) | C (`gcc -O3`) | Rust (`-O3`) | Go | Node.js | Python 3 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Cold Compile** | **`1.44 ms`** | `61.79 ms` | `78.65 ms` | `211.36 ms` | `114.12 ms` | — | — |
| **4-Stage Compute** | `18.98 ms` | `46.80 ms` | `10.89 ms` | `13.03 ms` | `15.90 ms` | `218.28 ms` | `2031.67 ms` (`445.56 ms` NumPy) |
| **JSON Parse (5K objs)** | **`1.51 ms`** (`6.09 ms` wall) | `0.91 ms` (`3.06 ms` wall) | `0.61 ms` (`1.93 ms` wall) | `0.65 ms` (`1.85 ms` wall) | `4.84 ms` (`8.84 ms` wall) | `3.71 ms` (`31.75 ms` wall) | `6.21 ms` (`20.18 ms` wall) |
| **HTTP Loopback (200 GETs)** | **`5.57 ms`** (`35,939 req/s`, **`192 KB` RSS**) | `5.86 ms` (`1,260 KB`) | `8.98 ms` (`1,260 KB`) | `4.62 ms` (`1,692 KB`) | `37.12 ms` (`10,556 KB`) | `31.53 ms` (`54,764 KB`) | `10.89 ms` (`17,284 KB`) |
| **50K-Req Arena Loop** | **`13.43 ms`** (**`192 KB` RSS**) | `16.08 ms` (`1,368 KB`) | `11.55 ms` (`1,256 KB`) | `16.17 ms` (`1,668 KB`) | `23.15 ms` (`2,288 KB`) | `210.14 ms` (`94,488 KB`) | `1235.49 ms` (`9,740 KB`) |

---

## 2. 10-Workload Industry-Standard Suite (`benchmarks/run_standard_bench.py --runs 5`)

### Table 2A: CPU Benchmarks — P-Core (CPU 19 @ 3.9 GHz, all runtimes pinned identically)

| Workload | Origin | Spar | Spar (`--sandbox`) | Rust (`-O3`) | Go | C (`gcc -O3`) | Node.js | Python 3 | Spar vs Py |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `leibniz_pi` | Sharkbench (CPU) | **27.45 ms** | 28.38 ms | 28.01 ms | 27.17 ms | 27.06 ms | 45.46 ms | 4302.45 ms | **156.7x** |
| `nbody` | CLBG (n-body) | **38.02 ms** | 38.67 ms | 41.25 ms | 33.54 ms | 34.69 ms | 69.78 ms | 6545.83 ms | **172.2x** |
| `spectral_norm` | CLBG (spectral-norm) | **22.10 ms** | 22.59 ms | 22.05 ms | 22.68 ms | 23.52 ms | 44.28 ms | 3164.06 ms | **143.2x** |
| `mandelbrot` | CLBG (mandelbrot) | **65.60 ms** | 65.86 ms | 64.40 ms | 79.31 ms | 60.53 ms | 83.22 ms | 6111.46 ms | **93.2x** |
| `binary_trees` | CLBG (binary-trees) | **16.83 ms** | 17.64 ms | 35.89 ms | 55.83 ms | 32.51 ms | 52.12 ms | 182.24 ms | **10.8x** |
| `fannkuch_redux` | CLBG (fannkuch-redux) | **10.20 ms** | 10.73 ms | 10.03 ms | 10.19 ms | 9.26 ms | 29.30 ms | 384.11 ms | **37.7x** |
| `knucleotide` | CLBG (k-nucleotide) | **5.88 ms** | 6.60 ms | 6.80 ms | 8.22 ms | 6.49 ms | 63.69 ms | 148.71 ms | **25.3x** |
| `brainfuck` | kostya/benchmarks | **8.85 ms** | 9.68 ms | 7.51 ms | 8.42 ms | 8.62 ms | 35.24 ms | 1245.12 ms | **140.7x** |

### Table 2B: CPU Benchmarks — E-Core (CPU 0 @ 2.81 GHz, all runtimes pinned identically)

| Workload | Origin | Spar | Spar (`--sandbox`) | Rust (`-O3`) | Go | C (`gcc -O3`) | Node.js | Python 3 | Spar vs Py |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `leibniz_pi` | Sharkbench (CPU) | **43.06 ms** | 44.45 ms | 45.98 ms | 41.60 ms | 40.27 ms | 100.10 ms | 8064.93 ms | **187.3x** |
| `nbody` | CLBG (n-body) | **119.01 ms** | 119.33 ms | 119.13 ms | 80.47 ms | 90.86 ms | 167.87 ms | 11932.03 ms | **100.3x** |
| `spectral_norm` | CLBG (spectral-norm) | **42.52 ms** | 43.70 ms | 42.00 ms | 44.70 ms | 37.21 ms | 92.03 ms | 6217.02 ms | **146.2x** |
| `mandelbrot` | CLBG (mandelbrot) | **125.39 ms** | 126.23 ms | 120.29 ms | 131.08 ms | 112.41 ms | 154.53 ms | 11182.24 ms | **89.2x** |
| `binary_trees` | CLBG (binary-trees) | **28.38 ms** | 29.02 ms | 76.95 ms | 88.65 ms | 64.03 ms | 83.24 ms | 349.92 ms | **12.3x** |
| `fannkuch_redux` | CLBG (fannkuch-redux) | **16.22 ms** | 16.96 ms | 15.51 ms | 16.48 ms | 16.84 ms | 53.84 ms | 710.98 ms | **43.8x** |
| `knucleotide` | CLBG (k-nucleotide) | **9.73 ms** | 10.25 ms | 12.10 ms | 14.23 ms | 9.83 ms | 109.75 ms | 275.82 ms | **28.4x** |
| `brainfuck` | kostya/benchmarks | **17.78 ms** | 18.08 ms | 15.12 ms | 16.19 ms | 16.55 ms | 64.11 ms | 2308.07 ms | **129.8x** |

### Table 2C: TechEmpower-Style Concurrent HTTP/1.1 (`/plaintext` + `/json`, 16 conns x 1,000 reqs)

| Runtime | Throughput (req/s) | p50 (us) | p99 (us) | p99.9 (us) | Peak RSS | Binary Size | Compile |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Spar** | **739,176.6** | **14.0** | **49.8** | **163.5** | **292 KB** | **16.8 KB** | **1.82 ms** |
| **Spar (`--sandbox`)** | **570,768.2** | **17.8** | **49.2** | **143.8** | **292 KB** | **16.8 KB** | **1.21 ms** |
| Rust (`-O3`) | 686,645.2 | 19.6 | 57.0 | 210.0 | 2,012 KB | 4.45 MB | 194.81 ms |
| Go | 276,017.3 | 33.8 | 451.6 | 886.1 | 16,560 KB | 8.66 MB | 307.35 ms |
| C (`gcc -O3`) | 218,144.5 | 62.6 | 180.3 | 249.2 | 1,344 KB | 69.4 KB | 40.17 ms |
| Node.js | 94,591.8 | 113.9 | 544.9 | 1095.9 | 63,008 KB | — | — |
| Python 3 | 62,498.4 | 201.5 | 939.4 | 1712.6 | 11,436 KB | — | — |

### Table 2D: Low-Level TCP Relay Proxy Tail Latency (128 B Framed Round-Trips)

| Runtime | Throughput (msg/s) | p50 (us) | p99 (us) | p99.9 (us) | p99.99 (us) | Peak RSS | Binary Size |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Spar** | **160,993.6** | 41.5 | **61.9** | **298.8** | **324.9** | **272 KB** | **16.1 KB** |
| **Spar (`--sandbox`)** | **147,022.9** | **33.5** | 173.2 | 306.6 | **405.1** | **272 KB** | **16.1 KB** |
| Rust (`-O3`) | 190,041.1 | 36.1 | 98.2 | 325.3 | 1329.5 | 2,180 KB | 4.45 MB |
| Go | 111,120.0 | 58.9 | 198.6 | 332.1 | 7770.3 | 5,864 KB | 3.07 MB |
| C (`gcc -O3`) | 89,768.2 | 76.2 | 319.7 | 444.9 | 617.6 | 1,264 KB | 69.5 KB |
| Node.js | 73,934.4 | 78.9 | 356.9 | 534.7 | 990.9 | 57,388 KB | — |
| Python 3 | 43,813.0 | 149.3 | 627.3 | 964.9 | 3543.2 | 12,072 KB | — |
