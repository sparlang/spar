# Programming Language Benchmarks

No single definitive list exists because new community suites appear constantly, and "performance" spans CPU speed, memory, I/O, startup latency, and energy use. The major programming language benchmarks fall into five categories.

## Cross-Language CPU & Algorithmic Benchmarks

These suites run identical or equivalent algorithms across many languages to compare raw execution speed, compiler optimization, and memory efficiency.

| Benchmark Suite | What It Measures | Key Tasks & Scope | Caveats |
| :--- | :--- | :--- | :--- |
| **The Computer Language Benchmarks Game (CLBG)** | Execution time, memory use, and code size across dozens of compilers and runtimes. | 10+ classic microbenchmarks (`binary-trees`, `fannkuch-redux`, `fasta`, `k-nucleotide`, `mandelbrot`, `n-body`, `pidigits`, `regex-redux`, `reverse-complement`, `spectral-norm`). | Highly hand-tuned submissions often don't reflect typical production code. |
| **Programming Language Benchmarks (`hanabi1224`)** | Automated CI-run comparisons across modern and emerging languages (Rust, Go, Zig, Nim, Crystal, C#, V, Kotlin Native, etc.). | Expands on CLBG problems in Docker/Podman server environments to compare both languages and multiple compilers/runtimes. | Implementations vary in multithreading and optimization flags, so source inspection is needed. |
| **`kostya/benchmarks`** | Idiomatic, "average developer" code performance across languages. | Brainfuck interpreter, Base64, JSON parsing, matrix multiplication (`matmul`), and prime sieves. | Prioritizes standard libraries and readable reference code over extreme micro-optimizations. |
| **Are We Fast Yet?** | Cross-language compiler and VM effectiveness. | 14 benchmarks (5 larger, 9 smaller) implemented identically across Java, JavaScript, Ruby, Crystal, Smalltalk, and Newspeak. | Designed to isolate compiler/JIT quality rather than library or ecosystem speed. |
| **Sharkbench (Computation)** | Pure mathematical compute without I/O or heap allocation. | Approximates $\pi$ using the Leibniz formula across languages on Linux. | Measures hot-loop floating-point throughput; sensitive to SIMD and fast-math flags. |
| **SPEC CPU 2017** | Industry-standard, large-scale native code performance. | Real-world workloads (1k to 1.3M lines of code) in C, C++, and Fortran—including compilers (`gcc`), compression (`xz`, `x264`), and physics/weather modeling. | Commercial license; limited to C, C++, and Fortran. |

---

## Web, Network & I/O Benchmarks

CPU microbenchmarks rarely predict backend throughput, where concurrency models, serialization, and database drivers dominate.

* **TechEmpower Web Framework Benchmarks:** The standard large-scale web stack benchmark. Tests JSON serialization, plaintext, single/multiple database queries, updates, and server-side template rendering (`Fortunes`) across hundreds of frameworks in Rust, C, C++, Java, Go, C#, JavaScript, Kotlin, PHP, and Python.
* **Sharkbench (Web Frameworks):** Measures concurrent HTTP request handling, I/O operations, and JSON serialization/deserialization across modern web frameworks.
* **Low-Level Network/Proxy Benchmarks:** Targeted I/O tests (such as TCP proxy relay benchmarks) that measure tail latency ($p99$, $p99.9$, $p99.99$) and maximum throughput rather than just averages, highlighting garbage-collection pauses in managed runtimes versus native languages.

---

## Energy & Resource Efficiency Benchmarks

* **GreenLab Energy Efficiency Study (Pereira et al.):** Measures CPU and DRAM energy consumption via hardware counters (Intel RAPL), alongside execution time and peak memory, across 27 languages using CLBG problems. Compiled languages (C, Rust, C++) consistently top energy efficiency, while interpreted languages consume significantly more energy.
* **RAPL Follow-Up Studies (e.g., UMass Amherst, 2025):** Re-evaluate language energy rankings across CLBG, SPEC CPU 2017, and DaCapo, showing that energy consumption tracks execution time closely and flagging anomalies in earlier microbenchmark-only rankings (such as TypeScript vs. JavaScript).

---

## Runtime- & Ecosystem-Specific Suites

When comparing versions, JIT compilers, or runtimes within a single language family, specialized suites replace cross-language tests:

| Ecosystem | Benchmark Suites | Focus |
| :--- | :--- | :--- |
| **JVM (Java, Kotlin, Scala)** | **DaCapo**, **Renaissance**, **SPECjvm2008** | Large real-world Java applications (25k–6M LoC in DaCapo), modern concurrency/parallelism (Renaissance), and JVM processor/memory throughput (SPECjvm2008). |
| **JavaScript / WebAssembly** | **JetStream** | Browser and JS engine performance across JavaScript and WebAssembly workloads. |
| **Python** | **pyperformance**, **PyBench** | Standardized suites for comparing CPython releases, PyPy, and alternative Python interpreters. |

---

## Popularity & Adoption Indexes (Not Performance Benchmarks)

Indexes like the **TIOBE Index** and **LangPop** are frequently grouped with benchmarks, but they measure search volume, job postings, tutorials, and community activity rather than runtime speed.