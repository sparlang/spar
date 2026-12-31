# SparLang

**Write code as clean as Python. Compile in ~1–3 ms. Ship tiny, fast, kernel-sandboxed binaries anywhere — with zero external toolchains.**

SparLang (`spar` CLI, `.spar` files) is a compiled, memory-safe systems and AI language designed to feel calm and clear to both humans and AI coding assistants. One ~5 MB standalone binary (~1.5 MB compressed) compiles your code directly to native executables for Linux, macOS, Windows, and WebAssembly — no C compiler, no LLVM, no Xcode, no MSVC, and no runtime to install.

[**Try in 60 Seconds**](docs/TRY_SPARLANG.md) · [Wasm Playground](playground/README.md) · [`.sparow` AI Cartridges](examples/sparow_cartridges/README.md) · [Why We Built SparLang](#why-we-built-sparlang) · [What's New in v0.9.5](#whats-new-in-v095) · [Supported Targets](#supported-targets) · [Benchmarks](#performance-at-a-glance) · [Sandbox Proof](examples/sandbox_proof.spar) · [Security Audit Roadmap](SECURITY.md#pre-10-security-lab-audit-roadmap)

> [!WARNING]
> **Pre-1.0 Preview & Security Audit Status — Do Not Use in Production Yet**
>
> SparLang `v0.9.5` is a **pre-1.0 preview release for research, experimentation, and evaluation**. **Do NOT use SparLang, `std/crypto`, `std/tls`, `std/quic`, or `--sandbox` in production or safety-critical systems yet.**
>
> - **Why `v0.9.5` at first public release?** SparLang was developed privately through nine internal milestones—from the retired Stage 0 bootstrap through the self-hosted 5-target Stage 1 compiler, 50 zero-C standard library modules, `.sparow` signed AI cartridges, and four internal security-hardening sweeps. `v0.9.x` is our feature-complete pre-1.0 public preview; `v1.0.0` is reserved for after independent third-party security audits and community soak.
> - **Verified today:** Exact 3-stage self-hosted bit-for-bit bootstrap (`stage1 == stage2 == stage3`), `110` registered test suites (`3,355` passing checks on the full Linux ARM64 run, `0` failures; `96` eligible suites on Apple Silicon macOS with Linux-only suites skipped), NIST FIPS 203/204/205, Wycheproof, and RFC 8259/8446/9112 KAT vectors, internal differential fuzzing, `dudect`-style constant-time timing checks, and `SL-01..SL-05` hardening ([Internal Pre-Audit Security Self-Assessment](docs/SECURITY_SELF_ASSESSMENT.md)), plus live OS kernel `--sandbox` proofs (`examples/sandbox_proof.spar` on Linux & macOS; 3-layer Windows sandbox in `GETTING_STARTED_WINDOWS.md`).
> - **Required before `v1.0` production sign-off** (see [Pre-1.0 Security-Lab Audit Roadmap](SECURITY.md#pre-10-security-lab-audit-roadmap)):
>   1. **Independent Third-Party Cryptography Audit** (constant-time / hardware timing-side-channel verification via `dudect`/cycle testing on ARM64 & `x86_64`, RNG/fault-injection review, and TLS 1.3 / QUIC state-machine audit).
>   2. **Compiler & Runtime Security Audit** (structure-aware differential fuzzing of `stage1/` lexer/parser/prover/codegen, compiler table-bounds & integer-overflow review, cross-ABI calling-convention fuzzing across AAPCS64/SysV AMD64/Darwin ARM64/Win64, and `arena`/`Secret<T>` lifetime soundness review).
>   3. **OS Sandbox Escape Audit** (external kernel-security review of synthesized Linux Landlock + Seccomp-BPF bytecode, macOS Seatbelt SBPL, and Windows 3-Layer Job/Mitigation/Low-IL/NTFS-DACL policies, including `io_uring`, thread-pool, and symlink TOCTOU surfaces).
>   4. **Reproducible Builds & Supply-Chain Attestation** on clean, isolated multi-OS CI runners.

---

## Why We Built SparLang

Most developers run into the same frustrating trade-off every day:

- **High-level languages** (Python, JavaScript) are a joy to read and write, until you hit slow startup times, gigabytes of RAM, tangled dependency trees, and code that can quietly read any file or call any URL on your machine.
- **Systems languages** (C, C++, Rust) give you real speed and control, but often ask you to trade away simplicity — fighting multi-gigabyte toolchains, slow builds, steep syntax, and complex sandboxing setup just to ship a small tool.

And today, **humans and AI write software together**. That makes the gap even sharper. When you (or an AI assistant) generate a CLI tool, a local data utility, or a backend service, you shouldn't have to read 2,000 lines of code or spin up a Docker container just to trust it. You should be able to glance at the top three lines of a file, immediately see every permission it asks for, compile it in ~1–3 ms, and let the compiler and OS kernel enforce that promise automatically.

That is why we built SparLang around five simple ideas:

1. **Readable first, for people and AI alike** — Plain English keywords, braced blocks, one `for` loop, and no punctuation soup. Contracts (`given` / `ensure`), data invariants (`check`), and runnable `example` tests live right alongside your functions, so intent stays obvious months later.
2. **Deny by default, enforced by the OS** — Every `.spar` file starts with **zero permissions (`0 allow`)**. Filesystem reads (`allow fs.read`) and writes (`allow fs.write`), network listeners (`allow net.listen`) and outbound connections (`allow net.connect`), subprocesses (`allow proc`), and environment access (`allow env`) are all denied unless explicitly declared. Opting into `--sandbox` compiles those declarations straight into native OS kernel sandboxes on Linux, macOS, and Windows.
3. **One binary, zero toolchain headaches** — SparLang compiles itself from a compact pure-SparLang compiler (**14 extracted modules + 1 driver = 15 files** in `stage1/`). You never need to install GCC, Clang, LLVM, Xcode, MSVC, or a cross-linker — even when cross-compiling from a Mac to Windows, Linux, or WebAssembly.
4. **Fast, tiny, and predictable** — Single-file compiles finish in **~1–3 ms** on Linux ARM64 & Apple Silicon (`1.44 ms` measured cold compile on Linux ARM64), minimal native binaries start at **568–680 bytes** on Linux (**2 KB** on Windows, **37 bytes** identity / **43 bytes** wrapping add / **139 bytes** `add_mul` / **136 bytes** WASI hello for WebAssembly), and scoped arenas keep memory flat with zero garbage-collection pauses.
5. **Batteries included, without dependency bloat** — 50 built-in zero-C standard library modules (`1,231` public functions) cover JSON, HTTP/HTTPS, QUIC/TLS 1.3, modern and CNSA 2.0 Level 5 post-quantum cryptography (`ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA-SHA2-256f`), `.sparow` post-quantum signed pure-data AI cartridges (`std/sparow*`) & quantized local inference (`std/infer*`), generational arenas (`std/gen_arena`), CSV, regex, SQL-style tables, binary codecs (`std/mem`), fixed-point math (`std/fixed`), compiled DFAs (`std/dfa`), lock-free queues (`std/sync`), vector search, classical ML (`std/ml`), and deterministic simulation.

---

## What's New in `v0.9.5`

`v0.9.5` keeps the exact same calm syntax, zero-C compiler, and 680-byte minimal binary floor while advancing kernel-enforced security, post-quantum cryptography, and low-level systems primitives:

- **`.sparow` Post-Quantum Signed Pure-Data AI Cartridges (`std/sparow*`, `std/infer*`, [`examples/sparow_cartridges/`](examples/sparow_cartridges/README.md)):** Compile one immutable `--sandbox` binary and hot-swap zero-copy `mmap` pure-data cartridges bundling quantized weights (`Q4_K`, `Q8_0`, `TQ1_58`, `F32`/`F16`/`BF16`), `"SCNT"` domain contracts, O(1) `"SDFA"` finite-state grammars, and pure-Spar `ML-DSA-65 + BLAKE3` tamper seals (zero Python/Pickle). Includes 4 runnable `--sandbox` demos (AI RPG NPCs, offline vibe-check, zero-FFmpeg audio synth, and offline streaming TinyASR EN↔ES voice sidecars).
- **NSA CNSA 2.0 Level 5 Post-Quantum Cryptography (`std/crypto`, `std/tls`, `std/quic`, `std/x509`, `std/mesh`, `std/trace`):** Pure-SparLang FIPS 203 `ML-KEM-1024`, FIPS 204 `ML-DSA-87`, FIPS 205 `SLH-DSA-SHA2-256f`, hybrid TLS 1.3 / QUIC key exchange, and CycloneDX 1.6 CBOM (`spar inspect --cbom`) with `--strict-pqc` enforcement (`E0408`).
- **Self-Contained Kernel Sandbox Proof (`examples/sandbox_proof.spar`):** On Linux & macOS, run `spar build --sandbox examples/sandbox_proof.spar -o /tmp/sandbox_proof && /tmp/sandbox_proof` to see live OS kernel confinement (Landlock LSM + Seccomp-BPF on Linux, Seatbelt SBPL on macOS) verified end-to-end (5/5 checks). On Windows, `--sandbox` enforces Job Objects + Process Mitigations + Low IL with canonical drive-letter paths (see [Windows Guide](docs/platforms/GETTING_STARTED_WINDOWS.md)).
- **Generational Arenas (`std/gen_arena`), Lexical `scope allow(...)`, Compile-Time Taint (`--strict-taint`) & `@proved` Zero-Trap Verification:** Prevent use-after-free bugs with ABA-safe generational handles, narrow privileges lexically, track untrusted inputs statically (`E0413`), and prove zero runtime traps (`E0606`).
- **Static `.rodata` `const` Tables, Zero-Copy `bytes_view` & `par for`:** Keep lookup tables in read-only `W^X` memory with zero startup allocations, slice gigabyte buffers in `O(1)` RAM, and write compiler-checked race-free parallel loops with `std/sync` atomics and `io_uring`.
- **Interactive Browser WebAssembly Playground:** Compile pure `0 allow` SparLang straight to tiny `0`-import `.wasm` modules (with Wasm SIMD128 acceleration) and try live interactive demos in [`playground/`](playground/README.md).

---

## A Taste of SparLang

Notice how you can tell what this program is allowed to do — and verify how it behaves — in a single glance:

```spar
allow stdout # Only terminal output is permitted; no files, no network, no shell

record ServerConfig { # Ranged fields are checked and tightly packed automatically
    port: 1024..65535 = 8080
    retries: 0..10 = 3
    check retries <= 10
}

pure fn clamp_sum(nums: [int], limit: int) int {
    given len(nums) > 0 and limit > 0
    ensure it <= limit
    total = 0
    for n in nums {
        total += n
        if total >= limit { return limit }
    }
    return total
}

example clamp_sum { # Built-in unit tests run by `spar test`
    clamp_sum([10, 20, 30], 25) == 25
    clamp_sum([10, 20, 30], 100) == 60
}

run {
    cfg = ServerConfig()
    ans = clamp_sum([10, 20, 30], 45)
    print("port={cfg.port} retries={cfg.retries} sum={ans}")
}
```

Want to learn by doing? Follow the [8-step progressive tutorial](examples/learn/README.md) or the [AI & Data track](examples/ai_data/README.md), or browse runnable recipes in [`examples/`](examples/) and [`guide/`](guide/).

---

## Quick Start

**No clone or SDK needed:** Follow the **[60-Second Download & Quickstart](docs/TRY_SPARLANG.md)** to grab the standalone `spar` binary and run 6 short copy-paste examples (including a 680 B native build, `--sandbox`, SIMD, 5-target cross-compilation, and a `37 B` / `43 B` / `139 B` / `136 B` WASI WebAssembly module).

**Get the `spar` binary for your platform (1 command, SHA-256 verified):**

- **Linux (`aarch64` / `x86_64`) & Apple Silicon macOS (`arm64`):**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/sparlang/spar/main/scripts/install.sh | bash
  export PATH="$HOME/.local/bin:$PATH"
  ```
- **Windows (`x86_64` / `ARM64`, PowerShell):**
  ```powershell
  irm https://raw.githubusercontent.com/sparlang/spar/main/scripts/install.ps1 | iex
  ```

> **Cloned `https://github.com/sparlang/spar`?** Note that the tracked `./bin/spar` file is the **Linux ARM64 (`aarch64`)** bootstrap seed (running `./bin/spar` directly on macOS, Linux `x86_64`, or Windows will return `Exec format error`). On those hosts, install the matching platform binary with the 1-line command above and run `spar ...` (on Linux ARM64 you can invoke `./bin/spar` directly).
>
> **OS scope note:** `examples/sandbox_proof.spar` and `examples/sandboxed_http_service.spar` declare POSIX scoped paths (`allow fs.read("/tmp")`, `/etc/hosts`, `/etc/passwd`) and are for **Linux & macOS**. On **Windows**, `--sandbox` programs declare Windows drive-letter paths (enforced fail-closed by `E0410`); use the PowerShell block below.

**Linux & macOS (from the repository root):**

```bash
spar --version                                                                                # Check the compiler (v0.9.5; or ./bin/spar on Linux ARM64)
spar run examples/learn/01_hello.spar                                                         # Run your first program
spar build --sandbox examples/sandbox_proof.spar -o /tmp/sandbox_proof && /tmp/sandbox_proof  # Live 5/5 POSIX kernel sandbox proof (Linux & macOS)
spar run --sandbox examples/sparow_cartridges/01_rpg_npc_cartridge.spar                       # Hot-swap signed .sparow AI cartridges + 1-bit tamper block
spar test examples/learn/03_functions_and_tests.spar                                          # Run inline example tests
spar build --sandbox examples/sandboxed_http_service.spar -o /tmp/spar_httpd                  # Build a sandboxed HTTP server (Linux & macOS)
spar repl                                                                                     # Open the interactive REPL
```

**Windows (PowerShell, from the repository root):**

```powershell
$env:SPAR_BIN = (Get-Command spar.exe).Source
& $env:SPAR_BIN --version
& $env:SPAR_BIN run examples\learn\01_hello.spar
& $env:SPAR_BIN test examples\learn\03_functions_and_tests.spar
& $env:SPAR_BIN build --sandbox examples\hello.spar -o "$env:TEMP\hello_sandbox.exe"
& "$env:TEMP\hello_sandbox.exe"                                                               # Live 3-layer Windows kernel --sandbox
```

<details>
<summary>Contributor, testing &amp; benchmark commands</summary>

On non-Linux-ARM64 POSIX hosts (Apple Silicon macOS or Linux `x86_64`), export `SPAR_BIN` once so all `make` targets use your installed native compiler instead of the tracked Linux ARM64 seed:

```bash
export SPAR_BIN="$(command -v spar)"   # Required on macOS / Linux x86_64; omit on Linux ARM64 to use ./bin/spar

make help               # List all Make targets
make check-principles   # Run all 9 constitutional checks (zero-C, 5-platform floors, W^X, pure stdlib)
make check-principles-spar # Pure-SparLang verifier (~75 ms, zero Python/Bash)
make verify-bootstrap   # Verify exact 3-stage bit-for-bit fixed point WITHOUT overwriting tracked bin/spar
make test-quick         # Fast smoke check
make test               # Run the 110-suite harness (requires Python >= 3.10 with OpenSSL TLS 1.3 + cryptography)
make seeds              # Cross-compile standalone compiler binaries for all native platforms
make llm-context-check  # Verify llms.txt / SKILL.md stay in sync with the live compiler
```

*(Note: `make bootstrap` atomically updates tracked `bin/spar` on Linux ARM64 and writes `bin/spar-x86_64` / `bin/spar-macos-arm64` on other hosts; contributors and visitors should use `make verify-bootstrap`.)*

**Optional multi-language benchmarks** *(comparison toolchains such as `gcc`/`clang`, `rustc`, `go`, `node`, and `python3`+`numpy` are optional and never required to compile SparLang)*:

```bash
make bench              # Core multi-language benchmark suite (on macOS, prefix CGO_ENABLED=0 if Go hits dyld/CGO issues)
make bench-standard     # Industry-standard CPU + HTTP/TCP benchmarks (vs Rust, Go, C, Node, Python)
```

</details>

### Try SparLang With Your AI Coding Agent in 60 Seconds

Paste this prompt directly into **Claude Code, Codex, Antigravity, or Cursor** to evaluate SparLang hands-free on your machine:

```text
Clone https://github.com/sparlang/spar and install the native `spar` binary for this OS/arch:
- Linux ARM64: `export SPAR_BIN=./bin/spar`
- Linux x86_64 / macOS: install via `scripts/install.sh` and run `export SPAR_BIN="$(command -v spar)"`
- Windows (PowerShell): install via `scripts/install.ps1` and run `$env:SPAR_BIN = (Get-Command spar.exe).Source`

Then verify SparLang end-to-end from the repository root:
1. (Linux/macOS) Run `make check-principles-spar` to verify zero-C compiler purity, W^X, and 5-platform binary floors (~75 ms).
2. Run a hello program and the live sandbox + hardening suites:
   - Linux/macOS:
     `$SPAR_BIN run examples/hello.spar`
     `$SPAR_BIN build --sandbox examples/sandbox_proof.spar -o /tmp/sandbox_proof && /tmp/sandbox_proof`
     `$SPAR_BIN build --sandbox --strict-safety --strict-taint tests/test_seclab_hardening.spar -o /tmp/test_seclab && /tmp/test_seclab`
   - Windows (PowerShell 5.1+, separate commands without `&&`):
     `& $env:SPAR_BIN run examples\hello.spar`
     `& $env:SPAR_BIN build --sandbox examples\hello.spar -o "$env:TEMP\hello_sandbox.exe"; if ($LASTEXITCODE -ne 0) { throw "Build failed" }; & "$env:TEMP\hello_sandbox.exe"`
     `& $env:SPAR_BIN build --sandbox --strict-safety --strict-taint tests\test_seclab_hardening.spar -o "$env:TEMP\test_seclab.exe"; if ($LASTEXITCODE -ne 0) { throw "Build failed" }; & "$env:TEMP\test_seclab.exe"`
3. Read `llms.txt` and `AI_PROMPTS.md`, then build and run a small `--sandbox` SparLang CLI tool (minimal `allow` capabilities, `given`/`ensure` contracts, inline `example` tests) verified with `$SPAR_BIN` (or `& $env:SPAR_BIN` on Windows) `check --strict --strict-taint --strict-safety`, `inspect --cbom`, and `test`.
```

---

## Supported Targets

From a single `spar` binary on any machine, you can build for **5 native OS/CPU targets plus WebAssembly** — with zero external SDKs:

| Platform | Target Flag | Minimal Hello | Kernel `--sandbox` & Setup Guide |
| :--- | :--- | ---: | :--- |
| **Linux ARM64** | `--target=aarch64` | **680 B** (`928 B` sandboxed) | Zero shared libs, Linux Landlock + Seccomp — [ARM64 Linux Guide](docs/platforms/GETTING_STARTED_ARM64_LINUX.md) |
| **Linux `x86_64`** | `--target=x86_64` | **568 B** (`816 B` sandboxed) | Zero shared libs, Linux Landlock + Seccomp — [`x86_64` Linux Guide](docs/platforms/GETTING_STARTED_X86_64_LINUX.md) |
| **Apple Silicon macOS** | `--target=macos-arm64` | **33.3 KB** (`33,332 B` sandboxed) | Zero Xcode, ad-hoc signed, Apple Seatbelt — [Apple Silicon Guide](docs/platforms/GETTING_STARTED_APPLE_SILICON.md) |
| **Windows `x86_64`** | `--target=windows-x86_64` | **2,048 B** (`4,096 B` sandboxed) | Zero MSVC/CRT, 3-layer Windows sandbox — [Windows Guide](docs/platforms/GETTING_STARTED_WINDOWS.md) |
| **Windows ARM64** | `--target=windows-arm64` | **2,560 B** (`4,096 B` sandboxed) | Zero MSVC/CRT, native ARM64 PE32+ sandbox — [Windows Guide](docs/platforms/GETTING_STARTED_WINDOWS.md) |
| **WebAssembly + WASI** | `--target=wasm32` | **37 B** identity / **43 B** add / **139 B** `add_mul` / **136 B** WASI | Zero-import pure compute, Wasm SIMD128 & WASI Preview 1 — [Browser Playground](playground/README.md) · [Try in 60s](docs/TRY_SPARLANG.md#example-6-zero-import-webassembly---targetwasm32) |

See [5-Platform Parity Matrix](docs/PLATFORM_PARITY.md) for live hardware verification across Linux, macOS, and Windows.

---

## Performance at a Glance

Reproducible live measurements from [`benchmarks/RESULTS_MAIN_AARCH64.md`](benchmarks/RESULTS_MAIN_AARCH64.md) (measured on **`v0.9.1`** / `main` `a5cbd9f`, Linux `7.0.0-1025-nvidia` `aarch64`, 20-core host pinned to P-core CPU 19 @ `3.9 GHz` for single-core CPU workloads; safety checks, overflow traps, and bounds checks stay **on**, never disabled for benchmarks):

| Workload | SparLang (`v0.9.1` / `a5cbd9f`) | How It Compares & Methodology Notes |
| :--- | :--- | :--- |
| **Hello & Pipeline Compile / Cold / Size / RAM** | **1.44 ms** (4-stage pipeline compile) · **0.19 ms** cold · **680 B** (`928 B` `--sandbox`) · **192 KB** | ~1–3 ms single-file compiles (`1.44 ms` 4-stage pipeline compile on Linux ARM64 — ~43× faster than `gcc -O2`, ~147× faster than `rustc -O3`); 100× smaller than dynamic C on Linux |
| **HTTP/1.1 Server (16 conns × 1,000 reqs, 1 burst)** | **739,177 req/s** (`p99 = 49.8 µs`) · **`--sandbox`: 570,768 req/s** (`p99 = 49.2 µs`, `292 KB` RAM, `16.8 KB` binary) | vs Rust `std::thread` (`686,645 req/s`), Go `net/http` (`276,017`), C 1-thread `epoll` (`218,145`), Node.js (`94,592`), Python (`62,498`). *Concurrency note: Spar uses 8 `SO_REUSEPORT` `epoll` workers; Rust uses thread-per-conn; C uses 1 `epoll` thread.* |
| **TCP Relay Proxy (128 B frames, 1 burst)** | **160,994 msg/s** (`p99.99 = 324.9 µs`) · **`--sandbox`: 147,023 msg/s** (`p99.99 = 405.1 µs`, `272 KB` RAM) | vs Rust (`190,041 msg/s`, `p99.99 = 1,329.5 µs` — 3.3–4.1× higher tail), Go (`111,120 msg/s`, `p99.99 = 7,770.3 µs`), C (`89,768 msg/s`) |
| **Numeric & Algorithmic CPU (CLBG, P-core 3.9 GHz)** | `spectral_norm` **22.10 ms** · `binary_trees` **16.83 ms** · `nbody` **38.02 ms** · `leibniz_pi` **27.45 ms** · `fannkuch_redux` **10.20 ms** · `knucleotide` **5.88 ms** | Median of 5 runs (3 for slower Python rows), bit-exact checksum parity vs `rustc -O3` / `go` / `gcc -O3`. *Allocation note: `binary_trees` uses Spar's scoped `arena` vs per-node heap `Box`/`malloc`/GC in Rust/C/Go.* |
| **Pure WebAssembly (`--target=wasm32`)** | **37 B** identity · **43 B** wrapping add · **139 B** `add_mul` · **136 B** WASI hello · **1.5–3.9 KB** playground demos | Deterministic byte-identical `.wasm` output across Linux, macOS, and Windows ([Browser Playground](playground/README.md)) |

Full benchmark methodology, raw JSON artifacts, and cross-platform tables live in [`benchmarks/RESULTS_MAIN_AARCH64.md`](benchmarks/RESULTS_MAIN_AARCH64.md), [`benchmarks/`](benchmarks/), [Technical Deep Dive](docs/TECHNICAL_DEEP_DIVE.md), and [Windows Benchmarks](docs/platforms/GETTING_STARTED_WINDOWS.md).

---

## Explore the Documentation

### Getting Started
| Resource | What You'll Find |
| :--- | :--- |
| [Try SparLang in 60 Seconds](docs/TRY_SPARLANG.md) | Download one binary and run 6 short examples right away |
| [Browser WebAssembly Playground](playground/README.md) | Interactive zero-framework `.wasm` demos (`0 allow`, `0` imports, 33-line JS host) |
| [8-Step Progressive Tutorial](examples/learn/README.md) | Friendly walk-through from Hello World to contracts, arenas, and sandboxing |
| [AI & Data Track](examples/ai_data/README.md) | Tables, Tensors, vector search, distributed mesh, and deterministic replay |
| [Plain-English Glossary](docs/GLOSSARY.md) | Clear explanations of systems, memory, and security terms (no assumed background) |
| [Language Specification](docs/SPEC.md) | Complete syntax, type system, capabilities, and CLI reference |

### Under the Hood
| Resource | What You'll Find |
| :--- | :--- |
| [Compiler & Runtime Architecture](docs/ARCHITECTURE.md) | How the 14-module (+ driver) self-hosted compiler emits native code and WebAssembly |
| [Technical Deep Dive](docs/TECHNICAL_DEEP_DIVE.md) | Binary formats, kernel sandboxing, SIMD, crypto, and benchmark methodology |
| [Formal TLA+ Models](docs/formal/) | TLA+ safety and liveness proofs for the worker pool, channels, and sandbox ratchet |
| [Platform Parity Matrix](docs/PLATFORM_PARITY.md) | Live verification status across Linux, macOS, Windows, and WebAssembly |
| [Stage 2 Typed-SSA Prototype](stage2_proto/README.md) | Experimental 9-target zero-C Typed-SSA compiler & Proof-Carrying Executables |

### Community & Standards
| Resource | What You'll Find |
| :--- | :--- |
| [Design Principles](PRINCIPLES.md) · [Contributing](CONTRIBUTING.md) | The 6 core commitments and a friendly contributor guide |
| [AI Coding Assistant Contract](AGENTS.md) | Guardrails and verification checklist for AI coding sessions |
| [Security Policy](SECURITY.md) · [Security Self-Assessment](docs/SECURITY_SELF_ASSESSMENT.md) · [Authors](AUTHORS.md) | Pre-1.0 audit roadmap, internal security self-assessment (`SL-01..SL-05`), private disclosure, and creator (`Kirtan Desai`, `@kirtandesai`) |

---

## License

Created by **Kirtan Desai** (`@kirtandesai`).

Dual-licensed under **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE)) or **MIT License** ([LICENSE-MIT](LICENSE-MIT)), at your option (see [NOTICE](NOTICE) — standalone binaries compiled by SparLang belong 100% to their authors with no runtime attribution required).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in SparLang is dual-licensed as above, without any additional terms or conditions.
