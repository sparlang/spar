# Getting Started with Spar on ARM64 Linux (Primary Reference Host — Self-Contained Gemini Handoff)

> **Audience:** Human developer or a fresh AI session running on **ARM64 (`aarch64`) Linux** — Spar's primary reference host.  
> **Self-Contained:** Point a new session directly at this single file (`docs/platforms/GETTING_STARTED_ARM64_LINUX.md`) and it has everything needed to verify the 3-stage self-hosted fixed point, run all 110 registered test suites and 7-language benchmarks, cross-compile zero-C seeds for `x86_64` Linux, Apple Silicon macOS, and Windows, and open clean PRs against `main`.

---

## 1. Repository & Non-Negotiable Engineering Rules

Every action in this repository MUST obey these rules without exception:

1. **Official Repository (`sparlang/spar`):**
   - Remote: `https://github.com/sparlang/spar` (`git@github.com:sparlang/spar.git`).
2. **100% Self-Hosted, Zero-C / Zero-LLVM Toolchain:**
   - `bin/spar` (**5,357,168 bytes**, static `W^X` AArch64 ELF64, `v0.9.5`) is compiled purely from the 15-file [`stage1/`](../../stage1/) compiler (**14 extracted modules + `stage1/spar1.spar` driver**) with zero C compiler, zero `libc`, zero `as`/`ld`, and zero LLVM.
   - Programs without `allow ffi` MUST emit 100% static, strict `W^X`, zero-`libc` ELF64 binaries (`ldd` -> `not a dynamic executable`).
3. **Exact 3-Stage Bootstrap Fixed Point & Atomic Install:**
   - After EVERY edit to `stage1/*.spar`, verify exact 3-stage bit-for-bit equality:
     `sha256(s1) == sha256(s2) == sha256(s3)`.
   - Verified `v0.9.5` Linux ARM64 fixed-point hash:
     `ac3a8032687f5b4dd0430b8053e31c41903726f128a19956280e5e3c1b8e4395`.
   - Use `make verify-bootstrap` to verify without modifying tracked `bin/spar`; only the Linux ARM64 seed owner refreshes `bin/spar` atomically via `make bootstrap` (never overwrite `bin/spar` in-place while it is executing).
4. **Zero-Bloat Binary Floor & No Benchmark Hacks:**
   - Minimal hello (`benchmarks/site_bench/hello_bench/hello.spar`) MUST remain **680 B** on AArch64 and **568 B** on `x86_64`.
   - Keep all diagnostics (`E0201..E0803`, `E0409`, `W1xxx`/`P2xxx`), runtime traps (`101..106`), `W^X`, Landlock LSM (ABI v8), and Seccomp-BPF intact.
5. **Mandatory Independent Red-Team Audit:**
   - After every feature, hardening sprint, or platform merge, run an independent Red-Team audit.
   - **Never claim fixed without re-auditing after the fix.**
6. **Markdown Tables for All Benchmark & Test Results:**
   - Always present all test suite runs and benchmark comparisons as **Markdown tables**.

---

## 2. Exact Step-by-Step Quickstart on ARM64 Linux

### Reference Host Environment
- Linux ARM64 (`aarch64`, tested on Linux `7.0.0-1025-nvidia` with Landlock ABI v8 active, 20 cores, 124.5 GB RAM).
- Minimal dependencies for full Python test harness: `git`, `python3` (`>= 3.10` with OpenSSL TLS 1.3 + `cryptography`), `sha256sum`. (Zero Python/C dependencies are needed to compile `.spar` code or run `make check-principles-spar`.)
- Optional for 7-language benchmarks & `x86_64` disassembly verification: `gcc`, `rustc` (`~/.cargo/bin`), `go` (`~/.local/go/bin`), `node`, `python3` (+ `numpy`), `libLLVM-18.so`, `/usr/bin/time`.

### Step 1: Clone & Verify Remote and Binary Purity

```bash
git clone https://github.com/sparlang/spar.git
cd spar
git status

# Verify pre-built self-hosted compiler binary
ls -la bin/spar        # 5,357,168 bytes (v0.9.5)
sha256sum bin/spar     # ac3a8032687f5b4dd0430b8053e31c41903726f128a19956280e5e3c1b8e4395
ldd bin/spar || true   # expected: "not a dynamic executable"
readelf -lW bin/spar   # strict W^X PT_LOAD segments (never RWE)
```

### Step 2: Verify Exact 3-Stage Self-Hosted Bootstrap Fixed Point

```bash
./bin/spar build stage1/spar1.spar -o /tmp/spar_s1
/tmp/spar_s1 build stage1/spar1.spar -o /tmp/spar_s2
/tmp/spar_s2 build stage1/spar1.spar -o /tmp/spar_s3

sha256sum bin/spar /tmp/spar_s1 /tmp/spar_s2 /tmp/spar_s3
# Expect: sha256(s1) == sha256(s2) == sha256(s3)

# Atomic install after modifying stage1/spar1.spar:
mv -f /tmp/spar_s3 bin/spar
rm -f /tmp/spar_s1 /tmp/spar_s2
```

### Step 3: Verify Minimal Hello Sizes (`680 B` AArch64 / `568 B` x86_64) & Sandboxing

```bash
# AArch64 minimal hello (MUST be 680 bytes)
./bin/spar build benchmarks/site_bench/hello_bench/hello.spar -o /tmp/hello_a64
stat -c '%s bytes' /tmp/hello_a64
ldd /tmp/hello_a64 || true
/tmp/hello_a64

# x86_64 cross-compiled minimal hello (MUST be 568 bytes)
./bin/spar build benchmarks/site_bench/hello_bench/hello.spar --target=x86_64 -o /tmp/hello_x64
stat -c '%s bytes' /tmp/hello_x64
readelf -h /tmp/hello_x64 | grep Machine

# Verify live Landlock LSM + Seccomp-BPF sandbox (5/5 live kernel denial proof)
./bin/spar build --sandbox examples/sandbox_proof.spar -o /tmp/sandbox_proof
/tmp/sandbox_proof
```

### Step 4: Run All 110 Test Suites & 7-Language Benchmarks

```bash
# Full 110-suite comprehensive harness (3,355 passing checks, 0 FAIL; requires Python >= 3.10 + cryptography)
python3 tests/run_all_comprehensive.py

# Reproducible 7-language benchmark suite (optional external toolchains: GCC, Rust, Go, Node, Python+NumPy)
python3 benchmarks/site_bench/run_all.py
```

---

## 3. Compiler Internals Map (`stage1/spar1.spar`)

`stage1/spar1.spar` (**43,180 lines**, commit `ba6a75a`) implements the complete lexer, parser, typechecker, capability/Landlock/Seccomp verifier, static interval prover, AArch64 optimizer + ELF64 emitter, `x86_64` ELF64 emitter, Apple Silicon Mach-O 64 emitter, and all 15 CLI subcommands.

### Capacities & Free Headroom
| Buffer | Capacity | Used Range | Free Range | Notes |
| --- | ---: | --- | --- | --- |
| `st` (`ints_new`) | `512` | `0..450` | **`451..511`** | Global compiler/target/prover/agent state (`st[450]` = `_rt_arena_alloc_raw`) |
| `tbl` (`ints_new`) | `1,048,576` | `0..969151` | **`969152..1048575`** | Symbol, fn (2,048), record (2,048), Mach-O, diagnostic & prover tables |
| `toks` / `toksp` | `2,097,152` | up to 524,288 tokens | — | Token stream & spans |
| `strb` (`bytes_new`) | `262,144` | dynamic | — | String literal pool |
| `code` / `elf` | `8,388,608` | dynamic | — | Machine code & ELF64/Mach-O output buffers |

### Key `st[...]` State Slots
- `260..273`: `Secret` (`need_secret_rt`), `--cbom`, `--strict-pqc`, `mmap_readonly`, `bytes_f32/f64`, `--strip-view`.
- `308..323`: Loop `defer` baselines (`ld < 16`).
- `324..335`: Durable file I/O (`fs_write_file`, `fs_append_file`, `fs_write_file_sync`, `fs_rename`), `B10` deep return ring (`need_ret_copy`, `_rt_ret_copy`), `tcp_set_timeout`, `tcp_read_into`, `udp_exchange_ipv4`, `clock_unix_sec`.
- `336..372`: Track 3 `arena` bump-reclaim allocator (`need_arena_rt`, `_rt_arena_enter`/`exit`/`alloc`, 16 frame slots).
- `373..434`: Track 4 (`target_macos`, Mach-O patch/GOT slots `420..434`, `--max-allow` `398..399`, `--format=agent`, `@suppress`, `W1xxx`/`P2xxx`, arena escape promotion `411..412`).
- `435..450`: Horizon B, Darwin ABI & Track 3 raw arena (`sim_fault_bps`, static interval prover `438..446`, `--prove --format=agent` `447`, `sys_unlink` `448`, `_rt_macos_errno` `449`, `_rt_arena_alloc_raw` `450`).

### Key `tbl[...]` Ranges
- `671744..673791`: Per-fn `Secret` param bitmasks (`E0407`).
- `680000..712767`: Record Table (`2,048` records).
- `712768..714815`: `@schema` flags.
- `720000..736383`: `CMP-07` per-fn param count + up to 7 param type codes (`720000 + fid * 8`).
- `760000..800255`: Track 4 Mach-O relocation tables, `@suppress` table, and `W1xxx`/`P2xxx` warning records.
- `810000..837391`: Horizon B Static Interval Prover (local intervals, 16-deep branch stack, join accumulator, per-fn `statically_proved` flags).
- `840000..969151`: Expanded Mach-O 64 symbol map (`840000..840063`), 32,768 call-site patches (`850000..915535`), and 16,384 `.bss` patches (`920000..969151`).

### Fixed `.bss` Layout (`0x800000`, `memsz = 0x40000` with `B10`)
- `0x800000..0x8000FF`: Multi-core worker pool (`clone`/`futex`)
- `0x800100..0x8007FF`: Opt-in `allow ffi` `.dynamic`/`.got`
- `0x800800..0x80080F`: Bump-slab allocator header
- `0x800820..0x80085F`: Track 3 `arena` descriptor & slab cache
- `0x800900..0x800917`: `spar sim` / `scope` / `x86_64` `envp`
- `0x800920..0x800927`: `B10` deep return ring cursor
- `0x800928..0x800957`: AArch64/macOS `sim_active_fault_bps` (`0x928`) & `x86_64` async/sim state (`0x930..0x957`)
- `0x804000..0x824FFF`: `B10` 128 KB deep return ring + 4 KB headroom

### CLI Modes, Diagnostics, & Standard Library
- **15 CLI Modes (`0..14`):** `build`, `run`, `test`, `check`, `inspect`, `ir`, `doc`, `fmt`, `query`, `agent-check`, `repl`, `sim`, `view`, `explain`, `guide`.
- **Diagnostics:** `E0201..E0803`, `E0409` (`--max-allow`), `W1001`/`W1002`/`W1004`, `P2001`/`P2002`.
- **50 Zero-C Standard Library Modules (`std/*.spar`):** `path`, `path_safe`, `json`, `test`, `math`, `time`, `mem`, `fixed`, `dfa`, `net_wire`, `codec`, `table`, `crypto` (incl. CNSA 2.0 `ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA-SHA2-256f`), `provenance`, `x509`, `vec`, `ml`, `stats`, `csv`, `regex`, `router`, `deflate`, `bigint`, `gen_arena`, `sync`, `dpor`, `harness`, `log`, `cli`, `async`, `fs`, `fs_safe`, `kv`, `proc`, `dns`, `tls`, `quic`, `http`, `https`, `llm`, `mesh`, `trace`, `view`, `sparow_ro`, `sparow_pack`, `sparow`, `sparow_convert`, `infer_kernels`, `infer_quant`, `infer`.
- **AArch64 Track 3 Scalar & 32-Core Optimizer (`ba6a75a`, ARM64 Linux median of 5):** 9 callee-saved regs (incl. `x26`/`x27`), Granlund-Montgomery constant signed div/mod, bitwise/shift immediates, inlined bounds-checked indexing, fused cmp+branch, loop inversion, 64B unrolled arena zero-fill, & 32-core `par_map`/matmul: **`0.84 ms`** cold compile, **`16.86 ms`** 4-stage compute, **`3.26 ms`** inner / **`10.24 ms`** E2E JSON parse (RFC 8259+3629 single-pass pure `std/json`), **`28.36 ms`** (`13.95 ms` P-core) @ **`192 KB` RSS** 50K arena, **`11.45 ms`** @ **`256 KB` RSS** HTTP, **`680 B`** (`0.19 ms`) hello.

---

## 4. Cross-Compiling Platform Seeds from ARM64 Linux

This primary ARM64 Linux host can produce zero-C, ready-to-bootstrap seed binaries for both `x86_64` Linux and Apple Silicon macOS in under 2 seconds:

### Build the `x86_64` Linux Seed (`bin/spar-x86_64`)

```bash
./bin/spar build stage1/spar1.spar --target=x86_64 -o bin/spar-x86_64

# Verify static EM_X86_64 ELF64 + W^X
ls -la bin/spar-x86_64
readelf -h bin/spar-x86_64 | grep Machine        # Advanced Micro Devices X86-64
readelf -lW bin/spar-x86_64                      # strict W^X, no PT_INTERP
```

### Build the Apple Silicon macOS Seed (`bin/spar-macos-arm64`)

```bash
./bin/spar build stage1/spar1.spar --target=macos-arm64 -o bin/spar-macos-arm64

# Verify Mach-O 64 magic (0xFEEDFACF) & pure-Spar ad-hoc LC_CODE_SIGNATURE
ls -la bin/spar-macos-arm64
xxd -l 32 bin/spar-macos-arm64                   # starts with cf fa ed fe (MH_MAGIC_64)
```

> **Distribution Tip:** Transfer `bin/spar-x86_64` or `bin/spar-macos-arm64` to the target machine via `scp` or GitHub release assets on `sparlang/spar`. Never overwrite `bin/spar` (the ARM64 Linux compiler) with a foreign-target seed.

---

## 5. Contributor PR Verification Gate (Aligned with `CONTRIBUTING.md`)

Follow the PR workflow in [`CONTRIBUTING.md`](../../CONTRIBUTING.md): branch off `main`, verify locally, and open a PR targeting `main` (do not push directly to `main`):

```bash
# 1. Create a feature branch from latest main
git fetch origin
git checkout -b feat/my-change origin/main

# 2. Verify exact 3-stage AArch64 fixed point WITHOUT modifying tracked bin/spar
make verify-bootstrap
# (Seed maintainers updating tracked bin/spar in a release PR run `make bootstrap`.)

# 3. Verify constitutional checks, LLM context sync, & minimal binary floors
make check-principles && make llm-context-check

# 4. Run full 110-suite comprehensive verification (MUST be 0 FAIL; Python >= 3.10 + cryptography)
make test

# 5. Push your feature branch and open a PR targeting main
git push -u origin feat/my-change
```

---

## 6. Copy-Pasteable First Prompt for an AI Coding Session (ARM64 Linux Primary Host)

Open a fresh AI session inside your `spar` repository root on your ARM64 Linux host and paste:

```text
Read docs/platforms/GETTING_STARTED_ARM64_LINUX.md completely and follow all rules strictly.
Start by checking `git status`, running `make verify-bootstrap` (sha256(s1) == sha256(s2) == sha256(s3)), running `make check-principles-spar`, running `./bin/spar build --sandbox examples/sandbox_proof.spar -o /tmp/sandbox_proof && /tmp/sandbox_proof`, and running `make test`. Report all results in Markdown tables.
```
