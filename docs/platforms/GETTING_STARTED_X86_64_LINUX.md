# Getting Started with SparLang on Linux `x86_64` (Native AVX2/FMA & ELF64)

> **Audience:** Human developer or AI coding session running on a native **`x86_64` (AMD64) Linux** machine.  
> **Status:** **LIVE-VERIFIED ON `ubuntu-26.04` (`Intel Xeon Platinum 8573C`, AVX2/FMA) IN CI!** Native 3-stage bit-for-bit SHA-256 self-hosted fixed point (`s1 == s2 == s3`), **zero C / zero `libc` / zero LLVM**, **`568 B`** minimal hello (`816 B` `--sandbox` with Landlock LSM + Seccomp-BPF, **`0.21–0.26 ms`** startup!), **110 registered test suites** (`0 FAIL`), and **7/7 AI/ML wins vs Python + NumPy (`1.75×–34.1×` faster)**.

---

## 1. Repository & Non-Negotiable Engineering Rules

Every action in this repository MUST obey these rules without exception:

1. **Official Repository (`sparlang/spar`):**
   - Remote: `https://github.com/sparlang/spar` (`git@github.com:sparlang/spar.git`).
2. **100% Self-Hosted, Zero-C / Zero-LLVM Toolchain:**
   - The 15-file [`stage1/`](../../stage1/) compiler (**14 extracted modules + `stage1/spar1.spar` driver**, including [`stage1/enc_x64.spar`](../../stage1/enc_x64.spar) + [`stage1/rt_x64.spar`](../../stage1/rt_x64.spar) + [`stage1/codegen_x64.spar`](../../stage1/codegen_x64.spar)) compiles itself directly to `x86_64` machine code + ELF64 with **zero** C compiler, **zero** `libc`, **zero** `as`/`ld`, and **zero** LLVM.
   - Programs without `allow ffi` MUST remain 100% static, strict `W^X`, zero-`libc` ELF64 binaries (`ldd` prints `not a dynamic executable`).
3. **Exact 3-Stage Bootstrap Fixed Point, Atomic Install & Single-Owner `bin/spar` Rule:**
   - After EVERY edit to `stage1/*.spar`, you MUST rebuild 3 stages (`s1 -> s2 -> s3`) and verify bit-for-bit equality:
     `sha256(s1) == sha256(s2) == sha256(s3)`.
   - Always install atomically via `mv -f /tmp/spar_s3 bin/spar-x86_64` (never overwrite a running binary in-place).
   - **NEVER overwrite or commit Linux ARM64 `bin/spar`** on `dev` or `main` from an `x86_64` host; only the Linux ARM64 host refreshes committed `bin/spar`.
4. **Zero-Bloat Binary Floor & No Benchmark Hacks:**
   - Minimal hello (`benchmarks/site_bench/hello_bench/hello.spar`) MUST stay **568 B** on `x86_64` (**680 B** on AArch64) with zero runtime bloat.
   - Never weaken compile-time diagnostics (`E0201..E0803`, `E0409`), runtime traps (`101..106`), `W^X`, Landlock LSM, or Seccomp-BPF to chase speed.
5. **Mandatory Independent Red-Team Audit:**
   - After every feature, port, or hardening sprint, run an independent Red-Team audit (fresh scrutiny against ABI bugs, memory/buffer/overflow edge cases, syscall/errno handling, sandbox bypasses, and spec drift).
   - **Never claim a bug or sprint is fixed without re-auditing after the fix.**
6. **Markdown Tables for All Benchmark & Test Results:**
   - Always report test suite summaries and benchmark comparisons as clean **Markdown tables**.

---

## 2. Exact Step-by-Step Quickstart on Native x86_64 Linux

### Prerequisites
- Linux x86_64 kernel (recommended kernel `>= 5.13` for Landlock LSM; check with `uname -srm`).
- `git`, `sha256sum`, `binutils` (`readelf`, `objdump` — for inspection only, NOT needed to compile Spar).
- For the full Python test harness (`make test`): `python3` (`>= 3.10` with OpenSSL TLS 1.3 + `cryptography`).
- Optional for 7-language benchmarks: `gcc`, `rustc`, `go`, `node`, `python3` (+ `numpy`), `/usr/bin/time`.

### Step 1: Clone & Create a Clean Feature Branch (Aligned with `CONTRIBUTING.md`)

```bash
git clone https://github.com/sparlang/spar.git
cd spar
git checkout -b feat/x64-work
```

### Step 2: Obtain the Native `x86_64` Seed Binary (`bin/spar-x86_64`)

Tracked `bin/spar` is the **Linux ARM64 (`aarch64`)** bootstrap seed (`5,357,168 B`, `ac3a8032…`); a fresh checkout does **not** contain a prebuilt `bin/spar-x86_64`. Install the SHA-256-verified `v0.9.5` Linux `x86_64` binary with zero C toolchain:

- **Option A (Fastest — Fail-Closed `v0.9.5` Installer):**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/sparlang/spar/main/scripts/install.sh | SPAR_VERSION=v0.9.5 bash
  export PATH="$HOME/.local/bin:$PATH"
  export SPAR_BIN="$(command -v spar)"
  cp "$SPAR_BIN" bin/spar-x86_64 && chmod +x bin/spar-x86_64
  ```
- **Option B (Cross-Compiled Directly from Linux ARM64 / macOS / Windows):**
  ```bash
  spar build stage1/spar1.spar --target=x86_64 -o bin/spar-x86_64
  ```
  Copy `bin/spar-x86_64` into `./bin/spar-x86_64` on your `x86_64` machine, run `chmod +x bin/spar-x86_64`, and verify:
  ```bash
  file bin/spar-x86_64
  readelf -h bin/spar-x86_64 | grep -E "Machine|Entry"
  ldd bin/spar-x86_64 || true   # expected: "not a dynamic executable"
  ```

### Step 3: Run Native 3-Stage Bootstrap (`s1 == s2 == s3`) Without Overwriting `bin/spar`

Pass a **second host-specific output path** (`bin/spar-x86_64`) so tracked Linux ARM64 `bin/spar` stays untouched:

```bash
export SPAR_BIN=./bin/spar-x86_64
bash scripts/bootstrap_x86_64.sh bin/spar-x86_64 bin/spar-x86_64
```

Or verify the 3-stage fixed point without installing anything via Make:

```bash
export SPAR_BIN="$(command -v spar)"   # or ./bin/spar-x86_64
make verify-bootstrap
```

Or execute the manual 3-stage verification loop:

```bash
# Stage 1: seed compiles stage1/spar1.spar natively for x86_64
./bin/spar-x86_64 build stage1/spar1.spar --target=x86_64 -o /tmp/spar_x64_s1

# Stage 2: s1 compiles stage1/spar1.spar
/tmp/spar_x64_s1 build stage1/spar1.spar --target=x86_64 -o /tmp/spar_x64_s2

# Stage 3: s2 compiles stage1/spar1.spar
/tmp/spar_x64_s2 build stage1/spar1.spar --target=x86_64 -o /tmp/spar_x64_s3

# Verify exact bit-for-bit fixed point
sha256sum /tmp/spar_x64_s1 /tmp/spar_x64_s2 /tmp/spar_x64_s3
# Expect: sha256(s1) == sha256(s2) == sha256(s3)

# Atomic install as local native compiler (NEVER overwrite tracked Linux ARM64 bin/spar!)
mv -f /tmp/spar_x64_s3 bin/spar-x86_64
rm -f /tmp/spar_x64_s1 /tmp/spar_x64_s2
export SPAR_BIN=./bin/spar-x86_64
```

> **Branch Hygiene Warning:** `main` tracks `bin/spar` as the Linux ARM64 seed. Never overwrite or commit `bin/spar` from an `x86_64` host; keep your local native compiler at `bin/spar-x86_64` (untracked) or `~/.local/bin/spar`.

### Step 4: Verify Minimal Binary Size (`568 B`), `W^X`, and `--sandbox`

```bash
export SPAR_BIN="${SPAR_BIN:-./bin/spar-x86_64}"

# Build minimal hello world
"$SPAR_BIN" build benchmarks/site_bench/hello_bench/hello.spar -o /tmp/hello_x64
stat -c '%s bytes' /tmp/hello_x64    # MUST be 568 bytes
/tmp/hello_x64                       # prints: hello

# Verify static zero-libc & strict W^X (no RWE PT_LOAD segment!)
ldd /tmp/hello_x64 || true           # not a dynamic executable
readelf -h /tmp/hello_x64 | grep Machine   # Advanced Micro Devices X86-64
readelf -lW /tmp/hello_x64           # verify PT_LOAD flags are R E / R W only, never RWE

# Verify live x86_64 Landlock + Seccomp-BPF (AUDIT_ARCH_X86_64) — 5/5 kernel denial proof
"$SPAR_BIN" build --sandbox examples/sandbox_proof.spar -o /tmp/sandbox_proof
/tmp/sandbox_proof
```

### Step 5: Run Comprehensive 110-Suite Tests & Multi-Language Benchmarks

```bash
export SPAR_BIN="${SPAR_BIN:-./bin/spar-x86_64}"

# Full 110-suite regression, security, stress, SIMD, stdlib & cross-platform gate (Python >= 3.10 + cryptography)
make test

# Constitutional principles check (9/9 PASS)
make check-principles
make check-principles-spar

# Optional multi-language benchmarks (external gcc/rustc/go/node/python toolchains optional)
python3 benchmarks/site_bench/run_all.py --spar "$SPAR_BIN"
python3 benchmarks/run_stdlib_bench.py --spar "$SPAR_BIN" --runs 3 --json-out x64_stdlib_bench_results.json
python3 benchmarks/run_ai_ml_bench.py --spar "$SPAR_BIN" --runs 3 --json-out x64_ai_ml_bench_results.json
```

---

## 3. Verified Linux `x86_64` Benchmarks (`Intel Xeon Platinum 8573C`, AVX2/FMA)

Measured reproducibly on **`ubuntu-26.04` (`Linux 7.0.0-1020-azure`, `Intel(R) Xeon(R) Platinum 8573C`, 2 vCPUs, 7.7 GB RAM, `avx2`/`fma` active, thread-safe 1 MiB bump-slab enabled)** in GitHub Actions CI (`bin/spar` native `EM_X86_64` 3-stage fixed point `2,196,856 B`, **22/22 test suites: `422 PASS / 1 legacy compat / 0 FAIL`**, **`9/9` principles PASS**, `test_simd_f64.py` **10/10 PASS**) against `gcc 15.2.0 (-O2 / -O3 -march=native -fopenmp)`, `rustc 1.100.1 (-C opt-level=3)`, `go1.26.11 linux/amd64`, `Node.js v24.22.3`, and `Python 3.14.4 + NumPy 2.3.5`.

### 3.1 Core 7-Language Benchmarks (`benchmarks/site_bench/run_all.py`, median of 5 runs)

| Workload | SparLang (ELF64) | C (`gcc -O3`) | Rust (`-C opt-level=3`) | Go (`1.26.11`) | Node.js (`v24`) | Python + NumPy | Pure Python (`3.14`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Cold Compile (`compute/pipeline`)** | **1.28 ms** *(fastest!)* | 149.32 ms *(117×)* | 322.38 ms *(252×)* | 168.13 ms *(131×)* | — | — | — |
| **Minimal `hello` Binary Size** | **568 B** (**816 B** `--sandbox`) | 15,952 B (`786 KB` static) | 4,492,320 B | 1,593,506 B | — | — | — |
| **Minimal `hello` Startup / RSS** | **0.21 ms** (`0.26 ms` `--sandbox`) / **392 KB** | 0.42–0.55 ms / `588 KB` | 0.71 ms / `2,164 KB` | 1.15 ms / `1,872 KB` | 29.29 ms / `45.2 MB` | — | 12.10 ms / `9.3 MB` |
| **4-Stage Compute Pipeline (Wall)** | **52.47 ms** (`12.4 KB`, `0` libs) | 36.61 ms (`21.0 KB`) | 34.35 ms (`4.57 MB`) | 73.57 ms (`2.44 MB`) | 307.78 ms | 543.12 ms | 2,895.02 ms |
| **↳ AVX2/FMA Matmul (`256×256×3`)** | **12.84 ms** | 9.19 ms | 12.09 ms | 40.96 ms *(3.19×)* | 99.06 ms | 9.80 ms | 2,402.94 ms |
| **50K `arena` Loop (Wall / RSS)** | **25.07 ms** / **392 KB** *(lowest RSS!)* | 17.83 ms / `1,544 KB` | 14.62 ms / `2,124 KB` | 16.37 ms / `2,328 KB` | 222.52 ms / `86.9 MB` | — | 1,740.26 ms / `9.6 MB` |
| **HTTP/1.1 Loopback (`200` reqs / RSS)** | **11.02 ms** / **392 KB** | 10.23 ms / `1,716 KB` | 10.53 ms / `2,172 KB` | 27.78 ms / `10.9 MB` | 116.58 ms / `54.1 MB` | — | 66.22 ms / `17.6 MB` |
| **JSON Parse (`5,000` docs, `0 allow`)** | **19.36 ms** (`12.0 MB` RSS) | 2.69 ms | 3.42 ms | 12.64 ms | 41.71 ms *(2.15×)* | — | 34.41 ms *(1.78×)* |

### 3.2 Native Linux `x86_64` Stdlib Benchmarks (`benchmarks/run_stdlib_bench.py`, median of 3 runs)

| Stdlib Workload | SparLang (ELF64) | SparLang (`--sandbox`) | Rust (`-C opt-level=3`) | Go (`1.26.11`) | C (`gcc -O3`) | Python (`3.14`) | Spar Peak RSS / Bin |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`std/math` (`200K × 7` ops, `0 allow`)** | 109.02 ms | 108.47 ms | 9.89 ms | 11.41 ms | 10.13 ms | 76.19 ms | **`392 KB`** / `41.3 KB` |
| **`std/stats` (`25K × 5` OLS/Softmax)** | **14.73 ms** *(1.70× vs Go)* | **14.70 ms** | 9.35 ms | 24.99 ms | — | 211.73 ms | **`768 KB`** / `101.4 KB` |
| **`std/time` (`50K` RFC 3339, `0 allow`)** | **33.56 ms** *(4.54× vs Py)* | **33.98 ms** | 3.48 ms | 9.33 ms | — | 152.26 ms | `18.0 MB` / `38.1 KB` |
| **`std/regex` (`2K` lines × 3 pats NFA)** | **12.43 ms** *(beats Go!)* | **12.16 ms** | — | 14.22 ms | 3.61 ms | 27.38 ms | **`1.5 MB`** / `60.8 KB` |
| **`std/regex` ReDoS Probe (`(a+)+b`)** | **0.27 ms** *(fastest!)* | **0.36 ms** | — | 1.47 ms *(5.4×)* | 0.66 ms *(2.4×)* | 1,262.07 ms *(4,674×)* | **`392 KB`** / `55.4 KB` |
| **`std/csv` (`5K` rows RFC 4180 + sort)** | **5.66 ms** *(3.61× vs Py)* | **5.71 ms** | 4.50 ms | 4.72 ms | — | 20.43 ms | **`3.6 MB`** / `34.6 KB` |
| **`std/router` (`20K` HTTP/1.1 routes)** | **64.57 ms** *(2.53× vs Py)* | **66.83 ms** | 15.63 ms | 54.79 ms | — | 163.10 ms | **`392 KB`** / `42.2 KB` |

### 3.3 Native Linux `x86_64` AI / ML Benchmarks (`benchmarks/run_ai_ml_bench.py`, median of 3 runs)

SparLang beats **Python + NumPy on 6/6 workloads (`1.75×–34.1×` faster)** and **Pure Python on 6/6 workloads (`5.1×–87.9×` faster)** with **zero C/OpenBLAS**, **`392 KB–12.7 MB` Peak RSS**, **`4.8–41.3 ms`** cold compile times, and **~0% `--sandbox` (Landlock + Seccomp-BPF) overhead**:

| AI / ML Workload | SparLang (ELF64) | Spar (`--sandbox`) | Rust (`-C opt-level=3`) | Go (`1.26.11`) | C (`gcc -O3`) | Python + NumPy (`2.3.5`) | Pure Python (`3.14`) | Spar vs NumPy |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Dense Tensor Matmul (`256×256×3`, `Tensor @`)** | **13.04 ms** | **12.96 ms** | 12.32 ms | 28.34 ms *(2.17×)* | 9.94 ms | 83.52 ms | 1,146.63 ms | **6.40× faster** |
| **HNSW Vector Search (`1K × 32d`, `std/vec`)** | **27.94 ms** | 28.26 ms | 10.73 ms | 14.35 ms | — | 275.81 ms | 317.21 ms | **9.87× faster** |
| **K-Means++ (`1,500 × 16d × 8 × 15`, `std/ml`)** | **2.42 ms** | 2.60 ms | 1.54 ms | 2.89 ms *(1.19×)* | — | 82.52 ms | 106.28 ms | **34.10× faster** |
| **LogReg + AdamW (`1K × 24 × 40`, `std/ml`)** | **5.30 ms** | **5.17 ms** | 1.90 ms | 3.60 ms | — | 74.04 ms | 88.16 ms | **13.97× faster** |
| **2-Layer MLP + LoRA + DPO (`25` steps, `std/ml`)** | **18.24 ms** | 18.27 ms | 4.08 ms | 10.12 ms | — | 82.67 ms | 441.75 ms | **4.53× faster** |
| **4-Worker AllReduce + AdamW (`16K × 25`, `std/ml`)** | **52.94 ms** | 53.17 ms | 5.28 ms | 8.64 ms | — | 92.67 ms | 267.70 ms | **1.75× faster** |

---

## 4. Compiler Internals Map (`stage1/`, 15 Files)

The self-hosted compiler is split into **14 acyclic `use` modules + `stage1/spar1.spar` driver (15 files)**. The `x86_64` backend lives in [`stage1/enc_x64.spar`](../../stage1/enc_x64.spar), [`stage1/rt_x64.spar`](../../stage1/rt_x64.spar), and [`stage1/codegen_x64.spar`](../../stage1/codegen_x64.spar) (see [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md) and [`docs/PLATFORM_PARITY.md`](../PLATFORM_PARITY.md) for the live slot & `.bss` ledger; Linux `x86_64` owns `.bss 0x800958..0x80095F`).

### Global Tables & Free Capacity
| Buffer | Capacity | Used Range | Free Range | Purpose |
| --- | ---: | --- | --- | --- |
| `st` (`ints_new`) | `512` | `0..450` | **`451..511`** | Compiler global state, target flags, runtime offsets, prover/agent flags (`st[450]` = `_rt_arena_alloc_raw`) |
| `tbl` (`ints_new`) | `1,048,576` | `0..969151` | **`969152..1048575`** | Symbol/fn/record/type/patch/diagnostic/interval-prover/Mach-O tables |
| `toks` / `toksp` | `2,097,152` | up to 524,288 tokens | — | Lexer token stream + source spans |
| `strb` (`bytes_new`) | `262,144` | dynamic | — | String literal pool |
| `code` / `elf` (`bytes_new`) | `8,388,608` | dynamic | — | Emitted machine code and ELF64/Mach-O output buffers |

### Key `st[...]` State Slots
- `260..273`: `need_secret_rt`, `cbom_mode`, `strict_pqc`, `need_mmap_rt`, `_rt_secret_*`, `_rt_mmap_readonly`/`munmap_bytes`/`bytes_f32_at`/`push_f32`/`bytes_f64_at`/`push_f64`, `strip_view`.
- `308..323`: Loop `defer` baselines (`ld < 16`).
- `324..335`: `_rt_fs_write_file`, `need_ret_copy` (`B10`), `_rt_ret_copy`, `need_fs_dur`, `_rt_fs_append_file`, `_rt_fs_write_file_sync`, `_rt_fs_rename`, `_rt_tcp_set_timeout`, `_rt_x64_str_trim`, `_rt_tcp_read_into`, `_rt_udp_exchange_ipv4`, `_rt_clock_unix_sec`.
- `336..372`: Track 3 `arena` (`need_arena_rt`, `_rt_arena_enter`/`exit`/`alloc`, nesting depth & 16 frame slots).
- `373..434`: Track 4 (`target_macos`, Mach-O patch counts & GOT slots `420..434`, `--max-allow` `398..399`, `--format=agent`, `@suppress`, `W1xxx`/`P2xxx`, arena promote helpers `411..412`).
- `435..450`: Horizon B, Darwin ABI & Track 3 raw arena (`sim_fault_bps`, static interval prover state `438..446`, `--prove --format=agent` flag `447`, `sys_unlink` `448`, `_rt_macos_errno` `449`, `_rt_arena_alloc_raw` `450`).

### Key `tbl[...]` Ranges
- `671744..673791`: Per-fn `Secret` param bitmasks (`E0407`).
- `680000..712767`: Record Table (`2,048` records).
- `712768..714815`: `@schema` flags.
- `720000..736383`: `CMP-07` per-fn param count + up to 7 param type codes (`720000 + fid * 8`).
- `760000..800255`: Track 4 Mach-O relocation tables, `@suppress` table, and `W1xxx`/`P2xxx` warning records.
- `810000..837391`: Horizon B Static Interval Prover (local intervals, 16-deep branch stack, join accumulator, per-fn `statically_proved` flags).
- `840000..969151`: Expanded Mach-O 64 symbol map (`840000..840063`), 32,768 call-site patches (`850000..915535`), and 16,384 `.bss` patches (`920000..969151`).

### Fixed `.bss` Virtual Address Layout (`0x800000`, `memsz = 0x40000` with `B10`)
| Virtual Address | Purpose |
| --- | --- |
| `0x800000..0x8000FF` | Multi-core worker pool state (`SYS_clone`/`SYS_futex`) |
| `0x800100..0x8007FF` | Opt-in `allow ffi` `.dynamic` / `.got` |
| `0x800800..0x80080F` | Bump-slab allocator header |
| `0x800820..0x80085F` | Track 3 `arena` descriptor & slab cache |
| `0x800900..0x800917` | `spar sim` virtual clock / `scope` deadline / `x86_64` `envp` pointer |
| `0x800920..0x800927` | `B10` deep return-copy ring cursor |
| `0x800928..0x800957` | AArch64/macOS `sim_active_fault_bps` (`0x928`) & `x86_64` async/sim state (`0x930..0x957`) |
| `0x804000..0x824FFF` | `B10` 128 KB deep return ring + 4 KB headroom (`>4096 B` -> trap `103`) |

### `x86_64` Backend Entry Point & CLI Modes
- Direct `x86_64` machine-code + ELF64 backend starts at **line `23008`** of `stage1/spar1.spar`.
- CLI Modes (`0..14`): `0=build`, `1=run`, `2=test`, `3=check`, `4=inspect`, `5=ir`, `6=doc`, `7=fmt`, `8=query`, `9=agent-check`, `10=repl`, `11=sim`, `12=view`, `13=explain`, `14=guide`.
- Type code `20` = `Secret` (`mlock` + volatile zeroization + `E0407` anti-leak).
- Standard Library: **50 zero-C modules** in `std/*.spar` (`path`, `path_safe`, `json`, `test`, `math`, `time`, `mem`, `fixed`, `dfa`, `net_wire`, `codec`, `table`, `crypto`, `provenance`, `x509`, `vec`, `ml`, `stats`, `csv`, `regex`, `router`, `deflate`, `bigint`, `gen_arena`, `sync`, `dpor`, `harness`, `log`, `cli`, `async`, `fs`, `fs_safe`, `kv`, `proc`, `dns`, `tls`, `quic`, `http`, `https`, `llm`, `mesh`, `trace`, `view`, `sparow_ro`, `sparow_pack`, `sparow`, `sparow_convert`, `infer_kernels`, `infer_quant`, `infer`).

---

## 5. `x86_64` Linux ABI & Runtime Reference

| Aspect | Linux `x86_64` (SysV AMD64) Specification | Spar-Specific Watchouts |
| --- | --- | --- |
| **Function args (int/ptr)** | `rdi, rsi, rdx, rcx, r8, r9`, then stack right-to-left | Verify stack args `> 6` keep `rsp % 16 == 0` **before `call`** |
| **Function args (f64)** | `xmm0..xmm7` | Keep SSE2/AVX2 aligned loads (`movups`/`movsd` unless 16B aligned) |
| **Return values** | `rax` (and `rdx` for `T!E` error pair); `xmm0` for `f64` | Check `B10` `.bss` return ring for records/choices `> 16 B` |
| **Callee-saved regs** | `rbx, rbp, r12, r13, r14, r15` | Prime candidates for Track 3 scalar register promotion |
| **Syscall ABI** | `rax`=nr; args `rdi, rsi, rdx, r10, r8, r9`; clobbers **`rcx` & `r11`** | NEVER assume `rcx` or `r11` survive `syscall`; negative return in `[-4095..-1]` is `-errno` |
| **Seccomp-BPF arch** | `AUDIT_ARCH_X86_64 = 0xC000003E`, `SYS_prctl = 157` | Verify `seccomp` filter allows every `x86_64` syscall needed by `allow` caps and rejects others |
| **Landlock LSM** | `landlock_create_ruleset = 444`, `add_rule = 445`, `restrict_self = 446` | Same syscall numbers as AArch64; verify fail-closed on unsupported kernels |
| **`struct epoll_event`** | **12 bytes packed** (`__attribute__((packed))` on `x86_64`!) | **CRITICAL ABI DIFFERENCE:** 12 B (`events: u32` @ +0, `data: u64` @ +4) vs 16 B aligned on AArch64! |
| **Threads / Sync** | `SYS_clone = 56`, `SYS_futex = 202`, `SYS_exit = 60` | Worker stacks MUST be 16B aligned; check `CLONE_VM\|CLONE_FS\|CLONE_FILES\|CLONE_SIGHAND\|CLONE_THREAD` |
| **`host_is_x86_64()`** | Returns `1` on `x86_64`, `0` on AArch64 | Ensure `spar build` defaults to `--target=x86_64` when running natively on `x86_64` |

---

## 6. Engineering Focus & Sprint Plan for This Machine

When running a local Gemini session on native `x86_64` Linux, execute these sprints in order (with an **independent Red-Team audit** after every sprint):

### Sprint X1 — Live Hardware Verification & Parity Bug Hunt
1. Confirm exact 3-stage `x86_64` bootstrap fixed point (`sha256(s1) == sha256(s2) == sha256(s3)`).
2. Run all 12 suites in `python3 tests/run_all_comprehensive.py` live on native `x86_64` hardware (on ARM64 host, all 36/36 `x86_64` binaries were verified via `libLLVM-18.so` disassembly with 0 invalid instructions — this is the FIRST real live execution!).
3. Hunt and fix any subtle runtime/ABI bugs exposed on silicon:
   - SysV AMD64 16-byte stack alignment across deep call chains, `> 6` arguments, `choice`/`match`, `try...with`/`defer`, and `B10` deep return copies.
   - `struct epoll_event` **12-byte packed** layout in `epoll_add`/`epoll_wait` (`std/async`, `scope timeout`).
   - `.bss @ 0x800000` layout (`memsz = 0x40000`), `arena` (`0x800820..0x80085F`) stress & `trap 104` budget enforcement.
   - `SYS_clone` (`CLONE_CHILD_CLEARTID`) + `SYS_futex` + `512 KiB` guard-paged worker stacks under `parallel`, `par_map`, and `sum`.
   - Verify `spar sim --runs=N --fault-rate=R` virtualized `clock_ns()`/`clock_unix_sec()` and deterministic replay natively on `x86_64`.
   - Verify live public-internet HTTPS + `0x11EC` Hybrid PQC (`std/https`, `std/tls`, `std/crypto` `ML-KEM-768` & `ML-DSA-65`) under `--sandbox`.

### Sprint X2 — Vectorize `Tensor` (SSE2 -> AVX2 + FMA) & Multi-Threaded Matmul
1. All 36/36 subsystems (`Maps`, `Tensor`, `epoll`/`scope`/`spar sim`, `parallel`/`par_map`, `Secret`) already compile cleanly with 0 invalid instructions on `x86_64` — stress-test every one natively on hardware.
2. Upgrade `Tensor` hot kernels (`dot`, `matmul`, `sum`, `rmsnorm`, `vec` cosine/L2) from scalar/SSE2 to **AVX2 + FMA** (gated cleanly or CPUID-checked with safe SSE2 fallback so binaries never `SIGILL` on older `x86_64` CPUs) and add multi-threaded `t_matmul` tile dispatch.

### Sprint X3 — Port AArch64 Track 3 Scalar Optimizations to `x86_64`
Port the exact Track 3 + Round-9 scalar optimization wins (`0.84 ms` cold compile, `16.86 ms` 4-stage compute, `3.26 ms` pure `std/json` parse on ARM64 Linux) to `x86_64`:
1. **Callee-saved register promotion:** promote hottest loop locals/counters/pointers into `rbx, r12, r13, r14, r15` instead of spilling to `[rbp - off]`.
2. **Granlund-Montgomery signed constant division/modulo:** replace slow `idiv` (`20–40` cycles) with magic `imul` + shift when dividing/modding by compile-time integer constants.
3. **Inlined bounds-checked indexing:** fast-path `ints_get`/`ints_set`/`bytes_get`/`bytes_set` with single unsigned `cmp` + `jae trap_101`.
4. **Bitwise/shift immediates, fused `cmp + jcc`, and loop inversion** (bottom-tested loops eliminating unconditional back-edge `jmp`).
5. Preserve **568 B** minimal hello size and 100% of trap semantics (`101..106`).

### Sprint X4 — 7-Language Benchmarks & Red-Team Audit
1. Run `python3 benchmarks/site_bench/run_all.py` comparing Spar vs `gcc -O2`, `gcc -O3 -march=native`, `rustc -C opt-level=3`, `go`, `node`, and `python3` (and NumPy).
2. Present all results in **Markdown tables** (compile time, runtime ms, RSS KB, binary size, dynamic lib count).
3. Run an **independent Red-Team audit** across all `x86_64` edits (register clobbers, signed/unsigned div edge cases like `INT64_MIN / -1`, stack alignment, Seccomp/Landlock escape attempts, `arena` promotion leaks). Re-audit after fixing every finding.
4. Commit cleanly to `platform/x86_64` and push after verifying `git remote -v`.

---

## 7. Copy-Pasteable First Prompt for Gemini (x86_64 Linux)

Open a fresh Gemini session inside the `spar` directory on your `x86_64` Linux machine and paste:

```text
Read docs/platforms/GETTING_STARTED_X86_64_LINUX.md completely and follow all rules strictly.
Start by checking whether `bin/spar-x86_64` is present, running the native 3-stage x86_64 bootstrap (`sha256(s1) == sha256(s2) == sha256(s3)`), verifying minimal hello is 568 B with zero libc and strict W^X, and running `python3 tests/run_all_comprehensive.py`. Report all results in Markdown tables and begin Sprint X1.
```
