# Getting Started with SparLang on Apple Silicon macOS

> **Audience:** Human developer or AI coding session running on a native **Apple Silicon Mac (M1 / M2 / M3 / M4 / M5, `arm64` Darwin / macOS 14+ / 15+)**.  
> **Status:** **LIVE-VERIFIED ON `macos-15` IN CI!** Native 3-stage bit-for-bit SHA-256 self-hosted fixed point (`s1 == s2 == s3`), **zero Xcode / zero Clang / zero `ld64`**, **ONLY `/usr/lib/libSystem.B.dylib`** (`0` raw `svc #0`), and **shipped native Darwin Seatbelt SBPL `--sandbox`** (**8/8 live tests PASS on `macos-15`**, **`33,332 B`** sandboxed hello, Landlock-parity filesystem & subprocess confinement).

---

## 1. Repository & Non-Negotiable Engineering Rules

Every action in this repository MUST obey these rules without exception:

1. **Official Repository (`sparlang/spar`):**
   - Remote: `https://github.com/sparlang/spar` (`git@github.com:sparlang/spar.git`).
2. **Zero-Xcode, Zero-Clang, Zero-`ld64`, Zero-LLVM Guarantee:**
   - The 15-file [`stage1/`](../../stage1/) compiler (**14 extracted modules + `stage1/spar1.spar` driver**, including [`stage1/macho.spar`](../../stage1/macho.spar) + [`stage1/codegen_a64.spar`](../../stage1/codegen_a64.spar) + [`stage1/rt_a64.spar`](../../stage1/rt_a64.spar)) emits complete, executable **Apple Silicon Mach-O 64** binaries directly in pure SparLang — including 16 KB `W^X` segments, `SG_READ_ONLY` `__DATA_CONST`, `LC_DYLD_CHAINED_FIXUPS`, `LC_MAIN`, a pure-SparLang SHA-256 ad-hoc `LC_CODE_SIGNATURE`, and native Darwin **Seatbelt SBPL `--sandbox`**.
   - **OS-Mandated ABI Rule on macOS:** SparLang programs without `allow ffi` link **ONLY** `/usr/lib/libSystem.B.dylib` (tree-shaken to referenced stubs, `0` raw `svc #0`, verified with `otool -L`) and require **zero Xcode Command Line Tools** to build or execute.
3. **Exact 3-Stage Bootstrap Fixed Point, Atomic Same-FS Install & Single-Owner `bin/spar` Rule:**
   - Verify bit-for-bit fixed point on macOS using `shasum -a 256`: `sha256(s1) == sha256(s2) == sha256(s3)`.
   - Always install atomically on the same filesystem (`cp "$S3" "bin/.spar-mac.tmp.$$" && chmod +x "bin/.spar-mac.tmp.$$" && mv -f "bin/.spar-mac.tmp.$$" bin/spar-macos-arm64` — never overwrite a mapped Mach-O binary in-place, because macOS AMFI will `SIGKILL` a mutated mapped executable).
   - **NEVER overwrite or commit Linux ARM64 `bin/spar`!** Keep your native macOS compiler at `bin/spar-macos-arm64` (untracked) or `/tmp/spar-mac`. Only the Linux ARM64 host refreshes committed `bin/spar`.
4. **Zero-Bloat Floor & Fail-Closed Security:**
   - Preserve all 5 platform binary floors (`680 B` Linux AArch64, `928 B` AArch64 `--sandbox`, `568 B` Linux `x86_64`, `33,300 B` / `33,332 B` Apple Silicon Seatbelt `--sandbox`, `2,048 B` Windows `x86_64`, `2,560 B` Windows ARM64).
   - Never weaken Seatbelt SBPL deny-default rules or canonical scoped path enforcement (`E0410`).
5. **Cross-Platform Coordination (PR Workflow + Parity Matrix):**
   - Follow [`CONTRIBUTING.md`](../../CONTRIBUTING.md): branch off **`main`** (`feat/macos-*`), never overwrite tracked Linux ARM64 `bin/spar`, update [`docs/PLATFORM_PARITY.md`](../PLATFORM_PARITY.md) when platform coverage changes, and run an independent Red-Team audit before opening a PR.

---

## 2. Exact Step-by-Step Quickstart on Apple Silicon (Zero-Xcode)

### Prerequisites
- Apple Silicon Mac (`uname -m` prints `arm64`, macOS 14 Sonoma / 15 Sequoia or newer).
- **Xcode / Clang / `ld64` / Xcode CLT / Python / Perl are NOT required to compile or verify SparLang.** `scripts/bootstrap_macos_arm64.sh` delegates 100% of Mach-O 64 structural verification, 3-stage SHA-256 fixed-point checking, atomic install, native smokes, and live Darwin Seatbelt tests to pure-SparLang `tools/spar_bootstrap_verify.spar` (plus built-in `/usr/bin/codesign`).
- **For the full 105-suite Python test harness (`make test`, 91 eligible suites / 2,673 checks on macOS):** install **Python >= 3.10** built with **OpenSSL TLS 1.3** and the **`cryptography`** package (macOS system Python 3.9/LibreSSL is too old for the TLS 1.3 suites).

### Step 1: Clone & Verify Remote

```bash
git clone https://github.com/sparlang/spar.git
cd spar
```

### Step 2: Obtain the Native Apple Silicon Compiler (`spar` / `bin/spar-macos-arm64`)

Tracked `./bin/spar` is the **Linux ARM64** seed (running it directly on macOS exits 126). Install the SHA-256-verified **`v0.9.5`** Apple Silicon binary (`spar-v0.9.5-macos-arm64`) via the fail-closed installer:

```bash
curl -fsSL https://raw.githubusercontent.com/sparlang/spar/main/scripts/install.sh | SPAR_VERSION=v0.9.5 bash
export PATH="$HOME/.local/bin:$PATH"
export SPAR_BIN="$(command -v spar)"
cp "$SPAR_BIN" bin/spar-macos-arm64 && chmod +x bin/spar-macos-arm64
```

*(Alternatively, cross-compile directly from Linux or Windows with `spar build stage1/spar1.spar --target=macos-arm64 -o bin/spar-macos-arm64`, copy it to your Mac, run `chmod +x bin/spar-macos-arm64`, and clear any quarantine xattr with `xattr -d com.apple.quarantine bin/spar-macos-arm64 2>/dev/null || true`.)*

### Step 3: Native 3-Stage Bootstrap + Live Seatbelt `--sandbox` Verification

```bash
export SPAR_BIN="${SPAR_BIN:-./bin/spar-macos-arm64}"

# On local dev Macs, pass bin/spar-macos-arm64 as the 2nd arg so tracked Linux ARM64 bin/spar stays untouched!
# Runs native 3-stage fixed point (s1 == s2 == s3), pure-SparLang Mach-O & codesign --strict purity checks,
# 7/7 native smoke tests, and 8/8 live Seatbelt SBPL --sandbox tests:
bash scripts/bootstrap_macos_arm64.sh "$SPAR_BIN" bin/spar-macos-arm64

# Or verify the 3-stage fixed point without installing anything:
make verify-bootstrap

# Run all 9/9 constitutional checks & live 5/5 Seatbelt sandbox proof without touching bin/spar:
make check-principles
make check-principles-spar
"$SPAR_BIN" build --sandbox examples/sandbox_proof.spar -o /tmp/sandbox_proof && /tmp/sandbox_proof

# Optional full Python test suite (Python >= 3.10 with OpenSSL TLS 1.3 + cryptography):
make test

# Optional multi-language benchmarks (prefix CGO_ENABLED=0 if local Go hits dyld/CGO issues on macOS):
CGO_ENABLED=0 make bench
```

Or run the manual verification commands directly:

```bash
# 1. Verify ad-hoc SHA-256 LC_CODE_SIGNATURE and single-dylib purity
codesign --verify --verbose=4 bin/spar-macos-arm64
otool -L bin/spar-macos-arm64   # ONLY /usr/lib/libSystem.B.dylib

# 2. Build & run minimal sandboxed hello (33,332 B with native Seatbelt SBPL)
./bin/spar-macos-arm64 build benchmarks/site_bench/hello_bench/hello.spar --target=macos-arm64 --sandbox -o /tmp/hello_mac_sb
codesign --verify --verbose=4 /tmp/hello_mac_sb
/tmp/hello_mac_sb   # prints: hello

# 3. Stage 1 -> Stage 2 -> Stage 3 native fixed point
./bin/spar-macos-arm64 build stage1/spar1.spar --target=macos-arm64 -o /tmp/spar_mac_s1
/tmp/spar_mac_s1       build stage1/spar1.spar --target=macos-arm64 -o /tmp/spar_mac_s2
/tmp/spar_mac_s2       build stage1/spar1.spar --target=macos-arm64 -o /tmp/spar_mac_s3
shasum -a 256 /tmp/spar_mac_s1 /tmp/spar_mac_s2 /tmp/spar_mac_s3
# Expect: identical SHA-256 across s1, s2, s3!
```

> **Branch Hygiene Warning:** NEVER overwrite or commit Linux ARM64 `bin/spar` when opening a PR targeting `main`. Keep your local native macOS compiler at `bin/spar-macos-arm64` (untracked) or `~/.local/bin/spar`.

---

## 3. Native Darwin Seatbelt `--sandbox` (Shipped & Live-Verified: 8/8 on `macos-15`)

Passing `--sandbox` on `--target=macos-arm64` compiles SparLang's static `allow` manifest directly into a **deny-default Darwin Seatbelt SBPL policy** (`(version 1)(deny default) ...`) embedded in [`stage1/macho.spar`](../../stage1/macho.spar) and applied via `sandbox_init` in `_start` **before `main` runs**:

| Capability | Seatbelt SBPL Enforcement | Verified Live on `macos-15` |
| :--- | :--- | :---: |
| **Pure (`0 allow` / `allow stdout`)** | `(deny default)` + minimal `libSystem` process/dylib init only; blocks all file reads/writes, sockets, and `execve` | **PASS** |
| **Scoped `allow fs.read("/path")`** | Landlock-parity `(allow file-read* (subpath "/path"))` + ancestor metadata traversal; blocks reads outside granted paths (`EPERM`) | **PASS** |
| **Scoped `allow fs.write("/path")`** | Landlock-parity `(allow file-write* (subpath "/path"))`; blocks writes outside granted paths (`EPERM`) | **PASS** |
| **Network (`allow net.connect` / `net.listen`)** | Explicit `(allow network-outbound)` / `(allow network-inbound)` only when declared; blocked otherwise | **PASS** |
| **Scoped `allow proc("/exact/bin")`** | Exact `(allow process-exec (literal "/exact/bin"))` + child `dyld`/metadata rules; blocks unauthorized binaries | **PASS** |
| **Canonical Policy Guard (`E0410`)** | Hard compile-time error on relative paths, `..`, `/./`, `//`, control chars, trailing `/` on `proc`, `> 32` rules, or `> 32 KB` SBPL policy | **PASS** |

---

## 4. Compiler Internals Map (`stage1/macho.spar` & `stage1/rt_a64.spar`)

| Buffer | Capacity | Owned / Used Range | Mach-O 64 & Seatbelt Relevance |
| :--- | ---: | :--- | :--- |
| `st` (`ints_new`) | `512` | **`st[485..495]` reserved for macOS (11 free)** | `st[373]=target_macos`, `st[374]=sym_mask`, `st[375..381]` stubs/cstrings/GOT, `st[449]=_rt_macos_errno`, `st[451]=seatbelt_fs_scoped`. **NEVER allocate inside Windows `st[453..484]` or shared `st[496..511]`!** |
| `tbl` (`ints_new`) | `1,048,576` | Target-disjoint tail (`tbl[840000..969151]`) | `tbl[840000..840063]` `libSystem` symbol map; `tbl[850000..915535]` 32,768 call-site patches; `tbl[920000..969151]` 16,384 `.bss` ADRP/ADD patches |
| `.bss` (`0x800000` base) | `256 KB` | **`0x8009C0..0x8009DF` reserved for macOS (32 B free)** | Target-disjoint from Linux `x86_64` (`0x800958..0x80095F`) and Windows (`0x800960..0x8009BF`) |
| `code` / `elf` | `8,388,608` | dynamic | Emitted ARM64 code + Mach-O 64 image + SHA-256 `LC_CODE_SIGNATURE` |

- **Remaining Fail-Closed Guard on `--target=macos-arm64`:** Linux ELF dynamic FFI (`extern fn` ELF `.so` linking).

---

## 5. Apple Silicon ABI & Darwin Subtlety Reference

| Area | Linux AArch64 | Apple Silicon macOS (Darwin ARM64) |
| :--- | :--- | :--- |
| **Reserved register** | `x18` free | **`x18` is PLATFORM-RESERVED by Apple — NEVER clobber `x18`!** |
| **Stack alignment** | 16-byte aligned `sp` | Strict 16-byte aligned `sp` at all calls; `fp` (`x29`) + `lr` (`x30`) frame chain |
| **Error return (`errno`)** | Raw syscall returns `-errno` in `x0` | `libSystem` wrappers return `-1` (`MAP_FAILED` for `_mmap`) and set thread-local `*(int*)___error()` |
| **Variadic C functions** | Passed in registers `x0..x7` | **Darwin ARM64 puts variadic args on the STACK!** (`_open(path, flags, mode)` passes `mode` on `[sp]`) |
| **BSD `sockaddr_in`** | `sin_family` (2B) @ +0 | **`sin_len = 16` (1B) @ +0**, `sin_family = 2` (1B) @ +1, `sin_port` (2B BE) @ +2, `sin_addr` (4B) @ +4 |
| **Socket options** | `SOL_SOCKET=1`, `MSG_NOSIGNAL=0x4000` | **`SOL_SOCKET=0xFFFF`**, **`SO_NOSIGPIPE=0x1022`**, `SO_RCVTIMEO=0x1006`, `SO_SNDTIMEO=0x1005` |
| **System CA roots** | `/etc/ssl/certs/ca-certificates.crt` | **`/etc/ssl/cert.pem`** (macOS system trust store) |
| **Page size** | 4 KB (typical) | **16 KB (`0x4000`) mandatory** for Mach-O segments & `mmap` |
| **Entry ABI** | `sp` points to `argc`, `argv[]`, `envp[]` | `LC_MAIN` calls `_main(argc in x0, argv in x1, envp in x2, apple in x3)` |

---

## 6. Verified Full Parity (22/22 Suites) & Native Apple Silicon Benchmarks (Issue #8)

All **4 parity phases** plus the **full 22/22 comprehensive test gate (`420 passed, 0 failed`)** and **6-workload 7-language core benchmark suite** are **100% LIVE-VERIFIED** on native **Apple M5 Pro (15 cores, 64 GB RAM, macOS 27.0 Darwin `arm64`)** with exact 3-stage fixed point (`s1 == s2 == s3`), `0` raw `svc #0`, `0` `x18`/`w18` register references, `9/9` `check_principles.sh` PASS, and `0` LLM context drift:

| Phase | Milestone | Live Apple M5 Pro Result |
| :--- | :--- | :--- |
| **Phase 1** | Sync `dev`, native 3-stage bootstrap, Mach-O floors & Seatbelt | **PASS** — `s1 == s2 == s3`, `33,300 B` hello / `33,332 B` `--sandbox`, `codesign`, `libSystem.B.dylib`-only, `0` `svc #0`, `0` `x18`, `9/9` principles, `8/8` Seatbelt |
| **Phase 2** | v0.5 Core Systems, 32-module Stdlib & Standalone Tools | **PASS** — `test_core_v05` (20/20 incl. 2-word `choice`+`Result` regression), `test_stdlib_math_stats_time` (14/14), `test_stdlib_regex_csv_router` (21/21), `test_stdlib_all_packages` (36/36 + live TLS 1.3), `test_spar_lsp` (18/18), `test_spar_pkg` (17/17), `test_spar_mcp_llm` (12/12) under live Seatbelt `--sandbox` |
| **Phase 3** | v0.6 Runtime, Zero-C NEON SIMD, `std/ml`, Flagship Showcases & Full 22-Suite Gate | **PASS** — **22/22 suites PASS (`420 passed, 0 failed`, `60.68 s`)**, incl. `run_tests` (81/81), `test_compiler_cli_x64` (59/59), `test_security_adversarial` (22/22), `test_track2_net_crypto_pki` (17/17 incl. 128 macOS system CAs), `test_core_v06` (15/15), `test_simd_f64` (9/9), `test_std_ml` (11/11), `test_showcases_v06` (9/9) |
| **Phase 4** | Native M5 Pro Core (`site_bench`), Stdlib & AI/ML Benchmarks + CI | **PASS** — 6-workload 7-language `site_bench` + `bench-stdlib` (5 langs) + `bench-ai` (**7/7 beat Python + NumPy 2.5.5** by `2.79x..14.12x`), native `macos-15` CI parity suites wired, [`docs/PLATFORM_PARITY.md`](../PLATFORM_PARITY.md) updated |

### Verified 6-Workload 7-Language Core Benchmarks (`benchmarks/site_bench/run_all.py`, Apple M5 Pro)

Toolchains: `spar 0.4.0` (Zero-Xcode Mach-O 64), `Apple clang 21.0.0` (`-O2`, `-O3 -mcpu=native` + Homebrew `libomp`), `rustc 1.100.1 (-C opt-level=3)`, `go1.27.5 darwin/arm64`, `Node.js v26.15.0`, `Python 3.14.11` (+ `NumPy 2.5.5` OpenBLAS). Median of 5 runs after 1 warmup; bit-exact checksums verified across all 7 languages.

| Workload | Spar | C (`clang -O2`) | C (`clang -O3`) | Rust (`-O3`) | Go 1.27.5 | Node v26 | Python 3.14 (+NumPy) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **W1: 4-Stage Compute** (`wall`) | **14.16 ms** | 28.81 ms | 12.17 ms | 10.22 ms | 11.97 ms | 276.67 ms | 280.76 ms (`1,454 ms` pure) |
| **W1 S3: Matmul `256×256×3`** (`Tensor @`) | **1.06 ms** | 5.34 ms | 0.96 ms | 1.15 ms | 2.22 ms | 35.86 ms | 1.32 ms (`1,195 ms` pure) |
| **W2: JSON Parse** (5,000 obj) | **1.62 ms** | 0.28 ms | 0.30 ms | 0.94 ms | 2.12 ms | 1.24 ms | 4.90 ms |
| **W3: HTTP/1.1 Loopback** (200 req) | **9.37 ms** (`21,354 req/s`) | 9.30 ms | 8.21 ms | 9.36 ms | 15.90 ms | 23.61 ms | 17.90 ms |
| **W4: 50K Arena Loop** (`wall` / RSS) | **11.80 ms** (`1,776 KB`) | 10.59 ms | 10.38 ms | 12.10 ms | 15.68 ms | 55.54 ms | 1,054.37 ms |
| **W5: Cold Compile** (Compute src) | **3.78 ms** | 59.02 ms | 69.66 ms | 173.00 ms | 93.55 ms | — | — |
| **W6: Hello Size / Startup / RSS** | **33,300 B / 2.57 ms** (`1,760 KB`) | 33,432 B / 2.28 ms | — | 471,752 B / 4.17 ms | 1,587,714 B / 2.92 ms | 147 MB / 22.95 ms | 12.50 ms (`13,168 KB`) |
| **W6: Hello `--sandbox` (Seatbelt)** | **33,332 B / 6.47 ms** (`4,768 KB`) | — | — | — | — | — | — |

### Verified 5-Language Stdlib Benchmarks (Apple M5 Pro, Median of 5 Runs, Bit-Exact Checksums)

Toolchains: `spar 0.4.0`, `rustc 1.100.1 (-C opt-level=3)`, `go1.27.5 darwin/arm64`, `Apple clang 21.0.0 (-O3)`, `Python 3.14.11`.

| Workload | Spar | Spar (`--sandbox`) | Rust (`-O3`) | Go | C (`clang -O3`) | Python 3 | Spar vs Python |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `math` (`std/math`, `0 allow`) | **34.14 ms** | 38.20 ms | 5.19 ms | 6.37 ms | 4.92 ms | 42.94 ms | **1.3x** |
| `stats` (`std/stats`) | **11.96 ms** | 15.52 ms | 5.68 ms | 15.32 ms | — | 117.63 ms | **9.8x** |
| `time` (`std/time`, `0 allow`) | **8.61 ms** | 12.16 ms | 3.71 ms | 6.45 ms | — | 86.07 ms | **10.0x** |
| `regex` (`std/regex`) | **8.01 ms** | 12.02 ms | — | 8.66 ms | 13.41 ms | 19.41 ms | **2.4x** |
| `regex_redos` (`(a+)+b` probe) | **2.30 ms** | 6.47 ms | — | 2.95 ms | 2.14 ms | 621.87 ms | **270.4x** |
| `csv` (`std/csv`) | **4.01 ms** | 7.98 ms | 4.05 ms | 4.83 ms | — | 18.05 ms | **4.5x** |
| `router` (`std/router`) | **20.00 ms** | 23.99 ms | 10.28 ms | 23.13 ms | — | 84.12 ms | **4.2x** |

### Verified 6-Runtime AI/ML Benchmarks (Apple M5 Pro, Median of 5 Runs, Bit-Exact Checksums)

Toolchains: `spar 0.4.0` (Zero-C NEON `f64` SIMD + 15-core `pthread` pool), `rustc 1.100.1`, `go1.27.5`, `Apple clang 21.0.0`, `Python 3.14.11 + NumPy 2.5.5 (OpenBLAS)`, `Pure Python 3.14.11`.

| Workload | Spar | Spar (`--sandbox`) | Rust (`-O3`) | Go | C (`clang -O3`) | Python + NumPy | Pure Python | Spar vs NumPy |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `tensor_matmul` (`Tensor @` 4×8 NEON + `pthread`) | **4.49 ms** | 8.29 ms | 8.35 ms | 16.31 ms | 8.30 ms | 46.74 ms | 579.36 ms | **10.41x** |
| `vec_hnsw` (`std/vec`) | **19.49 ms** | 23.41 ms | 7.24 ms | 10.33 ms | — | 128.25 ms | 172.40 ms | **6.58x** |
| `ml_kmeans` (`std/ml`) | **3.39 ms** | 7.35 ms | 2.77 ms | 4.13 ms | — | 47.88 ms | 62.55 ms | **14.12x** |
| `ml_logreg_adamw` (`std/ml`) | **5.24 ms** | 8.74 ms | 3.06 ms | 4.62 ms | — | 46.55 ms | 49.15 ms | **8.88x** |
| `ml_mlp_lora_dpo` (`std/ml`) | **11.21 ms** | 14.77 ms | 4.18 ms | 6.64 ms | — | 48.76 ms | 234.35 ms | **4.35x** |
| `ml_distributed_allreduce` (`std/ml`) | **18.54 ms** | 21.66 ms | 4.22 ms | 5.82 ms | — | 51.73 ms | 165.45 ms | **2.79x** |

### Apple Silicon Micro-Architecture Optimizations Landed (Zero-C / Zero-Accelerate)
1. **4×8 Register-Blocked NEON `f64x2` Matmul Micro-Kernel (`stage1/rt_a64.spar`):** Holds 16 caller-saved NEON accumulators (`v16..v31`) across the full `k = 0..K` loop with post-indexed `ldr d4..d7` + scalar-indexed `fmla.2d`, preserving exact IEEE-754 FMA order (`0` `v8..v15` spills, `0` `x18`, `0` `svc`).
2. **Multi-Core `pthread` `Tensor @` Matmul on Apple Silicon:** Dispatches 4-row-aligned stripes across up to 16 cores via `_sysconf(58)` + `_pthread_create` + `_pthread_join` using 128-byte cache-line-aligned stack worker slots (`0` `mmap`/`munmap`), cutting W1 S3 matmul from **`5.76 ms -> 1.06 ms` (`5.43×`)** and `tensor_matmul` wall-clock from **`8.77 ms -> 4.49 ms` (`1.95×`, beating Rust `-O3` & Apple clang `-O3` by `1.85×` and NumPy OpenBLAS by `10.41×`)** while staying 100% live-verified under Darwin Seatbelt `--sandbox`.
3. **128-Byte Cache-Line Stack Slots in macOS `par_map`:** Eliminates per-call `mmap`/`munmap` and Apple Silicon 128-byte L1 cache-line false sharing across worker slots.
