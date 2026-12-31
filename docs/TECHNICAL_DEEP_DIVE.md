# SparLang Technical Deep Dive (`v0.4` Historical Reference)

> [!NOTE]
> **Historical `v0.4.0` Architecture & Benchmark Snapshot:** This deep dive was originally authored for internal milestone **`v0.4.0`** (12-module `stage1/`, 25 stdlib modules, 12 test suites). While the core design principles (zero-C ELF64/Mach-O/PE32+ emitters, Landlock/Seccomp/Seatbelt/Win32 sandboxing, arenas, and pure stdlib) remain unchanged, **`v0.9.5`** has since expanded to **14 extracted modules + 1 driver (15 files)**, **5 native targets + `wasm32`**, **43 stdlib modules**, and **105 registered test suites**. For current `v0.9.5` details, see [`README.md`](../README.md), [`ARCHITECTURE.md`](ARCHITECTURE.md), [`SECURITY_SELF_ASSESSMENT.md`](SECURITY_SELF_ASSESSMENT.md), and [`benchmarks/RESULTS_MAIN_AARCH64.md`](../benchmarks/RESULTS_MAIN_AARCH64.md).

*Historical systems, compiler, binary-format, security, cryptography, memory-model, standard library, CLI, and benchmark deep dive originally recorded at **SparLang** `spar 0.4.0`.*

> **New to systems or cryptography terms?** See the [Glossary](GLOSSARY.md) for plain-English definitions of `W^X`, ELF64, Mach-O 64, PE32+, Landlock LSM, Seccomp-BPF, Seatbelt SBPL, `ML-KEM-768`, `ML-DSA-65`, CBOM, arenas, and more.

---

## Table of Contents

1. [Toolchain and Binary Formats](#toolchain-and-binary-formats)
2. [Security and Sandboxing](#security-and-sandboxing)
3. [Memory and Performance](#memory-and-performance)
4. [Cryptography and PKI](#cryptography-and-pki)
5. [Verification, Simulation, and AI Data Plane](#verification-simulation-and-ai-data-plane)
6. [Standard Library](#standard-library)
7. [CLI Reference](#cli-reference)
8. [Benchmarks](#benchmarks)
9. [Readability and Footgun Scorecard](#readability-and-footgun-scorecard)

---

## Toolchain and Binary Formats

SparLang owns its entire compilation, optimization, assembling, and linking stack—requiring **zero C compiler, zero `libc`, zero `as`/`ld`, zero Xcode, zero MSVC/MinGW, and zero LLVM** to compile user programs or rebuild the compiler itself.

### 100% Self-Hosted 12-Module Compiler & 4-Platform 3-Stage Fixed Points

| Property | Verified Value (`v0.4.0`) |
| :--- | :--- |
| **Language & Brand** | **SparLang** (`spar` CLI, `.spar` source files) |
| **Compiler Version (`spar --version`)** | `spar 0.4.0` (self-hosted zero-C, created by Kirtan Desai) |
| **Compiler Architecture** | **12 acyclic extracted `use` modules** + [`stage1/spar1.spar`](../stage1/spar1.spar) (~51,800 LOC pure SparLang; 4 modules 100% pure `0 allow`: `common`, `enc_a64`, `enc_x64`, `rt_a64`) |
| **Tracked Primary Compiler** | [`bin/spar`](../bin/spar) (static `W^X` zero-`libc` AArch64 ELF64; `0` dynamic libraries) |
| **Live CI 3-Stage Fixed Points** | **All 4 platforms** (`ubuntu-24.04-arm`, `ubuntu-latest`, `macos-15`, `windows-latest`): `sha256(Stage 1) == sha256(Stage 2) == sha256(Stage 3)` |
| **Rebuild Protocol** | `make bootstrap` (compiles Stage 2 & Stage 3, asserts identical SHA-256, installs atomically) |
| **Release Provenance** | `v0.4.0` multi-platform release workflow emitting detached FIPS 204 **`ML-DSA-65`** `.sparprov.json` manifests |

```text
bin/spar (Stage 1)  ── compiles stage1/spar1.spar (+ 12 modules) ──►  Stage 2 binary
Stage 2             ── compiles stage1/spar1.spar (+ 12 modules) ──►  Stage 3 binary
assert sha256(Stage 1) == sha256(Stage 2) == sha256(Stage 3)
```

> **Note:** [`stage0/`](../stage0/README.md) is a retired historical archive and is never invoked in builds, tests, or cross-platform bring-up. See [Compiler & Runtime Architecture](ARCHITECTURE.md) for the full 12-module DAG and [Design Principles](../PRINCIPLES.md) for the constitutional rules.

### Single-Pass Direct Native Pipeline & Internal Buffers

The 12-module compiler builds standalone executables in **0.84 ms** (median cold compile) using pre-allocated flat contiguous arrays—eliminating per-AST-node heap allocations and pointer chasing:

- **Internal Compiler Buffers:** `st[512]` state slots (`st[0..478]` used, **`st[479..511]` free**), `tbl[1M]` unified symbol/record/prover/relocation table (`tbl[840000..969151]` Mach-O relocs, `tbl[969216..1048575]` Windows PE32+ IAT/relocs, disjoint by target), `toks[2M]` flat token stream (up to 524,288 tokens), `strb[256K]` interned string table, and `code`/`elf[8MB]` direct machine-code and executable output buffers.
- **Compile-Time `json_decode<T>(doc)` (`stage1/lower.spar`):** Rewrites `json_decode<Record>(doc)` directly into a specialized, `0 allow`, single-pass streaming decoder backed by `std/json`—enforcing duplicate-key rejection, required fields, semantic ranges (`lo..hi`), and inline `check` invariants in one pass (**52 SLOC** JSON benchmark, shorter than Go's `54 SLOC`).
- **Compact IR (`.scir`):** `spar ir` emits typed SSA three-address intermediate representation with `"SCIR"` header magic, content SHA-256, interned string pool, packed type/layout table, effect manifest, and LEB128 function bodies.

### Four Native Target Backends (All Live-Verified in GitHub Actions CI)

| Target Flag & CI Runner | Binary Format & Segments | Minimal Hello Floor | Runtime Dependencies | Kernel Sandbox (`--sandbox`) | Live CI Proof |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`--target=aarch64`** (`ubuntu-24.04-arm`) | Static `W^X` ELF64 (`EM_AARCH64`, 2 `PT_LOAD`: `R\|X` + `R\|W` `.bss`) | **680 B** (`0.19 ms` cold; **928 B** w/ `--sandbox`) | **Zero** (direct `svc #0` syscalls, zero `libc`) | Linux Landlock LSM + Seccomp-BPF (`Seccomp: 2`, `AUDIT_ARCH_AARCH64`) | Native 3-stage fixed point + 12-suite gate (`274 PASS / 0 FAIL`) |
| **`--target=x86_64`** (`ubuntu-latest`) | Static `W^X` ELF64 (`EM_X86_64`, 2 `PT_LOAD`: `R\|X` + `R\|W` `.bss`) | **568 B** | **Zero** (direct `syscall`, zero `libc`) | Linux Landlock LSM (`444/445/446`) + Seccomp-BPF (`AUDIT_ARCH_X86_64`) | Native 3-stage fixed point + Track 3 scalar & CPUID AVX2/FMA kernels |
| **`--target=macos-arm64`** (`macos-15`) | `MH_PIE` Mach-O 64 (`CPU_TYPE_ARM64`, 16 KB `W^X`: `__PAGEZERO`, `__TEXT`, `__DATA_CONST` `SG_READ_ONLY`, `__DATA`, `__LINKEDIT`) | **33.3 KB** (**33,332 B** w/ Seatbelt `--sandbox`) | **ONLY `/usr/lib/libSystem.B.dylib`** (`0` raw `svc #0`, zero Xcode) | **Native Darwin Seatbelt SBPL** (deny-default + Landlock-parity FS/proc confinement, `E0410`) | Native 3-stage fixed point + 8/8 live Seatbelt `--sandbox` tests |
| **`--target=windows-x86_64`** (`windows-latest`) | PE32+ (`AMD64`, `0x8160` ASLR/DEP, strict `W^X` `.text`/`.rdata`/`.data`) | **2,048 B** `hello.exe` (**3,584 B** w/ `--sandbox`) | **ONLY OS-mandatory Win32 DLLs** (`kernel32.dll`, tree-shaken `bcrypt.dll`/`ws2_32.dll`/`advapi32.dll`/`crypt32.dll`/`iphlpapi.dll`; zero MSVC/MinGW/CRT) | **Native 3-Layer Windows `--sandbox`** (Job Objects + Mitigations + Privilege Removal & Low IL) | Native `spar.exe` 3-stage fixed point (`s1 == s2 == s3`) + 6 live benchmarks |

<details>
<summary><strong>Deep Binary Details: ELF64, Zero-Xcode Mach-O 64, and Zero-MSVC PE32+</strong></summary>

- **Linux ELF64 (`aarch64` & `x86_64`):**
  - Strictly `0` `RWE` segments, `0` `PT_INTERP`, and `0` `PT_DYNAMIC` for pure SparLang binaries.
  - Opt-in `allow ffi("...")` emits direct dynamic ELF64 relocation tables (`R_AARCH64_GLOB_DAT`) without `gcc` or `ld`, passing raw `tensor_data_ptr(t)` pointers into native `.so` libraries with zero marshaling while leaving non-FFI binaries 100% static and `libc`-free.
- **Apple Silicon Mach-O 64 (`stage1/macho.spar`):**
  - Emits `LC_DYLD_CHAINED_FIXUPS` with tree-shaken symbol imports bound exclusively to `/usr/lib/libSystem.B.dylib` (`0` raw `svc #0`, `0` Xcode/SDK dependency) and pure-SparLang SHA-256 ad-hoc `LC_CODE_SIGNATURE` across every 4,096 B code page.
  - Full Darwin runtime parity: `___error()` errno normalization, BSD sockets (`sin_len=16`, `SO_NOSIGPIPE`, `recvmsg` `MSG_TRUNC`), `/etc/ssl/cert.pem` CA roots, `kqueue`/`kevent` async reactor, `pthread_create`/`pthread_join`, `fork`/`execve`/`waitpid`/`setrlimit`, `mlock`/`munlock`, NEON `Tensor` kernels, and native **Seatbelt SBPL `--sandbox`**.
- **Native Windows PE32+ (`stage1/pe64.spar`):**
  - Direct 64 B DOS header + PE32+ optional header (`DllCharacteristics = 0x8160`: `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE`), strict `W^X` sections, RIP-relative `.data`/`.bss` addressing (no hardcoded `0x800000`), and full **Win64 ABI** (`rcx/rdx/r8/r9`, mandatory 32-byte shadow space, 16-byte stack alignment, callee-saved `rdi`/`rsi`/`xmm6..15`, 4 KB guard-page stack probing).
  - Tree-shakes Win32 imports so `hello.exe` imports ONLY `kernel32.dll` (**2,048 B** total), adding `bcrypt.dll` (`BCryptGenRandom`) and `ws2_32.dll` (TCP/UDP) only when referenced—zero MSVC, zero MinGW, zero `msvcrt.dll`/`ucrtbase.dll`.
- **Platform Guides:** [ARM64 Linux](platforms/GETTING_STARTED_ARM64_LINUX.md) · [`x86_64` Linux](platforms/GETTING_STARTED_X86_64_LINUX.md) · [Apple Silicon macOS](platforms/GETTING_STARTED_APPLE_SILICON.md) · [Windows](platforms/GETTING_STARTED_WINDOWS.md) · [Multi-Platform Bring-Up](PLATFORM_BRINGUP.md).

</details>

---

## Security and Sandboxing

SparLang enforces **zero ambient authority by default** and **fail-closed defense-in-depth** across compile-time static analysis, runtime hardware traps, and OS kernel policies.

### Declarative Capabilities & Least Privilege

A `.spar` source file without `allow` declarations is strictly pure—it cannot touch the filesystem, network, subprocesses, clock, environment variables, stdout, or heap allocations.

- **Transitive Call-Graph Effect Inference:** Every function's transitive effect bitmask is computed statically. Unauthorized effects fail at compile time (`E0401`); side effects inside `pure fn` fail with `E0402`; non-pure callbacks inside `par_map` fail with `E0405`.
- **Zero-Authority Module Boundaries (`use ... allow ...`):** Imported modules receive **zero** capabilities unless explicitly delegated by the importing file (e.g., `use std/fs allow fs.read, alloc`). Undelegated authority escalations fail at compile time (`E0406`).
- **CLI Capability Ceilings (`--max-allow=<csv>`):** CI pipelines and orchestrators can cap the maximum capabilities any build, run, test, check, or simulation may declare—rejecting over-privileged files at compile time (`E0409`).
- **Canonical Scoped Path Policy Validation (`E0410`):** Rejects non-canonical paths (`..`, `/./`, `//`, relative paths, control chars, trailing `/` on `allow proc`), rule overflows (`> 32` scoped `fs.*` or `proc` paths), or oversized Seatbelt policies (`> 32 KB`) fail-closed at compile time (`E0410` cannot be `@suppress`ed).
- **Capability-Attenuated Subprocesses (`allow proc("/exact/path")`):** `proc_exec` enforces an exact compiled path allowlist (`-EACCES` otherwise), `argv`-only execution with an empty `envp`, resource caps, and kernel-inherited Landlock/Seccomp or Seatbelt restrictions.
- **Zero-GC `Secret` Anti-Leak Protection (`E0407`):** `Secret` values live in pinned memory pages (`SYS_mlock` / `_mlock` / `VirtualLock`), scrub on cleanup via volatile memory-barrier zeroization (`secret_zero`), and cannot be printed, logged, interpolated, or coerced into `str`/`bytes` (`E0407`).

### Kernel-Enforced `--sandbox` (Linux Landlock + Seccomp & Apple Silicon Seatbelt)

Passing `--sandbox` lowers the file's static `allow` bitmask and path allowlists directly into `_start` machine-code preamble instructions **before `main` runs**:

| Enforcement Layer | Linux AArch64 (`--target=aarch64`) | Linux `x86_64` (`--target=x86_64`) | Apple Silicon (`--target=macos-arm64`) | Windows `x86_64` (`--target=windows-x86_64`) |
| :--- | :--- | :--- | :--- | :--- |
| **Filesystem Confinement** | Linux Landlock LSM (`landlock_create_ruleset` / `add_rule` / `restrict_self`) scoping `fs.read("/path")` & `fs.write("/path")` | Linux Landlock LSM (`444`/`445`/`446`) fail-closed path confinement | **Native Darwin Seatbelt SBPL** (`(version 1)(deny default)` + canonical scoped `file-read*`/`file-write*` rules, Landlock parity) | **Native Windows Anti-Junction Confinement** (`E0410` canonical drive-path validation + runtime `GetFullPathNameA` / `GetFinalPathNameByHandleA` checks + Low Integrity Level `S-1-16-4096`) |
| **Syscall / Resource Filtering** | Seccomp-BPF (`Seccomp: 2`, `AUDIT_ARCH_AARCH64`) strict syscall allowlist | Seccomp-BPF (`Seccomp: 2`, `AUDIT_ARCH_X86_64`) strict syscall allowlist | Seatbelt `network-outbound`/`network-inbound`/`process-exec (literal ...)` + minimal `libSystem` runtime rules | **Job Objects** (`KILL_ON_JOB_CLOSE`, `ACTIVE_PROCESS=1`, `UILIMIT_ALL`) + **`SetProcessMitigationPolicy`** (kernel `W^X`, `ExtensionPointDisable`, `ImageLoad`, `ChildProcess`) + irrevocable `SE_PRIVILEGE_REMOVED` |
| **Binary Footprint** | **928 B** minimal sandboxed hello (+248 B over 680 B base) | Compact static `W^X` ELF64 | **33,332 B** minimal sandboxed hello (8/8 live tests on `macos-15`) | **3,584 B** minimal sandboxed `hello.exe` (+1,536 B over `2,048 B` base; `6.59 ms` cold start) |
| **Failure Mode** | Aborts fail-closed on negative errno | Aborts fail-closed on negative errno | Aborts fail-closed if `sandbox_init` fails or `E0410` triggers | Aborts fail-closed (`ExitProcess(126)`) on sandbox setup error; `-13` (`-EACCES`) on unauthorized path/proc; `E0410` at compile time |

### Compile-Time Diagnostics & Runtime Trap Reference

All compile-time errors, lints, and deterministic runtime traps are first-class, documented in [`docs/diagnostics/`](diagnostics/) (19 guides), and inspectable via `spar explain <code>`:

| Code Range | Scope | Specific Codes & Enforcement |
| :--- | :--- | :--- |
| **`E0201`** | Anti-Footgun Syntax | Mixed arithmetic/bitwise precedence or mixed `and`/`or` without parentheses; chained comparisons (`a < b < c`). |
| **`E0301`, `E0311`** | Types & Arity | Type mismatches (`E0301`) and function call arity mismatches (`E0311`). |
| **`E0401`, `E0402`** | Transitive Effects | Disallowed effect in file (`E0401`); side effect inside `pure fn` (`E0402`). |
| **`E0404`, `E0405`** | Budgets & Parallel Purity | `arena <budget>` exceeds `allow alloc` cap (`E0404`); impure callback passed to `par_map` (`E0405`). |
| **`E0406`..`E0410`** | Trust, Crypto & Sandbox Policy | Module capability escalation (`E0406`); `Secret` leak (`E0407`); classical-only KEX/crypto under `--strict-pqc` (`E0408`); exceeding `--max-allow=<csv>` (`E0409`); invalid/non-canonical or excessive scoped path policy (`E0410`). |
| **`E0501`..`E0503`** | Mutability & Data Races | Mutating read-only parameter (`E0501`); aliasing receiver as mutating-method arg (`E0502`); conflicting shared writes in `parallel { ... }` (`E0503`). |
| **`E0601`..`E0605`** | Ranges, Bounds & Prover | Static range violation (`E0601`), contract/invariant violation (`E0602`), static out-of-bounds index (`E0603`), static div/mod-by-zero (`E0604`), `--prove` contract counterexample (`E0605`). |
| **`E0701`, `E0703`** | Exhaustiveness & Errors | Non-exhaustive `match` on `choice` (`E0701`); unhandled fallible `T ! E` result (`E0703`). |
| **`E0802`, `E0803`** | Generics & Traits | Missing required `trait` method in `impl` (`E0802`); unsatisfied `<T: Trait>` generic bound (`E0803`). |
| **`W1001`..`W1004`** | Hygiene Warnings | Unused variable (`W1001`), unused import (`W1002`), ignored error/quarantine/resource (`W1003`), unused over-privileged `allow` (`W1004`). |
| **`P2001`, `P2002`** | Performance Lints | Quadratic string concatenation in loop (`P2001`), unbounded heap allocation in hot loop without `arena` (`P2002`). |

> Warnings (`W1xxx`) and performance lints (`P2xxx`) promote to hard errors under `--strict` / `--release` and support audited inline suppressions via `@suppress(CODE, reason: "...")`. Hard security errors (`E0401..E0410`) cannot be suppressed.

| Runtime Trap Code | Trigger Condition | Safety Guarantee |
| :--- | :--- | :--- |
| **`trap 101`** | Checked signed integer arithmetic overflow (`+`, `-`, `*`, `INT64_MIN / -1`) | Never silently wraps (explicit wrapping requires `+%`, `-%`, `*%`). |
| **`trap 102`** | Integer division or modulo by zero | Never executes undefined hardware division behavior. |
| **`trap 103`** | Sequence/string/bytes index out of bounds or `B10` return payload `> 4,096 B` | Prevents buffer over-reads/over-writes and ring corruption. |
| **`trap 104`** | Runtime contract failure (`given`/`ensure`/`check`) or `arena <budget>` overflow | Enforces declared memory budgets and executable contracts fail-closed. |
| **`trap 105`** | Semantic integer range (`lo..hi`) boundary violation | Guarantees packed record fields never hold out-of-range values. |
| **`trap 106`** | Failing `example` assertion during `spar test` | Deterministic test failure exit code. |

---

## Memory and Performance

SparLang delivers deterministic, **zero-GC** memory safety with ultra-low RSS and competitive native code generation—without weakening any safety trap or `W^X` protection.

### Deterministic `arena <budget> { ... }`

Scoped arenas provide O(1) bump-pointer allocation backed by a cached reusable slab (`0x800820..0x80085F` in `.bss`) with deterministic bulk reclamation on scope exit:

- **Flat RSS:** Across 50,000 request iterations reclaiming **416 MB** of temporary objects, SparLang holds a flat **192 KB Peak RSS** (#1 of all 7 benchmarked languages).
- **Fast Initialization:** Uses 64-byte unrolled zero-fill loops and safe raw-capacity `bytes_new` allocations.
- **Escape Promotion & Safety:** Arena-allocated sequences carry a **bit-63 arena tag**; any `str` or `bytes` value escaping via `return`, `try`, or error paths is automatically promoted out of the arena before bulk reclamation. Exceeding `<budget>` deterministically raises `trap 104` (and `E0404` checks budgets against `allow alloc` caps at compile time).

### `B10` Atomic `.bss` Return Ring

Returning flat or deeply nested `record` and `choice` values across function boundaries uses a zero-syscall **128 KB atomic `.bss` return ring** (`0x804000..0x824FFF` + 4 KB headroom) on both AArch64 (`ldaxr`/`stlxr`) and `x86_64` (`lock xadd`):

- Performs deep recursive copying of nested `record`/`choice` pointer fields so no dangling stack pointers escape.
- Zeroes unit/small `choice` variants deterministically.
- Traps fail-closed (`trap 103`) if a returned aggregate exceeds `4,096 B`.

<details>
<summary><strong>Runtime Static <code>.bss</code> Memory Map (<code>0x800000</code> Linux Base; RIP-Relative on macOS &amp; Windows)</strong></summary>

| `.bss` Address Range | Subsystem | Purpose |
| :--- | :--- | :--- |
| `0x800000..0x8000FF` | Worker Pool | 32-core `par_map` / `parallel` / `Tensor` `@` control block |
| `0x800100..0x8007FF` | Opt-in FFI | Dynamic `.dynamic` / `.got` tables (emitted only with `allow ffi`) |
| `0x800800..0x80080F` | Slab Allocator | General bump-slab allocator header |
| `0x800820..0x80085F` | `arena` Cache | Active `arena` descriptor & reusable cached slab |
| `0x800900..0x800957` | Runtime State | `spar sim` virtual clock/PRNG/faults, `scope` timer, `x86_64` async/env state |
| `0x800958..0x80095F` | `x86_64` SIMD Cache | `x64_cpu_avx2_state` runtime CPUID AVX2/FMA detection cache |
| `0x800960..0x800977` | Windows Runtime | `0x800960` Windows `WSAStartup` / `QueryPerformanceFrequency` cache; `0x800970` atomic 256-slot `std/async` opaque FD table (`1000..1255`) |
| `0x804000..0x824FFF` | `B10` Return Ring | 128 KB atomic return ring + 4 KB headroom (`trap 103` on `> 4,096 B`) |

</details>

### AArch64 NEON + 32-Core Runtime & Wave 4A `x86_64` Scalar + AVX2/FMA Optimizer

- **AArch64 Scalar & NEON (`stage1/codegen_a64.spar`, `stage1/rt_a64.spar`):** Allocates **9 callee-saved registers (`x19..x27`)**, detects frameless leaves (`mode == 7`, `analyze_fn_frame`), emits **Granlund-Montgomery** constant signed division/modulo, zero-stack-push binary ops & sequence indexing, constant/reg-var `for`-loop bounds, fused compare-and-branch, and hardware **NEON `f64x2`** fused `Tensor` kernels paired with a **32-core worker pool** (`256×256 @` in `0.82 ms`, `41.05 GFLOP/s`).
- **`x86_64` Scalar & AVX2/FMA (`stage1/codegen_x64.spar`, `stage1/rt_x64.spar`, Wave 4A):** Ports Track 3 scalar optimizations to `x86_64` (callee-saved register promotion into `rbx`/`r12..r15`, Granlund-Montgomery constant div/mod, leaf frames, fused compare-and-branch) and adds **CPUID-guarded 256-bit AVX2/FMA** (`vfmadd231pd`/`vaddpd`/`vmulpd`) `Tensor` kernels cached in `.bss 0x800958..0x80095F` with automatic 128-bit SSE2 fallback on CPUs without AVX2/OSXSAVE.
- **Logical-Type Auto-Packing:** Semantic integer ranges (`0..255`, `1024..65535`) automatically pack into `1B`/`2B`/`4B` slots inside `record` layouts sorted by descending alignment—verified via `spar inspect`.

---

## Cryptography and PKI

SparLang implements its entire cryptographic, post-quantum, TLS 1.3, X.509 PKI, and supply-chain provenance stack in **100% pure SparLang** (`0` OpenSSL, `0` BoringSSL, `0` C dependencies).

### Pure-SparLang Cryptographic Primitives (`std/crypto`)

| Family | Algorithms Implemented in Pure SparLang | Notes |
| :--- | :--- | :--- |
| **Hash & XOF** | `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`, `BLAKE3` | Constant-time / trap-101-free implementations |
| **MAC & KDF** | `HMAC-SHA256`, `HMAC-SHA384`, `HKDF-SHA256`, `HKDF-SHA384` | RFC 2104 & RFC 5869 (drives TLS 1.3 key schedule) |
| **AEAD Ciphers** | `ChaCha20-Poly1305`, `XChaCha20-Poly1305` | RFC 8439 + extended 24-byte nonce AEAD |
| **Classical Asymmetric** | `X25519`, `Ed25519`, `ECDSA P-256`, `ECDSA P-384`, `RSA-2048..4096` (PKCS#1 v1.5 & PSS) | Identity/low-order torsion rejection; CIOS Montgomery & Shamir Jacobian |
| **Post-Quantum KEM** | **NIST FIPS 203 `ML-KEM-768`** + Hybrid `X25519MLKEM768` (`0x11EC`) | `3.7 ms`/cycle pure ML-KEM-768; live TLS 1.3 hybrid KEX |
| **Post-Quantum Signatures** | **NIST FIPS 204 `ML-DSA-65`** (Dilithium3) | **`4.28 ms` keygen / `8.65 ms` sign / `4.04 ms` verify** |

### Live TLS 1.3, Public-Internet HTTPS & X.509 PKI

- **RFC 8446 TLS 1.3 (`std/tls`):** Pure-SparLang TLS 1.3 client supporting live **`0x11EC` Hybrid `X25519MLKEM768`** key exchange alongside `X25519`, verified live against OpenSSL 3.5 and public-internet HTTPS endpoints. Enforces full `CertificateVerify` signature checking, socket timeouts, and pinning.
- **RFC 5280 / 6125 X.509 PKI (`std/x509` & `std/https`):** Pure-SparLang DER/PEM parser, SAN/wildcard hostname matcher, validity-window check, and full certificate chain verification against **112 Linux system root CAs** (`/etc/ssl/certs/ca-certificates.crt`) and **macOS `/etc/ssl/cert.pem`**, paired with pure-SparLang RFC 1035 UDP+TCP DNS (`std/dns`).

### Provenance, CycloneDX 1.6 CBOM & `--strict-pqc`

- **Signed Build, Release & Model Provenance (`std/provenance`):** Produces and verifies detached **`.sparprov.json`** signed lineage manifests binding binary/artifact SHA-256/BLAKE3 digests, build metadata, and cryptographic signatures (`Ed25519` / FIPS 204 `ML-DSA-65`)—used directly by SparLang's `v0.4.0` multi-platform release workflow.
- **Compile-Time CycloneDX 1.6 CBOM (`--cbom`):** `spar inspect --cbom <file>` and `spar build --cbom=<out.json>` statically walk the call graph and emit a standards-compliant **CycloneDX 1.6 Cryptographic Bill of Materials** inventorying every algorithm, key size, and quantum-readiness status.
- **Strict Post-Quantum Gate (`--strict-pqc` / `E0408`):** Rejects classical-only key exchange or non-PQC cryptographic paths at compile time—hardened against dead-branch evasion and transitive aliasing.

---

## Verification, Simulation, and AI Data Plane

### Static Interval Prover & Executable Contracts (`--prove`)

SparLang embeds executable specifications directly inside source code:

- `given <cond>` (preconditions), `ensure <cond>` (postconditions with `it` binding the return value), `check <cond>` (`record` invariants), and runnable `example <name> { ... }` specifications.
- **Static `[min, max]` Interval & Linear-Inequality Prover:** `spar check --prove` propagates integer intervals and linear inequalities across branches and loops to statically verify division-by-zero safety (`E0604`), array bounds (`E0603`), range assignments (`E0601`), and arithmetic overflow—while the bounded contract verifier disproves violated `ensure` postconditions with concrete counterexamples (`E0605`).

### Deterministic Simulation (`spar sim`)

`spar sim --seed=<N> --runs=<N> --fault-rate=<R> --view=<trace>` executes programs inside a deterministic virtualized runtime (`0x800900..0x800957` in `.bss`):

- Virtualizes `clock_ns()`, `clock_unix_sec()`, PRNG streams, `scope timeout(ms)` deadlines, and `std/async` `SimNet` / `std/mesh` `MeshSimPipe` packet delivery & fault injection.
- Reproduces concurrency schedules, timeouts, and network partitions bit-for-bit across runs from a single integer `--seed`.

### Zero-Python AI & Structured Data Plane (`std/ml`, `std/vec`, `@schema`, `json_decode<T>`)

- **Native ML & `@schema` Tooling (`std/ml` & `std/llm`):** Pure-SparLang classical ML, AdamW, LoRA/DPO, distributed AllReduce, compile-time `json_decode<T>` decoding, and `@schema` / `tool fn` JSON Schema Draft 2020-12 generation.
- **Structured Data, Vectors & Durable Storage:** Apache Arrow bitmaps + `CsvQuarantine` (`std/table`, `2.74M rows/s`), HNSW approximate nearest-neighbor search on `Tensor` (`std/vec`), and SHA-256 WAL + atomic SSTable compaction (`std/kv`).

### Visual Notebooks, Flight Recorder & Standalone MCP

- **`.spartrace` v1.0 & `std/view`:** Structured spans, metrics, tables, diffs, and charts written to `.spartrace` v1.0 flight recordings (`std/trace` / `std/view`) and rendered via `spar view [--tui|--json|--html=<out.html>]`. Passing `--strip-view` performs dead-code elimination of all `view_*` instrumentation for zero-overhead production builds.
- **Standalone Portable MCP Server ([`tools/spar_mcp.spar`](../tools/spar_mcp.spar)):** Exposes `spar check`, `doc`, `query`, `inspect`, and `--prove` over JSON-RPC Model Context Protocol to AI coding assistants while adding **0 B** of bloat to `bin/spar`.

### Verification Gate & 12-Round Red-Team Track Record (`v0.4.0` Historical Snapshot)

At `v0.4.0`, SparLang's automated gate (`make test` -> [`tests/run_all_comprehensive.py`](../tests/run_all_comprehensive.py)) ran **12 modular suites totaling 275 test cases** *(expanded to 105 registered suites in `v0.9.5`)*, hardened across **12 independent adversarial Red-Team audit rounds** (covering `json_decode<T>`, Apple Silicon Seatbelt SBPL, 12-module `stage1/` decomposition, `x86_64` AVX2/FMA, and native Windows PE32+):

| Gate | Verified Status (`v0.4.0`) | Coverage Highlights |
| :--- | :--- | :--- |
| **`make check-principles`** | **8/8 PASS (0 violations)** | Zero-C, exact 4-platform binary floors (`680 B` / `928 B` / `568 B` / `33.3 KB` / `2,048 B`), `W^X`, pure `std/path`/`json`/`test`, clean repo & relative-link checks |
| **`make test` (12 suites)** | **`274 PASS / 1 legacy compat probe / 0 FAIL`** | Core, all 25 stdlib packages, stress/pressure, adversarial security, CLI/`x86_64`, interlinked mega-pipelines, cross-package interop, net/crypto/PKI, `arena`/perf, `macos-arm64`+Seatbelt/`check`/`guide`, PQC/prover/`sim`/`json_decode<T>`, 4-platform cross-matrix |
| **Live 4-Platform GitHub Actions CI** | **4/4 Platforms PASS** | Native 3-stage SHA-256 fixed points on `ubuntu-24.04-arm`, `ubuntu-latest`, `macos-15` (+ 8/8 live Seatbelt tests), and `windows-latest` (`spar.exe` `s1 == s2 == s3`) |
| **Detailed Reports** | [Security Audit Report](AUDIT_REPORT.md) · [Platform Parity Matrix](PLATFORM_PARITY.md) | Full Red-Team vulnerability closure ledger and cross-platform verification |

---

## Standard Library

All **25 `std/*.spar` modules** are written in 100% pure SparLang with zero C dependencies and explicit least-privilege `allow` manifests. The three foundational core modules (**`std/path`**, **`std/json`**, **`std/test`**) are permanently **100% pure (`0 allow`)**.

| Category | Module | Declared `allow` Capabilities | Key Capabilities & Protocols |
| :--- | :--- | :--- | :--- |
| **Pure Core (`0 allow`)** | [`std/path.spar`](../std/path.spar) | *(none — 100% pure)* | Path join, `dirname`/`basename`/`ext`, traversal guards (`path_is_safe_rel`) |
| **Pure Core (`0 allow`)** | [`std/json.spar`](../std/json.spar) | *(none — 100% pure)* | Single-pass streaming RFC 8259 + RFC 3629 UTF-8 JSON parser, validator, encoder & `json_decode<T>` backend |
| **Pure Core (`0 allow`)** | [`std/test.spar`](../std/test.spar) | *(none — 100% pure)* | Assertions, deterministic PRNG fuzzing (`fuzz_find_counterexample`), JSON summary |
| **Crypto, PKI & Provenance** | [`std/crypto.spar`](../std/crypto.spar) | `alloc` | SHA-2/SHA-3/SHAKE/BLAKE3, HMAC, HKDF, (X)ChaCha20-Poly1305, X25519, Ed25519, ECDSA P-256/P-384, RSA-2048..4096, **FIPS 203 `ML-KEM-768`**, **FIPS 204 `ML-DSA-65`** |
| **Crypto, PKI & Provenance** | [`std/x509.spar`](../std/x509.spar) | `alloc` | RFC 5280/6125 DER/PEM parser, CA root chain verifier, SAN/wildcard hostname checks |
| **Crypto, PKI & Provenance** | [`std/provenance.spar`](../std/provenance.spar) | `alloc`, `fs.read`, `fs.write` | Detached `.sparprov.json` signed build, release & artifact lineage manifests |
| **Networking & Mesh** | [`std/dns.spar`](../std/dns.spar) | `net.connect`, `fs.read`, `alloc` | RFC 1035 UDP + TCP DNS resolver (`/etc/resolv.conf` & Windows `iphlpapi.dll` + `GetSystemDirectoryA`) |
| **Networking & Mesh** | [`std/tls.spar`](../std/tls.spar) | `net.connect`, `alloc` | RFC 8446 TLS 1.3 client with live `0x11EC` Hybrid `X25519MLKEM768` & cert pinning |
| **Networking & Mesh** | [`std/http.spar`](../std/http.spar) | `net.connect`, `alloc` | RFC 9112 hardened HTTP/1.1 client/server primitives & smuggling guards |
| **Networking & Mesh** | [`std/https.spar`](../std/https.spar) | `net.connect`, `fs.read`, `clock`, `alloc` | Public-internet HTTPS over `std/dns` + `std/tls` + `std/x509` (Linux 112 CAs, macOS `/etc/ssl/cert.pem`, Windows `crypt32.dll` Root CA store) |
| **Networking & Mesh** | [`std/mesh.spar`](../std/mesh.spar) | `net.listen`, `net.connect`, `alloc`, `clock` | Authenticated `SPMS` v2 tensor framing, chunked TCP model sync & `MeshSimPipe` |
| **Data & Storage** | [`std/table.spar`](../std/table.spar) | `alloc` | Apache Arrow validity bitmaps, vectorized filter/group aggregations & `CsvQuarantine` |
| **Data & Storage** | [`std/vec.spar`](../std/vec.spar) | `alloc` | HNSW approximate nearest-neighbor (L2 / Cosine) vector index on `Tensor` |
| **Data & Storage** | [`std/kv.spar`](../std/kv.spar) | `fs.read`, `fs.write`, `alloc` | Durable SHA-256 WAL + atomic SSTable compaction key-value store |
| **Generational Arena** | [`std/gen_arena.spar`](../std/gen_arena.spar) | `alloc` | O(1) generational handle arena & intrusive free-list with ABA-safe slot retirement |
| **AI Weights & Inference** | [`std/llm.spar`](../std/llm.spar) | `net.connect`, `alloc` | Structured HTTP/HTTPS LLM chat & `tool fn` schema client |
| **Systems & Runtime** | [`std/fs.spar`](../std/fs.spar) | `fs.read`, `fs.write`, `alloc` | Safe file read/write/exists helpers (honors Landlock, Seatbelt & Windows `--sandbox`) |
| **Systems & Runtime** | [`std/cli.spar`](../std/cli.spar) | `env`, `alloc` | Command-line flag, option, positional argument & environment variable parser |
| **Systems & Runtime** | [`std/log.spar`](../std/log.spar) | `stdout` | Structured RFC-safe JSONL logging (`log_info`, `log_warn`, `log_err`) |
| **Systems & Runtime** | [`std/async.spar`](../std/async.spar) | `alloc`, `clock` | `epoll` (Linux) / `kqueue` (macOS) / `kernel32` `WaitForMultipleObjects` (Windows) event loop, `scope timeout` & deterministic `SimNet` |
| **Systems & Runtime** | [`std/proc.spar`](../std/proc.spar) | `proc`, `alloc` | Capability-attenuated `allow proc("/exact/path")` subprocess execution with `rlimit` |
| **Observability** | [`std/trace.spar`](../std/trace.spar) | `clock`, `alloc`, `fs.read`, `fs.write` | `.spartrace` v1.0 flight recorder (spans, logs, metrics, integrity verification) |
| **Observability** | [`std/view.spar`](../std/view.spar) | `clock`, `alloc`, `fs.read`, `fs.write` | Declarative zero-pixel visual notebook API (elided completely by `--strip-view`) |

---

## CLI Reference

All **15 subcommands** (plus `--version`) ship inside the single self-hosted [`bin/spar`](../bin/spar) executable and share the exact same lexer, type/effect checker, and prover:

| Subcommand | Primary Purpose | Key Flags |
| :--- | :--- | :--- |
| **`spar build <file.spar>`** | Compile to standalone native executable | `-o <out>`, `--target=aarch64\|x86_64\|macos-arm64\|windows-x86_64`, `--sandbox`, `--max-allow=<csv>`, `--strict-pqc`, `--cbom=<file>`, `--strip-view` |
| **`spar run <file.spar>`** | Compile natively and execute immediately | `--sandbox`, `--max-allow=<csv>`, `--strict-pqc`, `--strip-view` |
| **`spar test <file.spar>`** | Compile and execute all `example` blocks natively | `--cached` (semantic-hash test cache), `--sandbox`, `--max-allow=<csv>` |
| **`spar check <file.spar>`** | Full static analysis, lints, capability checks & prover | `--prove`, `--diag=json`, `--format=agent`, `--compact`, `--strict`, `--release`, `--fix-safe`, `--max-allow=<csv>`, `--strict-pqc` |
| **`spar inspect <file.spar>`** | Inspect auto-packed record layouts, effects & crypto inventory | `--json`, `--cbom` (CycloneDX 1.6 CBOM) |
| **`spar ir <file.spar>`** | Emit typed SSA SparIR or compact binary `.scir` | `--out <file.scir>` |
| **`spar doc <file.spar>`** | Synthesize API, contract, layout & `@schema` docs on demand | `--json`, `--md`, `--schema`, `--symbol <name>` |
| **`spar fmt <file.spar>`** | Canonical 1-way idempotent source formatter | `--check`, `-w` / `--write`, `--strip-comments` |
| **`spar query <file.spar>`** | Content-addressed semantic code graph & dependency lookup | `--deps <symbol>`, `--json` |
| **`spar agent-check <file.spar>`** | Machine-applicable `fix_hint` patches & per-fn semantic hashes | `--json` |
| **`spar repl`** | Sub-millisecond AOT interactive read-eval-print loop | `-q` / `--quiet`, `--sandbox` |
| **`spar sim <file.spar>`** | Deterministic simulation with virtual clock/PRNG & fault injection | `--seed=<N>`, `--runs=<N>`, `--fault-rate=<R>`, `--view=<trace>`, `--sandbox` |
| **`spar view <file.spartrace>`** | Render `.spartrace` v1.0 flight recordings & visual notebooks | `--tui`, `--json`, `--html=<out.html>` |
| **`spar explain <code>`** | Dual-layer explanation & fix examples for any diagnostic code | Any `E0xxx` (`E0201..E0803`, incl. `E0410`) / `W1xxx` / `P2xxx` (backed by [`docs/diagnostics/`](diagnostics/)) |
| **`spar guide <cmd>`** | Query, export & verify runnable idiomatic recipes | `list`, `search <term>`, `show <id>`, `export`, `verify` (over [`guide/`](../guide/)) |
| **`spar --version`** | Print compiler version & provenance banner | Prints `spar 0.4.0` (SparLang, self-hosted zero-C, created by Kirtan Desai) |

---

## Benchmarks

All results below were measured reproducibly on a **20-core ARM64 Linux** host via `python3 benchmarks/site_bench/run_all.py` (**median of 5 runs** after warmup, exact output checksums verified across all 7 languages). Every SparLang binary ran with **full safety traps (`101..106`) and `W^X` enabled**—zero benchmark flags or safety relaxations.

### 1. Cold Compile Time

| Language / Toolchain | Cold Compile Time (Median) | Relative to SparLang |
| :--- | ---: | ---: |
| **SparLang (`bin/spar`)** | **0.84 ms** | **1.0× (baseline)** |
| C (`gcc -O2`) | 61.05 ms | 72.7× slower |
| C (`gcc -O3`) | 80.95 ms | 96.4× slower |
| Go (`go build`) | 106.30 ms | 126.5× slower |
| Rust (`rustc -O`) | 223.99 ms | 266.7× slower |

### 2. 4-Stage Compute Pipeline

| Language / Toolchain | Wall Time (Median) | Notes |
| :--- | ---: | :--- |
| C (`gcc -O3 -fopenmp`) | 11.14 ms | Auto-vectorized + OpenMP |
| Rust (`rustc -O`) | 12.91 ms | LLVM `-O3` + multi-threaded |
| Go | 15.69 ms | Goroutines |
| **SparLang (`bin/spar`)** | **16.86 ms** | **`S2 = 3.86 ms`, `S3 = 2.91 ms`** (9-reg scalar + 32-core pool) |
| C (`gcc -O2`) | 47.15 ms | Single-threaded `-O2` |
| Node.js (V8) | 237.09 ms | 14.1× slower than SparLang |
| Python + NumPy | 413.82 ms | 24.5× slower than SparLang |
| Python (CPython) | 2,023.79 ms | 120.0× slower than SparLang |

### 3. JSON Parse (5,000 Objects, Strict RFC 8259 + RFC 3629 UTF-8)

| Language / Toolchain | Inner Parse Time | End-to-End Time | Notes |
| :--- | ---: | ---: | :--- |
| C (`gcc -O2` / `-O3`) | 0.91 ms | 2.92–3.04 ms | Native C parser |
| Rust (`serde_json`) | 1.51 ms | 3.50 ms | Native Rust |
| Go (`encoding/json` / fast) | 1.97 ms | 4.48 ms | Native Go (`54 SLOC`) |
| **SparLang (`std/json` + `json_decode<T>`, 0 `allow`)** | **3.26 ms** (`1.49 ms` P-core) | **10.24 ms** | 100% pure single-pass RFC 8259+3629 scanner (**52 SLOC** w/ `json_decode<T>`) |
| Node.js (`JSON.parse`, V8) | 3.79 ms | 32.58 ms | SparLang is faster inner & 3.18× faster E2E |
| Python (`json.loads`) | 9.48 ms | 33.53 ms | SparLang is 2.91× faster inner & 3.27× faster E2E |

### 4. HTTP/1.1 Loopback Service (200× `GET /health`)

| Language / Toolchain | Total Latency (200 reqs) | Peak RSS | Notes |
| :--- | ---: | ---: | :--- |
| **SparLang (`bin/spar`)** | **11.45 ms** | **256 KB** | **#1 lowest RSS of all 7**; 2.66× faster than Go, 3.20× faster than Node |
| Rust | 5.73 ms | 1,700 KB | 6.6× higher RSS than SparLang |
| C (`gcc -O2`) | 6.03 ms | 1,316 KB | 5.1× higher RSS than SparLang |
| C (`gcc -O3`) | 9.19 ms | 1,256 KB | 4.9× higher RSS than SparLang |
| Python | 9.99 ms | 17,324 KB | 67.7× higher RSS than SparLang |
| Go (`net/http`) | 30.51 ms | 11,092 KB | 43.3× higher RSS & 2.66× slower than SparLang |
| Node.js (`http`) | 36.68 ms | 54,828 KB | 214.2× higher RSS & 3.20× slower than SparLang |

### 5. 50K-Request Scoped `arena` Loop (416 MB Total Reclaimed)

| Language / Toolchain | Peak RSS | Wall Time (Median) | Notes |
| :--- | ---: | ---: | :--- |
| **SparLang (`arena <budget>`)** | **192 KB** | **28.36 ms** (`13.95 ms` P-core) | **#1 lowest RSS of all 7** (flat reusable 1-slab bump-reclaim) |
| C (`gcc -O2`) | 1,256 KB | 9.74 ms | 6.5× higher RSS than SparLang |
| C (`gcc -O3`) | 1,256 KB | 11.23 ms | 6.5× higher RSS than SparLang |
| Rust | 1,684 KB | 16.22 ms | 8.8× higher RSS than SparLang |
| Go | 2,448 KB | 14.79 ms | 12.8× higher RSS than SparLang |
| Python | 9,580 KB | 1,281.03 ms | 49.9× higher RSS & 45.2× slower than SparLang |
| Node.js (V8) | 100,724 KB | 177.07 ms | 524.6× higher RSS & 6.2× slower than SparLang |

### 6. Minimal Hello Binary Size & Cold Startup (All 4 SparLang Platforms)

| Language / Toolchain | Binary / Runtime Size | Cold Startup Time | Notes |
| :--- | ---: | ---: | :--- |
| **SparLang (Linux AArch64)** | **680 B** (**928 B** w/ `--sandbox`) | **0.19 ms** | Static `W^X` zero-`libc` ELF64 |
| **SparLang (Linux `x86_64`)** | **568 B** | Direct OS entry | Static `W^X` zero-`libc` ELF64 |
| **SparLang (Windows `x86_64`)** | **2,048 B** (`hello.exe`; **3,584 B** w/ `--sandbox`) | **5.17 ms** (**6.59 ms** w/ `--sandbox`) | Zero-MSVC PE32+ (`kernel32.dll` ONLY, `0x8160` ASLR/DEP) — faster cold start even sandboxed than unsandboxed Rust (`6.76 ms`) |
| **SparLang (Apple Silicon macOS)** | **33.3 KB** (**33,332 B** w/ Seatbelt `--sandbox`) | Direct `dyld` entry | Zero-Xcode 16 KB Mach-O 64 (`libSystem.B.dylib` ONLY) |
| C (`gcc -O2`, dynamic) | 70,312 B (`639,760 B` static) | 0.51 ms | Dynamically links `libc.so.6` |
| Go | 1,573,024 B | 1.53 ms | Includes Go runtime & GC |
| Rust | 4,576,960 B | 0.65 ms | Includes Rust stdlib & `libc` glue |
| Python (interpreter binary) | 7,845,064 B | 15.47 ms | Interpreter startup overhead |
| Node.js (runtime binary) | 122,295,568 B | 15.33 ms | V8 runtime startup overhead |

### 7. Native Windows `x86_64` 6-Workload Suite (Windows Server 2025 AMD64)

Measured reproducibly in CI via `python benchmarks/run_windows_bench.py --spar <spar.exe> --runs 3` on **Windows Server 2025 (`AMD64`, 2 logical CPUs)** against `rustc 1.100.1 (-C opt-level=3)`, `go1.26.11 windows/amd64`, `Node.js v22.23.5`, and `Python 3.12.10` (**median of 3 runs** after 1 warmup, exact bit-for-bit output checksums verified across all languages, Peak Working Set measured via native Win32 `K32GetProcessMemoryInfo`):

| Workload | SparLang (PE32+) | Rust (`-C opt-level=3`) | Go (`1.26.11`) | Node.js (`v22`) | Python (`3.12`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Cold Compile (`compute/pipeline`)** | **4.26 ms** | 504.23 ms *(118.4×)* | 293.68 ms *(68.9×)* | — | — |
| **Minimal `hello.exe` Size** | **2,048 B** (**3,584 B** `--sandbox`) | 130,560 B | 2,469,376 B | — | — |
| **Minimal `hello.exe` Cold Start** | **5.17 ms** (**6.59 ms** `--sandbox`) | 6.76 ms | 8.65 ms | 37.79 ms | 15.97 ms |
| **4-Stage Compute Pipeline (Total)** | **28.85 ms** (`15.3 KB` `.exe`) | 23.20 ms (`177 KB`) | 44.40 ms (`2.51 MB`) | 189.00 ms | 2,219.00 ms |
| **↳ AVX2/FMA Matmul (`256×256×3`)** | **5.79 ms** *(fastest!)* | 7.93 ms *(1.37×)* | 25.89 ms *(4.47×)* | 56.69 ms | 1,844.00 ms |
| **50K Scoped `arena` Loop (Time / RSS)** | **16.75 ms** / **2,892 KB** *(lowest RSS!)* | 12.29 ms / 4,024 KB | 12.17 ms / 5,624 KB | 97.11 ms / 70,668 KB | 1,390.50 ms / 10,070 KB |
| **JSON Decode (`5,000` docs)** | **2.94 ms** (`145.6 MB/s`) | 2.25 ms (`190.5 MB/s`) | 8.03 ms (`53.3 MB/s`) | 4.91 ms (`87.2 MB/s`) | 15.00 ms (`28.5 MB/s`) |
| **HTTP/1.1 Loopback (`200` reqs)** | **31.25 ms** (`6,400 req/s`) | 28.39 ms (`7,045 req/s`) | 48.48 ms (`4,125 req/s`) | 110.28 ms (`1,814 req/s`) | 110.00 ms (`1,818 req/s`) |

See full per-stage Windows breakdowns (including Peak RSS and binary sizes per workload) in [`docs/platforms/GETTING_STARTED_WINDOWS.md`](platforms/GETTING_STARTED_WINDOWS.md).

### 8. Standard Library Performance Benchmarks (5 Languages, Linux ARM64)

Measured reproducibly via `make bench-stdlib` ([`benchmarks/run_stdlib_bench.py`](../benchmarks/run_stdlib_bench.py), **median of 5 runs** after 1 warmup, exact bit-for-bit output checksums verified across every language on **Linux ARM64** against `rustc 1.100.1 (-C opt-level=3)`, `go1.27.5 linux/arm64`, `gcc 13.3.0 (-O3)`, and `Python 3.12.3`):

| Workload | SparLang | SparLang (`--sandbox`) | Rust (`-O3`) | Go (`1.27.5`) | C (`gcc -O3`) | Python (`3.12`) | SparLang vs Python |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`csv`** (`std/csv`, 5K RFC 4180 rows) | **3.59 ms** | 4.20 ms | 2.77 ms *(no stdlib)* | 4.52 ms | — | 15.73 ms | **4.4× faster** |
| **`regex`** (`std/regex`, 2K log lines × 3 NFA) | **7.70 ms** | 15.84 ms | *(no stdlib)* | 7.76 ms | 4.20 ms | 29.24 ms | **3.8× faster** |
| **`stats`** (`std/stats`, 25K × 5 descriptive/OLS) | **13.17 ms** | 13.93 ms | 8.52 ms *(no stdlib)* | 13.52 ms *(no stdlib)* | — | 140.38 ms | **10.7× faster** |
| **`time`** (`std/time`, `0 allow`, 50K RFC 3339) | **15.91 ms** | 16.23 ms | 2.25 ms *(no stdlib)* | 5.79 ms | — | 106.22 ms | **6.7× faster** |
| **`router`** (`std/router`, 20K HTTP/1.1 + `:param`) | **18.54 ms** | 20.01 ms | 7.72 ms *(no stdlib)* | 43.61 ms | — | 104.67 ms | **5.6× faster** |
| **`math`** (`std/math`, `0 allow`, 200K × 7 ops) | **64.32 ms** | 65.61 ms | 6.75 ms (`libm`) | 6.69 ms | 14.40 ms (`libm`) | 62.80 ms (`libm`) | **1.0× (0 C / 0 `libm`)** |
| **`regex_redos`** (`(a+)+b` on `"a"*24+"c"`) | **0.45 ms** | 0.79 ms | *(no stdlib)* | 1.57 ms | 0.79 ms | 795.08 ms | **1,767× faster** |

#### Resource Footprint (Peak RSS, Binary Size & Cold Compile Time)

| Workload | SparLang Peak RSS | Go Peak RSS | Rust Peak RSS | Python Peak RSS | SparLang Binary | Go Binary | Rust Binary | SparLang Compile |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `math` (`0 allow`) | **192 KB** | 1,944 KB | 1,888 KB | 9,940 KB | **52.6 KB** | 2.25 MB | 4.37 MB | **3.84 ms** |
| `stats` (`alloc`) | **800 KB** | 4,540 KB | 2,500 KB | 15,696 KB | **109.1 KB** | 2.25 MB | 4.37 MB | **13.37 ms** |
| `time` (`0 allow`) | 8,640 KB | 4,400 KB | **1,672 KB** | 9,760 KB | **40.0 KB** | 2.35 MB | 4.37 MB | **3.37 ms** |
| `regex` (`alloc`) | **1,600 KB** | 3,280 KB | — | 10,388 KB | **56.1 KB** | 2.59 MB | — | **5.45 ms** |
| `csv` (`alloc`) | **3,040 KB** | 4,008 KB | 4,216 KB | 13,060 KB | **35.9 KB** | 2.26 MB | 4.44 MB | **3.24 ms** |
| `router` (`alloc`) | **192 KB** | 11,700 KB | 1,684 KB | 10,868 KB | **43.3 KB** | 5.35 MB | 4.37 MB | **3.16 ms** |

- **Zero-C & `--sandbox`:** Every SparLang stdlib binary compiles in **3.16–13.37 ms** (`17–85×` faster than Go/Rust), links **zero dynamic libraries**, and adds only **+280 B** with Landlock LSM + Seccomp-BPF `--sandbox` enabled.

### 9. AI & Machine Learning Benchmarks (6 Runtimes, Linux ARM64)

Measured reproducibly via `make bench-ai` ([`benchmarks/run_ai_ml_bench.py`](../benchmarks/run_ai_ml_bench.py), **median of 5 runs** after 1 warmup, exact bit-for-bit output checksums verified across **SparLang (`--sandbox` + default)**, **Rust `1.100.1 (-C opt-level=3)`**, **Go `1.27.5`**, **C `gcc 13.3.0 (-O3)`**, **Python `3.12.3` + NumPy `2.5.5`**, and **Pure Python `3.12.3`**):

| Workload | SparLang | SparLang (`--sandbox`) | Rust (`-O3`) | Go (`1.27.5`) | C (`gcc -O3`) | Python + NumPy (`2.5.5`) | Pure Python (`3.12`) | SparLang Peak RSS |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`ml_kmeans`** (`std/ml` NEON `f64_l2_sq`, 1.5K×16×8) | **1.83 ms** | 2.55 ms | 1.85 ms | 2.80 ms | — | 83.79 ms | 83.26 ms | **352 KB** |
| **`ml_logreg_adamw`** (`std/ml` NEON `f64_dot/axpy`, 1K×24×40) | **3.36 ms** | 4.33 ms | 0.99 ms | 4.54 ms | — | 40.23 ms | 70.63 ms | **352 KB** |
| **`tensor_matmul`** (`Tensor @` NEON/AVX2, `256×256×3`) | **5.10 ms** | 5.23 ms | 5.95 ms | 28.52 ms | 5.21 ms | 41.73 ms | 799.51 ms | **1,120 KB** |
| **`ml_mlp_lora_dpo`** (`std/ml` NEON `f64_gemm`, MLP+LoRA+DPO) | **22.40 ms** *(13.71 ms sb)* | **13.71 ms** | 2.11 ms | 9.95 ms | — | 45.48 ms | 306.53 ms | **3,232 KB** |
| **`ml_distributed_allreduce`** (`std/ml` NEON `f64_axpy`, 4W×16K×25) | **23.86 ms** | 37.93 ms | 2.56 ms | 8.45 ms | — | 88.73 ms | 201.23 ms | **4,192 KB** |
| **`vec_hnsw`** (`std/vec` NEON `tensor_dot_row`, 1K×32 + 200q) | **24.65 ms** | 25.55 ms | 14.78 ms | 14.25 ms | — | 152.28 ms | 242.24 ms | **7,680 KB** |

- **Highlights:** With zero-C tree-shaken NEON / AVX2+FMA `[float]` SIMD kernels (`f64_dot`, `f64_l2_sq`, `f64_axpy`, `f64_gemm`, `tensor_dot_row`, `tensor_l2_sq_row`), SparLang beats **Python + NumPy (C/OpenBLAS)** across **all 6/6 AI/ML workloads** (**2.0× to 45.8× faster**), beats **Rust `-O3`** on `ml_kmeans` (`1.83 ms` vs `1.85 ms`) and `tensor_matmul` (`5.10 ms` vs `5.95 ms`), beats **Go** on `ml_kmeans`, `ml_logreg_adamw`, and `tensor_matmul`, and compiles every workload into a **56–328 KB** zero-libc `--sandbox` binary in **6–41 ms**.

---

## Readability and Footgun Scorecard

Measured reproducibly via `make ergonomics` ([`benchmarks/ergonomics/score_readability.py`](../benchmarks/ergonomics/score_readability.py)) across all **5 identical real workloads** in `benchmarks/site_bench/` (`hello`, `arena`, `http`, `json`, `compute`) and **12 live footgun probes** compiled and executed on real host toolchains.

### 1. Empirical Readability & Cleanliness (5 Identical Real Workloads)

- **Zero ceremony sigils (`0.0` / 100 SLOC):** SparLang has zero `&`/`&mut`/`->`/`=>`/`::`/`;`/`'a` punctuation soup and the lowest total punctuation density of all 6 compared languages.
- **Wave 1 `json_decode<T>` impact:** Lowering `@schema`/`record` JSON parsing directly onto `std/json`'s pure single-pass scanner shrank the SparLang **`json`** benchmark from **172 SLOC -> 52 SLOC** (shorter than Go's `54 SLOC`, C's `157 SLOC`, and Rust's `232 SLOC`), bringing SparLang's 5-workload total down from `384` SLOC to **`~264` SLOC** (shorter than Go's `319` SLOC, C's `438` SLOC, and Rust's `472` SLOC) while retaining `0 allow`, range/`check` validation, and native single-pass speed.

| Language | Pre-Wave-1 Total SLOC | Post-Wave-1 `json` SLOC | Ceremony Sigils / 100 SLOC | All Punct / 100 SLOC | Max Nesting |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **SparLang** | 384 (**~264** w/ `json_decode<T>`) | **52** | **0.0** | **288.5** | 6 |
| **Python** | 182 | 35 | 3.8 | 376.4 | 4 |
| **Go** | 319 | 54 | 42.3 | 321.6 | 7 |
| **Node.js** | 234 | 27 | 81.2 | 449.6 | 5 |
| **Rust** | 472 | 232 | 80.1 | 395.8 | 8 |
| **C** | 438 | 157 | 90.4 | 492.5 | 5 |

### 2. Live 12-Case Footgun Prevention Totals

Each probe (signed `i64` overflow, runtime div-by-zero, out-of-bounds index, bitwise/comparison precedence, implicit `int`+`float` coercion, ignored error return, non-exhaustive enum match, undeclared file read, side effect inside `pure fn`, printing a `Secret`, semantic range violation, and parallel shared-var write race) is compiled and run live on each toolchain:

| Language / Toolchain | Compile-Time Caught | Safe Runtime Trap / Safe | Silent Bug / Leak | Prevented / Applicable |
| :--- | ---: | ---: | ---: | ---: |
| **SparLang (`bin/spar`)** | **8** | **4** | **0** | **12 / 12** |
| **Rust (`rustc -O3`)** | 3 | 3 | 6 | **6 / 12** |
| **Python** | 0 | 5 | 7 | **5 / 12** |
| **Go** | 1 | 3 | 8 | **4 / 12** |
| **Node.js** | 0 | 1 | 10 | **1 / 11** |
| **C (`gcc -O2`)** | 0 | 0 | 12 | **0 / 12** |

Reproduce both tables locally with:

```bash
make ergonomics
```

---

## Further Reading

- [Glossary](GLOSSARY.md) — Plain-English explanations of SparLang's systems, security, and cryptography terms
- [Design Principles (Constitution)](../PRINCIPLES.md) — The 6 non-negotiable engineering invariants and PR rubric
- [Language Specification](SPEC.md) — Syntax, logical types, contracts, traits, and generics
- [Compiler & Runtime Architecture](ARCHITECTURE.md) — 12-module `stage1/` DAG, 4-target backends, and memory layout
- [Security Policy](../SECURITY.md) & [Security Audit Report](AUDIT_REPORT.md) — 12-round Red-Team verification ledger
- [Platform Parity Matrix](PLATFORM_PARITY.md) — 5-platform native + WebAssembly verification breakdown
