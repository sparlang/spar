# SparLang Compiler & Runtime Architecture

This document describes the **14-module (+ driver, 15-file) self-hosted compiler architecture**, **5 direct native target backends + WebAssembly** (Linux AArch64, Linux `x86_64`, Apple Silicon macOS Mach-O 64, Windows `x86_64` & ARM64 PE32+, and `wasm32`), compile-time `json_decode<T>` lowering, memory model, kernel sandboxing, and repository layout of **SparLang** (`spar` CLI, `.spar` files).

---

## 1. 100% Self-Hosted Zero-C Toolchain & 4-Platform 3-Stage Fixed Points

SparLang owns its entire compilation, optimization, assembling, and linking stack—**zero C compiler, zero `libc`, zero `as`/`ld`, zero Xcode, zero MSVC/MinGW, and zero LLVM** are required to compile `.spar` programs or rebuild the `spar` compiler itself.

- **Compiler Source:** **14 acyclic extracted modules** under [`stage1/`](../stage1/) + thin CLI driver [`stage1/spar1.spar`](../stage1/spar1.spar) (**15 files total** of 100% pure SparLang)
- **Tracked Primary Binary:** [`bin/spar`](../bin/spar) (static `W^X` zero-`libc` AArch64 ELF64; `ldd bin/spar` -> `not a dynamic executable`)
- **Verified 3-Stage Bit-for-Bit Fixed Points across ALL 4 Live Platforms in CI:**

```text
bin/spar (Stage 1)  ── compiles stage1/spar1.spar (+ 14 modules) ──►  spar_s2 (Stage 2)
spar_s2  (Stage 2)  ── compiles stage1/spar1.spar (+ 14 modules) ──►  spar_s3 (Stage 3)

assert sha256(Stage 1) == sha256(Stage 2) == sha256(Stage 3)
  • Linux AArch64   (ubuntu-24.04-arm)   — native 3-stage fixed point
  • Linux x86_64    (ubuntu-latest)      — native 3-stage fixed point
  • Apple Silicon   (macos-15)           — native 3-stage fixed point
  • Windows x86_64  (windows-latest)     — native spar.exe 3-stage fixed point
```

```bash
make bootstrap   # Builds Stage 2 & Stage 3, verifies identical SHA-256, installs atomically
```

> **Bootstrap History Note:** [`stage0/`](../stage0/README.md) is retained strictly as a retired historical C11 bootstrap archive and is never invoked in day-to-day builds, testing, or cross-platform bring-up. Cross-platform seeds (`bin/spar-x86_64`, `bin/spar-macos-arm64`, `bin/spar-windows-x86_64.exe`) are emitted directly by `bin/spar`.

---

## 2. 14-Module (+ Driver) Acyclic `stage1/` Compiler Architecture

The self-hosted compiler is modularized into **14 acyclic extracted `use` modules** plus the [`stage1/spar1.spar`](../stage1/spar1.spar) entry driver (**15 files total** — the original 12 extracted modules plus [`stage1/pe64_a64.spar`](../stage1/pe64_a64.spar) and [`stage1/wasm32.spar`](../stage1/wasm32.spar)) with **0 B binary bloat** and strict least-privilege capability delegation (`use ... allow ...`). Four foundational modules (`common`, `enc_a64`, `enc_x64`, `rt_a64`) are **100% pure (`0 allow`)**.

### Module Dependency DAG

```mermaid
flowchart TD
    common["common.spar (0 allow - pure)"]
    enc_a64["enc_a64.spar (0 allow - pure)"]
    enc_x64["enc_x64.spar (0 allow - pure)"]
    rt_a64["rt_a64.spar (0 allow - pure)"]
    rt_x64["rt_x64.spar (alloc)"]
    macho["macho.spar (alloc)"]
    pe64["pe64.spar (alloc)"]
    lower["lower.spar (fs.read, alloc)"]
    prover["prover.spar (stdout, fs, alloc)"]
    codegen_a64["codegen_a64.spar (alloc)"]
    codegen_x64["codegen_x64.spar (alloc)"]
    cli["cli.spar (cli caps)"]
    spar1["spar1.spar (entry driver)"]

    common --> enc_a64
    common --> enc_x64
    common --> lower
    common --> prover
    enc_a64 --> rt_a64
    enc_a64 --> macho
    enc_a64 --> prover
    enc_x64 --> rt_x64
    enc_x64 --> pe64
    enc_x64 --> prover

    rt_a64 --> codegen_a64
    macho --> codegen_a64
    prover --> codegen_a64

    rt_x64 --> codegen_x64
    pe64 --> codegen_x64
    prover --> codegen_x64

    lower --> cli
    prover --> cli
    macho --> cli
    pe64 --> cli
    codegen_a64 --> cli
    codegen_x64 --> cli

    lower --> spar1
    prover --> spar1
    macho --> spar1
    pe64 --> spar1
    codegen_a64 --> spar1
    codegen_x64 --> spar1
    cli --> spar1
```

### Module Ownership & Capability Table

| Module | LOC | Declared `allow` | Responsibility |
| :--- | ---: | :--- | :--- |
| [`stage1/common.spar`](../stage1/common.spar) | 2,863 | **None (`0 allow` — pure)** | Byte/string helpers, flat lexer, table helpers, shared diagnostic utilities |
| [`stage1/enc_a64.spar`](../stage1/enc_a64.spar) | 642 | **None (`0 allow` — pure)** | AArch64 instruction encoders & prologue/epilogue generators |
| [`stage1/enc_x64.spar`](../stage1/enc_x64.spar) | 987 | **None (`0 allow` — pure)** | `x86_64` scalar, SSE2, and 256-bit AVX2/FMA VEX instruction encoders |
| [`stage1/rt_a64.spar`](../stage1/rt_a64.spar) | 8,464 | **None (`0 allow` — pure)** | AArch64 Linux & Darwin runtime emitters (syscalls, NEON, arenas, Landlock/Seccomp) |
| [`stage1/rt_x64.spar`](../stage1/rt_x64.spar) | 6,596 | `alloc` | `x86_64` Linux runtime emitters (CPUID-guarded AVX2/FMA, Landlock/Seccomp, arenas, `epoll`) |
| [`stage1/macho.spar`](../stage1/macho.spar) | 1,222 | `alloc` | Apple Silicon Mach-O 64 container, `LC_DYLD_CHAINED_FIXUPS`, SHA-256 `LC_CODE_SIGNATURE` & Darwin Seatbelt SBPL `--sandbox` |
| [`stage1/pe64.spar`](../stage1/pe64.spar) | — | `alloc` | Native Windows `x86_64` PE32+ emitter, `*W` wide-path Win64 ABI runtime & AppContainer `--sandbox` |
| [`stage1/pe64_a64.spar`](../stage1/pe64_a64.spar) | — | `alloc` | Native Windows ARM64 PE32+ (`0xAA64`) emitter, ARM64 Win64 ABI runtime & 3-layer `--sandbox` |
| [`stage1/lower.spar`](../stage1/lower.spar) | 2,311 | `fs.read`, `alloc` | `use ... allow ...` module loader, `<T>`/`trait` monomorphizer, and compile-time `json_decode<T>` lowering |
| [`stage1/prover.spar`](../stage1/prover.spar) | 7,421 | `stdout`, `fs.read`, `fs.write`, `alloc` | Prescan, diagnostics (`E0201..E0803`), static interval prover, `inspect`/`ir`/`cbom`/`doc`/`fmt`/`@schema` |
| [`stage1/codegen_a64.spar`](../stage1/codegen_a64.spar) | 8,632 | `alloc` | AArch64 9-reg scalar optimizer, expression/statement/FFI/prove codegen & Linux ELF64 builder |
| [`stage1/codegen_x64.spar`](../stage1/codegen_x64.spar) | 6,783 | `alloc` | `x86_64` Track 3 scalar optimizer (callee-saved regs, Granlund-Montgomery div/mod, leaf frames) & ELF64/PE32+ dispatch |
| [`stage1/cli.spar`](../stage1/cli.spar) | 1,427 | `stdout`, `stdin`, `fs.read`, `fs.write`, `alloc`, `env`, `proc` | Interactive `spar repl`, `spar view` renderer, bounded `--prove` runners & `spar guide` CLI |
| [`stage1/spar1.spar`](../stage1/spar1.spar) | 750 | `stdout`, `stdin`, `fs.read`, `fs.write`, `alloc`, `env`, `proc` | Thin CLI entrypoint & 4-target compilation/check/simulation driver |

---

## 3. Single-Pass Direct Native Pipeline & Compile-Time `json_decode<T>`

The compiler builds standalone native executables in **~1–3 ms single-file compiles (`1.44 ms` cold median on Linux ARM64)** using pre-allocated flat contiguous arrays—avoiding per-AST-node heap allocations and pointer chasing:

```text
Source (.spar) + `use ... allow ...` Modules
   │
   ▼  [1. Loader & Lowering] ──────► Flat module merge + capability-checked graph (`stage1/lower.spar`)
   │                                 Generics `<T>`, `trait`/`impl` monomorphization
   │                                 Compile-time `json_decode<T>(doc)` single-pass scanner generation
   │
   ▼  [2. Lexer & Prescan] ────────► Flat token stream `toks[2M]` + auto-packed `record`/`choice`/`@schema`
   │
   ▼  [3. Static Analysis] ────────► Type & arity checks (`E0301`, `E0311`)
   │                                 Call-graph effect & `allow`/`pure`/`--max-allow` checks (`E0401..E0410`)
   │                                 `Secret` anti-leak (`E0407`) & `--strict-pqc` (`E0408`)
   │                                 Static `[min, max]` interval & linear-inequality prover (`--prove`)
   │                                 Lints & perf diagnostics (`W1xxx`, `P2xxx`, `@suppress`)
   │
   ▼  [4. Optimization & DCE] ─────► `--strip-view` DCE, 9-reg AArch64 & Track-3 x86_64 scalar regalloc,
   │                                 constant folding, Granlund-Montgomery div/mod, fused cmp+branch
   │
   ▼  [5. Direct Native Emitter] ──► AArch64 ELF64 | x86_64 ELF64 | macos-arm64 Mach-O 64 | windows-x86_64 PE32+ | `.scir` IR
```

### Compile-Time `json_decode<T>(doc)` Lowering (`stage1/lower.spar`)
- Lowers `json_decode<MyRecord>(raw)` directly at compile time into a pure (`0 allow`) specialized single-pass decoder `_spar_json_decode_<T>` built on `std/json`'s zero-allocation streaming scanner (`json_obj_begin`/`json_next_key`/`json_key_is`/`json_read_*`).
- Enforces **duplicate-key rejection**, **required-field checking**, **semantic range (`lo..hi`) bounds**, **inline `check` record invariants**, and **strict RFC 8259 + RFC 3629 UTF-8** validation in one pass—shrinking the JSON benchmark from 172 SLOC to **52 SLOC** (shorter than Go's `54 SLOC`) with zero reflection and zero ambient authority.

### Scalar Optimizers, NEON & CPUID-Guarded 256-bit AVX2/FMA
- **AArch64 (`stage1/codegen_a64.spar`, `stage1/rt_a64.spar`):** 9 callee-saved registers (`x19..x27`), frameless leaf detection (`analyze_fn_frame`), Granlund-Montgomery signed division/modulo, zero-stack-push binary ops & sequence indexing, fused compare-and-branch, 64 B unrolled arena zero-fill, hardware **NEON `f64x2`** fused `Tensor` kernels, and a **32-core worker pool** with automatic single-thread fallback on OOM/thread failure.
- **`x86_64` (`stage1/codegen_x64.spar`, `stage1/rt_x64.spar`):** Track 3 scalar optimizer (callee-saved register promotion into `rbx`/`r12..r15`, Granlund-Montgomery constant div/mod, leaf frames, fused compare-and-branch) + runtime **CPUID-guarded 256-bit AVX2/FMA** (`vfmadd231pd`/`vaddpd`/`vmulpd`) `Tensor` kernels cached in `.bss 0x800958..0x80095F` with automatic 128-bit SSE2 fallback on pre-AVX2 CPUs.

---

## 4. Four Native Target Backends (All Live-Verified in CI)

| Target Flag | Binary Format | Minimal Hello Floor | Runtime Dependencies | Kernel `--sandbox` Enforcement |
| :--- | :--- | :--- | :--- | :--- |
| **`--target=aarch64`** *(primary host)* | Static `W^X` ELF64 (`EM_AARCH64`) | **680 B** (`0.19 ms` cold; **928 B** w/ `--sandbox`) | **Zero** (`svc #0` direct syscalls, zero `libc`) | Linux Landlock LSM + Seccomp-BPF (`Seccomp: 2`) |
| **`--target=x86_64`** | Static `W^X` ELF64 (`EM_X86_64`) | **568 B** | **Zero** (`syscall` direct syscalls, zero `libc`) | Linux Landlock LSM (`444/445/446`) + `AUDIT_ARCH_X86_64` Seccomp-BPF |
| **`--target=macos-arm64`** | `MH_PIE` Mach-O 64 (`CPU_TYPE_ARM64`) | **33.3 KB** (**33,332 B** w/ `--sandbox`) | **ONLY `/usr/lib/libSystem.B.dylib`** (`0` raw `svc #0`) | **Native Darwin Seatbelt SBPL** (deny-default + Landlock-parity path confinement, `E0410`) |
| **`--target=windows-x86_64`** | PE32+ (`IMAGE_FILE_MACHINE_AMD64`, `0x8160` ASLR/DEP) | **2,048 B** (`<= 4,096 B`) | **ONLY OS-mandatory Win32 DLLs** (`kernel32.dll`, tree-shaken `bcrypt.dll`/`ws2_32.dll`/`advapi32.dll`/`crypt32.dll`/`iphlpapi.dll`; zero MSVC/MinGW/CRT) | **Native 3-Layer Windows `--sandbox`** (Job Objects + Process Mitigation Policies + Irrevocable Privilege Removal & Low IL + `E0410` anti-junction confinement) |

- **Linux ELF64 (`aarch64` & `x86_64`):** Strictly two page-aligned `W^X` `PT_LOAD` segments (`PF_R|PF_X` text/rodata + `PF_R|PF_W` zero-on-disk `.bss`), zero `RWE`, zero `PT_INTERP`, zero `PT_DYNAMIC` for pure binaries. Opt-in `allow ffi("...")` emits direct ELF64 relocations without `gcc`/`ld`.
- **Apple Silicon Mach-O 64 (`stage1/macho.spar`):** Strict 16 KB `W^X` segments (`__PAGEZERO`, `__TEXT` `R|X`, `__DATA_CONST` `SG_READ_ONLY`, `__DATA` `R|W`, `__LINKEDIT` `R`), tree-shaken `LC_DYLD_CHAINED_FIXUPS` exclusively against `/usr/lib/libSystem.B.dylib`, pure-Spar SHA-256 ad-hoc `LC_CODE_SIGNATURE` across every 4,096 B page, and **native Seatbelt SBPL `--sandbox`** enforcing canonical scoped paths (`E0410`), network/proc controls, and `sandbox_init` before `main`.
- **Native Windows PE32+ (`stage1/pe64.spar`):** Direct 64-byte DOS header + PE32+ optional header (`DllCharacteristics = 0x8160`: `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE`), strict `W^X` sections (`.text` `R-X`, `.rdata` `R--` with 128-symbol / 6-DLL tree-shaken Import Directory + IAT, `.data`/`.bss` `RW-` addressed exclusively via **RIP-relative `[rip + disp32]`** instructions for full ASLR), strict **Win64 ABI** (`rcx/rdx/r8/r9`, mandatory 32-byte shadow space, 16-byte stack alignment, `rbx/rbp/rdi/rsi/r12..r15/xmm6..15` callee-saved in `CreateThread` workers, guard-page stack probing), native 3-layer Windows `--sandbox`, multi-core `CreateThread` `parallel`/`par_map`, `kernel32.dll`-only `std/async` reactor (atomic 256-slot FD table at `.bss+0x970`), native `proc_exec` & `spar sim`, `crypt32.dll` Root CA store (`std/https`), `iphlpapi.dll` DNS (`std/dns`), `BCryptGenRandom`, `QueryPerformanceCounter`, `ws2_32.dll` TCP/UDP, and native `spar.exe` 3-stage SHA-256 self-hosting.

---

## 5. Compiler Tables & Runtime `.bss` Memory Maps

### Internal Compiler Buffer Boundaries

| Buffer | Capacity | Used Range | Free / Target-Disjoint Range | Notes |
| :--- | ---: | :--- | :--- | :--- |
| `st` (`ints_new`) | `1,024` | `st[0..490]`, `st[496..837]` | **Partitioned (`192` free)** | `st[450]` `_rt_arena_alloc_raw`; `st[451]` Seatbelt/Win `fs_scoped`; `st[452]` `x64` CPUID/AVX2; `st[453..484]` Windows `x86_64`/ARM64 PE32+, `*W` wide paths & AppContainer SIDs; `st[485..495]` macOS/iOS (`490` `_rt_darwin_openat_nosym`; `491..495` free); `st[496..511]` shared (`511` free); `st[512..1023]` expanded v0.6+ shared headroom (`512..837` used, `838..1023` free — see `AGENTS.md` for full slot map) |
| `tbl` (`ints_new`) | `1,671,168` | `tbl[0..1658879]` | Target-disjoint & tail headroom (`12,288` free) | `tbl[0..739999]` symbols/records/prover/DCE/inliner/contracts; `tbl[740000..839967]` `FnSig`, `const`, `spar.lock`, hot-local & LICM tables; `tbl[840000..969151]` Mach-O relocs; `tbl[969216..1048575]` Windows PE32+ IAT & `.bss` RIP-rel patches; `tbl[1048576..1572863]` 131,072 call-patch slots; `tbl[1572864..1658879]` 4,096-entry record fields & 16,384 `.rodata` layout tags; `tbl[1658880..1671167]` free |
| `toks` (`ints_new`) | `8,388,608` | dynamic | — | Up to 2,097,152 flat tokens (`4` ints/token) |
| `strb` (`bytes_new`) | `524,288` | dynamic | — | Interned string table |
| `code` / `elf` (`bytes_new`) | `16,777,216` | dynamic | — | Machine code + ELF64 / Mach-O 64 / PE32+ output buffer |

### Runtime Static `.bss` Map (`0x800000` Linux base; RIP-relative `.data`/`.bss` on macOS & Windows)

| Offset Range | Subsystem | Purpose |
| :--- | :--- | :--- |
| `0x800000..0x8000FF` | Worker Pool | 32-core `par_map` / `parallel` / `Tensor` `@` control block |
| `0x800100..0x8007FF` | Opt-in FFI | Dynamic `.dynamic` / `.got` tables (emitted only with `allow ffi`) |
| `0x800800..0x80080F` | Slab Allocator | General bump-slab allocator header |
| `0x800820..0x80085F` | `arena` Cache | Deterministic `arena <budget>` descriptor & reusable slab cache (**192 KB** flat Peak RSS @ 50K loop; `trap 104` on budget overflow; bit-63 tag + escape promotion) |
| `0x800900..0x800957` | Sim / Async / Scope | `spar sim` deterministic clock/PRNG/fault state, `scope` timer, `x86_64` async/env state |
| `0x800958..0x80095F` | `x86_64` SIMD Cache | `x64_cpu_avx2_state` runtime CPUID AVX2/FMA detection cache |
| `0x800960..0x8009BF` | Windows Runtime | Windows `WSAStartup` / QPF cache (`0x800960`), atomic 256-slot `std/async` FD table (`0x800970`), & AppContainer `SECURITY_CAPABILITIES` + `SID_AND_ATTRIBUTES[3]` (`0x800978..0x8009BF`) |
| `0x800A38..0x800A7F` | Windows System32 Cache | Cached `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` + `GetProcAddress` pointers for non-KnownDLLs (`bcrypt.dll`, `crypt32.dll`, `iphlpapi.dll`, `userenv.dll`) |
| `0x804000..0x824FFF` | `B10` Return Ring | 128 KB atomic return ring + 4 KB headroom (`trap 103` on returns `> 4,096 B`) |

- **Zero-GC `Secret` Buffers:** `Secret` values live in pinned pages (`SYS_mlock` / `_mlock` / `VirtualLock`), scrub via volatile memory-barrier zeroization (`secret_zero`) on cleanup, and are blocked from printing/logging/interpolation at compile time (`E0407`).

---

## 6. Security & Kernel Sandboxing Model

- **Zero Ambient Authority (`E0401..E0410`):** Files without `allow` are pure. Transitive call-graph effect inference enforces file boundaries (`E0401`), `pure fn` (`E0402`), `arena` caps (`E0404`), `par_map` purity (`E0405`), zero-authority module delegation (`use ... allow ...`, `E0406`), `Secret` anti-leak (`E0407`), `--strict-pqc` (`E0408`), `--max-allow=<csv>` (`E0409`), and canonical scoped path policies (`E0410`).
- **Linux (`aarch64` & `x86_64`) `--sandbox`:** Lowers `allow` bitmasks and scoped paths directly into `_start` Landlock LSM + Seccomp-BPF (`Seccomp: 2`) instructions before `main`.
- **Apple Silicon (`macos-arm64`) `--sandbox`:** Emits a deny-default Darwin **Seatbelt SBPL** policy (`(version 1)(deny default) ...`) directly from `allow` capabilities and invokes `sandbox_init` before `main`, with Landlock-parity scoped filesystem rules, network gating, and `allow proc("/exact/path")` confinement (8/8 live tests on `macos-15`).
- **Windows (`windows-x86_64`) `--sandbox`:** Enforces 3-layer native kernel confinement (**Job Objects** + **Process Mitigation Policies** + **Irrevocable Token Privilege Removal & Low Integrity `S-1-16-4096`**) plus `E0410` canonical scoped path validation and anti-junction `GetFinalPathNameByHandleA` checks before `main`, failing closed with exit `126` on any setup failure (live-verified on `windows-latest`).
- **Cryptographic Governance:** Compile-time **CycloneDX 1.6 CBOM** (`spar inspect --cbom` / `spar build --cbom=<file>`), `--strict-pqc` (`E0408`), and standalone FIPS 204 **`ML-DSA-65`** release provenance manifests (`.sparprov.json`).

---

## 7. SparIR (`.scir`), 15-Mode Unified CLI & Repository Layout

All **15 CLI subcommands** (`build`, `run`, `test`, `check`, `inspect`, `ir`, `doc`, `fmt`, `query`, `agent-check`, `repl`, `sim`, `view`, `explain`, `guide`, plus `--version`) ship inside the single `bin/spar` binary, while optional tools (`tools/spar_mcp.spar` and standalone release provenance tooling) stay outside `bin/spar` with **0 B** compiler bloat.

```text
spar/
├── bin/
│   └── spar                        # Tracked zero-C self-hosted AArch64 compiler (static W^X ELF64)
├── stage1/                         # 14 acyclic extracted modules + thin driver (15 files pure SparLang)
│   ├── spar1.spar                  # Entry driver & multi-target CLI orchestration
│   ├── common.spar                 # Pure (0 allow): bytes, strings, lexer, tables, diagnostics
│   ├── enc_a64.spar                # Pure (0 allow): AArch64 instruction encoders
│   ├── enc_x64.spar                # Pure (0 allow): x86_64 scalar, SSE2 & AVX2/FMA encoders
│   ├── rt_a64.spar                 # Pure (0 allow): AArch64 Linux & Darwin runtime emitters
│   ├── rt_x64.spar                 # x86_64 runtime emitters (CPUID AVX2/FMA, Landlock/Seccomp)
│   ├── macho.spar                  # Apple Silicon Mach-O 64, SHA-256 signing & Seatbelt SBPL
│   ├── pe64.spar                   # Native Windows x86_64 PE32+ emitter & Win64 ABI runtime
│   ├── pe64_a64.spar               # Native Windows ARM64 PE32+ (0xAA64) emitter & runtime
│   ├── wasm32.spar                 # Zero-C WebAssembly 1.0 MVP + WASI Preview 1 emitter
│   ├── lower.spar                  # Module loader, generics/traits & json_decode<T> lowering
│   ├── prover.spar                 # Prescan, diagnostics, interval prover, CBOM, doc/fmt/@schema
│   ├── codegen_a64.spar            # AArch64 9-reg scalar optimizer & ELF64 builder
│   ├── codegen_x64.spar            # x86_64 Track 3 scalar optimizer & ELF64/PE32+ dispatch
│   └── cli.spar                    # REPL, .spartrace viewer, bounded --prove & spar guide
├── std/                            # 43 zero-C standard library modules (11 pure 0-allow core modules)
├── examples/                       # Progressive learn/ & ai_data/ tracks + end-to-end programs
├── guide/                          # 10 runnable `spar guide` recipes (01..10)
├── tools/                          # Standalone tools (0 B bloat in bin/spar): spar_mcp.spar, spar_lsp.spar, provenance CLI
├── scripts/                        # check_principles.sh, bootstrap_x86_64.sh, bootstrap_macos_arm64.sh, build_windows_ci_artifacts.sh
├── tests/                          # 105 comprehensive test suites (`run_all_comprehensive.py`, 0 FAIL)
├── benchmarks/                     # Reproducible 7-language benchmark suite & ergonomics scorecard
├── docs/                           # SPEC, ARCHITECTURE, TECHNICAL_DEEP_DIVE, PLATFORM_BRINGUP, diagnostics/, platforms/
└── stage0/                         # Retired historical C11 bootstrap archive (read-only, unused)
```
