# `stage2_proto/` — Flat-Arena Typed SSA Compiler, 9-Target Emitter & Universal 7/7 Post-Quantum PCEs

This standalone directory implements the experimental **Unified Typed SSA Compiler (`stage2`)** — **zero C, zero LLVM, zero Z3, zero coupling to `stage1/` (`0 B` bloat in `bin/spar`)**, written in **100% pure SparLang**.

## Architecture (All Core Modules `0 allow`, `0` Heap Allocation)

| Module | Authority | Role |
| :--- | :--- | :--- |
| [`ir.spar`](ir.spar) | **Pure (`0 allow`)** | Structured flat-arena Typed SSA IR (`SCIR-SSA`, doubly-linked per-block lists, `record SSA`) |
| [`frontend.spar`](frontend.spar) | **Pure (`0 allow`)** | Single-pass lexer, recursive-descent parser, tagged `choice` ADTs & exhaustive `match` (SROA-lowered, 0 traps), `given`/`ensure` contracts (`trap 106` + static elision), `const` evaluator, compile-time `allow` capability & inductive `pure fn` verifier, direct structured SSA builder |
| [`opt.spar`](opt.spar) | **Pure (`0 allow`)** | 7-pass SSA optimizer: Cost-Model Inlining, SROA, Folding/Strength-Reduction/`FMADD`/`MADD`, Dominators + BCE + LICM, GVN, Jump-Threading + Branchless If-Conversion (`CINC` + `OP_SELECT`), NEON `OP_COUNT_BITSET128` auto-vectorization, DCE |
| [`regalloc.spar`](regalloc.spar) | **Pure (`0 allow`)** | Unified linear-scan register allocator with Wimmer-Franz loop-backedge extension, folded-immediate zero-reg elimination, and last-use phi coalescing |
| [`emit_a64.spar`](emit_a64.spar) | **Pure (`0 allow`)** | Target #1: Linux AArch64 ELF64 backend (`166 B` minimal hello, strict `W^X`, NEON `TBL`) + shared ARM64 core for macOS & Windows ARM64 |
| [`emit_x64.spar`](emit_x64.spar) | **Pure (`0 allow`)** | Target #2: Linux `x86_64` ELF64 backend (`167 B` minimal hello, strict `W^X`) + shared x64 core for Windows `x86_64` |
| [`emit_wasm32.spar`](emit_wasm32.spar) | **Pure (`0 allow`)** | Target #3: WebAssembly 1.0 MVP + WASI Preview 1 emitter (`0`-import pure compute modules) |
| [`emit_spirv.spar`](emit_spirv.spar) | **Pure (`0 allow`)** | Target #4: Direct Zero-C SPIR-V 1.3 Vulkan GPU compute shader emitter + structural validator |
| [`emit_riscv64.spar`](emit_riscv64.spar) | **Pure (`0 allow`)** | Target #5: Linux RISC-V 64 (`RV64IMAFD`, `EM_RISCV = 243`) static `W^X` ELF64 backend |
| [`emit_wgsl.spar`](emit_wgsl.spar) | **Pure (`0 allow`)** | Target #6: Direct Zero-C WebGPU WGSL 1.0 compute shader emitter (`arrayLength()` bounds-guarded) |
| [`emit_macho.spar`](emit_macho.spar) | **Pure (`0 allow`)** | Target #7: Apple Silicon macOS Mach-O 64 (`16 KB W^X`, `libSystem.B.dylib`-only, pure-Spar SHA-256 `LC_CODE_SIGNATURE`) |
| [`emit_pe64.spar`](emit_pe64.spar) | **Pure (`0 allow`)** | Target #8: Windows `x86_64` PE32+ (`1,536 B` hello.exe, `0x8160` ASLR/DEP, `W^X`, `kernel32.dll`-only, `0` CRT) |
| [`emit_pe64_a64.spar`](emit_pe64_a64.spar) | **Pure (`0 allow`)** | Target #9: Windows ARM64 PE32+ (`0xAA64`, `1,536 B` hello.exe, `0` raw `svc`, `x18` untouched, guard-page stack probing) |
| [`pce.spar`](pce.spar) | **Pure (`0 allow`)** | Universal 7/7 Proof-Carrying Executable (PCE) + Post-Quantum FIPS 204 ML-DSA-65 embedders/parsers (ELF64, Wasm32 `"spar.proof"`/`"spar.sig"`, PE32+ `.sproof`/`.ssig`, Mach-O 64 `LC_NOTE` + 4 KB `LC_CODE_SIGNATURE`), SHA-256-pinned zero-axiom CIC prelude verifier |
| [`cic_emit.spar`](cic_emit.spar) | **Pure (`0 allow`)** | Auto-discharging zero-axiom Lean 4 CIC theorem emitter (acyclic + counted-loop `Nat.rec` / `PairNat`, capability-manifest soundness, SHA-256 image binding) |
| [`loader.spar`](loader.spar) | `fs.read, env, alloc` | Wave 26D multi-module `use` DAG loader, per-module capability attenuation (`use ... allow(...)`), cycle/symlink/traversal guards |
| [`spar2.spar`](spar2.spar) | `stdout, fs.read, fs.write, env, alloc` | Native 9-target CLI driver (`spar2 build [--target=...|android-arm64] [--emit-proof=...] [--embed-proof]`) |
| [`spar2_wasm.spar`](spar2_wasm.spar) | `alloc` | Self-hosted `0`-import browser/Node WebAssembly compiler (`playground/dist/spar2_web.wasm`, `< 720 KiB`, bit-exact SHA-256 parity across all 9 targets & all 7/7 PCE formats, incl. Wave 26C `T ! E` / `T?`) |

## Measured Falsification Gate Results (Linux AArch64, `gcc 13.3 -O3 -march=native`)

| Gate / Benchmark | `gcc -O3 -march=native` | `stage1` (`bin/spar`) | **`stage2_proto`** | `stage2` vs `gcc -O3` | `stage2` vs `stage1` | `stage2` Size | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Gate 1: Minimal Hello** | ~65 KB (glibc) | `680 B` | **`166 B`** | ~390× smaller | **`4.1×` smaller** | `166 B` (strict `W^X`) | **PASS** (`<= 680 B`) |
| **Gate 2: Cold Compile** | ~45 ms | `0.51 ms` | **`0.361 ms`** | ~125× faster | **`1.41×` faster** | — | **PASS** (`< 2.0 ms`) |
| **1. Sieve (`N=10M` bytes)** | `17.18 ms` | `20.79 ms` | **`13.92 ms`** | **`1.23×` faster** | **`1.49×` faster** | `724 B` | **PASS** (`EXACT`) |
| **2. 50M xorshift64\* PRNG** | `39.88 ms` | `101.66 ms` | **`40.10 ms`** | **`0.99×` tie** | **`2.54×` faster** | `348 B` | **PASS** (`EXACT`) |
| **3. Record `Vec3` Sim (20M)** | `10.86 ms` | `792.15 ms` | **`10.78 ms`** | **`1.01×` faster** | **`73.49×` faster** | `540 B` | **PASS** (`EXACT`) |
| **4. 16 MB JSON Byte Scan** | `49.81 ms` | `102.32 ms` | **`25.88 ms`** | **`1.92×` faster** | **`3.95×` faster** | `828 B` | **PASS** (`EXACT`) |
| **5. 5-Limb GF(2^255-19) Mul** | `12.23 ms` | `82.45 ms` | **`10.70 ms`** | **`1.14×` faster** | **`7.70×` faster** | `564 B` | **PASS** (`EXACT`) |

## Running Tests, Verification & Benchmarks

```bash
python3 stage2_proto/test_stage2_proto.py
python3 stage2_proto/bench_gate3.py
make playground-compiler
```
