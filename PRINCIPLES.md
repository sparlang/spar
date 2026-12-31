# SparLang Design Principles (Constitution)

**SparLang** (`spar` CLI, `.spar` files) is a compiled, memory-safe, capability-sandboxed systems and AI language engineered for how **humans and AI collaborate**—uniting Python readability, Go simplicity, bare-metal zero-C native performance, and kernel-enforced security in one self-hosted toolchain.

Every RFC, language change, standard library addition, platform port, and compiler optimization is evaluated against the six non-negotiable principles below.

> *New to systems/compiler terms like `W^X`, `zero-libc`, `PE32+`, or `3-stage fixed point`? See the plain-English [Glossary](docs/GLOSSARY.md) or the [Technical Deep Dive](docs/TECHNICAL_DEEP_DIVE.md).*

---

## The 6 Non-Negotiable Principles

### 1. Own the Whole Toolchain (Zero-C, Zero-`libc`, Zero-LLVM, Zero-Xcode, Zero-MSVC)
- `./bin/spar` compiles itself from the modular **15-file acyclic `stage1/` compiler** (**14 extracted modules** plus [`stage1/spar1.spar`](stage1/spar1.spar)) with an exact **3-stage bit-for-bit fixed point** verified by `make bootstrap` across all **5 native targets** (Linux AArch64, Linux `x86_64`, Apple Silicon macOS, Windows `x86_64`, and Windows ARM64) plus zero-C WebAssembly (`--target=wasm32`).
- **Linux (`--target=aarch64`, `--target=x86_64`):** Pure executables link **0 dynamic libraries** (`not a dynamic executable`) and invoke the kernel directly without `libc`, `gcc`, `as`, `ld`, or LLVM.
- **Apple Silicon macOS (`--target=macos-arm64`):** Emits Mach-O 64 + pure-Spar SHA-256 ad-hoc `LC_CODE_SIGNATURE` directly with **zero Xcode** and links **ONLY** OS-mandatory `/usr/lib/libSystem.B.dylib` (`0` raw `svc #0`).
- **Windows (`--target=windows-x86_64`, `--target=windows-arm64`):** Emits PE32+ executables directly with **zero MSVC, zero MinGW, and zero CRT DLLs** (`msvcrt.dll`/`ucrtbase.dll`), linking **ONLY** OS-mandatory Win32 DLLs (`kernel32.dll`, plus tree-shaken `bcrypt.dll` / `ws2_32.dll` / `advapi32.dll` / `crypt32.dll` / `iphlpapi.dll` / `userenv.dll` only when used; `0` raw `svc #0` and `x18` untouched on ARM64).
- **WebAssembly (`--target=wasm32`):** Emits valid WebAssembly 1.0 MVP + WASI Preview 1 binaries directly with **0 imports** for pure compute (`37 B`–`43 B`) and fail-closed capability gating.
- Opt-in `allow ffi("...")` remains strictly explicit and must never pollute pure SparLang binaries with dynamic loader dependencies.

### 2. Zero Ambient Authority & Fail-Closed Security
- **Pure by default (`0 allow`):** A `.spar` file without `allow` manifests cannot touch files, sockets, processes, environment variables, or the clock.
- **Static & transitive enforcement:** Call-graph effect checking enforces file boundaries (`E0401`), `pure fn` locks (`E0402`), zero-authority module boundaries (`use ... allow ...`, `E0406`), `Secret` anti-leak (`E0407`), post-quantum-only key exchange (`--strict-pqc`, `E0408`), CLI capability ceilings (`--max-allow=<csv>`, `E0409`), and canonical scoped path policy validation (`E0410`).
- **Kernel-enforced sandboxing:**
  - **Linux (`aarch64` & `x86_64`):** `--sandbox` lowers static capability manifests directly into Linux Landlock LSM + Seccomp-BPF (`Seccomp: 2`) instructions before `main` runs.
  - **Apple Silicon macOS (`macos-arm64`):** `--sandbox` compiles static capability manifests into deny-default native Darwin **Seatbelt SBPL** policies with Landlock-parity filesystem and subprocess confinement (shipped & live-verified on `macos-15`).
  - **Windows `x86_64` (`windows-x86_64`):** `--sandbox` enforces 3-layer native Windows kernel confinement (**Job Objects** + **Process Mitigation Policies** + **Irrevocable Token Privilege Removal & Low Integrity `S-1-16-4096`**) plus canonical `E0410` scoped path validation and anti-junction `GetFinalPathNameByHandleA` checks before `main` runs (shipped & live-verified on `windows-latest`).
- **Fail closed everywhere:** Any unimplemented sandbox target, sandbox setup error (exit `126`), invalid capability, non-canonical scoped path (`E0410`), or malformed cryptographic input must fail closed—never silently downgrade or proceed unsandboxed.

### 3. Zero-Bloat Binary Floors & No Benchmark Hacks
- **Hard 5-platform native + WebAssembly binary floors** (enforced by `make check-principles`):

| Platform & Target | Minimal Hello Floor | Sandboxed Floor (`--sandbox`) | Memory & Loader Invariant |
| :--- | :--- | :--- | :--- |
| **Linux AArch64** (`--target=aarch64`) | **680 B** (exact) | **928 B** (exact) | Strict `W^X` (`0` `RWE`), `0` dynamic libs |
| **Linux `x86_64`** (`--target=x86_64`) | **568 B** (exact) | **816 B** (static `W^X` ELF64) | Strict `W^X` (`0` `RWE`), `0` dynamic libs |
| **Apple Silicon macOS** (`--target=macos-arm64`) | **33,300 B** (16 KB Mach-O pages) | **33,332 B** (Seatbelt SBPL) | 16 KB `W^X`, ONLY `/usr/lib/libSystem.B.dylib`, `0` raw `svc #0` |
| **Windows `x86_64`** (`--target=windows-x86_64`) | **`<= 4,096 B`** (`2,048 B` measured) | **4,096 B** (`JobObj` + Mitigations + Low IL) | Strict `W^X` + ASLR/DEP (`0x8160`), ONLY OS-mandatory Win32 DLLs |
| **Windows ARM64** (`--target=windows-arm64`) | **`<= 4,096 B`** (`2,560 B` measured) | **4,096 B** (`JobObj` + Mitigations + Low IL) | Strict `W^X` + ASLR/DEP (`0x8160`), `0` raw `svc #0`, `x18` untouched |
| **WebAssembly** (`--target=wasm32`) | **37–43 B** (0-import pure) / **136 B** (WASI) | Fail-closed capability gate | Valid WebAssembly 1.0 MVP, checked overflow/bounds traps |

- **No shortcuts for benchmarks:** Never weaken compile-time checks, runtime traps (`101..106`: arithmetic overflow, division by zero, bounds/ring checks, contract/arena budget violations), `W^X` protections, or sandboxes to chase benchmark numbers. Speed comes from better algorithms, cleaner machine code (such as NEON & CPUID-guarded AVX2/FMA kernels), and honest engineering.

### 4. Logical Types & Human/AI Readability Over Storage Debt
- **One clean way to read and write:** English keywords, braced blocks, one `for` loop, compile-time `json_decode<T>`, and zero `&`/`&mut`/`->`/`=>`/`::`/`;`/`'a` sigil noise so both human reviewers and AI coding assistants can audit code at a glance.
- **Logical types, compiler-chosen layouts:** Developers express intent (`int`, semantic ranges `lo..hi`, `float`, `str`, `bytes`, `[T]`, `{K: V}`, auto-packed `record`, `choice`/`match`, `T ! E`); the compiler owns tight packing and register allocation.
- **Executable intent inline:** Preconditions (`given`), postconditions (`ensure`), record invariants (`check`), and runnable `example` blocks live inside the source and feed `./bin/spar check --prove`.
- **Pure core standard library & pure compiler foundations:** `std/path`, `std/json`, `std/test`, `std/math`, and `std/time`—as well as compiler base modules `stage1/common`, `stage1/enc_a64`, `stage1/enc_x64`, and `stage1/rt_a64`—must remain **100% pure (`0 allow`)**.

### 5. Deterministic Memory & Reproducible Execution
- **Zero GC pauses:** Memory is managed through value semantics, scoped `arena <budget> { ... }` O(1) bump-and-reclaim slabs (**192 KB** flat Peak RSS across 50K requests / 416 MB reclaimed), and LIFO `defer` cleanup.
- **Deterministic replay:** `./bin/spar sim --seed=<N> --runs=<M>` virtualizes time, randomness, and faults so concurrent and networked systems can be reproduced bit-for-bit across runs.

### 6. Adversarial Verification Before Shipping
- **Independent Red-Team audit required:** Every feature, stdlib module, platform port, or optimization must undergo an independent adversarial review before merging—actively hunting ABI bugs, memory safety gaps, parser edge cases, and sandbox bypasses.
- **Permanent regression gates:** Every finding closed during review must gain a permanent automated test in [`tests/`](tests/) (`make test`, currently **105 suites** registered in `run_all_comprehensive.py`, `0 FAIL` — and **9/9 `make check-principles`**). Never declare an issue fixed without re-auditing for subtle bypasses.

---

## Explicit Non-Goals (PRs That Will Be Declined)

To keep SparLang cohesive, fast, and auditable, PRs that do any of the following will be declined:

| Non-Goal | Why It Is Out of Bounds |
| :--- | :--- |
| Adding LLVM, GCC, MSVC, MinGW, a C compiler, or third-party runtime dependencies | Violates Principle 1 (100% self-hosted zero-C ownership). |
| Introducing ambient authority into pure modules (`std/path`, `std/json`, `std/test`) | Violates Principle 2 & Principle 4; breaks supply-chain isolation. |
| Relaxing runtime traps (`101..106`), `W^X`, or `--sandbox` for speed | Violates Principle 3; safety is never an optional benchmark flag. |
| Adding sigil-heavy syntax or multiple redundant ways to write the same construct | Violates Principle 4; increases human and AI cognitive/audit cost. |
| Shipping unbenchmarked or unaudited compiler hacks | Violates Principles 3 & 6; creates silent correctness and ABI regressions. |
| Bundling optional developer tools (e.g., [`tools/spar_mcp.spar`](tools/spar_mcp.spar) or release provenance helpers) inside `bin/spar` | Violates Principle 3; optional tooling stays standalone with `0 B` compiler bloat. |

---

## PR Decision Rubric

Reviewers and contributors evaluate every RFC and PR with five yes/no checks:

1. **Zero-C & Reproducible?** Does it preserve a 100% pure-SparLang build and pass exact 3-stage `make bootstrap` verification with zero new external dependencies?
2. **Least Privilege & Fail-Closed?** Are all capabilities explicit, minimal, statically checked (`E0401..E0410`), and fail-closed on unsupported targets or malformed inputs?
3. **Binary & Safety Floors Intact?** Do minimal binaries stay at **680 B** (AArch64) / **568 B** (`x86_64`) / **33.3 KB** (Apple Silicon) / **`<= 4 KB`** (`2,048 B` Windows PE32+), strict `W^X`, with zero weakened runtime traps (`101..106`)?
4. **Human & AI Readable?** Does the syntax/API avoid sigil noise, preserve pure core modules, and expose clean diagnostics/contracts?
5. **Adversarially Verified?** Has the change been Red-Team audited for edge cases and locked down with permanent regression tests in `make test`?

*If any answer is **No**, revise the design before merging. See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and [SECURITY.md](SECURITY.md) for security guarantees.*
