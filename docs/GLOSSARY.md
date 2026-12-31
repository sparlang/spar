# Plain-English Glossary

New to systems programming, compilers, or security terminology? This glossary explains every technical term you will see across Spar's documentation in plain English — followed by why it matters in Spar.

[Toolchain & Binaries](#toolchain--binaries) · [Security & Sandboxing](#security--sandboxing) · [Memory & Performance](#memory--performance) · [Cryptography & Verification](#cryptography--verification)

For full implementation details, CLI flags, and benchmark numbers, see the [Technical Deep Dive](TECHNICAL_DEEP_DIVE.md) and [Compiler & Runtime Architecture](ARCHITECTURE.md).

---

## Toolchain & Binaries

### Self-hosted compiler
A compiler written in the very language it compiles.

**In Spar:** [`stage1/spar1.spar`](../stage1/spar1.spar) is written entirely in pure Spar and builds `./bin/spar` without needing C, Rust, or LLVM.

### 3-stage fixed point (`make bootstrap`)
A reproducibility test where compiler Stage 1 builds Stage 2, and Stage 2 builds Stage 3; if Stage 2 and Stage 3 match bit-for-bit (`sha256` identical), the compiler reproduces itself with zero drift.

**In Spar:** Every compiler edit must pass `make bootstrap` so the binary stays 100% deterministic and auditable.

### Zero-`libc` / static binary
An executable that talks directly to the operating system instead of loading shared C runtime libraries (`libc`) at startup.

**In Spar:** Pure Linux executables have zero external library dependencies, start in `0.19 ms`, and run identically across Linux distributions.

### `W^X` (Write XOR Execute)
A strict memory-protection rule meaning any memory page can be either *writable* or *executable*, never both at once.

**In Spar:** Every binary enforces `W^X` so attackers cannot write and execute injected machine code in the same memory region.

### ELF64 & Mach-O 64
The standard native executable file formats for 64-bit Linux (**ELF64**) and 64-bit macOS (**Mach-O 64**).

**In Spar:** The compiler writes both formats directly in pure Spar, enabling cross-compilation with no external linker or Xcode.

### Ad-hoc code signature (`LC_CODE_SIGNATURE`)
A cryptographic hash block that Apple Silicon macOS requires inside every native ARM64 executable before the OS will run it.

**In Spar:** Targeting `--target=macos-arm64` automatically computes and embeds a valid pure-Spar SHA-256 signature with zero Xcode tools needed.

---

## Security & Sandboxing

### Zero ambient authority (`allow` & `pure`)
A security model where code starts with *no* default permission to read files, open sockets, spawn processes, or inspect environment variables.

**In Spar:** Each file explicitly declares its permissions with `allow`, while `pure` functions and core modules (`std/path`, `std/json`, `std/test`) are verified at compile time to perform zero I/O.

### Landlock LSM & Seccomp-BPF (`--sandbox`)
Two Linux kernel security layers: **Landlock LSM** restricts which exact files and directories a process may touch, while **Seccomp-BPF** blocks every operating-system call outside a strict allowlist.

**In Spar:** Building with `--sandbox` compiles your `allow` manifest directly into kernel-enforced rules that lock down the process before `main` begins.

### Fail-closed security
A design rule where any unverified or unsupported security check stops with an error rather than quietly running unprotected.

**In Spar:** Passing `--sandbox` on a target whose native OS sandbox is not yet implemented refuses to emit a binary instead of silently producing an unsandboxed one.

### `Secret` memory (`mlock` + zeroization)
A protected memory buffer designed for passwords, API tokens, and cryptographic keys.

**In Spar:** `Secret` buffers are pinned in RAM (`mlock`) so they never hit disk swap, wiped to zero when released, and blocked from accidental printing or logging at compile time.

---

## Memory & Performance

### Arena allocation (`arena`)
A fast memory pool that allocates temporary objects by moving a single pointer forward, then reclaims the entire pool in one step when the block ends.

**In Spar:** Scoped `arena` blocks keep memory usage completely flat (`192 KB` peak across 50,000 requests) with zero garbage-collection pauses.

### Copy-on-Write (`CoW`)
A sharing strategy where copying a large value initially shares the same underlying memory and only creates a private copy if one side mutates it.

**In Spar:** `Tensor` values use `CoW` so code stays simple and safe without paying for unnecessary memory copies.

### SIMD / NEON
**Single Instruction, Multiple Data** — specialized CPU instructions (called **NEON** on ARM64 processors) that run the same math operation on multiple numbers simultaneously.

**In Spar:** The native backend emits NEON instructions directly to speed up matrix math and AI inference workloads.

---

## Cryptography & Verification

### Post-Quantum Cryptography (`ML-KEM-768`, `ML-DSA-65`, Hybrid `0x11EC`, CBOM)
Next-generation encryption and digital signature standards published by NIST to resist attacks from future quantum computers.

**In Spar:** **ML-KEM-768** (key exchange), **ML-DSA-65** (signatures), and **Hybrid `0x11EC`** (combining classic `X25519` with `ML-KEM-768` in live TLS 1.3 HTTPS) are built in 100% pure Spar, alongside **CBOM** (Cryptography Bill of Materials) reporting via `spar inspect --cbom`.

### Static Interval Prover (`--prove`)
A compile-time analyzer that tracks possible numeric min/max bounds to verify contracts and ranged types before code ever runs.

**In Spar:** Running `./bin/spar check --prove` verifies `given`/`ensure` contracts and reports concrete counterexamples if a value could step out of bounds.

### Deterministic Simulation (`spar sim`)
A test mode that replaces real clocks, random numbers, and network/disk faults with controlled virtual versions driven by a numeric seed.

**In Spar:** Running `./bin/spar sim --seed=42` lets anyone replay rare concurrency or network bugs bit-for-bit on any machine.

### Independent Red-Team Audit
An adversarial review where an independent reviewer actively tries to break new code — hunting for sandbox escapes, integer overflows, memory leaks, or malformed inputs.

**In Spar:** Every feature undergoes adversarial review, and every finding is locked down with permanent automated regression tests in `make test`.

---

*Want the exact specifications, CLI flags, and 7-language benchmarks behind these terms? Head to the [Technical Deep Dive](TECHNICAL_DEEP_DIVE.md) or return to the [README](../README.md).*
