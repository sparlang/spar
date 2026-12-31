# SparLang Multi-Platform Bring-Up & Native Optimization Guide

This playbook documents cross-compiling standalone **SparLang** (`spar` CLI, `.spar` files) compiler seeds across all **4 live-verified platforms** (**Linux AArch64**, **Linux `x86_64`**, **Apple Silicon macOS**, and **Windows `x86_64`**) with **zero C compiler, zero Xcode, zero MSVC/MinGW, zero LLVM, and zero external linker**, verifying exact 3-stage bit-for-bit SHA-256 fixed points, and merging cleanly back to `sparlang/spar` (`main`).

> **Repository:** `https://github.com/sparlang/spar`. Always verify `git remote -v` before pushing. Present all benchmark results as Markdown tables.

---

## Live 4-Platform CI Status (`v0.4.0`)

Every target below is compiled directly by the 12-module [`stage1/`](../stage1/) compiler and **live-verified in GitHub Actions CI** with a native 3-stage SHA-256 fixed point (`sha256(s1) == sha256(s2) == sha256(s3)`):

| Platform & CI Runner | Target Flag | Minimal Hello | Kernel `--sandbox` | Native 3-Stage Fixed Point |
| :--- | :--- | :--- | :--- | :--- |
| **Linux AArch64** (`ubuntu-24.04-arm`) | `--target=aarch64` *(default)* | **680 B** (**928 B** w/ `--sandbox`) | Landlock LSM + Seccomp-BPF | **PASS** (primary host) |
| **Linux `x86_64`** (`ubuntu-latest`) | `--target=x86_64` | **568 B** | Landlock LSM + Seccomp-BPF | **PASS** (Track 3 scalar + AVX2/FMA) |
| **Apple Silicon macOS** (`macos-15`) | `--target=macos-arm64` | **33.3 KB** (**33,332 B** w/ `--sandbox`) | **Native Darwin Seatbelt SBPL** (8/8 live tests) | **PASS** (zero Xcode, `libSystem.B.dylib` ONLY) |
| **Windows `x86_64`** (`windows-latest`) | `--target=windows-x86_64` | **2,048 B** `hello.exe` (`<= 4 KB`) | Fail-closed (until Restricted Token + Job Objects) | **PASS** (`spar.exe` `s1 == s2 == s3`, zero MSVC/MinGW) |

---

## Section 1: Cross-Compiling Bootstrap Seeds from ARM64 Linux

SparLang's 12-module self-hosted compiler (`stage1/*.spar`, ~51,800 LOC) contains direct native machine-code and executable emitters for all four targets (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`). Generate seeds directly from your primary ARM64 Linux host (`make seeds` or individually):

### 1.1 Produce & Verify the `x86_64` Linux Seed (`bin/spar-x86_64`)

```bash
# Cross-compile the full self-hosted SparLang compiler to standalone x86_64 Linux ELF64
./bin/spar build stage1/spar1.spar --target=x86_64 -o bin/spar-x86_64

# Verify ELF64 header, strict W^X, zero dynamic linker / libc
stat -c '%n: %s bytes' bin/spar-x86_64
readelf -h bin/spar-x86_64 | grep -E 'Type|Machine|Entry'
readelf -l bin/spar-x86_64 | grep -E 'LOAD|INTERP|DYNAMIC|R E|RW|RWE'
```

Expected invariants for `bin/spar-x86_64`:
- `Machine: Advanced Micro Devices X86-64`, `Entry point address: 0x400100`
- Strictly two `PT_LOAD` segments: `R E` (`0x400000`) and `RW` `.bss` (`0x800000`, `0` bytes on disk), **zero `RWE`**, **zero `PT_INTERP`**, **zero `PT_DYNAMIC`**
- Track 3 scalar optimizer + CPUID-guarded 256-bit AVX2/FMA `Tensor` kernels (`.bss 0x800958..0x80095F`), **568 B** minimal hello, **0 invalid instructions**.

### 1.2 Produce & Verify the Apple Silicon Seed (`bin/spar-macos-arm64`)

```bash
# Cross-compile the full self-hosted SparLang compiler directly to standalone Mach-O 64 (zero Xcode):
./bin/spar build stage1/spar1.spar --target=macos-arm64 -o bin/spar-macos-arm64

# Cross-compile standalone Mach-O 64 user/stdlib binaries (with or without native Seatbelt --sandbox):
./bin/spar build examples/hello.spar --target=macos-arm64 --sandbox -o /tmp/hello-macos-arm64
python3 tests/test_track4_macos_check_guide.py
```

Expected invariants for `bin/spar-macos-arm64`:
- `MH_MAGIC_64` (`0xFEEDFACF`), `CPU_TYPE_ARM64` (`0x0100000C`), `MH_EXECUTE`, `MH_PIE`, `macOS 14.0`
- Strict 16 KB (`0x4000`) `W^X` segments (`__PAGEZERO`, `__TEXT` `R|X`, `__DATA_CONST` `SG_READ_ONLY=0x10`, `__DATA` `R|W`, `__LINKEDIT` `R`)
- Tree-shaken `LC_DYLD_CHAINED_FIXUPS` linking **ONLY `/usr/lib/libSystem.B.dylib`** (`0` raw `svc #0`), pure-SparLang SHA-256 ad-hoc `LC_CODE_SIGNATURE` across every 4,096 B page, and **native Darwin Seatbelt SBPL `--sandbox`** (`33,332 B` sandboxed hello, `E0410` canonical path enforcement).

### 1.3 Produce & Verify the Native Windows `x86_64` Seed (`bin/spar-windows-x86_64.exe`)

```bash
# Cross-compile the full self-hosted SparLang compiler directly to standalone Windows PE32+ (zero MSVC/MinGW):
./bin/spar build stage1/spar1.spar --target=windows-x86_64 -o bin/spar-windows-x86_64.exe

# Cross-compile minimal hello.exe (MUST be <= 4,096 B; measured 2,048 B)
./bin/spar build benchmarks/site_bench/hello_bench/hello.spar --target=windows-x86_64 -o /tmp/hello.exe
stat -c '%n: %s bytes' /tmp/hello.exe
```

Expected invariants for Windows PE32+ binaries:
- `IMAGE_FILE_MACHINE_AMD64` (`0x8664`), PE32+ (`0x020B`), `DllCharacteristics = 0x8160` (`HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE`)
- Strict `W^X` sections (`.text` `R-X`, `.rdata` `R--` with IAT, `.data` `RW-` addressed exclusively via RIP-relative `[rip + disp32]`)
- Minimal `hello.exe` = **2,048 B** importing **ONLY `kernel32.dll`** (tree-shaken `bcrypt.dll` / `ws2_32.dll` added only when used; zero `msvcrt.dll`/`ucrtbase.dll`)
- `--sandbox` fails closed at compile time until Restricted Token + Job Objects lands.

### 1.4 Transferring Seeds Cleanly

```bash
# Copy seed binary to target machine (keep untracked; never commit seed binaries to main)
scp bin/spar-x86_64              user@x86-host:~/spar/bin/spar-x86_64
scp bin/spar-macos-arm64         user@mac-host:~/spar/bin/spar-macos-arm64
scp bin/spar-windows-x86_64.exe  user@win-host:C:/spar/bin/spar.exe
```

---

## Section 2: `x86_64` Linux Native Verification & Architecture Pointers

### 2.1 Bootstrap & Test Workflow

```bash
git remote -v                                  # Confirm sparlang/spar
./scripts/bootstrap_x86_64.sh ./bin/spar-x86_64
python3 tests/run_all_comprehensive.py         # 12 suites, 0 FAIL
python3 benchmarks/site_bench/run_all.py       # 7-language benchmarks
```

### 2.2 `stage1/` Module Map for `x86_64`

| Area | Module in `stage1/` | Notes |
| :--- | :--- | :--- |
| **Instruction Encoders (Pure)** | [`stage1/enc_x64.spar`](../stage1/enc_x64.spar) | Scalar, SSE2, and 256-bit AVX2/FMA VEX instruction encoders (`0 allow`) |
| **Runtime & SIMD Kernels** | [`stage1/rt_x64.spar`](../stage1/rt_x64.spar) | CPUID-guarded 256-bit AVX2/FMA `Tensor` kernels (`.bss 0x800958..0x80095F` cache, SSE2 fallback), Landlock (`444/445/446`), Seccomp-BPF (`AUDIT_ARCH_X86_64`), packed 12 B `struct epoll_event`, `arena`, `B10` ring |
| **Scalar Optimizer & ELF64** | [`stage1/codegen_x64.spar`](../stage1/codegen_x64.spar) | Callee-saved regs (`rbx`/`r12..r15`), Granlund-Montgomery constant div/mod, leaf frames, SysV AMD64 16 B stack alignment, minimal 2-PHDR `W^X` ELF64 (`568 B` hello) |

---

## Section 3: Apple Silicon (`macos-arm64`) Native Verification & Seatbelt

### 3.1 Bootstrap & Native Verification Workflow (Zero Xcode Required)

```bash
./scripts/bootstrap_macos_arm64.sh ./bin/spar-macos-arm64

# Verify ad-hoc SHA-256 LC_CODE_SIGNATURE (built-in macOS codesign, zero Xcode)
codesign --verify --verbose=4 bin/spar
otool -L bin/spar   # MUST show ONLY /usr/lib/libSystem.B.dylib

# Verify native Darwin Seatbelt --sandbox (33,332 B hello; 8/8 live tests on macos-15)
./bin/spar build benchmarks/site_bench/hello_bench/hello.spar --target=macos-arm64 --sandbox -o /tmp/hello_sb
/tmp/hello_sb
```

### 3.2 `stage1/` Module Map for `macos-arm64`

- **[`stage1/macho.spar`](../stage1/macho.spar):** Direct Mach-O 64 container (`16 KB` `W^X`, `SG_READ_ONLY` `__DATA_CONST`, `LC_DYLD_CHAINED_FIXUPS`, `LC_MAIN`, SHA-256 `LC_CODE_SIGNATURE`), tree-shaken `libSystem.B.dylib` stubs, and **native Darwin Seatbelt SBPL `--sandbox`** (`st[451]`, canonical path checks `E0410`, deny-default profile via `sandbox_init`).
- **[`stage1/rt_a64.spar`](../stage1/rt_a64.spar) & [`stage1/codegen_a64.spar`](../stage1/codegen_a64.spar):** Darwin ABI (`x18` preserved, variadic stack args for `_open`, `___error()` errno normalization, BSD `sin_len=16` / `SO_NOSIGPIPE`, `kqueue`/`kevent`, `pthread`, NEON `Tensor`).

---

## Section 4: Native Windows `x86_64` (`windows-x86_64`) Verification

### 4.1 Native 3-Stage Bootstrap on Windows PowerShell (Zero MSVC / Zero MinGW)

```powershell
# Verify minimal hello.exe (2,048 B, kernel32.dll ONLY)
.\bin\spar.exe build benchmarks\site_bench\hello_bench\hello.spar --target=windows-x86_64 -o hello.exe
(Get-Item hello.exe).Length   # 2048 bytes (<= 4096 B)
.\hello.exe                   # hello

# Native 3-stage bit-for-bit SHA-256 fixed point
.\bin\spar.exe build stage1\spar1.spar --target=windows-x86_64 -o s1.exe
.\s1.exe       build stage1\spar1.spar --target=windows-x86_64 -o s2.exe
.\s2.exe       build stage1\spar1.spar --target=windows-x86_64 -o s3.exe
Get-FileHash -Algorithm SHA256 s1.exe, s2.exe, s3.exe
# Assert: s1.exe == s2.exe == s3.exe
```

### 4.2 `stage1/` Module Map for Windows PE32+

- **[`stage1/pe64.spar`](../stage1/pe64.spar):** Direct PE32+ emitter (`st[453..464]`, `tbl[969152..1048575]`, `.bss 0x800960` WSA/QPF cache), Win64 ABI (32-byte shadow space, `rcx`/`rdx`/`r8`/`r9`, callee-saved `rdi`/`rsi`/`xmm6..15`, 4 KB guard-page probing), RIP-relative `.data`, UTF-16LE Win32 file/process I/O, `VirtualAlloc` arenas, `BCryptGenRandom`, and `ws2_32.dll` networking. See [Getting Started: Windows](platforms/GETTING_STARTED_WINDOWS.md) for full details.

---

## Section 5: Merging Back to `main` Safely

1. **Keep `bin/spar` pinned on `main` as Linux AArch64 static `W^X` ELF64** (never commit cross-target seeds or `.bak` binaries).
2. **Run all 4 cross-target smoke checks + constitutional + 12-suite gate:**
   ```bash
   make bootstrap
   make check-principles   # 8/8 PASS (checks all 4 binary floors, zero-C, W^X, pure stdlib, clean docs)
   make test               # 12 suites: 274 PASS / 1 legacy compat probe / 0 FAIL
   ```
3. **Run an independent Red-Team audit** on the branch diff before pushing to `sparlang/spar`.
