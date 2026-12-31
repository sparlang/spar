# Getting Started with SparLang on Windows (Native PE32+ & WSL2)

> **Audience:** Human developer or AI coding session running on **Windows 10 / 11 (`x86_64` or ARM64)**.  
> **Status:** **SHIPPED & LIVE-VERIFIED ON `windows-latest` IN CI (Native `--sandbox` + Full Win32 Runtime Parity)!**  
> - **Path 1 (Native Windows PE32+ — Full Parity Ready Today!):** Direct `--target=windows-x86_64` backend in [`stage1/pe64.spar`](../../stage1/pe64.spar) — **`2,048 B` `hello.exe` (`<= 4 KB`, `4,096 B` `--sandbox`)**, **zero MSVC / zero MinGW / zero WSL / zero CRT DLLs** (static PE32+ imports stay strictly inside Windows `KnownDLLs`: `kernel32.dll`, plus tree-shaken `ws2_32.dll`/`advapi32.dll` only when referenced; non-KnownDLLs `bcrypt.dll`/`crypt32.dll`/`iphlpapi.dll`/`userenv.dll` load dynamically via `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` after `SetDefaultDllDirectories`), strict `W^X` + ASLR/DEP (`0x8160`), **native 3-layer Windows `--sandbox`** (Job Objects + Process Mitigation Policies + Irrevocable Token Privilege Removal & Low Integrity + canonical anti-junction path confinement), **multi-core `CreateThread` `parallel`/`par_map`**, **`kernel32.dll`-only `std/async` reactor**, **native `proc_exec` & `spar sim`**, **native `crypt32.dll` Root CAs (`std/https`) & `iphlpapi.dll` DNS (`std/dns`)**, and a **live native `spar.exe` 3-stage bit-for-bit SHA-256 fixed point (`s1.exe == s2.exe == s3.exe`) on `windows-latest`!**  
> - **Path 2 (WSL2 Linux — Optional Linux Parity):** Run SparLang's Linux ELF64 backend (Landlock LSM + Seccomp-BPF `--sandbox` and all 110 registered test suites) inside WSL2 when cross-developing for Linux.

---

## 1. Repository & Non-Negotiable Engineering Rules

Every action in this repository MUST obey these rules without exception:

1. **Official Repository (`sparlang/spar`):**
   - Remote: `https://github.com/sparlang/spar` (`git@github.com:sparlang/spar.git`).
2. **100% Self-Hosted, Zero-MSVC / Zero-MinGW / Zero-C / Zero-LLVM:**
   - The 15-file [`stage1/`](../../stage1/) compiler (**14 extracted modules + `stage1/spar1.spar` driver**, including [`stage1/pe64.spar`](../../stage1/pe64.spar), [`stage1/pe64_a64.spar`](../../stage1/pe64_a64.spar), and [`stage1/codegen_x64.spar`](../../stage1/codegen_x64.spar)) emits native Windows PE32+ `.exe` binaries directly in pure SparLang — keeping static PE32+ imports strictly inside Windows `KnownDLLs` (`kernel32.dll`, plus tree-shaken `ws2_32.dll`/`advapi32.dll` when referenced) and loading optional non-KnownDLL OS libraries (`bcrypt.dll`/`crypt32.dll`/`iphlpapi.dll`/`userenv.dll`) dynamically from System32 via `LoadLibraryExW(LOAD_LIBRARY_SEARCH_SYSTEM32)`, with **zero** MSVC, **zero** `link.exe`, **zero** MinGW, and **zero** `msvcrt.dll`/`ucrtbase.dll`.
3. **Exact 3-Stage Bootstrap Fixed Point & Atomic Install:**
   - Windows PowerShell: `Get-FileHash -Algorithm SHA256 s1.exe, s2.exe, s3.exe` (`s1 == s2 == s3`), atomic `Move-Item -Force s3.exe bin\spar.exe`.
   - Linux/WSL2: `sha256sum s1 s2 s3` (`s1 == s2 == s3`), atomic `mv -f s3 bin/spar`.
4. **Fail-Closed Security & Binary Floors:**
   - Minimal Windows `hello.exe` MUST stay **`<= 4,096 B`** (**`2,048 B`** measured), with strict `W^X` and `DllCharacteristics = 0x8160` (`HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE`), importing ONLY `kernel32.dll` (zero sandbox or optional-DLL bloat).
   - `--target=windows-x86_64 --sandbox` enforces native 3-layer Windows kernel confinement (Job Objects + Process Mitigation Policies + Irrevocable Token Privilege Removal & Low Integrity Level `S-1-16-4096`) plus canonical `E0410` scoped path validation and anti-junction `GetFinalPathNameByHandleA` checks — failing closed with exit `126` on any sandbox setup error or `-13` (`-EACCES`) on unauthorized filesystem/subprocess access.
5. **Mandatory Independent Red-Team Audit & Markdown Tables:**
   - Run an independent Red-Team audit after every feature or hardening sprint and present all results as **Markdown tables**.

---

## 2. Path 1 — Native Windows `x86_64` PE32+ Quickstart (Zero MSVC, Zero MinGW, Zero WSL)

### Step 1: Install or Cross-Compile `spar.exe` (`v0.9.5`)

**Fastest (Fail-Closed `v0.9.5` PowerShell Installer — auto-detects `x86_64` / `ARM64` and verifies `SHA256SUMS.txt`):**

```powershell
$env:SPAR_VERSION = "v0.9.5"; irm https://raw.githubusercontent.com/sparlang/spar/main/scripts/install.ps1 | iex
$env:SPAR_BIN = (Get-Command spar.exe).Source
```

*(Or download `spar-v0.9.5-windows-x86_64.exe` / `spar-v0.9.5-windows-arm64.exe` manually with fail-closed SHA-256 verification from [`docs/TRY_SPARLANG.md`](../TRY_SPARLANG.md), or cross-compile from Linux/macOS with `spar build stage1/spar1.spar --target=windows-x86_64 -o bin/spar-windows-x86_64.exe` and copy to `bin\spar.exe`.)*

### Step 2: Build & Run Minimal `2,048 B` `hello.exe` Natively on Windows

Open PowerShell inside your `spar` clone (no Visual Studio, no MinGW, no WSL needed):

```powershell
$env:SPAR_BIN = (Get-Command spar.exe).Source

# Compile hello.spar -> 2,048 B standalone PE32+ executable (kernel32.dll ONLY)
& $env:SPAR_BIN build benchmarks\site_bench\hello_bench\hello.spar --target=windows-x86_64 -o "$env:TEMP\hello.exe"
(Get-Item "$env:TEMP\hello.exe").Length   # 2048 bytes (<= 4096 B floor)
& "$env:TEMP\hello.exe"                   # prints: hello

# Run any SparLang program directly on Windows
& $env:SPAR_BIN run examples\learn\01_hello.spar
```

### Step 3: Verify Native Windows 3-Stage Bit-for-Bit SHA-256 Fixed Point

```powershell
& $env:SPAR_BIN build stage1\spar1.spar --target=windows-x86_64 -o "$env:TEMP\s1.exe"
& "$env:TEMP\s1.exe" build stage1\spar1.spar --target=windows-x86_64 -o "$env:TEMP\s2.exe"
& "$env:TEMP\s2.exe" build stage1\spar1.spar --target=windows-x86_64 -o "$env:TEMP\s3.exe"

Get-FileHash -Algorithm SHA256 "$env:TEMP\s1.exe", "$env:TEMP\s2.exe", "$env:TEMP\s3.exe"
# Assert: Hash(s1.exe) == Hash(s2.exe) == Hash(s3.exe)!

# Optional local atomic install (never overwrite a running .exe in place, and never overwrite tracked Linux ARM64 bin/spar)
Move-Item -Force "$env:TEMP\s3.exe" bin\spar.exe
Remove-Item -Force "$env:TEMP\s1.exe", "$env:TEMP\s2.exe"
```

### Step 4: Run Native Windows `--sandbox` & Scoped Path Enforcement

```powershell
# Compile with native 3-layer Windows kernel --sandbox (Job Objects + Mitigations + Privilege Removal + Low IL):
& $env:SPAR_BIN build examples\hello.spar --target=windows-x86_64 --sandbox -o "$env:TEMP\hello_sandbox.exe"
& "$env:TEMP\hello_sandbox.exe"

# Non-canonical, relative, UNC (\\server\share), ADS (file:stream), or trailing-dot scoped paths fail closed (E0410):
# allow fs.read("C:\\Windows\\System32\\drivers\\etc")  -> OK (canonical drive path)
# allow fs.read("..\\escape")                           -> E0410 compile error, 0 output binary
```

> **Windows 11 Smart App Control Note:** On Windows 11 machines with **Smart App Control** set to **On (Enforced)** (`VerifiedAndReputablePolicyState = 1`), Windows blocks unsigned `.exe` binaries (including locally compiled PE32+ executables). Use Authenticode signing for local execution under Smart App Control, or verify unsigned builds via GitHub Actions `windows-latest` CI.

---

## 3. Native PE32+ Architecture Reference (`stage1/pe64.spar`)

### 3.1 Compiler Resource Boundaries (`stage1/pe64.spar`, ~7,980 LOC)

| Buffer | Capacity | Windows PE32+ Allocation | Notes |
| :--- | ---: | :--- | :--- |
| `st` (`ints_new`) | `512` | `st[453..484]` (`st[485..495]` macOS, `st[501..511]` shared free) | `st[453..478]` x64 PE32+ (`win_sym_mask`, sandbox, async, `crypt32`/`iphlpapi`, bump-slab); `st[479..480]` Windows ARM64 (`--target=windows-arm64`); `st[481..484]` UTF-8↔UTF-16LE `*W` wide-path & AppContainer SID helpers |
| `tbl` (`ints_new`) | `1,048,576` | `tbl[969216..1048575]` (disjoint from Mach-O) | Local `win_iat_rva[0..127]` in `build_pe64_x86_64` / `build_pe64_arm64`; `969216..1018367` IAT call patch list (max 24,576); `1018368..1048575` `.bss` RIP-rel / ADRP+ADD patches (max 10,069) |
| `.bss` state | RIP-relative `.data` | `0x800960..0x8009BF` | `0x800960` WSA/QPF cache; `0x800970` atomic 256-slot `std/async` FD table (`1000..1255`); `0x800978..0x8009BF` AppContainer `SECURITY_CAPABILITIES` + `SID_AND_ATTRIBUTES[3]` |

### 3.2 Shipped PE32+ Executable Layout (Strict `W^X`, ASLR, DEP)

| Section / Header | Exact Properties |
| :--- | :--- |
| **DOS + PE32+ Headers** | Compact 64 B DOS header (`e_lfanew = 0x40`), `Machine = 0x8664`, `Magic = 0x020B` (PE32+), `SectionAlignment = 0x1000`, `FileAlignment = 0x0200`, `Subsystem = 3` (CUI), `DllCharacteristics = 0x8160` (`HIGH_ENTROPY_VA \| DYNAMIC_BASE \| NX_COMPAT \| TERMINAL_SERVER_AWARE`) |
| **`.text` (`R-X`)** | `0x60000020` — Entry `_start`, compiled SparLang functions, Win64 ABI runtime helpers, and RIP-relative `call qword ptr [rip + iat_slot]` calls (0 `.text` base relocs) |
| **`.rdata` (`R--`)** | `0x40000040` — String literals, Import Directory Table (`DataDirectory[1]`), ILTs, Hint/Name entries, DLL ASCII names, and tree-shaken IAT (`DataDirectory[12]`) |
| **`.data` / `.bss` (`RW-`)** | `0xC0000040` — Runtime globals (bump slab, `arena`, `B10` return ring, WSA/QPF cache, async FD table) addressed exclusively via **RIP-relative `[rip + disp32]`** instructions for full 64-bit ASLR |

### 3.3 Microsoft x64 ABI & Tree-Shaken Win32 Imports (6 OS DLLs, 0 CRT)

- **Strict Win64 ABI compliance:** `rcx`/`rdx`/`r8`/`r9` & `xmm0..xmm3` positional arg slots, mandatory **32-byte (`0x20`) shadow space** on every Win32 call, 16-byte `rsp` alignment, callee-saved `rbx`/`rbp`/`rdi`/`rsi`/`r12..r15`/`xmm6..xmm15` in `CreateThread` worker thunks, zero red zone, and 4 KB guard-page stack probing on frames `> 4 KB`.
- **Tree-shaken OS-only Win32 DLLs (zero CRT; static imports strictly `KnownDLLs`-only):**
  - **`kernel32.dll`** *(static KnownDLL; minimal `hello.exe` imports ONLY `GetStdHandle`, `WriteFile`, `ExitProcess`)*: file/console I/O, `VirtualAlloc`/`VirtualFree`/`VirtualLock`, `QueryPerformanceCounter`/`GetSystemTimeAsFileTime`, `GetCommandLineA` (`CommandLineToArgvW`-compliant unescaping)/`GetEnvironmentVariableA`/`GetSystemDirectoryA`, `CreateProcessA`/`CreatePipe`/`ResumeThread`/`TerminateProcess` (`proc_exec` + `spar sim`), `CreateThread`/`WaitForSingleObject`/`GetSystemInfo` (multi-core `parallel`/`par_map`), `CreateEventA`/`CreateWaitableTimerA`/`WaitForMultipleObjects`/`PeekNamedPipe` (`std/async` reactor), `LoadLibraryExW`/`GetProcAddress`/`SetDefaultDllDirectories` (System32-locked dynamic loader), and `CreateJobObjectA`/`SetInformationJobObject`/`AssignProcessToJobObject`/`SetProcessMitigationPolicy`/`GetFullPathNameA`/`GetFinalPathNameByHandleA` (Layer 1 & 2 `--sandbox`).
  - **`ws2_32.dll`** *(static KnownDLL, only when networking used)*: `WSAStartup`, `socket`/`connect`/`bind`/`listen`/`accept`/`send`/`recv`/`sendto`/`recvfrom`/`setsockopt` (`DWORD` ms timeouts)/`closesocket`/`WSAGetLastError` (normalizes `WSAETIMEDOUT`/`WSAEWOULDBLOCK` -> `-11`).
  - **`advapi32.dll`** *(static KnownDLL, only when `--sandbox` used)*: `OpenProcessToken`, `GetTokenInformation`, `AdjustTokenPrivileges` (irrevocable `SE_PRIVILEGE_REMOVED` of all privileges except `SeChangeNotifyPrivilege` LUID 23), `SetTokenInformation` (Low Integrity Level `S-1-16-4096` when `allow fs.write` is absent).
  - **`bcrypt.dll`** *(dynamically loaded via `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`, only when RNG used)*: `BCryptGenRandom`.
  - **`crypt32.dll`** *(dynamically loaded via `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`, only when `std/https` / `sys_ca_certs_pem()` used)*: `CertOpenSystemStoreA("ROOT")`, `CertEnumCertificatesInStore`, `CertFreeCertificateContext`, `CertCloseStore`, `CryptBinaryToStringA` (native Windows Root CA PEM bundle for `std/x509` + `std/tls`).
  - **`iphlpapi.dll`** *(dynamically loaded via `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`, only when `std/dns` / `sys_dns_servers()` used)*: `GetNetworkParams` (native Windows DNS server discovery).
  - **`userenv.dll`** *(dynamically loaded via `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`, only when `--sandbox` + `allow proc` used)*: `CreateAppContainerProfile`, `DeriveAppContainerSidFromAppContainerName` (AppContainer SID derivation paired with `advapi32.dll` `AllocateAndInitializeSid` capability SIDs `S-1-15-3-1`/`2`/`3` and `STARTUPINFOEXW` `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`).
  - **UTF-16LE `*W` Wide Paths:** Filesystem, sandbox, env, and subprocess paths use strict `MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS)` / `WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS)` with `CreateFileW`, `DeleteFileW`, `MoveFileExW`, `GetFullPathNameW`, `GetFinalPathNameByHandleW`, `GetEnvironmentVariableW`, `GetSystemDirectoryW`, and `CreateProcessW`, plus automatic `\\?\` extended-length prefixing for paths `>= 248` WCHARs.

---

## 4. Verified Windows `x86_64` Benchmarks (Windows Server 2025 AMD64)

Measured reproducibly on **`Windows-2025Server-10.0.26100-SP0` (`AMD64`, 2 logical CPUs)** via [`benchmarks/run_windows_bench.py`](../../benchmarks/run_windows_bench.py) (**median of 3 runs** after 1 warmup, exact bit-for-bit output checksums verified across all languages, native Win32 `K32GetProcessMemoryInfo` Peak Working Set) against `rustc 1.100.1 (-C opt-level=3)`, `go1.26.11 windows/amd64`, `Node.js v22.23.5`, and `Python 3.12.10`:

```powershell
# Reproduce all 6 native Windows benchmarks locally:
python benchmarks\run_windows_bench.py --spar .\bin\spar.exe --runs 3 --json-out win_bench_results.json
```

| Workload | SparLang (PE32+) | Rust (`-C opt-level=3`) | Go (`1.26.11`) | Node.js (`v22`) | Python (`3.12`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Cold Compile (`compute/pipeline`)** | **4.26 ms** | 504.23 ms *(118.4×)* | 293.68 ms *(68.9×)* | — | — |
| **Minimal `hello.exe` Size** | **2,048 B** (**4,096 B** `--sandbox` in `v0.9.5`; historical `3,584 B` at benchmark run) | 130,560 B | 2,469,376 B | — | — |
| **Minimal `hello.exe` Cold Start** | **5.17 ms** (**6.59 ms** `--sandbox`) | 6.76 ms | 8.65 ms | 37.79 ms | 15.97 ms |
| **Minimal `hello.exe` Peak RSS** | **2,860 KB** (**3,712 KB** `--sandbox`) | 3,920 KB | 5,284 KB | 30,492 KB | 9,872 KB |
| **4-Stage Compute Pipeline (Total)** | **28.85 ms** (`15,360 B`) | 23.20 ms (`177,152 B`) | 44.40 ms (`2,510,848 B`) | 189.00 ms | 2,219.00 ms |
| **↳ AVX2/FMA Matmul (`256×256×3`)** | **5.79 ms** *(fastest!)* | 7.93 ms *(1.37×)* | 25.89 ms *(4.47×)* | 56.69 ms | 1,844.00 ms |
| **50K `arena` Loop (Compute / Wall)** | **16.75 ms** / `21.38 ms` | 12.29 ms / `17.87 ms` | 12.17 ms / `19.64 ms` | 97.11 ms / `151.46 ms` | 1,390.50 ms / `1,416.34 ms` |
| **↳ 50K `arena` Loop Peak RSS** | **2,892 KB** *(lowest!)* | 4,024 KB | 5,624 KB | 70,668 KB | 10,070 KB |
| **JSON Decode (`5,000` docs)** | **2.94 ms** (`145.6 MB/s`) | 2.25 ms (`190.5 MB/s`) | 8.03 ms (`53.3 MB/s`) | 4.91 ms (`87.2 MB/s`) | 15.00 ms (`28.5 MB/s`) |
| **HTTP/1.1 Loopback (`200` reqs)** | **31.25 ms** (`6,400 req/s`) | 28.39 ms (`7,045 req/s`) | 48.48 ms (`4,125 req/s`) | 110.28 ms (`1,814 req/s`) | 110.00 ms (`1,818 req/s`) |

### 4.2 Native Windows `x86_64` Stdlib Benchmarks (`benchmarks/run_stdlib_bench.py`)

Measured on **`Windows 2025Server` (`AMD64`, 2 logical CPUs, 8 GB RAM)** via [`benchmarks/run_stdlib_bench.py`](../../benchmarks/run_stdlib_bench.py) (**median of 3 runs** after 1 warmup, exact bit-for-bit stdout checksums verified across all languages, `spar check --strict` clean, default and `--sandbox` both verified) against `rustc 1.100.1 (-C opt-level=3)`, `go1.26.11 windows/amd64`, `gcc 15.2.0 (-O3)`, and `Python 3.12.10`. SparLang beats **Go on 7/7** and **Python on 7/7** workloads while compiling **20×–134× faster** than Rust/Go (`11×` faster than `gcc -O3`):

```powershell
python benchmarks\run_stdlib_bench.py --spar .\bin\spar.exe --runs 3 --json-out win_stdlib_bench_results.json
```

| Stdlib Workload | SparLang (PE32+) | SparLang (`--sandbox`) | Rust (`-C opt-level=3`) | Go (`1.26.11`) | C (`gcc -O3`) | Python (`3.12`) | Spar Peak RSS / Exe |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`std/math` (`200K × 7` ops, `0 allow`)** | **70.48 ms** | 69.59 ms | 21.30 ms | 82.73 ms | 18.92 ms | 139.50 ms | `2,908 KB` / `42.5 KB` |
| **`std/stats` (`25K × 5` OLS/Softmax)** | **25.05 ms** | 40.54 ms | 18.77 ms | 44.09 ms | — | 390.72 ms | `3,796 KB` / `102.5 KB` |
| **`std/time` (`50K` RFC 3339, `0 allow`)** | **36.79 ms** | 39.75 ms | 14.22 ms | 63.10 ms | — | 811.93 ms | `21,036 KB` / `38.0 KB` |
| **`std/regex` (`2K` lines × 3 pats NFA)** | **24.64 ms** *(fastest!)* | 30.19 ms | — | 28.89 ms | — | 47.11 ms | `4,580 KB` / `62.0 KB` |
| **`std/regex` ReDoS Probe (`(a+)+b`)** | **7.75 ms** *(fastest!)* | 9.04 ms | — | 12.27 ms | — | 1,494.91 ms *(193×)* | `3,032 KB` / `57.0 KB` |
| **`std/csv` (`5K` rows RFC 4180 + sort)** | **12.67 ms** *(fastest!)* | 13.69 ms | 18.71 ms | 15.01 ms | — | 53.08 ms | `6,672 KB` / `36.5 KB` |
| **`std/router` (`20K` HTTP/1.1 routes)** | **81.96 ms** | 83.03 ms | 32.14 ms | 86.16 ms | — | 326.88 ms | `3,072 KB` / `43.5 KB` |

### 4.3 Native Windows `x86_64` AI / ML Benchmarks (`benchmarks/run_ai_ml_bench.py`)

Measured on **`Windows 2025Server` (`AMD64`, 2 logical CPUs, 8 GB RAM)** via [`benchmarks/run_ai_ml_bench.py`](../../benchmarks/run_ai_ml_bench.py) (**median of 3 runs** after 1 warmup, exact bit-for-bit stdout checksums verified across up to 6 runtimes (all tested runtimes per workload), default and `--sandbox` both verified) against `rustc 1.100.1 (-C opt-level=3)`, `go1.26.11 windows/amd64`, `gcc 15.2.0 (-O3)`, `Python 3.12.10 + NumPy 2.5.5`, and `Pure Python 3.12.10`. SparLang beats **Python + NumPy on 7/7 workloads (`3.7×–14.6×` faster)** and **Pure Python on 7/7 workloads (`9.6×–103.9×` faster)** with zero C/OpenBLAS dependencies and `11–58 ms` cold compile times:

```powershell
python benchmarks\run_ai_ml_bench.py --spar .\bin\spar.exe --runs 3 --json-out win_ai_ml_bench_results.json
```

| AI / ML Workload | SparLang (PE32+) | Spar (`--sandbox`) | Rust (`-C opt-level=3`) | Go (`1.26.11`) | C (`gcc -O3`) | Python + NumPy (`2.5.5`) | Pure Python (`3.12`) | Spar vs NumPy |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Dense Tensor Matmul (`256×256×3`, `Tensor @`)** | **18.52 ms** *(fastest!)* | 20.15 ms | 20.13 ms | 35.00 ms | 26.42 ms | 141.40 ms | 1,923.96 ms | **7.6× faster** |
| **HNSW Vector Search (`1K × 32d`, `std/vec`)** | **37.79 ms** | 39.32 ms | 23.32 ms | 30.37 ms | — | 551.71 ms | 569.78 ms | **14.6× faster** |
| **K-Means++ (`1,500 × 16d × 8 × 15`, `std/ml`)** | **14.96 ms** | **11.86 ms** | 9.66 ms | 12.49 ms | — | 140.74 ms | 170.00 ms | **9.4× faster** |
| **LogReg + AdamW (`1K × 24 × 40`, `std/ml`)** | **12.43 ms** | 13.56 ms | 10.37 ms | 14.94 ms | — | 132.65 ms | 154.86 ms | **10.7× faster** |
| **2-Layer MLP + LoRA + DPO (`25` steps, `std/ml`)** | **27.52 ms** | 29.44 ms | 20.17 ms | 25.64 ms | — | 144.76 ms | 800.24 ms | **5.3× faster** |
| **4-Worker AllReduce + AdamW (`16K × 25`, `std/ml`)** | **43.04 ms** | 50.82 ms | 13.76 ms | 18.35 ms | — | 159.57 ms | 519.29 ms | **3.7× faster** |

---

## 5. Path 2 — Running SparLang with Linux Kernel `--sandbox` on Windows (WSL2)

If you need full Linux Landlock LSM + Seccomp-BPF `--sandbox` on Windows today, WSL2 runs SparLang's static ELF64 binaries at near-native speed:

```powershell
wsl --install -d Ubuntu-24.04
```

Inside Ubuntu 24.04 WSL2 (always clone into `~/spar`, not `/mnt/c/...`):

```bash
git clone https://github.com/sparlang/spar.git ~/spar && cd ~/spar
# Install the native x86_64 Linux v0.9.5 binary (a fresh clone only contains the Linux ARM64 bin/spar seed):
curl -fsSL https://raw.githubusercontent.com/sparlang/spar/main/scripts/install.sh | SPAR_VERSION=v0.9.5 bash
export PATH="$HOME/.local/bin:$PATH"
export SPAR_BIN="$(command -v spar)"
# Optional: verify native x86_64 3-stage bootstrap into bin/spar-x86_64 (never overwrite tracked Linux ARM64 bin/spar):
bash scripts/bootstrap_x86_64.sh "$SPAR_BIN" bin/spar-x86_64
# Verify live 5/5 Landlock + Seccomp --sandbox proof and full 110-suite gate (Python >= 3.10 + cryptography):
"$SPAR_BIN" build --sandbox examples/sandbox_proof.spar -o /tmp/sandbox_proof && /tmp/sandbox_proof
make check-principles && make test
```

---

## 6. Next Native Windows Horizons

| Next Milestone | Scope |
| :--- | :--- |
| **Authenticode Release Signing** | Sign published `spar-windows-x86_64.exe` & `spar-windows-arm64.exe` releases (e.g., Azure Trusted Signing / SignPath) for frictionless SmartScreen & Smart App Control experience. |
| **Native Windows ARM64 CI Hardware Runner** | Add live hardware execution & 3-stage `spar-windows-arm64.exe` fixed-point verification once `windows-11-arm` runners are enabled (cross-compilation, PE32+ `0xAA64` structure, `0 svc #0`, `x18` safety, & `libLLVM` disassembly are verified today via [`tests/test_windows_arm64.py`](../../tests/test_windows_arm64.py)). |
