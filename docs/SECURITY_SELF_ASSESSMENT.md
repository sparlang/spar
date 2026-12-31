# SparLang `v0.9.5` — Internal Pre-Audit Security Self-Assessment

> [!WARNING]
> **Not a Third-Party Audit:** This document records internal pre-release security testing performed by the SparLang maintainers prior to `v0.9.5`. It is **NOT** a substitute for an independent third-party security or cryptography audit. Do **not** use SparLang, `std/crypto`, `std/tls`, `std/quic`, or `--sandbox` in production or safety-critical systems until external audits are completed (see [`SECURITY.md`](../SECURITY.md)).

---

## 1. Scope & Methodology

Before publishing `v0.9.5`, we ran four automated internal security probes written in pure SparLang against the self-hosted compiler (`bin/spar`), runtime (`stage1/rt_*.spar`), cryptographic standard library (`std/crypto.spar`), and OS kernel confinement (`--sandbox`):

1. **Compiler (`stage1/`) Adversarial Input & Crash Fuzzer:** 38 structured hostile inputs (500-deep nesting, 64 KiB identifiers, 256 KiB strings, unterminated literals/comments, invalid UTF-8, NUL bytes, `INT64_MIN`/`INT64_MAX` extremes, table-capacity overflows >4,096 fields / >2,048 fns / >16,384 strings, cyclic/traversal `use`, ELF binary fed as source), 200 random byte-mutated `.spar` fuzz cases, and a 331-case truncated keyword/partial-declaration EOF sweep.
2. **Constant-Time Statistical Side-Channel Check (`dudect`-style Welch's t-test):** Interleaved randomized fixed-vs-random timing measurements (95th-percentile trimmed, threshold `|t| < 4.5`) across core `std/crypto.spar` primitives compiled with `--sandbox`.
3. **Runtime Memory Safety, Integer Overflow & Arena Soundness Probes:** `INT64_MIN / -1`, `INT64_MIN % -1`, unary `-INT64_MIN` (direct, parenthesized, and leaf-inlined), arithmetic overflow traps (`101`), division-by-zero (`102`), out-of-bounds sequence/bytes traps (`103`), dirty re-entered `arena` `bytes_new(0)` growth, arena exhaustion (`104`), `B10` oversized record return (`>4,096 B` -> `trap 103`), and `--strict-safety` `NaN`/`Inf` contract checks.
4. **Live OS Kernel `--sandbox` Escape & Capability Probes:** Direct & `O_NOFOLLOW` attempts to read `/proc/self/environ`, `/proc/1/cmdline`, `/etc/shadow`, `/etc/passwd`, `/etc/hosts`, `/tmp/../etc/*`, symlink escapes, `W^X` ELF segment verification, and compile-time `E0401`/`E0410` capability/path gates.

---

## 2. Defects Discovered Internally & Remediated Before `v0.9.5`

Every defect uncovered during our internal pre-audit was fixed, bootstrapped to an exact 3-stage fixed point, independently re-audited, and locked into permanent regression tests (`tests/test_seclab_hardening.spar`):

| ID | Severity | Finding Discovered | Fix Shipped in `v0.9.5` |
| :--- | :---: | :--- | :--- |
| **SL-01** | High | `allow fs.read("/tmp/../etc")` and relative `allow fs.read("../etc")` were not rejected during Linux Landlock prescan, letting Landlock resolve `..` outside `/tmp`. | Added decoded-string `validate_fs_scope_path` in `stage1/prover.spar` rejecting empty, relative, `..`-segment, NUL, and control-byte paths with `E0410` across all targets. |
| **SL-02** | High | Inside a dirty re-entered `arena`, `bytes_new(0)` allocated `24 B` while `_rt_bytes_push_grow` read `[b+24]` (`const bytes` check), causing an 8-byte OOB read and spurious `trap[103]`. | Allocated `cap + 32` and zeroed `[b+24]` in `stage1/rt_a64.spar`, `stage1/pe64.spar`, and `stage1/pe64_a64.spar` (`stage1/rt_x64.spar` already allocated `cap + 32`). |
| **SL-03** | High | Truncated 2-byte `fn` and 4-byte `pure` at EOF hit `trap[103]` inside `bin/spar check` (caught by mutation trial #24). | Added token-bounds & `fid < 0` guards across `stage1/prover.spar`, `stage1/codegen_a64.spar`, `stage1/codegen_x64.spar`, and `stage1/common.spar`; verified `0` crashes across 331 keyword/EOF cases + 200 fuzz mutations. |
| **SL-04** | Medium | AArch64 silently wrapped `INT64_MIN / -1` and unary `-INT64_MIN` (including parenthesized `(-a)` and leaf-inlined `neg(a)`), diverging from `x86_64`. | Added checked `trap[101]` guards for `INT64_MIN / -1` and unary `-INT64_MIN` (general + AArch64 fast-path + `x86_64`), keeping `INT64_MIN % -1 == 0`. |
| **SL-05** | Medium | Declaring >4,096 record fields silently truncated fields; quoted/leading-`/` `use` paths silently returned `OK`. | Added explicit `E0112` table-capacity error and `E0801` malformed `use` rejection in `stage1/lower.spar`. |
| **ISSUE-144** | High | On macOS XNU, nested `--sandbox` binaries with scoped `allow fs.read("/dir")` / `allow proc(...)` skipped `_sandbox_init` via generic `_sandbox_check` probes, allowing inheritance of broader parent Seatbelt rights. | Restricted `_sandbox_check` nesting bypass strictly to unscoped binaries (`rcnt == 0 and pcnt == 0`) in `stage1/macho.spar`; scoped macOS `--sandbox` binaries now always call `_sandbox_init` and fail closed (`_exit(126)`) on error. |

---

## 3. Constant-Time Timing Measurements (`dudect`-Style Welch's t-Test Across 3 OSes)

Measured live on **3 operating systems & CPU microarchitectures** (`--sandbox` standalone binaries, randomized interleaved fixed-vs-random pairs, 95th-percentile trimmed, threshold `|t| < 4.5`):

### 3A. 3-OS Cross-Platform Summary (`|t| << 4.5` on Every Primitive)

| Primitive | Linux ARM64 (GB10) `\|t\|` | Apple Silicon macOS (M5 Pro) `\|t\|` | Windows 11 `x86_64` (Core Ultra 9 185H) `\|t\|` | Result (`\|t\| < 4.5`) |
| :--- | ---: | ---: | ---: | :---: |
| `ct_eq_bytes` (64 B) | **1.73** | **0.79** | **0.01** | **3/3 PASS** |
| `aes256_gcm_decrypt` (bad tag) | **0.23** | **0.43** | **0.93** | **3/3 PASS** |
| `aes256_gcm` (zero vs rand / valid vs bad) | **0.02** | **0.02** *(zero vs rand)* | **0.46** *(encrypt)* | **3/3 PASS** |
| `x25519` | **0.97** | **1.10** | **0.35** | **3/3 PASS** |
| `ecdh_p384_shared_secret` | **1.11** | **2.68** | **0.03** | **3/3 PASS** |
| `ml_kem_1024_decaps` | **1.75** | **0.89** | **1.14** | **3/3 PASS** |
| **Max `\|t\|` across tested primitives** | **`1.75`** | **`2.68`** | **`1.14`** | **ALL PASS** |

### 3B. Detailed Linux AArch64 (GB10) Per-Class Breakdown

| Primitive & Test Classes | Trimmed Samples | Mean Class 0 (ns) | Mean Class 1 (ns) | Welch `\|t\|` | Result |
| :--- | :---: | ---: | ---: | ---: | :---: |
| `ct_eq_bytes` (64 B): equal vs diff@byte0 | 1,924 / 1,916 | 39.79 | 39.77 | **1.73** | PASS |
| `aes256_gcm_decrypt` (64 B): bad_tag@0 vs bad_tag@15 | 1,906 / 1,896 | 104,415.47 | 104,411.79 | **0.23** | PASS |
| `aes256_gcm_decrypt` (0 B): valid_tag vs bad_tag@0 | 1,896 / 1,905 | 102,863.66 | 102,863.90 | **0.02** | PASS |
| `x25519`: all-zero scalar vs high-Hamming random | 1,905 / 1,900 | 100,500.65 | 100,510.09 | **0.97** | PASS |
| `ecdh_p384_shared_secret`: low-Hamming vs random | 189 / 192 | 9,413,038.76 | 9,413,898.31 | **1.11** | PASS |
| `ml_kem_1024_decaps`: valid ct vs invalid ct (FO reject) | 477 / 474 | 538,211.86 | 537,696.36 | **1.75** | PASS |
| `hmac_sha256` + `ct_eq_bytes`: valid vs diff@byte0 | 1,907 / 1,915 | 1,939.32 | 1,930.00 | **0.82** | PASS |
| `hmac_sha512` + `ct_eq_bytes`: valid vs diff@byte0 | 1,899 / 1,903 | 8,224.63 | 8,220.50 | **0.27** | PASS |

> [!NOTE]
> `aes256_gcm_decrypt` uses a 100% table-free algebraic GF(2^8) S-box (`std/crypto.spar`) and verify-then-decrypt (tag verification is constant-time; plaintext decryption runs only if the public authentication tag succeeds). Timing tests on individual host CPUs do not prove microarchitectural or power/EM side-channel immunity — independent external hardware side-channel review remains a pre-`v1.0` requirement.

---

## 4. Known Pre-1.0 Limitations (Transparently Documented)

- **Bitwise Shift Counts:** Runtime shifts (`<<`, `>>`) currently use hardware mod-64 masking (`lslv`/`asrv` on AArch64, `shl`/`sar` on `x86_64`) rather than trapping on shift counts `< 0` or `>= 64`.
- **Unbounded Recursion:** Deep recursion terminates via the OS stack guard page (`SIGSEGV`) rather than a software stack-depth trap (standard for native AOT compilers).
- **Default vs `--strict-safety` Float Contracts:** Under default compilation, IEEE-754 `NaN != 0.0` evaluates true; compile with `--strict-safety` to reject NaN-unsafe float contracts at compile time (`W1010`).
- **External Audits Pending:** Independent third-party cryptography, compiler/ABI fuzzing, and OS sandbox escape audits have not yet been performed (tracked in [`SECURITY.md`](../SECURITY.md)).

---

## 5. Reproduce Locally in 5 Seconds

**Linux & macOS** (from the repository root; on macOS or Linux `x86_64`, install native `spar` first and run `export SPAR_BIN="$(command -v spar)"`; on Linux ARM64 you may use `./bin/spar`):

```bash
export SPAR_BIN="${SPAR_BIN:-$(command -v spar || echo ./bin/spar)}"

# 1. Run the live 5/5 POSIX OS kernel --sandbox denial proof (zero Python/Node/Docker)
"$SPAR_BIN" build --sandbox examples/sandbox_proof.spar -o /tmp/sandbox_proof && /tmp/sandbox_proof

# 2. Run the SL-01..SL-05 compiler/runtime hardening regression suite
"$SPAR_BIN" build --sandbox --strict-safety --strict-taint tests/test_seclab_hardening.spar -o /tmp/test_seclab && /tmp/test_seclab

# 3. Verify compiler binary purity, 5-platform floors & W^X in ~75 ms (pure SparLang)
make check-principles-spar
```

**Windows (PowerShell, from the repository root):**

```powershell
$env:SPAR_BIN = (Get-Command spar.exe).Source

# 1. Verify native 3-layer Windows kernel --sandbox (Job Objects + Mitigations + Low IL)
& $env:SPAR_BIN build --sandbox examples\hello.spar -o "$env:TEMP\hello_sandbox.exe"
if ($LASTEXITCODE -ne 0) { throw "Build failed" }
& "$env:TEMP\hello_sandbox.exe"

# 2. Run the SL-01..SL-05 compiler/runtime hardening regression suite
& $env:SPAR_BIN build --sandbox --strict-safety --strict-taint tests\test_seclab_hardening.spar -o "$env:TEMP\test_seclab.exe"
if ($LASTEXITCODE -ne 0) { throw "Build failed" }
& "$env:TEMP\test_seclab.exe"
```
