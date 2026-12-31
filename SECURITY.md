# Security Policy

**SparLang** treats security as a compiler- and kernel-enforced invariant — not an optional library add-on. This document summarizes SparLang's supported security boundary across all 5 native platforms + `wasm32`, how to report vulnerabilities privately, and how to verify signed releases.

---

## Supported Versions

| Version | Supported | Release Provenance |
| :--- | :---: | :--- |
| **`v0.9.x`** (`main`) | Yes | `SHA256SUMS.txt` + 3-stage bit-for-bit fixed-point reproducible builds |
| `< v0.9.0` | No | Upgrade to latest `v0.9.x` release |

---

## Supported Security Boundary & Hard Guarantees

| Security Control | Enforcement Mechanism | Guarantee |
| :--- | :--- | :--- |
| **Zero Ambient Authority** | Static transitive call-graph effect checker (`E0401`, `E0402`, `E0406`, `E0409`, `E0410`, `E0412`) | Files default to `0 allow`; modules imported via `use ... allow ...` cannot escalate capabilities; lexical `scope allow(...)` narrows privileges; `--max-allow=<csv>` caps builds at CI time. |
| **Compile-Time Taint & Safety** | `--strict-taint` (`Tainted<str>`/`Tainted<bytes>`, `E0413`) + `--strict-safety` (`W1010`) + `@proved` (`E0606`) | Tracks untrusted external inputs across boundaries at compile time and enforces checked arithmetic, bounded arenas, and zero-trap proofs (`K0000`). |
| **Native Kernel Sandboxing (`--sandbox`)** | **Linux (ARM64 & `x86_64`):** Landlock LSM + Seccomp-BPF (`Seccomp: 2`)<br>**Apple Silicon macOS:** Deny-default Darwin Seatbelt SBPL (`sandbox_init`)<br>**Windows (`x86_64` & ARM64):** 3-Layer Kernel Sandbox (Job Objects + Process Mitigation Policies + Irrevocable Token Privilege Removal & Low IL + anti-junction `*W` path confinement + AppContainer SIDs) | Enforces path-scoped `fs.read`/`fs.write`, network, and subprocess allowlists **before `main` runs**. Fails closed on any invalid scoped path (`E0410`) or OS sandbox setup error. |
| **Capability-Attenuated Subprocesses** | `allow proc("/exact/path")` + `proc_exec_env` + `prlimit64` / Job Objects + inherited sandbox | `argv`-only execution with allowlisted `envp` and compiled exact-path allowlists (`-EACCES` otherwise). |
| **Secret Memory Protection** | `Secret<T>` + `mlock` / `VirtualLock` + volatile zeroization + `E0407` | Pins secret pages, scrubs via volatile memory barriers, and blocks compile-time leaks to stdout, logs, strings, or non-`Secret` conversions. |
| **Post-Quantum & Crypto Governance** | `--strict-pqc` (`E0408`) + CycloneDX 1.6 CBOM (`spar inspect --cbom`) | Pure-SparLang FIPS 203 `ML-KEM-768`/`ML-KEM-1024`, FIPS 204 `ML-DSA-65`/`ML-DSA-87`, and FIPS 205 `SLH-DSA-SHA2-256f`; `--strict-pqc` rejects classical-only key exchange. *(Note: primitives pass NIST test vectors and independent Red-Team audits, but have not yet undergone third-party NIST CMVP / FIPS 140-3 lab certification.)* |
| **Live TLS 1.3 & QUIC Hybrid PQC** | `std/tls` + `std/quic` + `std/x509` + `std/https` + `std/mesh` | Live RFC 8446 TLS 1.3 `0x11EC` Hybrid PQC (`X25519+ML-KEM-768` / `ML-KEM-1024`) with full RFC 5280/6125 DER/PEM CA chain, expiry, EKU, and SAN verification using OS system CA roots. |
| **Generational Arena & Provenance** | `std/gen_arena` + `std/provenance` + `std/trace` | ABA-safe generational handles for deterministic zero-GC memory safety, plus BLAKE3 / ML-DSA-87 signed provenance manifests and `.spartrace` audit trails. |
| **Strict Pure Core (`0 allow`) & Linear-Time Regex** | `std/{path,json,test,math,time,mem,fixed,dfa,net_wire,codec}` (`0 allow`) & NFA `std/regex` (`allow alloc`) | Zero-`allow` pure modules (including compiled DFAs in `std/dfa`), RFC 8259 strict JSON, and linear-time Thompson NFA `std/regex` (`allow alloc`) immune to ReDoS backtracking. |
| **Binary Hardening & Reproducibility** | Direct native ELF64 / Mach-O 64 / PE32+ / Wasm32 emitters + 3-stage bit-for-bit fixed point | Strict page-aligned `W^X` (`0` `RWE` segments), zero `libc` on Linux, `libSystem`-only + SHA-256 `LC_CODE_SIGNATURE` on macOS, zero-CRT + ASLR/DEP (`0x8160`) on Windows, 0-import pure compute on `wasm32`. |

---

## Reporting a Vulnerability Privately

**Please do NOT open a public GitHub issue or publish exploit details before a fix is coordinated.**

To report a security vulnerability in the SparLang compiler, runtime, sandbox, or standard library:

1. **Preferred — GitHub Private Vulnerability Reporting:** Submit a private report via **Security → Advisories → Report a vulnerability** on this repository.
2. **Include in your report:**
   - A minimal `.spar` reproducer and the exact CLI flags used (e.g., `--sandbox`, `--strict-taint`, `--strict-pqc`, `--target=...`).
   - Target OS, CPU architecture, and compiler version/SHA-256 (`spar --version` and `sha256sum bin/spar`).
   - Expected security behavior vs. observed behavior, plus impact assessment.

### Response Process
- We aim to acknowledge private reports within **72 hours** and provide an initial triage and remediation plan promptly.
- Every confirmed vulnerability is fixed, audited by an independent Red-Team pass to ensure no bypass remains, and locked down with a permanent regression test before disclosure.

---

## Pre-1.0 Security-Lab Audit Roadmap

> [!WARNING]
> **Pre-1.0 Preview Status:** SparLang `v0.9.5` is a pre-1.0 preview release intended for research, evaluation, and experimentation. Do **not** deploy SparLang, `std/crypto`, `std/tls`, `std/quic`, or `--sandbox` in production or safety-critical systems until independent external security-lab audits below are completed and published.

While `v0.9.5` passes an exact 3-stage self-hosted fixed-point bootstrap, `105` registered test suites (`3,267+` passing checks on the full Linux ARM64 run; `91` eligible suites / `2,673` checks on Apple Silicon macOS with Linux-only suites skipped), NIST/Wycheproof/RFC known-answer test vectors, and internal adversarial reviews, **self-auditing is never a substitute for independent external review**. Before any `v1.0` production sign-off, SparLang requires four external verification tracks:

1. **Independent Third-Party Cryptography Audit**
   - Constant-time execution and hardware timing-side-channel verification (`dudect` / cycle-counter statistical testing on ARM64 and `x86_64`) across `ML-KEM-768`/`1024`, `ML-DSA-65`/`87`, `SLH-DSA-SHA2-256f`, `X25519`, `Ed25519`, `P-256`/`P-384`, `AES-GCM`, and `(X)ChaCha20-Poly1305`.
   - CSPRNG seeding, nonce/hedged-signing hygiene, fault-injection resilience, and full `std/tls` (RFC 8446) / `std/quic` (RFC 9000/9001) / `std/x509` state-machine adversarial review.
2. **Compiler & Runtime Security Audit**
   - Continuous structure-aware differential fuzzing of the `stage1/` lexer, parser, interval prover, capability checker, and native/Wasm code generators (`stage1/*.spar`).
   - Exhaustive compiler table-bounds, integer-overflow, and cross-ABI calling-convention fuzzing across AAPCS64 (Linux), SysV AMD64 (Linux), Darwin ARM64 (macOS), and Win64 (`x86_64` & ARM64).
   - Formal and manual lifetime-soundness review of scoped `arena`, `std/gen_arena`, `Secret<T>` zeroization/pinning, and multi-core `parallel {}` / `Chan` memory ordering.
3. **OS Sandbox Escape Audit**
   - External kernel-security review of synthesized Linux Landlock LSM + Seccomp-BPF bytecode, macOS Darwin Seatbelt SBPL profiles, and Windows 3-Layer Job Objects + Process Mitigation Policies + Low Integrity / AppContainer / NTFS-DACL confinement.
   - Deep adversarial testing of `io_uring`, worker-pool thread inheritance, `O_NOFOLLOW` / `GetFinalPathNameByHandleW` symlink/junction TOCTOU boundaries, and nested `--sandbox` subprocesses (`allow proc(...)`).
4. **Reproducible Builds & Supply-Chain Attestation**
   - Clean-room multi-OS CI rebuilds verifying bit-for-bit reproducibility of all 5 native compiler binaries and signed provenance attestations.

**Call for Security Researchers & Independent Audit Labs:** Constructive external scrutiny, fuzz harnesses, timing side-channel reports, and sandbox-escape PoCs are warmly welcomed via GitHub Private Vulnerability Reporting above.
