# Spar Historical Internal Engineering & Security Audit Archive (`ba6a75a`)

> [!NOTE]
> **Historical Pre-Modularization Archive:** This document preserves internal Rounds 1–9 engineering & security audit notes recorded at historical commit `ba6a75a` (prior to the 15-file `stage1/` modularization, 43-module stdlib expansion, and 105-suite verification gate). Line-number citations below refer to the monolithic `stage1/spar1.spar` (`43,180 LOC`) and `std/*.spar` snapshots at `ba6a75a` / `1427370` and are retained as plain historical references.
>
> For current **`v0.9.5`** pre-audit security testing (`SL-01..SL-05`, 3-OS constant-time timing checks, and known limitations), see **[Internal Pre-Audit Security Self-Assessment](SECURITY_SELF_ASSESSMENT.md)** and **[SECURITY.md](../SECURITY.md)**.

## Historical Pre-Modularization Snapshot (`ba6a75a`, Rounds 1–9 Complete)

**Historical Snapshot Date:** 2026-12-09 (Rounds 1–4 P0/P1/P2 Hardening + **Rounds 5–9 Independent Red-Team Audits Complete**)  
**Historical Verified Compiler (`ba6a75a`):** `bin/spar` (`1,661,672 B` static `W^X` AArch64 ELF64, 3-stage fixed point `sha256 = 50e9aef075a71b5b32f756892d1799b7684309acf1c52dea5c553f7d4742beaf`, minimal hello **680 B** AArch64 / **568 B** `x86_64`), built from monolithic `stage1/spar1.spar` (**43,180 LOC**, `st[0..450]` used / `451..511` free, `tbl[0..969151]` used / `969152..1048575` free).  
**Historical Scope at `ba6a75a`:** Self-hosted 3-target compiler (AArch64 ELF64, `--target=x86_64` **36/36 PASS** with `0` invalid `libLLVM-18.so` insns, `--target=macos-arm64` **36/36 PASS** with `0` invalid ARM64 insns / `0` raw `svc #0` / bit-exact SHA-256 `LC_CODE_SIGNATURE` / ONLY `/usr/lib/libSystem.B.dylib` / fail-closed `--sandbox`), all **25 zero-C standard library modules** ([std/](../std)), all **15 CLI modes**, and all **10 showcase examples** ([examples/](../examples)).  
**Historical Master Gate ([run_all_comprehensive.py](../tests/run_all_comprehensive.py) at `ba6a75a`):** **12 suites, 269 total cases — `268 PASS / 1 legacy compat probe / 0 FAIL` (`32.77 s`)** *(expanded to 105 registered suites in `v0.9.5`)*.  
**Historical ARM64 Linux 7-Language Benchmarks (`ba6a75a`, median of 5):** Cold compile **`0.84 ms`**, 4-stage compute **`16.86 ms`**, JSON parse **`3.26 ms`** inner / **`10.24 ms`** E2E (RFC 8259+3629 single-pass pure `std/json`), 50K arena **`28.36 ms`** (`13.95 ms` P-core) @ **`192 KB` RSS**, HTTP **`11.45 ms`** @ **`256 KB` RSS**, Hello **`680 B`** (`0.19 ms`).

### Historical 12-Suite Verification Gate (`ba6a75a`)

| # | Suite | Test File | Passed (`[PASS]`) | Legacy Compat (`[AUDIT_HOLE]`) | Failures (`[FAIL]`) | Total Cases |
| ---: | --- | --- | ---: | ---: | ---: | ---: |
| 1 | `core_regression_81` | [run_tests.py](../tests/run_tests.py) | 81 | 0 | 0 | 81 |
| 2 | `stdlib_all_packages` | [test_stdlib_all_packages.py](../tests/test_stdlib_all_packages.py) | 35 | 1 | 0 | 36 |
| 3 | `stress_and_pressure` | [test_stress_and_pressure.py](../tests/test_stress_and_pressure.py) | 15 | 0 | 0 | 15 |
| 4 | `security_adversarial` | [test_security_adversarial.py](../tests/test_security_adversarial.py) | 22 | 0 | 0 | 22 |
| 5 | `compiler_cli_x64` | [test_compiler_cli_x64.py](../tests/test_compiler_cli_x64.py) | 55 | 0 | 0 | 55 |
| 6 | `interlinked_pipelines` | [test_interlinked_pipelines.py](../tests/test_interlinked_pipelines.py) | 3 | 0 | 0 | 3 |
| 7 | `cross_package_interop` | [test_cross_package_interop.py](../tests/test_cross_package_interop.py) | 7 | 0 | 0 | 7 |
| 8 | `track2_net_crypto_pki` | [test_track2_net_crypto_pki.py](../tests/test_track2_net_crypto_pki.py) | 17 | 0 | 0 | 17 |
| 9 | `track3_arena_perf` | [test_track3_arena_perf.py](../tests/test_track3_arena_perf.py) | 11 | 0 | 0 | 11 |
| 10 | `track4_macos_check_guide` | [test_track4_macos_check_guide.py](../tests/test_track4_macos_check_guide.py) | 8 | 0 | 0 | 8 |
| 11 | `horizon_pqc_prover_sim` | [test_horizon_pqc_prover_sim.py](../tests/test_horizon_pqc_prover_sim.py) | 8 | 0 | 0 | 8 |
| 12 | `cross_platform_matrix` | [test_cross_platform_matrix.py](../tests/test_cross_platform_matrix.py) | 6 | 0 | 0 | 6 |
| | **TOTAL (`32.77 s`)** | **12 suites** | **268** | **1** | **0** | **269** |

### Rounds 5–9 Independent Red-Team Summary (**130 Additional Findings Closed**)

| Round | Commit | Scope Audited & Hardened | Findings Closed | Gate Result |
| :---: | :---: | --- | ---: | --- |
| **Round 5** | `6fb536c` | **Track 2 (Public HTTPS, DNS, X.509 PKI & Live `0x11EC` Hybrid PQC):** `tcp_read_into`, `udp_exchange_ipv4` (`MSG_TRUNC`), `clock_unix_sec()`, `std/dns`, `std/x509` (112 system root CAs, bounded DFS, SAN/EKU), `std/https`, `std/tls` live `0x11EC` + HRR + 6-scheme `CertificateVerify`, `ecdsa_p384`/`rsa_pss`/`rsa_pkcs1v15`. | **32** | 8 suites: `234 PASS / 1 compat / 0 FAIL` |
| **Round 6** | `e87c35b` | **Tracks 1, 3 & 4 (`arena`, AArch64 Optimizer, `macos-arm64`, `spar check`/`guide`/MCP, `x86_64` Self-Host):** Bump-reclaim `arena` (`trap 104`, bit-63 tag, escape promotion), scalar optimizer (`x26`, Granlund-Montgomery div/mod), Mach-O 64 emitter (`SG_READ_ONLY`, SHA-256 `LC_CODE_SIGNATURE`), `spar check --format=agent` + `--max-allow` (`E0409`), `spar guide`, `tools/spar_mcp.spar`. | **32** | 10 suites: `253 PASS / 1 compat / 0 FAIL` |
| **Round 7** | `2c2b0fd` | **Horizon A & B (`ML-DSA-65`, `std/provenance`, Static Interval Prover, `spar sim --runs`):** Pure-Spar NIST FIPS 204 `ML-DSA-65` (Solinas mod-`q`, zeroization, branchless `MakeHint`), `std/provenance` (`.sparprov.json`), Static `[min, max]` Interval Prover (`E0604`/`E0605`), `spar sim --runs=N --fault-rate=R --view`, expanded CycloneDX `--cbom` & `--strict-pqc`. | **27** | 11 suites: `261 PASS / 1 compat / 0 FAIL` |
| **Round 8** | `374b9be` | **Multi-Platform 36/36 Parity (`x86_64` + `macos-arm64`) & Bring-Up Kit:** `x86_64` Maps/`Tensor`/12B `epoll`/`parallel`/`par_map` (36/36 PASS, 0 invalid `libLLVM-18.so` insns), `macos-arm64` full Darwin runtime (`___error`, BSD sockets, `kqueue`, `fork`/`execve`, `pthread`, `mlock`, 36/36 PASS, 0 raw `svc #0`), Suite 12 & zero-Xcode bootstrap scripts. | **26** | 12 suites: `267 PASS / 1 compat / 0 FAIL` |
| **Round 9** | `ba6a75a` | **Single-Pass Pure `std/json` (RFC 8259+3629) & AArch64 Scalar/32-Core Speedups:** Zero-`allow` streaming JSON object scanner (negative-cursor & `JsonKey` bounds guards), 32-core `par_map`/`Tensor` scaling with OOM/clone fallbacks, 9th callee-saved reg `x27`, mode-7 leaf detection, 64B unrolled arena zero-fill, `_rt_arena_alloc_raw` (`st[450]`). | **13** | **12 suites: `268 PASS / 1 compat / 0 FAIL` (`32.77 s`)** |

> *The historical Round 1–4 audit archive below is preserved verbatim for traceability (with all repository links converted to GitHub-clickable relative paths).*

---

## Historical Round 1–4 Audit Archive (2026-12-08)

**Audit Date:** 2026-12-08 (Round-1 Baseline + Round-2 P0 Red-Team + Round-3 P1 Red-Team + **Round-4 P2 Architectural Red-Team & Hardening**)  
**Baseline Audited Commit:** `1427370` -> **Post-P0+P1+P2 & Round-4 Hardening Build:** `bin/spar` `1,249,624 B` (3-stage fixed point `c8a7c8798d0532eaa538e929c219431b1857ecd778e876e22bfe02b24795d7dc`, minimal hello **680 B** AArch64 / **568 B** `x86_64`)  
**Audited Scope (Round 1–4):** Self-hosted compiler ([spar1.spar](../stage1/spar1.spar), 29,419 LOC), all 21 zero-C standard library modules ([std/*.spar](../std)), all 13 CLI modes, `--target=x86_64` backend (including Landlock LSM), and all 10 showcase examples ([examples/*.spar](../examples)).  
**Verification Method (Round 1–4):** 4-track Round-1 audit -> P0 + Round-2 Red-Team -> P1 + Round-3 Red-Team -> **P2 Architectural Sprint + 2-track Independent Round-4 Red-Team Re-Audit & Hardening** -> **7 automated suites (218 cases: `217 PASS`, `1` deliberate legacy compat `[AUDIT_HOLE]`, `0 FAIL`, `14.71 s`)** via [run_all_comprehensive.py](../tests/run_all_comprehensive.py).

---

## 0. Round-4 Independent Red-Team Re-Audit & P2 Architectural Remediation Scorecard

Every P2 architectural deliverable underwent an independent 2-track adversarial Round-4 Red-Team Re-Audit (Stdlib `http`/`tls`/`kv`/`mesh` + Compiler & `x86_64` ISA/Syscall/Seccomp/Landlock), uncovering and closing concrete critical/high edge cases (`std/kv` `compact()` `exit(103)` on >61 B entries, mid-log WAL corruption skipping, `str_slice` non-NUL path overread across all file/rename syscalls, `B10` shallow copy of nested `record`/`choice` fields, pure `allow stdout` `--sandbox` `SIGSYS` on string/`err_json` `mmap`, RFC 9112 `CL+TE`/HTTP 1.0/trailing-garbage smuggling, `timeout_ms == 0` Linux infinite-blocking footgun, `std/tls` missing timeouts & 128 KiB silent truncation, `std/mesh` empty-chunk HMAC amplification, `EINTR` retries, and `x86_64` sibling method calls + negative-cap `mmap` guards).

| P2 Area | Round-1 Status | Round-4 Red-Team Verdict & Final Hardening | Current Status |
| --- | --- | --- | --- |
| **`B10` (`CMP-02`) Safe `record`/`choice` Returns (AArch64 + `x86_64`)** | CRITICAL | Zero-syscall atomic `.bss` return ring (`a64_ldaxr`/`stlxr` & `lock xadd`) + Round-4 **deep recursive copy** of nested `record`/`choice` pointer fields, fail-closed `trap(103)` on `> 4096 B`, and full zeroing of unit/small choice variants. | **CLOSED** (`B10 [PASS]`) |
| **`CMP-07` Call-Site Arity (`E0311`) & Arg Type (`E0301`)** | HIGH | Enforced across top-level calls, methods, sibling methods, and module calls on both AArch64 and `x86_64` (immediately caught a real 4-arg bug in `Interop 5`!); Round-4 fixed `skip_nl` before return type and added `x64_parse_primary` sibling calls + `E0503`. | **CLOSED** (`B14 [PASS]`) |
| **Zero-Libc Durable Storage, Timeouts, `MSG_NOSIGNAL` & Seccomp** | HIGH | Added `fs_append_file` (`O_APPEND`+`fdatasync`), `fs_write_file_sync`, `fs_rename`, `tcp_set_timeout`, and `MSG_NOSIGNAL` (`SYS_sendto`) on both AArch64 & `x86_64`; Round-4 added bounded `\0`-terminated stack path copy + embedded-NUL `-22` guard, `EINTR` retry loops, `timeout_ms < 0` -> `-22`, `SYS_mmap` for sandboxed strings/`err_json`, `allow stderr`, and tightened `SYS_clone`/`SYS_futex`. | **CLOSED** (`B15 [PASS]`) |
| **`B13` `--target=x86_64` Parity & Fail-Closed Landlock LSM** | HIGH | Ported M9–M16 runtimes (`bytes_*`, `ints_*`, `seq_new`/`push`, `rand_bytes`, `tcp_*`, durable `fs_*`, real `env_get`/`err_json`, `str_byte` trap 103, `Secret`, `mmap_readonly`, `B10`) + **fail-closed `x86_64` Landlock LSM (`444`/`445`/`446`)**; `examples/sandboxed_ai_agent.spar --target=x86_64 --sandbox` builds cleanly (`301,720 B` static `W^X` ELF64, minimal hello still **568 B**). | **CLOSED** (`B13 [PASS]`) |
| **`std/http.spar` & `std/tls.spar` RFC 9112 Transport + Timeouts** | HIGH | Case-insensitive headers, earliest `\r\n\r\n`/`\n\n` boundary, O(N) streaming RFC 9112 `Transfer-Encoding: chunked`, strict `Content-Length` + premature-EOF, 4 MiB dynamic buffer, `204`/`304` 0 ms handling, `CL+TE`/HTTP 1.0/trailing-garbage/obs-fold/bare-`\r` anti-smuggling, `timeout_ms <= 0` rejection, and mandatory 30 s + configurable timeouts + 4 MiB cap in `std/tls.spar`. | **CLOSED** (`Interop 7`) |
| **`std/kv.spar` O(1) Atomic WAL, Compaction & Hash Index** | HIGH | O(1) `fs_append_file` WAL, atomic `data.sst.tmp`->`fs_rename` & `wal.log.tmp`->`fs_rename` compaction, O(1) FNV-1a open-addressed index (~0.13 µs/lookup); Round-4 fixed `compact()` exact pre-allocation (640 B+ values), mid-log tail truncation, strict hex validation, clean `open()` rollback, `kv_open() KvStore ! str`, and fail-closed `wal_dirty`. | **CLOSED** (`Interop 7`) |
| **`std/mesh.spar` Authenticated `SPMS` v2 + Timeouts** | HIGH | HMAC-SHA256 `SPMS` v2 (`ver=2`, constant-time 32B MAC over header+payload, v1 downgrade rejected), authenticated chunked TCP transfer, and `tcp_set_timeout` helpers; Round-4 rejected `timeout_ms <= 0`, empty-chunk amplification (`num_chunks > total`/`clen == 0`), out-of-range `seq_id`, non-zero `flags`/ACK payload, and v1 pre-alloc invalid `kind`. | **CLOSED** (`Interop 7`) |

**Remaining Tracked `[AUDIT_HOLE]` Probe (`1` across 218 cases — deliberate compat):**
1. **`std/crypto` backward-compat probe:** Legacy `x25519(priv, u=0)` & `hex_to_bytes("0x1234")` preserved for ABI compatibility (`x25519_checked` enforces RFC 7748 all-zero rejection).
2. **Post-P2 Completed Roadmap Items:** Unpinned TLS CA root store + `0x11EC` hybrid handshake wiring, DNS resolver, real `arena` bump-free lifecycle, `--target=macos-arm64`, trimmed `spar guide` + standalone `tools/spar_mcp.spar`, and compiler-integrated `spar check --format=agent`.

---

## 0A. Round-3 Independent Red-Team Re-Audit & P1 Remediation Scorecard

Every P1 fix underwent an independent adversarial Round-3 Red-Team Re-Audit, and every subtle gap uncovered (`B05` generics inside interpolated strings, `--sandbox` cache poisoning, `spar fmt` `Box<int>`/`A<B<C<int>>>`/comparison adjacency, `spar doc --json` `proc_bins`/`ffi_libs`, `--prove` `proc` exclusion, `EINTR`/`EIO` writes, `std/cli` `cli_pos_arg` deterministic parsing, `std/vec` `[1e-200, 0]`/`[5e-324, 0]` cosine & `±Inf`, `std/fs` NUL rejection, `std/view` mismatched-shape `NaN`, `std/trace` seek-index frame-boundary check & depth>64 spans, `std/json` `\u0000` consistency) was closed and verified live.

| P1 Area | Round-1 Status | Round-3 Red-Team Verdict & Final Hardening | Current Status |
| --- | --- | --- | --- |
| **`fs_write_file` (`0o644`) & `EINTR`/`EIO` (`B13`)** | HIGH | Non-executable `0o644` across `std/fs`, `std/trace`, `--cbom`, `view --html`, `fmt -w`, `ir --out`, `test --cached`; `EINTR` retry + `EIO` on 0-write + `E0407` Secret check. | **CLOSED** (`22/22` sec) |
| **`sv_render_html` XSS/OOB & `sv_render_json` (`B11`/`B12`)** | HIGH | **SOLID** — All 5 HTML chars escaped in `in_path` & frames; OOB `tlen` & `idx_off` guarded; valid RFC 8259 JSON (`null` for `NaN`/`Inf`, exact floats up to `1e308`, `\u00xx` controls). | **CLOSED** |
| **`spar doc` (`B12`), `spar inspect` (`B01`), `spar ir` (`B04`)** | CRITICAL/HIGH | `doc --json` reports `proc`/`ffi`/`proc_bins`/`ffi_libs`; `inspect` widened to 512 KB + accurate `Secret`/`Tensor`/`Result`/`T?`; `ir --out` len-9 `_spar_run` + 512 KB + `0o644`. | **CLOSED** |
| **`spar fmt` (`B02`), `spar test --cached` (`B03`), `spar repl` (`B05`)** | CRITICAL/HIGH | `fmt` preserves `<T>`, `use std/x`, `Box<int>` indent, `A<B<C<int>>>`, `foo(a < b, c > (d + 1))`; `test --cached` compiles first & isolates `--sandbox`/`--strip-view`; `repl` & compiler lower `<T>` even inside `"{id<int>(777)}"`! | **CLOSED** |
| **`--strip-view` (`B11`), `--prove` (`B06`), `elif`/`record` caps, PID temps** | HIGH | `--strip-view` scoped strictly to 10 `std/view` fns; `--prove` runs on `--target=x86_64`, supports 3-param contracts, excludes `proc`; 256-`elif` & 2,048-record table; `/tmp/spar_*_<pid>.bin` + `clone() < 0` check. | **CLOSED** |
| **Core Stdlib (`json`, `path`, `test`, `log`, `cli`, `fs`, `view`, `trace`)** | HIGH/MED | Zero-`allow` UTF-8 `\uXXXX` + surrogates + `\b`/`\f` + `INT64_MIN` + trailing-garbage & `\u0000` rejection (`json`); `path`/`test`/`log` **SOLID**; deterministic `cli_pos_arg` + `cli_pos_arg_skip`; NUL-guarded `fs`; NaN/shape-guarded `view`; frame-aligned seek-index `trace`. | **CLOSED** |
| **AI & Data Stdlib (`table`, `vec`)** | CRITICAL/HIGH | RFC-4180 quoted CSV + exact `INT64_MIN` (`table` **SOLID**); exact subnormal/underflow-safe cosine + `±Inf`/`NaN` guard + `tensor_free` (`vec`). | **CLOSED** |

**Remaining Open P2/Architectural Backlog (`3` tracked `[AUDIT_HOLE]` probes across 215 cases):**
1. **`B10` (P2 Compiler):** Returning stack-allocated `record`/`choice`/`[...]` (dangling stack pointer — requires heap/caller-slot escape lowering).
2. **`B13` (P2 Backend):** `--target=x86_64` parity for M9–M16 runtime features (`bytes_*`, `ints_*`, `Tensor`, Landlock, `Secret`, `epoll`, `proc_exec`, `examples/sandboxed_ai_agent.spar`).
3. **`std/crypto` backward-compat probe:** Legacy `x25519(priv, u=0)` & `hex_to_bytes("0x1234")` preserved for ABI compat (`x25519_checked` enforces RFC 7748 all-zero rejection).
4. **Architectural P2 roadmap (documented below):** Unpinned TLS CA root store + `0x11EC` hybrid handshake wiring, `std/kv` `O_APPEND`+`fsync`+atomic rename, `std/http` chunked encoding + timeouts + DNS, `std/mesh` AEAD/MAC + timeouts, real `arena` bump-free lifecycle, call-site argument type/arity checker (`CMP-07`).

---

## 0B. Round-2 Independent Red-Team Re-Audit & P0 Remediation Scorecard

After implementing the P0 fixes, we launched 3 independent read-only Red-Team auditors specifically tasked with **breaking every P0 patch**. Every bypass and subtle edge case they uncovered was then patched in Round-2 and locked down with live regression gates in [test_security_adversarial.py](../tests/test_security_adversarial.py), [test_compiler_cli_x64.py](../tests/test_compiler_cli_x64.py), and [test_cross_package_interop.py](../tests/test_cross_package_interop.py).

| P0 Area | Round-1 Status | Round-2 Red-Team Verdict & Hardening Applied | Current Status | Remaining P1/P2 Architectural Scope |
| --- | --- | --- | --- | --- |
| **ML-KEM-768 KyberSlash (`std/crypto`)** | CRITICAL | **SOLID** — Zero `/` or `%` anywhere in ML-KEM-768; exact Barrett + shift-mul (`20642679 >> 36`, 0/16,645 mismatches); constant-time FO mask; Round-2 also made `_mlkem_decode_12_checked` 100% branchless. | **CLOSED** | None |
| **Ed25519 Malleability & Torsion (`std/crypto`)** | CRITICAL | Full 256-bit `S < L` + `y < 2^255-19` + `(x==0, sign==1)` exact; Round-2 added rejection of all **8 low-order torsion pubkeys** (closing identity universal forgery). | **CLOSED** | None |
| **ECDSA P-256 Verification (`std/crypto`)** | NEW | **SOLID** — Pure-Spar `ecdsa_p256_verify` in 16×16-bit CIOS Montgomery + Shamir Jacobian verified exact & Trap-101 free; live-verified against OpenSSL 3 TLS 1.3; Round-2 added `ECDSA-P256` to CBOM & `--strict-pqc`. | **CLOSED** | None |
| **TLS 1.3 `CertificateVerify` (`std/tls`)** | CRITICAL | Strict DER SPKI parser (Ed25519 + P-256) + RFC 8446 state machine + `CertificateVerify` verification closes **pinned-cert replay MITM** (`B6`). Round-2 added `legacy_session_id_echo`, duplicate ext, `EncryptedExtensions`, `Certificate` chain framing & outer X.509 checks. | **CLOSED (Pinned)** | **P1/P2:** Unpinned self-signed MITM (`cert_pin == ""`) remains open until CA root store + chain sig + expiry + SAN are added; `0x11EC` hybrid PQC handshake still unwired. |
| **HTTP Smuggling & Pinning (`std/http`)** | CRITICAL | CR/LF/NUL closed (`B8`); Round-2 closed SP/HTAB/VT/control-char request-line smuggling, required leading `/` on `path`, and enforced mandatory 64-hex pin on `https_post_pinned`. | **CLOSED** | **P1:** `Transfer-Encoding: chunked`, `Content-Length`, socket timeouts, DNS, and `https_post_json_auth` default pinning. |
| **`sys_run_and_unlink` & `allow proc()` (`spar1.spar`)** | CRITICAL | Gated with `proc` + `fs.write` (`B1`); Round-2 rejected `sys_run_and_unlink` under scoped `allow proc(...)` allowlists (`E0401`) and rejected empty `allow proc()` (`E0109`). | **CLOSED** | **P1:** `O_CLOEXEC` on parent FDs, `execveat` TOCTOU, `SIGPIPE`=-13 disambiguation. |
| **Effect & CBOM Fixed-Point (`spar1.spar`)** | CRITICAL | Replaced 8-pass loop with convergence loop (`B2`); Round-2 wired `par_map`/`parallel` into CBOM call edges. | **CLOSED** | **P2:** `fcnt > 2048` CBOM cap. |
| **Seccomp & Landlock Fail-Closed (`spar1.spar`)** | CRITICAL | AArch64 Seccomp + Landlock & `x86_64` Seccomp verified **SOLID** (`exit_group(126)` on error). | **CLOSED (AArch64)** | **P2:** Landlock LSM still absent on `--target=x86_64`. |
| **`E0407` `Secret` Anti-Leak (`spar1.spar`)** | CRITICAL | Round-1 closed `stdout_write`/`str_slice`/`secret_to_bytes`/`fs_write_exec`/`tcp_write*`/`fail` (`B3`); Round-2 added per-fn `Secret` param bitmask blocking `bytes_to_hex(s)`, `fn leak(b: bytes)`, `s + ""`, `s == ""`, `b: bytes = s`, `[s]`, `bytes_get`/`str_byte`/`bytes_f32_at`/`f64_at`, non-Secret returns, and `x86_64` `"{s}"`/`len(s)`. | **CLOSED** | **P1/P2:** `mlock` failure check, `MADV_DONTDUMP`, `munmap` on `secret_zero`, record-field literal construction taint. |
| **`--strict-pqc` (`E0408`) & CBOM (`spar1.spar`)** | CRITICAL | Rejects classical Ed25519 + ECDSA-P256 (`B4`); marks `TLS-1.3` `quantumResistant: false`; Round-2 added `eval_const_branch_cond` blocking `if 1 == 2`, `if not true`, `if ((false))`, `for i in 0..0`. | **CLOSED** | **P2:** Variable-held dead branch (`x = false; if x`) & bare-name spoofing. |
| **`push(record.field, v)` (`spar1.spar` + `std/kv`)** | CRITICAL | Fixed implicit `self.field` & `rec.field` writeback; `std/kv` >32 unique keys UAF (`70/70` keys!) now **PASS**. | **CLOSED (1-level)** | **P1/P2:** Nested `a.b.items`, aliased `b = a; push(a, 1)`, stack literal `push([1,2], 3)`. |
| **`E0603` Bounds Elision (`spar1.spar`)** | CRITICAL | Round-1 fixed negative loop starts (`B9`); Round-2 added own-slot invalidation on `=`/`+=`/`-=`/`*=` AND forward loop-body mutation scan closing `i = 99999; xs[i]` and single-pass `print(xs[i]); xs = [99]`. | **CLOSED** | None |
| **Nested `defer`, Mode-7 `str==`, `scope timeout`, `bytes_f32_at`/`pipe_open`/`proc_exec`** | CRITICAL | All **CLOSED & VERIFIED** (`B07`, `B08`, `B09`, `B10`, `Interop 6`): nested `defer` + `defer` on `break`/`continue`, `prescan_str_token` `arg_at`/`if`/`fail`, `scope timeout` restore before `defer` + `timeout(0)` at `t=0`, overflow-safe `bytes_f32_at`/`f64_at`/`pipe_open`/`proc_exec`. | **CLOSED** | **P1/P2:** Returning stack `record` (`B10`), `x86_64` `scope` support. |
| **`std/kv` & `std/mesh` P0s** | CRITICAL | `std/kv`: clean partial-tail WAL recovery, WAL/SST corrupt split, write-error surfacing. `std/mesh`: >4 KB dynamic chunked recv, 64 KiB read cap, 64 MiB max artifact cap, empty-ACK validation. | **CLOSED** | **P1:** `std/kv` `O_TRUNC` -> `O_APPEND` + `O(N^2)`; `std/mesh` MAC/AEAD + timeouts; `0o755` `fs_write_exec`. |

---

## 1. Round-1 Baseline Executive Summary (Historical Reference)

Spar's core engineering achievement is remarkable: a **100% self-hosted, zero-C, zero-`libc`, zero-LLVM native AArch64 + `x86_64` compiler** achieving an exact 3-stage bit-for-bit fixed point (`d8c02337...`), emitting **680 B** minimal static `W^X` ELF64 binaries, compiling 120-function programs in **2 ms**, achieving **41.05 GFLOP/s** on 256×256 multi-core NEON `Tensor` matmul, and running 21 pure-Spar packages end-to-end under Linux Seccomp-BPF + Landlock LSM.

However, **an honest adversarial audit reveals critical security, memory-safety, cryptography, compiler-soundness, and tooling gaps that make the current snapshot a high-velocity research/alpha prototype — NOT yet production-hardened.**

### Severity Summary Across Domains

| Domain | Critical | High | Medium | Low | Live-Reproduced in Tests |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Security, Sandbox, Capabilities & `Secret`** | 7 | 7 | 3 | 1 | 13 probes (`test_security_adversarial.py`) |
| **Cryptography & TLS 1.3 (`std/crypto`, `std/tls`)** | 4 | 5 | 2 | 0 | 4 probes (`test_security_adversarial.py`, `test_stdlib_all_packages.py`) |
| **Compiler Core, Type System, Codegen & Memory** | 9 | 8 | 3 | 0 | 10 probes (`test_compiler_cli_x64.py`, `test_stress_and_pressure.py`) |
| **`x86_64` Backend Parity** | 5 | 3 | 1 | 0 | 10-feature matrix + 1 regression (`test_compiler_cli_x64.py`) |
| **AI, Inference, Weights, Mesh & Data Stdlib** | 8 | 10 | 5 | 0 | 9 probes (`test_stdlib_all_packages.py`, `test_stress_and_pressure.py`) |
| **Core Stdlib, Observability & CLI Tooling** | 5 | 11 | 7 | 3 | 11 probes (`test_compiler_cli_x64.py`, `test_stdlib_all_packages.py`) |
| **Total Unique Findings** | **38** | **44** | **21** | **4** | **44 live-reproduced `[AUDIT_HOLE]` cases** |

> **One Audit Hypothesis Refuted by Live Probe:** Static inspection initially flagged `clock_ns()` as potentially unvirtualized under `spar sim`. Live probing (`sim_advance_ms(123)`) confirmed **`clock_ns()` IS properly virtualized** under `spar sim` (`0 -> 123000000`), and `.spartrace` files recorded under `spar sim --seed=42` are bit-for-bit identical across runs.

---

## 2. Security, Sandbox, Capability Model & `Secret` (`E0401`–`E0408`)

### 2.1 Critical Findings

| ID | Severity | Status | Location | Finding & Exploit Mechanism |
| --- | --- | --- | --- | --- |
| **SEC-01** | **CRITICAL** | **Live-Reproduced** (`B1`) | `spar1.spar:1204-1264`, `L9020-9026` | **`sys_run_and_unlink` bypasses ALL capability checks (`E0401`/`E0402`/`E0406`) and `allow proc(...)`.** Emits `clone` + `execve` + `wait4` + `unlinkat` with **zero `record_effect` call**. Compiles cleanly inside a `pure fn` with zero `allow` declarations, executes arbitrary binaries, and unlinks them. Under `--sandbox` + `allow proc("/safe/bin")`, `execve`/`clone`/`wait4` are in the seccomp allowlist, so `sys_run_and_unlink("/bin/sh")` bypasses the `allow proc(...)` allowlist completely. |
| **SEC-02** | **CRITICAL** | **Live-Reproduced** (`B2`) | `spar1.spar:15060-15072`, `L19234-19246` | **Call-graph depth > 8 bypasses `E0401`, `E0402`, and `E0406`.** Effect propagation runs a fixed `for pass in 0..8` loop. A top-down 10-hop chain (`pure fn f0 -> f1 -> ... -> f9 -> print(...)`) never propagates the effect to `f0` and executes `print(...)` inside a `pure fn` with zero diagnostics. |
| **SEC-03** | **CRITICAL** | **Static-Verified** | `spar1.spar:729-747`, `L5144-5245`, `L16085-16104` | **Seccomp-BPF and Landlock LSM both fail silently open; Landlock is absent on `x86_64`.** Neither `prctl(PR_SET_NO_NEW_PRIVS)`/`prctl(PR_SET_SECCOMP)` nor `landlock_create_ruleset`/`landlock_restrict_self` aborts on negative errno. On `--target=x86_64`, `emit_rt_landlock` is never emitted at all, silently stripping filesystem path confinement. |
| **SEC-04** | **CRITICAL** | **Live-Reproduced** (`B3`) | `spar1.spar:2945`, `L8939-8953`, `L4759-4797`, `L5492-5502` | **`E0407` (`Secret` anti-leak) bypassed via 9+ direct paths.** Only AArch64 `print()` and `"{...}"` check `ty == 20`. `stdout_write(s)`, `str_slice(s, 0, len(s))`, `secret_to_bytes(s)`, `fs_write_exec(..., s)`, `tcp_write(fd, s)`, `secret_byte(s, i)`, `fail s`, passing `s` to any `fn(b: bytes)`, and `--target=x86_64` all leak raw plaintext secrets with zero errors. |
| **SEC-05** | **CRITICAL** | **Live-Reproduced** (`B4`) | `spar1.spar:4845-4947`, `L25064-25069` | **`--strict-pqc` (`E0408`) and `--cbom` trivially bypassed.** (1) Dead branch `if false { ml_kem_768_keygen(...) }` sets PQC bit `1024`, silencing `E0408` for classical X25519 and falsely stamping `"pqcReady": true`. (2) Classical `ed25519_sign` (bit `512`) is unchecked by `--strict-pqc` and reports `"pqcReady": true`. (3) Call depth > 8, function renaming, FFI, or `par_map` entrypoints evade CBOM completely. |
| **SEC-06** | **CRITICAL** | **Static-Verified** | `spar1.spar:15301-15321`, `L15634-15775` | **`allow ffi("libm.so.6")` bypasses library isolation + constructors run pre-sandbox.** Unversioned `R_AARCH64_GLOB_DAT` resolves `libc.so.6` symbols (e.g. `system()`) transitively through `libm.so.6`; `ffi_intern_lib` wraps slot `>= 16` to slot `0` (aliasing an allowed lib); shared library `DT_INIT_ARRAY` constructors run in `ld-linux` *before* Landlock/Seccomp activate; no `DT_RUNPATH` pinning against `LD_PRELOAD`. |
| **SEC-07** | **CRITICAL** | **Static-Verified** | `spar1.spar:3609-3736`, `L3853-3858` | **`allow proc(...)` lacks path canonicalization / `execveat` TOCTOU protection.** String-matches raw literal before `execve(bin->ptr, ...)`; vulnerable to symlink/relative-path/writable-dir hijacking. Combining unscoped `allow proc` with `allow proc("/safe")` silently disables the allowlist; module-scoped `allow proc("/x")` is ignored (`L7102`). |

### 2.2 High & Medium Security Findings

- **[HIGH] Over-Permissive Seccomp-BPF & Token-Prescan Syscall Leakage (`spar1.spar:3150-3169`, `L15134-15210`):** `mmap` (without `PROT_EXEC` filter) and `clone` are granted whenever `alloc`, `env`, `fs.read`, or `stdin` is allowed; `openat`/`write`/`socket`/`connect`/`execve` have no argument filters; any variable named `scope` sets `st[244] = 1` and injects `epoll`/`timerfd`/`pipe2`/`read`/`write`/`close` into Seccomp even in zero-`allow` programs.
- **[HIGH] Landlock Symlink Following, Over-Broad Rights, ABI v1 Only (`spar1.spar:5145-5218`):** Startup `openat` omits `O_NOFOLLOW`; `fs.read` grants `EXECUTE` (`0xD`/`0x5`) and `fs.write` grants full `READ + EXECUTE` (`0x1FFF`); ABI v1 leaves `TRUNCATE` (v3) and `IOCTL_DEV` (v5) unhandled; non-existent paths silently skipped.
- **[HIGH] `proc_exec` FD Leakage, Ignored `prlimit64`, 64 KB `SIGPIPE` = `-13` Collision & Dynamic-Binary `--sandbox` Conflict (`spar1.spar:3738-3966`, `std/proc.spar:24-26`):** Parent sockets/files/pipes lack `O_CLOEXEC`/`SOCK_CLOEXEC` and leak into children; `prlimit64` errors ignored; >64 KB child stdout closes pipe -> `SIGPIPE` (`-13`) misreported as allowlist `EACCES` (`-13`); dynamically-linked glibc binaries like `/bin/echo` fail under `--sandbox` because glibc `ld.so` invokes syscalls outside Spar's zero-libc Seccomp filter (static zero-libc Spar children inherit Seccomp+Landlock cleanly).
- **[HIGH] `Secret` `mlock` Ignored, No `MADV_DONTDUMP`, `secret_to_bytes` `mlock` Quota Leak, No `munmap` (`spar1.spar:4480-4569`, `L4759-4776`):** `mlock` return discarded; `secret_from_bytes` leaves source `bytes` unzeroed; `secret_to_bytes` delegates to `_rt_secret_from_bytes` (`mlock`ing plain `bytes` permanently); `secret_zero` never `munmap`s; no automatic RAII drop.
- **[HIGH] `bytes_f32_at` / `bytes_f64_at` Negative-Offset Underflow OOB Read — Live-Reproduced (`B10`) (`spar1.spar:4665-4715`):** Unsigned check `(off + 4) <= len` passes for `off = -4` (`0 <= len`), reading adjacent heap header memory before `bytes->ptr`.
- **[HIGH] Predictable `/tmp/spar_*_exec.bin` Race & `0755` World-Executable Data Files — Live-Reproduced (`B13`) (`spar1.spar:1159`, `L23440`, `L25088-25148`):** Hardcoded `/tmp/spar_run_exec.bin`, `/tmp/spar_prove_exec.bin`, `/tmp/spar_repl_exec.bin` cause multi-user TOCTOU/symlink risks AND concurrent `ETXTBSY` races; `std/fs`, `std/trace`, `std/kv`, `spar fmt -w`, and `--cbom` all call `fs_write_exec`, setting `0o755` (`rwxr-xr-x`) on data/JSON/source files!
- **[HIGH] `spar doc --json std/proc.spar` Hides `proc` and `ffi` Capabilities — Live-Reproduced (`B12`) (`spar1.spar:19586-19643`):** `doc_push_effects_json_arr` stops at bit `1024` (`net.connect`), omitting `ffi` (`4096`) and `proc` (`8192`) from JSON trust-boundary reports.

---

## 3. Cryptography & TLS 1.3 Audit (`std/crypto.spar`, `std/tls.spar`)

| ID | Severity | Status | Location | Finding & Impact |
| --- | --- | --- | --- | --- |
| **CRY-01** | **CRITICAL** | **Live-Reproduced** (`B6`) | `std/tls.spar:464-539`, `std/http.spar:177-186`, `std/llm.spar:267-278` | **Complete TLS 1.3 server authentication bypass — active MITM succeeds EVEN WITH `cert_pin_sha256`!** `std/tls.spar` never parses X.509 certificates, never checks CA chain/expiry/SAN, and **never verifies or requires `CertificateVerify` (`mty=15`)**. Confirmed live in `test_security_adversarial.py` (`B6`): a Python loopback MITM replays the victim's public leaf cert, omits `CertificateVerify`, signs `Finished` with its own ephemeral X25519 key, passes `cert_pin_sha256`, steals `Authorization: Bearer topsecret_token`, and injects forged HTTP response `MITM_PAYLOAD_ACCEPTED`. Worse, `https_post_json_auth` / `llm_infer_https` hardcode `cert_pin = ""`. |
| **CRY-02** | **CRITICAL** | **Static-Verified** | `std/tls.spar:261-323`, `L355-361`, `L429` | **Hybrid PQC `0x11EC` (`X25519MLKEM768`) TLS handshake is dead/unwired.** `tls_build_hybrid_pqc_client_hello` is never invoked by `tls_exchange_bytes`, and `_tls_parse_server_hello` hardcodes `grp == 0x001D and klen == 32`. |
| **CRY-03** | **CRITICAL** | **Static-Verified** | `std/crypto.spar:1856-1972`, `L2156-2157`, `L2261-2266` | **ML-KEM-768 KyberSlash1/2 variable-time division side channels.** Uses hardware signed division (`% 3329`, `/ 6658`) directly on secret-dependent polynomials in `_mlkem_pke_decrypt` and `ml_kem_768_decaps` re-encryption. Must use constant-time Barrett/Montgomery reduction and shift-multiply compression. |
| **CRY-04** | **CRITICAL** | **Live-Reproduced** (`B5`) | `std/crypto.spar:1325-1343` | **Ed25519 signature malleability (`S' = S + L` accepted).** Only checks `(S[31] & 0xE0) != 0` (`S < 2^253`) instead of canonical `S < L` (RFC 8032 §5.1.7). Confirmed live: adding group order `L` to any valid signature produces a distinct signature accepted by `ed25519_verify`. |
| **CRY-05** | **HIGH** | **Live-Reproduced** (`stdlib`) | `std/crypto.spar:722-781`, `std/tls.spar:449` | **X25519 missing all-zero shared-secret rejection (RFC 7748 §6.1).** Small-order peer point `u = 0` yields `00..00` accepted by `x25519`, `std/tls`, and `hybrid_kem_*`. |
| **CRY-06** | **HIGH** | **Static-Verified** | `std/tls.spar:57-66`, `L158-192`, `L472-599` | **TLS 1.3 state machine, truncation, DoS & nonce overflow holes.** No HRR check; arbitrary handshake ordering; swallowed fatal alerts & abrupt TCP FIN treated as clean EOF (truncation attack); silent 128 KB response truncation; unbounded ChangeCipherSpec / fragmented handshake DoS loop; no 64-bit sequence wrap check; zero key zeroization. |
| **CRY-07** | **HIGH** | **Live-Reproduced** (`stdlib`) | `std/crypto.spar:76-88`, `L347-366`, `L391-607` | **Crypto input-validation & RFC edge cases.** `hex_to_bytes("0x1234")` silently returns 0 bytes; `hkdf_expand` wraps counter past `255*32` bytes; ChaCha20/XChaCha20 lack key/nonce length checks & 32-bit block counter wrap guard; Ed25519 accepts non-canonical `y >= 2^255-19` & `x==0` sign bit 1; `_rt_rand_bytes` doesn't retry `EINTR`/short reads; `hybrid_kem` combiner (`SHA3-256(mlkem||x25519)`) differs from IETF `0x11EC` raw 64B concatenation. |

---

## 4. Compiler Core, Type System, Codegen & Memory Model (`stage1/spar1.spar`)

### 4.1 Critical Soundness, Memory Safety & Codegen Bugs

| ID | Severity | Status | Location | Root Cause & Impact |
| --- | --- | --- | --- | --- |
| **CMP-01** | **CRITICAL** | **Live-Reproduced** (`stress`) | `spar1.spar:1666-1736`, `L9112-9128` | **`push(seq, v)` Use-After-Free & SIGSEGV on record fields, aliased seqs, and stack literals!** `_rt_seq_push_grow` `munmap`s the old buffer and returns `new_seq*` in `x0`. On record fields (`s_slot == -1`), `new_seq*` is discarded! **Caught live in `std/kv` `KvStore`**: inserting >32 unique keys causes `trap[103]` (~40 keys) and `SIGSEGV -11` (65+ keys). Same UAF on `b = a; push(a, 1)` and stack-`munmap` on `push([1,2], 3)`. |
| **CMP-02** | **CRITICAL** | **Live-Reproduced** (`B10`) | `spar1.spar:8113`, `L8790`, `L11276` | **Returning a `record`, `choice`, or `[...]` literal returns a dangling stack pointer (Use-After-Return).** Confirmed live: `p1 = mk(111); p2 = mk(222)` overwrites `p1` with `222,223`. Loop-constructed records also alias the same fixed stack slot. |
| **CMP-03** | **CRITICAL** | **Live-Reproduced** (`B07`) | `spar1.spar:10963-10966`, `L12094-12113` | **Nested `defer` on AArch64 executes ALL outer `defer`s twice (double-free).** `parse_block` forgets `st[135] = saved_defers`. Confirmed live: `body | inner | outer | mid | outer`. Also `break`/`continue` skip loop `defer`s completely. |
| **CMP-04** | **CRITICAL** | **Live-Reproduced** (`B08`) | `spar1.spar:13644-13735` | **`analyze_fn_frame` mode-7 leaf miscompilation -> SIGSEGV / infinite loop.** Local `a == b` on `str` locals leaves `has_call == 0`, selects mode 7 (no `x30` save), clobbers `x30` in `bl _rt_str_eq` -> confirmed live `SIGSEGV (-11)`. Also `Record(...)` (`tok 60`) fails to set `need_large = 1` (writes `[x29 - 1032]` below `sp`!). |
| **CMP-05** | **CRITICAL** | **Live-Reproduced** (`B09`) | `spar1.spar:4427-4466`, `L10411-10475` | **`scope timeout` hardware stack leak (`break`/`continue`) & permanent global deadline leak (`return`/`fail`).** `break`/`continue` skips `emit_pop(12)`, leaking 16 B on hardware `sp` per iteration; `return`/`fail` leaves `0x800910` armed permanently (confirmed live: `scope_expired() == true` after return); `0x800910` races under `parallel`. |
| **CMP-06** | **CRITICAL** | **Live-Reproduced** (`B9`) | `spar1.spar:8337-8360`, `L10637-10644`, `L10897-10912` | **E0603 bounds-check elision soundness holes -> OOB memory read.** `for i in -2..len(xs)` elides bounds check (`proven=1, runtime=0`) and reads `xs[-2]`/`xs[-1]` without Trap 103 (confirmed live!). Mutating `i` or reassigning `xs = []` inside the loop also bypasses bounds checks. |
| **CMP-07** | **CRITICAL** | **Static-Verified** | `spar1.spar:9367-9446`, `L10411-10455`, `L10809-10940`, `L12127-12203` | **Missing type/arity checks across calls, returns, bindings, compound-assign, `try`, `choice`/`match`, and `record`.** Zero argument count/type checking (`f(42)` for `str` param -> SIGSEGV; >=9 args on AArch64 clobbers `x8..x30`); zero return type checking; `f += 2.0` emits integer `add` on `float` bits; `x: 0..10; x += 100` skips Trap 105; `E0305` missing record fields never emitted (stack garbage); `try` ignores error type mismatch; `opt_a or opt_b or default` fails due to stripping `10` from `ty`. |
| **CMP-08** | **CRITICAL** | **Live-Reproduced** (`stress`) | `spar1.spar:4148-4165`, `L10491`, `L7788-7805`, `L15218-15266` | **Hardcoded limits, unchecked `tbl[]` collisions, 4 MB `PT_LOAD` ceiling & `_rt_pipe_open` heap overflow.** Confirmed live: 35-branch `elif` crashes compiler (`trap[103]` at `ints_new(32)`); 130-record file fails at 128-record cap (`if rid < 128`). Static-verified: >4 MB `.text+.rodata` collides with `.bss` at `0x800000`; fixed 4080 B stack frame overflows into saved `x19..x26` past ~374 stack-allocated ints; `_rt_pipe_open` writes 16 B past `out_fds` if `len < 2`; >64 `match` arms silently fall through! |
| **CMP-09** | **CRITICAL** | **Static-Verified** | `spar1.spar:2162`, `L5645`, `L6558-6620`, `L10381-10394`, `L12329-12582` | **Memory model & concurrency hazards.** `arena <budget> { ... }` is a runtime no-op (no arena, no free); zero `mmap` `-ENOMEM` checks anywhere (SIGSEGV on `vm.max_map_count` ~65,530 exhaustion); global 1 MB string bump-slab at `0x800800` is unsynchronized under `parallel`/`par_map`; worker futex-destroy UAF (parent `munmap`s stack containing `&done` immediately after worker sets `done=1`); unchecked `clone()` failure deadlocks; `Tensor` `rows * cols` unchecked mul overflow; `Tensor` is untyped `int` (`tensor_free(42)` -> SIGSEGV). |

### 4.2 High Compiler Findings
- **`--strip-view` clobbers user functions & hides errors — Live-Reproduced (`B11`) (`spar1.spar:8900-8915`):** Any user `fn view_custom(x)` is silently replaced with `0`; drops side effects and skips parsing arguments; misses `mod.view_*`, `r.view_*`, and `--target=x86_64`.
- **Generics & Traits Macro Lowering Holes (`spar1.spar:23587-24346`):** Unhygienic substitution replaces field/local names matching `T`; `Box<Pair<int>>` / `Box<0..10>` produce invalid mangled identifiers; `E0802` checks method name only (ignores signature/purity, bypassed if `impl` precedes `trait`); imported `use` modules cannot use `<T>`/`trait`/`impl` because lowering runs before `load_use_modules`.
- **Aliasing (`E0501`/`E0502`/`E0503`) Bypasses (`spar1.spar:7698-7715`, `L8306-8320`):** `E0501` unchecked on `xs[i]=v`, `m[k]=v`, `push`, `ints_set`, `bytes_set`, `tensor_set`; sibling mutating method hides `is_mut`; `b = a; a.mut_m(b)` bypasses `E0502`; `E0503` misses forward-defined impure fns.
- **Lexer 64-bit Literal Crash (`spar1.spar:530-575`):** Valid `-9223372036854775808` (`INT64_MIN`) and hex literals with bit 63 set crash the compiler itself with `trap[101]`.
- **`try_emit_add_tco` Miscompiles `+%` as Trapping `+` (`spar1.spar:12920-13002`):** Emits `adds` with overflow `trap[101]` on wrapping `+%`.

---

## 5. `x86_64` Backend Parity Matrix (`--target=x86_64`)

Core language constructs (hello **576 B**, SSE2 floats, records, choices, `T!E`, `defer`, `try...with`, Seccomp `AUDIT_ARCH_X86_64`, `@schema`, `<T>`/`trait`/`impl`, pure `std/path`+`std/json`+`std/log`) emit valid static `W^X` `EM_X86_64` ELF64 binaries. However, **0 of 10 modern M9–M16 runtime subsystems compile on `--target=x86_64`**, AND M10 introduced a regression breaking `examples/sandboxed_ai_agent.spar` on `x86_64`:

| Feature / Subsystem | AArch64 | `--target=x86_64` | Root Cause / Details |
| --- | --- | --- | --- |
| Minimal Hello / Records / Floats / Choice / `T!E` / `defer` / `@schema` / `<T>` & `trait` | Working | Working | Verified static `W^X` `EM_X86_64` (576 B – 26.8 KB) |
| Seccomp-BPF `--sandbox` | Working | Working | `AUDIT_ARCH_X86_64` emitted (fails open on `prctl` error) |
| **Landlock LSM** (`allow fs.read("/dir")`) | Working | **Silently Unenforced** | `emit_rt_landlock` never emitted on `x86_64` |
| **Tensor & `@` Matmul** (18 builtins) | Working | **Missing (`E0310`)** | Not ported to `x64_parse_primary` |
| **Maps `{k:v}`, `seq_new`/`push`, `bytes_*`, `ints_*`** | Working | **Missing (`E0109`/`E0310`)** | Breaks `std/crypto`, `std/tls`, `std/http`, `std/llm`, `sandboxed_ai_agent.spar` (**944 errors**, `B13`) |
| **`parallel` / `par_map` / `sum`** | Working | **Missing (`E0109`)** | Not ported |
| **`epoll` / `timerfd` / `pipe` / `scope timeout` / `spar sim`** | Working | **Missing (`E0303`/`E0310`)** | Not ported |
| **`allow proc` / `proc_exec`** | Working | **Missing (`E0310`)** | Not ported |
| **`Secret` + `E0407` / `mmap_readonly` / `rand_bytes`** | Working | **Missing (`E0310`)** | `E0407` check omitted in `x64` `print` too |
| **`allow ffi` / `extern fn`** | Working | **Missing (`E0310`)** | Dynamic ELF64 emitter AArch64-only |
| **`env_get`, `err_json`, `>6` params, `fs_read`, `str_byte`** | Working | **Stubbed / Broken** | `env_get` returns `none`; `err_json` is no-op; args 7+ dropped; `fs_read` truncates 64 KB & returns `len=0` on error; `str_byte` has ZERO bounds check |
| **`spar check --prove`, `--strip-view`, `spar test`** | Working | **Silently Skipped** | `L25079` skips `--prove` on `x86_64` (`B06`); `--strip-view` ignored |

---

## 6. Mesh & Data Stdlib Audit

| Package | Severity | Status | Key Holes & Gaps |
| --- | --- | --- | --- |
| **[std/mesh.spar](../std/mesh.spar)** | **CRITICAL** | **Live-Reproduced** (`stdlib`) + Static | (1) Chunked receiver allocated fixed `bytes_new(4096)` -> **guaranteed `trap[103]` crash on payloads > 4096 B** (confirmed live on 5,120 B!). (2) `_mesh_read_exact` allocates `mmap(rem+64)` per `tcp_read_bytes` call (remote 100-byte drip -> ~6.4 GiB VMA exhaustion DoS). (3) Unkeyed SHA-256 only (no MAC/AEAD). (4) Blocking TCP with zero timeouts and `SIGPIPE` crash. (5) `MeshSimPipe` decoupled from actual wire framing. |
| **[std/kv.spar](../std/kv.spar)** | **CRITICAL** | **Live-Reproduced** (`stress`, `stdlib`) | (1) **Crashes above 32 unique keys (`trap[103]` / `SIGSEGV -11`)** due to compiler `push(record.field, ...)` UAF (`CMP-01`). (2) **Post-partial-tail `put()` fuses onto unterminated corrupt WAL line and is permanently lost on reopen** (confirmed live!). (3) Non-atomic `O_TRUNC` rewrite on every `put`/`delete`/`compact` (crash mid-write wipes `wal.log` or `data.sst`). (4) `O(N^2)` disk I/O & `O(N)` linear scan on `get`/`put`. |
| **[std/vec.spar](../std/vec.spar)** | **CRITICAL** | **Live-Reproduced** (`stdlib`) + Static | (1) Severe `mmap` VMA leaks in `insert`, `search_topk` (4 VMAs/query), and `destroy` (~16.5K queries exhausts `vm.max_map_count` -> SIGSEGV). (2) 16-iter `_vec_sqrt` has 76× error on large/small norms -> **cosine distance of `[1e7, 0]` to itself is `0.9998` instead of `0.0`** (confirmed live!). (3) `NaN` pins rank #1; `ef` hard-capped at 128; 1-hop insertion only. |
| **[std/table.spar](../std/table.spar)** | **HIGH** | **Live-Reproduced** (`stdlib`) | Non-RFC-4180 CSV parser (quoted comma `"Smith, John",42` falsely quarantined as extra column); `_rt_str_to_int` silently wraps `>INT64_MAX` mod `2^64` and rejects valid `INT64_MIN` as non-integer (confirmed live!). Bit-63/64 validity bitmap math verified sound. |

---

## 7. Core Stdlib, Observability & CLI Tooling Audit

| Component | Severity | Status | Key Holes & Gaps |
| --- | --- | --- | --- |
| **[std/http.spar](../std/http.spar) & [std/llm.spar](../std/llm.spar)** | **CRITICAL** | **Live-Reproduced** (`B8`, `stdlib`) | CRLF header injection / HTTP request smuggling via `path`/`host`/`auth_header`; no `Transfer-Encoding: chunked` decoding (breaks real OpenAI/Anthropic/Ollama servers); no `Content-Length` parsing; silent 64 KB / 128 KB truncation; no timeouts (hangs on keep-alive); no DNS resolution (IPv4 literal only; plaintext HTTP hardcoded to `127.0.0.1`); `LlmEndpoint.api_key` stored as plaintext `str` not `Secret`. |
| **`spar inspect`** (`spar1.spar:8374`) | **CRITICAL** | **Live-Reproduced** (`B01`) | Fixed `bytes_new(8192)` crashes with `trap[103]` on `examples/sandboxed_ai_agent.spar`, `examples/visual_notebook_pipeline.spar`, and `stage1/spar1.spar`. |
| **`spar fmt`** (`spar1.spar:20782-21238`) | **CRITICAL** | **Live-Reproduced** (`B02`) | Rewrites `fn id<T>` -> `fn id < T >` (breaks compilation of ALL generic code!) and `use std/json` -> `use std / json`; drops unknown bytes; `spar fmt -w` sets `0755` executable mode on `.spar` source files. |
| **`spar test --cached`** (`spar1.spar:22263-22293`) | **CRITICAL** | **Live-Reproduced** (`B03`) | Cache lookup runs **before compilation** — returns `Cached PASS` even after breaking `run {}` with syntax/undefined-fn errors! Uses predictable `/tmp/spar_cache_<hash>.ok`. |
| **`spar view` / `std/trace` / `std/view`** (`spar1.spar:24379-24848`) | **HIGH** | **Live-Reproduced** (`B11`, `B12`, `stdlib`) | (1) HTML XSS via unescaped `in_path` in `sv_render_html` (`B11`). (2) Unchecked `tlen` OOB read in `sv_render_html`. (3) `sv_render_json` emits invalid unquoted `inf`/`NaN` (and prints finite `|v| > 1e12` as `inf`!) + unescaped control chars (`B12`). (4) `TraceRecorder` silently drops frames past `cap` without counter. (5) `view_diff_tensor` skips `NaN` diffs, reporting `max_err = 0.0` (`stdlib`). |
| **[std/json.spar](../std/json.spar)** | **HIGH** | **Live-Reproduced** (`stdlib`) | `\uXXXX` non-ASCII & surrogate pairs silently turned into `?`; `\b`/`\f` silently deleted; `json_get_*` accepts trailing garbage and leading zeros (`007`); `json_get_int` wraps >64-bit ints and rejects `INT64_MIN`. |
| **`spar ir`, `spar repl`, `spar check --prove`** | **HIGH** | **Live-Reproduced** (`B04`, `B05`, `B06`) | `spar ir` writes ULEB128 len `8` for 9-byte `"_spar_run"`, emits stub `IR_RET`, and traps >1 KB (`B04`); `spar repl` skips `lower_generics_and_traits` (`B05`); `spar check --prove` is a 64-input fuzzer that reports `verified 0` on all 3 contract examples, silently skips `--target=x86_64` (`B06`), and can run unsandboxed `proc_exec` during `check --prove`. |
| **[std/path](../std/path.spar), [std/cli](../std/cli.spar), [std/test](../std/test.spar), [std/async](../std/async.spar)** | **MEDIUM** | **Live-Reproduced** (`stdlib`) | `path_is_safe_rel` accepts `"."` and `"C:.."`; `cli_pos_arg(0)` returns `"8080"` after `--port 8080`; `format_test_summary` unescaped JSON injection; `SimNet` silent drop past 64 queued messages; `examples/sandboxed_http_service.spar` has JSON injection on request path. |

---

## 8. Prioritized Remediation Roadmap (Next Engineering Sprints)

### P0 — Immediate Security & Memory-Safety Blockers
1. **Fix TLS 1.3 authentication (`std/tls.spar`)**: Parse X.509 leaf SubjectPublicKeyInfo (Ed25519 / P-256 / RSA), verify TLS 1.3 `CertificateVerify` (`mty=15`) signature over RFC 8446 transcript context, require `Certificate` + `CertificateVerify` + `EncryptedExtensions` in strict state order, enforce `cert_pin_sha256` on `llm_infer_https`, and wire `0x11EC` hybrid PQC end-to-end.
2. **Close capability & sandbox bypasses (`stage1/spar1.spar`)**: Add `record_effect(st, 8192)` + allowlist enforcement to `sys_run_and_unlink` (or remove it from user namespace); replace 8-pass effect propagation with a true convergence fixed-point loop; fail CLOSED (`trap`/`exit_group(1)`) if `prctl(PR_SET_SECCOMP)` or `landlock_restrict_self` fails; enforce `E0407` across ALL sinks (`stdout_write`, `fs_write*`, `tcp_write*`, `str_*`, `fail`, `secret_to_bytes`, user fns); check `ed25519` bit `512` & live reachability in `--strict-pqc`.
3. **Fix critical compiler memory/codegen bugs (`stage1/spar1.spar`)**: Write back `new_seq*` on `push(record.field, v)` (fixes `std/kv` >32 keys SIGSEGV immediately!); fix `parse_block` `st[135] = saved_defers` (nested `defer` double-free); fix `analyze_fn_frame` mode-7 local `str` `==`/`+` and `Record(...)` frame sizing; restore `scope_deadline_ms` + `sp` on `break`/`continue`/`return`/`fail`; fix `E0603` negative-loop-start & mutation invalidation; fix `bytes_f32_at`/`bytes_f64_at` signed `off < 0` check; add `len >= 2` check in `_rt_pipe_open`.
4. **Fix crypto correctness (`std/crypto.spar`)**: Constant-time Barrett/Montgomery reduction in ML-KEM-768 (close KyberSlash); full `S < L` canonical check in `ed25519_verify`; X25519 all-zero shared-secret rejection.

### P1 — High-Impact Reliability, Stdlib & Tooling Fixes
5. **Fix broken stdlib paths**: Auto-grow buffer in `std/mesh.spar` chunked receiver (>4 KB); strip/truncate corrupt partial tail in `std/kv.spar` `open()` + atomic temp+rename writes; range-reduced `_vec_sqrt` + `tensor_free` cleanup in `std/vec.spar`; CRLF rejection + chunked encoding + `Content-Length` + timeouts in `std/http.spar`; fix `\uXXXX`/trailing-garbage/leading-zeros in `std/json.spar`; non-executable `0o644` `fs_write_file` builtin.
6. **Fix broken CLI tools**: Dynamic output buffers in `spar inspect` & `spar ir`; preserve `<T>` and `use std/x` in `spar fmt`; include `proc` & `ffi` in `spar doc --json`; validate compilation before returning `spar test --cached` hit; escape `in_path` in `sv_render_html` and emit valid JSON (`null` or string) for `NaN`/`Inf` in `sv_render_json`; use PID/random temp files instead of `/tmp/spar_*_exec.bin`; scope `--strip-view` strictly to `std/view` symbols.

### P2 — Structural Architecture & `x86_64` Parity
7. **Restore `x86_64` parity**: Port `bytes_*`, `ints_*`, `seq_new`/`push`, maps, `rand_bytes`, `Landlock`, `Tensor`, `Secret`, `epoll`, `proc_exec` to `x86_64` so `std/crypto`, `std/tls`, `std/http`, `std/llm`, and `examples/sandboxed_ai_agent.spar` compile cleanly on both architectures.
8. **Memory lifecycle & arena hygiene**: Real bump-allocator/free lifecycle for `arena`, and `munmap` hygiene across `std/vec`/`std/mesh`/`Secret`.
