# SparLang Multi-Platform Feature Parity & Coordination Matrix (`v0.9.1`)

> **Single Source of Truth on `dev`** for all concurrent platform engineering sessions (**Linux ARM64**, **Linux `x86_64`**, **Apple Silicon macOS**, and **Windows `x86_64` / ARM64**) plus the **WebAssembly (`--target=wasm32`)** target.

**Status Legend:**
- `✅ Live-Verified` — Compiled and executed end-to-end on real target hardware (or live Node.js / WASI runtime for `wasm32`).
- `🧪 Cross-Verified` — Cross-compiled, binary-format / `W^X` / disassembly / floor verified via automated tests; awaiting native hardware soak.
- `🔧 Tracked` — Open parity or polish item tracked in a GitHub Issue.

---

## 1. Exact Binary Floor Invariants (`v0.9.1`)

Enforced automatically by [`scripts/check_principles.sh`](../scripts/check_principles.sh) (`make check-principles`, **9/9 PASS**) and Suite #51 (`tests/test_wasm32.py`):

| Target Flag | Binary Format | Minimal Hello | `--sandbox` Hello | Dynamic Link Floor | Security / ABI Invariant |
| :--- | :--- | ---: | ---: | :--- | :--- |
| `--target=aarch64` | Linux ELF64 | **680 B** | **928 B** | `0` dynamic libs | Strict `W^X`, Landlock LSM + Seccomp-BPF |
| `--target=x86_64` | Linux ELF64 | **568 B** | **816 B** | `0` dynamic libs | Strict `W^X`, Landlock LSM + Seccomp-BPF |
| `--target=macos-arm64` | Mach-O 64 | **33,300 B** | **33,332 B** | `/usr/lib/libSystem.B.dylib` only | 16 KB `W^X`, `0` raw `svc #0`, pure-Spar SHA-256 `LC_CODE_SIGNATURE`, Seatbelt SBPL |
| `--target=windows-x86_64` | PE32+ (`0x8664`) | **2,048 B** | **4,096 B** (`<= 4 KB`) | OS Win32 DLLs only (`0` CRT) | Strict `W^X`, ASLR/DEP (`0x8160`), `*W` wide paths, 3-layer + AppContainer + Nested `--sandbox` |
| `--target=windows-arm64` | PE32+ (`0xAA64`) | **2,560 B** | **4,096 B** (`<= 4 KB`) | OS Win32 DLLs only (`0` CRT) | Strict `W^X`, ASLR/DEP (`0x8160`), `0` raw `svc #0`, `x18` untouched, 3-layer + Nested `--sandbox` |
| `--target=wasm32` | WebAssembly 1.0 MVP | **37–43 B** pure / **136 B** WASI | Fail-closed cap gate | `0` imports (pure) / `fd_write` (WASI) | Checked `i64` overflow + OOB + alloc-wrap traps (`unreachable`), byte-identical cross-host |

---

## 2. Feature Parity Matrix (`v0.9.1`)

### 2.1 Core Compiler, Runtime, Concurrency & Security

| Feature / Subsystem | Linux ARM64 | Linux `x86_64` | Apple Silicon macOS | Windows `x86_64` | Windows ARM64 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| [Atomic `fs_rename_noreplace`](../tests/test_v092_wave5_security_fs.py) | ✅ Live-Verified | 🧪 Cross-Verified | ✅ Live-Verified with `RENAME_EXCL`, plain and Seatbelt | Unchanged | Unchanged |
| **3-Stage Fixed-Point Bootstrap (`v0.9.1`)** | ✅ Live-Verified | ✅ Live-Verified (Omarchy `x86_64`) | ✅ Live-Verified (`v0.9.0`+) | ✅ Live-Verified (`v0.9.0`+) | 🧪 Cross-Verified |
| **v0.9.1 Track 1 & `P1.1` (`st[742..773]`):** `allow unix` (`AF_UNIX`/`SCM_RIGHTS`), `memfd_create_rw`/`mmap_shared_rw`/`shm_unmap`, PTY + `inotify`, `fd_read`/`fd_write`/`fd_set_nonblock`/`proc_waitpid`, `openat2(RESOLVE_NO_SYMLINKS)`, `C1` `scope allow(...)` (`E0412`), `P1` `@proved` (`E0606`), `M1` `f64_fma` (incl. `wasm32`), `A1` `--agent-ir`, `T1` `Tainted<str>`/`Tainted<bytes>` (`--strict-taint`, `E0413`), hyphenated `use` paths | ✅ Live-Verified (`74/74` suites) | ✅ Live-Verified (Omarchy `x86_64` + SparOS `69a0bde`) | 🧪 Cross-Verified (all Track 1 frontend + `f64_fma` + `T1`/`C1`/`P1`/`A1`) | 🧪 Cross-Verified (`T1`/`C1`/`P1`/`A1`/`f64_fma`) | 🧪 Cross-Verified (`T1`/`C1`/`P1`/`A1`/`f64_fma`) |
| **v0.9.1 Track 2 (`std/`):** Pure `0 allow` `std/codec` (SIMD UTF-8, deterministic CBOR, RFC 4180 CSV), `std/trace` canonical reader + `L1` `priv` `AuthorityKey`/`VerifiedState` (`BLAKE3` + `ML-DSA-65`) + `O(1)` arena verify + `std/crypto` `t1==0` fix, `std/quic` RFC 8446 §7.5 exporter + `std/mesh` mutually authenticated PQC tunnels & full-duplex RPC | ✅ Live-Verified (all 3 suites) | ✅ Live-Verified (Omarchy `x86_64`) | 🧪 Cross-Verified (all 5 targets) | 🧪 Cross-Verified (all 5 targets) | 🧪 Cross-Verified (all 5 targets) |
| **v0.9.0 Phase B Wave 2/3 (`st[732..741]`):** `V4a` `--opt=0` diff fuzzer, `V2b` twins, `O1`–`O3`/`V3` inter-proc contracts, `O4` NEON auto-vec, `O5` stack arrays + `ISSUE-102`, `N2b` `std/quic`, `N2a` batched async (`io_uring` / `kqueue`), `I1` PIC `.bss` `.so`/`.dylib`/`.dll` + MT-safe `arena` + C11/C++17 interop, `I2` Windows `allow ffi` | ✅ Live-Verified (`io_uring` + ELF `.so` PIC `.bss`) | 🧪 Cross-Verified (`io_uring` + ELF `.so` PIC `.bss`) | ✅ Live-Verified (`kqueue` `15/15` + `std/quic` `7/7` + Mach-O `.dylib` PIC `.bss` C11/C++17 `6/6` + `O4` `3.90×` + `V4a` `161/161`) | ✅ Live-Verified (PE32+ `.dll` 4-thread MT + `I2` `LoadLibraryW`/`GetProcAddress` + `std/quic` UDP `--sandbox` + `O5` + `--twin`) | 🧪 Cross-Verified (`0xAA64` PE32+ `.dll` + `I2` `allow ffi`, `0 svc`, `0 x18`) |
| **v0.9.0 Phase B Wave 1 (`st[716..731]`):** `ISSUE-101` (`wasm32` `0 allow` + `std/net_wire`), `ISSUE-100` (macOS nested Seatbelt `--sandbox`), `L1` `priv` (`E0504`), `L2` `@must_use` (`E0505`), `L3` trait defaults/bounds (`E0803`), `L4` `with`, `V2a` `@refines` + `spar prove --twin` (`E0804`), `I1` `@export fn` + `--shared --header` (`E0805`) | ✅ Live-Verified (`ET_DYN` `.so` + `dlopen()`) | 🧪 Cross-Verified (`ET_DYN` `.so` + `libLLVM`) | ✅ Live-Verified (`MH_DYLIB` `.dylib` + `dlopen()` + `codesign` + `ISSUE-100` nested Seatbelt + `V2a` `--twin`) | ✅ Live-Verified (PE32+ `.dll` + `--twin`) | 🧪 Cross-Verified (`0xAA64` PE32+ `.dll`) |
| **v0.8.2 Phase A (`st[700..715]`):** `L5` `fs_mkdir` (anti-symlink), `S1b` `proc_exec_env` (allowlisted env), `N1` `tcp_listen_ipv4`/`tcp_listen_local`, `N1b` `udp_bind_ipv4`/`udp_send_to`/`udp_recv_from` + `sock_set_nonblock`/`sock_set_buf_sizes`/`sock_local_port`, pure `std/net_wire`, `V1a` `spar inspect --trust` | ✅ Live-Verified (`9/9` Suite `#57`) | 🧪 Cross-Verified (`568 B` floor, `0` invalid insns) | ✅ Live-Verified (`9/9` Suite `#57`, Seatbelt `--sandbox`) | ✅ Live-Verified (Default + 3-Layer + AppContainer) | 🧪 Cross-Verified (`0xAA64`, `0 svc`, `0 x18`) |
| **v0.8.1 Hotfix (`#126`):** `ISSUE-098` Windows `C1` `[-8]` header (`_rt_win_ints_new` / `_rt_ints_new` / `_rt_par_map`), `ISSUE-097` Fail-Closed Nested Windows `--sandbox` (`QueryInformationJobObject` + `GetProcessMitigationPolicy`), `ISSUE-099` Linux `allow proc + allow fs.*` Seccomp (`pread64` + `getrandom`) | ✅ Live-Verified (`15/15` E2E) | ✅ Cross-Verified | ✅ Live-Verified | ✅ Cross-Verified (`38/38`) | ✅ Cross-Verified (`18/18`) |
| **v0.8.0 Wave 1:** Pure `std/{mem,fixed,dfa}` (`0 allow`), `QuarantineMask`, Fallible Record Methods (`T ! E`), `W1010` `--strict-safety`, Native `f32` SIMD (`bytes_{dot,axpy,gemm}_f32`), Zero-Copy `bytes_view` | ✅ Live-Verified | ✅ Cross-Verified | ✅ Cross-Verified | ✅ Cross-Verified | ✅ Cross-Verified |
| **v0.8.0 Wave 2:** Static `.rodata` `const` (`41` `std/crypto` tables), `P2` Hot Integer Loops (`brainfuck` `-49.6%`, `fannkuch` `-30.8%`), `L3` `par for`, `RT1` `sleep_ns`/`cpu_pin`/`allow mem.lock` -> `arena_lock`, `STD4` Atomics + `std/sync` | ✅ Live-Verified | ✅ Cross-Verified | ✅ Cross-Verified | ✅ Cross-Verified | ✅ Cross-Verified |
| **v0.8.0 Wave 3:** `--target=wasm32` Phase 3 SIMD128 (`v128`, `10.6×–32×`) + Host Slice ABI, Nested `--sandbox` (`ISSUE-092`/`ISSUE-095`), `ISSUE-093`/`094`/`096`, `7` TLA+ Models (`48/48`), `R1` `SO_REUSEPORT` (`std/http`), `D1` Browser Playground | ✅ Live-Verified | ✅ Cross-Verified | ✅ Cross-Verified | ✅ Cross-Verified (`34/34`) | ✅ Cross-Verified (`16/16`) |
| Strict `W^X` + Exact Binary Floor (`9/9` principles) | ✅ Live-Verified | ✅ Live-Verified | ✅ Live-Verified | ✅ Live-Verified | ✅ Live-Verified (`2,560 B`) |
| Fail-Closed `--sandbox` + Runtime `sandbox_restrict_read` | ✅ Landlock + B7 Pool Barrier | ✅ Landlock + B10 NULL Guard | ✅ Seatbelt + B8 `stlr`/`clrex` + Issue `#61` SBPL dedup | ✅ 3-Layer + Lazy AppContainer (`ISSUE-053` fixed) | 🧪 3-Layer PE32+ |
| **v0.7.0–v0.7.1 Formal Verification:** 5 TLA+ Models (`worker_pool`, `bounded_channel`, `sandbox_ratchet`, `arena_lifetime`, `kv_wal_recovery`) + `E0503` `parallel {}` Guard | ✅ Live-Verified | ✅ Cross-Verified (`E0503`) | ✅ Live-Verified (4-way B8) | ✅ Live-Verified (`E0503`) | 🧪 Cross-Verified |
| **v0.7.0–v0.7.1 Networking:** `tcp_listen_reuseport`, `tcp_set_nodelay`, `tcp_write_slice`, `bytes_starts_with`, Hot-First Seccomp, 128-Batch `epoll_wait`, Multi-Core `--sandbox` HTTP | ✅ Live-Verified (`400/400` MC) | 🧪 Cross-Verified | ✅ Live-Verified | ✅ Live-Verified | 🧪 Cross-Verified (`RT-09` clamped) |
| **v0.7.0–v0.7.1 CPU Optimizer:** Leaf FP/GPR Pools (`d16..d23`+`x14..x15` on AArch64; `xmm6..xmm15`+`rsi/rdi` on `x86_64`), Guarded Loop Versioning, `2.0*x -> add`, Fused `bytes_set` (IEEE-754 Bit-Exact) | ✅ Live-Verified | ✅ Cross-Verified (0 invalid) | ✅ Live-Verified + Issue `#61` (`0x500` + str dedup) | ✅ Cross-Verified (`0` invalid, Win64 ABI safe) | ✅ Live-Verified (AArch64 backend) |
| **v0.7.0–v0.7.1 `--target=wasm32` Phase 2:** `record`/methods/`choice`/`match`, pure string/bytes ops, `given`/`ensure`/`check`, `E0411` (`std/path`, `petri_core`, `sim_core`, `infer_core` 0-import) | ✅ Live-Verified (Node v22) | 🧪 Cross-Verified | ✅ Live-Verified | ✅ Live-Verified | 🧪 Cross-Verified |
| **v0.7.1 One-Line Installers (`scripts/install.sh` / `scripts/install.ps1`):** SHA-256 fail-closed verified standalone install | ✅ Verified | ✅ Verified | ✅ Ready | ✅ Ready | ✅ Ready |
| **v0.6.6–v0.6.16:** `std/deflate`, `fs_list_dir_typed`, `fs_read_nofollow`, `fs_write_nofollow`, `fs_read_range_nofollow`, `stdin_read_max`, `bytes_take_str`, HW `CRC32`, `bytes_dot_i8`, `bytes_dot_q4_k_f64` | ✅ Live-Verified | 🧪 Cross-Verified | ✅ Live-Verified | ✅ Live-Verified | 🧪 Cross-Verified |
| Persistent Multi-Core `parallel {}` Pool + Lock-Free MPMC `Chan` (B1/B4 Fixed) | ✅ Live-Verified (futex) | ✅ Native `clone` | ✅ Live-Verified (pthread) | ✅ Live-Verified (Win32) | 🧪 Win32 threads |
| Hardware SHA-256 (ARMv8 Crypto / `x86_64` SHA-NI) & Pure Zero-Alloc `ed25519_verify_ws` | ✅ Live-Verified | 🧪 Cross-Verified | ✅ Live-Verified | ✅ Live-Verified | 🧪 Cross-Verified |
| Full Unicode `*W` Wide Paths & `\\?\` Long Paths (`> 300` chars) | N/A (UTF-8 POSIX) | N/A (UTF-8 POSIX) | N/A (UTF-8 POSIX) | ✅ Live-Verified | 🧪 Cross-Verified |

### 2.2 Standard Library (`43` Modules) & Test Gate

| Suite / Metric | Linux ARM64 | Linux `x86_64` | Apple Silicon macOS | Windows `x86_64` | Windows ARM64 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| [Diagnostic positions and imported paths](../tests/test_diag_source_spans.spar) | ✅ Live-Verified (`48/48` + 4/4 CLI modes) | Pending | ✅ Live-Verified (`123/123` + 4/4 CLI modes) | ✅ Live-Verified (CLI 4/4 formats) | Pending |
| Pure Core (`std/{path,path_safe,json,test,math,time,mem,fixed,dfa,net_wire,codec}`, `0 allow`) | ✅ Live-Verified | ✅ Live-Verified | ✅ Live-Verified | ✅ Live-Verified | 🧪 Cross-Verified |
| Data, Compression, Web, Wire, Sync, CNSA 2.0 PQC, Generational Arena & Verified Trace (`43` total zero-C modules) | ✅ Live-Verified | ✅ Live-Verified | 🧪 Cross-Verified | 🧪 Cross-Verified | 🧪 Cross-Verified |
| **Comprehensive Test Gate (`make test`)** | ✅ **100% PASS (`0 FAIL`)** | ✅ Live-Verified | ✅ Live-Verified | ✅ Live-Verified | ✅ ARM64 PE64 |

---

## 3. Compiler Resource & Table Budget Ledger (`stage1/`, 13 Extracted Modules + `spar1.spar`)

All concurrent platform sessions MUST stay strictly within their reserved slots so merges stay conflict-free (mirrored in [`AGENTS.md`](../AGENTS.md)):

| Resource | Range | Owner / Allocation | Free Headroom |
| :--- | :--- | :--- | :--- |
| `tbl[147840..155647]` | Within the existing module table, 32 diagnostic origins and 61,696 bytes of packed resolved paths | Shared loader and diagnostic renderer | Fixed bounds |
| `st[0..452]` | Core / shared / Linux / `arena` / Seatbelt / CPUID | Shared compiler frontend & Linux runtimes | `0` |
| `st[453..484]` | Windows PE32+ (`x86_64`, ARM64, `*W` wide paths, AppContainer; `st[478]` target-disjoint slab) | **Windows session** | `0` (32 allocated) |
| `st[485..495]` | Apple Silicon macOS / AArch64 (`485..486` macOS worker pool; `487` `trap_stubs_off`) | **Apple Silicon macOS session** | **8 free** (`st[488..495]`) |
| `st[496..511]` | Shared / frontend (`496..510` used) | Shared frontend | **1 free** (`st[511]`) |
| `st[512..1023]` | Expanded `v0.6+` / `v0.7+` / `v0.8+` / `v0.9+` shared headroom (`512..773` used: DCE, slabs, dir/lstat/nofollow, HW SHA-256/CRC32, futex pool, `Chan`, buffered stdout, SIMD find/dot/Q4_K, v0.7 CPU/net/wasm `637..671`, `ISSUE-091` `672..674`, v0.8.0 Wave 1 `675..683`, v0.8.0 Wave 2 `684..699`, v0.8.2 Phase A `700..715`, v0.9.0 Phase B `716..741`, v0.9.1 `P1.1` OS primitives + `C1`/`P1`/`T1` `742..773`) | Shared (`stage1/spar1.spar`) | **250 free** (`st[774..1023]`) |
| `tbl[0..839839]` | Symbols, DCE spans, leaf inliner, break/continue stacks, strings/diags, `FnSig`, `parallel`/`arena` checks, prover, bounds/LICM | Shared frontend | Fixed |
| `tbl[840000..969151]` | Mach-O relocations / `--target=wasm32` Phase 2 emitter (`840000..872319`, target-disjoint) | **Apple Silicon macOS** / **`wasm32`** | Target-disjoint |
| `tbl[969216..1048575]` | Windows PE32+ IAT & relocations | **Windows session** | Target-disjoint |
| `tbl[1048576..1572863]` | `add_call_patch` (`131,072` slots) | Shared (`stage1/common.spar`) | Expanded (2×) |
| `.bss 0x800000..0x800A17` | Worker pool, FFI `.dynamic`/`.got`, slab/`arena`, sim/CPUID/Win/macOS/HWCAP/futex pool/CRC32 | Platform-partitioned (see `AGENTS.md`) | Exact |
| `.bss 0x800A80..0x803FFF` | Tree-shaken 8 KiB buffered stdout (`0x800A80..0x802FFF`) + Windows/macOS `sandbox_restrict_read` ratchet (`0x803000..0x803FFF`) | Tree-shaken (`0 B` on disk) | Exact |
| `.bss 0x804000..0x824FFF` | `B10` 128 KB return ring (+4 KB headroom) | Shared runtime | Exact |

---

## 4. Multi-Platform Coordination (`sparlang/spar`)

1. **Sync `dev`:** Pull latest `origin/dev` before starting work (`make sync` on Linux ARM64; `git fetch origin && git pull --rebase origin dev` + local platform bootstrap on macOS/Windows/`x86_64`).
2. **Branch & verify:** Work on `feat/<os>-<topic>` off `dev`, keep committed `bin/spar` Linux-ARM64-only, and verify `make check-principles && make llm-context-check && make test` before merging.
3. **Release promotion (`dev -> main`):** Only promote when all 5 gates (including independent Red-Team audit, core + industry benchmarks, and the Meaningful Release-Value Proof Gate) pass cleanly.
