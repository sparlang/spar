# SparLang Core Language & Standard Library Architecture Specification

**Status:** Authoritative Core & Stdlib Architecture Reference (`v0.7.2` Live → `v0.8.0` Planned → `v0.9.0+` Horizon)  
**Dividing Principle:** Put a primitive in the **Core Language (`stage1/`)** *only* if the compiler must understand it to prove memory safety, enforce capabilities, verify contracts/ranges, eliminate data races, or lower directly to SIMD/native/Wasm hardware. Everything else belongs in **`std/`** or standalone packages (`0 B` compiler bloat).  
**Related Specs:** [Principles](../PRINCIPLES.md) · [Architecture](ARCHITECTURE.md) · [Language Spec](SPEC.md)

---

## 1. Core Language Primitives (Compiler-Known)

SparLang is engineered around **seven compact, orthogonal compiler-known primitive categories** — keeping the self-hosted compiler zero-C, zero-LLVM, and under 4 MB while preserving exact minimal binary floors (`680 B` Linux AArch64, `568 B` Linux `x86_64`, `2,048 B` Windows PE32+, `33,300 B` signed macOS Mach-O, `37 B` Wasm32).

### 1.1 Exact Numeric Types, Refinement Ranges & Algebraic Data Types
- **Unambiguous Fixed-Width Default Scalars (Live):** `int` is **always** signed 64-bit (`i64`) and `float` is **always** IEEE-754 `f64` across every target (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`, `wasm32`). Signed integer overflow traps fail-closed (`trap 101`); wrapping arithmetic is explicit (`+%`, `-%`, `*%`).
- **Ranged Refinement Integers (Live):** Bounded integer types such as `1..100` or `1024..65535` are proven statically by the interval prover (`E0601`) and guarded at runtime (`trap 105`).
- **Flat Algebraic Data Types (Live):** Auto-packed `record` types with embedded `check` invariants, tagged `choice` unions with exhaustive `match` (`E0701`), and zero-null `T?` optionals (`none` / `or`). Zero class inheritance, zero hidden vtables, zero null pointer dereferences.
- **`v0.8.0` Additions:** Compile-time `const` scalars and static `.rodata` immutable tables (`0` runtime allocation/init overhead), plus tree-shaken `f32` SIMD compute intrinsics (`bytes_dot_f32`, `bytes_axpy_f32`, `bytes_gemm_f32`) for `2×–3×` faster ML/DSP throughput and `50%` lower buffer RAM.
- **Kept Out of Core (Moved to `std/` or Deferred):**
  - Deterministic fixed-point math (`Q32.32` / `Q48.16`) lives in pure `0 allow` **`std/fixed.spar`** (`v0.8.0`), adding `0 B` to `bin/spar`.
  - Physical dimensional units (`f32<N*m>`) are deferred to `v0.9.0+` (single-field `record` wrappers + `given`/`ensure` + `NaN` safety lint cover `v0.8.0` without heavy dimensional algebra in typeck).

### 1.2 Split Memory, Arenas & Ownership (Zero-GC)
- **Scoped Region Arenas (Live):** `arena N { ... }` with `arena_reset()` provides `O(1)` bump allocation, compile-time memory budget verification (`E0404`), safe `B10` return-ring promotion, and deterministic bulk reclamation with `0 ms` GC pauses.
- **Bounds-Checked Views & Read-Only Ownership (Live):** Contiguous `bytes`, `str`, and `[T]` collections with statically proved bounds elision (`E0603`) + runtime `trap 103`, read-only-by-default function parameters (`E0501`), mutable aliasing rejection (`E0502`), and `mmap_readonly` file mapping.
- **Copy-on-Write (`CoW`) on Bulk Handles (Live):** `Tensor` uses CoW structural sharing so value ergonomics never copy megabytes unnecessarily while hot scalar/slice loops avoid per-element refcount traffic.
- **`v0.8.0` Additions:** Zero-copy read-only `bytes_view` sub-slices over `mmap` and `bytes` buffers (`0` copy allocations), plus opt-in `allow mem.lock` (`arena_lock()`) for real-time robotics/control loops.

### 1.3 Native Compute Plane (`Tensor` + `@schema`)
- **Native `Tensor` (Live):** Compiler-known `Tensor` type with NEON/AVX2/FMA matrix multiplication (`@`), elementwise/reduction kernels, CoW semantics, and `arena` placement.
- **Compile-Time `@schema` (Live):** Zero-reflection JSON schema synthesis (`schema_json`, `tool_schema_json`) and monomorphized `json_decode<T>`.
- **Where `Table` Belongs:** Columnar Structure-of-Arrays (SoA) tables belong in **`std/table.spar`** (upgraded with columnar quarantine bitmasks in `v0.8.0`) and binary `SGRID01!` storage (`spar-grid`), **not** hardcoded into `stage1/`.
- **Deferred (`v0.9.0+`):** Symbolic dependent tensor shapes (`Tensor<f16, [B, T, D]>`) and restricted `@kernel` / `@grad` IR.

### 1.4 Behavioral Contracts & Lexically-Scoped Capabilities
- **Contracts (Live):** `given` preconditions, `ensure` postconditions (with `it` result binding), and `record check` invariants — proved statically by the interval prover (`spar check --prove`) and lowered to minimal runtime traps (`trap 104`) where dynamic.
- **Lexically-Scoped `allow` Capabilities & Kernel `--sandbox` (Live):** Effects are declared explicitly one-per-line at module scope (`allow stdout`, `allow alloc`, `allow fs.read(...)`, `allow net.listen`, `allow proc(...)`, `allow clock`, `allow rand`, etc.), checked transitively across the call graph (`E0401..E0410`), attenuated across module boundaries via Zero-Authority `use mod allow ...` (`E0406`), stripped at codegen when unused, and enforced in the OS kernel via `--sandbox` (Linux Landlock LSM + Seccomp-BPF, macOS Seatbelt SBPL, Windows Job Objects + Process Mitigations + Low IL / AppContainer).
- **`v0.8.0` Additions:** `NaN`-safe safety-contract lint (`W1010` / `--strict-safety`) catching unguarded IEEE-754 `NaN` comparisons in `given`/`ensure` and safety guards, plus Windows nested `--sandbox` `proc_exec` hardening (`ISSUE-092`).
- **Explicitly Rejected (`cap` Parameter Threading):** Passing `cap net, cap fs, cap clock` tokens as explicit parameters through every function signature adds heavy boilerplate with zero additional security beyond SparLang's transitive `allow` effect checker, `pure fn` (`0 allow`), and `use mod allow ...` attenuation.

### 1.5 Dual-Channel Error Handling
- **Zero-Alloc Recoverable Errors (Live):** `T ! Err` values with `fail`, `try ... with` causal error traces (`err_root`, `err_json`), `catch`, `or`, `defer { ... }` deterministic LIFO cleanup, and compile-time unhandled-error rejection (`E0703`).
- **`v0.8.0` Additions:**
  1. **Fallible `record` methods (`T ! E` on methods)** — lifting the `E0702` method restriction so stdlib and domain libraries never need duplicate top-level wrapper functions.
  2. **Columnar Quarantine Bitmasks (`std/table.spar`)** — flagging and diverting malformed rows in streaming datasets without crashing control flow.

### 1.6 Structured Concurrency & Race-Free Parallelism
- **Compile-Time Race-Free Parallelism (Live):** `parallel { ... }` blocks with static write-conflict & purity verification (`E0503`), pure-only `par_map` (`E0405`), TLA+-verified bounded `Chan` channels, persistent futex/pthread/Win32 worker pools, and `std/async` (`epoll`/`kqueue`/IOCP).
- **`v0.8.0` Additions:** `par for` data-parallel loop sugar over disjoint slices/chunks, structured cancellation scopes, and capability-gated real-time primitives (`sleep_ns`, `cpu_pin`).

### 1.7 Explicit Determinism (`spar sim`)
- **Zero Ambient Time or Entropy (Live):** Calling clock or randomness builtins without `allow clock` / `allow rand` fails at compile time (`E0401`). Running under `spar sim --seed N` deterministically substitutes virtual time and seeded PRNG across the entire binary without changing source code.

---

## 2. Standard Library (`std/`) Architecture & Pure-Authority Separation

`PRINCIPLES.md` enforces a hard security boundary: **pure core modules (`std/path`, `std/json`, `std/test`, `std/math`, `std/time`, plus new pure `std/mem`, `std/dfa`, `std/fixed`) MUST remain `0 allow`** so they can never perform I/O or escalate authority. We therefore keep pure parsers/codecs strictly separated from capability-gated I/O modules rather than collapsing them into monolithic `std/io` or `std/codec` packages.

| Domain | Shipped Live (`v0.7.2` / `dev`) | Pure (`0 allow`)? | `v0.8.0` Additions / Upgrades |
| :--- | :--- | :---: | :--- |
| **Memory & Binary Views** | `mmap_readonly`, `bytes_*` builtins | Mixed | **NEW `std/mem.spar`** (pure endian codecs, aligned slice helpers, ring cursors + zero-copy `bytes_view`) |
| **Fixed-Point Math** | `std/math`, `std/stats`, `std/bigint` | `std/math`: **Yes** | **NEW `std/fixed.spar`** (pure `0 allow` deterministic `Q32.32` / `Q48.16` arithmetic) |
| **Synchronization** | `Chan`, `parallel {}`, `par_map` | Runtime | **NEW `std/sync.spar`** (atomics, lock-free SPSC/MPSC rings, barriers for `1,000 Hz` control loops) |
| **Filesystem & Paths** | `std/path` (`0 allow`), `std/fs` (`fs.*`) | `std/path`: **Yes** | Keep strictly split; add zero-copy `mmap_readonly` helpers |
| **Networking & PQC Mesh** | `std/dns`, `std/tls`, `std/http`, `std/https`, `std/mesh`, `std/async` | No (`net.*`) | Multi-core `SO_REUSEPORT` worker fan-out helper (`> 1.5M req/s`) *(QUIC deferred to `v0.9.0+`)* |
| **Post-Quantum Crypto** | `std/crypto` (`BLAKE3`, `ML-KEM-768`, `ML-DSA-65`, `ChaCha20-Poly1305`, `AES-GCM`, CSPRNG), `std/x509`, `std/provenance` | `alloc` / `rand` | Static `.rodata` constant tables (`0` startup heap allocs) |
| **AI & Vector Search** | `std/ml`, `std/vec`, `std/llm` (`allow alloc`) | `alloc` | Classical ML, LoRA/DPO/AllReduce, HNSW vector search, and structured LLM tool-calling |
| **Automata & Grammar** | `std/regex`, `std/dfa` (`0 allow`) | `std/dfa`: **Yes** | Pure `0 allow` deterministic finite-state automata & linear-time Thompson NFA regex |
| **Data & Codecs** | `std/json` (`0 allow`), `std/csv`, `std/deflate`, `std/table`, `std/kv` | `std/json`: **Yes** | Add **columnar quarantine bitmasks** to `std/table.spar` *(keep `std/json` pure `0 allow`)* |
| **Observability & Sim** | `std/trace`, `std/log`, `std/test` (`0 allow`), `std/time` (`0 allow`), `spar sim` | `test`/`time`: **Yes** | Extended `spar sim` fault-injection & ring-replay hooks |
| **UI & Browser** | `std/view`, `--target=wasm32` (`0`-import cores) | `0 allow` core | Wasm32 Phase 3 (`SIMD128` + linear-memory host ABI) *(WebGPU `spar-web` deferred to `v0.9.0+`)* |

---

## 3. Verified Pure-SparLang Core Primitive Example (`0 allow`)

```spar
# Demonstrates live SparLang core primitives: ranged ints, flat record check,
# tagged choice + exhaustive match, given/ensure contracts, and 0-allow purity.

record BoundedSlot {
    cap: 2..65536 = 1024
    idx: int = 0
    check idx >= 0
    check idx < cap
}

choice StepOutcome {
    Accepted(int)
    Quarantined(int)
}

pure fn advance_slot(s: BoundedSlot) BoundedSlot {
    given s.cap >= 2
    given s.idx >= 0
    given s.idx < s.cap
    next_i = (s.idx + 1) % s.cap
    return BoundedSlot(cap: s.cap, idx: next_i)
}

pure fn classify_reading(val_milli: int, limit_milli: int) StepOutcome {
    given limit_milli >= 1
    if (val_milli < (0 - limit_milli)) or (val_milli > limit_milli) {
        return StepOutcome.Quarantined(val_milli)
    }
    return StepOutcome.Accepted(val_milli)
}

pure fn outcome_code(o: StepOutcome) int {
    ensure it >= 0
    match o {
        StepOutcome.Accepted(_v) { return 0 }
        StepOutcome.Quarantined(_v) { return 1 }
    }
    return 1
}
```

---

## 4. Explicit Non-Goals (Constitutional Guardrails)

Rejecting legacy language bloat keeps `bin/spar` fast, auditable, and zero-C:

- **No Tracing Garbage Collector:** `arena` + stack values + coarse `CoW` cover systems, ML, data, and robotics workloads with `0 ms` GC pauses.
- **No OOP Inheritance, Exceptions, or Ambient `null`:** Composition (`record`/`choice`/`trait`) and explicit `T?` / `T ! Err` values keep control flow predictable for both humans and AI agents.
- **No Runtime Reflection or Dynamic `eval`:** Compile-time monomorphization and `@schema` replace reflection and eliminate dynamic code-execution surfaces.
- **No `cap` Parameter Threading Noise:** Module-level `allow`, `pure fn` (`0 allow`), `use mod allow ...` attenuation, and kernel `--sandbox` enforce least privilege without polluting every function signature.
- **No Monolithic Pure+I/O Stdlib Bloat or 2,000-Op ML Frameworks:** Keep `std/` small, composable, and pure-separated; high-level frameworks live in external user packages.
