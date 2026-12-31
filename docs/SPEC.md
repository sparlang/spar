# Spar Language Specification

**Spar** is a compiled, memory-safe, capability-sandboxed systems and AI language targeting **Linux AArch64**, **Linux `x86_64`**, and **Apple Silicon macOS (`macos-arm64`)** (plus **Windows via WSL2**), engineered for how **humans and AI collaborate**:

- **Readability of Python, simplicity of Go.**
- **Intent & trust boundaries first** — the compiler infers effects, mutability, ownership, and physical memory layouts.
- **Logical types, not physical storage debt** — write `int`, `0..65535`, `float`, `str`, `bytes`, `[T]`, `{K: V}`, `record`, `choice`, `Secret`, and `Tensor`; the compiler chooses compact, cache-friendly layouts automatically.
- **Native speed, zero GC, zero-C toolchain** — compiles directly via a 100% self-hosted compiler (`bin/spar`) to standalone static `W^X` zero-`libc` ELF64 binaries on Linux (**680 B** AArch64 / **568 B** `x86_64` minimal hello) and `MH_PIE` Mach-O 64 binaries linking only `/usr/lib/libSystem.B.dylib` on Apple Silicon macOS.

---

## 1. Logical Types vs. Compiler-Chosen Physical Layouts

Spar separates **logical semantics** from **physical storage representation**:

| Logical Type | Meaning | Compiler-Chosen Physical Layout |
| :--- | :--- | :--- |
| `int` | Exact signed integer (overflow-checked) | 64-bit register `i64` in registers/locals |
| `lo..hi` (e.g., `0..255`, `1024..65535`, `-100..100`) | Semantic integer range (checked statically + at boundaries) | Auto-packed into tightest byte width (`1B`, `2B`, `4B`, or `8B`) inside records |
| `float` | IEEE-754 floating-point number | Hardware `f64` (AArch64 FP/NEON, `x86_64` SSE2) |
| `bool` | Logical truth (`true` / `false`) | `1B` |
| `str` | UTF-8 text with `{expr}` interpolation | Static `.rodata` slice, zero-copy `{ptr, len}` view, or arena/bump-slab buffer |
| `bytes` | Raw binary byte sequence (distinct from `str`) | Contiguous length-prefixed byte buffer with hardware `f32`/`f64` accessors |
| `[T]` | Ordered sequence | Stack-inline, zero-copy view, or auto-growing heap/arena buffer |
| `{K: V}` | Key-value lookup map | Auto-rehashing open-addressed hash table |
| `record` | Fixed named schema with inline `check` invariants & methods | Auto-packed: ranged fields shrunk to minimal bytes, fields reordered by descending alignment |
| `choice` | Tagged algebraic sum type (exhaustively matched via `match`) | Compact tag + payload layout (`B10` return ring for flat/nested returns) |
| `T?` / `T ! E` | Optional value (`none`) or fallible result with causal error chain | Tagged optional / zero-alloc register-pair result (`try ... with`, `err_root`, `err_json`) |
| `Secret` | Sensitive cryptographic key / token buffer | `mlock`-pinned zero-GC buffer with volatile zeroization (`dmb ish`) and compile-time `E0407` leak prevention |
| `Tensor` | Contiguous multi-dimensional numeric buffer (`f64`) | Copy-on-Write (`tensor_clone`), deterministic `tensor_free`, NEON `f64x2` kernels, 32-core `@` matmul |

Every compiler layout, effect, and verification decision is auditable via `spar inspect [--json] <file.spar>`.

---

## 2. Spar at a Glance

```spar
allow stdout

record ServerConfig {
    port: 1024..65535 = 8080       # compiler packs into 2 bytes + enforces range
    retries: 0..10 = 3             # compiler packs into 1 byte
    timeout: float = 2.5
    active: bool = true
    check retries <= 10

    fn bump_retries() {
        if retries < 10 {
            retries += 1
        }
    }
}

fn clamp_sum(nums: [int], limit: int) int {
    given len(nums) > 0 and limit > 0
    ensure it <= limit

    total = 0
    for n in nums {
        total += n
        if total >= limit { return limit }
    }
    return total
}

example clamp_sum {
    clamp_sum([10, 20, 30], 25) == 25
    clamp_sum([10, 20, 30], 100) == 60
}

run {
    cfg = ServerConfig()
    ans = clamp_sum([10, 20, 30], 45)
    print("Port {cfg.port}, sum={ans}, timeout={cfg.timeout}")
}
```

`ServerConfig` packs into **16 bytes** (`timeout: 8B`, `port: 2B`, `retries: 1B`, `active: 1B`, plus 4 B alignment) instead of 32 bytes—with zero manual bit-width types written by the programmer.

---

## 3. Declarative Trust Boundaries (`allow`, `pure`, `use`, & `--sandbox`)

- **Zero ambient authority by default:** A file with no `allow` statements is strictly pure.
- **File-level capability declarations:**
  ```spar
  allow stdout
  allow alloc
  allow clock
  allow env
  allow fs.read "/etc/myapp"
  allow fs.write "/var/lib/myapp"
  allow net.connect
  allow net.listen
  allow proc "/usr/bin/git"
  allow ffi "/usr/lib/libopenblas.so"
  ```
- **Transitive Call-Graph Effect Inference:** The compiler computes the full transitive effect mask of every function and rejects unauthorized effects (`E0401`) or side effects inside `pure fn` (`E0402`).
- **Zero-Authority Module Imports (`use ... allow ...`):** Imported modules receive zero capabilities unless explicitly delegated by the caller (`use std/fs allow fs.read, alloc`); any undelegated capability use in an imported module fails at compile time (`E0406`).
- **CLI Capability Ceilings (`--max-allow=<csv>`):** Enforces an upper bound on allowed capabilities across `build`, `run`, `check`, `test`, and `sim` (`E0409`).
- **Post-Quantum Governance (`--strict-pqc` & `--cbom`):** `spar inspect --cbom` / `spar build --cbom=<file>` emits a compile-time CycloneDX 1.6 Cryptographic Bill of Materials; `--strict-pqc` rejects classical-only key exchange (`E0408`).
- **Secret Anti-Leak Guard (`E0407`):** Passing a `Secret` value to `print`, logging, or string interpolation is a compile-time error.
- **Kernel-Enforced Sandbox (`--sandbox`):** Lowers the static `allow` manifest directly into **Linux Landlock LSM + Seccomp-BPF (`Seccomp: 2`)** on AArch64 and `x86_64`. On `macos-arm64`, `--sandbox` fails closed until native macOS Seatbelt lands.

---

## 4. Syntax, Algebraic Types, Errors, Generics & Traits

### Core Syntax & Anti-Footgun Rules
- **Comments:** `# ...`
- **Clean blocks:** No semicolons, no parens around `if`/`for` conditions, braces `{ ... }` always required, zero `&`/`&mut`/`->`/`=>`/`::`/`'a` sigil noise.
- **One `for` loop:** `for x in xs`, `for i in 0..n`, `for cond`, `for`.
- **Strict anti-footgun rules:**
  - Explicit `return` in value-returning functions.
  - No implicit numeric conversions (`x as float` / `x as int` explicit).
  - Mixing arithmetic (`+`, `-`, `*`, `/`, `%`) with bitwise (`&`, `|`, `^`, `<<`, `>>`), or mixing `and` with `or`, without parentheses is a compile error (`E0201`).
  - Chained comparisons (`a < b < c`) are a compile error (`E0201`).
  - Checked integer arithmetic by default (overflow & div-by-zero trap unless statically proven safe; explicit wrapping via `+%`, `-%`, `*%`).

### Algebraic Data Types (`choice` / `match`)
```spar
choice Shape {
    Circle(radius: float)
    Rect(w: float, h: float)
    Empty
}
```
`match` expressions enforce exhaustiveness at compile time (`E0701`).

### Fallible Errors (`T ! E`, `try ... with`, & `defer`)
- Functions return `T ! Err` via zero-alloc register pairs.
- `try expr with "context"` propagates errors while attaching automatic `[fn:line]` causal breadcrumbs inspectable via `err_root` and `err_json`.
- Unhandled fallible results are rejected at compile time (`E0703`).
- `defer { ... }` guarantees deterministic LIFO cleanup (such as closing file descriptors or zeroizing `Secret` buffers) on every scope exit and early return.

### Generics (`<T>`) & Static-Dispatch Traits (`trait` / `impl`)
- Functions and `record` types support compile-time monomorphized type parameters (`fn max_of<T>(a: T, b: T) T`, `record Box<T> { val: T }`).
- `trait` / `impl` blocks provide zero-overhead static dispatch with `<T: Trait>` bounds enforced at compile time (`E0802` for missing trait methods, `E0803` for unsatisfied bounds).

---

## 5. Zero-GC Memory Safety, `arena`, `Tensor`, & Structured Concurrency

1. **Value-First Semantics & Exclusivity:** Arguments are read-only by default (compiled to zero-copy views for aggregates); mutating record methods are inferred automatically and overlapping conflicting accesses are rejected (`E0501`).
2. **Scoped Deterministic `arena <budget> { ... }`:**
   - Allocates via an O(1) bump pointer backed by a reusable `mmap` slab and bulk-reclaims at `}` (`trap 104` on budget overflow; compile-time `E0404` checks against `allow alloc` caps).
   - Escaping `str`/`bytes` values are promoted automatically on `return`/`try`/error exit.
3. **Contiguous `Tensor` & `@` Matmul:**
   - Copy-on-Write value semantics (`tensor_clone`), deterministic `tensor_free`, AArch64 NEON `f64x2` fused ops, and 32-core `@` matrix multiplication.
4. **Structured Concurrency (`scope`, `parallel`, `par_map`):**
   - `scope { ... }` and `scope timeout(ms) { ... }` (with `scope_expired()`) provide structured lifetimes and cooperative deadlines integrated with `epoll`/`kqueue` (`std/async`) and `spar sim`.
   - `parallel { ... }` and `par_map(xs, fn)` execute across up to 32 native worker threads with deterministic single-threaded fallback on resource limits.

---

## 6. Executable Intent, Static Prover & AI-Native Contracts

- **`given cond`** — precondition verified statically via the `[min, max]` interval & linear-inequality prover or guarded at runtime (`trap 104`).
- **`ensure cond`** — postcondition checked on every `return` (`it` binds the return value); `spar check --prove` disproves violations with concrete counterexamples (`E0605` / `E0604`) and verifies division/overflow safety statically.
- **`check cond`** — `record` invariant enforced on construction and after mutating methods.
- **`example name { ... }`** — executable specifications compiled and run natively by `spar test [--cached]`.
- **`@schema` & `tool fn`** — generate compile-time JSON Schema Draft 2020-12 (`schema_json(T)`) and OpenAI/Anthropic/MCP tool descriptors (`tool_schema_json(fn)`, `spar doc --schema`) with compiler + kernel capability enforcement on every agent tool.

---

## 7. Machine-Native Tooling (`spar`)

All **15 CLI subcommands** ship inside the single self-hosted `bin/spar` binary (plus standalone portable [`tools/spar_mcp.spar`](../tools/spar_mcp.spar) for MCP IDE/agent integration):

| Subcommand | Purpose & Key Flags |
| :--- | :--- |
| `spar build <file.spar>` | Emit standalone native binary (`-o <out>`, `--target=aarch64\|x86_64\|macos-arm64`, `--sandbox`, `--max-allow=<csv>`, `--strict-pqc`, `--cbom=<file>`, `--strip-view`) |
| `spar run <file.spar>` | Compile natively and execute immediately (`--sandbox`, `--max-allow=<csv>`) |
| `spar test <file.spar>` | Compile and run all `example` blocks natively (`--cached` for semantic-hash result caching, `--sandbox`) |
| `spar check <file.spar>` | Run full static analysis, linter, and prover (`--prove`, `--diag=json`, `--format=agent`, `--compact`, `--strict`, `--release`, `--fix-safe`, `--max-allow=<csv>`, `--strict-pqc`) |
| `spar inspect <file.spar>` | Emit packed record layouts, sequence representations, effects, and cryptographic inventory (`--json`, `--cbom`) |
| `spar ir <file.spar>` | Dump SparIR and/or write compact binary `.scir` (`--out <file.scir>`) |
| `spar doc <file.spar>` | Synthesize API, contract, effect, layout, and JSON Schema docs on demand (`--json`, `--md`, `--schema`, `--symbol <name>`) |
| `spar fmt <file.spar>` | Canonical 1-way idempotent formatter (`--check`, `-w`/`--write`, `--strip-comments`) |
| `spar query <file.spar>` | Content-addressed semantic code graph & transitive dependency lookup (`--deps <symbol>`, `--json`) |
| `spar agent-check <file.spar>` | Emit machine-applicable `fix_hint` patches and per-function semantic hashes (`--json`) |
| `spar repl` | Sub-millisecond AOT interactive REPL (`-q`/`--quiet`, `--sandbox`) |
| `spar sim <file.spar>` | Deterministic simulation with virtualized clock/PRNG & fault injection (`--seed=<N>`, `--runs=<N>`, `--fault-rate=<R>`, `--view=<trace>`, `--sandbox`) |
| `spar view <file.spartrace>` | Render `.spartrace` v1.0 visual notebooks (`--tui`, `--json`, `--html=<out.html>`) |
| `spar explain <code>` | Print dual-layer explanation and fix examples for any diagnostic code (backed by [`docs/diagnostics/`](diagnostics/)) |
| `spar guide <cmd>` | Query and verify runnable idiomatic recipes (`list`, `search`, `show`, `export`, `verify` over [`guide/`](../guide/)) |

### Native Targets
- `--target=aarch64` — Linux AArch64 static zero-`libc` `W^X` ELF64 (primary host)
- `--target=x86_64` — Linux `x86_64` static zero-`libc` `W^X` ELF64
- `--target=macos-arm64` — Apple Silicon macOS `MH_PIE` 16 KB `W^X` Mach-O 64 (zero-Xcode, `/usr/lib/libSystem.B.dylib` only)

### Diagnostics Taxonomy
- **Compile Errors (`E0201..E0803`, `E0409`):**
  - `E0201` ambiguous precedence / chained comparison; `E0301` type mismatch; `E0311` call arity mismatch
  - `E0401` disallowed effect; `E0402` effect in `pure fn`; `E0404` arena exceeds `allow alloc`; `E0406` module capability escalation; `E0407` `Secret` leak; `E0408` classical-only KEX under `--strict-pqc`; `E0409` exceeds `--max-allow`
  - `E0501..E0503` mutability / ownership exclusivity; `E0601..E0605` contract & static prover violations (`E0605` counterexample)
  - `E0701` non-exhaustive `match`; `E0703` ignored `T ! E` error; `E0801..E0804` generic & trait bound violations (`E0802` missing method, `E0803` unsatisfied bound)
- **Warnings & Performance Lints (`W1xxx` / `P2xxx`):**
  - `W1001` unused variable, `W1002` unused import, `W1003` ignored error/quarantine/resource, `W1004` over-privileged unused `allow`
  - `P2001` quadratic string concatenation in loop, `P2002` unbounded allocation in hot loop without `arena`
  - Warnings become errors under `--strict` / `--release`, support audited inline suppressions via `@suppress(CODE, reason: "...")`, and emit token-dense JSON under `--format=agent` (or `SPAR_AGENT=1`).
