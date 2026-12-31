# `spar-kernel` (Tier 1) — Step 1 State-Machine Inventory & Step 2 TLC-Verified TLA+ Models

> Produced under the 2-Step Formal Modeling Protocol in [`AGENTS.md`](../../AGENTS.md) §4c to formally verify `spar-kernel` proof-checker invariants.  
> **Related Models:** [`STATE_MACHINE_INVENTORY.md`](STATE_MACHINE_INVENTORY.md) · [`NET_CORE_STATE_MACHINES.md`](NET_CORE_STATE_MACHINES.md)  
> **Step 1** audits ALL implicit state machines in `spar-kernel` (`kernel_core.spar` + `export_ndjson.spar`), enumerating every state variable, exact domain, valid transition, and forbidden/illegal state combination that MUST fail closed (`K0001..K0099`).  
> **Step 2** provides minimal, TLC-verified TLA+ specifications and `.cfg` files in this directory ([`spar_kernel_env_monotonicity.tla`](spar_kernel_env_monotonicity.tla), [`spar_kernel_defeq_cache.tla`](spar_kernel_defeq_cache.tla)), cross-verified by both **TLC 2.16** and the zero-dependency exact BFS + Tarjan-SCC verifier in [`tests/test_formal_models.py`](../../tests/test_formal_models.py).

---

## Executive Summary

| Machine | Target Subsystem (`spar-kernel` Tier 1) | TLA+ Spec & TLC Config | Safety Invariants | Temporal / Liveness Properties | TLC 2.16 & Exact BFS + Tarjan-SCC Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **#1** | Environment Commit Monotonicity & Atomic Rollback (`KernelEnv` in `kernel_core.spar`, §3.5–§3.6) | [`spar_kernel_env_monotonicity.tla`](spar_kernel_env_monotonicity.tla) / [`spar_kernel_env_monotonicity.cfg`](spar_kernel_env_monotonicity.cfg) | `TypeOK`, `DeclCountExact`, `NoPartialOrTaintedCommit`, `AtomicInductiveBlocks`, `AxiomLedgerExact`, `RollbackCleanError`, `EnvStrictlyMonotonic` | `StrictMonotonicEnv`, `EveryStagedResolves` | **446 distinct states** (747 generated, depth 10, `< 1s`), `0` violations, `100%` terminal SCCs in `DONE` (`AtomicCommitOnly=FALSE` catches `NoPartialOrTaintedCommit` in 3 steps / 29 TLC states) |
| **#2** | `is_def_eq` Memoization Cache Soundness across Local Context, Binder Opening & Worklist Bounds (`kernel_core.spar`, §2, §3.3–§3.4) | [`spar_kernel_defeq_cache.tla`](spar_kernel_defeq_cache.tla) / [`spar_kernel_defeq_cache.cfg`](spar_kernel_defeq_cache.cfg) | `TypeOK`, `NoStaleCacheHit`, `CacheScopedToLiveContext`, `BoundedWorklistDepth`, `StrictlyIncreasingEpochs`, `CleanStacksAtRest` | `EventuallyTerminates` | **674 distinct states** (1,689 generated, depth 13, `< 1s`), `0` violations, `100%` terminal SCCs in `DONE` (`ScopeTagCache=FALSE` catches `CacheScopedToLiveContext` in 4 steps & `NoStaleCacheHit` in 5 steps; `EnforceDepthCap=FALSE` catches `BoundedWorklistDepth` in 4 steps / 20 TLC states) |

---

## Machine #1 — Environment Commit Monotonicity & Atomic Rollback (`KernelEnv`)

**Target Implementation (`T1-A`):** `KernelEnv` declaration staging, verification (`k_check_axiom`, `k_check_def`, `k_check_quot`, `k_check_inductive_block`), axiom ledger tracking (`k_collect_axioms`), and atomic commit/rollback in pure `0 allow` `kernel_core.spar`.  
**TLA+ Spec:** [`spar_kernel_env_monotonicity.tla`](spar_kernel_env_monotonicity.tla) ([`spar_kernel_env_monotonicity.cfg`](spar_kernel_env_monotonicity.cfg)).

### 1. State Variables & Exact Domains

| Variable | Exact Domain | Kernel Semantics (`KernelEnv`) |
| :--- | :--- | :--- |
| `phase` | `{"IDLE", "STAGED", "CHECKING_POS", "COMMITTING", "ROLLING_BACK", "DONE"}` | Active declaration-verification lifecycle stage. |
| `cur_id` | `1..(MaxDecls + 1)` (`MaxDecls = 2` in TLC config) | Monotonic stream index of the next candidate declaration. |
| `decl_count` | `0..(2 * MaxDecls)` | Published count of committed declaration items (`k_stats_decls`); MUST always equal `Cardinality(committed_decls)`. |
| `staged_decls` | `SUBSET (DeclIds \X {"MAIN", "REC"})` | Isolated scratch set holding candidate items before commit (`{<<id, "MAIN">>}` for `AXIOM`/`DEF`; `{<<id, "MAIN">>, <<id, "REC">>}` for coupled `IND_BLOCK`). |
| `staged_kind` | `{"NONE", "AXIOM", "DEF", "IND_BLOCK"}` | Kind of currently staged candidate declaration. |
| `staged_defect` | `{"NONE", "DUP_NAME", "BAD_TYPE", "DISALLOWED_AXIOM", "BAD_POS", "BAD_REC"}` | Ground-truth soundness defect of the candidate declaration (modeling adversarial export inputs from §5 Gate 2). |
| `committed_decls` | `SUBSET (DeclIds \X {"MAIN", "REC"})` | Immutable, monotonically growing committed kernel environment. |
| `committed_kinds` | `[DeclIds -> {"NONE", "AXIOM", "DEF", "IND_BLOCK"}]` | Immutable kind record per committed declaration ID; once non-`"NONE"`, MUST never change. |
| `axiom_ledger` | `SUBSET DeclIds` | Exact set of committed `AXIOM` IDs feeding `--allow-axioms` and signed JSON verdicts (`k_collect_axioms`). |
| `step_budget` | `0..MaxSteps` (`MaxSteps = 2` in TLC config) | Remaining `--max-steps` reduction budget for the active declaration check. |
| `err_code` | `{"K_OK", "K0006", "K0040", "K0042", "K0044", "K0046", "K0080"}` | Exact fail-closed status code (`0` = `K_OK`, non-zero `K00xx` on any rejection). |
| `tainted_decls` | `SUBSET DeclIds` | Ghost set of declaration IDs that failed duplicate, allowlist, typing, positivity, recursor, or step-budget verification. |
| `monotonic_violation` | `BOOLEAN` | Ghost safety latch set `TRUE` if `committed_decls` or `axiom_ledger` ever shrinks, or if an existing entry in `committed_kinds` is overwritten. |

### 2. Valid Transitions & Triggering Events

| Transition | Guard (Preconditions) | State Update & Kernel Contract |
| :--- | :--- | :--- |
| **`StageDecl(k, df)`** | `phase = "IDLE" /\ cur_id <= MaxDecls /\ k \in {"AXIOM", "DEF", "IND_BLOCK"} /\ df \in ValidDefectsForKind(k)` | Loads candidate items into scratch `staged_decls` without touching `committed_decls`, `decl_count`, or `axiom_ledger`; resets `step_budget' = MaxSteps`, `err_code' = "K_OK"`, `phase' = "STAGED"`. |
| **`ConsumeWorkStep`** | `phase \in {"STAGED", "CHECKING_POS"} /\ step_budget > 0` | Models WHNF / `is_def_eq` reduction work consuming 1 unit of `step_budget`. |
| **`CheckTypeStepExhausted`** | `phase = "STAGED" /\ step_budget = 0` | Fails closed with `err_code' = "K0080"` (`--max-steps` exceeded), records `cur_id` in `tainted_decls`, transitions to `"ROLLING_BACK"`. |
| **`CheckTypeFail`** | `phase = "STAGED" /\ step_budget > 0 /\ staged_defect \in {"DUP_NAME", "DISALLOWED_AXIOM", "BAD_TYPE"}` | Consumes 1 step, maps defect to exact error (`K0006` / `K0046` / `K0040`), records `cur_id` in `tainted_decls`, transitions to `"ROLLING_BACK"`. |
| **`CheckTypePassSimple`** | `phase = "STAGED" /\ step_budget > 0 /\ staged_kind \in {"AXIOM", "DEF"} /\ staged_defect = "NONE"` | Consumes 1 step, transitions directly to `"COMMITTING"` with `err_code' = "K_OK"`. |
| **`CheckTypePassInductive`** | `phase = "STAGED" /\ step_budget > 0 /\ staged_kind = "IND_BLOCK" /\ staged_defect \in {"NONE", "BAD_POS", "BAD_REC"}` | Consumes 1 step, transitions to `"CHECKING_POS"` while leaving `committed_decls` & `decl_count` untouched (`AtomicCommitOnly = TRUE`). |
| **`CheckPosStepExhausted`** | `phase = "CHECKING_POS" /\ step_budget = 0` | Fails closed with `err_code' = "K0080"`, records `cur_id` in `tainted_decls`, transitions to `"ROLLING_BACK"`. |
| **`CheckPosFail`** | `phase = "CHECKING_POS" /\ step_budget > 0 /\ staged_defect \in {"BAD_POS", "BAD_REC"}` | Consumes 1 step, fails closed with `K0042` (non-positive inductive) or `K0044` (forged constructor/recursor), marks `cur_id` tainted, transitions to `"ROLLING_BACK"`. |
| **`CheckPosPass`** | `phase = "CHECKING_POS" /\ step_budget > 0 /\ staged_defect = "NONE"` | Consumes 1 step, transitions to `"COMMITTING"` with `err_code' = "K_OK"`. |
| **`CommitAtomic`** | `phase = "COMMITTING"` | Atomically publishes `committed_decls' = committed_decls \cup staged_decls`, `decl_count' = Cardinality(committed_decls')`, updates `axiom_ledger` iff `staged_kind = "AXIOM"`, seals immutable `committed_kinds[cur_id]`, clears `staged_decls' = {}`, advances `cur_id' = cur_id + 1`, enters `"IDLE"` (or `"DONE"`). |
| **`RollbackAtomic`** | `phase = "ROLLING_BACK"` | Discards `staged_decls' = {}`, leaves `committed_decls`, `decl_count`, `committed_kinds`, and `axiom_ledger` completely unchanged, preserves exact non-OK `err_code`, advances `cur_id' = cur_id + 1`, enters `"IDLE"` (or `"DONE"`). |
| **`DoneStutter`** | `phase = "DONE"` | Terminal stutter keeping `vars` unchanged. |

### 3. Potential Illegal State Combinations & Missing Transitions (MUST Reject Fail-Closed)

1. **[CRITICAL — Partial Inductive Block Commit (`Ind` Published Before Positivity / Recursor Check)]**  
   *Spec Reference:* `k_check_inductive_block` transactional staging invariant.  
   *Illegal State:* `<<d, "MAIN">> \in committed_decls` while `<<d, "REC">> \notin committed_decls`, or `d \in tainted_decls` while `<<d, "MAIN">> \in committed_decls` (e.g., inserting the inductive type into the live lookup table so constructor type-checking can reference it, then forgetting to roll back on `K0042` positivity failure, `K0044` forged recursor, or `K0080` step exhaustion).  
   *Required Enforcement:* Stage mutual inductive headers in an isolated temporary slice (or transactional watermark `saved_decl_len` rolled back atomically before returning any error `!= 0`). Setting `AtomicCommitOnly = FALSE` reproduces this exact bug against `NoPartialOrTaintedCommit` in 3 steps (29 TLC states).
2. **[CRITICAL — Tainted or Disallowed Axiom Leaking into `axiom_ledger`]**  
   *Spec Reference:* §3.5(1), §3.6 (`K0046`), §4 (`--allow-axioms`).  
   *Illegal State:* `d \in axiom_ledger` while `committed_kinds[d] /= "AXIOM"` or `d \in tainted_decls`, OR a committed `AXIOM` missing from `axiom_ledger` (silent unsoundness / forged trust receipt!).  
   *Required Enforcement:* `AxiomLedgerExact` enforces `d \in axiom_ledger <=> committed_kinds[d] = "AXIOM"` and `axiom_ledger \cap tainted_decls = {}`.
3. **[CRITICAL — Environment Non-Monotonicity / Silent Declaration Overwrite (`K0006` Bypass)]**  
   *Spec Reference:* §2 ("reject duplicate declaration name"), §3.6 (`K0006`).  
   *Illegal Transition:* Overwriting an existing committed name (`committed_kinds[d] /= "NONE"`) with a new type/value, or shrinking `committed_decls` / `decl_count` after commit.  
   *Required Enforcement:* `StrictMonotonicEnv` and `EnvStrictlyMonotonic` enforce `committed_decls \subseteq committed_decls'`, `axiom_ledger \subseteq axiom_ledger'`, `decl_count <= decl_count'`, and permanent immutability of every committed entry.
4. **[HIGH — Silent Rollback Returning `K_OK` or Leaving Stale `staged_decls`]**  
   *Spec Reference:* §2 ("Fail-Closed Rejection").  
   *Illegal State:* `phase = "ROLLING_BACK"` with `err_code = "K_OK"`, or `phase \in {"IDLE", "DONE"}` with `staged_decls /= {}`.  
   *Required Enforcement:* `RollbackCleanError` guarantees every rollback carries a non-zero `K00xx` error and clears scratch state before any subsequent declaration can be staged.

---

## Machine #2 — `is_def_eq` Memoization Cache Soundness across Local Context & Binder Opening

**Target Implementation (`T1-A`):** `is_def_eq`, `whnf`, explicit heap/arena worklist, local context stack (`LocalDecl { fvar_id, typ, val_opt }`), and `(e1, e2)` equivalence memoization table (`defeq_cache`) in pure `0 allow` `kernel_core.spar`.  
**TLA+ Spec:** [`spar_kernel_defeq_cache.tla`](spar_kernel_defeq_cache.tla) ([`spar_kernel_defeq_cache.cfg`](spar_kernel_defeq_cache.cfg)).

### 1. State Variables & Exact Domains

| Variable | Exact Domain | Kernel Semantics (`is_def_eq` / WHNF) |
| :--- | :--- | :--- |
| `query_state` | `{"ACTIVE", "RESULT_TRUE", "RESULT_FALSE", "ERR_STEPS", "ERR_DEPTH", "DONE"}` | Top-level `is_def_eq` query lifecycle phase. |
| `queries_done` | `0..MaxQueries` (`MaxQueries = 2` in TLC config) | Completed queries across the verification session (testing same-env reuse and cross-env reset). |
| `ctx_depth` | `0..MaxDepth` (`MaxDepth = 2` in TLC config) | Current local context binder nesting depth (number of live `LocalDecl` frames). |
| `fvar_epoch` | `0..MaxEpochs` (`MaxEpochs = 2` in TLC config) | Strictly monotonic counter incremented on every `OpenBinder`, giving every opened `FVar` / local-`let` binder a globally unique epoch ID. |
| `active_epochs` | `Seq(1..MaxEpochs)`, `Len(active_epochs) = ctx_depth` | Live stack of active binder epochs (`active_epochs[k]` = unique epoch of the binder currently open at depth `k`). |
| `cache_entries` | `SUBSET (Pairs \X (0..MaxDepth) \X (0..MaxEpochs) \X (1..MaxEnvVer))` | Memoized `(e1, e2)` equivalence entries tagged with `<<pair, rec_depth, rec_epoch, rec_env>>`. |
| `env_version` | `1..MaxEnvVer` (`MaxEnvVer = 2` in TLC config) | Monotonic committed environment version (incremented on env commit or reset). |
| `whnf_stack_depth` | `0..(MaxDepth + 1)` | Explicit heap/arena WHNF & structural-congruence worklist depth (MUST stay `<= MaxDepth`; `MaxDepth + 1` exists solely so `EnforceDepthCap = FALSE` can witness overflow). |
| `step_budget` | `0..MaxSteps` (`MaxSteps = 4` in TLC config) | Remaining `--max-steps` reduction budget for the active `is_def_eq` query. |
| `err_code` | `{"K_OK", "K0080", "K0081"}` | Exact fail-closed resource guardrail code (`K0080` = `--max-steps`, `K0081` = `--max-depth`). |
| `stale_hit` | `BOOLEAN` | Ghost safety flag set `TRUE` if `LookupCache` ever hits an entry failing `EntryValid(e)`. |
| `depth_overflow` | `BOOLEAN` | Ghost safety flag set `TRUE` if `whnf_stack_depth` ever exceeds `MaxDepth`. |

**Exact Weakening & Scope-Soundness Predicate `EntryValid(e)`:**
An entry `e = <<pair, rec_depth, rec_epoch, rec_env>>` is valid in state `(ctx_depth, active_epochs, env_version)` **if and only if**:
```tla
EntryValid(e) ==
    /\ e[4] = env_version
    /\ IF e[2] = 0
       THEN e[3] = 0
       ELSE /\ e[2] >= 1
            /\ e[2] <= ctx_depth
            /\ active_epochs[e[2]] = e[3]
```
- Root-context entries (`rec_depth = 0, rec_epoch = 0`) are valid in any context extension under the **same** `env_version` (by CIC context weakening), but invalidated immediately on `env_version` change.
- Binder-scoped entries (`rec_depth >= 1`) are valid **only** while that exact binder frame (`active_epochs[rec_depth] = rec_epoch`) remains live on the stack under the same `env_version`—never after `PopBinder`, never inside a sibling binder at the same `ctx_depth` (which has a strictly larger `fvar_epoch`), and never after `AdvanceEnv`.

### 2. Valid Transitions & Triggering Events

| Transition | Guard (Preconditions) | State Update & Kernel Contract |
| :--- | :--- | :--- |
| **`PushWhnfFrame`** | `query_state = "ACTIVE" /\ step_budget > 0` | If `whnf_stack_depth < MaxDepth`: pushes explicit worklist frame (`whnf_stack_depth' += 1`, `step_budget' -= 1`). If `whnf_stack_depth = MaxDepth` (and `EnforceDepthCap = TRUE`): fails closed with `query_state' = "ERR_DEPTH"`, `err_code' = "K0081"`, unwinds `ctx_depth' = 0`, `whnf_stack_depth' = 0`, `active_epochs' = <<>>`, and evicts all inner cache entries (`rec_depth >= 1`). |
| **`PopWhnfFrame`** | `query_state = "ACTIVE" /\ whnf_stack_depth > ctx_depth` | Pops a non-binder WHNF worklist frame (`whnf_stack_depth' -= 1`). |
| **`OpenBinder`** | `query_state = "ACTIVE" /\ step_budget > 0 /\ fvar_epoch < MaxEpochs` | If `ctx_depth < MaxDepth /\ whnf_stack_depth < MaxDepth`: allocates fresh monotonic `fvar_epoch' = fvar_epoch + 1`, pushes onto `active_epochs`, increments `ctx_depth` and `whnf_stack_depth`, consumes 1 step. At depth cap (`EnforceDepthCap = TRUE`): fails closed with `K0081`, unwinds stacks, evicts inner cache entries. |
| **`PopBinder`** | `query_state = "ACTIVE" /\ ctx_depth > 0 /\ whnf_stack_depth = ctx_depth` | Pops top binder from `active_epochs`, decrements `ctx_depth` and `whnf_stack_depth`, and (`ScopeTagCache = TRUE`) **immediately evicts all cache entries with `rec_depth >= ctx_depth`**. |
| **`MemoizeEquiv(p)`** | `query_state = "ACTIVE" /\ step_budget > 0 /\ p \in Pairs` | Consumes 1 step and records `<<p, ctx_depth, CurrentScope, env_version>>` in `cache_entries`. |
| **`LookupCache(p)`** | `query_state = "ACTIVE" /\ step_budget > 0 /\ \E e \in cache_entries : e[1] = p /\ (ScopeTagCache => EntryValid(e))` | Consumes 1 step; under `ScopeTagCache = TRUE` only matches entries satisfying `EntryValid(e)` (`stale_hit` remains `FALSE`). Under `ScopeTagCache = FALSE`, allows raw `e[1] = p` match and latches `stale_hit' = TRUE` on invalid hits. |
| **`FinishQuery(res)`** | `query_state = "ACTIVE" /\ ctx_depth = 0 /\ whnf_stack_depth = 0 /\ res \in {"RESULT_TRUE", "RESULT_FALSE"}` | Returns boolean verdict with `err_code' = "K_OK"`, increments `queries_done`. |
| **`ExhaustStepBudget`** | `query_state = "ACTIVE" /\ step_budget = 0` | Fails closed with `query_state' = "ERR_STEPS"`, `err_code' = "K0080"`, unwinds `ctx_depth' = 0`, `whnf_stack_depth' = 0`, `active_epochs' = <<>>`, evicts inner cache entries (`rec_depth >= 1`), increments `queries_done`. |
| **`StartNextQuerySameEnv`** | `query_state \in TerminalResults /\ queries_done < MaxQueries` | Starts next query under the same `env_version` (retaining valid root-level `rec_depth = 0` entries), resets `step_budget' = MaxSteps`, `err_code' = "K_OK"`. |
| **`AdvanceEnvAndStartQuery`** | `query_state \in TerminalResults /\ queries_done < MaxQueries /\ env_version < MaxEnvVer` | Increments `env_version' = env_version + 1`, **clears `cache_entries' = {}`** (`ScopeTagCache = TRUE`), resets `step_budget' = MaxSteps`, `err_code' = "K_OK"`. |
| **`FinishSession`** | `query_state \in TerminalResults /\ queries_done = MaxQueries` | Transitions to terminal `"DONE"`. |
| **`DoneStutter`** | `query_state = "DONE"` | Terminal stutter keeping `vars` unchanged. |

### 3. Potential Illegal State Combinations & Missing Transitions (MUST Reject Fail-Closed)

1. **[CRITICAL — Inner-to-Outer Local-`let` / Binder Cache Leak]**  
   *Spec Reference:* `LetE` local value & `is_def_eq` cache scoping invariant.  
   *Illegal State:* An equivalence proved inside `LetE x A v b` (where `x == v` locally) remains in `cache_entries` after `PopBinder` returns to `ctx_depth = 0` and is hit by an outer check.  
   *Required Enforcement:* Evict all entries with `rec_depth >= popped_depth` on `PopBinder` AND on abnormal unwind (`K0080` / `K0081`), and validate `(env_version, rec_depth, rec_epoch)` on lookup. Setting `ScopeTagCache = FALSE` reproduces this exact bug against `CacheScopedToLiveContext` in 4 steps and `NoStaleCacheHit` in 5 steps (`OpenBinder -> MemoizeEquiv -> PopBinder -> LookupCache`).
2. **[CRITICAL — Sibling Binder Cache Collision at Identical `ctx_depth`]**  
   *Spec Reference:* §3.1 (`FVar(id)`), §3.3, §5 Gate 4(b).  
   *Illegal State:* Tagging cache entries by `ctx_depth` alone (without monotonic `fvar_epoch` or pop eviction): Binder #1 (`ctx_depth = 1, epoch = 1`: `let x := 0`) memoizes `(e1, e2)` at depth 1, pops, and sibling Binder #2 (`ctx_depth = 1, epoch = 2`: `let x := 1`) hits depth-1 cache!  
   *Required Enforcement:* Every binder opening allocates a strictly increasing `fvar_epoch` (`StrictlyIncreasingEpochs`) and `PopBinder` evicts inner entries (`CacheScopedToLiveContext`).
3. **[CRITICAL — Cross-Environment Stale Cache Hit]**  
   *Spec Reference:* §3.4 ("cleared on environment reset").  
   *Illegal State:* `cache_entries` retains entries with `rec_env < env_version` after a declaration commit changes definitions/opacity or resets the environment.  
   *Required Enforcement:* Clear `defeq_cache` on environment reset/version advance and enforce `e[4] = env_version` in `EntryValid(e)`.
4. **[CRITICAL — Stack Overflow / Unbounded Worklist DoS]**  
   *Spec Reference:* §2 ("No Unbounded Recursion / Stack Overflow DoS"), §3.6 (`K0081`).  
   *Illegal State:* `whnf_stack_depth > MaxDepth` or missing error-path stack unwinding (`ctx_depth > 0` left behind after `K0080`/`K0081`).  
   *Required Enforcement:* `BoundedWorklistDepth` enforces `0 <= ctx_depth <= whnf_stack_depth <= MaxDepth` (`EnforceDepthCap = FALSE` reproduces overflow in 4 steps / 20 TLC states), and `CleanStacksAtRest` guarantees full stack unwinding + inner cache eviction on every error exit.

---

## Auxiliary Implicit State Machines Audited (`export_ndjson.spar` & `kernel_core.spar`)

Per [`AGENTS.md`](../../AGENTS.md) §4c Step 1, two additional small monotonic state machines in `spar-kernel` were audited and require no separate TLC model because each is a single-variable monotonic guard enforced directly at the parser/kernel boundary:

| Auxiliary Machine | Module / Spec Section | State Variables & Domains | Valid Transitions | Forbidden States (Fail-Closed Code) |
| :--- | :--- | :--- | :--- | :--- |
| **#3 — Streaming NDJSON DAG Builder** | `export_ndjson.spar` (§2, §3.1, §3.6) | `meta_seen \in BOOLEAN`; `next_name_id, next_level_id, next_expr_id \in Nat` (starting at `1`, with `0` pre-seeded as `Anonymous`/`Zero`); `stream_err \in ErrCodes` | `ParseMeta` (once, `version == 3.1.x`) -> monotonic `AddName`/`AddLevel`/`AddExpr` (strictly requiring `id == next_*_id` and every child reference `< id`) -> `CheckDecl` | Any record before `meta` (`K0002`); duplicate/out-of-order/forward/cyclic DAG ID `child >= id` (`K0004`); duplicate JSON key (`K0005`); unknown tag (`K0003`); malformed JSON/UTF-8 (`K0001`/`K0007`). Once `stream_err /= K_OK`, parser latches and aborts immediately. |
| **#4 — Quotient Primitive Registration Latch** | `kernel_core.spar` (§3.5(4), §3.6) | `quot_registered \subseteq {"Quot", "Quot.mk", "Quot.lift", "Quot.ind"}` | `k_check_quot` verifies exact fixed name, universe params, and type against Lean 4's 4 canonical quotient axioms, adding each at most once (`quot_registered' = quot_registered \cup {name}`) | Duplicate registration (`K0006`); any 5th name or forged type/universe signature (`K0045`). |

---

## Reproducible Verification Commands

### Option A: TLC Model Checker (`tla2tools.jar`)
```bash
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC \
  -config docs/formal/spar_kernel_env_monotonicity.cfg \
  docs/formal/spar_kernel_env_monotonicity.tla

java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC \
  -config docs/formal/spar_kernel_defeq_cache.cfg \
  docs/formal/spar_kernel_defeq_cache.tla
```

### Option B: SparLang Zero-Dependency Formal Suite (`Suite #49`)
```bash
python3 tests/test_formal_models.py
```
Validates the TLA+ syntax, operator definitions, and `.cfg` cross-references for every `.tla`/`.cfg` pair in `docs/formal/`, and runs exact BFS + Tarjan-SCC verification for both `spar-kernel` models (matching TLC's exact **446** and **674** distinct reachable states and reproducing all 3 bug-toggle counterexamples).
