-------------------- MODULE spar_kernel_defeq_cache --------------------
(*
 * TLA+ Formal Specification of `spar-kernel` (Tier 1) `is_def_eq` Memoization
 * Cache Soundness across Local Context, Binder Opening & Environment Reset
 * (`kernel_core.spar`).
 *
 * State-machine contract (see docs/formal/SPAR_KERNEL_STATE_MACHINES.md, Machine #2,
 * and docs/spar_kernel_tier1_specification.md §2, §3.3, §3.4, §5 Gate 4):
 *  - Every memoized `(e1, e2)` equivalence entry is tagged with the exact scope
 *    tuple <<pair, rec_depth, rec_epoch, rec_env>> where `rec_depth` is the
 *    binder stack depth, `rec_epoch` is the unique monotonic `fvar_epoch` of the
 *    innermost open binder (or `0` at root), and `rec_env` is `env_version`.
 *  - Weakening & Scoping Soundness:
 *      An entry <<p, d, ep, ev>> is sound to reuse in state
 *      (ctx_depth, active_epochs, env_version) IFF:
 *        ev = env_version /\ (d = 0 \/ (d <= ctx_depth /\ active_epochs[d] = ep))
 *  - Popping a binder (`PopBinder`) immediately evicts all cache entries with
 *    `rec_depth >= ctx_depth`, preventing inner local-let / FVar equivalences
 *    from leaking into outer scopes or sibling binders at the same depth.
 *  - Advancing or resetting the environment (`AdvanceEnvAndStartQuery`) clears
 *    `cache_entries` completely so older-env entries never leak into a new env.
 *  - Explicit Heap/Arena Worklist Bound (Anti-Stack-Overflow DoS):
 *    `0 <= ctx_depth <= whnf_stack_depth <= MaxDepth`; attempting to exceed
 *    `MaxDepth` fails closed with `K0081`, and exhausting `step_budget` fails
 *    closed with `K0080`.
 *
 * Toggle ScopeTagCache = FALSE to reproduce a stale cache leak across binder pop,
 * sibling binder re-entry, or env advance (violating NoStaleCacheHit &
 * CacheScopedToLiveContext).
 * Toggle EnforceDepthCap = FALSE to reproduce a worklist depth overflow
 * (violating BoundedWorklistDepth).
 *)
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
    Pairs,            \* e.g. {1} abstract (e1, e2) expression-pair query IDs
    MaxDepth,         \* e.g. 2 hard cap on explicit worklist / binder depth (--max-depth)
    MaxEpochs,        \* e.g. 2 monotonic binder-opening FVar epochs
    MaxSteps,         \* e.g. 3 per-query reduction step budget (--max-steps)
    MaxEnvVer,        \* e.g. 2 environment versions (testing env reset invalidation)
    MaxQueries,       \* e.g. 2 sequential is_def_eq queries in session
    ScopeTagCache,    \* TRUE = certified contract; FALSE = un-scoped stale cache bug
    EnforceDepthCap   \* TRUE = certified contract; FALSE = unbounded worklist depth bug

QueryStates == {"ACTIVE", "RESULT_TRUE", "RESULT_FALSE", "ERR_STEPS", "ERR_DEPTH", "DONE"}
TerminalResults == {"RESULT_TRUE", "RESULT_FALSE", "ERR_STEPS", "ERR_DEPTH"}
ErrCodes == {"K_OK", "K0080", "K0081"}

CacheUniverse == Pairs \X (0..MaxDepth) \X (0..MaxEpochs) \X (1..MaxEnvVer)

VARIABLES
    query_state,       \* QueryStates
    queries_done,      \* 0..MaxQueries completed queries
    ctx_depth,         \* 0..MaxDepth current local binder context depth
    fvar_epoch,        \* 0..MaxEpochs strictly monotonic binder-opening epoch counter
    active_epochs,     \* Seq(1..MaxEpochs) live stack of open binder epochs (Len = ctx_depth)
    cache_entries,     \* SUBSET CacheUniverse memoized (pair, depth, epoch, env_ver) entries
    env_version,       \* 1..MaxEnvVer committed environment version
    whnf_stack_depth,  \* 0..(MaxDepth + 1) explicit WHNF / is_def_eq worklist depth
    step_budget,       \* 0..MaxSteps remaining reduction steps for active query
    err_code,          \* ErrCodes (K_OK, K0080, K0081)
    stale_hit,         \* BOOLEAN ghost flag: TRUE iff LookupCache returned an invalid/stale entry
    depth_overflow     \* BOOLEAN ghost flag: TRUE iff worklist depth exceeded MaxDepth

vars == <<query_state, queries_done, ctx_depth, fvar_epoch, active_epochs,
          cache_entries, env_version, whnf_stack_depth, step_budget, err_code,
          stale_hit, depth_overflow>>

CurrentScope ==
    IF ctx_depth = 0 THEN 0 ELSE active_epochs[ctx_depth]

EntryValid(e) ==
    /\ e[4] = env_version
    /\ IF e[2] = 0
       THEN e[3] = 0
       ELSE /\ e[2] >= 1
            /\ e[2] <= ctx_depth
            /\ active_epochs[e[2]] = e[3]

EvictInnerEntries(entries, minDepth) ==
    {e \in entries : e[2] < minDepth}

PopSeq(s) ==
    SubSeq(s, 1, Len(s) - 1)

TypeOK ==
    /\ query_state \in QueryStates
    /\ queries_done \in 0..MaxQueries
    /\ ctx_depth \in 0..MaxDepth
    /\ fvar_epoch \in 0..MaxEpochs
    /\ Len(active_epochs) = ctx_depth
    /\ \A i \in 1..Len(active_epochs) : active_epochs[i] \in 1..MaxEpochs
    /\ cache_entries \subseteq CacheUniverse
    /\ env_version \in 1..MaxEnvVer
    /\ whnf_stack_depth \in 0..(MaxDepth + 1)
    /\ step_budget \in 0..MaxSteps
    /\ err_code \in ErrCodes
    /\ stale_hit \in BOOLEAN
    /\ depth_overflow \in BOOLEAN

Init ==
    /\ query_state = "ACTIVE"
    /\ queries_done = 0
    /\ ctx_depth = 0
    /\ fvar_epoch = 0
    /\ active_epochs = <<>>
    /\ cache_entries = {}
    /\ env_version = 1
    /\ whnf_stack_depth = 0
    /\ step_budget = MaxSteps
    /\ err_code = "K_OK"
    /\ stale_hit = FALSE
    /\ depth_overflow = FALSE

\* --- Explicit WHNF Worklist Push / Pop ---

PushWhnfFrame ==
    /\ query_state = "ACTIVE"
    /\ step_budget > 0
    /\ IF whnf_stack_depth < MaxDepth THEN
           /\ whnf_stack_depth' = whnf_stack_depth + 1
           /\ step_budget' = step_budget - 1
           /\ UNCHANGED <<query_state, queries_done, ctx_depth, fvar_epoch,
                          active_epochs, cache_entries, env_version, err_code,
                          stale_hit, depth_overflow>>
       ELSE IF EnforceDepthCap THEN
           \* Fail-closed K0081 on explicit worklist cap; unwind local context & evict inner cache
           /\ query_state' = "ERR_DEPTH"
           /\ queries_done' = queries_done + 1
           /\ ctx_depth' = 0
           /\ active_epochs' = <<>>
           /\ whnf_stack_depth' = 0
           /\ cache_entries' = IF ScopeTagCache THEN EvictInnerEntries(cache_entries, 1) ELSE cache_entries
           /\ err_code' = "K0081"
           /\ UNCHANGED <<fvar_epoch, env_version, step_budget, stale_hit, depth_overflow>>
       ELSE
           \* Bug reproduction: missing --max-depth check overflows explicit worklist!
           /\ whnf_stack_depth' = whnf_stack_depth + 1
           /\ step_budget' = step_budget - 1
           /\ depth_overflow' = TRUE
           /\ UNCHANGED <<query_state, queries_done, ctx_depth, fvar_epoch,
                          active_epochs, cache_entries, env_version, err_code, stale_hit>>

PopWhnfFrame ==
    /\ query_state = "ACTIVE"
    /\ whnf_stack_depth > ctx_depth
    /\ whnf_stack_depth' = whnf_stack_depth - 1
    /\ UNCHANGED <<query_state, queries_done, ctx_depth, fvar_epoch, active_epochs,
                   cache_entries, env_version, step_budget, err_code, stale_hit,
                   depth_overflow>>

\* --- Local Context Binder Opening & Closing (Lam / ForallE / LetE) ---

OpenBinder ==
    /\ query_state = "ACTIVE"
    /\ step_budget > 0
    /\ fvar_epoch < MaxEpochs
    /\ IF ctx_depth < MaxDepth /\ whnf_stack_depth < MaxDepth THEN
           /\ ctx_depth' = ctx_depth + 1
           /\ whnf_stack_depth' = whnf_stack_depth + 1
           /\ fvar_epoch' = fvar_epoch + 1
           /\ active_epochs' = Append(active_epochs, fvar_epoch + 1)
           /\ step_budget' = step_budget - 1
           /\ UNCHANGED <<query_state, queries_done, cache_entries, env_version,
                          err_code, stale_hit, depth_overflow>>
       ELSE IF EnforceDepthCap THEN
           /\ query_state' = "ERR_DEPTH"
           /\ queries_done' = queries_done + 1
           /\ ctx_depth' = 0
           /\ active_epochs' = <<>>
           /\ whnf_stack_depth' = 0
           /\ cache_entries' = IF ScopeTagCache THEN EvictInnerEntries(cache_entries, 1) ELSE cache_entries
           /\ err_code' = "K0081"
           /\ UNCHANGED <<fvar_epoch, env_version, step_budget, stale_hit, depth_overflow>>
       ELSE
           /\ whnf_stack_depth' = IF whnf_stack_depth <= MaxDepth THEN whnf_stack_depth + 1 ELSE whnf_stack_depth
           /\ step_budget' = step_budget - 1
           /\ depth_overflow' = TRUE
           /\ UNCHANGED <<query_state, queries_done, ctx_depth, fvar_epoch,
                          active_epochs, cache_entries, env_version, err_code, stale_hit>>

PopBinder ==
    /\ query_state = "ACTIVE"
    /\ ctx_depth > 0
    /\ whnf_stack_depth = ctx_depth
    /\ ctx_depth' = ctx_depth - 1
    /\ whnf_stack_depth' = whnf_stack_depth - 1
    /\ active_epochs' = PopSeq(active_epochs)
    /\ cache_entries' = IF ScopeTagCache
                        THEN EvictInnerEntries(cache_entries, ctx_depth)
                        ELSE cache_entries
    /\ UNCHANGED <<query_state, queries_done, fvar_epoch, env_version,
                   step_budget, err_code, stale_hit, depth_overflow>>

\* --- Memoization Insert & Lookup ---

MemoizeEquiv(p) ==
    /\ query_state = "ACTIVE"
    /\ step_budget > 0
    /\ p \in Pairs
    /\ cache_entries' = cache_entries \cup {<<p, ctx_depth, CurrentScope, env_version>>}
    /\ step_budget' = step_budget - 1
    /\ UNCHANGED <<query_state, queries_done, ctx_depth, fvar_epoch, active_epochs,
                   env_version, whnf_stack_depth, err_code, stale_hit, depth_overflow>>

LookupCache(p) ==
    /\ query_state = "ACTIVE"
    /\ step_budget > 0
    /\ p \in Pairs
    /\ \E e \in cache_entries :
           /\ e[1] = p
           /\ (ScopeTagCache => EntryValid(e))
           /\ stale_hit' = (stale_hit \/ ~EntryValid(e))
    /\ step_budget' = step_budget - 1
    /\ UNCHANGED <<query_state, queries_done, ctx_depth, fvar_epoch, active_epochs,
                   cache_entries, env_version, whnf_stack_depth, err_code, depth_overflow>>

\* --- Query Completion & Step-Budget Exhaustion ---

FinishQuery(res) ==
    /\ query_state = "ACTIVE"
    /\ ctx_depth = 0
    /\ whnf_stack_depth = 0
    /\ res \in {"RESULT_TRUE", "RESULT_FALSE"}
    /\ query_state' = res
    /\ queries_done' = queries_done + 1
    /\ err_code' = "K_OK"
    /\ UNCHANGED <<ctx_depth, fvar_epoch, active_epochs, cache_entries,
                   env_version, whnf_stack_depth, step_budget, stale_hit,
                   depth_overflow>>

ExhaustStepBudget ==
    /\ query_state = "ACTIVE"
    /\ step_budget = 0
    /\ query_state' = "ERR_STEPS"
    /\ queries_done' = queries_done + 1
    /\ ctx_depth' = 0
    /\ active_epochs' = <<>>
    /\ whnf_stack_depth' = 0
    /\ cache_entries' = IF ScopeTagCache THEN EvictInnerEntries(cache_entries, 1) ELSE cache_entries
    /\ err_code' = "K0080"
    /\ UNCHANGED <<fvar_epoch, env_version, step_budget, stale_hit, depth_overflow>>

\* --- Subsequent Queries & Environment Version Advance / Reset ---

StartNextQuerySameEnv ==
    /\ query_state \in TerminalResults
    /\ queries_done < MaxQueries
    /\ query_state' = "ACTIVE"
    /\ step_budget' = MaxSteps
    /\ err_code' = "K_OK"
    /\ UNCHANGED <<queries_done, ctx_depth, fvar_epoch, active_epochs,
                   cache_entries, env_version, whnf_stack_depth, stale_hit,
                   depth_overflow>>

AdvanceEnvAndStartQuery ==
    /\ query_state \in TerminalResults
    /\ queries_done < MaxQueries
    /\ env_version < MaxEnvVer
    /\ env_version' = env_version + 1
    /\ cache_entries' = IF ScopeTagCache THEN {} ELSE cache_entries
    /\ query_state' = "ACTIVE"
    /\ step_budget' = MaxSteps
    /\ err_code' = "K_OK"
    /\ UNCHANGED <<queries_done, ctx_depth, fvar_epoch, active_epochs,
                   whnf_stack_depth, stale_hit, depth_overflow>>

FinishSession ==
    /\ query_state \in TerminalResults
    /\ queries_done = MaxQueries
    /\ query_state' = "DONE"
    /\ UNCHANGED <<queries_done, ctx_depth, fvar_epoch, active_epochs,
                   cache_entries, env_version, whnf_stack_depth, step_budget,
                   err_code, stale_hit, depth_overflow>>

DoneStutter ==
    /\ query_state = "DONE"
    /\ UNCHANGED vars

Next ==
    \/ PushWhnfFrame
    \/ PopWhnfFrame
    \/ OpenBinder
    \/ PopBinder
    \/ \E p \in Pairs : MemoizeEquiv(p) \/ LookupCache(p)
    \/ \E res \in {"RESULT_TRUE", "RESULT_FALSE"} : FinishQuery(res)
    \/ ExhaustStepBudget
    \/ StartNextQuerySameEnv
    \/ AdvanceEnvAndStartQuery
    \/ FinishSession
    \/ DoneStutter

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* --- Safety Invariants ---

NoStaleCacheHit ==
    ~stale_hit

CacheScopedToLiveContext ==
    \A e \in cache_entries : EntryValid(e)

BoundedWorklistDepth ==
    /\ ~depth_overflow
    /\ 0 <= ctx_depth
    /\ ctx_depth <= whnf_stack_depth
    /\ whnf_stack_depth <= MaxDepth

StrictlyIncreasingEpochs ==
    /\ \A i \in 1..Len(active_epochs) : active_epochs[i] <= fvar_epoch
    /\ \A i, j \in 1..Len(active_epochs) : (i < j) => (active_epochs[i] < active_epochs[j])

CleanStacksAtRest ==
    (query_state \in TerminalResults \cup {"DONE"}) =>
        /\ ctx_depth = 0
        /\ whnf_stack_depth = 0
        /\ active_epochs = <<>>
        /\ ((query_state = "ERR_STEPS") => (err_code = "K0080"))
        /\ ((query_state = "ERR_DEPTH") => (err_code = "K0081"))
        /\ ((query_state \in {"RESULT_TRUE", "RESULT_FALSE"}) => (err_code = "K_OK"))

\* --- Liveness Property ---

EventuallyTerminates ==
    /\ <>(query_state = "DONE")
    /\ []((query_state = "ACTIVE") => <>(query_state \in TerminalResults))
=============================================================================
