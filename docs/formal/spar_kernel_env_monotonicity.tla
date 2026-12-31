------------------ MODULE spar_kernel_env_monotonicity ------------------
(*
 * TLA+ Formal Specification of `spar-kernel` (Tier 1) Environment Commit
 * Monotonicity & Atomic Rollback State Machine (`kernel_core.spar`).
 *
 * State-machine contract (see docs/formal/SPAR_KERNEL_STATE_MACHINES.md, Machine #1,
 * and docs/spar_kernel_tier1_specification.md §3.5, §3.6, §5 Gate 4):
 *  - Every declaration (`AXIOM`, `DEF`, or multi-item `IND_BLOCK` consisting of
 *    inductive header + recursor) is staged in `staged_decls` before verification.
 *  - Verification checks duplicate names (`K0006`), axiom allowlists (`K0046`),
 *    expression/value typing (`K0040`), inductive strict positivity (`K0042`),
 *    kernel-derived recursor types (`K0044`), and per-decl `--max-steps` budget
 *    (`K0080`).
 *  - Atomic Commit & Rollback: NO partial or tainted declaration or axiom ever
 *    enters `committed_decls`, `decl_count`, or `axiom_ledger` when any check
 *    fails; failures discard `staged_decls` cleanly and report the exact `K00xx`
 *    error code.
 *  - Strict Monotonicity & Immutability: Once committed, declarations and axiom
 *    ledger entries are never removed, overwritten, or mutated.
 *
 * Toggle AtomicCommitOnly = FALSE to reproduce a partial-commit soundness bug
 * (leaking an inductive header into `committed_decls` before positivity/recursor
 * verification completes), violating NoPartialOrTaintedCommit & AtomicInductiveBlocks.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    MaxDecls,          \* e.g. 2 candidate declarations in the checked stream
    MaxSteps,          \* e.g. 2 per-declaration step budget (--max-steps)
    AtomicCommitOnly   \* TRUE = certified contract; FALSE = partial inductive leak bug

DeclIds == 1..MaxDecls
Parts   == {"MAIN", "REC"}
DeclItems == DeclIds \X Parts

Phases == {"IDLE", "STAGED", "CHECKING_POS", "COMMITTING", "ROLLING_BACK", "DONE"}
Kinds  == {"NONE", "AXIOM", "DEF", "IND_BLOCK"}
Defects == {"NONE", "DUP_NAME", "BAD_TYPE", "DISALLOWED_AXIOM", "BAD_POS", "BAD_REC"}
ErrCodes == {"K_OK", "K0006", "K0040", "K0042", "K0044", "K0046", "K0080"}

ValidDefectsForKind(k) ==
    IF k = "AXIOM"     THEN {"NONE", "DUP_NAME", "BAD_TYPE", "DISALLOWED_AXIOM"}
    ELSE IF k = "DEF"  THEN {"NONE", "DUP_NAME", "BAD_TYPE"}
    ELSE                    {"NONE", "DUP_NAME", "BAD_TYPE", "BAD_POS", "BAD_REC"}

StagedItemsFor(id, k) ==
    IF k = "IND_BLOCK" THEN {<<id, "MAIN">>, <<id, "REC">>}
    ELSE                    {<<id, "MAIN">>}

VARIABLES
    phase,               \* Phases
    cur_id,              \* 1..(MaxDecls + 1) cursor over candidate declarations
    decl_count,          \* 0..(2 * MaxDecls) count of committed declaration items
    staged_decls,        \* SUBSET DeclItems (scratch buffer for active decl check)
    staged_kind,         \* Kinds (kind of currently staged decl)
    staged_defect,       \* Defects (ground-truth soundness defect of staged decl)
    committed_decls,     \* SUBSET DeclItems (immutable committed environment)
    committed_kinds,     \* [DeclIds -> Kinds] (immutable committed kind per decl ID)
    axiom_ledger,        \* SUBSET DeclIds (exact ledger of committed axioms)
    step_budget,         \* 0..MaxSteps (remaining --max-steps budget for active decl)
    err_code,            \* ErrCodes (K_OK or exact failure code K00xx)
    tainted_decls,       \* SUBSET DeclIds (ghost set of rejected/failed decl IDs)
    monotonic_violation  \* BOOLEAN (ghost latch if committed env shrinks or mutates)

vars == <<phase, cur_id, decl_count, staged_decls, staged_kind, staged_defect,
          committed_decls, committed_kinds, axiom_ledger, step_budget, err_code,
          tainted_decls, monotonic_violation>>

TypeOK ==
    /\ phase \in Phases
    /\ cur_id \in 1..(MaxDecls + 1)
    /\ decl_count \in 0..(2 * MaxDecls)
    /\ staged_decls \subseteq DeclItems
    /\ staged_kind \in Kinds
    /\ staged_defect \in Defects
    /\ committed_decls \subseteq DeclItems
    /\ committed_kinds \in [DeclIds -> Kinds]
    /\ axiom_ledger \subseteq DeclIds
    /\ step_budget \in 0..MaxSteps
    /\ err_code \in ErrCodes
    /\ tainted_decls \subseteq DeclIds
    /\ monotonic_violation \in BOOLEAN

Init ==
    /\ phase = "IDLE"
    /\ cur_id = 1
    /\ decl_count = 0
    /\ staged_decls = {}
    /\ staged_kind = "NONE"
    /\ staged_defect = "NONE"
    /\ committed_decls = {}
    /\ committed_kinds = [d \in DeclIds |-> "NONE"]
    /\ axiom_ledger = {}
    /\ step_budget = MaxSteps
    /\ err_code = "K_OK"
    /\ tainted_decls = {}
    /\ monotonic_violation = FALSE

\* --- Stage Next Candidate Declaration into Scratch Buffer ---

StageDecl(k, df) ==
    /\ phase = "IDLE"
    /\ cur_id <= MaxDecls
    /\ k \in {"AXIOM", "DEF", "IND_BLOCK"}
    /\ df \in ValidDefectsForKind(k)
    /\ phase' = "STAGED"
    /\ staged_decls' = StagedItemsFor(cur_id, k)
    /\ staged_kind' = k
    /\ staged_defect' = df
    /\ step_budget' = MaxSteps
    /\ err_code' = "K_OK"
    /\ UNCHANGED <<cur_id, decl_count, committed_decls, committed_kinds,
                   axiom_ledger, tainted_decls, monotonic_violation>>

\* --- Bounded WHNF / Reduction Step Consumption (can exhaust --max-steps) ---

ConsumeWorkStep ==
    /\ phase \in {"STAGED", "CHECKING_POS"}
    /\ step_budget > 0
    /\ step_budget' = step_budget - 1
    /\ UNCHANGED <<phase, cur_id, decl_count, staged_decls, staged_kind,
                   staged_defect, committed_decls, committed_kinds,
                   axiom_ledger, err_code, tainted_decls, monotonic_violation>>

\* --- Phase 1: Duplicate Name, Axiom Allowlist & Expression Typecheck ---

CheckTypeStepExhausted ==
    /\ phase = "STAGED"
    /\ step_budget = 0
    /\ phase' = "ROLLING_BACK"
    /\ err_code' = "K0080"
    /\ tainted_decls' = tainted_decls \cup {cur_id}
    /\ UNCHANGED <<cur_id, decl_count, staged_decls, staged_kind, staged_defect,
                   committed_decls, committed_kinds, axiom_ledger, step_budget,
                   monotonic_violation>>

CheckTypeFail ==
    /\ phase = "STAGED"
    /\ step_budget > 0
    /\ staged_defect \in {"DUP_NAME", "DISALLOWED_AXIOM", "BAD_TYPE"}
    /\ step_budget' = step_budget - 1
    /\ phase' = "ROLLING_BACK"
    /\ err_code' = IF staged_defect = "DUP_NAME" THEN "K0006"
                   ELSE IF staged_defect = "DISALLOWED_AXIOM" THEN "K0046"
                   ELSE "K0040"
    /\ tainted_decls' = tainted_decls \cup {cur_id}
    /\ UNCHANGED <<cur_id, decl_count, staged_decls, staged_kind, staged_defect,
                   committed_decls, committed_kinds, axiom_ledger,
                   monotonic_violation>>

CheckTypePassSimple ==
    /\ phase = "STAGED"
    /\ step_budget > 0
    /\ staged_kind \in {"AXIOM", "DEF"}
    /\ staged_defect = "NONE"
    /\ step_budget' = step_budget - 1
    /\ phase' = "COMMITTING"
    /\ err_code' = "K_OK"
    /\ UNCHANGED <<cur_id, decl_count, staged_decls, staged_kind, staged_defect,
                   committed_decls, committed_kinds, axiom_ledger,
                   tainted_decls, monotonic_violation>>

CheckTypePassInductive ==
    /\ phase = "STAGED"
    /\ step_budget > 0
    /\ staged_kind = "IND_BLOCK"
    /\ staged_defect \in {"NONE", "BAD_POS", "BAD_REC"}
    /\ step_budget' = step_budget - 1
    /\ phase' = "CHECKING_POS"
    /\ err_code' = "K_OK"
    /\ IF AtomicCommitOnly THEN
           UNCHANGED <<committed_decls, decl_count>>
       ELSE
           \* Bug reproduction: prematurely exposes inductive header in committed_decls
           \* before strict positivity and recursor derivation succeed!
           /\ committed_decls' = committed_decls \cup {<<cur_id, "MAIN">>}
           /\ decl_count' = Cardinality(committed_decls \cup {<<cur_id, "MAIN">>})
    /\ UNCHANGED <<cur_id, staged_decls, staged_kind, staged_defect,
                   committed_kinds, axiom_ledger, tainted_decls,
                   monotonic_violation>>

\* --- Phase 2: Inductive Strict Positivity & Kernel Recursor Derivation ---

CheckPosStepExhausted ==
    /\ phase = "CHECKING_POS"
    /\ step_budget = 0
    /\ phase' = "ROLLING_BACK"
    /\ err_code' = "K0080"
    /\ tainted_decls' = tainted_decls \cup {cur_id}
    /\ UNCHANGED <<cur_id, decl_count, staged_decls, staged_kind, staged_defect,
                   committed_decls, committed_kinds, axiom_ledger, step_budget,
                   monotonic_violation>>

CheckPosFail ==
    /\ phase = "CHECKING_POS"
    /\ step_budget > 0
    /\ staged_defect \in {"BAD_POS", "BAD_REC"}
    /\ step_budget' = step_budget - 1
    /\ phase' = "ROLLING_BACK"
    /\ err_code' = IF staged_defect = "BAD_POS" THEN "K0042" ELSE "K0044"
    /\ tainted_decls' = tainted_decls \cup {cur_id}
    /\ UNCHANGED <<cur_id, decl_count, staged_decls, staged_kind, staged_defect,
                   committed_decls, committed_kinds, axiom_ledger,
                   monotonic_violation>>

CheckPosPass ==
    /\ phase = "CHECKING_POS"
    /\ step_budget > 0
    /\ staged_defect = "NONE"
    /\ step_budget' = step_budget - 1
    /\ phase' = "COMMITTING"
    /\ err_code' = "K_OK"
    /\ UNCHANGED <<cur_id, decl_count, staged_decls, staged_kind, staged_defect,
                   committed_decls, committed_kinds, axiom_ledger,
                   tainted_decls, monotonic_violation>>

\* --- Atomic Commit & Atomic Rollback ---

CommitAtomic ==
    /\ phase = "COMMITTING"
    /\ LET newCommitted == committed_decls \cup staged_decls
           newLedger    == IF staged_kind = "AXIOM"
                           THEN axiom_ledger \cup {cur_id}
                           ELSE axiom_ledger
           newKinds     == [committed_kinds EXCEPT ![cur_id] = staged_kind]
       IN
       /\ committed_decls' = newCommitted
       /\ decl_count' = Cardinality(newCommitted)
       /\ axiom_ledger' = newLedger
       /\ committed_kinds' = newKinds
       /\ monotonic_violation' = (monotonic_violation \/
            ~(committed_decls \subseteq newCommitted) \/
            ~(axiom_ledger \subseteq newLedger) \/
            (committed_kinds[cur_id] /= "NONE"))
    /\ staged_decls' = {}
    /\ staged_kind' = "NONE"
    /\ staged_defect' = "NONE"
    /\ cur_id' = cur_id + 1
    /\ phase' = IF cur_id = MaxDecls THEN "DONE" ELSE "IDLE"
    /\ err_code' = "K_OK"
    /\ UNCHANGED <<step_budget, tainted_decls>>

RollbackAtomic ==
    /\ phase = "ROLLING_BACK"
    /\ staged_decls' = {}
    /\ staged_kind' = "NONE"
    /\ staged_defect' = "NONE"
    /\ cur_id' = cur_id + 1
    /\ phase' = IF cur_id = MaxDecls THEN "DONE" ELSE "IDLE"
    /\ UNCHANGED <<decl_count, committed_decls, committed_kinds, axiom_ledger,
                   step_budget, err_code, tainted_decls, monotonic_violation>>

DoneStutter ==
    /\ phase = "DONE"
    /\ UNCHANGED vars

Next ==
    \/ \E k \in {"AXIOM", "DEF", "IND_BLOCK"} :
           \E df \in ValidDefectsForKind(k) : StageDecl(k, df)
    \/ ConsumeWorkStep
    \/ CheckTypeStepExhausted
    \/ CheckTypeFail
    \/ CheckTypePassSimple
    \/ CheckTypePassInductive
    \/ CheckPosStepExhausted
    \/ CheckPosFail
    \/ CheckPosPass
    \/ CommitAtomic
    \/ RollbackAtomic
    \/ DoneStutter

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* --- Safety Invariants ---

DeclCountExact ==
    decl_count = Cardinality(committed_decls)

NoPartialOrTaintedCommit ==
    /\ \A pair \in committed_decls :
           /\ pair[1] \notin tainted_decls
           /\ committed_kinds[pair[1]] /= "NONE"
    /\ committed_decls \cap staged_decls = {}

AtomicInductiveBlocks ==
    /\ \A d \in DeclIds :
           (committed_kinds[d] = "IND_BLOCK") =>
               (<<d, "MAIN">> \in committed_decls /\ <<d, "REC">> \in committed_decls)
    /\ \A d \in DeclIds :
           (committed_kinds[d] \in {"AXIOM", "DEF"}) =>
               (<<d, "MAIN">> \in committed_decls /\ <<d, "REC">> \notin committed_decls)
    /\ \A d \in DeclIds :
           (committed_kinds[d] = "NONE") =>
               (<<d, "MAIN">> \notin committed_decls /\ <<d, "REC">> \notin committed_decls)

AxiomLedgerExact ==
    /\ \A d \in DeclIds : (d \in axiom_ledger) <=> (committed_kinds[d] = "AXIOM")
    /\ axiom_ledger \cap tainted_decls = {}

RollbackCleanError ==
    /\ (phase = "ROLLING_BACK") => (err_code /= "K_OK")
    /\ (phase = "COMMITTING") =>
           (err_code = "K_OK" /\ staged_defect = "NONE" /\ staged_decls /= {})
    /\ (phase \in {"IDLE", "DONE"}) =>
           (staged_decls = {} /\ staged_kind = "NONE")

EnvStrictlyMonotonic ==
    ~monotonic_violation

\* --- Temporal Properties (Action Monotonicity + Liveness) ---

StrictMonotonicEnv ==
    [][ /\ committed_decls \subseteq committed_decls'
        /\ axiom_ledger \subseteq axiom_ledger'
        /\ decl_count <= decl_count'
        /\ \A d \in DeclIds :
               (committed_kinds[d] /= "NONE") => (committed_kinds'[d] = committed_kinds[d])
      ]_vars

EveryStagedResolves ==
    /\ <>(phase = "DONE")
    /\ []((phase = "STAGED") => <>((phase \in {"IDLE", "DONE"}) /\ staged_decls = {}))
=============================================================================
