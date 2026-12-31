------------------ MODULE spar_kernel_nested_inductive ------------------
(*
 * TLA+ Formal Specification of `spar-kernel` (Tier 2 T2-A) Nested & Mutual
 * Inductive Atomic Expansion, Scratch Isolation, and Zero-Aux-Leak Commit/Rollback.
 *
 * State-machine contract (see docs/spar_kernel_tier2_specification.md §4.1 & §9 Gate 5):
 *  - Primary inductive declarations (`IND`, `CTOR`) and recursors (`REC`) are staged
 *    in `staged_decls` while nested container expansions (`AUX_1..AUX_MaxAux`) live
 *    STRICTLY in transient scratch (`aux_scratch`), NEVER in `committed_decls`.
 *  - Every discovered nested container is verified for strict positivity (`K0042`),
 *    universe compliance (`K0043`), single-inductive non-mutual container status,
 *    Prop-elimination propagation, and exact recursor count + Pass 3a/3b RHS parity (`K0044`).
 *  - Atomic Commit & Rollback:
 *      (1) On ANY failure (`K0042`/`K0043`/`K0044`/`K0082`), `staged_decls` and `aux_scratch`
 *          are wiped cleanly; `committed_decls` is byte-for-byte unchanged.
 *      (2) On commit, ONLY primary `IND`/`CTOR` and verified `REC` items (matching
 *          `total_inds = n_primary + |aux_scratch|`) enter `committed_decls`; ZERO
 *          synthetic `AUX` declarations ever leak into `committed_decls`!
 *
 * Toggle ZeroAuxLeak = FALSE to reproduce an unsound bug where synthetic `AUX`
 * containers leak into `committed_decls` on commit or failure.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    MaxAux,       \* e.g. 2 (matches Lean.Syntax: Array Syntax -> List Syntax)
    ZeroAuxLeak   \* TRUE = certified Tier 2 contract; FALSE = synthetic aux leak bug

AuxIds == 1..MaxAux
Items  == {<<"PRIM", 0>>, <<"CTOR", 0>>} \cup {<<"REC", i>> : i \in 0..MaxAux} \cup {<<"AUX", i>> : i \in AuxIds}
AuxItems == {<<"AUX", i>> : i \in AuxIds}

Phases == {"IDLE", "PHASE1_HEAD", "PHASE2_EXPAND", "PHASE3A_REC_TY", "PHASE3B_REC_RHS", "COMMIT", "ROLLBACK", "DONE"}
Defects == {"NONE", "NEG_CONTAINER", "UNIV_BAD", "PROP_LARGE_ELIM", "FORGED_REC_TY", "FORGED_REC_RHS", "REC_COUNT_MISMATCH"}
ErrCodes == {"K_OK", "K0042", "K0043", "K0044"}

VARIABLES
    phase,            \* Phases
    defect,           \* Defects
    aux_count,        \* 0..MaxAux discovered nested containers
    aux_scratch,      \* SUBSET AuxItems (transient scratch ONLY!)
    staged_decls,     \* SUBSET Items
    committed_decls,  \* SUBSET Items
    recs_staged,      \* 0..(MaxAux + 1)
    err_code          \* ErrCodes

vars == <<phase, defect, aux_count, aux_scratch, staged_decls, committed_decls, recs_staged, err_code>>

TypeOK ==
    /\ phase \in Phases
    /\ defect \in Defects
    /\ aux_count \in 0..MaxAux
    /\ aux_scratch \subseteq AuxItems
    /\ staged_decls \subseteq Items
    /\ committed_decls \subseteq Items
    /\ recs_staged \in 0..(MaxAux + 1)
    /\ err_code \in ErrCodes

Init ==
    /\ phase = "IDLE"
    /\ defect = "NONE"
    /\ aux_count = 0
    /\ aux_scratch = {}
    /\ staged_decls = {}
    /\ committed_decls = {}
    /\ recs_staged = 0
    /\ err_code = "K_OK"

StartBlock(df) ==
    /\ phase = "IDLE"
    /\ df \in Defects
    /\ phase' = "PHASE1_HEAD"
    /\ defect' = df
    /\ aux_count' = 0
    /\ aux_scratch' = {}
    /\ staged_decls' = {<<"PRIM", 0>>}
    /\ recs_staged' = 0
    /\ err_code' = "K_OK"
    /\ UNCHANGED committed_decls

StagePrimaryCtors ==
    /\ phase = "PHASE1_HEAD"
    /\ phase' = "PHASE2_EXPAND"
    /\ staged_decls' = staged_decls \cup {<<"CTOR", 0>>}
    /\ UNCHANGED <<defect, aux_count, aux_scratch, committed_decls, recs_staged, err_code>>

DiscoverNestedAux ==
    /\ phase = "PHASE2_EXPAND"
    /\ aux_count < MaxAux
    /\ aux_count' = aux_count + 1
    /\ aux_scratch' = aux_scratch \cup {<<"AUX", aux_count + 1>>}
    /\ staged_decls' = IF ZeroAuxLeak THEN staged_decls ELSE staged_decls \cup {<<"AUX", aux_count + 1>>}
    /\ UNCHANGED <<phase, defect, committed_decls, recs_staged, err_code>>

Phase2Fail ==
    /\ phase = "PHASE2_EXPAND"
    /\ defect \in {"NEG_CONTAINER", "UNIV_BAD"}
    /\ phase' = "ROLLBACK"
    /\ err_code' = IF defect = "NEG_CONTAINER" THEN "K0042" ELSE "K0043"
    /\ UNCHANGED <<defect, aux_count, aux_scratch, staged_decls, committed_decls, recs_staged>>

FinishPhase2 ==
    /\ phase = "PHASE2_EXPAND"
    /\ defect \notin {"NEG_CONTAINER", "UNIV_BAD"}
    /\ phase' = "PHASE3A_REC_TY"
    /\ UNCHANGED <<defect, aux_count, aux_scratch, staged_decls, committed_decls, recs_staged, err_code>>

Phase3aFail ==
    /\ phase = "PHASE3A_REC_TY"
    /\ defect \in {"PROP_LARGE_ELIM", "FORGED_REC_TY", "REC_COUNT_MISMATCH"}
    /\ phase' = "ROLLBACK"
    /\ err_code' = "K0044"
    /\ UNCHANGED <<defect, aux_count, aux_scratch, staged_decls, committed_decls, recs_staged>>

StageOneRec ==
    /\ phase = "PHASE3A_REC_TY"
    /\ defect \notin {"PROP_LARGE_ELIM", "FORGED_REC_TY", "REC_COUNT_MISMATCH"}
    /\ recs_staged <= aux_count
    /\ staged_decls' = staged_decls \cup {<<"REC", recs_staged>>}
    /\ recs_staged' = recs_staged + 1
    /\ UNCHANGED <<phase, defect, aux_count, aux_scratch, committed_decls, err_code>>

FinishPhase3a ==
    /\ phase = "PHASE3A_REC_TY"
    /\ recs_staged = aux_count + 1
    /\ phase' = "PHASE3B_REC_RHS"
    /\ UNCHANGED <<defect, aux_count, aux_scratch, staged_decls, committed_decls, recs_staged, err_code>>

Phase3bFail ==
    /\ phase = "PHASE3B_REC_RHS"
    /\ defect = "FORGED_REC_RHS"
    /\ phase' = "ROLLBACK"
    /\ err_code' = "K0044"
    /\ UNCHANGED <<defect, aux_count, aux_scratch, staged_decls, committed_decls, recs_staged>>

FinishPhase3b ==
    /\ phase = "PHASE3B_REC_RHS"
    /\ defect = "NONE"
    /\ phase' = "COMMIT"
    /\ UNCHANGED <<defect, aux_count, aux_scratch, staged_decls, committed_decls, recs_staged, err_code>>

CommitBlock ==
    /\ phase = "COMMIT"
    /\ committed_decls' = committed_decls \cup staged_decls
    /\ staged_decls' = {}
    /\ aux_scratch' = {}
    /\ phase' = "DONE"
    /\ UNCHANGED <<defect, aux_count, recs_staged, err_code>>

RollbackBlock ==
    /\ phase = "ROLLBACK"
    /\ staged_decls' = {}
    /\ aux_scratch' = {}
    /\ recs_staged' = 0
    /\ phase' = "DONE"
    /\ UNCHANGED <<defect, aux_count, committed_decls, err_code>>

StutterDone ==
    /\ phase = "DONE"
    /\ UNCHANGED vars

Next ==
    \/ \E df \in Defects : StartBlock(df)
    \/ StagePrimaryCtors
    \/ DiscoverNestedAux
    \/ Phase2Fail
    \/ FinishPhase2
    \/ Phase3aFail
    \/ StageOneRec
    \/ FinishPhase3a
    \/ Phase3bFail
    \/ FinishPhase3b
    \/ CommitBlock
    \/ RollbackBlock
    \/ StutterDone

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

NoAuxEverCommitted ==
    (committed_decls \cap AuxItems) = {}

NoDefectEverCommitted ==
    (defect /= "NONE") => (committed_decls = {})

ExactRecsOnCommit ==
    (phase = "DONE" /\ err_code = "K_OK") =>
        /\ <<"PRIM", 0>> \in committed_decls
        /\ <<"CTOR", 0>> \in committed_decls
        /\ \A i \in 0..aux_count : <<"REC", i>> \in committed_decls
        /\ Cardinality(committed_decls) = aux_count + 3

CleanScratchOnDone ==
    (phase = "DONE") => (staged_decls = {} /\ aux_scratch = {})
========================================================================
