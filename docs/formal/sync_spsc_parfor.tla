------------------------- MODULE sync_spsc_parfor -------------------------
(*
 * TLA+ Formal Specification of SparLang v0.8.0 Wave 2 Concurrency Subsystems:
 *
 * Part A — Wait-Free Power-of-2 `SpscRing` (`std/sync.spar:205-482`):
 *   - Bounded power-of-2 ring (`Cap`, `Mask = Cap - 1`) with 64 B padded monotonic
 *     `head` (ctrl[0]) and `tail` (ctrl[8]) indices (`atomic_load_i64` / `atomic_store_i64`)
 *   - Explicit split-phase acquire/release steps:
 *       Producer: check occupancy -> write `buf[tail & mask]` -> release-store `tail + 1`
 *       Consumer: check `head /= tail` -> read `buf[head & mask]` -> release-store `head + 1`
 *   - Counterexample toggle `UseModWrapBug = TRUE`: masks `head`/`tail` modulo `Cap`
 *     before subtraction (`(tail % Cap) - (head % Cap)`), triggering full/empty
 *     wraparound ambiguity when `tail - head = Cap` and clobbering unread slot 0!
 *
 * Part B — `L3` `par for` Chunk Dispatcher over Persistent Futex Worker Pool
 * (`stage1/rt_a64.spar:16472-16705`, `stage1/rt_x64.spar:12570-12776`,
 *  `stage1/pe64.spar:5769`, `stage1/pe64_a64.spar:4144`):
 *   - Partitions `[0 .. N)` across `W` workers (`chunk = N \div W`; last worker
 *     receives remainder `[ (W - 1) * chunk .. N )`)
 *   - Dispatches chunks `1 .. W-1` to persistent pool OR executes chunk inline when
 *     pool is saturated (`_rt_lpool_dispatch == 0` fallback)
 *   - Main thread executes chunk 0 concurrently with pool workers, then blocks on
 *     the join barrier (`_rt_lpool_wait`) for every dispatched worker
 *   - Counterexample toggle `MissingBarrierBug = TRUE`: main thread returns right
 *     after chunk 0 without waiting for workers `1 .. W-1`!
 *)
EXTENDS Naturals, Integers, Sequences

CONSTANTS
    Cap,                \* Power-of-2 ring capacity (e.g. 2)
    MaxItems,           \* Total SPSC items produced/consumed (e.g. 4, wraps ring twice)
    UseModWrapBug,      \* FALSE = certified monotonic subtraction; TRUE = masked-wraparound bug
    N,                  \* par for iteration count (e.g. 5 -> uneven tail chunk with W = 3)
    W,                  \* par for worker count including main thread (e.g. 3)
    MissingBarrierBug   \* FALSE = certified join barrier; TRUE = premature-return bug

ASSUME Cap >= 2 /\ MaxItems >= Cap + 1 /\ W >= 2 /\ N >= W

ChunkSize == N \div W
ChunkLo(k) == k * ChunkSize
ChunkHi(k) == IF k = W - 1 THEN N ELSE (k + 1) * ChunkSize

VARIABLES
    \* --- Part A: Wait-Free SpscRing state ---
    head,        \* Monotonic consumer cursor (0..MaxItems)
    tail,        \* Monotonic producer cursor (0..MaxItems)
    slots,       \* [0..(Cap - 1) -> 0..MaxItems]
    nextItem,    \* 1..(MaxItems + 1)
    prodPc,      \* {"IDLE", "WRITTEN", "DONE"}
    consPc,      \* {"IDLE", "READ", "DONE"}
    consTmp,     \* 0..MaxItems (item read before release-storing head + 1)
    popped,      \* Seq(1..MaxItems) (exact consumed history)

    \* --- Part B: L3 par for chunk dispatcher state ---
    pfPhase,     \* {"DISPATCHING", "RUN_CHUNK0", "JOINING", "RETURNED"}
    dispIdx,     \* 1..W (next worker chunk index to dispatch)
    joinIdx,     \* 1..W (next worker chunk index to join at barrier)
    wState,      \* [1..(W - 1) -> {"IDLE", "DISPATCHED", "RUNNING", "DONE", "INLINE_DONE"}]
    wNext,       \* [1..(W - 1) -> 0..N] (next iteration index for worker k)
    execCount    \* [0..(N - 1) -> 0..2] (execution count per iteration i)

spscVars == <<head, tail, slots, nextItem, prodPc, consPc, consTmp, popped>>
pfVars   == <<pfPhase, dispIdx, joinIdx, wState, wNext, execCount>>
vars     == <<head, tail, slots, nextItem, prodPc, consPc, consTmp, popped,
              pfPhase, dispIdx, joinIdx, wState, wNext, execCount>>

(* ========================================================================= *)
(* Part A: Wait-Free SpscRing (`std/sync.spar`)                              *)
(* ========================================================================= *)

SpscInit ==
    /\ head = 0
    /\ tail = 0
    /\ slots = [i \in 0..(Cap - 1) |-> 0]
    /\ nextItem = 1
    /\ prodPc = "IDLE"
    /\ consPc = "IDLE"
    /\ consTmp = 0
    /\ popped = <<>>

\* Certified monotonic occupancy vs buggy pre-masked wraparound occupancy
SpscHasSpace ==
    IF UseModWrapBug THEN
        ((tail % Cap) - (head % Cap)) < Cap
    ELSE
        (tail - head) < Cap

\* Producer Step 1: check occupancy (acquire head), write payload into buf[tail & mask]
SpscProdWrite ==
    /\ prodPc = "IDLE"
    /\ nextItem <= MaxItems
    /\ SpscHasSpace
    /\ slots' = [slots EXCEPT ![tail % Cap] = nextItem]
    /\ prodPc' = "WRITTEN"
    /\ UNCHANGED <<head, tail, nextItem, consPc, consTmp, popped>>

\* Producer Step 2: release-store tail = tail + 1 (publishes payload to consumer)
SpscProdPublish ==
    /\ prodPc = "WRITTEN"
    /\ tail' = tail + 1
    /\ nextItem' = nextItem + 1
    /\ prodPc' = IF nextItem = MaxItems THEN "DONE" ELSE "IDLE"
    /\ UNCHANGED <<head, slots, consPc, consTmp, popped>>

\* Consumer Step 1: acquire-load tail, verify head < tail, read buf[head & mask]
SpscConsRead ==
    /\ consPc = "IDLE"
    /\ head < tail
    /\ consTmp' = slots[head % Cap]
    /\ consPc' = "READ"
    /\ UNCHANGED <<head, tail, slots, nextItem, prodPc, popped>>

\* Consumer Step 2: release-store head = head + 1 (frees slot for producer)
SpscConsCommit ==
    /\ consPc = "READ"
    /\ head' = head + 1
    /\ popped' = Append(popped, consTmp)
    /\ consPc' = IF (head + 1 = MaxItems /\ prodPc = "DONE") THEN "DONE" ELSE "IDLE"
    /\ UNCHANGED <<tail, slots, nextItem, prodPc, consTmp>>

\* Consumer notices producer finished and ring is completely drained
SpscConsFinish ==
    /\ consPc = "IDLE"
    /\ prodPc = "DONE"
    /\ head = tail
    /\ consPc' = "DONE"
    /\ UNCHANGED <<head, tail, slots, nextItem, prodPc, consTmp, popped>>

SpscNext ==
    \/ SpscProdWrite
    \/ SpscProdPublish
    \/ SpscConsRead
    \/ SpscConsCommit
    \/ SpscConsFinish

(* ========================================================================= *)
(* Part B: L3 `par for` Chunk Dispatcher (`stage1/rt_a64.spar:16586-16705`)  *)
(* ========================================================================= *)

ParForInit ==
    /\ pfPhase = "DISPATCHING"
    /\ dispIdx = 1
    /\ joinIdx = 1
    /\ wState = [k \in 1..(W - 1) |-> "IDLE"]
    /\ wNext = [k \in 1..(W - 1) |-> ChunkLo(k)]
    /\ execCount = [i \in 0..(N - 1) |-> 0]

\* Dispatch chunk dispIdx to a persistent pool worker (_rt_lpool_dispatch != 0)
ParForDispatchPool ==
    /\ pfPhase = "DISPATCHING"
    /\ dispIdx < W
    /\ wState' = [wState EXCEPT ![dispIdx] = "DISPATCHED"]
    /\ dispIdx' = dispIdx + 1
    /\ pfPhase' = IF dispIdx + 1 = W THEN "RUN_CHUNK0" ELSE "DISPATCHING"
    /\ UNCHANGED <<joinIdx, wNext, execCount>>

\* Pool-busy fallback (_rt_lpool_dispatch == 0): execute chunk dispIdx inline synchronously
ParForDispatchInlineFallback ==
    /\ pfPhase = "DISPATCHING"
    /\ dispIdx < W
    /\ execCount' = [i \in 0..(N - 1) |->
            IF i >= ChunkLo(dispIdx) /\ i < ChunkHi(dispIdx)
            THEN execCount[i] + 1
            ELSE execCount[i]]
    /\ wState' = [wState EXCEPT ![dispIdx] = "INLINE_DONE"]
    /\ wNext' = [wNext EXCEPT ![dispIdx] = ChunkHi(dispIdx)]
    /\ dispIdx' = dispIdx + 1
    /\ pfPhase' = IF dispIdx + 1 = W THEN "RUN_CHUNK0" ELSE "DISPATCHING"
    /\ UNCHANGED joinIdx

\* Main thread executes chunk 0 ([0 .. ChunkSize)) and enters join barrier (unless MissingBarrierBug)
ParForRunChunk0 ==
    /\ pfPhase = "RUN_CHUNK0"
    /\ execCount' = [i \in 0..(N - 1) |->
            IF i >= ChunkLo(0) /\ i < ChunkHi(0)
            THEN execCount[i] + 1
            ELSE execCount[i]]
    /\ pfPhase' = IF MissingBarrierBug THEN "RETURNED" ELSE "JOINING"
    /\ joinIdx' = 1
    /\ UNCHANGED <<dispIdx, wState, wNext>>

\* Pool worker k wakes up and begins executing its assigned chunk
ParForWorkerStart(k) ==
    /\ wState[k] = "DISPATCHED"
    /\ wState' = [wState EXCEPT ![k] = "RUNNING"]
    /\ UNCHANGED <<pfPhase, dispIdx, joinIdx, wNext, execCount>>

\* Pool worker k executes one iteration of its disjoint chunk [ChunkLo(k) .. ChunkHi(k))
ParForWorkerExecIter(k) ==
    /\ wState[k] = "RUNNING"
    /\ wNext[k] < ChunkHi(k)
    /\ execCount' = [execCount EXCEPT ![wNext[k]] = @ + 1]
    /\ wNext' = [wNext EXCEPT ![k] = @ + 1]
    /\ wState' = IF wNext[k] + 1 = ChunkHi(k)
                 THEN [wState EXCEPT ![k] = "DONE"]
                 ELSE wState
    /\ UNCHANGED <<pfPhase, dispIdx, joinIdx>>

\* Main thread joins dispatched worker joinIdx (_rt_lpool_wait)
ParForJoinWorker ==
    /\ pfPhase = "JOINING"
    /\ joinIdx < W
    /\ wState[joinIdx] \in {"DONE", "INLINE_DONE"}
    /\ joinIdx' = joinIdx + 1
    /\ pfPhase' = IF joinIdx + 1 = W THEN "RETURNED" ELSE "JOINING"
    /\ UNCHANGED <<dispIdx, wState, wNext, execCount>>

ParForNext ==
    \/ ParForDispatchPool
    \/ ParForDispatchInlineFallback
    \/ ParForRunChunk0
    \/ \E k \in 1..(W - 1) : ParForWorkerStart(k)
    \/ \E k \in 1..(W - 1) : ParForWorkerExecIter(k)
    \/ ParForJoinWorker

(* ========================================================================= *)
(* Composed Specification & Safety / Liveness Properties                     *)
(* ========================================================================= *)

Init == SpscInit /\ ParForInit

Next ==
    \/ (SpscNext /\ UNCHANGED pfVars)
    \/ (ParForNext /\ UNCHANGED spscVars)

Spec ==
    Init /\ [][Next]_vars
    /\ WF_vars(SpscNext /\ UNCHANGED pfVars)
    /\ WF_vars(ParForNext /\ UNCHANGED spscVars)

(* --- SpscRing Safety Invariants --- *)

(* Occupancy never exceeds ring capacity and head never overtakes tail *)
BoundedOccupancy ==
    head <= tail /\ (tail - head) <= Cap

(* Every unread item in [head .. tail-1] remains intact in its ring slot *)
UnreadSlotsIntact ==
    \A k \in head..(tail - 1) : slots[k % Cap] = k + 1

(* Popped items are strictly in FIFO order 1, 2, ..., Len(popped) *)
FifoOrder ==
    \A i \in 1..Len(popped) : popped[i] = i

(* When consumer completes, all MaxItems were delivered with zero drops *)
NoDroppedItems ==
    (consPc = "DONE") => (Len(popped) = MaxItems /\ (\A i \in 1..MaxItems : popped[i] = i))

(* --- par for Safety Invariants --- *)

(* Disjoint chunk partitioning guarantees no iteration executes more than once *)
NoDoubleExecution ==
    \A i \in 0..(N - 1) : execCount[i] <= 1

(* Upon return from _rt_par_for, EVERY iteration 0..N-1 executed exactly once *)
AllIterationsExecutedOnce ==
    (pfPhase = "RETURNED") => (\A i \in 0..(N - 1) : execCount[i] = 1)

(* Upon return from _rt_par_for, EVERY worker thread has completed its chunk *)
WorkersJoinedOnReturn ==
    (pfPhase = "RETURNED") => (\A k \in 1..(W - 1) : wState[k] \in {"DONE", "INLINE_DONE"})

(* --- Liveness Properties --- *)

SpscEventuallyDrains ==
    <>(prodPc = "DONE" /\ consPc = "DONE" /\ Len(popped) = MaxItems)

CompletionTerminates ==
    <>(pfPhase = "RETURNED")
=============================================================================
