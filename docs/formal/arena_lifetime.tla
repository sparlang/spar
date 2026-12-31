------------------------- MODULE arena_lifetime -------------------------
(*
 * TLA+ Formal Specification of SparLang's Deterministic `arena` Bump-Slab
 * Allocator, Escape Promotion & B10 128 KiB Return-Ring Protocol:
 *  - Nested arena blocks (.bss 0x800820..0x80085F; `depth \in 0..MaxDepth`,
 *    0 = global heap / no active arena; `stage1/rt_a64.spar:915-1201`)
 *  - Fixed-budget bump allocation (`used[d] <= Budget`) with fail-closed trap 104/105
 *  - Compile-time + runtime escape promotion (`emit_promote_arena_val`,
 *    `rt_a64.spar:1419-1453`, `rt_x64.spar:968-1020`) whenever an arena-allocated
 *    value is returned or assigned to an outer-depth slot
 *  - In-place `arena_reset()` & O(1) bulk reclamation on arena exit (`depth -> depth - 1`)
 *  - Zero-syscall B10 128 KiB `.bss` return ring (.bss 0x800920 cursor,
 *    0x804000..0x824FFF ring + 4 KiB headroom; `rt_a64.spar:2219-2338`,
 *    `rt_x64.spar:6857-6952`):
 *      * Payload cap guard (`byte_size <= 4096 B`, else fail-closed `trap 103`)
 *      * Atomic ring cursor reservation + wrap to 0
 *      * Caller immediate `_rt_copy_if_ring` unring onto caller stack/arena
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    MaxDepth,        \* e.g. 2 (nested arenas: depth 1 inside depth 0, depth 2 inside depth 1)
    MaxObjs,         \* e.g. 3 tracked heap/arena objects
    MaxEnters,       \* e.g. 2 total arena enters (bounds infinite enter-loop for non-vacuous liveness)
    Budget,          \* e.g. 2 allocations per arena depth
    RingCap,         \* e.g. 2 B10 ring slots (abstracts 128 KiB / 4 KiB headroom)
    MaxRingOps,      \* e.g. 2 bounded return-ring operations (eliminates trivial livelock cycles)
    PromoteOnEscape, \* TRUE = certified SparLang compiler; FALSE = missing promotion UAF bug
    CheckPayloadCap  \* TRUE = trap 103 on byte_size > 4096 B; FALSE = silent ring-headroom overwrite bug

Objs == 1..MaxObjs

VARIABLES
    depth,        \* 0..MaxDepth (current active arena depth)
    enters,       \* 0..MaxEnters (total arena enters so far)
    used,         \* [1..MaxDepth -> 0..Budget] (live slots at each depth)
    objState,     \* [Objs -> {"UNALLOC", "LIVE", "FREED"}]
    objOwner,     \* [Objs -> 0..MaxDepth] (memory region owning object's bytes)
    refDepth,     \* [Objs -> 0..(MaxDepth + 1)] (minimum lexical scope depth holding a reference)
    ringCursor,   \* 0..RingCap (B10 .bss 0x800920 monotonic-wrap cursor)
    ringObj,      \* 0..MaxObjs (0 = empty, o = in-flight callee return awaiting _rt_copy_if_ring)
    ringOps,      \* 0..MaxRingOps (total B10 return/oversize ops performed)
    ringOverflow  \* BOOLEAN (TRUE if an oversized return bypassed trap 103 and overwrote ring headroom)

vars == <<depth, enters, used, objState, objOwner, refDepth, ringCursor, ringObj, ringOps, ringOverflow>>

Init ==
    /\ depth = 0
    /\ enters = 0
    /\ used = [d \in 1..MaxDepth |-> 0]
    /\ objState = [o \in Objs |-> "UNALLOC"]
    /\ objOwner = [o \in Objs |-> 0]
    /\ refDepth = [o \in Objs |-> 0]
    /\ ringCursor = 0
    /\ ringObj = 0
    /\ ringOps = 0
    /\ ringOverflow = FALSE

EnterArena ==
    /\ depth < MaxDepth
    /\ enters < MaxEnters
    /\ ringObj = 0
    /\ depth' = depth + 1
    /\ enters' = enters + 1
    /\ used' = [used EXCEPT ![depth + 1] = 0]
    /\ UNCHANGED <<objState, objOwner, refDepth, ringCursor, ringObj, ringOps, ringOverflow>>

AllocObj(o) ==
    /\ objState[o] = "UNALLOC"
    /\ ringObj = 0
    /\ IF depth = 0 THEN
           /\ objState' = [objState EXCEPT ![o] = "LIVE"]
           /\ objOwner' = [objOwner EXCEPT ![o] = 0]
           /\ refDepth' = [refDepth EXCEPT ![o] = 0]
           /\ UNCHANGED <<depth, enters, used, ringCursor, ringObj, ringOps, ringOverflow>>
       ELSE
           /\ used[depth] < Budget
           /\ used' = [used EXCEPT ![depth] = @ + 1]
           /\ objState' = [objState EXCEPT ![o] = "LIVE"]
           /\ objOwner' = [objOwner EXCEPT ![o] = depth]
           /\ refDepth' = [refDepth EXCEPT ![o] = depth]
           /\ UNCHANGED <<depth, enters, ringCursor, ringObj, ringOps, ringOverflow>>

EscapeToOuter(o, targetDepth) ==
    /\ objState[o] = "LIVE"
    /\ targetDepth < refDepth[o]
    /\ targetDepth >= 0
    /\ refDepth' = [refDepth EXCEPT ![o] = targetDepth]
    /\ IF PromoteOnEscape /\ objOwner[o] > targetDepth THEN
           \* Promote value bytes out of inner arena to global heap (emit_promote_arena_val)
           /\ objOwner' = [objOwner EXCEPT ![o] = 0]
       ELSE
           /\ UNCHANGED objOwner
    /\ UNCHANGED <<depth, enters, used, objState, ringCursor, ringObj, ringOps, ringOverflow>>

(* Callee copies a bounded (<= 4096 B) live value into B10 .bss return ring (_rt_ret_copy) *)
ReturnViaRing(o) ==
    /\ objState[o] = "LIVE"
    /\ ringObj = 0
    /\ ringOps < MaxRingOps
    /\ ringCursor' = IF ringCursor + 1 <= RingCap THEN ringCursor + 1 ELSE 1
    /\ ringObj' = o
    /\ ringOps' = ringOps + 1
    /\ UNCHANGED <<depth, enters, used, objState, objOwner, refDepth, ringOverflow>>

(* Caller immediately unrings B10 pointer onto caller stack/heap (_rt_copy_if_ring) *)
UnringToCaller ==
    /\ ringObj /= 0
    /\ ringObj' = 0
    /\ IF PromoteOnEscape /\ objOwner[ringObj] > refDepth[ringObj] THEN
           /\ objOwner' = [objOwner EXCEPT ![ringObj] = 0]
       ELSE
           /\ UNCHANGED objOwner
    /\ UNCHANGED <<depth, enters, used, objState, refDepth, ringCursor, ringOps, ringOverflow>>

(* Callee attempts to return payload > 4096 B: trap 103 when CheckPayloadCap=TRUE, else ring overwrite! *)
ReturnOversize ==
    /\ ringObj = 0
    /\ ringOps < MaxRingOps
    /\ ringOps' = ringOps + 1
    /\ IF CheckPayloadCap THEN
           \* Fail-closed trap 103 rejects oversize return before touching B10 .bss ring
           /\ UNCHANGED ringOverflow
       ELSE
           /\ ringOverflow' = TRUE
    /\ UNCHANGED <<depth, enters, used, objState, objOwner, refDepth, ringCursor, ringObj>>

(* In-place arena_reset(): reclaims active arena slab without decrementing depth *)
ArenaReset ==
    /\ depth > 0
    /\ ringObj = 0
    /\ used[depth] > 0
    /\ objState' = [o \in Objs |->
            IF objState[o] = "LIVE" /\ objOwner[o] = depth
            THEN "FREED"
            ELSE objState[o]]
    /\ refDepth' = [o \in Objs |->
            IF objState[o] = "LIVE" /\ objOwner[o] = depth /\ refDepth[o] >= depth
            THEN MaxDepth + 1
            ELSE refDepth[o]]
    /\ used' = [used EXCEPT ![depth] = 0]
    /\ UNCHANGED <<depth, enters, objOwner, ringCursor, ringObj, ringOps, ringOverflow>>

ExitArena ==
    /\ depth > 0
    /\ ringObj = 0
    /\ objState' = [o \in Objs |->
            IF objState[o] = "LIVE" /\ objOwner[o] = depth
            THEN "FREED"
            ELSE objState[o]]
    /\ refDepth' = [o \in Objs |->
            IF objState[o] = "LIVE" /\ objOwner[o] = depth /\ refDepth[o] >= depth
            THEN MaxDepth + 1
            ELSE refDepth[o]]
    /\ used' = [used EXCEPT ![depth] = 0]
    /\ depth' = depth - 1
    /\ UNCHANGED <<enters, objOwner, ringCursor, ringObj, ringOps, ringOverflow>>

Next ==
    \/ EnterArena
    \/ \E o \in Objs : AllocObj(o)
    \/ \E o \in Objs, td \in 0..MaxDepth : EscapeToOuter(o, td)
    \/ \E o \in Objs : ReturnViaRing(o)
    \/ UnringToCaller
    \/ ReturnOversize
    \/ ArenaReset
    \/ ExitArena

Spec == Init /\ [][Next]_vars /\ WF_vars(ExitArena) /\ WF_vars(UnringToCaller)

(* Safety Invariant 1: No object reachable from an active outer scope is EVER freed! *)
NoUseAfterFree ==
    \A o \in Objs : (objState[o] = "FREED") => (refDepth[o] > depth)

(* Safety Invariant 2: Every arena stays strictly within its declared budget *)
BoundedBudget ==
    \A d \in 1..MaxDepth : used[d] <= Budget

(* Safety Invariant 3: Inactive deeper arenas always have 0 live usage *)
CleanReclaim ==
    \A d \in 1..MaxDepth : (d > depth) => (used[d] = 0)

(* Safety Invariant 4: No live object ever belongs to an inactive deeper arena *)
OwnerValid ==
    \A o \in Objs : (objState[o] = "LIVE") => (objOwner[o] <= depth)

(* Safety Invariant 5: B10 return ring never overflows its 4096 B cap or 128 KiB bounds *)
NoRingOverflow ==
    ~ringOverflow /\ ringCursor <= RingCap

(* Safety Invariant 6: Any object currently seated in the B10 return ring is LIVE *)
RingTargetLive ==
    (ringObj /= 0) => (objState[ringObj] = "LIVE")

(* Non-vacuous Liveness 1 (RT-M3): Every entered arena (depth > 0) ALWAYS unwinds back to depth = 0 *)
EventuallyUnwinds == (depth > 0) ~> (depth = 0)

(* Non-vacuous Liveness 2: Every value placed in the B10 return ring is ALWAYS unringed to caller *)
RingEventuallyDrains == (ringObj /= 0) ~> (ringObj = 0)
=============================================================================
