--------------------------- MODULE worker_pool ---------------------------
(*
 * TLA+ Formal Specification of SparLang's Persistent Linux AArch64 Futex
 * Worker Pool (`stage1/rt_a64.spar`: emit_linux_worker_pool, .bss 0x8009E8)
 * and Overflow One-Shot Join (`_rt_par_spawn` / `_rt_par_join` CLONE_CHILD_CLEARTID).
 *
 * State-machine contract:
 *  - Pool init: initState \in {0=UNINIT, 1=INITING, 2=READY, 3=FAILED}
 *  - Per-slot state: 0=IDLE, 1=RUN, 2=DONE, 3=CLAIMING
 *  - Dekker futex handshakes on &slot.state using wSleep (offset +4) and jSleep (+60).
 *  - Overflow path: CLONE_CHILD_CLEARTID zeroes ovDone ONLY after child exits.
 *
 * Toggle AllowCloneFail = TRUE to reproduce partial-clone tail leak (Bug B1)
 * or AllowCloneFail = FALSE (or TailUnmapFixed = TRUE) to certify zero leaks.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Slots,          \* e.g. {1, 2}
    Callers,        \* e.g. {"t1", "t2"}
    AllowCloneFail, \* BOOLEAN
    TailUnmapFixed  \* BOOLEAN

VARIABLES
    initState,      \* 0=UNINIT, 1=INITING, 2=READY, 3=FAILED
    numWorkers,     \* 0..Cardinality(Slots)
    leakedSlots,    \* count of unmapped tail slots after partial clone failure
    slotState,      \* [Slots -> {0, 1, 2, 3}]
    slotOwner,      \* [Slots -> Callers \cup {"NONE"}]
    slotJob,        \* [Slots -> Nat]
    slotRes,        \* [Slots -> Nat]
    wSleep,         \* [Slots -> {0, 1}]
    jSleep,         \* [Slots -> {0, 1}]
    wParked,        \* [Slots -> BOOLEAN]
    jParked,        \* [Slots -> BOOLEAN]
    wPC,            \* [Slots -> {"idle","pub_sleep","check_sleep","asleep","clr_sleep","running","done_pub","done_wake"}]
    cPC,            \* [Callers -> {"idle","claiming","dispatched","wait_pub","wait_check","wait_asleep","wait_clr","done"}]
    cSlot,          \* [Callers -> Slots \cup {0}]
    ovState         \* {"idle","spawned","exited","freed"}

vars == <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
          wSleep, jSleep, wParked, jParked, wPC, cPC, cSlot, ovState>>

TypeOK ==
    /\ initState \in 0..3
    /\ numWorkers \in 0..Cardinality(Slots)
    /\ leakedSlots \in 0..Cardinality(Slots)
    /\ slotState \in [Slots -> 0..3]
    /\ slotOwner \in [Slots -> Callers \cup {"NONE"}]
    /\ wSleep \in [Slots -> {0, 1}]
    /\ jSleep \in [Slots -> {0, 1}]
    /\ wParked \in [Slots -> BOOLEAN]
    /\ jParked \in [Slots -> BOOLEAN]
    /\ ovState \in {"idle","spawned","exited","freed"}

Init ==
    /\ initState = 0
    /\ numWorkers = 0
    /\ leakedSlots = 0
    /\ slotState = [s \in Slots |-> 0]
    /\ slotOwner = [s \in Slots |-> "NONE"]
    /\ slotJob = [s \in Slots |-> 0]
    /\ slotRes = [s \in Slots |-> 0]
    /\ wSleep = [s \in Slots |-> 0]
    /\ jSleep = [s \in Slots |-> 0]
    /\ wParked = [s \in Slots |-> FALSE]
    /\ jParked = [s \in Slots |-> FALSE]
    /\ wPC = [s \in Slots |-> "idle"]
    /\ cPC = [t \in Callers |-> "idle"]
    /\ cSlot = [t \in Callers |-> 0]
    /\ ovState = "idle"

\* --- Pool Initialization ---
EnsureStart ==
    /\ initState = 0
    /\ initState' = 1
    /\ UNCHANGED <<numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, jSleep, wParked, jParked, wPC, cPC, cSlot, ovState>>

EnsureCloneOk ==
    /\ initState = 1
    /\ numWorkers < Cardinality(Slots)
    /\ numWorkers' = numWorkers + 1
    /\ initState' = IF numWorkers + 1 = Cardinality(Slots) THEN 2 ELSE 1
    /\ UNCHANGED <<leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, jSleep, wParked, jParked, wPC, cPC, cSlot, ovState>>

EnsureCloneFail ==
    /\ AllowCloneFail
    /\ initState = 1
    /\ numWorkers > 0
    /\ numWorkers < Cardinality(Slots)
    /\ initState' = 2
    /\ leakedSlots' = IF TailUnmapFixed THEN 0 ELSE (Cardinality(Slots) - numWorkers)
    /\ UNCHANGED <<numWorkers, slotState, slotOwner, slotJob, slotRes,
                   wSleep, jSleep, wParked, jParked, wPC, cPC, cSlot, ovState>>

\* --- Caller Dispatch & Waiter Dekker Protocol ---
CallerClaim(t, s) ==
    /\ initState = 2
    /\ s <= numWorkers
    /\ cPC[t] = "idle"
    /\ slotState[s] = 0
    /\ slotState' = [slotState EXCEPT ![s] = 3]
    /\ slotOwner' = [slotOwner EXCEPT ![s] = t]
    /\ cSlot' = [cSlot EXCEPT ![t] = s]
    /\ cPC' = [cPC EXCEPT ![t] = "claiming"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotJob, slotRes,
                   wSleep, jSleep, wParked, jParked, wPC, ovState>>

CallerPublish(t) ==
    /\ cPC[t] = "claiming"
    /\ LET s == cSlot[t] IN
       /\ slotJob' = [slotJob EXCEPT ![s] = slotJob[s] + 1]
       /\ slotState' = [slotState EXCEPT ![s] = 1]
       /\ wParked' = [wParked EXCEPT ![s] = IF wSleep[s] = 1 THEN FALSE ELSE wParked[s]]
       /\ cPC' = [cPC EXCEPT ![t] = "dispatched"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotOwner, slotRes,
                   wSleep, jSleep, jParked, wPC, cSlot, ovState>>

WaiterFastComplete(t) ==
    /\ cPC[t] = "dispatched"
    /\ LET s == cSlot[t] IN
       /\ slotState[s] = 2
       /\ slotState' = [slotState EXCEPT ![s] = 0]
       /\ slotOwner' = [slotOwner EXCEPT ![s] = "NONE"]
       /\ cSlot' = [cSlot EXCEPT ![t] = 0]
       /\ cPC' = [cPC EXCEPT ![t] = "done"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotJob, slotRes,
                   wSleep, jSleep, wParked, jParked, wPC, ovState>>

WaiterPubSleep(t) ==
    /\ cPC[t] = "dispatched"
    /\ LET s == cSlot[t] IN
       /\ slotState[s] = 1
       /\ jSleep' = [jSleep EXCEPT ![s] = 1]
       /\ cPC' = [cPC EXCEPT ![t] = "wait_check"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, wParked, jParked, wPC, cSlot, ovState>>

WaiterCheckOrPark(t) ==
    /\ cPC[t] = "wait_check"
    /\ LET s == cSlot[t] IN
       IF slotState[s] = 1 THEN
           /\ jParked' = [jParked EXCEPT ![s] = TRUE]
           /\ cPC' = [cPC EXCEPT ![t] = "wait_asleep"]
       ELSE
           /\ jParked' = jParked
           /\ cPC' = [cPC EXCEPT ![t] = "wait_clr"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, jSleep, wParked, wPC, cSlot, ovState>>

WaiterWake(t) ==
    /\ cPC[t] = "wait_asleep"
    /\ LET s == cSlot[t] IN
       /\ ~jParked[s]
       /\ cPC' = [cPC EXCEPT ![t] = "wait_clr"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, jSleep, wParked, jParked, wPC, cSlot, ovState>>

WaiterClrSleep(t) ==
    /\ cPC[t] = "wait_clr"
    /\ LET s == cSlot[t] IN
       /\ jSleep' = [jSleep EXCEPT ![s] = 0]
       /\ cPC' = [cPC EXCEPT ![t] = "dispatched"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, wParked, jParked, wPC, cSlot, ovState>>

\* --- Worker Dekker Protocol ---
WorkerFastRun(s) ==
    /\ initState = 2
    /\ s <= numWorkers
    /\ wPC[s] = "idle"
    /\ slotState[s] = 1
    /\ wPC' = [wPC EXCEPT ![s] = "running"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, jSleep, wParked, jParked, cPC, cSlot, ovState>>

WorkerPubSleep(s) ==
    /\ initState = 2
    /\ s <= numWorkers
    /\ wPC[s] = "idle"
    /\ slotState[s] \in {0, 2}
    /\ wSleep' = [wSleep EXCEPT ![s] = 1]
    /\ wPC' = [wPC EXCEPT ![s] = "check_sleep"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   jSleep, wParked, jParked, cPC, cSlot, ovState>>

WorkerCheckOrPark(s) ==
    /\ wPC[s] = "check_sleep"
    /\ IF slotState[s] \in {0, 2} THEN
           /\ wParked' = [wParked EXCEPT ![s] = TRUE]
           /\ wPC' = [wPC EXCEPT ![s] = "asleep"]
       ELSE
           /\ wParked' = wParked
           /\ wPC' = [wPC EXCEPT ![s] = "clr_sleep"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, jSleep, jParked, cPC, cSlot, ovState>>

WorkerWake(s) ==
    /\ wPC[s] = "asleep"
    /\ ~wParked[s]
    /\ wPC' = [wPC EXCEPT ![s] = "clr_sleep"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, jSleep, wParked, jParked, cPC, cSlot, ovState>>

WorkerClrSleep(s) ==
    /\ wPC[s] = "clr_sleep"
    /\ wSleep' = [wSleep EXCEPT ![s] = 0]
    /\ wPC' = [wPC EXCEPT ![s] = IF slotState[s] = 1 THEN "running" ELSE "idle"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   jSleep, wParked, jParked, cPC, cSlot, ovState>>

WorkerFinish(s) ==
    /\ wPC[s] = "running"
    /\ slotRes' = [slotRes EXCEPT ![s] = slotJob[s]]
    /\ slotState' = [slotState EXCEPT ![s] = 2]
    /\ jParked' = [jParked EXCEPT ![s] = IF jSleep[s] = 1 THEN FALSE ELSE jParked[s]]
    /\ wPC' = [wPC EXCEPT ![s] = "idle"]
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotOwner, slotJob,
                   wSleep, jSleep, wParked, cPC, cSlot, ovState>>

\* --- Overflow One-Shot CLONE_CHILD_CLEARTID Path ---
OvSpawn ==
    /\ ovState = "idle"
    /\ ovState' = "spawned"
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, jSleep, wParked, jParked, wPC, cPC, cSlot>>

OvChildExit ==
    /\ ovState = "spawned"
    /\ ovState' = "exited"
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, jSleep, wParked, jParked, wPC, cPC, cSlot>>

OvJoinMunmap ==
    /\ ovState = "exited"
    /\ ovState' = "freed"
    /\ UNCHANGED <<initState, numWorkers, leakedSlots, slotState, slotOwner, slotJob, slotRes,
                   wSleep, jSleep, wParked, jParked, wPC, cPC, cSlot>>

Next ==
    \/ EnsureStart \/ EnsureCloneOk \/ EnsureCloneFail
    \/ \E t \in Callers, s \in Slots : CallerClaim(t, s)
    \/ \E t \in Callers : CallerPublish(t) \/ WaiterFastComplete(t)
                          \/ WaiterPubSleep(t) \/ WaiterCheckOrPark(t)
                          \/ WaiterWake(t) \/ WaiterClrSleep(t)
    \/ \E s \in Slots : WorkerFastRun(s) \/ WorkerPubSleep(s) \/ WorkerCheckOrPark(s)
                        \/ WorkerWake(s) \/ WorkerClrSleep(s) \/ WorkerFinish(s)
    \/ OvSpawn \/ OvChildExit \/ OvJoinMunmap

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* --- Safety Invariants ---
NoDoubleClaim ==
    \A s \in Slots : slotState[s] \in {1, 2, 3} => slotOwner[s] \in Callers

NoResultDataRace ==
    \A s \in Slots : slotState[s] = 2 => slotRes[s] = slotJob[s]

NoSharedFutexCollision ==
    \A s \in Slots : ~(wParked[s] /\ jParked[s])

NoPartialCloneLeak ==
    initState = 2 => leakedSlots = 0

\* --- Liveness Properties ---
NoWorkerLostWakeup ==
    \A s \in Slots : []((wParked[s] /\ slotState[s] = 1) => <>~wParked[s])

NoWaiterLostWakeup ==
    \A s \in Slots : []((jParked[s] /\ slotState[s] = 2) => <>~jParked[s])

AllDispatchesComplete ==
    <>(\A t \in Callers : cPC[t] = "done")
=============================================================================
