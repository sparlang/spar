---------------------------- MODULE SparChanMPMC ----------------------------
(*
 * Minimal TLA+ formal model of SparLang Machine #1: Lock-Free Vyukov MPMC Channel
 * Mirrors stage1/rt_a64.spar:11921-12485 and stage1/rt_x64.spar:8752-9227.
 *
 * Purpose:
 *   - With WakeCount = 1 (SparChanMPMC_bug.cfg): TLC reproduces the exact
 *     CRITICAL head-of-line preemption lost-wakeup deadlock in both recv_futex
 *     and send_futex when CAP >= 2 and >= 2 producers/consumers contend.
 *   - With WakeCount = 2 (SparChanMPMC_fixed.cfg, modeling futex_wake INT_MAX):
 *     TLC exhaustively certifies all safety invariants & liveness properties.
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    CAP,        \* Ring capacity (e.g., 2)
    Producers,  \* Finite set of producer threads (e.g., {"p1", "p2"})
    Consumers,  \* Finite set of consumer threads (e.g., {"c1", "c2"})
    WakeCount   \* Max threads woken per single-item publish/recycle (1 = bug, >= |T| = INT_MAX fix)

ASSUME CAP \in Nat /\ CAP >= 1
ASSUME Producers # {} /\ Consumers # {} /\ Producers \cap Consumers = {}
ASSUME WakeCount \in Nat /\ WakeCount >= 1

VARIABLES
    enqClean,     \* Bits 0..62 of enqueue_pos
    closed,       \* Bit 63 (CLOSED) of enqueue_pos
    deq,          \* dequeue_pos
    slotSeq,      \* [0..(CAP-1) -> Nat]: 2*k empty, 2*k+1 ready, 2*(k+CAP) recycled
    slotVal,      \* [0..(CAP-1) -> Producers \cup {"EMPTY"}]
    sendWaiters,  \* [ch + 20] Dekker waiter counter
    recvWaiters,  \* [ch + 24] Dekker waiter counter
    sendFutex,    \* [ch + 28] futex epoch
    recvFutex,    \* [ch + 32] futex epoch
    sParked,      \* Subset of Producers currently asleep inside kernel futex_wait(send_futex)
    rParked,      \* Subset of Consumers currently asleep inside kernel futex_wait(recv_futex)
    pState,       \* Producer PC
    pPos,         \* Claimed producer ticket
    pSnap,        \* Saved sendFutex snapshot before Dekker check
    cState,       \* Consumer PC
    cVal,         \* Received payload or "NONE"
    cSnap,        \* Saved recvFutex snapshot before Dekker check
    accepted,     \* Sequence of accepted producers in exact ticket order
    delivered     \* Sequence of delivered payloads in exact dequeue order

vars == <<enqClean, closed, deq, slotSeq, slotVal,
          sendWaiters, recvWaiters, sendFutex, recvFutex,
          sParked, rParked, pState, pPos, pSnap, cState, cVal, cSnap,
          accepted, delivered>>

Min(a, b) == IF a <= b THEN a ELSE b

Init ==
    /\ enqClean = 0
    /\ closed = FALSE
    /\ deq = 0
    /\ slotSeq = [i \in 0..(CAP - 1) |-> 2 * i]
    /\ slotVal = [i \in 0..(CAP - 1) |-> "EMPTY"]
    /\ sendWaiters = 0
    /\ recvWaiters = 0
    /\ sendFutex = 0
    /\ recvFutex = 0
    /\ sParked = {}
    /\ rParked = {}
    /\ pState = [p \in Producers |-> "init"]
    /\ pPos = [p \in Producers |-> 0]
    /\ pSnap = [p \in Producers |-> 0]
    /\ cState = [c \in Consumers |-> "init"]
    /\ cVal = [c \in Consumers |-> "NONE"]
    /\ cSnap = [c \in Consumers |-> 0]
    /\ accepted = <<>>
    /\ delivered = <<>>

(* ---------- Producer transitions (_rt_chan_try_send / _rt_chan_send) ---------- *)

\* Step 1: Producer observes open channel & empty slot, atomically claims ticket via CAS.
\* Split from ProdPublish to model preemption between CAS(enq) and stlr(slot.seq = 2*pos+1).
ProdClaim(p) ==
    /\ pState[p] = "init"
    /\ ~closed
    /\ slotSeq[enqClean % CAP] = 2 * enqClean
    /\ pPos' = [pPos EXCEPT ![p] = enqClean]
    /\ enqClean' = enqClean + 1
    /\ pState' = [pState EXCEPT ![p] = "claimed"]
    /\ accepted' = Append(accepted, p)
    /\ UNCHANGED <<closed, deq, slotSeq, slotVal, sendWaiters, recvWaiters,
                   sendFutex, recvFutex, sParked, rParked, pSnap, cState, cVal, cSnap, delivered>>

\* Step 2: Claimed producer writes payload, publishes slotSeq = 2*pos+1, and wakes up to WakeCount
\* sleeping consumers if recvWaiters > 0.
ProdPublish(p) ==
    /\ pState[p] = "claimed"
    /\ LET idx == pPos[p] % CAP IN
       /\ slotVal' = [slotVal EXCEPT ![idx] = p]
       /\ slotSeq' = [slotSeq EXCEPT ![idx] = (2 * pPos[p]) + 1]
       /\ pState' = [pState EXCEPT ![p] = "done_ok"]
       /\ IF recvWaiters > 0 THEN
             /\ recvFutex' = recvFutex + 1
             /\ \E W \in SUBSET rParked :
                   /\ Cardinality(W) = Min(WakeCount, Cardinality(rParked))
                   /\ rParked' = rParked \ W
                   /\ cState' = [c \in Consumers |->
                                   IF c \in W THEN "r_woken" ELSE cState[c]]
          ELSE
             /\ UNCHANGED <<recvFutex, rParked, cState>>
       /\ UNCHANGED <<enqClean, closed, deq, sendWaiters, recvWaiters,
                      sendFutex, sParked, pPos, pSnap, cVal, cSnap, accepted, delivered>>

\* Producer observes CLOSED flag -> returns false (0).
ProdObserveClosed(p) ==
    /\ pState[p] = "init"
    /\ closed
    /\ pState' = [pState EXCEPT ![p] = "done_closed"]
    /\ UNCHANGED <<enqClean, closed, deq, slotSeq, slotVal, sendWaiters, recvWaiters,
                   sendFutex, recvFutex, sParked, rParked, pPos, pSnap,
                   cState, cVal, cSnap, accepted, delivered>>

\* Dekker park Step A: Producer snapshots sendFutex and increments sendWaiters after full spin.
ProdPubWaiter(p) ==
    /\ pState[p] = "init"
    /\ ~closed
    /\ slotSeq[enqClean % CAP] # 2 * enqClean
    /\ pSnap' = [pSnap EXCEPT ![p] = sendFutex]
    /\ sendWaiters' = sendWaiters + 1
    /\ pState' = [pState EXCEPT ![p] = "s_pub_waiter"]
    /\ UNCHANGED <<enqClean, closed, deq, slotSeq, slotVal, recvWaiters,
                   sendFutex, recvFutex, sParked, rParked, pPos,
                   cState, cVal, cSnap, accepted, delivered>>

\* Dekker park Step B: Re-check try_send; if still full & open & sendFutex unchanged, sleep in sParked.
ProdEnterSleepOrBail(p) ==
    /\ pState[p] = "s_pub_waiter"
    /\ IF (~closed /\ slotSeq[enqClean % CAP] # 2 * enqClean /\ sendFutex = pSnap[p]) THEN
          /\ sParked' = sParked \cup {p}
          /\ pState' = [pState EXCEPT ![p] = "s_sleep"]
          /\ UNCHANGED sendWaiters
       ELSE
          \* Re-check saw open slot, close, or changed futex (-EAGAIN): unpublish waiter & retry
          /\ sendWaiters' = sendWaiters - 1
          /\ pState' = [pState EXCEPT ![p] = "init"]
          /\ UNCHANGED sParked
    /\ UNCHANGED <<enqClean, closed, deq, slotSeq, slotVal, recvWaiters,
                   sendFutex, recvFutex, rParked, pPos, pSnap,
                   cState, cVal, cSnap, accepted, delivered>>

\* Woken producer decrements sendWaiters and loops back to try_send.
ProdResume(p) ==
    /\ pState[p] = "s_woken"
    /\ sendWaiters' = sendWaiters - 1
    /\ pState' = [pState EXCEPT ![p] = "init"]
    /\ UNCHANGED <<enqClean, closed, deq, slotSeq, slotVal, recvWaiters,
                   sendFutex, recvFutex, sParked, rParked, pPos, pSnap,
                   cState, cVal, cSnap, accepted, delivered>>

(* ---------- Consumer transitions (_rt_chan_try_recv / _rt_chan_recv) ---------- *)

\* Consumer claims ready slot[deq % CAP], reads val, recycles seq = 2*(deq + CAP),
\* and wakes up to WakeCount sleeping producers if sendWaiters > 0.
ConsConsume(c) ==
    /\ cState[c] = "init"
    /\ slotSeq[deq % CAP] = (2 * deq) + 1
    /\ LET idx == deq % CAP
           v   == slotVal[idx] IN
       /\ cVal' = [cVal EXCEPT ![c] = v]
       /\ slotVal' = [slotVal EXCEPT ![idx] = "EMPTY"]
       /\ slotSeq' = [slotSeq EXCEPT ![idx] = 2 * (deq + CAP)]
       /\ deq' = deq + 1
       /\ delivered' = Append(delivered, v)
       /\ cState' = [cState EXCEPT ![c] = "done_val"]
       /\ IF sendWaiters > 0 THEN
             /\ sendFutex' = sendFutex + 1
             /\ \E W \in SUBSET sParked :
                   /\ Cardinality(W) = Min(WakeCount, Cardinality(sParked))
                   /\ sParked' = sParked \ W
                   /\ pState' = [p \in Producers |->
                                   IF p \in W THEN "s_woken" ELSE pState[p]]
          ELSE
             /\ UNCHANGED <<sendFutex, sParked, pState>>
       /\ UNCHANGED <<enqClean, closed, sendWaiters, recvWaiters,
                      recvFutex, rParked, pPos, pSnap, cSnap, accepted>>

\* Consumer observes closed channel AND all pre-close tickets drained (enqClean <= deq) -> none.
ConsDrainClosedEmpty(c) ==
    /\ cState[c] = "init"
    /\ closed
    /\ enqClean <= deq
    /\ cState' = [cState EXCEPT ![c] = "done_none"]
    /\ UNCHANGED <<enqClean, closed, deq, slotSeq, slotVal, sendWaiters, recvWaiters,
                   sendFutex, recvFutex, sParked, rParked, pState, pPos, pSnap,
                   cVal, cSnap, accepted, delivered>>

\* Dekker park Step A: Consumer snapshots recvFutex and increments recvWaiters after empty spin.
ConsPubWaiter(c) ==
    /\ cState[c] = "init"
    /\ ~closed
    /\ slotSeq[deq % CAP] # (2 * deq) + 1
    /\ cSnap' = [cSnap EXCEPT ![c] = recvFutex]
    /\ recvWaiters' = recvWaiters + 1
    /\ cState' = [cState EXCEPT ![c] = "r_pub_waiter"]
    /\ UNCHANGED <<enqClean, closed, deq, slotSeq, slotVal, sendWaiters,
                   sendFutex, recvFutex, sParked, rParked, pState, pPos, pSnap,
                   cVal, accepted, delivered>>

\* Dekker park Step B: Re-check try_recv & closed; if still empty & open & recvFutex unchanged, park.
ConsEnterSleepOrBail(c) ==
    /\ cState[c] = "r_pub_waiter"
    /\ IF (~closed /\ slotSeq[deq % CAP] # (2 * deq) + 1 /\ recvFutex = cSnap[c]) THEN
          /\ rParked' = rParked \cup {c}
          /\ cState' = [cState EXCEPT ![c] = "r_sleep"]
          /\ UNCHANGED recvWaiters
       ELSE
          /\ recvWaiters' = recvWaiters - 1
          /\ cState' = [cState EXCEPT ![c] = "init"]
          /\ UNCHANGED rParked
    /\ UNCHANGED <<enqClean, closed, deq, slotSeq, slotVal, sendWaiters,
                   sendFutex, recvFutex, sParked, pState, pPos, pSnap,
                   cVal, cSnap, accepted, delivered>>

\* Woken consumer decrements recvWaiters and loops back to try_recv.
ConsResume(c) ==
    /\ cState[c] = "r_woken"
    /\ recvWaiters' = recvWaiters - 1
    /\ cState' = [cState EXCEPT ![c] = "init"]
    /\ UNCHANGED <<enqClean, closed, deq, slotSeq, slotVal, sendWaiters,
                   sendFutex, recvFutex, sParked, rParked, pState, pPos, pSnap,
                   cVal, cSnap, accepted, delivered>>

(* ---------- Close transition (_rt_chan_close) ---------- *)

\* Atomic bit-63 set + broadcast wake (INT_MAX) on both send_futex and recv_futex.
CloseChan ==
    /\ ~closed
    /\ closed' = TRUE
    /\ sendFutex' = sendFutex + 1
    /\ recvFutex' = recvFutex + 1
    /\ sParked' = {}
    /\ rParked' = {}
    /\ pState' = [p \in Producers |-> IF p \in sParked THEN "s_woken" ELSE pState[p]]
    /\ cState' = [c \in Consumers |-> IF c \in rParked THEN "r_woken" ELSE cState[c]]
    /\ UNCHANGED <<enqClean, deq, slotSeq, slotVal, sendWaiters, recvWaiters,
                   pPos, pSnap, cVal, cSnap, accepted, delivered>>

\* Terminal stutter once every producer and consumer has finished (prevents spurious deadlock reports).
AllDone ==
    /\ \A p \in Producers : pState[p] \in {"done_ok", "done_closed"}
    /\ \A c \in Consumers : cState[c] \in {"done_val", "done_none"}

Terminated == AllDone /\ UNCHANGED vars

Next ==
    \/ (\E p \in Producers :
            ProdClaim(p) \/ ProdPublish(p) \/ ProdObserveClosed(p)
         \/ ProdPubWaiter(p) \/ ProdEnterSleepOrBail(p) \/ ProdResume(p))
    \/ (\E c \in Consumers :
            ConsConsume(c) \/ ConsDrainClosedEmpty(c)
         \/ ConsPubWaiter(c) \/ ConsEnterSleepOrBail(c) \/ ConsResume(c))
    \/ CloseChan
    \/ Terminated

\* Weak fairness on progress actions (not CloseChan, so channels that stay open are also checked!).
Fairness ==
    /\ \A p \in Producers :
          WF_vars(ProdClaim(p)) /\ WF_vars(ProdPublish(p)) /\ WF_vars(ProdObserveClosed(p))
       /\ WF_vars(ProdEnterSleepOrBail(p)) /\ WF_vars(ProdResume(p))
    /\ \A c \in Consumers :
          WF_vars(ConsConsume(c)) /\ WF_vars(ConsDrainClosedEmpty(c))
       /\ WF_vars(ConsEnterSleepOrBail(c)) /\ WF_vars(ConsResume(c))

Spec == Init /\ [][Next]_vars /\ Fairness

(* ===================== SAFETY INVARIANTS ===================== *)

TypeOK ==
    /\ enqClean \in 0..Cardinality(Producers)
    /\ closed \in BOOLEAN
    /\ deq \in 0..Cardinality(Producers)
    /\ sendWaiters \in 0..Cardinality(Producers)
    /\ recvWaiters \in 0..Cardinality(Consumers)
    /\ sParked \subseteq Producers
    /\ rParked \subseteq Consumers
    /\ \A p \in Producers : pState[p] \in {"init", "claimed", "done_ok", "done_closed", "s_pub_waiter", "s_sleep", "s_woken"}
    /\ \A c \in Consumers : cState[c] \in {"init", "done_val", "done_none", "r_pub_waiter", "r_sleep", "r_woken"}

BoundedOccupancy ==
    /\ deq <= enqClean
    /\ enqClean - deq <= CAP

WaiterCountersAccurate ==
    /\ sendWaiters = Cardinality({p \in Producers : pState[p] \in {"s_pub_waiter", "s_sleep", "s_woken"}})
    /\ recvWaiters = Cardinality({c \in Consumers : cState[c] \in {"r_pub_waiter", "r_sleep", "r_woken"}})

FIFO_ExactDelivery ==
    /\ Len(delivered) = deq
    /\ Len(accepted) = enqClean
    /\ \A k \in 1..Len(delivered) : delivered[k] = accepted[k]

NoPrematureDrain ==
    \A c \in Consumers : (cState[c] = "done_none") => (closed /\ enqClean <= deq)

NoLostItemsOnAllDone ==
    AllDone => (Len(delivered) = Min(Len(accepted), Cardinality(Consumers)))

(* ===================== LIVENESS PROPERTIES ===================== *)

\* Directly catches the CRITICAL futex_wake(..., 1) head-of-line lost-wakeup deadlock!
NoRecvLostWakeup ==
    \A c \in Consumers :
        []((c \in rParked /\ slotSeq[deq % CAP] = (2 * deq) + 1) => <>(c \notin rParked))

\* Directly catches the symmetric send_futex lost-wakeup deadlock!
NoSendLostWakeup ==
    \A p \in Producers :
        []((p \in sParked /\ ~closed /\ slotSeq[enqClean % CAP] = 2 * enqClean) => <>(p \notin sParked))

\* When |Producers| = |Consumers|, every thread must eventually finish (never deadlock in futex_wait).
EventualCompletion ==
    (Cardinality(Producers) = Cardinality(Consumers)) => <>AllDone

=============================================================================
