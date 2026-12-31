------------------------- MODULE bounded_channel -------------------------
(*
 * TLA+ Formal Specification of SparLang's Bounded Vyukov MPMC Channel
 * (`stage1/rt_a64.spar`: _rt_chan_new/try_send/try_recv/send/recv/close).
 *
 * Certifies BOTH:
 *  1. Broadcast FUTEX_WAKE_PRIVATE(INT_MAX) (`WakeAll = TRUE`) prevents
 *     lost wakeups when multiple consumers sleep.
 *  2. Closed + in-flight producer Dekker park (`ParkOnClosedInflight = TRUE`,
 *     v0.7.0 Fix B4) eliminates bare-yield tight-spin starvation while
 *     preserving linearizable drain and zero lost items.
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    CAP,                    \* e.g. 2 (power of 2)
    Producers,              \* e.g. {"p1", "p2"}
    Consumers,              \* e.g. {"c1", "c2"}
    WakeAll,                \* TRUE = FUTEX_WAKE(INT_MAX); FALSE = wake 1 (bug)
    ParkOnClosedInflight    \* TRUE = v0.7.0 Fix B4; FALSE = bare-yield tight spin (bug)

VARIABLES
    enqPos,         \* monotonic ticket count
    deqPos,         \* monotonic dequeue count
    closed,         \* BOOLEAN (bit 63 of enqPos)
    slotSeq,        \* [0..(CAP-1) -> Nat]
    slotVal,        \* [0..(CAP-1) -> Nat]
    recvWaiters,    \* Nat
    recvFutex,      \* Nat
    pPC,            \* [Producers -> {"idle","claimed","done"}]
    pTicket,        \* [Producers -> Nat]
    cPC,            \* [Consumers -> {"idle","pub_wait","chk_park","parked","tight_spin","done"}]
    cSnap,          \* [Consumers -> Nat]
    received        \* SUBSET Nat

vars == <<enqPos, deqPos, closed, slotSeq, slotVal, recvWaiters, recvFutex,
          pPC, pTicket, cPC, cSnap, received>>

Init ==
    /\ enqPos = 0
    /\ deqPos = 0
    /\ closed = FALSE
    /\ slotSeq = [i \in 0..(CAP-1) |-> i]
    /\ slotVal = [i \in 0..(CAP-1) |-> 0]
    /\ recvWaiters = 0
    /\ recvFutex = 0
    /\ pPC = [p \in Producers |-> "idle"]
    /\ pTicket = [p \in Producers |-> 0]
    /\ cPC = [c \in Consumers |-> "idle"]
    /\ cSnap = [c \in Consumers |-> 0]
    /\ received = {}

ProdClaim(p) ==
    /\ pPC[p] = "idle"
    /\ ~closed
    /\ slotSeq[enqPos % CAP] = enqPos
    /\ pTicket' = [pTicket EXCEPT ![p] = enqPos]
    /\ enqPos' = enqPos + 1
    /\ pPC' = [pPC EXCEPT ![p] = "claimed"]
    /\ UNCHANGED <<deqPos, closed, slotSeq, slotVal, recvWaiters, recvFutex, cPC, cSnap, received>>

ProdPublish(p) ==
    /\ pPC[p] = "claimed"
    /\ LET t == pTicket[p]
           idx == t % CAP
       IN
       /\ slotVal' = [slotVal EXCEPT ![idx] = t + 1]
       /\ slotSeq' = [slotSeq EXCEPT ![idx] = t + 1]
       /\ pPC' = [pPC EXCEPT ![p] = "done"]
       /\ IF recvWaiters > 0 THEN
              /\ recvFutex' = recvFutex + 1
              /\ IF WakeAll THEN
                     cPC' = [c \in Consumers |-> IF cPC[c] = "parked" THEN "idle" ELSE cPC[c]]
                 ELSE
                     IF \E c \in Consumers : cPC[c] = "parked" THEN
                         LET w == CHOOSE c \in Consumers : cPC[c] = "parked" IN
                         cPC' = [cPC EXCEPT ![w] = "idle"]
                     ELSE cPC' = cPC
          ELSE
              /\ recvFutex' = recvFutex
              /\ cPC' = cPC
    /\ UNCHANGED <<enqPos, deqPos, closed, recvWaiters, pTicket, cSnap, received>>

CloseChan ==
    /\ ~closed
    /\ closed' = TRUE
    /\ recvFutex' = recvFutex + 1
    /\ cPC' = [c \in Consumers |-> IF cPC[c] = "parked" THEN "idle" ELSE cPC[c]]
    /\ UNCHANGED <<enqPos, deqPos, slotSeq, slotVal, recvWaiters, pPC, pTicket, cSnap, received>>

ConsTryRecv(c) ==
    /\ cPC[c] \in {"idle", "tight_spin"}
    /\ slotSeq[deqPos % CAP] = deqPos + 1
    /\ LET idx == deqPos % CAP IN
       /\ received' = received \cup {slotVal[idx]}
       /\ slotSeq' = [slotSeq EXCEPT ![idx] = deqPos + CAP]
       /\ deqPos' = deqPos + 1
       /\ cPC' = [cPC EXCEPT ![c] = "idle"]
    /\ UNCHANGED <<enqPos, closed, slotVal, recvWaiters, recvFutex, pPC, pTicket, cSnap>>

ConsDrainDone(c) ==
    /\ cPC[c] \in {"idle", "tight_spin"}
    /\ closed
    /\ enqPos <= deqPos
    /\ cPC' = [cPC EXCEPT ![c] = "done"]
    /\ UNCHANGED <<enqPos, deqPos, closed, slotSeq, slotVal, recvWaiters, recvFutex, pPC, pTicket, cSnap, received>>

ConsClosedInflightSpin(c) ==
    /\ ~ParkOnClosedInflight
    /\ cPC[c] \in {"idle", "tight_spin"}
    /\ closed
    /\ enqPos > deqPos
    /\ slotSeq[deqPos % CAP] # deqPos + 1
    /\ cPC' = [cPC EXCEPT ![c] = "tight_spin"]
    /\ UNCHANGED <<enqPos, deqPos, closed, slotSeq, slotVal, recvWaiters, recvFutex, pPC, pTicket, cSnap, received>>

ConsEnterDekker(c) ==
    /\ cPC[c] = "idle"
    /\ slotSeq[deqPos % CAP] # deqPos + 1
    /\ (~closed \/ (ParkOnClosedInflight /\ enqPos > deqPos))
    /\ cSnap' = [cSnap EXCEPT ![c] = recvFutex]
    /\ recvWaiters' = recvWaiters + 1
    /\ cPC' = [cPC EXCEPT ![c] = "chk_park"]
    /\ UNCHANGED <<enqPos, deqPos, closed, slotSeq, slotVal, recvFutex, pPC, pTicket, received>>

ConsCheckOrPark(c) ==
    /\ cPC[c] = "chk_park"
    /\ IF slotSeq[deqPos % CAP] = deqPos + 1 \/ (closed /\ enqPos <= deqPos) \/ recvFutex # cSnap[c] THEN
           /\ recvWaiters' = recvWaiters - 1
           /\ cPC' = [cPC EXCEPT ![c] = "idle"]
       ELSE
           /\ recvWaiters' = recvWaiters
           /\ cPC' = [cPC EXCEPT ![c] = "parked"]
    /\ UNCHANGED <<enqPos, deqPos, closed, slotSeq, slotVal, recvFutex, pPC, pTicket, cSnap, received>>

Next ==
    \/ \E p \in Producers : ProdClaim(p) \/ ProdPublish(p)
    \/ CloseChan
    \/ \E c \in Consumers : ConsTryRecv(c) \/ ConsDrainDone(c)
                            \/ ConsClosedInflightSpin(c)
                            \/ ConsEnterDekker(c) \/ ConsCheckOrPark(c)

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* --- Safety Invariants ---
BoundedOccupancy ==
    (enqPos >= deqPos) /\ (enqPos - deqPos <= CAP)

NoClosedInflightTightSpin ==
    \A c \in Consumers : cPC[c] # "tight_spin"

ExactDeliveryOnAllDone ==
    (closed /\ (\A p \in Producers : pPC[p] # "claimed") /\ (\A c \in Consumers : cPC[c] = "done"))
        => (deqPos = enqPos /\ Cardinality(received) = enqPos)

\* --- Liveness ---
NoLostConsumerWakeup ==
    \A c \in Consumers : []((cPC[c] = "parked" /\ (closed \/ slotSeq[deqPos % CAP] = deqPos + 1)) => <>(cPC[c] # "parked"))
=============================================================================
