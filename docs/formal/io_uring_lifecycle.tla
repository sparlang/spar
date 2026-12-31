----------------------- MODULE io_uring_lifecycle -----------------------
(*
 * TLA+ Formal Specification of SparLang's Linux `io_uring` Completion-Queue
 * Ring Lifecycle, Seccomp-BPF Probe & Monotonic `epoll` Fallback State Machine
 * (Phase A v0.8.2 N1b prep -> v0.9.0 N2a `std/async` high-throughput core).
 *
 * State-machine contract (see docs/formal/NET_CORE_STATE_MACHINES.md, Machine #1):
 *  - Lifecycle phases:
 *      UNINIT -> PROBING -> { URING_READY -> DRAINING -> CLOSED,
 *                             EPOLL_FALLBACK -> CLOSED }
 *  - Monotonic ring indices: 0 <= cqHead <= cqTail <= sqHead <= sqTail
 *  - Bounded in-flight SQEs: sqTail - cqHead <= RingCap (prevents SQ/CQ overflow)
 *  - Buffer ownership lifecycle:
 *      FREE -> ALLOCATED -> IN_FLIGHT (-> CANCEL_PENDING) -> CQE_READY -> ALLOCATED -> FREE
 *  - Monotonic fallback: ENOSYS / EPERM / Seccomp-BPF denial during PROBING latches
 *    EPOLL_FALLBACK permanently; ring may never enter URING_READY after fallback.
 *  - Safe drain & close: DRAINING stops new submissions, cancels or awaits all
 *    kernel-owned SQEs, reaps all CQEs, and frees buffers before CLOSED.
 *
 * Toggle SafeDrainBeforeFree = FALSE to reproduce a use-after-free bug (freeing a
 * buffer still owned by the kernel / un-reaped CQE) violating NoBufferUAF.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Bufs,                \* e.g. {1, 2} tracked I/O buffer descriptors
    RingCap,             \* e.g. 2 max concurrent in-flight SQEs (<= CQ depth)
    MaxOps,              \* e.g. 2 bounded allocations/submissions for finite DAG
    SafeDrainBeforeFree  \* TRUE = certified contract; FALSE = premature buffer free UAF bug

RingStates == {"UNINIT", "PROBING", "URING_READY", "EPOLL_FALLBACK", "DRAINING", "CLOSED"}
BufStates  == {"FREE", "ALLOCATED", "IN_FLIGHT", "CANCEL_PENDING", "CQE_READY"}
DenyReasons == {"NONE", "ENOSYS", "EPERM", "SECCOMP"}

VARIABLES
    ringState,               \* RingStates
    sqHead,                  \* 0..MaxOps (kernel-consumed SQE index)
    sqTail,                  \* 0..MaxOps (userspace-submitted SQE index)
    cqHead,                  \* 0..MaxOps (userspace-reaped CQE index)
    cqTail,                  \* 0..MaxOps (kernel-posted CQE index)
    allocCount,              \* 0..MaxOps (bounded buffer allocations)
    bufState,                \* [Bufs -> BufStates]
    kernelOwned,             \* SUBSET Bufs (buffers actively referenced by kernel SQEs)
    pendingCqe,              \* SUBSET Bufs (buffers with un-reaped CQEs in CQ ring)
    fallbackLatched,         \* BOOLEAN (sticky monotonic fallback latch)
    fallbackReason,          \* DenyReasons
    enteredUringAfterFallback, \* BOOLEAN (tracks illegal post-fallback URING_READY entry)
    uafOccurred              \* BOOLEAN (TRUE if userspace freed a kernel-owned/unreaped buffer)

vars == <<ringState, sqHead, sqTail, cqHead, cqTail, allocCount, bufState,
          kernelOwned, pendingCqe, fallbackLatched, fallbackReason,
          enteredUringAfterFallback, uafOccurred>>

TypeOK ==
    /\ ringState \in RingStates
    /\ sqHead \in 0..MaxOps
    /\ sqTail \in 0..MaxOps
    /\ cqHead \in 0..MaxOps
    /\ cqTail \in 0..MaxOps
    /\ allocCount \in 0..MaxOps
    /\ bufState \in [Bufs -> BufStates]
    /\ kernelOwned \subseteq Bufs
    /\ pendingCqe \subseteq Bufs
    /\ fallbackLatched \in BOOLEAN
    /\ fallbackReason \in DenyReasons
    /\ enteredUringAfterFallback \in BOOLEAN
    /\ uafOccurred \in BOOLEAN

Init ==
    /\ ringState = "UNINIT"
    /\ sqHead = 0
    /\ sqTail = 0
    /\ cqHead = 0
    /\ cqTail = 0
    /\ allocCount = 0
    /\ bufState = [b \in Bufs |-> "FREE"]
    /\ kernelOwned = {}
    /\ pendingCqe = {}
    /\ fallbackLatched = FALSE
    /\ fallbackReason = "NONE"
    /\ enteredUringAfterFallback = FALSE
    /\ uafOccurred = FALSE

\* --- Probe & Monotonic Fallback ---

StartProbe ==
    /\ ringState = "UNINIT"
    /\ ringState' = "PROBING"
    /\ UNCHANGED <<sqHead, sqTail, cqHead, cqTail, allocCount, bufState,
                   kernelOwned, pendingCqe, fallbackLatched, fallbackReason,
                   enteredUringAfterFallback, uafOccurred>>

ProbeSucceed ==
    /\ ringState = "PROBING"
    /\ ~fallbackLatched
    /\ ringState' = "URING_READY"
    /\ UNCHANGED <<sqHead, sqTail, cqHead, cqTail, allocCount, bufState,
                   kernelOwned, pendingCqe, fallbackLatched, fallbackReason,
                   enteredUringAfterFallback, uafOccurred>>

ProbeDenied(reason) ==
    /\ ringState = "PROBING"
    /\ reason \in {"ENOSYS", "EPERM", "SECCOMP"}
    /\ ringState' = "EPOLL_FALLBACK"
    /\ fallbackLatched' = TRUE
    /\ fallbackReason' = reason
    /\ UNCHANGED <<sqHead, sqTail, cqHead, cqTail, allocCount, bufState,
                   kernelOwned, pendingCqe, enteredUringAfterFallback, uafOccurred>>

\* --- Buffer Allocation & SQE Submission (URING_READY only) ---

AllocBuffer(b) ==
    /\ ringState = "URING_READY"
    /\ bufState[b] = "FREE"
    /\ allocCount < MaxOps
    /\ allocCount' = allocCount + 1
    /\ bufState' = [bufState EXCEPT ![b] = "ALLOCATED"]
    /\ UNCHANGED <<ringState, sqHead, sqTail, cqHead, cqTail,
                   kernelOwned, pendingCqe, fallbackLatched, fallbackReason,
                   enteredUringAfterFallback, uafOccurred>>

SubmitSQE(b) ==
    /\ ringState = "URING_READY"
    /\ bufState[b] = "ALLOCATED"
    /\ (sqTail - cqHead) < RingCap
    /\ sqTail < MaxOps
    /\ sqTail' = sqTail + 1
    /\ bufState' = [bufState EXCEPT ![b] = "IN_FLIGHT"]
    /\ kernelOwned' = kernelOwned \cup {b}
    /\ UNCHANGED <<ringState, sqHead, cqHead, cqTail, allocCount,
                   pendingCqe, fallbackLatched, fallbackReason,
                   enteredUringAfterFallback, uafOccurred>>

\* --- Kernel SQ Consumption, CQE Completion & Userspace Reaping ---

KernelConsumeSQE ==
    /\ ringState \in {"URING_READY", "DRAINING"}
    /\ sqHead < sqTail
    /\ sqHead' = sqHead + 1
    /\ UNCHANGED <<ringState, sqTail, cqHead, cqTail, allocCount, bufState,
                   kernelOwned, pendingCqe, fallbackLatched, fallbackReason,
                   enteredUringAfterFallback, uafOccurred>>

KernelPostCQE(b) ==
    /\ ringState \in {"URING_READY", "DRAINING"}
    /\ b \in kernelOwned
    /\ cqTail < sqHead
    /\ cqTail' = cqTail + 1
    /\ kernelOwned' = kernelOwned \ {b}
    /\ pendingCqe' = pendingCqe \cup {b}
    /\ bufState' = [bufState EXCEPT ![b] = "CQE_READY"]
    /\ UNCHANGED <<ringState, sqHead, sqTail, cqHead, allocCount,
                   fallbackLatched, fallbackReason,
                   enteredUringAfterFallback, uafOccurred>>

ReapCQE(b) ==
    /\ ringState \in {"URING_READY", "DRAINING"}
    /\ b \in pendingCqe
    /\ cqHead < cqTail
    /\ cqHead' = cqHead + 1
    /\ pendingCqe' = pendingCqe \ {b}
    /\ bufState' = [bufState EXCEPT ![b] = "ALLOCATED"]
    /\ UNCHANGED <<ringState, sqHead, sqTail, cqTail, allocCount,
                   kernelOwned, fallbackLatched, fallbackReason,
                   enteredUringAfterFallback, uafOccurred>>

FreeBuffer(b) ==
    /\ ringState \in {"URING_READY", "DRAINING", "EPOLL_FALLBACK"}
    /\ IF SafeDrainBeforeFree THEN
           /\ bufState[b] = "ALLOCATED"
           /\ bufState' = [bufState EXCEPT ![b] = "FREE"]
           /\ UNCHANGED uafOccurred
       ELSE
           /\ bufState[b] \in {"ALLOCATED", "IN_FLIGHT", "CANCEL_PENDING", "CQE_READY"}
           /\ bufState' = [bufState EXCEPT ![b] = "FREE"]
           /\ uafOccurred' = (uafOccurred \/ b \in kernelOwned \/ b \in pendingCqe)
    /\ UNCHANGED <<ringState, sqHead, sqTail, cqHead, cqTail, allocCount,
                   kernelOwned, pendingCqe, fallbackLatched, fallbackReason,
                   enteredUringAfterFallback>>

\* --- Draining, Cancellation & Clean Close ---

BeginDrain ==
    /\ ringState = "URING_READY"
    /\ ringState' = "DRAINING"
    /\ UNCHANGED <<sqHead, sqTail, cqHead, cqTail, allocCount, bufState,
                   kernelOwned, pendingCqe, fallbackLatched, fallbackReason,
                   enteredUringAfterFallback, uafOccurred>>

CancelInFlight(b) ==
    /\ ringState = "DRAINING"
    /\ bufState[b] = "IN_FLIGHT"
    /\ b \in kernelOwned
    /\ bufState' = [bufState EXCEPT ![b] = "CANCEL_PENDING"]
    /\ UNCHANGED <<ringState, sqHead, sqTail, cqHead, cqTail, allocCount,
                   kernelOwned, pendingCqe, fallbackLatched, fallbackReason,
                   enteredUringAfterFallback, uafOccurred>>

CloseFromDraining ==
    /\ ringState = "DRAINING"
    /\ sqHead = sqTail
    /\ cqTail = sqTail
    /\ cqHead = sqTail
    /\ kernelOwned = {}
    /\ pendingCqe = {}
    /\ \A b \in Bufs : bufState[b] = "FREE"
    /\ ringState' = "CLOSED"
    /\ UNCHANGED <<sqHead, sqTail, cqHead, cqTail, allocCount, bufState,
                   kernelOwned, pendingCqe, fallbackLatched, fallbackReason,
                   enteredUringAfterFallback, uafOccurred>>

CloseFromEpoll ==
    /\ ringState = "EPOLL_FALLBACK"
    /\ \A b \in Bufs : bufState[b] = "FREE"
    /\ ringState' = "CLOSED"
    /\ UNCHANGED <<sqHead, sqTail, cqHead, cqTail, allocCount, bufState,
                   kernelOwned, pendingCqe, fallbackLatched, fallbackReason,
                   enteredUringAfterFallback, uafOccurred>>

Next ==
    \/ StartProbe
    \/ ProbeSucceed
    \/ \E r \in {"ENOSYS", "EPERM", "SECCOMP"} : ProbeDenied(r)
    \/ \E b \in Bufs : AllocBuffer(b) \/ SubmitSQE(b) \/ KernelPostCQE(b)
                       \/ ReapCQE(b) \/ FreeBuffer(b) \/ CancelInFlight(b)
    \/ KernelConsumeSQE
    \/ BeginDrain
    \/ CloseFromDraining
    \/ CloseFromEpoll

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* --- Safety Invariants ---

NoBufferUAF ==
    /\ ~uafOccurred
    /\ kernelOwned \cap pendingCqe = {}
    /\ \A b \in Bufs :
           (b \in kernelOwned) => (bufState[b] \in {"IN_FLIGHT", "CANCEL_PENDING"})
    /\ \A b \in Bufs :
           (b \in pendingCqe) => (bufState[b] = "CQE_READY")
    /\ \A b \in Bufs :
           (bufState[b] = "FREE") => (b \notin kernelOwned /\ b \notin pendingCqe)

BoundedInFlight ==
    /\ 0 <= cqHead
    /\ cqHead <= cqTail
    /\ cqTail <= sqHead
    /\ sqHead <= sqTail
    /\ (sqTail - cqHead) <= RingCap
    /\ (sqTail - sqHead) <= RingCap
    /\ (cqTail - cqHead) <= RingCap
    /\ Cardinality(kernelOwned) = sqTail - cqTail
    /\ Cardinality(pendingCqe) = cqTail - cqHead
    /\ Cardinality(kernelOwned) + Cardinality(pendingCqe) = sqTail - cqHead

MonotonicFallback ==
    /\ fallbackLatched =>
           (ringState \in {"EPOLL_FALLBACK", "CLOSED"} /\ ~enteredUringAfterFallback)
    /\ (ringState = "EPOLL_FALLBACK") =>
           (fallbackLatched /\ fallbackReason \in {"ENOSYS", "EPERM", "SECCOMP"}
            /\ sqTail = 0 /\ sqHead = 0 /\ cqTail = 0 /\ cqHead = 0)
    /\ (ringState \in {"URING_READY", "DRAINING"}) =>
           (~fallbackLatched /\ fallbackReason = "NONE")

CleanCloseNoLeaks ==
    (ringState = "CLOSED") =>
        /\ sqHead = sqTail
        /\ cqTail = sqTail
        /\ cqHead = sqTail
        /\ kernelOwned = {}
        /\ pendingCqe = {}
        /\ \A b \in Bufs : bufState[b] = "FREE"

\* --- Liveness Property ---

EventuallyCompletesOrFallsBack ==
    /\ <>(ringState = "CLOSED")
    /\ []((ringState = "PROBING") => <>(ringState \in {"URING_READY", "EPOLL_FALLBACK"}))
    /\ []((sqTail > cqHead) => <>(sqTail = cqHead))
=============================================================================
