------------------------- MODULE sandbox_ratchet -------------------------
(*
 * TLA+ Formal Specification of SparLang's 5-Platform `sandbox_restrict_read`
 * Monotonic Ratchet:
 *  - Linux Landlock + Worker-Pool Synchronous Confinement Barrier (v0.7.0 Fix B7)
 *  - Compile-time E0503 rejection of direct/transitive `sandbox_restrict_read` inside `parallel {}` (RT-02)
 *  - macOS ARM64 .bss 0x803000 Atomic Spinlock + stlr/ldar + _realpath (Fix B8)
 *  - Windows x86_64 & ARM64 .bss 0x803000 Spinlock + GetFinalPathNameByHandleW
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Threads,               \* {"main", "worker"}
    ConfinePreExistingPool \* TRUE = v0.7.0 Fix B7; FALSE = pre-v0.7.0 Linux bug

Paths == {"/", "/a", "/a/b", "/ab", "/x"}

Subtree(p, r) ==
    \/ r = "/"
    \/ p = r
    \/ (r = "/a" /\ p = "/a/b")

VARIABLES
    lockHolder,      \* Threads \cup {"NONE"}
    root,            \* Paths \cup {"UNARMED"}
    rootHistory,     \* Seq(Paths)
    workerConfined,  \* BOOLEAN (reflects kernel Landlock / barrier confinement)
    lastReadOk,      \* [Threads -> BOOLEAN]
    lastReadPath,    \* [Threads -> Paths]
    rootAtRead       \* [Threads -> Paths \cup {"UNARMED"}]

vars == <<lockHolder, root, rootHistory, workerConfined, lastReadOk, lastReadPath, rootAtRead>>

Init ==
    /\ lockHolder = "NONE"
    /\ root = "UNARMED"
    /\ rootHistory = <<>>
    /\ workerConfined = FALSE
    /\ lastReadOk = [t \in Threads |-> FALSE]
    /\ lastReadPath = [t \in Threads |-> "/"]
    /\ rootAtRead = [t \in Threads |-> "UNARMED"]

AcquireLock(t) ==
    /\ lockHolder = "NONE"
    /\ lockHolder' = t
    /\ UNCHANGED <<root, rootHistory, workerConfined, lastReadOk, lastReadPath, rootAtRead>>

RestrictCommit(t, newRoot) ==
    /\ lockHolder = t
    /\ newRoot \in Paths
    /\ IF root = "UNARMED" \/ Subtree(newRoot, root) THEN
           /\ root' = newRoot
           /\ rootHistory' = Append(rootHistory, newRoot)
           /\ workerConfined' = IF ConfinePreExistingPool THEN TRUE ELSE workerConfined
       ELSE
           /\ root' = root
           /\ rootHistory' = rootHistory
           /\ workerConfined' = workerConfined
    /\ lockHolder' = "NONE"
    /\ UNCHANGED <<lastReadOk, lastReadPath, rootAtRead>>

AttemptRead(t, p) ==
    /\ lockHolder = "NONE"
    /\ p \in Paths
    /\ LET allowed ==
           IF root = "UNARMED" THEN TRUE
           ELSE IF t = "worker" /\ ~workerConfined THEN TRUE
           ELSE Subtree(p, root)
       IN
       /\ lastReadOk' = [lastReadOk EXCEPT ![t] = allowed]
       /\ lastReadPath' = [lastReadPath EXCEPT ![t] = p]
       /\ rootAtRead' = [rootAtRead EXCEPT ![t] = root]
    /\ UNCHANGED <<lockHolder, root, rootHistory, workerConfined>>

Next ==
    \/ \E t \in Threads : AcquireLock(t)
    \/ \E t \in Threads, p \in Paths : RestrictCommit(t, p) \/ AttemptRead(t, p)

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* --- Safety Invariants ---
MonotonicNarrowing ==
    \A i \in 1..(Len(rootHistory) - 1) : Subtree(rootHistory[i + 1], rootHistory[i])

AllThreadsConfined ==
    \A t \in Threads :
        (rootAtRead[t] # "UNARMED" /\ lastReadOk[t]) => Subtree(lastReadPath[t], rootAtRead[t])

\* --- Liveness ---
SpinlockEventuallyReleased ==
    [](lockHolder # "NONE" => <>(lockHolder = "NONE"))
=============================================================================
