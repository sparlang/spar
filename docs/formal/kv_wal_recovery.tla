------------------------- MODULE kv_wal_recovery -------------------------
(*
 * TLA+ Formal Specification of `std/kv.spar` Crash-Safe Append-Only WAL +
 * Two-Phase Atomic SSTable Compaction & Checksummed Recovery
 * (`std/kv.spar`: `open()` 425-481, `put`/`put_batch`/`delete` 483-585,
 * `compact()` 630-720; also used by `spar-kv`, `spar-nlog`, `spar-db`):
 *  - Monotonic LSNs (`1..MaxLSN`)
 *  - Checksummed WAL append (`fs_append_file` + fdatasync) -> client ACK
 *  - Two-phase atomic compaction (`compact()`):
 *      1. Write & sync `data.sst.tmp` (`fs_write_file_sync`)
 *      2. Atomic rename `data.sst.tmp -> data.sst` (`fs_rename`)
 *      3. Write & sync empty `wal.log.tmp`, atomic rename `wal.log.tmp -> wal.log`
 *  - Power-loss crash from ANY active phase (`RUNNING`, `COMPACT_SST_TMP`,
 *    `COMPACT_SST_LIVE`): drops all non-fsynced WAL entries OR leaves a torn
 *    trailing WAL frame (invalid checksum)
 *  - Deterministic recovery (`open()`): replays `data.sst`, replays valid-checksum
 *    WAL prefix, atomically rewrites cleaned WAL (`wal.log.tmp -> wal.log`), and
 *    resumes `RUNNING` with zero lost acknowledged writes and zero torn state
 *)
EXTENDS Naturals, Sequences

CONSTANTS
    MaxLSN,            \* e.g. 3
    FsyncBeforeAck,    \* TRUE = certified durable WAL; FALSE = async-ack data-loss bug
    VerifyCrcOnReplay, \* TRUE = checksum tail truncation; FALSE = corrupt-tail replay bug
    AtomicRename       \* TRUE = temp-file + fs_rename compaction; FALSE = in-place SST tear bug

VARIABLES
    phase,          \* {"RUNNING", "COMPACT_SST_TMP", "COMPACT_SST_LIVE", "CRASHED"}
    nextLsn,        \* 1..(MaxLSN + 1)
    ackLsn,         \* 0..MaxLSN (highest LSN acknowledged to caller)
    storeLsn,       \* 0..MaxLSN (highest LSN applied to in-memory MemTable)
    sstLsn,         \* 0..MaxLSN (highest durable LSN persisted in `data.sst`)
    sstTorn,        \* BOOLEAN (TRUE if non-atomic in-place SST write left a torn `data.sst`)
    wal,            \* Seq([lsn: 1..MaxLSN, durable: BOOLEAN, corrupt: BOOLEAN])
    corruptApplied  \* BOOLEAN (TRUE if a corrupt torn WAL or SST record was ever applied!)

vars == <<phase, nextLsn, ackLsn, storeLsn, sstLsn, sstTorn, wal, corruptApplied>>

Max2(a, b) == IF a >= b THEN a ELSE b

Init ==
    /\ phase = "RUNNING"
    /\ nextLsn = 1
    /\ ackLsn = 0
    /\ storeLsn = 0
    /\ sstLsn = 0
    /\ sstTorn = FALSE
    /\ wal = <<>>
    /\ corruptApplied = FALSE

AppendFrame ==
    /\ phase = "RUNNING"
    /\ nextLsn <= MaxLSN
    /\ wal' = Append(wal, [lsn |-> nextLsn, durable |-> FALSE, corrupt |-> FALSE])
    /\ nextLsn' = nextLsn + 1
    /\ UNCHANGED <<phase, ackLsn, storeLsn, sstLsn, sstTorn, corruptApplied>>

FsyncWal ==
    /\ phase = "RUNNING"
    /\ Len(wal) > 0
    /\ \E i \in 1..Len(wal) : wal[i].durable = FALSE
    /\ wal' = [i \in 1..Len(wal) |-> [wal[i] EXCEPT !.durable = TRUE]]
    /\ UNCHANGED <<phase, nextLsn, ackLsn, storeLsn, sstLsn, sstTorn, corruptApplied>>

AckWrite ==
    /\ phase = "RUNNING"
    /\ Len(wal) > 0
    /\ LET top == wal[Len(wal)] IN
       /\ top.lsn > ackLsn
       /\ (~FsyncBeforeAck \/ top.durable = TRUE)
       /\ ackLsn' = top.lsn
       /\ storeLsn' = top.lsn
    /\ UNCHANGED <<phase, nextLsn, sstLsn, sstTorn, wal, corruptApplied>>

(* Phase 1 of std/kv.spar:compact() (lines 680-684): serialize & sync data.sst.tmp *)
BeginCompact ==
    /\ phase = "RUNNING"
    /\ storeLsn > sstLsn
    /\ Len(wal) > 0
    /\ \A i \in 1..Len(wal) : wal[i].durable = TRUE
    /\ phase' = "COMPACT_SST_TMP"
    /\ IF AtomicRename THEN
           \* Atomic write to data.sst.tmp leaves existing data.sst untouched until fs_rename
           /\ UNCHANGED <<sstLsn, sstTorn>>
       ELSE
           \* Non-atomic in-place overwrite tears data.sst before completion!
           /\ sstLsn' = 0
           /\ sstTorn' = TRUE
    /\ UNCHANGED <<nextLsn, ackLsn, storeLsn, wal, corruptApplied>>

(* Phase 2 of std/kv.spar:compact() (line 685): atomic fs_rename(data.sst.tmp, data.sst) *)
PublishSst ==
    /\ phase = "COMPACT_SST_TMP"
    /\ sstLsn' = storeLsn
    /\ sstTorn' = FALSE
    /\ phase' = "COMPACT_SST_LIVE"
    /\ UNCHANGED <<nextLsn, ackLsn, storeLsn, wal, corruptApplied>>

(* Phase 3 of std/kv.spar:compact() (lines 689-694): atomic empty wal.log.tmp -> wal.log *)
FinishCompactWal ==
    /\ phase = "COMPACT_SST_LIVE"
    /\ wal' = <<>>
    /\ phase' = "RUNNING"
    /\ UNCHANGED <<nextLsn, ackLsn, storeLsn, sstLsn, sstTorn, corruptApplied>>

(* Power-loss crash from ANY active phase: durable WAL prefix survives; non-durable tail lost or torn *)
PowerLossCrash ==
    /\ phase \in {"RUNNING", "COMPACT_SST_TMP", "COMPACT_SST_LIVE"}
    /\ LET dLen == IF \E i \in 1..Len(wal) : wal[i].durable
                   THEN CHOOSE k \in 1..Len(wal) :
                            wal[k].durable /\ (k = Len(wal) \/ ~wal[k + 1].durable)
                   ELSE 0
           durablePrefix == SubSeq(wal, 1, dLen)
       IN
       \/ /\ wal' = durablePrefix
       \/ /\ dLen < Len(wal)
          /\ wal' = Append(durablePrefix, [lsn |-> wal[dLen + 1].lsn, durable |-> TRUE, corrupt |-> TRUE])
    /\ phase' = "CRASHED"
    /\ storeLsn' = 0
    /\ UNCHANGED <<nextLsn, ackLsn, sstLsn, sstTorn, corruptApplied>>

(* Deterministic recovery (std/kv.spar:open() lines 425-481): replay data.sst, then valid WAL prefix *)
Recover ==
    /\ phase = "CRASHED"
    /\ LET vLen == IF \E i \in 1..Len(wal) : ~wal[i].corrupt
                   THEN CHOOSE k \in 1..Len(wal) :
                            (\A j \in 1..k : ~wal[j].corrupt) /\ (k = Len(wal) \/ wal[k + 1].corrupt)
                   ELSE 0
           validWalMax == IF vLen = 0 THEN 0 ELSE wal[vLen].lsn
           rawWalMax == IF Len(wal) = 0 THEN 0 ELSE wal[Len(wal)].lsn
       IN
       IF VerifyCrcOnReplay THEN
           /\ wal' = SubSeq(wal, 1, vLen)
           /\ storeLsn' = Max2(IF sstTorn THEN 0 ELSE sstLsn, validWalMax)
           /\ nextLsn' = storeLsn' + 1
           /\ corruptApplied' = (corruptApplied \/ sstTorn)
       ELSE
           /\ wal' = wal
           /\ storeLsn' = Max2(IF sstTorn THEN 0 ELSE sstLsn, rawWalMax)
           /\ nextLsn' = storeLsn' + 1
           /\ corruptApplied' = (corruptApplied \/ sstTorn \/ (\E i \in 1..Len(wal) : wal[i].corrupt))
    /\ phase' = "RUNNING"
    /\ UNCHANGED <<ackLsn, sstLsn, sstTorn>>

Next ==
    \/ AppendFrame
    \/ FsyncWal
    \/ AckWrite
    \/ BeginCompact
    \/ PublishSst
    \/ FinishCompactWal
    \/ PowerLossCrash
    \/ Recover

Spec ==
    Init /\ [][Next]_vars
    /\ WF_vars(Recover)
    /\ WF_vars(PublishSst)
    /\ WF_vars(FinishCompactWal)

(* Safety Invariant 1: When RUNNING, EVERY acknowledged write is present in storeLsn! *)
CommittedDurability ==
    (phase = "RUNNING") => (storeLsn >= ackLsn)

(* Safety Invariant 2: No torn SST or corrupt frame is ever exposed across crash/recovery *)
AtomicVisibleState ==
    ~corruptApplied /\ ((phase \in {"RUNNING", "CRASHED"}) => ~sstTorn)

(* Safety Invariant 3: A torn/corrupt WAL or SST frame is NEVER applied to state! *)
NoCorruptReplay ==
    ~corruptApplied

(* Safety Invariant 4: WAL LSNs are strictly consecutive *)
ContiguousWal ==
    (Len(wal) <= 1) \/ (\A i \in 1..(Len(wal) - 1) : wal[i + 1].lsn = wal[i].lsn + 1)

(* Liveness 1: Every crashed node eventually converges back to RUNNING *)
CrashRecoveryConvergence == (phase = "CRASHED") ~> (phase = "RUNNING")

(* Liveness 2: Every started compaction eventually completes or recovers cleanly to RUNNING *)
CompactionCompletesOrRecovers == (phase \in {"COMPACT_SST_TMP", "COMPACT_SST_LIVE"}) ~> (phase = "RUNNING")
=============================================================================
