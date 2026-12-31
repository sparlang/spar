---------------------- MODULE quic_transport_state ----------------------
(*
 * TLA+ Formal Specification of SparLang's Pure-Spar `std/quic` v0.1
 * Connection, Hybrid PQC Key-Epoch, Bidirectional Stream, Loss-Recovery,
 * and Flow-Control Transport State Machine
 * (Phase A v0.8.2 N1b prep -> v0.9.0 N2b `std/quic` over `std/net_wire` +
 *  hybrid X25519 + ML-KEM-768 + ChaCha20-Poly1305 TLS 1.3 handshake).
 *
 * State-machine contract (see docs/formal/NET_CORE_STATE_MACHINES.md, Machine #2):
 *  - Connection lifecycle:
 *      INIT -> INITIAL_SENT -> HANDSHAKE -> ESTABLISHED -> DRAINING -> CLOSED
 *      (with fail-closed early abort paths to DRAINING / CLOSED)
 *  - Hybrid PQC key epochs (strictly monotonic):
 *      INITIAL -> HANDSHAKE -> APP_1RTT -> KEY_UPDATE
 *  - Bidirectional stream states (RFC 9000 Section 3):
 *      IDLE -> OPEN -> { HALF_CLOSED_LOCAL, HALF_CLOSED_REMOTE } -> CLOSED
 *  - ACK / loss-detection unacked packet window:
 *      unackedPkts <= MaxInFlight  /\  ackedPkts + lostPkts + unackedPkts = nextPn
 *  - Flow-control credit conservation (per-stream MAX_STREAM_DATA & conn MAX_DATA):
 *      streamSent[s] + streamCredit[s] = streamMaxData[s]
 *      connSent + connCredit = connMaxData
 *      connSent = Sum_{s in Streams} streamSent[s]
 *  - Monotonic drain/close: CLOSED is strictly terminal with 0 unacked packets
 *    and all streams CLOSED.
 *
 * Toggle EnforceHandshakeGate = FALSE to reproduce premature 1-RTT application
 * data transmission before ESTABLISHED, violating NoAppDataBeforeEstablished.
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Streams,              \* e.g. {0, 4} (RFC 9000 client-initiated bidi stream IDs)
    MaxInFlight,          \* e.g. 2 max concurrent unacked packets (congestion window)
    MaxPkts,              \* e.g. 3 bounded packet transmissions for finite DAG
    InitStreamCredit,     \* e.g. 1 initial per-stream MAX_STREAM_DATA units
    MaxStreamCredit,      \* e.g. 2 max per-stream MAX_STREAM_DATA units
    InitConnCredit,       \* e.g. 2 initial connection MAX_DATA units
    MaxConnCredit,        \* e.g. 3 max connection MAX_DATA units
    MaxKeyUpdates,        \* e.g. 1 max 1-RTT key-phase updates
    EnforceHandshakeGate  \* TRUE = certified contract; FALSE = premature app-data bug

ConnStates   == {"INIT", "INITIAL_SENT", "HANDSHAKE", "ESTABLISHED", "DRAINING", "CLOSED"}
KeyEpochs    == {"INITIAL", "HANDSHAKE", "APP_1RTT", "KEY_UPDATE"}
StreamStates == {"IDLE", "OPEN", "HALF_CLOSED_LOCAL", "HALF_CLOSED_REMOTE", "CLOSED"}

EpochRank(e) ==
    CASE e = "INITIAL"    -> 0
      [] e = "HANDSHAKE"  -> 1
      [] e = "APP_1RTT"   -> 2
      [] e = "KEY_UPDATE" -> 3

VARIABLES
    connState,         \* ConnStates
    keyEpoch,          \* KeyEpochs
    epochHistory,      \* Seq(KeyEpochs) recording every epoch transition
    keyUpdates,        \* 0..MaxKeyUpdates
    streamState,       \* [Streams -> StreamStates]
    streamMaxData,     \* [Streams -> InitStreamCredit..MaxStreamCredit]
    streamSent,        \* [Streams -> 0..MaxStreamCredit]
    streamCredit,      \* [Streams -> 0..MaxStreamCredit]
    connMaxData,       \* InitConnCredit..MaxConnCredit
    connSent,          \* 0..MaxConnCredit
    connCredit,        \* 0..MaxConnCredit
    nextPn,            \* 0..MaxPkts (monotonic packet number)
    unackedPkts,       \* 0..MaxInFlight (currently unacknowledged packets)
    ackedPkts,         \* 0..MaxPkts (acknowledged packets)
    lostPkts,          \* 0..MaxPkts (loss-detected / PTO-retired packets)
    appDataSent,       \* 0..MaxPkts (1-RTT application data frames sent)
    appDataBeforeEst,  \* BOOLEAN (TRUE if app data sent before ESTABLISHED)
    everDraining,      \* BOOLEAN (sticky monotonic drain latch)
    everClosed         \* BOOLEAN (sticky monotonic terminal close latch)

vars == <<connState, keyEpoch, epochHistory, keyUpdates, streamState,
          streamMaxData, streamSent, streamCredit, connMaxData, connSent,
          connCredit, nextPn, unackedPkts, ackedPkts, lostPkts,
          appDataSent, appDataBeforeEst, everDraining, everClosed>>

RECURSIVE SumSentSet(_)
SumSentSet(S) ==
    IF S = {} THEN 0
    ELSE LET x == CHOOSE y \in S : TRUE
         IN streamSent[x] + SumSentSet(S \ {x})

TypeOK ==
    /\ connState \in ConnStates
    /\ keyEpoch \in KeyEpochs
    /\ Len(epochHistory) \in 1..4
    /\ \A i \in 1..Len(epochHistory) : epochHistory[i] \in KeyEpochs
    /\ keyUpdates \in 0..MaxKeyUpdates
    /\ streamState \in [Streams -> StreamStates]
    /\ streamMaxData \in [Streams -> InitStreamCredit..MaxStreamCredit]
    /\ streamSent \in [Streams -> 0..MaxStreamCredit]
    /\ streamCredit \in [Streams -> 0..MaxStreamCredit]
    /\ connMaxData \in InitConnCredit..MaxConnCredit
    /\ connSent \in 0..MaxConnCredit
    /\ connCredit \in 0..MaxConnCredit
    /\ nextPn \in 0..MaxPkts
    /\ unackedPkts \in 0..MaxInFlight
    /\ ackedPkts \in 0..MaxPkts
    /\ lostPkts \in 0..MaxPkts
    /\ appDataSent \in 0..MaxPkts
    /\ appDataBeforeEst \in BOOLEAN
    /\ everDraining \in BOOLEAN
    /\ everClosed \in BOOLEAN

Init ==
    /\ connState = "INIT"
    /\ keyEpoch = "INITIAL"
    /\ epochHistory = <<"INITIAL">>
    /\ keyUpdates = 0
    /\ streamState = [s \in Streams |-> "IDLE"]
    /\ streamMaxData = [s \in Streams |-> InitStreamCredit]
    /\ streamSent = [s \in Streams |-> 0]
    /\ streamCredit = [s \in Streams |-> InitStreamCredit]
    /\ connMaxData = InitConnCredit
    /\ connSent = 0
    /\ connCredit = InitConnCredit
    /\ nextPn = 0
    /\ unackedPkts = 0
    /\ ackedPkts = 0
    /\ lostPkts = 0
    /\ appDataSent = 0
    /\ appDataBeforeEst = FALSE
    /\ everDraining = FALSE
    /\ everClosed = FALSE

\* --- Handshake & Hybrid PQC Key-Epoch Transitions ---

SendInitial ==
    /\ connState = "INIT"
    /\ unackedPkts < MaxInFlight
    /\ nextPn < MaxPkts
    /\ connState' = "INITIAL_SENT"
    /\ nextPn' = nextPn + 1
    /\ unackedPkts' = unackedPkts + 1
    /\ UNCHANGED <<keyEpoch, epochHistory, keyUpdates, streamState,
                   streamMaxData, streamSent, streamCredit, connMaxData,
                   connSent, connCredit, ackedPkts, lostPkts, appDataSent,
                   appDataBeforeEst, everDraining, everClosed>>

AdvanceToHandshake ==
    /\ connState = "INITIAL_SENT"
    /\ keyEpoch = "INITIAL"
    /\ connState' = "HANDSHAKE"
    /\ keyEpoch' = "HANDSHAKE"
    /\ epochHistory' = Append(epochHistory, "HANDSHAKE")
    /\ UNCHANGED <<keyUpdates, streamState, streamMaxData, streamSent,
                   streamCredit, connMaxData, connSent, connCredit,
                   nextPn, unackedPkts, ackedPkts, lostPkts, appDataSent,
                   appDataBeforeEst, everDraining, everClosed>>

CompleteHandshake ==
    /\ connState = "HANDSHAKE"
    /\ keyEpoch = "HANDSHAKE"
    /\ connState' = "ESTABLISHED"
    /\ keyEpoch' = "APP_1RTT"
    /\ epochHistory' = Append(epochHistory, "APP_1RTT")
    /\ UNCHANGED <<keyUpdates, streamState, streamMaxData, streamSent,
                   streamCredit, connMaxData, connSent, connCredit,
                   nextPn, unackedPkts, ackedPkts, lostPkts, appDataSent,
                   appDataBeforeEst, everDraining, everClosed>>

InitiateKeyUpdate ==
    /\ connState = "ESTABLISHED"
    /\ keyEpoch = "APP_1RTT"
    /\ keyUpdates < MaxKeyUpdates
    /\ keyEpoch' = "KEY_UPDATE"
    /\ epochHistory' = Append(epochHistory, "KEY_UPDATE")
    /\ keyUpdates' = keyUpdates + 1
    /\ UNCHANGED <<connState, streamState, streamMaxData, streamSent,
                   streamCredit, connMaxData, connSent, connCredit,
                   nextPn, unackedPkts, ackedPkts, lostPkts, appDataSent,
                   appDataBeforeEst, everDraining, everClosed>>

\* --- Bidirectional Stream & Flow-Control Transitions ---

OpenStream(s) ==
    /\ connState = "ESTABLISHED"
    /\ keyEpoch \in {"APP_1RTT", "KEY_UPDATE"}
    /\ streamState[s] = "IDLE"
    /\ streamState' = [streamState EXCEPT ![s] = "OPEN"]
    /\ UNCHANGED <<connState, keyEpoch, epochHistory, keyUpdates,
                   streamMaxData, streamSent, streamCredit, connMaxData,
                   connSent, connCredit, nextPn, unackedPkts, ackedPkts,
                   lostPkts, appDataSent, appDataBeforeEst, everDraining, everClosed>>

SendStreamData(s) ==
    /\ IF EnforceHandshakeGate
       THEN /\ connState = "ESTABLISHED"
            /\ keyEpoch \in {"APP_1RTT", "KEY_UPDATE"}
            /\ streamState[s] \in {"OPEN", "HALF_CLOSED_REMOTE"}
       ELSE /\ connState \in {"HANDSHAKE", "ESTABLISHED"}
            /\ streamState[s] \in {"IDLE", "OPEN", "HALF_CLOSED_REMOTE"}
    /\ streamCredit[s] >= 1
    /\ connCredit >= 1
    /\ unackedPkts < MaxInFlight
    /\ nextPn < MaxPkts
    /\ streamSent' = [streamSent EXCEPT ![s] = @ + 1]
    /\ streamCredit' = [streamCredit EXCEPT ![s] = @ - 1]
    /\ connSent' = connSent + 1
    /\ connCredit' = connCredit - 1
    /\ nextPn' = nextPn + 1
    /\ unackedPkts' = unackedPkts + 1
    /\ appDataSent' = appDataSent + 1
    /\ appDataBeforeEst' = (appDataBeforeEst \/ connState # "ESTABLISHED")
    /\ UNCHANGED <<connState, keyEpoch, epochHistory, keyUpdates, streamState,
                   streamMaxData, connMaxData, ackedPkts, lostPkts,
                   everDraining, everClosed>>

RecvMaxStreamData(s) ==
    /\ connState = "ESTABLISHED"
    /\ streamState[s] \in {"OPEN", "HALF_CLOSED_REMOTE"}
    /\ streamMaxData[s] < MaxStreamCredit
    /\ streamMaxData' = [streamMaxData EXCEPT ![s] = @ + 1]
    /\ streamCredit' = [streamCredit EXCEPT ![s] = @ + 1]
    /\ UNCHANGED <<connState, keyEpoch, epochHistory, keyUpdates, streamState,
                   streamSent, connMaxData, connSent, connCredit, nextPn,
                   unackedPkts, ackedPkts, lostPkts, appDataSent,
                   appDataBeforeEst, everDraining, everClosed>>

RecvMaxData ==
    /\ connState = "ESTABLISHED"
    /\ connMaxData < MaxConnCredit
    /\ connMaxData' = connMaxData + 1
    /\ connCredit' = connCredit + 1
    /\ UNCHANGED <<connState, keyEpoch, epochHistory, keyUpdates, streamState,
                   streamMaxData, streamSent, streamCredit, connSent, nextPn,
                   unackedPkts, ackedPkts, lostPkts, appDataSent,
                   appDataBeforeEst, everDraining, everClosed>>

SendStreamFin(s) ==
    /\ connState = "ESTABLISHED"
    /\ streamState[s] \in {"OPEN", "HALF_CLOSED_REMOTE"}
    /\ streamState' = [streamState EXCEPT ![s] =
                           IF @ = "OPEN" THEN "HALF_CLOSED_LOCAL" ELSE "CLOSED"]
    /\ UNCHANGED <<connState, keyEpoch, epochHistory, keyUpdates,
                   streamMaxData, streamSent, streamCredit, connMaxData,
                   connSent, connCredit, nextPn, unackedPkts, ackedPkts,
                   lostPkts, appDataSent, appDataBeforeEst, everDraining, everClosed>>

RecvStreamFin(s) ==
    /\ connState = "ESTABLISHED"
    /\ streamState[s] \in {"OPEN", "HALF_CLOSED_LOCAL"}
    /\ streamState' = [streamState EXCEPT ![s] =
                           IF @ = "OPEN" THEN "HALF_CLOSED_REMOTE" ELSE "CLOSED"]
    /\ UNCHANGED <<connState, keyEpoch, epochHistory, keyUpdates,
                   streamMaxData, streamSent, streamCredit, connMaxData,
                   connSent, connCredit, nextPn, unackedPkts, ackedPkts,
                   lostPkts, appDataSent, appDataBeforeEst, everDraining, everClosed>>

ResetStream(s) ==
    /\ connState = "ESTABLISHED"
    /\ streamState[s] \in {"OPEN", "HALF_CLOSED_LOCAL", "HALF_CLOSED_REMOTE"}
    /\ streamState' = [streamState EXCEPT ![s] = "CLOSED"]
    /\ UNCHANGED <<connState, keyEpoch, epochHistory, keyUpdates,
                   streamMaxData, streamSent, streamCredit, connMaxData,
                   connSent, connCredit, nextPn, unackedPkts, ackedPkts,
                   lostPkts, appDataSent, appDataBeforeEst, everDraining, everClosed>>

\* --- ACK Processing & Loss Detection ---

RecvAck ==
    /\ connState \in {"INITIAL_SENT", "HANDSHAKE", "ESTABLISHED", "DRAINING"}
    /\ unackedPkts > 0
    /\ unackedPkts' = unackedPkts - 1
    /\ ackedPkts' = ackedPkts + 1
    /\ UNCHANGED <<connState, keyEpoch, epochHistory, keyUpdates, streamState,
                   streamMaxData, streamSent, streamCredit, connMaxData,
                   connSent, connCredit, nextPn, lostPkts, appDataSent,
                   appDataBeforeEst, everDraining, everClosed>>

DetectLoss ==
    /\ connState \in {"INITIAL_SENT", "HANDSHAKE", "ESTABLISHED", "DRAINING"}
    /\ unackedPkts > 0
    /\ unackedPkts' = unackedPkts - 1
    /\ lostPkts' = lostPkts + 1
    /\ UNCHANGED <<connState, keyEpoch, epochHistory, keyUpdates, streamState,
                   streamMaxData, streamSent, streamCredit, connMaxData,
                   connSent, connCredit, nextPn, ackedPkts, appDataSent,
                   appDataBeforeEst, everDraining, everClosed>>

\* --- Monotonic Drain & Terminal Close ---

EnterDraining ==
    /\ connState \in {"INITIAL_SENT", "HANDSHAKE", "ESTABLISHED"}
    /\ connState' = "DRAINING"
    /\ everDraining' = TRUE
    /\ streamState' = [s \in Streams |-> "CLOSED"]
    /\ UNCHANGED <<keyEpoch, epochHistory, keyUpdates,
                   streamMaxData, streamSent, streamCredit, connMaxData,
                   connSent, connCredit, nextPn, unackedPkts, ackedPkts,
                   lostPkts, appDataSent, appDataBeforeEst, everClosed>>

AbortBeforeSend ==
    /\ connState = "INIT"
    /\ connState' = "CLOSED"
    /\ everDraining' = TRUE
    /\ everClosed' = TRUE
    /\ streamState' = [s \in Streams |-> "CLOSED"]
    /\ UNCHANGED <<keyEpoch, epochHistory, keyUpdates,
                   streamMaxData, streamSent, streamCredit, connMaxData,
                   connSent, connCredit, nextPn, unackedPkts, ackedPkts,
                   lostPkts, appDataSent, appDataBeforeEst>>

FinishClose ==
    /\ connState = "DRAINING"
    /\ unackedPkts = 0
    /\ connState' = "CLOSED"
    /\ everClosed' = TRUE
    /\ UNCHANGED <<keyEpoch, epochHistory, keyUpdates, streamState,
                   streamMaxData, streamSent, streamCredit, connMaxData,
                   connSent, connCredit, nextPn, unackedPkts, ackedPkts,
                   lostPkts, appDataSent, appDataBeforeEst, everDraining>>

Next ==
    \/ SendInitial
    \/ AdvanceToHandshake
    \/ CompleteHandshake
    \/ InitiateKeyUpdate
    \/ \E s \in Streams : OpenStream(s) \/ SendStreamData(s)
                          \/ RecvMaxStreamData(s) \/ SendStreamFin(s)
                          \/ RecvStreamFin(s) \/ ResetStream(s)
    \/ RecvMaxData
    \/ RecvAck
    \/ DetectLoss
    \/ EnterDraining
    \/ AbortBeforeSend
    \/ FinishClose

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* --- Safety Invariants ---

KeyEpochMonotonic ==
    /\ Len(epochHistory) >= 1
    /\ epochHistory[Len(epochHistory)] = keyEpoch
    /\ \A i \in 1..(Len(epochHistory) - 1) :
           EpochRank(epochHistory[i]) < EpochRank(epochHistory[i + 1])
    /\ (connState \in {"INIT", "INITIAL_SENT"} => keyEpoch = "INITIAL")
    /\ (connState = "HANDSHAKE" => keyEpoch = "HANDSHAKE")
    /\ (connState = "ESTABLISHED" => keyEpoch \in {"APP_1RTT", "KEY_UPDATE"})

NoAppDataBeforeEstablished ==
    /\ ~appDataBeforeEst
    /\ (connState \in {"INIT", "INITIAL_SENT", "HANDSHAKE"}) =>
           /\ appDataSent = 0
           /\ connSent = 0
           /\ \A s \in Streams : streamState[s] = "IDLE" /\ streamSent[s] = 0
    /\ (appDataSent > 0) => (keyEpoch \in {"APP_1RTT", "KEY_UPDATE"})

BoundedUnackedWindow ==
    /\ unackedPkts <= MaxInFlight
    /\ ackedPkts + lostPkts + unackedPkts = nextPn

StreamCreditConservation ==
    /\ \A s \in Streams :
           /\ streamSent[s] + streamCredit[s] = streamMaxData[s]
           /\ streamSent[s] <= streamMaxData[s]
           /\ streamCredit[s] >= 0
    /\ connSent + connCredit = connMaxData
    /\ connSent <= connMaxData
    /\ connCredit >= 0
    /\ connSent = SumSentSet(Streams)

ClosedIsTerminal ==
    /\ (everClosed => connState = "CLOSED")
    /\ (everDraining => connState \in {"DRAINING", "CLOSED"})
    /\ (connState = "CLOSED") =>
           /\ everClosed
           /\ unackedPkts = 0
           /\ \A s \in Streams : streamState[s] = "CLOSED"

\* --- Liveness Property ---

EventuallyEstablishedOrClosed ==
    /\ <>(connState \in {"ESTABLISHED", "CLOSED"})
    /\ <>(connState = "CLOSED")
    /\ []((connState = "DRAINING") => <>(connState = "CLOSED"))
=============================================================================
