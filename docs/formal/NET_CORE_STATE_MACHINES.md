# SparLang `v0.9.0` Networking Core — Step 1 State-Machine Inventory & Step 2 TLA+ Models

> Produced under the 2-Step Formal Modeling Protocol in [`AGENTS.md`](../../AGENTS.md) §4c as part of Phase A (`v0.8.2` `N1b`) preparation for the `v0.9.0` networking core (`N2a` Linux `io_uring` + `N2b` pure-Spar `std/quic` v0.1).  
> **Related Models:** [`STATE_MACHINE_INVENTORY.md`](STATE_MACHINE_INVENTORY.md) · [`SPAR_KERNEL_STATE_MACHINES.md`](SPAR_KERNEL_STATE_MACHINES.md)  
> **Step 1** enumerates every state variable, exact domain, valid transition, and forbidden/illegal state combination that the `v0.9.0` implementation MUST reject fail-closed.  
> **Step 2** provides TLC-ready TLA+ specifications and `.cfg` files in this directory ([`io_uring_lifecycle.tla`](io_uring_lifecycle.tla), [`quic_transport_state.tla`](quic_transport_state.tla)).

---

## Executive Summary

| Machine | Target Subsystem (`v0.9.0`) | TLA+ Spec & TLC Config | Safety Invariants | Liveness Property | Exhaustive BFS + Tarjan-SCC Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **#1** | Linux `io_uring` Completion-Queue Ring Lifecycle & Seccomp/`epoll` Fallback (`N2a` `std/async`) | [`io_uring_lifecycle.tla`](io_uring_lifecycle.tla) / [`io_uring_lifecycle.cfg`](io_uring_lifecycle.cfg) | `TypeOK`, `NoBufferUAF`, `BoundedInFlight`, `MonotonicFallback`, `CleanCloseNoLeaks` | `EventuallyCompletesOrFallsBack` | **184 states**, `0` safety violations, `10/10` terminal SCCs in `CLOSED` (`SafeDrainBeforeFree=FALSE` catches `NoBufferUAF` in 6 steps) |
| **#2** | Pure-Spar `std/quic` v0.1 Connection, Hybrid PQC Key-Epoch, Stream & Flow-Control State Machine (`N2b` over `std/net_wire`) | [`quic_transport_state.tla`](quic_transport_state.tla) / [`quic_transport_state.cfg`](quic_transport_state.cfg) | `TypeOK`, `KeyEpochMonotonic`, `NoAppDataBeforeEstablished`, `BoundedUnackedWindow`, `StreamCreditConservation`, `ClosedIsTerminal` | `EventuallyEstablishedOrClosed` | **10,126 states**, `0` safety violations, `261/261` terminal SCCs in `CLOSED` (`EnforceHandshakeGate=FALSE` catches `NoAppDataBeforeEstablished` in 4 steps) |

---

## Machine #1 — `io_uring` Completion-Queue Ring Lifecycle & Seccomp/Fallback State Machine

**Target Implementation (`v0.9.0` `N2a`):** Linux AArch64 (`stage1/rt_a64.spar`) & Linux `x86_64` (`stage1/rt_x64.spar`) batched SQE/CQE ring backend in [`std/async.spar`](../../std/async.spar) with automatic monotonic `epoll` fallback under restricted kernels, containers, or `--sandbox` Seccomp-BPF filters.  
**TLA+ Spec:** [`io_uring_lifecycle.tla`](io_uring_lifecycle.tla) ([`io_uring_lifecycle.cfg`](io_uring_lifecycle.cfg)).

### 1. State Variables & Exact Domains

| Variable | Exact Domain | Runtime / Kernel Semantics |
| :--- | :--- | :--- |
| `ringState` | `{"UNINIT", "PROBING", "URING_READY", "EPOLL_FALLBACK", "DRAINING", "CLOSED"}` | Top-level ring lifecycle phase. |
| `sqHead` | `u32` monotonic (`0..MaxOps` in model; `u32` wrap-safe subtraction in runtime) | Kernel-updated Submission Queue head (`*sq.khead`, acquire-loaded by userspace). |
| `sqTail` | `u32` monotonic (`0..MaxOps`) | Userspace-updated Submission Queue tail (`*sq.ktail`, release-stored before `io_uring_enter`). |
| `cqHead` | `u32` monotonic (`0..MaxOps`) | Userspace-updated Completion Queue head (`*cq.khead`, release-stored after reaping CQE). |
| `cqTail` | `u32` monotonic (`0..MaxOps`) | Kernel-updated Completion Queue tail (`*cq.ktail`, acquire-loaded before reading CQE). |
| `RingCap` | Constant `2^k` (`2` in TLC config; `[32..4096]` in runtime) | Maximum concurrent un-reaped SQEs (`sqTail - cqHead <= RingCap`), bounded below CQ ring depth to prevent CQ overflow. |
| `allocCount` | `0..MaxOps` | Bounded allocation counter ensuring finite acyclic liveness verification. |
| `bufState` | `[Bufs -> {"FREE", "ALLOCATED", "IN_FLIGHT", "CANCEL_PENDING", "CQE_READY"}]` | Per-buffer userspace ownership and kernel-submission state. |
| `kernelOwned` | `SUBSET Bufs` | Ghost set of buffers currently referenced by kernel-owned SQEs (between `SubmitSQE` and `KernelPostCQE`). |
| `pendingCqe` | `SUBSET Bufs` | Ghost set of buffers whose CQE has been posted to the CQ ring and awaits userspace `ReapCQE`. |
| `fallbackLatched` | `BOOLEAN` | Monotonic sticky latch set `TRUE` when `io_uring_setup` fails with `ENOSYS`, `EPERM`, or Seccomp denial. |
| `fallbackReason` | `{"NONE", "ENOSYS", "EPERM", "SECCOMP"}` | Exact diagnostic reason recorded upon entering `EPOLL_FALLBACK`. |
| `enteredUringAfterFallback` | `BOOLEAN` | Ghost safety flag asserting the runtime never enters `URING_READY` after `fallbackLatched = TRUE`. |
| `uafOccurred` | `BOOLEAN` | Ghost safety flag set `TRUE` if a buffer is freed while in `kernelOwned \cup pendingCqe`. |

### 2. Valid Transitions & Triggering Events

| Transition | Guard (Preconditions) | State Update & Kernel Syscall / Barrier |
| :--- | :--- | :--- |
| **`StartProbe`** | `ringState = "UNINIT"` | `ringState' = "PROBING"`. Invokes one-shot Linux `io_uring_setup(entries, &params)` capability probe (after `--sandbox` Seccomp-BPF installation at startup). |
| **`ProbeSucceed`** | `ringState = "PROBING" /\ ~fallbackLatched` | Kernel returns valid `ring_fd >= 0`, `mmap`s SQ/CQ/SQE rings cleanly (`W^X` non-executable `PROT_READ\|PROT_WRITE`), and transitions `ringState' = "URING_READY"`. |
| **`ProbeDenied(reason)`** | `ringState = "PROBING" /\ reason \in {"ENOSYS", "EPERM", "SECCOMP"}` | Closes any partial fd, latches `fallbackLatched' = TRUE`, `fallbackReason' = reason`, transitions `ringState' = "EPOLL_FALLBACK"` (`epoll_create1` backend). |
| **`AllocBuffer(b)`** | `ringState = "URING_READY" /\ bufState[b] = "FREE" /\ allocCount < MaxOps` | Allocates/claims buffer descriptor `b`: `bufState'[b] = "ALLOCATED"`, `allocCount' = allocCount + 1`. |
| **`SubmitSQE(b)`** | `ringState = "URING_READY" /\ bufState[b] = "ALLOCATED" /\ (sqTail - cqHead) < RingCap /\ sqTail < MaxOps` | Writes SQE at `sqTail & sq_mask`, release-stores `sqTail' = sqTail + 1`, marks `bufState'[b] = "IN_FLIGHT"`, adds `b` to `kernelOwned`, submits via batched `io_uring_enter`. |
| **`KernelConsumeSQE`** | `ringState \in {"URING_READY", "DRAINING"} /\ sqHead < sqTail` | Kernel consumes staged SQE and advances `sqHead' = sqHead + 1` (buffer remains in `kernelOwned` until completion). |
| **`KernelPostCQE(b)`** | `ringState \in {"URING_READY", "DRAINING"} /\ b \in kernelOwned /\ cqTail < sqHead` | Kernel completes I/O (or posts `-ECANCELED` for `CANCEL_PENDING`), moves `b` from `kernelOwned` to `pendingCqe`, advances `cqTail' = cqTail + 1`, sets `bufState'[b] = "CQE_READY"`. |
| **`ReapCQE(b)`** | `ringState \in {"URING_READY", "DRAINING"} /\ b \in pendingCqe /\ cqHead < cqTail` | Userspace acquire-loads `cqTail`, reads CQE for `b`, release-stores `cqHead' = cqHead + 1`, removes `b` from `pendingCqe`, returns buffer ownership (`bufState'[b] = "ALLOCATED"`). |
| **`FreeBuffer(b)`** | `ringState \in {"URING_READY", "DRAINING", "EPOLL_FALLBACK"} /\ bufState[b] = "ALLOCATED"` *(when `SafeDrainBeforeFree = TRUE`)* | Releases buffer `b` back to `"FREE"` (safe arena/slab recycle; guaranteed `b \notin kernelOwned \cup pendingCqe`). |
| **`BeginDrain`** | `ringState = "URING_READY"` | Shutdown/teardown initiated: `ringState' = "DRAINING"`. Rejects all subsequent `SubmitSQE` calls. |
| **`CancelInFlight(b)`** | `ringState = "DRAINING" /\ bufState[b] = "IN_FLIGHT" /\ b \in kernelOwned` | Issues `IORING_OP_ASYNC_CANCEL` for `b`: `bufState'[b] = "CANCEL_PENDING"`. Buffer stays in `kernelOwned` until its CQE is posted and reaped! |
| **`CloseFromDraining`** | `ringState = "DRAINING" /\ sqHead = sqTail /\ cqTail = sqTail /\ cqHead = sqTail /\ kernelOwned = {} /\ pendingCqe = {} /\ \A b : bufState[b] = "FREE"` | Unmaps SQ/CQ/SQE regions, calls `close(ring_fd)`, transitions `ringState' = "CLOSED"`. |
| **`CloseFromEpoll`** | `ringState = "EPOLL_FALLBACK" /\ \A b : bufState[b] = "FREE"` | Closes `epoll_fd` cleanly and transitions `ringState' = "CLOSED"`. |

### 3. Potential Illegal State Combinations & Missing Transitions (MUST Reject Fail-Closed)

1. **[CRITICAL — Buffer Use-After-Free on Early Free / Arena Exit]**  
   *Illegal State:* `bufState[b] = "FREE"` while `b \in kernelOwned \cup pendingCqe` (e.g., freeing or resetting an `arena` holding submitted I/O buffers before reaping their CQEs, or immediately after issuing `IORING_OP_ASYNC_CANCEL` without waiting for the `-ECANCELED` CQE).  
   *Required Enforcement:* `io_uring` buffers MUST live outside escaping inner arenas (or pin arena teardown until `DRAINING` reaches `sqTail = cqHead`); `SafeDrainBeforeFree = FALSE` reproduces this exact violation against `NoBufferUAF` in 6 steps.
2. **[CRITICAL — Ring Close / `munmap` With In-Flight SQEs]**  
   *Illegal Transition:* `URING_READY -> CLOSED` or `DRAINING -> CLOSED` while `sqTail > cqHead` or `kernelOwned /= {}`.  
   *Required Enforcement:* Teardown MUST pass through `DRAINING`, cancel/await every in-flight SQE, reap all CQEs (`sqTail = sqHead = cqTail = cqHead`), and only then `munmap` rings and `close(ring_fd)` (`CleanCloseNoLeaks`).
3. **[HIGH — Submission After Drain / Fallback / Close]**  
   *Illegal Transition:* Calling `SubmitSQE` when `ringState \in {"UNINIT", "PROBING", "DRAINING", "EPOLL_FALLBACK", "CLOSED"}`.  
   *Required Enforcement:* `SubmitSQE` MUST gate strictly on `ringState = "URING_READY"` and return fail-closed `-EINVAL`/`-ESHUTDOWN` otherwise.
4. **[HIGH — Unbounded In-Flight SQEs / CQ Ring Overflow]**  
   *Illegal State:* `(sqTail - cqHead) > RingCap` or modulo-masked index subtraction (`(sqTail % Cap) - (cqHead % Cap)`) wrapping to `0` when full.  
   *Required Enforcement:* Track monotonic unmasked `u32` wrapping subtraction `(sqTail -% cqHead) < RingCap` and never submit when the in-flight window is full (`BoundedInFlight`); size CQ `>= 2 * SQ` or clamp `in_flight <= sq_entries`.
5. **[HIGH — Non-Monotonic Fallback / Post-Fallback `io_uring` Re-Entry]**  
   *Illegal Transition:* `EPOLL_FALLBACK -> PROBING` or `EPOLL_FALLBACK -> URING_READY`, or `URING_READY -> EPOLL_FALLBACK` directly while `sqTail > cqHead` (orphaning kernel-owned buffers).  
   *Required Enforcement:* `fallbackLatched` is one-way monotonic (`MonotonicFallback`). Seccomp-BPF is installed at startup before `StartProbe`; if `io_uring_setup` returns `-ENOSYS`, `-EPERM`, or `-EACCES`, `EPOLL_FALLBACK` is latched for the process lifetime.
6. **[CRITICAL — Seccomp-BPF Capability Escalation via `io_uring` Opcodes]**  
   *Security Boundary:* Under `--sandbox`, allowing raw `io_uring_setup`/`io_uring_enter` without opcode confinement could bypass syscall-level Seccomp filters (`IORING_OP_OPENAT`, `IORING_OP_UNLINKAT`, `IORING_OP_CONNECT`).  
   *Required Enforcement:* Under `--sandbox`, `io_uring` MUST remain **disabled by default** (falling back cleanly via `ProbeDenied("SECCOMP")` to `EPOLL_FALLBACK` where every socket/file syscall is individually mediated by Seccomp-BPF + Landlock) unless/until the kernel supports `IORING_REGISTER_RESTRICTIONS` allowlisting ONLY the exact network/read/write opcodes authorized by the binary's `allow` capabilities!

---

## Machine #2 — `std/quic` v0.1 Connection & Stream Transport State Machine

**Target Implementation (`v0.9.0` `N2b`):** Pure-SparLang `std/quic.spar` built atop Phase A's pure `0 allow` `std/net_wire.spar` (RFC 9000 varint, Long/Short Headers, core frames, transport parameters), cross-OS UDP primitives (`udp_bind_ipv4`, `udp_send_to`, `udp_recv_from`), and existing hybrid PQC TLS 1.3 (`std/tls.spar` + `std/crypto.spar`: `X25519 + ML-KEM-768 + ChaCha20-Poly1305`).  
**TLA+ Spec:** [`quic_transport_state.tla`](quic_transport_state.tla) ([`quic_transport_state.cfg`](quic_transport_state.cfg)).

### 1. State Variables & Exact Domains

| Variable | Exact Domain | RFC 9000 / Hybrid PQC Semantics |
| :--- | :--- | :--- |
| `connState` | `{"INIT", "INITIAL_SENT", "HANDSHAKE", "ESTABLISHED", "DRAINING", "CLOSED"}` | Connection lifecycle state. |
| `keyEpoch` | `{"INITIAL", "HANDSHAKE", "APP_1RTT", "KEY_UPDATE"}` | Active packet-protection cipher epoch (`ChaCha20-Poly1305` keys derived from Initial salt -> Hybrid `X25519 + ML-KEM-768` Handshake secret -> 1-RTT Application Traffic secret -> RFC 9001 §6 Key Update). |
| `epochHistory` | `Seq(KeyEpochs)`, length `1..4` | Ghost history of all installed key epochs verifying strict monotonic progression (`EpochRank` strictly increasing). |
| `keyUpdates` | `0..MaxKeyUpdates` | Count of completed 1-RTT key-phase rotations. |
| `streamState` | `[Streams -> {"IDLE", "OPEN", "HALF_CLOSED_LOCAL", "HALF_CLOSED_REMOTE", "CLOSED"}]` | Per-stream bidirectional lifecycle (RFC 9000 §3; `Streams = {0, 4}` client-initiated bidi IDs in TLC config). |
| `streamMaxData` | `[Streams -> InitStreamCredit..MaxStreamCredit]` | Peer-advertised cumulative `MAX_STREAM_DATA` send limit per stream (monotonically non-decreasing). |
| `streamSent` | `[Streams -> 0..MaxStreamCredit]` | Cumulative application data units transmitted on stream `s`. |
| `streamCredit` | `[Streams -> 0..MaxStreamCredit]` | Remaining send credit on stream `s` (`streamMaxData[s] - streamSent[s]`). |
| `connMaxData` | `InitConnCredit..MaxConnCredit` | Peer-advertised cumulative connection-level `MAX_DATA` limit (monotonically non-decreasing). |
| `connSent` | `0..MaxConnCredit` | Cumulative application data units transmitted across all streams. |
| `connCredit` | `0..MaxConnCredit` | Remaining connection-level send credit (`connMaxData - connSent`). |
| `nextPn` | `0..MaxPkts` | Monotonic packet number counter (prevents AEAD nonce reuse). |
| `unackedPkts` | `0..MaxInFlight` | Currently in-flight unacknowledged packets (bounded by congestion window `MaxInFlight`). |
| `ackedPkts` | `0..MaxPkts` | Cumulative packets acknowledged via `ACK` frames. |
| `lostPkts` | `0..MaxPkts` | Cumulative packets declared lost via packet-threshold / PTO timer (RFC 9002). |
| `appDataSent` | `0..MaxPkts` | Total 1-RTT application `STREAM` data frames transmitted. |
| `appDataBeforeEst` | `BOOLEAN` | Ghost safety flag set `TRUE` if any `STREAM` data is sent before `connState = "ESTABLISHED"`. |
| `everDraining` | `BOOLEAN` | Monotonic sticky latch set `TRUE` upon entering `DRAINING` or `CLOSED`. |
| `everClosed` | `BOOLEAN` | Monotonic sticky latch set `TRUE` upon entering terminal `CLOSED`. |

### 2. Valid Transitions & Triggering Events

| Transition | Guard (Preconditions) | State Update & Wire / Crypto Event |
| :--- | :--- | :--- |
| **`SendInitial`** | `connState = "INIT" /\ unackedPkts < MaxInFlight /\ nextPn < MaxPkts` | Emits Initial Long-Header packet containing TLS `ClientHello` (`X25519 + ML-KEM-768` hybrid key share) encrypted under `INITIAL` epoch. `connState' = "INITIAL_SENT"`, `nextPn' = nextPn + 1`, `unackedPkts' = unackedPkts + 1`. |
| **`AdvanceToHandshake`** | `connState = "INITIAL_SENT" /\ keyEpoch = "INITIAL"` | Processes peer Initial (`ServerHello` + `ML-KEM-768` decapsulation), derives Handshake secrets, discards Initial keys: `connState' = "HANDSHAKE"`, `keyEpoch' = "HANDSHAKE"`, appends `"HANDSHAKE"` to `epochHistory`. |
| **`CompleteHandshake`** | `connState = "HANDSHAKE" /\ keyEpoch = "HANDSHAKE"` | Verifies peer TLS certificate + `CertificateVerify` + `Finished` + QUIC `HANDSHAKE_DONE`, installs 1-RTT keys, discards Handshake keys: `connState' = "ESTABLISHED"`, `keyEpoch' = "APP_1RTT"`, appends `"APP_1RTT"` to `epochHistory`. |
| **`InitiateKeyUpdate`** | `connState = "ESTABLISHED" /\ keyEpoch = "APP_1RTT" /\ keyUpdates < MaxKeyUpdates` | Rotates 1-RTT AEAD key phase (RFC 9001 §6): `keyEpoch' = "KEY_UPDATE"`, `keyUpdates' = keyUpdates + 1`, appends `"KEY_UPDATE"` to `epochHistory`. |
| **`OpenStream(s)`** | `connState = "ESTABLISHED" /\ keyEpoch \in {"APP_1RTT", "KEY_UPDATE"} /\ streamState[s] = "IDLE"` | Opens bidirectional stream `s`: `streamState'[s] = "OPEN"`. |
| **`SendStreamData(s)`** | `connState = "ESTABLISHED" /\ keyEpoch \in {"APP_1RTT", "KEY_UPDATE"} /\ streamState[s] \in {"OPEN", "HALF_CLOSED_REMOTE"} /\ streamCredit[s] >= 1 /\ connCredit >= 1 /\ unackedPkts < MaxInFlight /\ nextPn < MaxPkts` *(when `EnforceHandshakeGate = TRUE`)* | Emits 1-RTT `STREAM` frame on `s`: `streamSent'[s] += 1`, `streamCredit'[s] -= 1`, `connSent' += 1`, `connCredit' -= 1`, `nextPn' += 1`, `unackedPkts' += 1`, `appDataSent' += 1`. |
| **`RecvMaxStreamData(s)`** | `connState = "ESTABLISHED" /\ streamState[s] \in {"OPEN", "HALF_CLOSED_REMOTE"} /\ streamMaxData[s] < MaxStreamCredit` | Processes valid monotonic `MAX_STREAM_DATA(s)` frame: `streamMaxData'[s] += 1`, `streamCredit'[s] += 1`. |
| **`RecvMaxData`** | `connState = "ESTABLISHED" /\ connMaxData < MaxConnCredit` | Processes valid monotonic `MAX_DATA` frame: `connMaxData' += 1`, `connCredit' += 1`. |
| **`SendStreamFin(s)`** | `connState = "ESTABLISHED" /\ streamState[s] \in {"OPEN", "HALF_CLOSED_REMOTE"}` | Sends `STREAM` with `FIN` bit: `"OPEN" -> "HALF_CLOSED_LOCAL"`, `"HALF_CLOSED_REMOTE" -> "CLOSED"`. |
| **`RecvStreamFin(s)`** | `connState = "ESTABLISHED" /\ streamState[s] \in {"OPEN", "HALF_CLOSED_LOCAL"}` | Receives peer `FIN`: `"OPEN" -> "HALF_CLOSED_REMOTE"`, `"HALF_CLOSED_LOCAL" -> "CLOSED"`. |
| **`ResetStream(s)`** | `connState = "ESTABLISHED" /\ streamState[s] \in {"OPEN", "HALF_CLOSED_LOCAL", "HALF_CLOSED_REMOTE"}` | Sends/receives `RESET_STREAM` (or `STOP_SENDING`): `streamState'[s] = "CLOSED"`. |
| **`RecvAck`** | `connState \in {"INITIAL_SENT", "HANDSHAKE", "ESTABLISHED", "DRAINING"} /\ unackedPkts > 0` | Processes authenticated `ACK` frame: `unackedPkts' = unackedPkts - 1`, `ackedPkts' = ackedPkts + 1`. |
| **`DetectLoss`** | `connState \in {"INITIAL_SENT", "HANDSHAKE", "ESTABLISHED", "DRAINING"} /\ unackedPkts > 0` | RFC 9002 loss threshold or PTO timer retires packet from in-flight window: `unackedPkts' = unackedPkts - 1`, `lostPkts' = lostPkts + 1`. |
| **`EnterDraining`** | `connState \in {"INITIAL_SENT", "HANDSHAKE", "ESTABLISHED"}` | Local/peer `CONNECTION_CLOSE`, crypto verification error, or idle timeout: `connState' = "DRAINING"`, `everDraining' = TRUE`, closes all streams (`"CLOSED"`), halts new transmissions. |
| **`AbortBeforeSend`** | `connState = "INIT"` | Local abort before emitting Initial: `connState' = "CLOSED"`, `everDraining' = TRUE`, `everClosed' = TRUE`, all streams `"CLOSED"`. |
| **`FinishClose`** | `connState = "DRAINING" /\ unackedPkts = 0` | `3 * PTO` draining timer elapsed with zero remaining tracked unacked packets: zeroizes `Secret` traffic keys, `connState' = "CLOSED"`, `everClosed' = TRUE`. |

### 3. Potential Illegal State Combinations & Missing Transitions (MUST Reject Fail-Closed)

1. **[CRITICAL — Premature Application Data Before `ESTABLISHED` (0-RTT Replay / Unauthenticated Data)]**  
   *Illegal State:* `appDataSent > 0` or `streamState[s] /= "IDLE"` while `connState \in {"INIT", "INITIAL_SENT", "HANDSHAKE"}` or `keyEpoch \in {"INITIAL", "HANDSHAKE"}`.  
   *Required Enforcement:* `std/quic` v0.1 deliberately omits 0-RTT early data to eliminate replay vulnerabilities; any `STREAM`, `MAX_DATA`, or `MAX_STREAM_DATA` frame received or queued before `ESTABLISHED` (`APP_1RTT`) MUST fail closed with `PROTOCOL_VIOLATION` (`0x0A`) and enter `DRAINING`. (`EnforceHandshakeGate = FALSE` reproduces this exact bug against `NoAppDataBeforeEstablished` in 4 steps.)
2. **[CRITICAL — Key-Epoch Downgrade or Cross-Epoch Packet Acceptance]**  
   *Illegal Transition:* `HANDSHAKE -> INITIAL`, `APP_1RTT -> HANDSHAKE`, `KEY_UPDATE -> APP_1RTT`, or decrypting a Short-Header packet before `APP_1RTT` keys are installed (or accepting an Initial/Handshake packet after discarding its keys).  
   *Required Enforcement:* Enforce strictly monotonic `EpochRank` progression (`KeyEpochMonotonic`) and zeroize discarded epoch keys in `Secret` storage immediately on epoch advance.
3. **[CRITICAL — AEAD Nonce Reuse via Packet Number Regression or Wrap]**  
   *Illegal Transition:* Re-emitting a packet with a reused `pn` under the same `ChaCha20-Poly1305` key epoch, or allowing `nextPn >= 2^62`.  
   *Required Enforcement:* `nextPn` is strictly monotonic per packet number space; approaching `2^62 - 1` MUST trigger `CONNECTION_CLOSE` (`EnterDraining`) rather than wrapping.
4. **[HIGH — Flow-Control Credit Overrun or Negative Credit Grant]**  
   *Illegal State:* `streamSent[s] > streamMaxData[s]`, `connSent > connMaxData`, `connSent /= Sum(streamSent)`, or decreasing `streamMaxData[s]`/`connMaxData` on out-of-order `MAX_*DATA` frames.  
   *Required Enforcement:* Ignore stale `MAX_DATA`/`MAX_STREAM_DATA` values `<= current_max` (monotonic max), reject peer data exceeding our advertised receive window with `FLOW_CONTROL_ERROR` (`0x03`), and preserve exact credit conservation (`StreamCreditConservation`).
5. **[HIGH — Unacked Window Overflow / Lost-Packet Accounting Drift]**  
   *Illegal State:* `unackedPkts > MaxInFlight` or `ackedPkts + lostPkts + unackedPkts /= nextPn` (e.g., double-ACKing a packet number and underflowing `unackedPkts`).  
   *Required Enforcement:* Deduplicate ACK ranges against tracked sent-packet slots so every packet number transitions from `unacked` to `acked` or `lost` at most once (`BoundedUnackedWindow`).
6. **[HIGH — Sending on `HALF_CLOSED_LOCAL` / `CLOSED` Stream or Resurrecting `CLOSED` Connection]**  
   *Illegal Transition:* `SendStreamData(s)` when `streamState[s] \in {"IDLE", "HALF_CLOSED_LOCAL", "CLOSED"}`, or transitioning `DRAINING -> ESTABLISHED` or `CLOSED -> *`.  
   *Required Enforcement:* Enforce `ClosedIsTerminal` (`everDraining` and `everClosed` are sticky monotonic latches); reject writes to half-closed/closed streams with `STREAM_STATE_ERROR` (`0x05`).

---

## Reproducible Verification Commands

### Option A: TLC Model Checker (when `tla2tools.jar` is available)
```bash
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC \
  -config docs/formal/io_uring_lifecycle.cfg docs/formal/io_uring_lifecycle.tla

java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC \
  -config docs/formal/quic_transport_state.cfg docs/formal/quic_transport_state.tla
```

### Option B: SparLang Zero-Dependency Structural & Formal Suite (`Suite #49`)
```bash
python3 tests/test_formal_models.py
```
Validates the TLA+ module headers, operator definitions, and `.cfg` cross-references for every `.tla` / `.cfg` pair in `docs/formal/` alongside the existing 6 runtime/stdlib formal models.
