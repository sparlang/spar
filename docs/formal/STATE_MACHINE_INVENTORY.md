# SparLang Core Runtime & Stdlib — Step 1 State-Machine Inventory & Step 2 TLA+ Models

> Produced under the 2-Step Formal Modeling Protocol in [`AGENTS.md`](../../AGENTS.md) §4c.  
> **Step 1** is a read-only state-machine inventory of SparLang's 7 critical runtime & stdlib subsystems.  
> **Step 2** provides executable TLA+ specifications and TLC configs in [`docs/formal/`](.) plus zero-dependency exact BFS + Tarjan-SCC verification in [`tests/test_formal_models.py`](../../tests/test_formal_models.py) (Suite `#49`).

---

## Executive Findings Summary (Step 1 Audit & v0.8.0 Formal Coverage)

| Machine | Subsystem | Highest Severity | Key Critical / High Findings & Invariants | TLA+ Spec | Status |
| :--- | :--- | :---: | :--- | :--- | :---: |
| **#1** | Lock-Free Vyukov MPMC `Chan` | **CRITICAL** | `futex_wake(..., 1)` head-of-line preemption lost-wakeup deadlock (`rt_a64.spar`, `rt_x64.spar`); Bug B4 closed+inflight tight-spin | [`SparChanMPMC.tla`](SparChanMPMC.tla) / [`bounded_channel.tla`](bounded_channel.tla) | **CERTIFIED** (`v0.6.12` / `v0.7.0`) |
| **#2** | Persistent `parallel {}` / `par_map` Worker Pools | **CRITICAL** | Overflow `_rt_par_join` `CLONE_CHILD_CLEARTID` (`0x250F00`) stack `munmap` UAF; Bug B1 partial-clone tail leak; Dekker futex liveness | [`worker_pool.tla`](worker_pool.tla) | **CERTIFIED** (`v0.6.12` / `v0.7.0`) |
| **#3** | `arena` + Bump-Slab + `B10` 128 KiB Return Ring + `arena_lock` | **HIGH** | Arena escape UAF (`PromoteOnEscape`); `arena_reset()` aliasing; `B10` return-ring `4,096 B` payload cap (`trap 103`, `CheckPayloadCap`) & immediate `_rt_copy_if_ring` unring | [`arena_lifetime.tla`](arena_lifetime.tla) | **CERTIFIED** (`v0.7.1` / `v0.8.0`) |
| **#4** | Runtime `sandbox_restrict_read` Monotonic Ratchet | **CRITICAL** | Bug B7 Linux pre-existing persistent worker-pool confinement; compile-time `E0503` rejection inside `parallel {}`; macOS/Win `.bss 0x803000` release-acquire spinlock | [`sandbox_ratchet.tla`](sandbox_ratchet.tla) | **CERTIFIED** (`v0.7.0`) |
| **#5** | `std/kv.spar` Crash-Safe WAL + Atomic SSTable Compaction | **HIGH** | Durable `fdatasync` before ACK (`FsyncBeforeAck`); checksummed tail truncation (`VerifyCrcOnReplay`); two-phase atomic `data.sst.tmp -> data.sst` & `wal.log.tmp -> wal.log` compaction (`AtomicRename`) | [`kv_wal_recovery.tla`](kv_wal_recovery.tla) | **CERTIFIED** (`v0.7.1` / `v0.8.0`) |
| **#6** | `std/sync.spar` Wait-Free Power-of-2 `SpscRing` | **HIGH** | Monotonic unmasked `head`/`tail` subtraction (`tail -% head >= cap`) vs wraparound ambiguity (`UseModWrapBug`); split-phase acquire/release slot handoff (`BoundedOccupancy`, `UnreadSlotsIntact`, `FifoOrder`, `NoDroppedItems`) | [`sync_spsc_parfor.tla`](sync_spsc_parfor.tla) (Part A) | **CERTIFIED** (`v0.8.0`) |
| **#7** | `L3` `par for` Chunk Dispatcher over Persistent Pool | **HIGH** | Disjoint `[lo..hi)` chunk partitioning with tail remainder; pool-busy synchronous inline fallback; mandatory `_rt_lpool_wait` join barrier (`MissingBarrierBug`) proving `AllIterationsExecutedOnce`, `NoDoubleExecution`, `CompletionTerminates` | [`sync_spsc_parfor.tla`](sync_spsc_parfor.tla) (Part B) | **CERTIFIED** (`v0.8.0`) |

---

## Machine #1 — Lock-Free Vyukov MPMC Channel (`Chan` / `Chan?`)

**Source:** [`stage1/rt_a64.spar`](../../stage1/rt_a64.spar) (`11921-12485`), [`stage1/rt_x64.spar`](../../stage1/rt_x64.spar) (`8752-9227`).  
**TLA+ Specs:** [`SparChanMPMC.tla`](SparChanMPMC.tla) ([`SparChanMPMC_bug.cfg`](SparChanMPMC_bug.cfg), [`SparChanMPMC_fixed.cfg`](SparChanMPMC_fixed.cfg)) and [`bounded_channel.tla`](bounded_channel.tla) ([`bounded_channel.cfg`](bounded_channel.cfg)).

### 1. State Variables & Exact Domains
- `mask` (`[ch+0]`): `i64 in {cap - 1, -1}` (immutable after `chan_new`).
- `cap` (`[ch+8]`): `u64 in [1..1,048,576]` (else `trap 104`).
- `send_waiters` (`[ch+20]`): `u32 in [0..#threads]` (Linux atomic Dekker waiter count).
- `recv_waiters` (`[ch+24]`): `u32 in [0..#threads]` (Linux atomic Dekker waiter count).
- `send_futex` (`[ch+28]`): `u32 mod 2^32` (Linux futex epoch).
- `recv_futex` (`[ch+32]`): `u32 mod 2^32` (Linux futex epoch).
- `enqueue_pos` (`[ch+64]`): `u64` — bits `0..62` producer ticket, **bit 63 (`0x8000_0000_0000_0000`) = `CLOSED`**.
- `dequeue_pos` (`[ch+128]`): `u64 in [0..2^63-1]` consumer ticket.
- `slot[i].seq` (`[ch+192+i*16]`): `u64 in {2*k (empty), 2*k+1 (ready), 2*(k+cap) (recycled)}`.
- `slot[i].val` (`[ch+200+i*16]`): `i64` payload guarded by `slot[i].seq`.

### 2. Valid Transitions & Triggering Events
- `chan_new(cap)` -> zero-allocate `192 + 16*cap` B, init `slot[i].seq = 2*i`, `enq = deq = 0`.
- `try_send(ch, v)`:
  - `enq < 0` -> return `(0, closed=1)`.
  - `slot[idx].seq - 2*pos == 0` & CAS `enq: pos -> pos+1` -> write `val`, `stlr(slot[idx].seq = 2*pos+1)`, Linux: `dmb/mfence`, if `recv_waiters != 0` then `recv_futex++` & `futex_wake(recv_futex, INT_MAX)` -> return `(1, 0)`.
  - `diff < 0` -> re-read `enq`; return `(0, 1)` if closed else `(0, 0)`.
- `try_recv(ch)`:
  - `slot[idx].seq - (2*pos+1) == 0` & CAS `deq: pos -> pos+1` -> read `val`, `stlr(slot[idx].seq = 2*(pos+cap))`, Linux: `dmb/mfence`, if `send_waiters != 0` then `send_futex++` & `futex_wake(send_futex, INT_MAX)` -> return `(val, 1)`.
  - `diff < 0` -> return `(none, 0)`.
- `send(ch, v)` / `recv(ch)`: 512 spins calling `try_send`/`try_recv`, then Linux Dekker park (`snap = *_futex`, `*_waiters++`, fence, re-check, `futex_wait` if unchanged, `*_waiters--`); on closed `recv`, drains while `(enq & ~sign) > deq` (parking cleanly on closed+inflight producers, Bug B4 fix) then returns `none`.
- `close(ch)`: atomically sets bit 63 of `enqueue_pos`, fences, bumps both futexes, wakes `INT_MAX` on both queues if waiters `!= 0`.

### 3. Reachable Illegal States & Counterexample Hazards
1. **[CRITICAL — FIXED] MPMC Lost-Wakeup Deadlock (`futex_wake(..., 1)` + Head-of-Line Preemption):** Modeled in [`SparChanMPMC.tla`](SparChanMPMC.tla); fixed by broadcast wake (`INT_MAX`).
2. **[HIGH — FIXED] Bug B4 Closed + In-Flight Tight-Spin:** Modeled in [`bounded_channel.tla`](bounded_channel.tla) (`ParkOnClosedInflight=FALSE` counterexample vs certified `TRUE`).
3. **[MEDIUM] `INT64_MIN` == `none` Aliasing** (documented in `std/sync.spar:497-500` where `MpscQueue` explicitly rejects `INT64_MIN`).

---

## Machine #2 — Persistent Multi-Core `parallel {}` / `par_map` Worker Pools

**Source:** [`stage1/rt_a64.spar`](../../stage1/rt_a64.spar) (`3625-3831`, `9950-10372`, `10954-11310`), [`stage1/rt_x64.spar`](../../stage1/rt_x64.spar) (`8265-8653`), [`stage1/pe64.spar`](../../stage1/pe64.spar) (`5142-5403`), [`stage1/pe64_a64.spar`](../../stage1/pe64_a64.spar) (`3804-3949`).  
**TLA+ Spec:** [`worker_pool.tla`](worker_pool.tla) ([`worker_pool.cfg`](worker_pool.cfg)).

### 1. State Variables & Exact Domains
- **Linux AArch64 Persistent Pool (`.bss 0x8009E8`):** `init_state in {0=UNINIT, 1=INITING, 2=READY, 3=FAILED}`, `num_workers in [0..31]`, `slots_base`; per-slot `state in {0=IDLE, 1=RUN, 2=DONE, 3=CLAIMING}`, `worker_sleeping in {0,1}`, `waiter_sleeping in {0,1}`, `is_pool_slot in {0,1}`.
- **Linux Overflow One-Shot Slot:** `ov.done in {0,1}` at `[ov_slot+32]` with `CLONE_CHILD_CLEARTID` (`0x250F00`).
- **macOS Persistent Pool (`.bss 0x8009C0`):** `pool_base`, `W in [1..32]`, `pool_busy in {0,1}`, per-slot `go_gen`/`done_gen`.

### 2. Valid Transitions & Reachable Illegal States (All Certified Fixed)
1. **[CRITICAL — FIXED] Overflow `_rt_par_join` Active-Stack `munmap` UAF:** Certified via `CLONE_CHILD_CLEARTID` (`0x250F00`) kernel-zeroing before `munmap`.
2. **[HIGH — FIXED] Bug B1 Partial-Clone Memory Leak:** Modeled in [`worker_pool.tla`](worker_pool.tla) (`TailUnmapFixed=FALSE` counterexample vs `TRUE` certified `NoPartialCloneLeak`).
3. **[HIGH — FIXED] Dekker Futex Wakeup Protocol:** Certified `NoSharedFutexCollision`, `NoWorkerLostWakeup`, `NoWaiterLostWakeup`, `AllDispatchesComplete`.

---

## Machine #3 — `arena` + Bump-Slab + `B10` 128 KiB Return Ring + `arena_lock`

**Source:**
- Arena allocator, enter/exit, escape promotion & `arena_lock`: [`stage1/rt_a64.spar`](../../stage1/rt_a64.spar) (`915-1474`, `16427-16470`), [`stage1/rt_x64.spar`](../../stage1/rt_x64.spar) (`523-1020`, `12539-12569`), [`stage1/pe64.spar`](../../stage1/pe64.spar) (`568-627`, `5739-5768`), [`stage1/pe64_a64.spar`](../../stage1/pe64_a64.spar) (`4111-4143`).
- `B10` 128 KiB `.bss` return ring (`_rt_ret_copy`, `_rt_copy_if_ring`, `emit_deep_rec_copy`): [`stage1/rt_a64.spar`](../../stage1/rt_a64.spar) (`2219-2430`), [`stage1/rt_x64.spar`](../../stage1/rt_x64.spar) (`6857-7010`).

**TLA+ Spec:** [`arena_lifetime.tla`](arena_lifetime.tla) ([`arena_lifetime.cfg`](arena_lifetime.cfg)).

### 1. State Variables & Exact Domains
- **Bump-slab (`.bss 0x800800..0x800817`):** `slab_cur`, `slab_end`, `slab_lock in {0,1}` (compiled in iff multithreaded / FFI).
- **Arena (`.bss 0x800820..0x80084F`):** `depth = arena_active in 0..MaxDepth` (`0` = global heap), `used[d] in 0..Budget`, `arena_base <= arena_cur <= arena_end`, `arena_cache_base/size <= 4 MiB`, stack-saved 48 B `frame`, optional `mlock` / `VirtualLock` via `arena_lock()`.
- **Tracked Objects:** `objState[o] in {"UNALLOC", "LIVE", "FREED"}`, `objOwner[o] in 0..MaxDepth`, `refDepth[o] in 0..(MaxDepth + 1)`.
- **`B10` Return Ring (`.bss 0x800920`, `.bss 0x804000..0x824FFF`):** `ringCursor in 0..RingCap` (128 KiB ring + 4 KiB headroom; bypassed to global bump-slab when `st[87] == 1`), `ringObj in 0..MaxObjs`, `ringOverflow in BOOLEAN`.

### 2. Valid Transitions & Triggering Events
- `EnterArena` (`_rt_arena_enter`, `rt_a64.spar:1004`): saves 48 B frame, increments `depth`, zeroes `used[depth]`.
- `AllocObj(o)` (`_rt_arena_alloc`, `rt_a64.spar:927`): bumps `used[depth]` within `Budget` (else `trap 104`).
- `EscapeToOuter(o, targetDepth)` (`emit_promote_arena_val`, `rt_a64.spar:1419`): promotes bytes out of inner arena to global heap (`objOwner'[o] = 0`) whenever `objOwner[o] > targetDepth`.
- `ReturnViaRing(o)` (`_rt_ret_copy`, `rt_a64.spar:2221`): validates `byte_size <= 4096 B` (else `trap 103`), atomically reserves 16 B-aligned slot from `ringCursor` (wrapping to `0` at `131072 B`), copies payload into `.bss 0x804000 + off`.
- `UnringToCaller` (`_rt_copy_if_ring`, `rt_a64.spar:2298`): caller copies B10 ring pointer onto caller stack/arena (`ringObj' = 0`) and promotes escaping arena fields.
- `ReturnOversize`: rejects `byte_size > 4096 B` with `trap 103` (`CheckPayloadCap = TRUE`).
- `ArenaReset` / `ExitArena` (`_rt_arena_exit`, `rt_a64.spar:1153`): O(1) bulk reclaim of all `objOwner[o] == depth` objects.

### 3. Safety Invariants & Counterexample Hazards
1. **`NoUseAfterFree` (`PromoteOnEscape=FALSE` counterexample):** Without escape promotion, `ExitArena` or `ArenaReset` frees an object still referenced by an outer scope (`refDepth[o] <= depth`).
2. **`NoRingOverflow` (`CheckPayloadCap=FALSE` counterexample):** Without the `byte_size > 4096` `trap 103` guard (`rt_a64.spar:2229-2235`), an oversized return overflows the 4 KiB B10 headroom.
3. **`BoundedBudget`, `CleanReclaim`, `OwnerValid`, `RingTargetLive`** + non-vacuous liveness **`EventuallyUnwinds`** (`(depth > 0) ~> (depth = 0)`) and **`RingEventuallyDrains`** (`(ringObj /= 0) ~> (ringObj = 0)`).

---

## Machine #4 — Runtime `sandbox_restrict_read` Monotonic Ratchet & Confinement

**Source:** [`stage1/rt_a64.spar`](../../stage1/rt_a64.spar) (`8726-9012`), [`stage1/rt_x64.spar`](../../stage1/rt_x64.spar) (`6619-6899`), [`stage1/macho.spar`](../../stage1/macho.spar) (`163-491`), [`stage1/pe64.spar`](../../stage1/pe64.spar) (`468-525`, `1368-2072`), [`stage1/pe64_a64.spar`](../../stage1/pe64_a64.spar) (`372-425`, `1078-1710`).  
**TLA+ Spec:** [`sandbox_ratchet.tla`](sandbox_ratchet.tla) ([`sandbox_ratchet.cfg`](sandbox_ratchet.cfg)).

### 1. State Variables & Exact Domains
- Linux: per-thread Landlock domain stack (`0..16` immutable layers, intersection semantics) + persistent worker-pool synchronous confinement barrier (Bug B7 fix), `no_new_privs in {0,1}`.
- macOS (`.bss 0x803000..0x803FFF`): atomic spinlock (`ldaxr`/`stlxr` + `clrex`/`yield`), 64-bit `stlr`/`ldar` `root_len`, `_realpath`-canonicalized root (Bug B8 fix).
- Windows (`.bss 0x803000..0x803FFF`): spinlock-protected `rt_read_root_len in {0} U [3..4087]`, `GetFinalPathNameByHandleW`-canonicalized lowercase UTF-8 drive path.

### 2. Safety Invariants & Counterexamples
- **`AllThreadsConfined`** (`ConfinePreExistingPool=FALSE` reproduces Bug B7 pre-existing worker escape; `TRUE` certified across all 4,098 states).
- **`MonotonicNarrowing`** (rejects widening and sibling prefix confusion `/a -> /ab`) and **`SpinlockEventuallyReleased`**.

---

## Machine #5 — `std/kv.spar` Crash-Safe WAL + Two-Phase Atomic SSTable Compaction & Recovery

**Source:** [`std/kv.spar`](../../std/kv.spar) (`_kv_encode_frame` `77-83`, `_replay_text` `250-325`, `_replay_wal_into` `327-423`, `open()` `425-481`, `put()`/`put_batch()`/`delete()` `483-585`, `compact()` `630-720`).  
**TLA+ Spec:** [`kv_wal_recovery.tla`](kv_wal_recovery.tla) ([`kv_wal_recovery.cfg`](kv_wal_recovery.cfg)).

### 1. State Variables & Exact Domains
- `phase in {"RUNNING", "COMPACT_SST_TMP", "COMPACT_SST_LIVE", "CRASHED"}`.
- `nextLsn in 1..(MaxLSN + 1)`, `ackLsn in 0..MaxLSN`, `storeLsn in 0..MaxLSN`.
- `sstLsn in 0..MaxLSN` (highest durable LSN in `data.sst`), `sstTorn in BOOLEAN`.
- `wal in Seq([lsn: 1..MaxLSN, durable: BOOLEAN, corrupt: BOOLEAN])` (on-disk `wal.log` frames).
- `corruptApplied in BOOLEAN`, plus fail-closed `wal_dirty in {0, 1}` in `KvStore` (`std/kv.spar:131,484,499`).

### 2. Valid Transitions & Triggering Events
- `AppendFrame` -> `FsyncWal` (`fs_append_file`, `std/kv.spar:497,537,576`) -> `AckWrite` (applies to hash-indexed MemTable and returns `live_count` ONLY after durable append succeeds when `FsyncBeforeAck = TRUE`).
- `BeginCompact` (`std/kv.spar:680-684`): writes & `fdatasync`s sorted live keys to `data.sst.tmp` (`fs_write_file_sync`), leaving live `data.sst` untouched (`AtomicRename = TRUE`).
- `PublishSst` (`std/kv.spar:685`): atomic `fs_rename(data.sst.tmp, data.sst)` advances `sstLsn' = storeLsn`.
- `FinishCompactWal` (`std/kv.spar:689-694`): writes & `fdatasync`s empty `wal.log.tmp` and atomically `fs_rename`s to `wal.log` (`wal' = <<>>`).
- `PowerLossCrash` (enabled from `RUNNING`, `COMPACT_SST_TMP`, or `COMPACT_SST_LIVE`): preserves durable WAL prefix, drops non-durable tail OR appends a torn corrupt frame, clears volatile MemTable (`storeLsn' = 0`).
- `Recover` (`std/kv.spar:425-481`): replays `data.sst`, replays valid SHA-256 checksum prefix of `wal.log` (`_replay_wal_into`), atomically rewrites cleaned WAL via `wal.log.tmp -> wal.log` when `wal_corrupt > 0`, and resumes `RUNNING`.

### 3. Safety Invariants, Liveness & Counterexample Modes
1. **`CommittedDurability`** (`FsyncBeforeAck=FALSE` catches data loss after crash+recovery).
2. **`AtomicVisibleState` & `NoCorruptReplay`** (`VerifyCrcOnReplay=FALSE` catches torn WAL replay; `AtomicRename=FALSE` catches torn in-place `data.sst` on mid-compaction crash).
3. **`ContiguousWal`** + liveness **`CrashRecoveryConvergence`** and **`CompactionCompletesOrRecovers`**.

---

## Machine #6 — `std/sync.spar` Wait-Free Power-of-2 `SpscRing` (`SpscRingInt` / `SpscRingBytes`)

**Source:** [`std/sync.spar`](../../std/sync.spar) (`SpscRingInt` `205-296`: `try_push` `214-229`, `try_pop` `232-240`, `try_pop_opt` `243-250`, `close` `273-275`; `SpscRingBytes` `303-482`: `try_push_bytes` `315-339`, `try_acquire_write_slot` `342-349`, `commit_write_slot` `352-368`, `try_peek_view` `383-392`, `commit_pop` `395-401`, `try_pop_into` `405-421`).  
**TLA+ Spec:** [`sync_spsc_parfor.tla`](sync_spsc_parfor.tla) Part A ([`sync_spsc_parfor.cfg`](sync_spsc_parfor.cfg)).

### 1. State Variables & Exact Domains
- Immutable config: `Cap = 2^k in [2..16,777,216]`, `Mask = Cap - 1`.
- 64 B cache-line-padded control array `ctrl`:
  - `head = ctrl[0]` (monotonic `u64`, consumer-written via `atomic_store_i64`, producer-read via `atomic_load_i64`).
  - `tail = ctrl[8]` (monotonic `u64`, producer-written via `atomic_store_i64`, consumer-read via `atomic_load_i64`).
  - `drops = ctrl[16]`, `closed = ctrl[24] in {0, 1}`.
- Payload buffer: `slots: [0..(Cap - 1) -> Payload]` (`buf` in `SpscRingInt`; `slab` + `lens` in `SpscRingBytes`).
- Split-phase thread PCs (modeling acquire/release memory ordering): `prodPc in {"IDLE", "WRITTEN", "DONE"}`, `consPc in {"IDLE", "READ", "DONE"}`, `consTmp`, `popped: Seq(Payload)`.

### 2. Valid Transitions & Triggering Events
- `SpscProdWrite` (`std/sync.spar:219-226`): acquire-loads `head`, verifies `(tail -% head) < cap`, writes payload into `buf[tail & mask]`.
- `SpscProdPublish` (`std/sync.spar:227`): release-stores `ctrl[8] = tail +% 1`, making the written slot visible to the consumer.
- `SpscConsRead` (`std/sync.spar:234-237`): acquire-loads `tail`, verifies `head != tail`, reads `buf[head & mask]` into `consTmp`.
- `SpscConsCommit` (`std/sync.spar:238`): release-stores `ctrl[0] = head +% 1`, releasing the slot back to the producer.
- `SpscConsFinish`: marks consumer `DONE` once `prodPc = "DONE"` and `head = tail`.

### 3. Safety Invariants, Liveness & Counterexample Hazard
- **`UseModWrapBug = TRUE` counterexample:** Masking `head`/`tail` modulo `Cap` BEFORE subtraction (`(tail % Cap) - (head % Cap) < Cap`) exhibits classic full/empty wraparound ambiguity whenever `tail - head == Cap`, overwriting unread `slots[0]` and violating `UnreadSlotsIntact`, `BoundedOccupancy`, and `FifoOrder`.
- Certified (`UseModWrapBug = FALSE`): **`BoundedOccupancy`**, **`UnreadSlotsIntact`**, **`FifoOrder`**, **`NoDroppedItems`**, and liveness **`SpscEventuallyDrains`**.

---

## Machine #7 — `L3` `par for` Chunk Dispatcher over Persistent Futex Worker Pool

**Source:**
- Parser & capture/disjointness analysis: [`stage1/codegen_a64.spar`](../../stage1/codegen_a64.spar) (`14117-14500`), [`stage1/codegen_x64.spar`](../../stage1/codegen_x64.spar) (`2583-2960`).
- Runtime chunk dispatchers: Linux AArch64 & macOS ARM64 [`stage1/rt_a64.spar`](../../stage1/rt_a64.spar) (`16472-16705`), Linux `x86_64` [`stage1/rt_x64.spar`](../../stage1/rt_x64.spar) (`12570-12776`), Windows `x86_64` [`stage1/pe64.spar`](../../stage1/pe64.spar) (`5769`), Windows ARM64 [`stage1/pe64_a64.spar`](../../stage1/pe64_a64.spar) (`4144`).

**TLA+ Spec:** [`sync_spsc_parfor.tla`](sync_spsc_parfor.tla) Part B ([`sync_spsc_parfor.cfg`](sync_spsc_parfor.cfg)).

### 1. State Variables & Exact Domains
- Iteration space `[0 .. N)` partitioned into `W >= 2` workers with `ChunkSize = N \div W`, `ChunkLo(k) = k * ChunkSize`, `ChunkHi(k) = IF k = W - 1 THEN N ELSE (k + 1) * ChunkSize`.
- `pfPhase in {"DISPATCHING", "RUN_CHUNK0", "JOINING", "RETURNED"}`.
- `dispIdx in 1..W`, `joinIdx in 1..W`.
- `wState: [1..(W - 1) -> {"IDLE", "DISPATCHED", "RUNNING", "DONE", "INLINE_DONE"}]`.
- `wNext: [1..(W - 1) -> 0..N]`, `execCount: [0..(N - 1) -> 0..2]`.

### 2. Valid Transitions & Triggering Events
- `ParForDispatchPool` (`rt_a64.spar:16645-16655`): invokes `_rt_lpool_dispatch(thunk, ctx, chunk_lo, chunk_hi, 0)` and records handle on caller stack.
- `ParForDispatchInlineFallback` (`rt_a64.spar:16658-16663`): when `_rt_lpool_dispatch` returns `0` (pool saturated), executes `[ChunkLo(k) .. ChunkHi(k))` synchronously on caller (`wState[k]' = "INLINE_DONE"`).
- `ParForRunChunk0` (`rt_a64.spar:16668-16671`): main thread runs chunk `0` (`[0 .. ChunkSize)`) concurrently with pool workers `1 .. W-1`, then enters `JOINING`.
- `ParForWorkerStart(k)` / `ParForWorkerExecIter(k)`: persistent pool worker `k` executes every iteration in `[ChunkLo(k) .. ChunkHi(k))` and marks slot `DONE`.
- `ParForJoinWorker` (`rt_a64.spar:16673-16683`): main thread invokes `_rt_lpool_wait` on each dispatched handle before transitioning `pfPhase' = "RETURNED"`.

### 3. Safety Invariants, Liveness & Counterexample Hazard
- **`MissingBarrierBug = TRUE` counterexample:** Returning immediately after chunk `0` without joining workers `1 .. W-1` returns while pool chunks are still pending/running, violating `AllIterationsExecutedOnce` and `WorkersJoinedOnReturn`.
- Certified (`MissingBarrierBug = FALSE`): **`NoDoubleExecution`**, **`AllIterationsExecutedOnce`**, **`WorkersJoinedOnReturn`**, and liveness **`CompletionTerminates`**.

---

## Step 2 — Formal Model-Checking Verification Results (Suite `#49` + TLC)

### A. Live TLC2 v2.16 Certification (`SparChanMPMC.tla`)

| Config | `WakeCount` | States Generated / Distinct | Result | Key Finding |
| :--- | :---: | ---: | :---: | :--- |
| [`SparChanMPMC_bug.cfg`](SparChanMPMC_bug.cfg) | `1` (pre-fix) | `2,583` / `1,085` | **COUNTEREXAMPLE (14 states)** | `NoRecvLostWakeup` & `EventualCompletion` violated: `c2` deadlocks in `rParked` while `slot[1]` holds ready `"p2"` |
| [`SparChanMPMC_fixed.cfg`](SparChanMPMC_fixed.cfg) | `2` (`INT_MAX`) | `2,417` / `1,007` | **PASS (0 errors)** | All 6 Safety Invariants + all 3 Liveness Properties formally certified |

### B. Exact Exhaustive BFS + Tarjan-SCC Suite (`tests/test_formal_models.py`, Suite `#49`)

Every `.tla` + `.cfg` specification in `docs/formal/` is structurally validated and exhaustively model-checked on every CI run (`python3 tests/test_formal_models.py`, ~0.24s total):

| Model | TLA+ Spec / Config | Buggy Counterexample Verified | Certified Fixed States | Certified Safety & Liveness |
| :--- | :--- | :--- | ---: | :--- |
| **#1** | [`worker_pool.tla`](worker_pool.tla) / [`.cfg`](worker_pool.cfg) | `TailUnmapFixed=FALSE` -> `NoPartialCloneLeak` (`14` states) | **`308`** | `NoSharedFutexCollision`, `NoPartialCloneLeak`, `NoOverflowUAF`, Dekker liveness |
| **#2** | [`bounded_channel.tla`](bounded_channel.tla) / [`.cfg`](bounded_channel.cfg) | `ParkOnClosedInflight=FALSE` -> `NoClosedInflightTightSpin` (`37` states) | **`325`** | `BoundedOccupancy`, `NoClosedInflightTightSpin`, `ExactDeliveryOnAllDone`, 0 lost wakeups |
| **#3** | [`sandbox_ratchet.tla`](sandbox_ratchet.tla) / [`.cfg`](sandbox_ratchet.cfg) | `ConfinePreExistingPool=FALSE` -> `AllThreadsConfined` (`275` states) | **`4,098`** | `MonotonicNarrowing`, `AllThreadsConfined`, `SpinlockEventuallyReleased` |
| **#4** | [`arena_lifetime.tla`](arena_lifetime.tla) / [`.cfg`](arena_lifetime.cfg) | `PromoteOnEscape=FALSE` -> `NoUseAfterFree` (trace `5`, `495` states); `CheckPayloadCap=FALSE` -> `NoRingOverflow` (trace `2`, `24` states) | **`15,723`** | `NoUseAfterFree`, `BoundedBudget`, `CleanReclaim`, `OwnerValid`, `NoRingOverflow`, `RingTargetLive`, 0 livelock SCCs |
| **#5** | [`kv_wal_recovery.tla`](kv_wal_recovery.tla) / [`.cfg`](kv_wal_recovery.cfg) | `FsyncBeforeAck=FALSE` -> `CommittedDurability` (trace `5`, `75` states); `VerifyCrcOnReplay=FALSE` -> corrupt replay (trace `4`, `28` states); `AtomicRename=FALSE` -> `AtomicVisibleState` torn SST (trace `6`, `63` states) | **`371`** | `CommittedDurability`, `AtomicVisibleState`, `NoCorruptReplay`, `ContiguousWal`, `CrashRecoveryConvergence` |
| **#6a** | [`sync_spsc_parfor.tla`](sync_spsc_parfor.tla) / [`.cfg`](sync_spsc_parfor.cfg) (`SpscRing`) | `UseModWrapBug=TRUE` -> `UnreadSlotsIntact` wraparound clobber (trace `10`, `28` states) | **`73`** | `BoundedOccupancy`, `UnreadSlotsIntact`, `FifoOrder`, `NoDroppedItems`, `SpscEventuallyDrains` (0 deadlock) |
| **#6b** | [`sync_spsc_parfor.tla`](sync_spsc_parfor.tla) / [`.cfg`](sync_spsc_parfor.cfg) (`par for`) | `MissingBarrierBug=TRUE` -> `AllIterationsExecutedOnce` premature return (trace `4`, `17` states) | **`69`** | `NoDoubleExecution`, `AllIterationsExecutedOnce`, `WorkersJoinedOnReturn`, `CompletionTerminates` (0 deadlock) |

```bash
# Run the full zero-dependency formal verification & live runtime proof suite (< 0.3s):
python3 tests/test_formal_models.py

# Or run any specification directly with TLC2:
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -config docs/formal/arena_lifetime.cfg docs/formal/arena_lifetime.tla
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -config docs/formal/kv_wal_recovery.cfg docs/formal/kv_wal_recovery.tla
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -config docs/formal/sync_spsc_parfor.cfg docs/formal/sync_spsc_parfor.tla
```
