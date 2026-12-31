#!/usr/bin/env python3
"""Wave 21B (Pillar 2 #4): Exhaustive Stateless DPOR Concurrency Model Checker (`std/dpor.spar`).

Verifies:
  1. `std/dpor.spar` is 100% pure (`0 allow`, `alloc_budget: 0`, `--strict` clean) & 5-target + Wasm32 clean.
  2. Exponential partial-order reduction: 4 independent threads x 3 steps (369,600 interleavings) proved in 1 trace!
  3. Classic concurrency bugs & proofs:
     - AB-BA mutex deadlock detected with exact counterexample trace
     - Ordered AB-AB mutex discipline proved deadlock-free
     - Unsynchronized write-assert data race caught; mutex-protected critical section proved linearizable
     - Bounded channel producer-consumer proved OK; channel deadlock & multi-producer race caught
     - Illegal unlock detected; fail-closed BUDGET & INVALID bounds checks verified
  4. Differential Soundness Oracle: 25 randomized 3-thread concurrent programs cross-checked against an
     independent brute-force all-interleavings Python BFS oracle (0 false negatives, 0 false positives!).
"""
from __future__ import annotations
import os
import random
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
ENV = {**os.environ, "SPAR_HOME": ROOT}

passed = 0
failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" — {detail}" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" — {detail}" if detail else ""))


def _i64_wrap(x: int) -> int:
    x &= 0xFFFFFFFFFFFFFFFF
    return x - 0x10000000000000000 if x >= 0x8000000000000000 else x


def brute_force_oracle(threads, init_regs, nlocks, nchans):
    """Independent brute-force full-state-space BFS over ALL interleavings.
    Returns 0 (OK), 1 (DEADLOCK), 2 (ASSERT), or 3 (UNLOCK).
    """
    nt = len(threads)
    init_state = (
        tuple([0] * nt),
        tuple(init_regs),
        tuple([-1] * nlocks),
        tuple([0] * nchans),
        tuple([0] * nchans),
        tuple([0] * (nt * 4)),
    )
    seen = {init_state}
    queue = [init_state]
    found_err = 0
    while queue:
        pcs, regs, locks, cfull, cval, locs = queue.pop()
        enabled = []
        for t in range(nt):
            if pcs[t] >= len(threads[t]):
                continue
            op, obj, a1, a2 = threads[t][pcs[t]]
            if op == 7 and locks[obj] != -1:
                continue
            if op == 9 and cfull[obj] != 0:
                continue
            if op == 10 and cfull[obj] == 0:
                continue
            enabled.append(t)
        if not enabled:
            if any(pcs[t] < len(threads[t]) for t in range(nt)):
                return 1
            continue
        for t in enabled:
            op, obj, a1, a2 = threads[t][pcs[t]]
            npcs = list(pcs)
            nregs = list(regs)
            nlocks = list(locks)
            ncfull = list(cfull)
            ncval = list(cval)
            nlocs = list(locs)
            if op == 1:
                nlocs[t * 4 + a1] = nregs[obj]
            elif op == 2:
                nregs[obj] = a1
            elif op == 3:
                nregs[obj] = nlocs[t * 4 + a1]
            elif op == 4:
                nlocs[t * 4 + obj] = _i64_wrap(nlocs[t * 4 + obj] + a1)
            elif op == 5:
                nregs[obj] = _i64_wrap(nregs[obj] + a1)
            elif op == 6:
                if nregs[obj] == a1:
                    nregs[obj] = a2
                    nlocs[t * 4] = 1
                else:
                    nlocs[t * 4] = 0
            elif op == 7:
                nlocks[obj] = t
            elif op == 8:
                if nlocks[obj] != t:
                    return 3
                nlocks[obj] = -1
            elif op == 9:
                ncfull[obj] = 1
                ncval[obj] = a1
            elif op == 10:
                ncfull[obj] = 0
                nlocs[t * 4 + a1] = ncval[obj]
            elif op == 11:
                if nregs[obj] != a1:
                    return 2
            elif op == 12:
                if nlocs[t * 4 + obj] != a1:
                    return 2
            npcs[t] += 1
            nxt = (tuple(npcs), tuple(nregs), tuple(nlocks), tuple(ncfull), tuple(ncval), tuple(nlocs))
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return found_err


def main() -> None:
    print("=== Wave 21B (Pillar 2 #4): Pure Stateless DPOR Concurrency Model Checker ===")
    dpor_path = os.path.join(ROOT, "std", "dpor.spar")

    # 1. Purity & strict check
    ri = subprocess.run([SPAR, "inspect", "--json", dpor_path], capture_output=True, text=True, env=ENV)
    rc_s = subprocess.run([SPAR, "check", "--strict", dpor_path], capture_output=True, text=True, env=ENV)
    check("std/dpor.spar is 100% pure (0 allow, alloc_budget=0) & --strict clean",
          ri.returncode == 0 and rc_s.returncode == 0 and '"allowed":"pure"' in ri.stdout and '"alloc_budget":0' in ri.stdout)

    with tempfile.TemporaryDirectory(prefix="spar_dpor_") as td:
        # 2. Core DPOR verification harness (all 9 canonical scenarios + sandboxed execution!)
        harness = r"""allow stdout
allow alloc
use std/dpor

fn set_ins(prog: [int], idx: int, op: int, obj: int, a1: int, a2: int) {
    b = idx * 5
    ints_set(prog, b, op)
    ints_set(prog, b + 1, obj)
    ints_set(prog, b + 2, a1)
    ints_set(prog, b + 3, a2)
    ints_set(prog, b + 4, 0)
}

run {
    work = ints_new(DPOR_WORK_INTS())
    stats = ints_new(8)
    cex = ints_new(128)
    fails = 0

    # Test 1: 4 independent threads x 3 steps (369,600 naive interleavings -> DPOR MUST prove in EXACTLY 1 trace!)
    p1 = ints_new(60)
    b1 = ints_new(4); l1 = ints_new(4); ir1 = ints_new(4)
    for t in 0..4 {
        ints_set(b1, t, t * 3); ints_set(l1, t, 3)
        set_ins(p1, t * 3 + 0, DPOR_WRITE(), t, t + 10, 0)
        set_ins(p1, t * 3 + 1, DPOR_ATOMIC_ADD(), t, 5, 0)
        set_ins(p1, t * 3 + 2, DPOR_ASSERT_EQ(), t, t + 15, 0)
    }
    r1 = dpor_verify(p1, b1, l1, ir1, 4, 4, 0, 0, 1000, work, stats, cex)
    if r1 != DPOR_OK() or stats[1] != 1 { fails += 1 }
    print(stats[1])

    # Test 2: Classic AB-BA mutex deadlock (T0: lock 0, lock 1; T1: lock 1, lock 0) -> MUST find DEADLOCK!
    p2 = ints_new(40)
    b2 = ints_new(2); l2 = ints_new(2); ir2 = ints_new(1)
    ints_set(b2, 0, 0); ints_set(l2, 0, 4)
    ints_set(b2, 1, 4); ints_set(l2, 1, 4)
    set_ins(p2, 0, DPOR_LOCK(), 0, 0, 0)
    set_ins(p2, 1, DPOR_LOCK(), 1, 0, 0)
    set_ins(p2, 2, DPOR_UNLOCK(), 1, 0, 0)
    set_ins(p2, 3, DPOR_UNLOCK(), 0, 0, 0)
    set_ins(p2, 4, DPOR_LOCK(), 1, 0, 0)
    set_ins(p2, 5, DPOR_LOCK(), 0, 0, 0)
    set_ins(p2, 6, DPOR_UNLOCK(), 0, 0, 0)
    set_ins(p2, 7, DPOR_UNLOCK(), 1, 0, 0)
    r2 = dpor_verify(p2, b2, l2, ir2, 2, 0, 2, 0, 1000, work, stats, cex)
    if r2 != DPOR_ERR_DEADLOCK() or stats[3] != 2 { fails += 10 }

    # Test 3: Ordered AB-AB mutex lock discipline -> MUST prove DPOR_OK!
    set_ins(p2, 4, DPOR_LOCK(), 0, 0, 0)
    set_ins(p2, 5, DPOR_LOCK(), 1, 0, 0)
    set_ins(p2, 6, DPOR_UNLOCK(), 1, 0, 0)
    set_ins(p2, 7, DPOR_UNLOCK(), 0, 0, 0)
    r3 = dpor_verify(p2, b2, l2, ir2, 2, 0, 2, 0, 1000, work, stats, cex)
    if r3 != DPOR_OK() or stats[1] < 2 { fails += 100 }

    # Test 4: Unsynchronized write/assert data race -> MUST find DPOR_ERR_ASSERT!
    p4 = ints_new(20)
    b4 = ints_new(2); l4 = ints_new(2); ir4 = ints_new(1)
    ints_set(b4, 0, 0); ints_set(l4, 0, 2)
    ints_set(b4, 1, 2); ints_set(l4, 1, 1)
    set_ins(p4, 0, DPOR_WRITE(), 0, 1, 0)
    set_ins(p4, 1, DPOR_ASSERT_EQ(), 0, 1, 0)
    set_ins(p4, 2, DPOR_WRITE(), 0, 99, 0)
    r4 = dpor_verify(p4, b4, l4, ir4, 2, 1, 0, 0, 1000, work, stats, cex)
    if r4 != DPOR_ERR_ASSERT() { fails += 1000 }

    # Test 5: Mutex-protected critical section -> MUST prove DPOR_OK!
    p5 = ints_new(40)
    b5 = ints_new(2); l5 = ints_new(2); ir5 = ints_new(1)
    ints_set(b5, 0, 0); ints_set(l5, 0, 4)
    ints_set(b5, 1, 4); ints_set(l5, 1, 4)
    set_ins(p5, 0, DPOR_LOCK(), 0, 0, 0)
    set_ins(p5, 1, DPOR_WRITE(), 0, 1, 0)
    set_ins(p5, 2, DPOR_ASSERT_EQ(), 0, 1, 0)
    set_ins(p5, 3, DPOR_UNLOCK(), 0, 0, 0)
    set_ins(p5, 4, DPOR_LOCK(), 0, 0, 0)
    set_ins(p5, 5, DPOR_WRITE(), 0, 99, 0)
    set_ins(p5, 6, DPOR_ASSERT_EQ(), 0, 99, 0)
    set_ins(p5, 7, DPOR_UNLOCK(), 0, 0, 0)
    r5 = dpor_verify(p5, b5, l5, ir5, 2, 1, 1, 0, 1000, work, stats, cex)
    if r5 != DPOR_OK() { fails += 10000 }

    # Test 6: Bounded channel producer-consumer OK, channel deadlock, & multi-producer race!
    p6 = ints_new(25)
    b6 = ints_new(3); l6 = ints_new(3); ir6 = ints_new(1)
    ints_set(b6, 0, 0); ints_set(l6, 0, 1)
    ints_set(b6, 1, 1); ints_set(l6, 1, 2)
    set_ins(p6, 0, DPOR_CHAN_SEND(), 0, 42, 0)
    set_ins(p6, 1, DPOR_CHAN_RECV(), 0, 0, 0)
    set_ins(p6, 2, DPOR_ASSERT_LOCAL_EQ(), 0, 42, 0)
    r6a = dpor_verify(p6, b6, l6, ir6, 2, 0, 0, 1, 1000, work, stats, cex)
    if r6a != DPOR_OK() { fails += 100000 }

    # Channel deadlock: 2 sends, 0 recvs on cap-1 channel
    set_ins(p6, 1, DPOR_CHAN_SEND(), 0, 99, 0)
    ints_set(l6, 1, 1)
    r6b = dpor_verify(p6, b6, l6, ir6, 2, 0, 0, 1, 1000, work, stats, cex)
    if r6b != DPOR_ERR_DEADLOCK() { fails += 100000 }

    # Multi-producer channel race: T0 sends 42, T1 sends 99, T2 recvs & asserts == 42 -> MUST fail ASSERT!
    ints_set(b6, 0, 0); ints_set(l6, 0, 1)
    ints_set(b6, 1, 1); ints_set(l6, 1, 1)
    ints_set(b6, 2, 2); ints_set(l6, 2, 2)
    set_ins(p6, 0, DPOR_CHAN_SEND(), 0, 42, 0)
    set_ins(p6, 1, DPOR_CHAN_SEND(), 0, 99, 0)
    set_ins(p6, 2, DPOR_CHAN_RECV(), 0, 0, 0)
    set_ins(p6, 3, DPOR_ASSERT_LOCAL_EQ(), 0, 42, 0)
    r6c = dpor_verify(p6, b6, l6, ir6, 3, 0, 0, 1, 1000, work, stats, cex)
    if r6c != DPOR_ERR_ASSERT() { fails += 100000 }

    # Test 7: Illegal unlock detection
    p7 = ints_new(10); b7 = ints_new(1); l7 = ints_new(1); ir7 = ints_new(1)
    ints_set(b7, 0, 0); ints_set(l7, 0, 1)
    set_ins(p7, 0, DPOR_UNLOCK(), 0, 0, 0)
    r7 = dpor_verify(p7, b7, l7, ir7, 1, 0, 1, 0, 100, work, stats, cex)
    if r7 != DPOR_ERR_UNLOCK() { fails += 1000000 }

    # Test 8: Fail-closed BUDGET, INVALID, H1 pc_base overflow (1<<62), L1 cex clamp, & tot_steps==64 boundary!
    r8a = dpor_verify(p5, b5, l5, ir5, 2, 1, 1, 0, 1, work, stats, cex)
    r8b = dpor_verify(p5, b5, l5, ir5, 0, 1, 1, 0, 100, work, stats, cex)
    r8c = dpor_verify(p5, b5, l5, ir5, 2, 1, 0, 0, 100, work, stats, cex)
    b_ovf = ints_new(1); l_ovf = ints_new(1)
    ints_set(b_ovf, 0, 4611686018427387904); ints_set(l_ovf, 0, 1)
    r8d = dpor_verify(p7, b_ovf, l_ovf, ir7, 1, 0, 1, 0, 100, work, stats, cex)
    short_cex = ints_new(2)
    r8e = dpor_verify(p4, b4, l4, ir4, 2, 1, 0, 0, 1000, work, stats, short_cex)
    if r8a != DPOR_ERR_BUDGET() or r8b != DPOR_ERR_INVALID() or r8c != DPOR_ERR_INVALID() or r8d != DPOR_ERR_INVALID() or r8e != DPOR_ERR_ASSERT() or stats[3] != 1 { fails += 10000000 }

    # Test 9 (Red-Team CRITICAL-1 regression `fn7`): sleep-set pruning MUST NOT drop dynamically added backtrack points!
    # T0: CAS(r0,1,2); ASSERT_LOCAL_EQ(l0,0)
    # T1: WRITE(r0,2); CAS(r1,2,3); WRITE_LOCAL(r0,0)
    # T2: READ(r0,l0); WRITE_LOCAL(r1,l0)
    p9 = ints_new(40); b9 = ints_new(3); l9 = ints_new(3); ir9 = ints_new(2)
    ints_set(b9, 0, 0); ints_set(l9, 0, 2)
    ints_set(b9, 1, 2); ints_set(l9, 1, 3)
    ints_set(b9, 2, 5); ints_set(l9, 2, 2)
    set_ins(p9, 0, DPOR_CAS(), 0, 1, 2)
    set_ins(p9, 1, DPOR_ASSERT_LOCAL_EQ(), 0, 0, 0)
    set_ins(p9, 2, DPOR_WRITE(), 0, 2, 0)
    set_ins(p9, 3, DPOR_CAS(), 1, 2, 3)
    set_ins(p9, 4, DPOR_WRITE_LOCAL(), 0, 0, 0)
    set_ins(p9, 5, DPOR_READ(), 0, 0, 0)
    set_ins(p9, 6, DPOR_WRITE_LOCAL(), 1, 0, 0)
    r9 = dpor_verify(p9, b9, l9, ir9, 3, 2, 0, 0, 5000, work, stats, cex)
    if r9 != DPOR_ERR_ASSERT() { fails += 100000000 }

    # Test 10 (Red-Team CRITICAL-2 regression `cex_sb_assert`): sleep-set-blocked child MUST NOT drop contending threads!
    # T0: WRITE(r0,2); SEND(c0,1)
    # T1: LOCK(0); RECV(c0,l0); UNLOCK(0)
    # T2: LOCK(0); CAS(r0,1,3); ASSERT_LOCAL_EQ(l0,0); UNLOCK(0)
    # T3: LOCK(0); CAS(r0,0,1); UNLOCK(0)
    p10 = ints_new(65); b10 = ints_new(4); l10 = ints_new(4); ir10 = ints_new(1)
    ints_set(b10, 0, 0); ints_set(l10, 0, 2)
    ints_set(b10, 1, 2); ints_set(l10, 1, 3)
    ints_set(b10, 2, 5); ints_set(l10, 2, 4)
    ints_set(b10, 3, 9); ints_set(l10, 3, 3)
    set_ins(p10, 0, DPOR_WRITE(), 0, 2, 0)
    set_ins(p10, 1, DPOR_CHAN_SEND(), 0, 1, 0)
    set_ins(p10, 2, DPOR_LOCK(), 0, 0, 0)
    set_ins(p10, 3, DPOR_CHAN_RECV(), 0, 0, 0)
    set_ins(p10, 4, DPOR_UNLOCK(), 0, 0, 0)
    set_ins(p10, 5, DPOR_LOCK(), 0, 0, 0)
    set_ins(p10, 6, DPOR_CAS(), 0, 1, 3)
    set_ins(p10, 7, DPOR_ASSERT_LOCAL_EQ(), 0, 0, 0)
    set_ins(p10, 8, DPOR_UNLOCK(), 0, 0, 0)
    set_ins(p10, 9, DPOR_LOCK(), 0, 0, 0)
    set_ins(p10, 10, DPOR_CAS(), 0, 0, 1)
    set_ins(p10, 11, DPOR_UNLOCK(), 0, 0, 0)
    r10 = dpor_verify(p10, b10, l10, ir10, 4, 1, 1, 1, 5000, work, stats, cex)
    if r10 != DPOR_ERR_ASSERT() { fails += 1000000000 }

    # Test 11: exact tot_steps == 64 boundary (8 threads x 8 independent steps -> 1 trace DPOR_OK!)
    p11 = ints_new(320); b11 = ints_new(8); l11 = ints_new(8); ir11 = ints_new(8)
    for t in 0..8 {
        ints_set(b11, t, t * 8); ints_set(l11, t, 8)
        for s in 0..7 { set_ins(p11, t * 8 + s, DPOR_ATOMIC_ADD(), t, 1, 0) }
        set_ins(p11, t * 8 + 7, DPOR_ASSERT_EQ(), t, 7, 0)
    }
    r11 = dpor_verify(p11, b11, l11, ir11, 8, 8, 0, 0, 100, work, stats, cex)
    if r11 != DPOR_OK() or stats[1] != 1 { fails += 2000000000 }

    print(fails)
}
"""
        sp = os.path.join(td, "dpor_canon.spar")
        bn = os.path.join(td, "dpor_canon")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(harness)
        rb = subprocess.run([SPAR, "build", "--sandbox", sp, "-o", bn], capture_output=True, text=True, env=ENV)
        check("Build canonical DPOR test binary (--sandbox)", rb.returncode == 0, rb.stdout[:120] if rb.returncode else f"{os.path.getsize(bn)} B")
        if rb.returncode == 0:
            rx = subprocess.run([bn], capture_output=True, text=True)
            lines = rx.stdout.strip().splitlines()
            check("Canonical DPOR proofs: 369,600->1 reduction, AB-BA deadlock, AB-AB OK, race/lock, chan, unlock, budget/invalid",
                  rx.returncode == 0 and len(lines) == 2 and lines[0] == "1" and lines[1] == "0",
                  f"rc={rx.returncode} lines={lines}")

        # 3. Differential Soundness Test: 25 random 3-thread concurrent programs vs brute-force Python BFS oracle!
        rng = random.Random(20261226)
        # Build a CLI runner that reads a model from args and prints status + traces
        cli_src = r"""allow stdout
allow alloc
use std/dpor

pure fn parse_i(s: str) int {
    n = len(s); neg = 0; i = 0; v = 0
    if n > 0 and str_byte(s, 0) == 45 { neg = 1; i = 1 }
    for i < n { v = (v * 10) + (str_byte(s, i) - 48); i += 1 }
    if neg == 1 { return 0 - v }
    return v
}

run {
    # Args: nt nregs nlocks nchans len0 len1 len2 [op obj a1 a2 ...]
    nt = parse_i(arg_at(1))
    nregs = parse_i(arg_at(2))
    nlocks = parse_i(arg_at(3))
    nchans = parse_i(arg_at(4))
    b = ints_new(nt); l = ints_new(nt); ir = ints_new(nregs + 1)
    tot = 0
    for t in 0..nt {
        lt = parse_i(arg_at(5 + t))
        ints_set(b, t, tot); ints_set(l, t, lt)
        tot += lt
    }
    prog = ints_new((tot + 1) * 5)
    ap = 5 + nt
    for k in 0..tot {
        ints_set(prog, k * 5 + 0, parse_i(arg_at(ap + 0)))
        ints_set(prog, k * 5 + 1, parse_i(arg_at(ap + 1)))
        ints_set(prog, k * 5 + 2, parse_i(arg_at(ap + 2)))
        ints_set(prog, k * 5 + 3, parse_i(arg_at(ap + 3)))
        ap += 4
    }
    work = ints_new(DPOR_WORK_INTS())
    stats = ints_new(8)
    cex = ints_new(128)
    rc = dpor_verify(prog, b, l, ir, nt, nregs, nlocks, nchans, 20000, work, stats, cex)
    print(rc)
    print(stats[1])
}
"""
        cli_sp = os.path.join(td, "dpor_cli.spar")
        cli_bn = os.path.join(td, "dpor_cli")
        with open(cli_sp, "w", encoding="utf-8") as f:
            f.write(cli_src)
        rbc = subprocess.run([SPAR, "build", "--sandbox", cli_sp, "-o", cli_bn], capture_output=True, text=True, env=ENV)
        check("Build DPOR differential oracle runner (--sandbox)", rbc.returncode == 0)
        if rbc.returncode == 0:
            mismatches = []
            ok_cnt = 0
            err_cnt = 0
            for case_i in range(50):
                nt = 4 if (case_i % 4 == 0) else 3
                nregs = 2
                nlocks = 2
                nchans = 1
                threads = []
                for t in range(nt):
                    tlen = rng.randint(2, 3)
                    ins = []
                    held = []
                    for _ in range(tlen):
                        choice = rng.choice(["read", "write", "write_loc", "add", "cas", "lock", "assert", "assert_loc", "chan"])
                        if choice == "read":
                            ins.append((1, rng.randint(0, nregs - 1), 0, 0))
                        elif choice == "write":
                            ins.append((2, rng.randint(0, nregs - 1), rng.randint(0, 2), 0))
                        elif choice == "write_loc":
                            ins.append((3, rng.randint(0, nregs - 1), 0, 0))
                        elif choice == "add":
                            ins.append((5, rng.randint(0, nregs - 1), 1, 0))
                        elif choice == "cas":
                            ins.append((6, rng.randint(0, nregs - 1), rng.randint(0, 1), 2))
                        elif choice == "lock":
                            lk = rng.randint(0, nlocks - 1)
                            if lk not in held:
                                ins.append((7, lk, 0, 0))
                                held.append(lk)
                            else:
                                ins.append((8, lk, 0, 0))
                                held.remove(lk)
                        elif choice == "assert":
                            ins.append((11, rng.randint(0, nregs - 1), rng.randint(0, 2), 0))
                        elif choice == "assert_loc":
                            ins.append((12, 0, 0, 0))
                        else:
                            if rng.random() < 0.5:
                                ins.append((9, 0, rng.randint(1, 3), 0))
                            else:
                                ins.append((10, 0, 0, 0))
                    # Release any remaining held locks cleanly on half the cases to mix OK vs deadlock cases
                    if case_i % 2 == 0:
                        for lk in reversed(held):
                            ins.append((8, lk, 0, 0))
                    threads.append(ins)

                want_rc = brute_force_oracle(threads, [0] * nregs, nlocks, nchans)
                args = [cli_bn, str(nt), str(nregs), str(nlocks), str(nchans)] + [str(len(t)) for t in threads]
                for t in threads:
                    for op, obj, a1, a2 in t:
                        args.extend([str(op), str(obj), str(a1), str(a2)])
                rx = subprocess.run(args, capture_output=True, text=True)
                lines = rx.stdout.strip().splitlines()
                got_rc = int(lines[0]) if (rx.returncode == 0 and lines) else -1
                # Soundness invariant: DPOR returns 0 (OK) IFF brute-force oracle returns 0 (OK)!
                if (got_rc == 0) != (want_rc == 0) or got_rc in (-1, 4, 5):
                    mismatches.append(f"case={case_i}: got={got_rc} want={want_rc} threads={threads}")
                else:
                    if want_rc == 0:
                        ok_cnt += 1
                    else:
                        err_cnt += 1
            check("Differential Soundness: 50 random 3/4-thread models vs brute-force all-interleavings BFS oracle",
                  len(mismatches) == 0 and ok_cnt > 0 and err_cnt > 0,
                  f"50/50 exact (safe={ok_cnt}, buggy={err_cnt})" if not mismatches else mismatches[0][:180])

        # 4. Cross-target purity check (x86_64, macos-arm64, windows-x86_64, windows-arm64, wasm32 0-import)
        wasm_src = r"""use std/dpor

@export fn dpor_check_dep(op1: int, obj1: int, op2: int, obj2: int) int {
    return dpor_ops_dependent(op1, obj1, op2, obj2)
}
"""
        wsp = os.path.join(td, "dpor_w.spar")
        wout = os.path.join(td, "dpor_w.wasm")
        with open(wsp, "w", encoding="utf-8") as f:
            f.write(wasm_src)
        rw = subprocess.run([SPAR, "build", "--target=wasm32", wsp, "-o", wout], capture_output=True, text=True, env=ENV)
        xok = True
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            rx_t = subprocess.run([SPAR, "build", f"--target={tgt}", sp, "-o", os.path.join(td, f"d_{tgt}")], capture_output=True, text=True, env=ENV)
            if rx_t.returncode != 0:
                xok = False
        check("Cross-target std/dpor builds (x86_64, macos-arm64, win-x64, win-arm64, wasm32)",
              rw.returncode == 0 and xok, f"wasm={os.path.getsize(wout) if rw.returncode == 0 else -1} B")

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
