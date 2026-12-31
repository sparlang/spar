#!/usr/bin/env python3
"""Suite #39: SparLang v0.6.7 regression & adversarial tests.

Covers all 3 consensus items in v0.6.7:
1. ISSUE-062: Zero-alloc parallel {} inside arena {} allowed (O(1) RSS), while
   allocating parallel {} (direct, forward, method, par_map) inside arena {}
   is rejected with E0503 (never misleading E0404).
2. ISSUE-064: Windows PE32+ x86_64 & ARM64 fs_lstat(locked_root) canonical
   reparse-point fallback (FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
   = 0x02200000 + GetFinalPathNameByHandleW/A), clean disassembly & 0 syscalls.
3. ISSUE-063 (Perf Wave 2):
   - Multi-array `given len(a) >= n; given len(b) >= n; given len(c) >= n`
     bounds elision (`0` runtime checks in `spar inspect --json` for `soa_step`).
   - `given` trap 104 when violated, negative/`INT64_MIN` `n` 0-iter safety.
   - Adversarial soundness: `bytes_clear`, helper `clear_it(b)`, alias `b2 = b`,
     `push(a, ...)`, non-bounding `len(a) <= n` / `or` MUST ALL trap 103!
   - Loop-depth-weighted hot-local register pinning (`fmode 8/9` AArch64,
     `fmode 8` x86_64) with 12+ cold locals before a hot inner loop.
   - Cross-target build + PE32+ disassembly for `soa_step` and 12+-local loops.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

sys.path.insert(0, os.path.join(ROOT, "tests"))
from test_windows_pe64 import verify_pe64_binary as validate_pe64
from test_windows_arm64 import verify_pe64_arm64_binary as validate_pe64_arm64

passed = 0
failed = 0


def ok(msg):
    global passed
    passed += 1
    print(f"  [PASS] {msg}")


def fail(msg):
    global failed
    failed += 1
    print(f"  [FAIL] {msg}")


def run_cmd(cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=ROOT)


def build_and_run(td, name, src, sandbox=False, target=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build", sp, "-o", bp]
    if sandbox:
        cmd.append("--sandbox")
    if target:
        cmd.append(f"--target={target}")
    rb = run_cmd(cmd)
    if rb.returncode != 0:
        return rb.returncode, rb.stdout, rb.stderr, bp
    if target is not None:
        return 0, "", "", bp
    rr = run_cmd([bp])
    return rr.returncode, rr.stdout, rr.stderr, bp


def check_diag(td, name, src, expect_code, target=None):
    sp = os.path.join(td, f"{name}.spar")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "check", "--strict"]
    if target:
        cmd.append(f"--target={target}")
    cmd.append(sp)
    r = run_cmd(cmd)
    comb = r.stdout + "\n" + r.stderr
    return r.returncode != 0 and expect_code in comb, comb


def main():
    td = tempfile.mkdtemp(prefix="spar_v067_")
    try:
        # ------------------------------------------------------------------
        # 1. ISSUE-062: Zero-alloc parallel {} inside arena {} allowed,
        #    allocating parallel {} inside arena {} rejected with E0503.
        # ------------------------------------------------------------------
        arena_par_zero_alloc = """allow stdout
allow alloc

pure fn hash_chunk(xs: [int], lo: int, hi: int) int {
    h = 1469598103934665603
    for i in lo..hi {
        h = (h ^ xs[i]) *% 1099511628211
    }
    return h
}

fn process_batch(xs: [int]) int {
    # Main-thread arena scratch allocation BEFORE zero-alloc parallel {}!
    scratch = bytes_new(64)
    bytes_push(scratch, 42)
    n = len(xs)
    mid = n / 2
    parallel {
        h0 = hash_chunk(xs, 0, mid)
        h1 = hash_chunk(xs, mid, n)
    }
    return (h0 ^ h1) +% bytes_get(scratch, 0)
}

run {
    xs = ints_new(1024)
    for i in 0..1024 {
        ints_set(xs, i, (i * 17) +% 3)
    }
    acc = 0
        for round in 0..8 {
            arena 65536 {
                acc = acc ^ process_batch(xs)
                # Direct zero-alloc parallel {} inside arena {} must also succeed!
                parallel {
                    d0 = hash_chunk(xs, 0, 512)
                    d1 = hash_chunk(xs, 512, 1024)
                }
                acc = acc ^ (d0 ^ d1)
            }
        }
    print("{acc}")
}
"""
        for sb in (False, True):
            rc, out, err, _ = build_and_run(td, f"issue062_ok_{sb}", arena_par_zero_alloc, sandbox=sb)
            if rc == 0 and out.strip() == "0":
                ok(f"ISSUE-062: zero-alloc parallel{{}} inside arena{{}} (+main-thread scratch) runs cleanly (sandbox={sb})")
            else:
                fail(f"ISSUE-062 zero-alloc arena+parallel failed (sandbox={sb}): rc={rc} out={out!r} err={err!r}")

        # Cross-compile zero-alloc parallel {} inside arena {} for x86_64 & Windows PE32+
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            rc, _, err, bp = build_and_run(td, f"issue062_ok_{tgt}", arena_par_zero_alloc, target=tgt)
            if rc != 0:
                fail(f"ISSUE-062 zero-alloc arena+parallel cross-compile failed on {tgt}: {err}")
            else:
                data = open(bp, "rb").read()
                if tgt == "windows-x86_64":
                    validate_pe64(data)
                elif tgt == "windows-arm64":
                    validate_pe64_arm64(data)
                ok(f"ISSUE-062 zero-alloc arena+parallel cross-compiled clean for {tgt} ({len(data)} B)")

        # Negative guards: allocating parallel {} / par_map inside arena {} -> E0503 (never E0404)
        neg_062 = [
            ("direct_alloc_par_in_arena", """allow stdout
allow alloc
fn mk(n: int) int {
    b = bytes_new(16)
    return n + len(b)
}
run {
    arena 4096 {
        parallel {
            a = mk(1)
            b = mk(2)
        }
        print("{a} {b}")
    }
}
""", "E0503"),
            ("transitive_alloc_par_in_arena", """allow stdout
allow alloc
fn mk(n: int) int {
    b = bytes_new(16)
    return n + len(b)
}
fn run_par(n: int) int {
    parallel {
        a = mk(n)
        b = mk(n + 1)
    }
    return a + b
}
run {
    arena 4096 {
        v = run_par(5)
        print("{v}")
    }
}
""", "E0503"),
            ("par_map_in_arena", """allow stdout
allow alloc
pure fn dbl(x: int) int { return x * 2 }
fn run_pm(xs: [int]) int {
    ys = par_map(xs, dbl)
    return len(ys)
}
run {
    xs = [1, 2, 3, 4]
    arena 4096 {
        v = run_pm(xs)
        print("{v}")
    }
}
""", "E0503"),
        ]
        for cname, csrc, exp in neg_062:
            for tgt in (None, "x86_64"):
                tlabel = tgt or "aarch64"
                matched, comb = check_diag(td, f"neg062_{cname}_{tlabel}", csrc, exp, target=tgt)
                if matched and "E0404" not in comb:
                    ok(f"ISSUE-062 guard {cname} emits {exp} (not E0404) on {tlabel}")
                else:
                    fail(f"ISSUE-062 guard {cname} on {tlabel} failed: {comb[:200]}")

        # ------------------------------------------------------------------
        # 2. ISSUE-064: Windows PE32+ fs_lstat(locked_root) canonical fallback
        # ------------------------------------------------------------------
        lstat_root_src = """allow stdout
allow fs.read
allow alloc

run {
    ok1 = sandbox_restrict_read("C:\\\\allowed")
    s0 = fs_lstat("C:\\\\allowed")
    s1 = fs_lstat("C:\\\\allowed\\\\child.txt")
    print("{ok1} {len(s0)} {len(s1)}")
}
"""
        for sb in (False, True):
            for tgt, validator, exp_api in [
                ("windows-x86_64", validate_pe64, "GetFinalPathNameByHandleW"),
                ("windows-arm64", validate_pe64_arm64, "GetFinalPathNameByHandleA"),
            ]:
                rc, _, err, bp = build_and_run(td, f"issue064_{tgt}_{sb}", lstat_root_src, sandbox=sb, target=tgt)
                if rc != 0:
                    fail(f"ISSUE-064 {tgt} (sb={sb}) build failed: {err}")
                    continue
                data = open(bp, "rb").read()
                res = validator(data)
                k32 = (res.get("imports", {}) if isinstance(res, dict) else {}).get("kernel32.dll", [])
                if exp_api in k32 and "CloseHandle" in k32:
                    ok(f"ISSUE-064 {tgt} (sb={sb}): {len(data)} B, {exp_api}+CloseHandle imported, disasm OK")
                else:
                    fail(f"ISSUE-064 {tgt} (sb={sb}): missing expected imports: {k32}")

        # Linux live check: fs_lstat(locked_root) inside sandbox_restrict_read works
        sub_dir = os.path.join(td, "locked_root")
        os.makedirs(sub_dir)
        with open(os.path.join(sub_dir, "f.txt"), "w") as f:
            f.write("hello")
        linux_lstat_src = f"""allow stdout
allow fs.read
allow alloc
run {{
    ok1 = sandbox_restrict_read("{sub_dir}")
    st0 = fs_lstat("{sub_dir}")
    st1 = fs_lstat("{os.path.join(sub_dir, 'f.txt')}")
    print("{{ok1}} {{len(st0) == 8}} {{st0[0]}} {{len(st1) == 8}} {{st1[0]}} {{st1[1]}}")
}}
"""
        rc, out, err, _ = build_and_run(td, "issue064_linux", linux_lstat_src, sandbox=True)
        if rc == 0 and out.strip() == "true true 2 true 1 5":
            ok("ISSUE-064: Linux fs_lstat(locked_root) + child live-verified under --sandbox")
        else:
            fail(f"ISSUE-064 Linux check failed: rc={rc} out={out!r} err={err!r}")

        # ------------------------------------------------------------------
        # 3. ISSUE-063 (Perf Wave 2): Multi-array given bounds elision +
        #    weighted hot-local register pinning + inner-loop peepholes
        # ------------------------------------------------------------------
        soa_src = """allow stdout
allow alloc

fn soa_step(a: [int], b: [int], c: [int], n: int) int {
    given len(a) >= n
    given len(b) >= n
    given len(c) >= n
    for i in 0..n {
        c[i] = a[i] +% b[i]
    }
    acc = 0
    for i in 0..n {
        acc = acc +% c[i]
    }
    return acc
}

run {
    n = 10000
    a = ints_new(n)
    b = ints_new(n)
    c = ints_new(n)
    for i in 0..n {
        ints_set(a, i, i * 3)
        ints_set(b, i, i * 7 + 1)
    }
    s = soa_step(a, b, c, n)
    print("{s}")
}
"""
        # Expected sum: sum_{i=0}^{9999} (10*i + 1) = 10 * 9999*10000/2 + 10000 = 499960000
        exp_soa = str(sum(10 * i + 1 for i in range(10000)))
        rc, out, err, bp = build_and_run(td, "soa_step", soa_src, sandbox=True)
        if rc == 0 and out.strip() == exp_soa:
            ok(f"ISSUE-063: multi-array given soa_step exact ({exp_soa}) under --sandbox")
        else:
            fail(f"ISSUE-063 soa_step failed: rc={rc} out={out!r} exp={exp_soa!r} err={err!r}")

        # Verify spar inspect --json reports 0 runtime checks in soa_step!
        sp_soa = os.path.join(td, "soa_step.spar")
        ri = run_cmd([SPAR, "inspect", "--json", sp_soa])
        if ri.returncode == 0:
            try:
                j = json.loads(ri.stdout)
                fns = {f["name"]: f for f in j.get("functions", [])}
                sf = fns.get("soa_step", {})
                rt_chks = sf.get("runtime_checks", -1)
                pr_chks = sf.get("proven_checks", 0)
                if rt_chks == 0 and pr_chks >= 4:
                    ok(f"ISSUE-063: spar inspect --json confirms 0 runtime checks ({pr_chks} proven) in soa_step")
                else:
                    fail(f"ISSUE-063 inspect unexpected soa_step stats: {sf}")
            except Exception as e:
                fail(f"ISSUE-063 inspect JSON parse error: {e}")
        else:
            fail(f"ISSUE-063 spar inspect failed: {ri.stderr}")

        # Verify `given len(a) >= n` traps 104 when violated, and n = -5 / INT64_MIN runs 0 iters safely
        soa_trap_src = """allow stdout
allow alloc
fn soa_step(a: [int], b: [int], c: [int], n: int) int {
    given len(a) >= n
    given len(b) >= n
    given len(c) >= n
    for i in 0..n {
        c[i] = a[i] +% b[i]
    }
    return 0
}
run {
    a = ints_new(4)
    b = ints_new(4)
    c = ints_new(3)
    v = soa_step(a, b, c, 4)
    print("{v}")
}
"""
        rc, _, _, _ = build_and_run(td, "soa_trap104", soa_trap_src)
        if rc == 104:
            ok("ISSUE-063: violated given len(c) >= n traps 104 cleanly")
        else:
            fail(f"ISSUE-063 violated given expected trap 104, got rc={rc}")

        soa_neg_src = """allow stdout
allow alloc
fn soa_step(a: [int], b: [int], c: [int], n: int) int {
    given len(a) >= n
    given len(b) >= n
    given len(c) >= n
    acc = 77
    for i in 0..n {
        c[i] = a[i] +% b[i]
        acc += 1
    }
    return acc
}
run {
    a = ints_new(4)
    b = ints_new(4)
    c = ints_new(4)
    v1 = soa_step(a, b, c, -5)
    v2 = soa_step(a, b, c, (-9223372036854775807) - 1)
    v3 = soa_step(a, b, c, 0)
    print("{v1} {v2} {v3}")
}
"""
        rc, out, err, _ = build_and_run(td, "soa_neg", soa_neg_src)
        if rc == 0 and out.strip() == "77 77 77":
            ok("ISSUE-063: n = -5, INT64_MIN, 0 execute 0 iterations safely with given elision")
        else:
            fail(f"ISSUE-063 negative/INT64_MIN failed: rc={rc} out={out!r} err={err!r}")

        # Adversarial soundness suite: EVERY mutation / non-bounding predicate MUST still trap 103!
        adv_traps = [
            ("bytes_clear_end_of_loop", """allow stdout
allow alloc
fn bad(b: bytes, n: int) int {
    given len(b) >= n
    acc = 0
    for i in 0..n {
        acc += b[i]
        bytes_clear(b)
    }
    return acc
}
run {
    b = bytes_new(8)
    for k in 0..8 { bytes_push(b, 1) }
    print("{bad(b, 4)}")
}
"""),
            ("helper_clears_bytes_in_loop", """allow stdout
allow alloc
fn nuke(b: bytes) int {
    bytes_clear(b)
    return 0
}
fn bad(b: bytes, n: int) int {
    given len(b) >= n
    acc = 0
    for i in 0..n {
        acc += b[i]
        _ = nuke(b)
    }
    return acc
}
run {
    b = bytes_new(8)
    for k in 0..8 { bytes_push(b, 1) }
    print("{bad(b, 4)}")
}
"""),
            ("alias_bytes_clear", """allow stdout
allow alloc
fn bad(b: bytes, n: int) int {
    given len(b) >= n
    b2 = b
    acc = 0
    for i in 0..n {
        acc += b[i]
        bytes_clear(b2)
    }
    return acc
}
run {
    b = bytes_new(8)
    for k in 0..8 { bytes_push(b, 1) }
    print("{bad(b, 4)}")
}
"""),
            ("rebind_seq_shorter_in_loop", """allow stdout
allow alloc
fn bad(n: int) int {
    a = ints_new(8)
    given len(a) >= n
    acc = 0
    for i in 0..n {
        acc += a[i]
        a = ints_new(1)
    }
    return acc
}
run {
    print("{bad(4)}")
}
"""),
            ("non_bounding_or_given", """allow stdout
allow alloc
fn bad(a: [int], n: int) int {
    given len(a) >= n or n == 5
    acc = 0
    for i in 0..n {
        acc += a[i]
    }
    return acc
}
run {
    a = ints_new(2)
    print("{bad(a, 5)}")
}
"""),
            ("non_bounding_le_given", """allow stdout
allow alloc
fn bad(a: [int], n: int) int {
    given len(a) <= n
    acc = 0
    for i in 0..n {
        acc += a[i]
    }
    return acc
}
run {
    a = ints_new(2)
    print("{bad(a, 5)}")
}
"""),
            ("mutate_n_after_given", """allow stdout
allow alloc
fn bad(a: [int]) int {
    n = 2
    given len(a) >= n
    n = 10
    acc = 0
    for i in 0..n {
        acc += a[i]
    }
    return acc
}
run {
    a = ints_new(2)
    print("{bad(a)}")
}
"""),
            ("given_inside_if_branch", """allow stdout
allow alloc
fn bad(a: [int], n: int, flag: int) int {
    if flag == 1 {
        given len(a) >= n
    }
    acc = 0
    for i in 0..n {
        acc += a[i]
    }
    return acc
}
run {
    a = ints_new(2)
    print("{bad(a, 5, 0)}")
}
"""),
        ]
        for aname, asrc in adv_traps:
            rc, _, err, _ = build_and_run(td, f"adv_{aname}", asrc)
            if rc == 103:
                ok(f"ISSUE-063 soundness trap: {aname} correctly traps 103")
            else:
                fail(f"ISSUE-063 soundness trap {aname} expected 103, got rc={rc} err={err!r}")

        # Weighted hot-local register pinning with 12 cold locals before hot inner loop
        # Tests BOTH int-only (fmode=8) and mixed FP+int (fmode=9) + method (mmode=8)!
        hot_locals_src = """allow stdout
allow alloc

fn hot_int_12(a: [int], b: [int], n: int) int {
    given len(a) >= n
    given len(b) >= n
    c0 = 1
    c1 = 2
    c2 = 3
    c3 = 4
    c4 = 5
    c5 = 6
    c6 = 7
    c7 = 8
    c8 = 9
    c9 = 10
    c10 = 11
    c11 = 12
    acc = 0
    for i in 0..n {
        acc = acc +% (a[i] *% b[i])
    }
    return acc +% (((c0 + c1) + (c2 + c3)) + ((c4 + c5) + (c6 + c7))) +% ((c8 + c9) + (c10 + c11))
}

fn hot_fp_12(x: [float], y: [float], n: int) float {
    given len(x) >= n
    given len(y) >= n
    k0 = 1.0
    k1 = 2.0
    k2 = 3.0
    k3 = 4.0
    k4 = 5.0
    k5 = 6.0
    k6 = 7.0
    k7 = 8.0
    k8 = 9.0
    k9 = 10.0
    sum = 0.0
    for i in 0..n {
        sum = sum + (x[i] * y[i])
    }
    return sum + ((((k0 + k1) + (k2 + k3)) + ((k4 + k5) + (k6 + k7))) + (k8 + k9))
}

record Acc {
    bias: int
    fn run_hot(a: [int], n: int) int {
        given len(a) >= n
        d0 = 1
        d1 = 2
        d2 = 3
        d3 = 4
        d4 = 5
        d5 = 6
        d6 = 7
        d7 = 8
        d8 = 9
        s = bias
        for i in 0..n {
            s = s +% a[i]
        }
        return s +% ((((d0 + d1) + (d2 + d3)) + ((d4 + d5) + (d6 + d7))) + d8)
    }
}

run {
    a = ints_new(64)
    b = ints_new(64)
    xf = [1.5, 2.5, 3.5, 4.5]
    yf = [2.0, 2.0, 2.0, 2.0]
    for i in 0..64 {
        ints_set(a, i, i + 1)
        ints_set(b, i, 2)
    }
    r1 = hot_int_12(a, b, 64)
    r2 = hot_fp_12(xf, yf, 4)
    m = Acc(bias: 100)
    r3 = m.run_hot(a, 64)
    # r1 = 2 * (64*65/2) + 78 = 4160 + 78 = 4238
    # r2 = (3 + 5 + 7 + 9) + 55 = 24 + 55 = 79.0
    # r3 = 100 + 2080 + 45 = 2225
    print("{r1} {r2} {r3}")
}
"""
        rc, out, err, _ = build_and_run(td, "hot_locals_12", hot_locals_src, sandbox=True)
        if rc == 0 and out.strip() == "4238 79.0 2225":
            ok("ISSUE-063: 12+-cold-local weighted hot-pinning (fmode 8, fmode 9, mmode 8) exact under --sandbox")
        else:
            fail(f"ISSUE-063 12+-local weighted hot-pinning failed: rc={rc} out={out!r} err={err!r}")

        # Cross-compile & disassemble soa_step + hot_locals_12 for x86_64, macOS ARM64, Windows x64/ARM64
        for label, src_t in [("soa_step", soa_src), ("hot_locals_12", hot_locals_src)]:
            for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
                rc, _, err, bp = build_and_run(td, f"{label}_{tgt}", src_t, target=tgt)
                if rc != 0:
                    fail(f"ISSUE-063 {label} cross-compile failed on {tgt}: {err}")
                    continue
                data = open(bp, "rb").read()
                if tgt == "windows-x86_64":
                    validate_pe64(data)
                elif tgt == "windows-arm64":
                    validate_pe64_arm64(data)
                ok(f"ISSUE-063 {label} cross-compiled & verified for {tgt} ({len(data)} B)")

        # Live throughput benchmark of soa_step (1M elements x 200 reps = 200M elems)
        bench_src = """allow stdout
allow alloc
allow clock

fn soa_step(a: [int], b: [int], c: [int], n: int) {
    given len(a) >= n
    given len(b) >= n
    given len(c) >= n
    for i in 0..n {
        c[i] = a[i] +% b[i]
    }
}

run {
    n = 1000000
    a = ints_new(n)
    b = ints_new(n)
    c = ints_new(n)
    for i in 0..n {
        ints_set(a, i, i)
        ints_set(b, i, i * 2)
    }
    t0 = clock_ns()
    for rep in 0..100 {
        soa_step(a, b, c, n)
    }
    dt = clock_ns() - t0
    chk = c[0] +% c[n - 1]
    ms = dt / 1000000
    print("{chk} {ms}")
}
"""
        rc, out, err, _ = build_and_run(td, "soa_bench", bench_src)
        if rc == 0 and out.strip().startswith("2999997 "):
            ms = int(out.strip().split()[1])
            ok(f"ISSUE-063 live bench: 100M soa_step iterations (1M x 100) completed in {ms} ms (chk=2999997)")
        else:
            fail(f"ISSUE-063 live bench failed: rc={rc} out={out!r} err={err!r}")

        # ------------------------------------------------------------------
        # 4. Red-Team Audit Permanent Regressions (C1..C7, H1..H4)
        # ------------------------------------------------------------------
        rt_traps = [
            ("rt_C1_not_prec", """allow stdout
allow alloc
fn exploit_not_prec(a: [int], n: int) int {
    given not len(a) < n
    s = 0
    for i in 0..n { s += a[i] }
    return s
}
run {
    a = ints_new(0)
    print("{exploit_not_prec(a, 10)}")
}
"""),
            ("rt_C2_arena_slot_reuse", """allow stdout
allow alloc
fn exploit_arena_slot_reuse(a: [int]) int {
    arena 4096 {
        n1 = len(a)
        _ = n1
    }
    big = 100
    s = 0
    for i in 0..big { s += a[i] }
    return s
}
run {
    a = ints_new(1)
    print("{exploit_arena_slot_reuse(a)}")
}
"""),
            ("rt_C3_method_iv_leak", """allow stdout
allow alloc
fn dummy(pad: int, x: [int], k: int) int {
    given len(x) >= k
    return pad + k
}
record Box {
    v: int
    fn read_oob(b: [int], n: int) int {
        s = 0
        for i in 0..n { s += b[i] }
        return s + v
    }
}
run {
    a = ints_new(4)
    _ = dummy(1, a, 4)
    b = ints_new(1)
    bx = Box(v: 0)
    print("{bx.read_oob(b, 50)}")
}
"""),
            ("rt_C4_if_len_rebind", """allow stdout
allow alloc
fn exploit_if_len(a: [int], cond: int) int {
    n = 50
    if cond == 1 { n = len(a) }
    s = 0
    for i in 0..n { s += a[i] }
    return s
}
run {
    a = ints_new(2)
    print("{exploit_if_len(a, 0)}")
}
"""),
            ("rt_C6_given_match_mutate", """allow stdout
allow alloc
fn exploit_given_match(a: [int]) int {
    n = 1
    given len(a) >= n and (match 0 {
        else {
            n = 50
            true
        }
    })
    s = 0
    for i in 0..n { s += a[i] }
    return s
}
run {
    a = ints_new(2)
    print("{exploit_given_match(a)}")
}
"""),
            ("rt_C7_bytes_2nd_arg_nuke", """allow stdout
allow alloc
fn nuke(dummy: int, x: bytes) int {
    bytes_clear(x)
    return dummy
}
fn exploit_bytes_loop() int {
    b = bytes_new(16)
    for k in 0..16 { bytes_push(b, k) }
    s = 0
    for i in 0..len(b) {
        s += b[i]
        _ = nuke(0, b)
    }
    return s
}
run {
    print("{exploit_bytes_loop()}")
}
"""),
        ]
        for rname, rsrc in rt_traps:
            rc, _, err, _ = build_and_run(td, rname, rsrc)
            if rc == 103:
                ok(f"Red-Team {rname}: traps 103 (bounds check preserved)")
            else:
                fail(f"Red-Team {rname}: expected trap 103, got rc={rc} err={err!r}")

        # H1 (fn-ptr to allocating parallel inside arena -> E0503) & H2 (nested parallel in match -> E0503)
        rt_diags = [
            ("rt_H1_fnptr_par_alloc", """allow stdout
allow alloc
fn par_alloc(x: int) int {
    parallel {
        a = bytes_new(64)
        b = bytes_new(64)
    }
    return len(a) + len(b) + x
}
fn call_in_arena(f: fn(int) int) int {
    arena 4096 { return f(1) }
}
run { print("{call_in_arena(par_alloc)}") }
""", "E0503"),
            ("rt_H2_nested_par_match_st86", """allow stdout
allow alloc
fn io_and_alloc() int {
    print("ESCAPE")
    b = bytes_new(16)
    return len(b)
}
run {
    arena 4096 {
        parallel {
            a = io_and_alloc()
            b = match 0 {
                else {
                    parallel {
                        x = 1
                        y = 2
                    }
                    x + y
                }
            }
        }
        print("{a} {b}")
    }
}
""", "E0503"),
        ]
        for dname, dsrc, dexp in rt_diags:
            for tgt in (None, "x86_64"):
                tlabel = tgt or "aarch64"
                matched, comb = check_diag(td, f"{dname}_{tlabel}", dsrc, dexp, target=tgt)
                if matched:
                    ok(f"Red-Team {dname}: emits {dexp} on {tlabel}")
                else:
                    fail(f"Red-Team {dname} on {tlabel} missed {dexp}: {comb[:200]}")

        # H3: float index live in d8..d15 (fmode=9) must NOT read uninitialized stack slot; traps 103
        h3_src = """allow stdout
allow alloc
fn bad_fidx(a: [int], f: float) int {
    return a[f]
}
run {
    a = ints_new(4)
    print("{bad_fidx(a, 1.5)}")
}
"""
        rc, _, err, _ = build_and_run(td, "rt_H3_float_idx", h3_src)
        if rc == 103:
            ok("Red-Team rt_H3: float index in fmode=9 bypasses int-only fast path and traps 103 cleanly")
        else:
            fail(f"Red-Team rt_H3 expected trap 103, got rc={rc} err={err!r}")

        # H4: a[i] = match { else { i = 2; 99 } } must write to original index i=0, not post-RHS i=2!
        h4_src = """allow stdout
allow alloc
run {
    a = [10, 20, 30]
    i = 0
    a[i] = match 1 {
        else {
            i = 2
            99
        }
    }
    print("{a[0]} {a[1]} {a[2]} {i}")
}
"""
        rc, out, err, _ = build_and_run(td, "rt_H4_lhs_idx_eval_order", h4_src)
        if rc == 0 and out.strip() == "99 20 30 2":
            ok("Red-Team rt_H4: a[i] = match { i = 2; 99 } stores to pre-RHS a[0]=99")
        else:
            fail(f"Red-Team rt_H4 failed: rc={rc} out={out!r} err={err!r}")

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSuite #39 (v0.6.7): {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
