#!/usr/bin/env python3
"""Suite #86: v0.9.2 Wave 9A — ISSUE-115 Lock-Free Atomic Multi-Core Arena Allocator.

Verifies that concurrent `parallel {}` and `par for` workers inside `arena {}`
calling `str_slice(bytes, ...)` and `str_slice(str, ...)` suffer ZERO data races
or corruption across heavy multi-core stress iterations, that OOM inside concurrent
arena still traps 104 deterministically, and that all 5 native targets cross-build
cleanly with atomic CAS (`ldaxr`/`stlxr` on AArch64, `lock cmpxchg` on x86_64)
emitted ONLY for threaded builds (`0` overhead on single-threaded arenas).
"""

import os
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def main():
    print("=== Suite #86: v0.9.2 Wave 9A (ISSUE-115 Lock-Free Atomic Multi-Core Arena) ===")
    tmp = tempfile.mkdtemp(prefix="spar_suite86_")
    try:
        # 1. Exact ISSUE-115 reproducer (8 concurrent workers x 500 slices x 20 rounds inside arena)
        stress_src = """allow stdout
allow alloc 64MB

fn make_tag(tag: int) bytes {
    b = bytes_new(64)
    bytes_push(b, 123)
    bytes_push_str(b, "\\"sub\\":\\"user_")
    bytes_push(b, 48 + tag)
    bytes_push_str(b, "\\",\\"exp\\":1893456000,\\"tag\\":")
    bytes_push(b, 65 + tag)
    bytes_push(b, 125)
    return b
}

pure fn slice_bytes_worker(buf: bytes, tag: int, iters: int) int {
    n = len(buf)
    bad = 0
    for i in 0..iters {
        s = str_slice(buf, 0, n)
        if len(s) != n { bad += 1 }
        elif str_byte(s, 0) != 123 { bad += 1 }
        elif str_byte(s, 13) != (48 + tag) { bad += 1 }
        elif str_byte(s, n - 2) != (65 + tag) { bad += 1 }
        elif str_byte(s, n - 1) != 125 { bad += 1 }
        # Also test str_slice(str, ...) view header allocation concurrently
        sub = str_slice(s, 8, 14)
        if len(sub) != 6 or str_byte(sub, 5) != (48 + tag) { bad += 1 }
        # Also test concurrent str_concat (+) & int_to_str inside arena (RT-L2)
        joined = sub + ":" + int_to_str(tag)
        if len(joined) != 8 or str_byte(joined, 7) != (48 + tag) { bad += 1 }
    }
    return bad
}

run {
    b0 = make_tag(0)
    b1 = make_tag(1)
    b2 = make_tag(2)
    b3 = make_tag(3)
    b4 = make_tag(4)
    b5 = make_tag(5)
    b6 = make_tag(6)
    b7 = make_tag(7)
    total_bad = 0
    for round in 0..20 {
        arena 4194304 {
            parallel {
                r0 = slice_bytes_worker(b0, 0, 500)
                r1 = slice_bytes_worker(b1, 1, 500)
                r2 = slice_bytes_worker(b2, 2, 500)
                r3 = slice_bytes_worker(b3, 3, 500)
                r4 = slice_bytes_worker(b4, 4, 500)
                r5 = slice_bytes_worker(b5, 5, 500)
                r6 = slice_bytes_worker(b6, 6, 500)
                r7 = slice_bytes_worker(b7, 7, 500)
            }
            total_bad += (((r0 + r1) + (r2 + r3)) + ((r4 + r5) + (r6 + r7)))
        }
    }
    print("BAD:" + int_to_str(total_bad))
}
"""
        sp = os.path.join(tmp, "issue115_stress.spar")
        bp = os.path.join(tmp, "issue115_stress")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(stress_src)
        rb = subprocess.run([SPAR, "build", "--sandbox", sp, "-o", bp], cwd=ROOT, capture_output=True, text=True, timeout=60)
        if rb.returncode == 0:
            rr = subprocess.run([bp], cwd=tmp, capture_output=True, text=True, timeout=60)
            check("ISSUE-115 8-thread x 20-round x 500-slice (80,000 slices) inside arena {} has 0 corruption (--sandbox)",
                  rr.returncode == 0 and rr.stdout.strip() == "BAD:0",
                  f"rc={rr.returncode} out={rr.stdout.strip()!r} err={rr.stderr.strip()!r}")
        else:
            check("ISSUE-115 8-thread x 20-round stress build", False, rb.stdout + rb.stderr)

        # 2. par for inside arena {} concurrent str_slice stress
        parfor_src = """allow stdout
allow alloc 32MB

fn make_s(tag: int) bytes {
    b = bytes_new(32)
    bytes_push_str(b, "ITEM_")
    bytes_push(b, 48 + (tag % 10))
    bytes_push_str(b, "_END")
    return b
}

pure fn parfor_check_one(b0: bytes, b1: bytes, b2: bytes, b3: bytes, i: int) int {
    m = i & 3
    if m == 0 {
        bad = 0
        for k in 0..200 {
            s = str_slice(b0, 0, len(b0))
            if len(s) != 10 or str_byte(s, 5) != 48 { bad += 1 }
        }
        return bad
    }
    if m == 1 {
        bad = 0
        for k in 0..200 {
            s = str_slice(b1, 0, len(b1))
            if len(s) != 10 or str_byte(s, 5) != 49 { bad += 1 }
        }
        return bad
    }
    if m == 2 {
        bad = 0
        for k in 0..200 {
            s = str_slice(b2, 0, len(b2))
            if len(s) != 10 or str_byte(s, 5) != 50 { bad += 1 }
        }
        return bad
    }
    bad = 0
    for k in 0..200 {
        s = str_slice(b3, 0, len(b3))
        if len(s) != 10 or str_byte(s, 5) != 51 { bad += 1 }
    }
    return bad
}

run {
    b0 = make_s(0)
    b1 = make_s(1)
    b2 = make_s(2)
    b3 = make_s(3)
    res = ints_new(64)
    arena 4194304 {
        par for i in 0..64 {
            ints_set(res, i, parfor_check_one(b0, b1, b2, b3, i))
        }
    }
    tot = 0
    for i in 0..64 { tot += res[i] }
    print("PARFOR_BAD:" + int_to_str(tot))
}
"""
        pf_sp = os.path.join(tmp, "issue115_parfor.spar")
        pf_bp = os.path.join(tmp, "issue115_parfor")
        with open(pf_sp, "w", encoding="utf-8") as f:
            f.write(parfor_src)
        rpf = subprocess.run([SPAR, "build", pf_sp, "-o", pf_bp], cwd=ROOT, capture_output=True, text=True, timeout=60)
        if rpf.returncode == 0:
            rrpf = subprocess.run([pf_bp], cwd=tmp, capture_output=True, text=True, timeout=60)
            check("ISSUE-115 par for inside arena {} concurrent str_slice has 0 corruption",
                  rrpf.returncode == 0 and rrpf.stdout.strip() == "PARFOR_BAD:0",
                  f"rc={rrpf.returncode} out={rrpf.stdout.strip()!r}")
        else:
            check("ISSUE-115 par for build", False, rpf.stdout + rpf.stderr)

        # 3. Concurrent arena OOM still traps 104 deterministically (never corrupts memory)
        oom_src = """allow stdout
allow alloc 4MB

pure fn burn(buf: bytes) int {
    acc = 0
    for i in 0..400 {
        s = str_slice(buf, 0, len(buf))
        acc += len(s)
    }
    return acc
}

run {
    b = bytes_new(128)
    for i in 0..100 { bytes_push(b, 65) }
    arena 4096 {
        parallel {
            a = burn(b)
            c = burn(b)
            d = burn(b)
            e = burn(b)
        }
        print("{a + c + d + e}")
    }
}
"""
        oom_sp = os.path.join(tmp, "issue115_oom.spar")
        oom_bp = os.path.join(tmp, "issue115_oom")
        with open(oom_sp, "w", encoding="utf-8") as f:
            f.write(oom_src)
        room = subprocess.run([SPAR, "build", oom_sp, "-o", oom_bp], cwd=ROOT, capture_output=True, text=True, timeout=60)
        if room.returncode == 0:
            rroom = subprocess.run([oom_bp], cwd=tmp, capture_output=True, text=True, timeout=60)
            check("ISSUE-115 concurrent arena OOM traps 104 deterministically",
                  rroom.returncode == 104,
                  f"rc={rroom.returncode}")
        else:
            check("ISSUE-115 OOM build", False, room.stdout + room.stderr)

        # 4. Cross-build threaded arena across all 5 native targets & verify atomic instruction presence
        #    and verify single-threaded arena emits ZERO `lock cmpxchg` / `ldaxr` overhead!
        for tgt, ext, expect_bytes in [
            ("aarch64", "a64", None),
            ("x86_64", "x64", b"\xF0\x4D\x0F\xB1\x43\x08"),
            ("macos-arm64", "macho", None),
            ("windows-x86_64", "win64.exe", b"\xF0\x4D\x0F\xB1\x43\x08"),
            ("windows-arm64", "wina64.exe", None),
        ]:
            outp = os.path.join(tmp, f"stress_{ext}")
            rt = subprocess.run([SPAR, "build", f"--target={tgt}", sp, "-o", outp],
                                cwd=ROOT, capture_output=True, text=True, timeout=60)
            raw = open(outp, "rb").read() if (rt.returncode == 0 and os.path.exists(outp)) else b""
            cas_ok = True
            if expect_bytes is not None:
                cas_ok = expect_bytes in raw
            elif rt.returncode == 0 and len(raw) > 0:
                # AArch64: ldaxr x0, [x8] = 0xC85FFD00, stlxr w4, x2, [x8] = 0xC804FD02
                cas_ok = (struct.pack("<I", 0xC85FFD00) in raw) and (struct.pack("<I", 0xC804FD02) in raw)
            check(f"ISSUE-115 threaded arena cross-builds with lock-free CAS for --target={tgt}",
                  rt.returncode == 0 and len(raw) > 0 and cas_ok,
                  f"{len(raw)} B, cas={cas_ok}")

        # 5. Single-threaded arena stays 100% lock-free non-atomic (0 overhead)
        st_src = """allow stdout
allow alloc 1MB
run {
    arena 65536 {
        b = bytes_new(32)
        bytes_push_str(b, "hello")
        s = str_slice(b, 0, 5)
        print(s)
    }
}
"""
        st_sp = os.path.join(tmp, "st_arena.spar")
        with open(st_sp, "w", encoding="utf-8") as f:
            f.write(st_src)
        for tgt, ext, forbid in [
            ("aarch64", "st_a64", struct.pack("<I", 0xC85FFD00)),
            ("x86_64", "st_x64", b"\xF0\x4D\x0F\xB1\x43\x08"),
            ("windows-x86_64", "st_win64.exe", b"\xF0\x4D\x0F\xB1\x43\x08"),
        ]:
            outp = os.path.join(tmp, ext)
            rt = subprocess.run([SPAR, "build", f"--target={tgt}", st_sp, "-o", outp],
                                cwd=ROOT, capture_output=True, text=True, timeout=60)
            raw = open(outp, "rb").read() if (rt.returncode == 0 and os.path.exists(outp)) else b""
            check(f"ISSUE-115 single-threaded arena omits atomic CAS on --target={tgt} (0 overhead)",
                  rt.returncode == 0 and len(raw) > 0 and (forbid not in raw),
                  f"{len(raw)} B")

    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nSuite #86 summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
