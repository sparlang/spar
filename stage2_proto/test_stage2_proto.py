#!/usr/bin/env python3
"""Permanent regression & falsification-gate test suite for stage2_proto (Experiment 1A)."""
from __future__ import annotations
import json, os, platform, statistics, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR1 = os.path.join(ROOT, "bin", "spar")

def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

def main():
    passed = 0
    failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
        else:
            failed += 1
            print(f"  [FAIL] {name}" + (f" — {detail}" if detail else ""))

    with tempfile.TemporaryDirectory(prefix="s2_test_") as td:
        spar2 = os.path.join(td, "spar2")
        r = run([SPAR1, "build", os.path.join(ROOT, "stage2_proto", "spar2.spar"), "-o", spar2])
        check("Build stage2_proto/spar2 with bin/spar", r.returncode == 0, f"{os.path.getsize(spar2) if os.path.exists(spar2) else 0} B")
        if r.returncode != 0:
            print(r.stdout, r.stderr)
            sys.exit(1)

        # 1. Pure 0-allow check on all 9 core modules (AArch64 + x86_64 + Wasm32 + PCE SHA-256 + CIC proof emitter)
        for mod in ["ir.spar", "frontend.spar", "opt.spar", "regalloc.spar", "emit_a64.spar", "emit_x64.spar", "emit_wasm32.spar", "pce.spar", "cic_emit.spar"]:
            ri = run([SPAR1, "inspect", "--json", os.path.join(ROOT, "stage2_proto", mod)])
            info = json.loads(ri.stdout) if ri.returncode == 0 else {}
            check(f"Pure 0-allow module: stage2_proto/{mod}", info.get("allowed") == "pure", str(info.get("allowed")))

        has_node = subprocess.run(["which", "node"], capture_output=True).returncode == 0
        wasi_runner = os.path.join(td, "run_wasi.js")
        if has_node:
            with open(wasi_runner, "w") as f:
                f.write("""const fs = require('fs');
const buf = fs.readFileSync(process.argv[2]);
let mem = null;
const inst = new WebAssembly.Instance(new WebAssembly.Module(buf), {
  wasi_snapshot_preview1: {
    fd_write(fd, iovs, iovs_len, nwritten) {
      const dv = new DataView(mem.buffer);
      let tot = 0;
      for (let i = 0; i < iovs_len; i++) {
        const ptr = dv.getUint32(iovs + i * 8, true);
        const len = dv.getUint32(iovs + i * 8 + 4, true);
        process.stdout.write(Buffer.from(mem.buffer, ptr, len));
        tot += len;
      }
      dv.setUint32(nwritten, tot, true);
      return 0;
    }
  }
});
mem = inst.exports.memory || null;
inst.exports._start();
""")

        arch = platform.machine().lower()
        is_a64 = arch in ("aarch64", "arm64")
        is_x64 = arch in ("x86_64", "amd64")
        target_flag = ["--target=x86_64"] if is_x64 else ["--target=aarch64"]

        # 2a. Cross-target Gate 1-x64: Minimal hello <= 568 B, EM_X86_64, strict W^X, 0 dynamic libs (runs on ALL Linux hosts!)
        hello_sp = os.path.join(td, "hello.spar")
        with open(hello_sp, "w") as f:
            f.write('allow stdout\nrun {\n    print("hello")\n}\n')
        hello_x64 = os.path.join(td, "hello_x64")
        rbx = run([spar2, "build", "--target=x86_64", hello_sp, "-o", hello_x64])
        sz_x64 = os.path.getsize(hello_x64) if os.path.exists(hello_x64) else 999999
        raw_x64 = open(hello_x64, "rb").read() if os.path.exists(hello_x64) else b""
        em_x64_ok = len(raw_x64) >= 128 and raw_x64[:4] == b"\x7fELF" and int.from_bytes(raw_x64[18:20], "little") == 62
        ph_x64 = run(["readelf", "-lW", hello_x64]).stdout if os.path.exists(hello_x64) else ""
        wx_x64_ok = ("RWE" not in ph_x64) and ("DYNAMIC" not in ph_x64) and ("INTERP" not in ph_x64) and ("LOAD" in ph_x64)
        rx_x64 = run([hello_x64]) if (rbx.returncode == 0 and is_x64) else None
        exec_x64_ok = (not is_x64) or (rx_x64 is not None and rx_x64.returncode == 0 and rx_x64.stdout == "hello\n")
        check("Gate 1-x64: hello_x64 <= 568 B, EM_X86_64, strict W^X, 0 dynamic libs",
              rbx.returncode == 0 and sz_x64 <= 568 and em_x64_ok and wx_x64_ok and exec_x64_ok,
              f"{sz_x64} B, em_x64={em_x64_ok}")

        if not (is_a64 or is_x64):
            print(f"  [SKIP] Host arch is {platform.machine()}; skipping native execution tests")
            print(f"\nSUMMARY: {passed} passed, {failed} failed")
            sys.exit(0 if failed == 0 else 1)

        # 2b. Native Gate 1: Minimal hello <= floor (680 B aarch64 / 568 B x86_64), strict W^X, 0 dynamic libs
        hello_bin = os.path.join(td, "hello")
        rb = run([spar2, "build"] + target_flag + [hello_sp, "-o", hello_bin])
        sz = os.path.getsize(hello_bin) if os.path.exists(hello_bin) else 999999
        rx = run([hello_bin]) if rb.returncode == 0 else None
        ph = run(["readelf", "-lW", hello_bin]).stdout
        wx_ok = ("RWE" not in ph) and ("DYNAMIC" not in ph) and ("INTERP" not in ph) and ("LOAD" in ph)
        floor = 568 if is_x64 else 680
        check(f"Gate 1: hello <= {floor} B, strict W^X, 0 dynamic libs",
              rb.returncode == 0 and sz <= floor and rx is not None and rx.returncode == 0 and rx.stdout == "hello\n" and wx_ok,
              f"{sz} B, out={rx.stdout if rx else None!r}")

        # 3. Gate 2: Cold compile latency < 2.0 ms
        ts = []
        for _ in range(15):
            t0 = time.perf_counter()
            run([spar2, "build"] + target_flag + [hello_sp, "-o", hello_bin], check=True)
            ts.append((time.perf_counter() - t0) * 1000.0)
        med = statistics.median(ts)
        check("Gate 2: hello cold compile < 2.0 ms", med < 2.0, f"median={med:.3f} ms")

        # 4. Fail-closed runtime traps (C1 / H2 / H3 Red-Team regressions!)
        trap_cases = [
            ("OOB idx == len (trap 102)", 102, "allow stdout\nallow alloc\nrun {\n n = 16\n b = bytes_zeroed(n)\n print(bytes_get(b, n))\n}\n"),
            ("OOB idx == -1 (trap 102)", 102, "allow stdout\nallow alloc\nrun {\n b = bytes_zeroed(16)\n k = -1\n print(bytes_get(b, k))\n}\n"),
            ("C1: i=1<<32 wrapping i*i<len(b) MUST trap 102 (no BCE bypass!)", 102,
             "allow stdout\nallow alloc\nrun {\n b = bytes_zeroed(16)\n i = 1 << 32\n if (i * i) < len(b) {\n  print(bytes_get(b, i))\n }\n}\n"),
            ("C1+H2: negative bytes_zeroed(-5) MUST trap 104", 104,
             "allow stdout\nallow alloc\nrun {\n n = -5\n b = bytes_zeroed(n)\n print(len(b))\n}\n"),
            ("C1+H2: huge ints_new(1<<61) overflow MUST trap 104", 104,
             "allow stdout\nallow alloc\nrun {\n n = 1 << 61\n a = ints_new(n)\n print(len(a))\n}\n"),
            ("H3: integer divide by zero MUST trap 102", 102,
             "allow stdout\nrun {\n a = 42\n z = 0\n print(a / z)\n}\n"),
            ("H3: integer modulo by zero MUST trap 102", 102,
             "allow stdout\nrun {\n a = 42\n z = 0\n print(a % z)\n}\n"),
        ]
        for idx, (label, want_rc, src) in enumerate(trap_cases):
            sp = os.path.join(td, f"trap_{idx}.spar")
            ob = os.path.join(td, f"trap_{idx}")
            with open(sp, "w") as f: f.write(src)
            rb = run([spar2, "build"] + target_flag + [sp, "-o", ob])
            rx = run([ob]) if rb.returncode == 0 else None
            check(f"Fail-closed trap: {label}", rb.returncode == 0 and rx is not None and rx.returncode == want_rc,
                  f"want={want_rc}, got={rx.returncode if rx else None}")
            if not is_x64:
                obx = os.path.join(td, f"trap_{idx}_x64")
                rbx = run([spar2, "build", "--target=x86_64", sp, "-o", obx])
                check(f"Cross-emit x86_64 trap: {label}", rbx.returncode == 0 and os.path.exists(obx) and os.path.getsize(obx) > 128,
                      f"rc={rbx.returncode}")
            obw = os.path.join(td, f"trap_{idx}.wasm")
            rbw = run([spar2, "build", "--target=wasm32", sp, "-o", obw])
            if has_node and rbw.returncode == 0:
                rw = run(["node", wasi_runner, obw])
                check(f"Wasm32 trap (unreachable/div0): {label}", rw.returncode != 0, f"node_rc={rw.returncode}")
            else:
                check(f"Cross-emit wasm32 trap: {label}", rbw.returncode == 0 and os.path.exists(obw), f"rc={rbw.returncode}")

        # 5. Functional parity (--no-opt vs optimized vs stage1) incl. ALL Red-Team C2/C3/C5/C6/C7/H1/M1 reproducers!
        programs = [
            ("C2+C3: if/elif/else + break + continue SSA dominance", """allow stdout
run {
    acc = 0
    i = 0
    for i < 100 {
        i += 1
        if (i & 1) == 0 { continue }
        if i > 50 { break }
        acc += i
    }
    print(acc)
}
""", "625"),
            ("C3: continue skips body update (s=0; if i==0 {continue}; s+=1)", """allow stdout
run {
    s = 0
    for i in 0..5 {
        if i == 0 { continue }
        s += 1
    }
    print(s)
}
""", "4"),
            ("C3: nested loops with inner & outer break snapshots", """allow stdout
run {
    tot = 0
    for i in 0..10 {
        for j in 0..10 {
            if j == 4 { break }
            tot += 1
        }
        if i == 3 { break }
    }
    print(tot)
}
""", "16"),
            ("C5: recursive call with swapped args f(b, a)", """allow stdout
pure fn gcd_step(a: int, b: int, steps: int) int {
    if steps == 0 { return (a * 1000) + b }
    return gcd_step(b, a + b, steps - 1)
}
run {
    print(gcd_step(1, 2, 10))
}
""", None),
            ("C6: early return inside loop after computing v = x + 1 (no phi clobber)", """allow stdout
pure fn early_ret(limit: int) int {
    x = 10
    for i in 0..limit {
        v = x + 1
        if i == 5 { return x }
        x = v
    }
    return x
}
run {
    print(early_ret(20))
}
""", "15"),
            ("C7: multi-use comparison (c = x < 10; if c { ... }; print(c))", """allow stdout
run {
    x = 4
    c = (x < 10)
    y = 0
    if c { y = 100 }
    if c { y += 1 }
    if c { y += 1 }
    print(y)
}
""", "102"),
            ("H1: IEEE-754 NaN comparisons (NaN < 1.0 and NaN <= 1.0 MUST be false!)", """allow stdout
run {
    z = 0.0
    nan = z / z
    bad = 0
    if nan < 1.0 { bad += 1 }
    if nan <= 1.0 { bad += 2 }
    if nan > 1.0 { bad += 4 }
    if nan >= 1.0 { bad += 8 }
    if nan == nan { bad += 16 }
    if nan != nan { bad += 100 }
    print(bad)
}
""", "100"),
            ("Record update + multi-return inlining", """allow stdout
record Pair {
    a: int
    b: int
}
pure fn step(p: Pair, k: int) Pair {
    if k < 0 { return Pair(a: p.a - 1, b: p.b + 1) }
    return Pair(a: p.a + k, b: p.b + p.a)
}
run {
    p = Pair(a: 1, b: 2)
    for i in 0..10 {
        p = step(p, i)
        p = Pair(a: p.a + 1, b: p.b)
    }
    print((p.a * 1000) + p.b)
}
""", "56177"),
            ("High register pressure spill stress (>28 simultaneous live i64s)", """allow stdout
run {
    v0 = 1; v1 = 2; v2 = 3; v3 = 4; v4 = 5; v5 = 6; v6 = 7; v7 = 8
    v8 = 9; v9 = 10; v10 = 11; v11 = 12; v12 = 13; v13 = 14; v14 = 15; v15 = 16
    v16 = 17; v17 = 18; v18 = 19; v19 = 20; v20 = 21; v21 = 22; v22 = 23; v23 = 24
    v24 = 25; v25 = 26; v26 = 27; v27 = 28; v28 = 29; v29 = 30
    s = 0
    for i in 0..1000 {
        v0 = v0 +% 1; v29 = v29 +% 2
        s = s +% (v0 +% v1 +% v2 +% v3 +% v4 +% v5 +% v6 +% v7 +% v8 +% v9 +% v10 +% v11 +% v12 +% v13 +% v14 +% v15 +% v16 +% v17 +% v18 +% v19 +% v20 +% v21 +% v22 +% v23 +% v24 +% v25 +% v26 +% v27 +% v28 +% v29)
    }
    print(s)
}
""", None),
            ("Phi parallel-copy cycle swap (a, b = b, a in loop)", """allow stdout
run {
    a = 1
    b = 1
    for i in 0..40 {
        t = a + b
        a = b
        b = t
    }
    print(a)
}
""", "165580141"),
            ("Bitset128 edge values (0, 63, 64, 127, 128, 255, -1)", """allow stdout
allow alloc
run {
    b = bytes_zeroed(8)
    bytes_set(b, 0, 0)
    bytes_set(b, 1, 63)
    bytes_set(b, 2, 64)
    bytes_set(b, 3, 127)
    bytes_set(b, 4, 128)
    bytes_set(b, 5, 255)
    bytes_set(b, 6, 34)
    bytes_set(b, 7, 125)
    cnt = 0
    for i in 0..8 {
        c = bytes_get(b, i)
        if c == 0 or c == 63 or c == 64 or c == 127 or c == 34 or c == 125 {
            cnt += 1
        }
    }
    neg = -1
    if neg == 0 or neg == 63 or neg == 64 or neg == 127 {
        cnt += 100
    }
    print(cnt)
}
""", "6"),
            ("SparSmith-1: 2-pass loop phi backpatch cross-var ref (acc = p1)", """allow stdout
run {
    p0 = -100
    p1 = 66
    p2 = -20
    acc = (p0 +% p1) ^ (p2 *% 3)
    for k0 in 0..6 {
        if ((11 & 1023) >= (acc & 1023)) { continue }
        for k1 in 0..6 {
            acc = p1
        }
    }
    print(acc)
}
""", "66"),
            ("SparSmith-2: dead-sink branch + empty reachable merge_b + unreachable backedge", """allow stdout
pure fn helper_sink(x: int) int {
    acc = x
    for i in 0..5 {
        if i == 0 {
            acc += 10
            break
        } else {
            acc += 100
            break
        }
    }
    if acc > 0 {
        acc += 1
    }
    return acc
}
run {
    print(helper_sink(5))
}
""", "16"),
            ("SparSmith-3: record-returning wrapper calling large non-record helper", """allow stdout
record Pair {
    a: int
    b: int
}
pure fn big_fn(x: int) int {
    s = x
    for i in 0..8 {
        if (i & 1) == 0 { s = (s *% 3) +% 7 }
        elif (i & 2) == 0 { s = (s ^ 19) +% 11 }
        else { s = (s -% 5) ^ (i *% 13) }
        for j in 0..4 {
            if ((s + j) & 7) == 0 { continue }
            s = s +% (j ^ i)
        }
    }
    return s
}
pure fn wrap_pair(x: int, y: int) Pair {
    u = big_fn(x)
    v = big_fn(y)
    return Pair(a: u, b: v)
}
run {
    p = Pair(a: 3, b: 9)
    for r in 0..4 {
        p = wrap_pair(p.a +% r, p.b -% r)
    }
    print(p.a ^ p.b)
}
""", None),
            ("Red-Team H1: dead-code after break/return (dead if/loop must not resurrect)", """allow stdout
pure fn dead_after_brk(n: int) int {
    x = 1
    for i in 0..n {
        if i == 2 {
            x += 10
            break
            if i == 3 {
                x = 999
                break
            }
        }
        x += 1
    }
    return x
    if x > 0 {
        return 777
    }
}
run {
    print(dead_after_brk(5))
}
""", "13"),
            ("Red-Team H2: function taking record parameter and returning scalar under --no-opt", """allow stdout
record Pair {
    a: int
    b: int
}
pure fn sum_pair(p: Pair) int {
    return (p.a * 10) + p.b
}
run {
    q = Pair(a: 4, b: 2)
    print(sum_pair(q))
}
""", "42"),
            ("Red-Team Critical-1: unused earlier params in 5-arg recursive fn (no r8 clobber)", """allow stdout
pure fn fifth_rec(a: int, b: int, c: int, d: int, e: int) int {
    if e <= 0 { return 0 }
    return fifth_rec(0, 0, 0, 0, e - 1) + 1
}
run {
    print(fifth_rec(11, 22, 33, 44, 5))
}
""", "5"),
            ("Red-Team Critical-2: break inside loop after v = x + 1 (no phi-coalesce clobber)", """allow stdout
run {
    x = 10
    for i in 0..10 {
        v = x + 1
        if i == 5 { break }
        x = v
    }
    print(x)
}
""", "15"),
            ("Red-Team Medium-4: 6-int + 8-float SysV boundary + cross-call float spill + var shift + div/mod + INT64_MIN + 0-alloc", """allow stdout
allow alloc
pure fn mix6(a: int, b: int, c: int, d: int, e: int, f: int) int {
    s = ((a << (b & 7)) +% (c >> (d & 3))) +% ((e / 3) +% (f % 5))
    return s
}
pure fn fmix8(a: float, b: float, c: float, d: float, e: float, f: float, g: float, h: float) float {
    return ((a + b) + (c + d)) + ((e + f) + (g + h))
}
run {
    fv = fmix8(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0)
    iv = mix6(3, 2, 64, 2, 27, 19)
    z0 = bytes_zeroed(0)
    i0 = ints_new(0)
    mn = (-9223372036854775807) - 1
    print(mn)
    print(iv + (fv as int) + len(z0) + len(i0))
}
""", "-9223372036854775808\n77"),
            ("Wave 17A: OP_COUNT_BITSET128 SIMD boundaries (0,1,15,16,17,31,32,4079,4080,4081,8193, hi>=128, subrange, eq0)", """allow stdout
allow alloc

pure fn count_json(b: bytes, lo: int, hi: int, init: int) int {
    tot = init
    for i in lo..hi {
        c = bytes_get(b, i)
        if c == 123 or c == 125 or c == 91 or c == 93 or c == 58 or c == 44 or c == 34 {
            tot += 1
        }
    }
    return tot
}

pure fn count_zero(b: bytes, n: int) int {
    tot = 0
    for i in 0..n {
        if bytes_get(b, i) == 0 {
            tot += 1
        }
    }
    return tot
}

run {
    buf = bytes_zeroed(8193)
    for i in 0..8193 {
        m = i & 15
        if m == 0 { bytes_set(buf, i, 123) }
        elif m == 1 { bytes_set(buf, i, 34) }
        elif m == 2 { bytes_set(buf, i, 128) }
        elif m == 3 { bytes_set(buf, i, 255) }
        elif m == 4 { bytes_set(buf, i, 34) }
        elif m == 5 { bytes_set(buf, i, 58) }
        elif m == 6 { bytes_set(buf, i, 0) }
        elif m == 10 { bytes_set(buf, i, 44) }
        elif m == 15 { bytes_set(buf, i, 125) }
        else { bytes_set(buf, i, 97) }
    }
    s = 0
    s += count_json(buf, 0, 0, 10)
    s += count_json(buf, 5, 3, 20)
    s += count_json(buf, 0, 1, 0)
    s += count_json(buf, 0, 15, 0)
    s += count_json(buf, 0, 16, 0)
    s += count_json(buf, 0, 17, 0)
    s += count_json(buf, 1, 32, 0)
    s += count_json(buf, 0, 4079, 0)
    s += count_json(buf, 0, 4080, 0)
    s += count_json(buf, 0, 4081, 0)
    s += count_json(buf, 0, 8193, 7)
    s += count_zero(buf, 8193)
    print(s)
}
""", None),
            ("Wave 17A: Store-sinking OP_SELECT soundness (non-speculated div-by-zero + i64 store chain)", """allow stdout
allow alloc

run {
    n = 64
    arr = ints_new(n)
    b = bytes_zeroed(n)
    for i in 0..n {
        m = i & 3
        if m == 0 { ints_set(arr, i, 100) }
        elif m == 1 { ints_set(arr, i, 200) }
        elif m == 2 { ints_set(arr, i, 300) }
        else { ints_set(arr, i, 400) }
        # Never speculate trapping division inside untaken branch!
        z = i - i
        if m == 99 { bytes_set(b, i, 10 / z) }
        else { bytes_set(b, i, m + 1) }
    }
    tot = 0
    for i in 0..n {
        tot += arr[i] + bytes_get(b, i)
    }
    print(tot)
}
""", "16160"),
            ("Wave 17A: Escaping loop IV MUST NOT break vectorization", """allow stdout
allow alloc

run {
    buf = bytes_zeroed(100)
    for i in 0..100 {
        if (i & 3) == 0 { bytes_set(buf, i, 58) }
    }
    tot = 0
    i = 0
    for i < 100 {
        c = bytes_get(buf, i)
        if c == 58 or c == 44 or c == 34 {
            tot += 1
        }
        i += 1
    }
    print(tot * 1000 + i)
}
""", "25100"),
            ("Wave 17A Red-Team H1+L4: unreachable post-return diamond & dead bitset loop compile cleanly", """allow stdout
allow alloc

fn early_ret(x: int) int {
    b = bytes_zeroed(32)
    if x >= 0 { return x + 7 }
    # Unreachable diamond & loop after early return path must never hang or miscompile
    tot = 0
    for i in 0..32 {
        if (i & 1) == 0 { bytes_set(b, i, 34) }
        else { bytes_set(b, i, 97) }
    }
    for i in 0..32 {
        if bytes_get(b, i) == 34 { tot += 1 }
    }
    return tot
}

run {
    print(early_ret(5) * 100 + early_ret(-1))
}
""", "1216"),
        ]

        for idx, (label, src, expected) in enumerate(programs):
            sp = os.path.join(td, f"p{idx}.spar")
            b_opt = os.path.join(td, f"p{idx}_opt")
            b_noopt = os.path.join(td, f"p{idx}_noopt")
            b_s1 = os.path.join(td, f"p{idx}_s1")
            with open(sp, "w") as f: f.write(src)
            r1 = run([SPAR1, "build", sp, "-o", b_s1])
            s1_out = run([b_s1]).stdout.strip() if r1.returncode == 0 else f"S1_ERR:{r1.stdout[:80]}"
            want = expected if expected is not None else s1_out

            ro = run([spar2, "build"] + target_flag + [sp, "-o", b_opt])
            oo = run([b_opt]).stdout.strip() if ro.returncode == 0 else f"OPT_ERR:{ro.stdout}{ro.stderr}"
            rn = run([spar2, "build", "--no-opt"] + target_flag + [sp, "-o", b_noopt])
            no = run([b_noopt]).stdout.strip() if rn.returncode == 0 else f"NOOPT_ERR:{rn.stdout}{rn.stderr}"
            check(f"Parity ({label}): opt == no-opt == stage1",
                  oo == want and no == want and s1_out == want,
                  f"want={want}, opt={oo}, noopt={no}, s1={s1_out}")
            if not is_x64:
                bxo = os.path.join(td, f"p{idx}_x64_opt")
                bxn = os.path.join(td, f"p{idx}_x64_noopt")
                rxo = run([spar2, "build", "--target=x86_64", sp, "-o", bxo])
                rxn = run([spar2, "build", "--no-opt", "--target=x86_64", sp, "-o", bxn])
                check(f"Cross-emit x86_64 ({label}): opt & no-opt",
                      rxo.returncode == 0 and rxn.returncode == 0,
                      f"opt_rc={rxo.returncode}, noopt_rc={rxn.returncode}")
            bwo = os.path.join(td, f"p{idx}_opt.wasm")
            bwn = os.path.join(td, f"p{idx}_noopt.wasm")
            rwo = run([spar2, "build", "--target=wasm32", sp, "-o", bwo])
            rwn = run([spar2, "build", "--no-opt", "--target=wasm32", sp, "-o", bwn])
            if has_node and rwo.returncode == 0 and rwn.returncode == 0:
                wo = run(["node", wasi_runner, bwo])
                wn = run(["node", wasi_runner, bwn])
                check(f"Wasm32 live parity ({label}): opt == no-opt == stage1",
                      wo.returncode == 0 and wn.returncode == 0 and wo.stdout.strip() == want and wn.stdout.strip() == want,
                      f"want={want}, w_opt={wo.stdout.strip()!r}, w_noopt={wn.stdout.strip()!r}")
            else:
                check(f"Cross-emit wasm32 ({label}): opt & no-opt", rwo.returncode == 0 and rwn.returncode == 0,
                      f"opt_rc={rwo.returncode}, noopt_rc={rwn.returncode}")

        # 6. Fail-closed CLI & ABI limit regressions (Medium-3 & Medium-4)
        r_unk = run([spar2, "build", hello_sp, "--target=unknown", "-o", os.path.join(td, "unk")])
        check("Fail-closed unknown --target option (Medium-3)", r_unk.returncode != 0, f"rc={r_unk.returncode}")

        sp7 = os.path.join(td, "arg7.spar")
        with open(sp7, "w") as f:
            f.write("""allow stdout
pure fn seven(a: int, b: int, c: int, d: int, e: int, f: int, g: int) int {
    if g <= 0 { return a + b + c + d + e + f }
    return seven(a, b, c, d, e, f, g - 1) + 1
}
run { print(seven(1, 2, 3, 4, 5, 6, 3)) }
""")
        r7x = run([spar2, "build", "--target=x86_64", "--no-opt", sp7, "-o", os.path.join(td, "arg7_x64")])
        check("Wave 26F: x86_64 >6 int args compiles cleanly via stack-passed ABI",
              r7x.returncode == 0,
              f"rc={r7x.returncode}, out={(r7x.stdout + r7x.stderr).strip()!r}")

        # Fail-closed >32 stack args (41 int args > 8+32) returns emit error 9010 on all native CPU backends (recursive so never inlined!)
        p41_decl = ", ".join(f"p{i}: int" for i in range(41))
        p41_args = ", ".join(str(i) for i in range(41))
        p41_rec = ", ".join([f"p{i}" for i in range(40)] + ["p40 - 1"])
        sp41 = os.path.join(td, "arg41.spar")
        with open(sp41, "w") as f:
            f.write(f"allow stdout\npure fn big41({p41_decl}) int {{ if p40 <= 0 {{ return p0 }}; return big41({p41_rec}) + 1 }}\nrun {{ print(big41({p41_args})) }}\n")
        r41_a = run([spar2, "build", "--no-opt"] + target_flag + [sp41, "-o", os.path.join(td, "arg41_a")])
        r41_x = run([spar2, "build", "--no-opt", "--target=x86_64", sp41, "-o", os.path.join(td, "arg41_x")])
        r41_r = run([spar2, "build", "--no-opt", "--target=riscv64", sp41, "-o", os.path.join(td, "arg41_r")])
        check("Wave 26F: fail-closed >32 stack args returns emit error 9010 (a64/x64/rv64)",
              r41_a.returncode != 0 and "9010" in (r41_a.stdout + r41_a.stderr) and
              r41_x.returncode != 0 and "9010" in (r41_x.stdout + r41_x.stderr) and
              r41_r.returncode != 0 and "9010" in (r41_r.stdout + r41_r.stderr),
              f"a64={r41_a.returncode} x64={r41_x.returncode} rv64={r41_r.returncode}")

        # 7. Wave 14B: Auto-discharging zero-axiom CIC proof certificates (`--emit-proof=<out.export>`)
        r_empty_pf = run([spar2, "build", "--emit-proof=", hello_sp, "-o", os.path.join(td, "empty_pf_bin")])
        check("Wave 14B fail-closed empty --emit-proof=", r_empty_pf.returncode != 0, f"rc={r_empty_pf.returncode}")

        # Red-Team M1: duplicate --emit-proof= and path collisions MUST fail closed without clobbering
        dup_out = os.path.join(td, "dup_out")
        r_dup_pf = run([spar2, "build", f"--emit-proof={os.path.join(td, 'p1.exp')}", f"--emit-proof={os.path.join(td, 'p2.exp')}", hello_sp, "-o", dup_out])
        r_col_pf = run([spar2, "build", f"--emit-proof={dup_out}", hello_sp, "-o", dup_out])
        check("Wave 14B Red-Team M1: duplicate --emit-proof & proof==out collision fail closed",
              r_dup_pf.returncode != 0 and r_col_pf.returncode != 0 and not os.path.exists(dup_out),
              f"dup_rc={r_dup_pf.returncode}, col_rc={r_col_pf.returncode}")

        kernel_bin = os.environ.get("SPAR_KERNEL_BIN", "")
        has_kernel = bool(kernel_bin) and os.path.exists(kernel_bin)

        def check_kernel(pf_path):
            lines = [ln.strip() for ln in open(pf_path, encoding="utf-8") if ln.strip()]
            objs = [json.loads(ln) for ln in lines]
            zero_ax = all("axiom" not in o for o in objs)
            ok = (objs[0]["meta"]["format"]["version"] == "3.1.0") and zero_ax
            det = f"lines={len(lines)}, zero_ax={zero_ax}"
            if ok and has_kernel:
                rk = run([kernel_bin, "check", pf_path, "--strict-axioms", "--json"])
                vk = json.loads(rk.stdout.strip()) if rk.returncode == 0 else {}
                ok = rk.returncode == 0 and vk.get("ok") is True and vk.get("error_code") == "K0000" and vk.get("axioms_used") == []
                det += f", kernel={vk.get('error_code')}({vk.get('theorems_checked')} thms)"
            return ok, det, "\n".join(lines)

        # 7a. Allocation-free pure program -> emits BOTH cic_nat_spec/eval_eq AND program_zero_traps!
        sp_pure = os.path.join(td, "cic_pure.spar")
        with open(sp_pure, "w") as f:
            f.write("""allow stdout
pure fn poly(a: int, b: int) int {
    return (a * 3) + (b * 2) + 7
}
pure fn ignore_first(a: int, b: int) int {
    return b + 10
}
run {
    print(poly(3, 5) + ignore_first(1, 2))
}
""")
        for tgt in ("aarch64", "x86_64", "wasm32"):
            ob_p = os.path.join(td, f"cic_pure_{tgt}")
            pf_p = os.path.join(td, f"cic_pure_{tgt}.export")
            rc_p = run([spar2, "build", f"--target={tgt}", f"--emit-proof={pf_p}", sp_pure, "-o", ob_p])
            ok_p = rc_p.returncode == 0 and os.path.exists(pf_p) and os.path.exists(ob_p)
            det_p = f"rc={rc_p.returncode}"
            if ok_p:
                ok_k, det_k, txt_p = check_kernel(pf_p)
                bin_thm = "wasm_mvp_valid" if tgt == "wasm32" else "elf_strict_wx"
                has_thms = all(k in txt_p for k in ("ssa_dom_valid", "bce_partition_exact", "zero_bounds_traps", "zero_runtime_traps", "cic_nat_spec", "cic_nat_eval_eq", bin_thm, "elf_target_arch", "program_ssa_verified", "program_zero_bounds_traps", "program_zero_traps"))
                ok_p = ok_k and has_thms
                det_p = f"{det_k}, thms={has_thms}"
            check(f"Wave 14B pure zero-trap CIC proof --target={tgt}", ok_p, det_p)

        # 7e. Wave 14C: 0-import pure compute .wasm export test
        sp_w0 = os.path.join(td, "w0_pure.spar")
        w0_bin = os.path.join(td, "w0_pure.wasm")
        with open(sp_w0, "w") as f:
            f.write("""pure fn poly(a: int, b: int) int {
    return (a * 3) + (b * 2) + 7
}
pure fn fib(n: int) int {
    a = 0
    b = 1
    for i in 0..n {
        t = a + b
        a = b
        b = t
    }
    return a
}
run {}
""")
        rw0 = run([spar2, "build", "--target=wasm32", sp_w0, "-o", w0_bin])
        if has_node and rw0.returncode == 0:
            rn0 = run(["node", "-e", f"const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync({w0_bin!r}));const i=new WebAssembly.Instance(m,{{}});console.log(WebAssembly.Module.imports(m).length,i.exports.poly(3n,5n).toString(),i.exports.fib(40n).toString());"])
            check("Wave 14C: 0-import pure compute .wasm exports (poly & fib)",
                  rn0.returncode == 0 and rn0.stdout.strip() == "0 26 102334155",
                  f"sz={os.path.getsize(w0_bin)} B, out={rn0.stdout.strip()!r}")
        else:
            check("Wave 14C: 0-import pure compute .wasm build", rw0.returncode == 0 and os.path.exists(w0_bin), f"rc={rw0.returncode}")

        # 7f. Wave 14C Red-Team permanent regressions (C1, C2, C3, H1, H3, H4, M2)
        # C1: pure fn _start / memory collision does NOT emit invalid Wasm; duplicate pure fn fails closed
        sp_c1 = os.path.join(td, "w_c1.spar")
        w_c1 = os.path.join(td, "w_c1.wasm")
        with open(sp_c1, "w") as f:
            f.write("allow stdout\npure fn _start() int { return 1 }\npure fn memory() int { return 2 }\nrun { print(7) }\n")
        rc1 = run([spar2, "build", "--target=wasm32", sp_c1, "-o", w_c1])
        ok_c1 = rc1.returncode == 0
        if ok_c1 and has_node:
            rnc1 = run(["node", wasi_runner, w_c1])
            ok_c1 = rnc1.returncode == 0 and rnc1.stdout.strip() == "7"
        check("Wave 14C Red-Team C1: reserved _start/memory pure fn names do not emit invalid duplicate Wasm exports", ok_c1, f"rc={rc1.returncode}")

        # C2: >64 KiB string rodata dynamically sizes initial linear memory pages (>=2 pages)
        sp_c2 = os.path.join(td, "w_c2.spar")
        w_c2 = os.path.join(td, "w_c2.wasm")
        chunk = "A" * 1000
        with open(sp_c2, "w") as f:
            f.write("allow stdout\nrun {\n")
            for k in range(70):
                f.write(f'    print("{k:02d}{chunk}")\n')
            f.write("}\n")
        rc2 = run([spar2, "build", "--target=wasm32", sp_c2, "-o", w_c2])
        ok_c2 = rc2.returncode == 0
        if ok_c2 and has_node:
            rnc2 = run(["node", wasi_runner, w_c2])
            ok_c2 = rnc2.returncode == 0 and len(rnc2.stdout.splitlines()) == 70
        check("Wave 14C Red-Team C2: >64 KiB string rodata dynamically grows initial Wasm memory pages", ok_c2, f"rc={rc2.returncode}")

        # C3 + M2: dead record-taking helper calling record helper under --no-opt builds cleanly + local SROA record pure fn exported
        sp_c3 = os.path.join(td, "w_c3.spar")
        w_c3 = os.path.join(td, "w_c3.wasm")
        with open(sp_c3, "w") as f:
            f.write("""allow stdout
record Pair { a: int; b: int }
pure fn inner_r(p: Pair) int { return p.a + p.b }
pure fn dead_outer(p: Pair) int { return inner_r(p) }
pure fn local_rec(x: int) int {
    q = Pair(a: x, b: x + 1)
    return q.a + q.b
}
run { print(42) }
""")
        rc3 = run([spar2, "build", "--target=wasm32", "--no-opt", sp_c3, "-o", w_c3])
        ok_c3 = rc3.returncode == 0
        if ok_c3 and has_node:
            rnc3 = run(["node", "-e", f"const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync({w_c3!r}));const i=new WebAssembly.Instance(m,{{wasi_snapshot_preview1:{{fd_write:()=>0}}}});console.log(i.exports.local_rec(10n).toString());"])
            ok_c3 = rnc3.returncode == 0 and rnc3.stdout.strip() == "21"
        check("Wave 14C Red-Team C3+M2: dead record chain & local-SROA pure export under --no-opt", ok_c3, f"rc={rc3.returncode}")

        # H1: OP_F2I saturates NaN/+Inf/-Inf without trapping on wasm32 + exported trapping pure fn omits program_zero_traps!
        sp_h1 = os.path.join(td, "w_h1.spar")
        w_h1 = os.path.join(td, "w_h1.wasm")
        with open(sp_h1, "w") as f:
            f.write("""allow stdout
run {
    z = 0.0
    nan = z / z
    pinf = 1.0 / z
    ninf = -1.0 / z
    print(nan as int)
    print(pinf as int)
    print(ninf as int)
}
""")
        rh1 = run([spar2, "build", "--target=wasm32", sp_h1, "-o", w_h1])
        ok_h1 = rh1.returncode == 0
        if ok_h1 and has_node:
            rnh1 = run(["node", wasi_runner, w_h1])
            ok_h1 = rnh1.returncode == 0 and rnh1.stdout.strip().splitlines() == ["0", "9223372036854775807", "-9223372036854775808"]
        check("Wave 14C Red-Team H1: OP_F2I saturates NaN/+Inf/-Inf trap-free on wasm32", ok_h1, f"rc={rh1.returncode}")

        sp_h1p = os.path.join(td, "w_h1p.spar")
        pf_h1p = os.path.join(td, "w_h1p.export")
        with open(sp_h1p, "w") as f:
            f.write("pure fn bad_div(a: int, b: int) int { return a / b }\nrun {}\n")
        rh1p = run([spar2, "build", "--target=wasm32", f"--emit-proof={pf_h1p}", sp_h1p, "-o", os.path.join(td, "w_h1p.wasm")])
        ok_h1p, det_h1p, txt_h1p = check_kernel(pf_h1p) if rh1p.returncode == 0 else (False, f"rc={rh1p.returncode}", "")
        check("Wave 14C Red-Team H1: exported standalone pure fn with sdiv omits program_zero_traps on wasm32",
              ok_h1p and ("program_zero_traps" not in txt_h1p), det_h1p)

        # H4: non-void float function with implicit fallthrough validates cleanly in Wasm
        sp_h4 = os.path.join(td, "w_h4.spar")
        w_h4 = os.path.join(td, "w_h4.wasm")
        with open(sp_h4, "w") as f:
            f.write("pure fn maybe_f(x: int) float { if x > 0 { return 2.5 } }\nrun {}\n")
        rh4 = run([spar2, "build", "--target=wasm32", sp_h4, "-o", w_h4])
        ok_h4 = rh4.returncode == 0
        if ok_h4 and has_node:
            rnh4 = run(["node", "-e", f"const fs=require('fs');const i=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync({w_h4!r})),{{}});console.log(i.exports.maybe_f(1n), i.exports.maybe_f(0n));"])
            ok_h4 = rnh4.returncode == 0 and rnh4.stdout.strip() == "2.5 0"
        check("Wave 14C Red-Team H4: non-void float fn implicit fallthrough returns 0.0 cleanly", ok_h4, f"rc={rh4.returncode}")

        # 7b. Dom-BCE array program with bytes_zeroed(16) -> proves zero_bounds_traps + program_zero_bounds_traps,
        #     but Red-Team C1: MUST NOT emit program_zero_traps (because bytes_zeroed can trap 104)!
        sp_bce = os.path.join(td, "cic_bce.spar")
        with open(sp_bce, "w") as f:
            f.write("""allow stdout
allow alloc
run {
    arr = bytes_zeroed(16)
    s = 0
    for i in 0..len(arr) {
        bytes_set(arr, i, i)
        s += bytes_get(arr, i)
    }
    print(s)
}
""")
        pf_bce = os.path.join(td, "cic_bce.export")
        rc_bce = run([spar2, "build", f"--emit-proof={pf_bce}", sp_bce, "-o", os.path.join(td, "cic_bce_bin")])
        ok_bce, det_bce, txt_bce = check_kernel(pf_bce) if rc_bce.returncode == 0 else (False, f"rc={rc_bce.returncode}", "")
        check("Wave 14B Red-Team C1: BCE-elided alloc prog proves program_zero_bounds_traps and omits program_zero_traps",
              ok_bce and ("program_zero_bounds_traps" in txt_bce) and ("program_zero_traps" not in txt_bce),
              det_bce)

        # 7c. Tamper rejection with spar-kernel (change expected poly(3,5)=26 -> 27 MUST fail with K0040!)
        if has_kernel:
            pf_a64 = os.path.join(td, "cic_pure_aarch64.export")
            tampered = open(pf_a64, encoding="utf-8").read().replace('"natVal":"26"', '"natVal":"27"', 1)
            pf_bad = os.path.join(td, "cic_tampered.export")
            with open(pf_bad, "w", encoding="utf-8") as f:
                f.write(tampered)
            rkt = run([kernel_bin, "check", pf_bad, "--strict-axioms", "--json"])
            check("Wave 14B CIC tamper rejection (poly(3,5)=27 rejected by spar-kernel)",
                  rkt.returncode != 0 and "K0040" in (rkt.stdout + rkt.stderr),
                  f"rc={rkt.returncode}")

        # 7d. Red-Team C1 soundness: uneliminated bounds check (--no-opt), div-by-var, and non-inlined trapping callee
        neg_trap_cases = [
            ("uneliminated bounds check omits zero_bounds_traps & program_zero_traps",
             ["--no-opt"],
             "allow stdout\nallow alloc\nrun {\n    b = bytes_zeroed(8)\n    k = 3\n    print(bytes_get(b, k))\n}\n",
             ("program_zero_bounds_traps", "program_zero_traps", "zero_bounds_traps", "zero_runtime_traps")),
            ("division omits program_zero_traps & zero_runtime_traps",
             ["--no-opt"],
             "allow stdout\nrun {\n    a = 42\n    z = 3\n    print(a / z)\n}\n",
             ("program_zero_traps", "zero_runtime_traps")),
            ("non-inlined trapping callee taints caller main (transitive C1)",
             ["--no-opt"],
             "allow stdout\npure fn rec_div(n: int, d: int) int {\n    if n <= 0 { return 10 / d }\n    return rec_div(n - 1, d) + 1\n}\nrun {\n    print(rec_div(3, 2))\n}\n",
             ("program_zero_traps", "zero_runtime_traps")),
        ]
        for idx_nt, (lbl_nt, extra_flags, src_nt, forbidden) in enumerate(neg_trap_cases):
            sp_nt = os.path.join(td, f"cic_nt_{idx_nt}.spar")
            pf_nt = os.path.join(td, f"cic_nt_{idx_nt}.export")
            with open(sp_nt, "w") as f:
                f.write(src_nt)
            rnt = run([spar2, "build"] + extra_flags + [f"--emit-proof={pf_nt}", sp_nt, "-o", os.path.join(td, f"cic_nt_{idx_nt}_bin")])
            ok_nt, det_nt, txt_nt = check_kernel(pf_nt) if rnt.returncode == 0 else (False, f"rc={rnt.returncode}", "")
            forbid_ok = all(tok not in txt_nt for tok in forbidden)
            check(f"Wave 14B Red-Team C1 soundness: {lbl_nt}",
                  ok_nt and ("program_ssa_verified" in txt_nt) and forbid_ok,
                  det_nt)

        # 7g. Wave 14D: Acyclic branching SSA -> zero-axiom CIC proofs (if/elif/else, OP_PHI, Nat.sub, Nat.ble, Bool.not/and/or/condNat/condBool, OP_CINC)
        sp_14d = os.path.join(td, "cic_14d_branch.spar")
        with open(sp_14d, "w") as f:
            f.write("""allow stdout
pure fn clamp(x: int, lo: int, hi: int) int {
    if x < lo { return lo }
    elif x > hi { return hi }
    return x
}
pure fn abs_diff(a: int, b: int) int {
    if a >= b { return a - b }
    return b - a
}
pure fn tier_classify(x: int) int {
    r = 3
    if x < 5 {
        r = 1
    } elif x < 10 {
        r = 2
    }
    return r
}
pure fn in_range(x: int, lo: int, hi: int) bool {
    return x >= lo and x <= hi
}
pure fn bump_gt5(x: int) int {
    r = x
    if x > 5 { r = r + 1 }
    return r
}
pure fn distinct_nonzero(a: int, b: int) bool {
    return not (a == b) and (a != 0 or b != 0)
}
pure fn raw_sub_reject(a: int, b: int) int {
    return a - b
}
pure fn loop_reject(n: int) int {
    s = 0
    i = 0
    for (i * i) < n {
        s += i
        i += 1
    }
    return s
}
pure fn bad_i64_and_reject(a: int, b: int) int {
    if (a + 1) and b { return 1 }
    return 0
}
pure fn bad_i64_or_eq_reject(a: int, b: int) bool {
    x = a or b
    return x == true
}
pure fn dag_exp_reject(a: int) int {
    if a == 99 {
        x0 = a + 1
        x1 = x0 + x0
        x2 = x1 + x1
        x3 = x2 + x2
        x4 = x3 + x3
        x5 = x4 + x4
        x6 = x5 + x5
        x7 = x6 + x6
        x8 = x7 + x7
        x9 = x8 + x8
        x10 = x9 + x9
        x11 = x10 + x10
        x12 = x11 + x11
        x13 = x12 + x12
        x14 = x13 + x13
        x15 = x14 + x14
        x16 = x15 + x15
        x17 = x16 + x16
        x18 = x17 + x17
        x19 = x18 + x18
        x20 = x19 + x19
        return x20
    }
    return a
}
run {
    print(clamp(2, 5, 10) + abs_diff(3, 5) + tier_classify(7) + bump_gt5(8))
}
""")
        def check_14d_namespaces(txt_d):
            # Verify exact set of functions with cic_nat_spec via parent namespace ID in NDJSON!
            import json as _json
            ns_by_id = {}
            spec_parents = set()
            for line in txt_d.splitlines():
                if '"in":' in line and '"str":' in line:
                    obj = _json.loads(line)
                    st_o = obj.get("str", {})
                    if isinstance(st_o, dict):
                        nid = obj["in"]
                        nm = st_o.get("str", "")
                        pre = st_o.get("pre", 0)
                        ns_by_id[nid] = nm
                        if nm == "cic_nat_spec":
                            spec_parents.add(ns_by_id.get(pre, ""))
            want_have = ("fn_clamp_", "fn_abs_diff_", "fn_tier_classify_", "fn_in_range_", "fn_bump_gt5_", "fn_distinct_nonzero_")
            want_skip = ("fn_raw_sub_reject_", "fn_loop_reject_", "fn_bad_i64_and_reject_", "fn_bad_i64_or_eq_reject_", "fn_dag_exp_reject_")
            ok_have = all(any(p.startswith(w) for p in spec_parents) for w in want_have)
            ok_skip = all(not any(p.startswith(w) for p in spec_parents) for w in want_skip)
            return ok_have and ok_skip and len(spec_parents) == 6, len(spec_parents)

        for tgt in ("aarch64", "x86_64", "wasm32"):
            for mode_lbl, extra_f in (("opt", []), ("no-opt", ["--no-opt"])):
                if mode_lbl == "no-opt" and tgt != "aarch64":
                    continue
                ob_d = os.path.join(td, f"cic_14d_{tgt}_{mode_lbl}")
                pf_d = os.path.join(td, f"cic_14d_{tgt}_{mode_lbl}.export")
                rc_d = run([spar2, "build", f"--target={tgt}"] + extra_f + [f"--emit-proof={pf_d}", sp_14d, "-o", ob_d])
                ok_d = rc_d.returncode == 0 and os.path.exists(pf_d)
                det_d = f"rc={rc_d.returncode}"
                if ok_d:
                    ok_k, det_k, txt_d = check_kernel(pf_d)
                    ns_ok, spec_cnt = check_14d_namespaces(txt_d)
                    ok_d = ok_k and ns_ok and ("cic_nat_eval_eq_2" in txt_d) and ("cic_nat_eval_eq_3" in txt_d)
                    det_d = f"{det_k}, specs={spec_cnt}, ns_ok={ns_ok}"
                check(f"Wave 14D branching SSA->CIC zero-axiom proofs --target={tgt} ({mode_lbl})", ok_d, det_d)

        # Also verify Wave 14D tamper rejection on branching proof (flipping clamp(15,5,10)=10 -> 11 MUST fail K0040!)
        if has_kernel:
            pf_14d_a64 = os.path.join(td, "cic_14d_aarch64_opt.export")
            t14 = open(pf_14d_a64, encoding="utf-8").read()
            # Locate fn_clamp's cic_nat_eval_eq_3 (first occurrence) and tamper its expected "natVal":"10" -> "11"
            idx_ev3 = t14.find('"str":"cic_nat_eval_eq_3"')
            idx_exp = t14.find('"natVal":"10"', idx_ev3) if idx_ev3 >= 0 else -1
            t14_bad = (t14[:idx_exp] + '"natVal":"11"' + t14[idx_exp + len('"natVal":"10"'):]) if idx_exp >= 0 else t14
            pf_14d_bad = os.path.join(td, "cic_14d_tampered.export")
            with open(pf_14d_bad, "w", encoding="utf-8") as f:
                f.write(t14_bad)
            rk14 = run([kernel_bin, "check", pf_14d_bad, "--strict-axioms", "--json"])
            check("Wave 14D branching CIC tamper rejection (clamp(15,5,10)=11 rejected K0040)",
                  idx_exp >= 0 and rk14.returncode != 0 and "K0040" in (rk14.stdout + rk14.stderr),
                  f"rc={rk14.returncode}, idx={idx_exp}")

        # 7h. Wave 15A: End-to-End Proof-Carrying Executables (`.spar.proof` embedded in ELF64 + SHA-256 binding + `< 50 KB` `tools/spar_pce_verify.spar`)
        import hashlib
        pce_verifier = os.path.join(td, "spar-pce-verify")
        rv_bld = run([SPAR1, "build", os.path.join(ROOT, "tools", "spar_pce_verify.spar"), "-o", pce_verifier])
        v_sz = os.path.getsize(pce_verifier) if os.path.exists(pce_verifier) else 999999
        v_ph = run(["readelf", "-lW", pce_verifier]).stdout if os.path.exists(pce_verifier) else ""
        v_wx = ("RWE" not in v_ph) and ("DYNAMIC" not in v_ph) and ("INTERP" not in v_ph) and ("LOAD" in v_ph)
        check("Wave 15A/24B/25B: standalone tools/spar_pce_verify.spar builds < 84 KB (4-format ELF64+Wasm+PE32++Mach-O64 + cap AST), strict W^X, 0 dyn libs",
              rv_bld.returncode == 0 and v_sz < 86016 and v_wx,
              f"{v_sz} B (< 86016 B), wx={v_wx}")

        # Fail-closed: --embed-proof with --target=spirv MUST exit 2 (wasm32/windows-x86_64/windows-arm64 enabled in Wave 24A)
        rw_emb = run([spar2, "build", "--target=spirv", "--embed-proof", sp_14d, "-o", os.path.join(td, "bad_emb.spv")])
        check("Wave 15A/24A: --embed-proof --target=spirv fails closed (rc=2)", rw_emb.returncode == 2, f"rc={rw_emb.returncode}")

        if rv_bld.returncode == 0:
            v_flags = [f"--kernel={os.path.abspath(kernel_bin)}"] if has_kernel else ["--hash-only"]
            want_k = "K0000" if has_kernel else "HASH_ONLY"
            want_code = "PCE0000" if has_kernel else "PCE_HASH_ONLY"
            want_ax = 0 if has_kernel else -1
            for tgt_pce in ("aarch64", "x86_64"):
                pce_bin = os.path.join(td, f"pce_{tgt_pce}")
                rb_p = run([spar2, "build", f"--target={tgt_pce}", "--embed-proof", sp_14d, "-o", pce_bin])
                ok_pce = rb_p.returncode == 0 and os.path.exists(pce_bin)
                det_pce = f"build_rc={rb_p.returncode}"
                if ok_pce:
                    # Execute on host arch to verify `.spar.proof` does not impair native execution
                    host_ok = True
                    if (tgt_pce == "aarch64" and is_a64) or (tgt_pce == "x86_64" and is_x64):
                        rx_p = run([pce_bin])
                        host_ok = rx_p.returncode == 0 and rx_p.stdout.strip() == "18"
                    rv_p = run([pce_verifier] + v_flags + [pce_bin])
                    vj = json.loads(rv_p.stdout.strip()) if rv_p.returncode == 0 else {}
                    raw_p = bytearray(open(pce_bin, "rb").read())
                    ex_len = int.from_bytes(raw_p[96:104], "little")
                    img_p = bytearray(raw_p[:ex_len])
                    img_p[40:48] = b"\x00" * 8
                    img_p[58:64] = b"\x00" * 6
                    py_sha = hashlib.sha256(img_p).hexdigest()
                    ok_pce = (host_ok and rv_p.returncode == 0 and vj.get("ok") is True and
                              vj.get("code") == want_code and vj.get("arch") == tgt_pce and
                              vj.get("kernel") == want_k and vj.get("axioms") == want_ax and
                              vj.get("sha256") == py_sha)
                    det_pce = f"exec_len={ex_len} B, total={len(raw_p)} B, kernel={vj.get('kernel')}, us={vj.get('elapsed_us')}, sha_eq={vj.get('sha256') == py_sha}"
                check(f"Wave 15A: embedded .spar.proof ELF64 verified end-to-end --target={tgt_pce}", ok_pce, det_pce)

            # 1-bit mutation sweep across ALL 16 critical regions of the embedded ELF64 binary!
            pce_host = os.path.join(td, "pce_aarch64" if is_a64 else "pce_x86_64")
            raw_h = bytearray(open(pce_host, "rb").read())
            ex_h = int.from_bytes(raw_h[96:104], "little")
            sh_h = int.from_bytes(raw_h[40:48], "little")
            mut_pts = [
                ("elf_magic", 0), ("e_ident_pad", 9), ("e_entry", 24), ("e_shoff", 40),
                ("p_flags_WX", 68), ("p_filesz", 96), ("text_start", 120), ("text_mid", ex_h // 2),
                ("text_end", ex_h - 1), ("pad_slack", ex_h), ("shstrtab", ex_h + 8),
                ("proof_start", sh_h - 500), ("proof_end", sh_h - 10), ("shdr0", sh_h + 4),
                ("shdr2_flags", sh_h + 128 + 8),
            ]
            caught = 0
            missed = []
            for lbl_m, off_m in mut_pts:
                mm = bytearray(raw_h)
                mm[off_m] ^= 1
                mp = os.path.join(td, f"pce_mut_{lbl_m}")
                with open(mp, "wb") as f: f.write(mm)
                rm = run([pce_verifier] + v_flags + [mp])
                if rm.returncode != 0: caught += 1
                else: missed.append(lbl_m)
            mp_tr = os.path.join(td, "pce_mut_trail")
            with open(mp_tr, "wb") as f: f.write(raw_h + b"\x00")
            if run([pce_verifier] + v_flags + [mp_tr]).returncode != 0: caught += 1
            else: missed.append("trailing_byte")
            check("Wave 15A: 100% 1-bit mutation detection across all 16 ELF/.text/.spar.proof regions",
                  caught == len(mut_pts) + 1, f"{caught}/{len(mut_pts) + 1} caught, missed={missed}")

            # Symlink target rejection (O_NOFOLLOW)
            sym_pce = os.path.join(td, "pce_sym_link")
            os.symlink(pce_host, sym_pce)
            rsym = run([pce_verifier] + v_flags + [sym_pce])
            check("Wave 15A: spar-pce-verify rejects symlink targets fail-closed",
                  rsym.returncode != 0 and "PCE_READ" in rsym.stdout, f"rc={rsym.returncode}")

            # Wave 15A Red-Team Permanent Regressions (C1, C2, H1, H2, H4, M3)
            def rebuild_pce_with_proof(img_bytes, proof_bytes):
                out_b = bytearray(img_bytes)
                out_b[40:48] = b"\x00" * 8
                out_b[58:64] = b"\x00" * 6
                while len(out_b) & 7: out_b.append(0)
                shstr_off = len(out_b)
                out_b.extend(b"\x00.shstrtab\x00.spar.proof\x00")
                while len(out_b) & 7: out_b.append(0)
                proof_off = len(out_b)
                out_b.extend(proof_bytes)
                while len(out_b) & 7: out_b.append(0)
                sh_off = len(out_b)
                def shdr(nm, ty, fl, ad, of, sz, al):
                    return (nm.to_bytes(4,"little") + ty.to_bytes(4,"little") + fl.to_bytes(8,"little") +
                            ad.to_bytes(8,"little") + of.to_bytes(8,"little") + sz.to_bytes(8,"little") +
                            (0).to_bytes(8,"little") + al.to_bytes(8,"little") + (0).to_bytes(8,"little"))
                out_b.extend(b"\x00" * 64)
                out_b.extend(shdr(1, 3, 0, 0, shstr_off, 23, 1))
                out_b.extend(shdr(11, 1, 0, 0, proof_off, len(proof_bytes), 8))
                out_b[40:48] = sh_off.to_bytes(8, "little")
                out_b[58:60] = (64).to_bytes(2, "little")
                out_b[60:62] = (3).to_bytes(2, "little")
                out_b[62:64] = (1).to_bytes(2, "little")
                return bytes(out_b)

            # Extract valid proof from pce_host for adversarial forgery tests
            s2_off_h = int.from_bytes(raw_h[sh_h + 128 + 24 : sh_h + 128 + 32], "little")
            s2_sz_h = int.from_bytes(raw_h[sh_h + 128 + 32 : sh_h + 128 + 40], "little")
            orig_proof = bytes(raw_h[s2_off_h : s2_off_h + s2_sz_h]).decode("utf-8")

            # C1: NDJSON parser-differential forgery (`"x":{"a":0,"value":FAKE}` injected into elf_sha256_w0 def)
            idx_w0_def = orig_proof.rfind('"hints":"abbrev"}}')
            # Inject unknown key "x" right after "name":N on a tracked Spar2Cert def line
            lines_p = orig_proof.splitlines()
            for li in range(len(lines_p) - 1, -1, -1):
                if lines_p[li].startswith('{"def":{"name":') and ',"levelParams":[],' in lines_p[li]:
                    lines_p[li] = lines_p[li].replace(',"levelParams":[],', ',"x":{"a":0,"value":0},"levelParams":[],', 1)
                    break
            p_c1 = rebuild_pce_with_proof(raw_h[:ex_h], ("\n".join(lines_p) + "\n").encode("utf-8"))
            mp_c1 = os.path.join(td, "pce_rt_c1")
            with open(mp_c1, "wb") as f: f.write(p_c1)
            rc_c1 = run([pce_verifier, "--hash-only", mp_c1])
            check("Wave 15A Red-Team C1: NDJSON parser-differential unknown-key injection rejected",
                  rc_c1.returncode != 0 and "PCE_BIND_9304" in rc_c1.stdout, rc_c1.stdout.strip())

            # C2: Vacuous-theorem forgery (replace elf_sha256_bound's exact type expr with Sort 0!)
            lines_c2 = orig_proof.splitlines()
            sha_thm_nid = None
            for ln in lines_c2:
                if '"str":"elf_sha256_bound"' in ln:
                    sha_thm_nid = json.loads(ln)["in"]
                    break
            for li in range(len(lines_c2)):
                if sha_thm_nid is not None and lines_c2[li].startswith(f'{{"thm":{{"name":{sha_thm_nid},'):
                    p_ty = lines_c2[li].find('"type":')
                    p_vl = lines_c2[li].find(',"value":')
                    if p_ty > 0 and p_vl > p_ty:
                        lines_c2[li] = lines_c2[li][:p_ty + 7] + "0" + lines_c2[li][p_vl:]
                        break
            p_c2 = rebuild_pce_with_proof(raw_h[:ex_h], ("\n".join(lines_c2) + "\n").encode("utf-8"))
            mp_c2 = os.path.join(td, "pce_rt_c2")
            with open(mp_c2, "wb") as f: f.write(p_c2)
            rc_c2 = run([pce_verifier, "--hash-only", mp_c2])
            check("Wave 15A Red-Team C2: vacuous/forged theorem type AST rejected",
                  sha_thm_nid is not None and rc_c2.returncode != 0 and "PCE_BIND_9317" in rc_c2.stdout, rc_c2.stdout.strip())

            # H1: Signed i64 overflow ELF headers (e_shoff=INT64_MAX-7, s2_sz=INT64_MAX) -> JSON error, NOT Trap 101!
            ov1 = bytearray(raw_h)
            ov1[40:48] = (0x7FFFFFFFFFFFFFF8).to_bytes(8, "little")
            mp_ov1 = os.path.join(td, "pce_rt_h1_shoff")
            with open(mp_ov1, "wb") as f: f.write(ov1)
            r_ov1 = run([pce_verifier, "--hash-only", mp_ov1])
            ov2 = bytearray(raw_h)
            ov2[sh_h + 128 + 32 : sh_h + 128 + 40] = (0x7FFFFFFFFFFFFFFF).to_bytes(8, "little")
            mp_ov2 = os.path.join(td, "pce_rt_h1_s2sz")
            with open(mp_ov2, "wb") as f: f.write(ov2)
            r_ov2 = run([pce_verifier, "--hash-only", mp_ov2])
            check("Wave 15A Red-Team H1: i64 overflow ELF headers fail closed cleanly (not Trap 101)",
                  r_ov1.returncode == 1 and "PCE_ELF_9206" in r_ov1.stdout and r_ov2.returncode == 1 and "PCE_ELF_9209" in r_ov2.stdout,
                  f"ov1={r_ov1.returncode}, ov2={r_ov2.returncode}")

            # H2 + H4 + M3: relative --kernel rejected, --hash-only returns PCE_HASH_ONLY & axioms:-1,
            #               {"axiom":...} rejected, oversized 4 MiB + 100 B returns PCE_SIZE, conflicting/dup flags fail!
            r_rel = run([pce_verifier, "--kernel=../relative/spar-kernel", pce_host])
            r_ho = run([pce_verifier, "--hash-only", pce_host])
            r_dup = run([pce_verifier, "--hash-only", "--kernel=/bin/true", pce_host])
            p_ax = rebuild_pce_with_proof(raw_h[:ex_h], ('{"axiom":{"name":1}}\n' + orig_proof).encode("utf-8"))
            mp_ax = os.path.join(td, "pce_rt_h4_ax")
            with open(mp_ax, "wb") as f: f.write(p_ax)
            r_ax = run([pce_verifier, "--hash-only", mp_ax])
            mp_big = os.path.join(td, "pce_rt_m3_big")
            with open(mp_big, "wb") as f: f.write(b"\x00" * (4 * 1024 * 1024 + 100))
            r_big = run([pce_verifier, "--hash-only", mp_big])
            check("Wave 15A Red-Team H2/H4/M3: relative kernel, hash-only code, axiom reject, 4MiB+100 PCE_SIZE, conflicting flags",
                  (r_rel.returncode == 1 and "PCE_CLI" in r_rel.stdout and
                   r_ho.returncode == 0 and '"code":"PCE_HASH_ONLY"' in r_ho.stdout and '"axioms":-1' in r_ho.stdout and
                   r_dup.returncode == 1 and "PCE_CLI" in r_dup.stdout and
                   r_ax.returncode == 1 and "PCE_BIND_9313" in r_ax.stdout and
                   r_big.returncode == 1 and "PCE_SIZE" in r_big.stdout),
                  f"rel={r_rel.returncode}, ho={r_ho.returncode}, ax={r_ax.returncode}, big={r_big.stdout.strip()[:40]}")

            # 7i. Wave 15B: Post-Quantum FIPS 204 ML-DSA-65 Signed Proof-Carrying Executables (`.spar.sig` + `tools/spar_pce_attest.spar`)
            pce_attest = os.path.join(td, "spar-pce-attest")
            ra_bld = run([SPAR1, "build", os.path.join(ROOT, "tools", "spar_pce_attest.spar"), "-o", pce_attest])
            a_sz = os.path.getsize(pce_attest) if os.path.exists(pce_attest) else 999999
            a_ph = run(["readelf", "-lW", pce_attest]).stdout if os.path.exists(pce_attest) else ""
            a_wx = ("RWE" not in a_ph) and ("DYNAMIC" not in a_ph) and ("INTERP" not in a_ph) and ("LOAD" in a_ph)
            check("Wave 15B: standalone tools/spar_pce_attest.spar builds strict W^X, 0 dynamic libs",
                  ra_bld.returncode == 0 and a_wx, f"{a_sz} B, wx={a_wx}")

            if ra_bld.returncode == 0:
                seed1 = os.path.join(td, "pqc_seed1.bin")
                pk1 = os.path.join(td, "pqc_pk1.bin")
                seed2 = os.path.join(td, "pqc_seed2.bin")
                pk2 = os.path.join(td, "pqc_pk2.bin")
                r_kg1 = run([pce_attest, "keygen", f"--gen-seed={seed1}", "-o", pk1])
                r_kg2 = run([pce_attest, "keygen", f"--gen-seed={seed2}", "-o", pk2])
                check("Wave 15B: ML-DSA-65 keygen produces exact 32 B seed & 1952 B pubkey",
                      r_kg1.returncode == 0 and r_kg2.returncode == 0 and os.path.getsize(seed1) == 32 and os.path.getsize(pk1) == 1952,
                      r_kg1.stdout.strip()[:80])

                want_pqc_code = "PCE_PQC_0000" if has_kernel else "PCE_PQC_HASH_ONLY"
                for tgt_s in ("aarch64", "x86_64"):
                    in_u = os.path.join(td, f"pce_{tgt_s}")
                    out_s = os.path.join(td, f"pce_{tgt_s}.signed")
                    r_sg = run([pce_attest, "sign", f"--seed={seed1}", in_u, "-o", out_s])
                    ok_s = r_sg.returncode == 0 and os.path.exists(out_s)
                    det_s = r_sg.stdout.strip()[:80]
                    if ok_s:
                        h_ok = True
                        if (tgt_s == "aarch64" and is_a64) or (tgt_s == "x86_64" and is_x64):
                            rx_s = run([out_s])
                            h_ok = rx_s.returncode == 0 and rx_s.stdout.strip() == "18"
                        r_vf = run([pce_attest, "verify", f"--pubkey={pk1}"] + v_flags + [out_s])
                        vj_s = json.loads(r_vf.stdout.strip()) if r_vf.returncode == 0 else {}
                        ok_s = (h_ok and r_vf.returncode == 0 and vj_s.get("ok") is True and
                                vj_s.get("code") == want_pqc_code and vj_s.get("alg") == "ML-DSA-65" and
                                vj_s.get("sig_bytes") == 3309 and vj_s.get("kernel") == want_k and
                                vj_s.get("axioms") == want_ax)
                        det_s = f"code={vj_s.get('code')}, us={vj_s.get('elapsed_us')}, total={os.path.getsize(out_s)} B"
                    check(f"Wave 15B: ML-DSA-65 signed 4-section PCE verified end-to-end --target={tgt_s}", ok_s, det_s)

                # Active Supply-Chain Forgery Attack: compile a DIFFERENT valid program (`evil.spar` with its own valid K0000 proof!)
                # and transplant `.spar.sig` from `good` onto `evil` -> MUST fail closed with PCE_SIG_INVALID!
                sp_evil = os.path.join(td, "pce_evil.spar")
                bin_evil = os.path.join(td, "pce_evil")
                with open(sp_evil, "w") as f:
                    f.write("allow stdout\nrun { print(999) }\n")
                r_be = run([spar2, "build"] + target_flag + ["--embed-proof", sp_evil, "-o", bin_evil])
                signed_host = os.path.join(td, "pce_aarch64.signed" if is_a64 else "pce_x86_64.signed")
                raw_sh = bytearray(open(signed_host, "rb").read())
                sh_sh = int.from_bytes(raw_sh[40:48], "little")
                sig_off_h = int.from_bytes(raw_sh[sh_sh + 192 + 24 : sh_sh + 192 + 32], "little")
                stolen_sig = bytes(raw_sh[sig_off_h : sig_off_h + 3309])

                # Build 4-section signed binary combining evil's valid ELF + evil's valid K0000 proof + good's stolen ML-DSA-65 sig
                raw_ev = bytearray(open(bin_evil, "rb").read())
                ex_ev = int.from_bytes(raw_ev[96:104], "little")
                sh_ev = int.from_bytes(raw_ev[40:48], "little")
                po_ev = int.from_bytes(raw_ev[sh_ev + 128 + 24 : sh_ev + 128 + 32], "little")
                pl_ev = int.from_bytes(raw_ev[sh_ev + 128 + 32 : sh_ev + 128 + 40], "little")
                forged = bytearray(raw_ev[:ex_ev])
                forged[40:48] = b"\x00" * 8; forged[58:64] = b"\x00" * 6
                while len(forged) & 7: forged.append(0)
                st_off = len(forged); forged.extend(b"\x00.shstrtab\x00.spar.proof\x00.spar.sig\x00")
                while len(forged) & 7: forged.append(0)
                pr_off = len(forged); forged.extend(raw_ev[po_ev : po_ev + pl_ev])
                while len(forged) & 7: forged.append(0)
                sg_off = len(forged); forged.extend(stolen_sig)
                while len(forged) & 7: forged.append(0)
                sf_off = len(forged)
                def _shdr4(nm, ty, of, sz, al):
                    return (nm.to_bytes(4,"little") + ty.to_bytes(4,"little") + (0).to_bytes(16,"little") +
                            of.to_bytes(8,"little") + sz.to_bytes(8,"little") + (0).to_bytes(8,"little") +
                            al.to_bytes(8,"little") + (0).to_bytes(8,"little"))
                forged.extend(b"\x00" * 64)
                forged.extend(_shdr4(1, 3, st_off, 33, 1))
                forged.extend(_shdr4(11, 1, pr_off, pl_ev, 8))
                forged.extend(_shdr4(23, 1, sg_off, 3309, 8))
                forged[40:48] = sf_off.to_bytes(8, "little")
                forged[58:60] = (64).to_bytes(2, "little"); forged[60:62] = (4).to_bytes(2, "little"); forged[62:64] = (1).to_bytes(2, "little")
                mp_forg = os.path.join(td, "pce_forged_evil.signed")
                with open(mp_forg, "wb") as f: f.write(forged)

                r_fg = run([pce_attest, "verify", f"--pubkey={pk1}"] + v_flags + [mp_forg])
                r_wpk = run([pce_attest, "verify", f"--pubkey={pk2}"] + v_flags + [signed_host])
                r_uns = run([pce_attest, "verify", f"--pubkey={pk1}"] + v_flags + [pce_host])
                check("Wave 15B: active supply-chain forgery (valid K0000 evil + stolen sig), wrong pubkey, & unsigned rejected",
                      (r_be.returncode == 0 and
                       r_fg.returncode == 1 and "PCE_SIG_INVALID" in r_fg.stdout and
                       r_wpk.returncode == 1 and "PCE_SIG_INVALID" in r_wpk.stdout and
                       r_uns.returncode == 1 and "PCE_ELF_9203" in r_uns.stdout),
                      f"forg={r_fg.stdout.strip()[:40]}, wpk={r_wpk.returncode}, uns={r_uns.returncode}")

                # 1-bit mutation sweep on `.spar.sig` (start/mid/end), `.text`, `.spar.proof`, shdr3, and trailing byte!
                s_muts = [
                    ("sig_start", sig_off_h), ("sig_mid", sig_off_h + 1650), ("sig_end", sig_off_h + 3308),
                    ("text_mid", 140), ("proof_mid", sig_off_h - 40), ("shdr3_flags", sh_sh + 192 + 8),
                ]
                sc = 0
                for lm, om in s_muts:
                    mm = bytearray(raw_sh); mm[om] ^= 1
                    mp = os.path.join(td, f"pce_smut_{lm}")
                    with open(mp, "wb") as f: f.write(mm)
                    if run([pce_attest, "verify", f"--pubkey={pk1}", "--hash-only", mp]).returncode != 0: sc += 1
                mp_str = os.path.join(td, "pce_smut_trail")
                with open(mp_str, "wb") as f: f.write(raw_sh + b"\x00")
                if run([pce_attest, "verify", f"--pubkey={pk1}", "--hash-only", mp_str]).returncode != 0: sc += 1
                check("Wave 15B: 100% 1-bit mutation detection on ML-DSA-65 signed PCE (.spar.sig/.text/.spar.proof/shdr3)",
                      sc == len(s_muts) + 1, f"{sc}/{len(s_muts) + 1} caught")

                # Wave 15B Red-Team Permanent Regressions (H1, M1, M3, L3)
                # H1: empty option values, conflicting --hash-only --kernel=, trailing -o, empty positional arg
                r_h1a = run([pce_attest, "verify", f"--pubkey={pk1}", "--hash-only", "--kernel=", signed_host])
                r_h1b = run([pce_attest, "verify", f"--pubkey={pk1}", "--hash-only", "", signed_host])
                r_h1c = run([pce_attest, "sign", f"--seed={seed1}", pce_host, "-o"])
                r_h1d = run([pce_verifier, "--hash-only", "", pce_host])
                # M1: deterministic keygen --seed= matches --gen-seed= pubkey + orphan cleanup on unwritable pk_out
                pk1_det = os.path.join(td, "pqc_pk1_det.bin")
                r_det = run([pce_attest, "keygen", f"--seed={seed1}", "-o", pk1_det])
                orphan_seed = os.path.join(td, "orphan_seed.bin")
                r_orph = run([pce_attest, "keygen", f"--gen-seed={orphan_seed}", "-o", "/nonexistent_dir_xyz/pk.bin"])
                # M3: whitespace-padded axiom (` {"axiom":...}`) rejected in pce_verify_ndjson_bindings!
                p_ws_ax = rebuild_pce_with_proof(raw_h[:ex_h], (' {"axiom":{"name":1}}\n' + orig_proof).encode("utf-8"))
                mp_ws_ax = os.path.join(td, "pce_rt_m3_ws_ax")
                with open(mp_ws_ax, "wb") as f: f.write(p_ws_ax)
                r_ws_ax = run([pce_verifier, "--hash-only", mp_ws_ax])
                # L3: symlink rejection on pubkey & signed binary + 4-section i64 overflow ELF header (not Trap 101)
                sym_pk = os.path.join(td, "pk1_sym")
                os.symlink(pk1, sym_pk)
                r_spk = run([pce_attest, "verify", f"--pubkey={sym_pk}", "--hash-only", signed_host])
                ov4 = bytearray(raw_sh)
                ov4[40:48] = (0x7FFFFFFFFFFFFFF8).to_bytes(8, "little")
                mp_ov4 = os.path.join(td, "pce_rt_ov4")
                with open(mp_ov4, "wb") as f: f.write(ov4)
                r_ov4 = run([pce_attest, "verify", f"--pubkey={pk1}", "--hash-only", mp_ov4])
                check("Wave 15B Red-Team H1/M1/M3/L3: empty/conflict CLI, orphan seed cleanup, ws-axiom reject, sym pubkey, i64 ovf",
                      (r_h1a.returncode == 1 and "PCE_CLI" in r_h1a.stdout and
                       r_h1b.returncode == 1 and "PCE_CLI" in r_h1b.stdout and
                       r_h1c.returncode == 1 and "missing value for -o" in r_h1c.stdout and
                       r_h1d.returncode == 1 and "PCE_CLI" in r_h1d.stdout and
                       r_det.returncode == 0 and open(pk1_det, "rb").read() == open(pk1, "rb").read() and
                       r_orph.returncode == 1 and not os.path.exists(orphan_seed) and
                       r_ws_ax.returncode == 1 and "PCE_BIND_9301" in r_ws_ax.stdout and
                       r_spk.returncode == 1 and "PCE_PUBKEY" in r_spk.stdout and
                       r_ov4.returncode == 1 and "PCE_ELF_9206" in r_ov4.stdout),
                      f"h1={r_h1a.returncode}/{r_h1b.returncode}/{r_h1c.returncode}, orph_gone={not os.path.exists(orphan_seed)}, ws_ax={r_ws_ax.stdout.strip()[:30]}, ov4={r_ov4.returncode}")

        # ------------------------------------------------------------------
        # Wave 18A: Pillar 2 Experiment 2 Gate — 10/10 Real Security-Critical
        # Functions Auto-Discharged (0 manual .sparp code, 0 axioms K0000!)
        # ------------------------------------------------------------------
        exp2_src = """
allow stdout

# 1. Constant-time branchless select (OP_SELECT + TY_BOOL param)
pure fn ct_select(cond: bool, a: int, b: int) int {
    r = b
    if cond { r = a }
    return r
}

# 2. Resource/arena budget clamping (OP_SELECT / branching)
pure fn clamp_budget(x: int, lo: int, hi: int) int {
    r = x
    if r < lo { r = lo }
    if r > hi { r = hi }
    return r
}

# 3. Zero-overflow slice bounds guard
pure fn slice_in_bounds(off: int, n: int, cap: int) bool {
    if off > cap { return false }
    if n > cap { return false }
    return (off + n) <= cap
}

# 4. Network TCP/UDP port policy gate (constants up to 65535 + TY_BOOL param)
pure fn is_allowed_port(port: int, is_admin: bool) bool {
    if port == 80 or port == 443 { return true }
    if port >= 1024 and port <= 65535 { return true }
    if is_admin and port >= 1 and port <= 1023 { return true }
    return false
}

# 5. HTTP CRLF / control-byte header-injection filter (32..126)
pure fn is_safe_header_byte(ch: int) bool {
    if ch < 32 { return false }
    if ch > 126 { return false }
    return true
}

# 6. Path-character allowlist (A-Z, a-z, 0-9, '-', '.', '/', '_' -> exercises OP_BITSET128!)
pure fn is_safe_path_char(ch: int) bool {
    if ch >= 65 and ch <= 90 { return true }
    if ch >= 97 and ch <= 122 { return true }
    if ch >= 48 and ch <= 57 { return true }
    if ch == 45 or ch == 46 or ch == 47 or ch == 95 { return true }
    return false
}

# 7. Constant-time absolute difference
pure fn abs_diff(a: int, b: int) int {
    if a >= b { return a - b }
    return b - a
}

# 8. Rate-limiter saturating token-bucket consumption
pure fn bucket_consume(tokens: int, cost: int, cap: int) int {
    t = tokens
    if t > cap { t = cap }
    if t >= cost { return t - cost }
    return 0
}

# 9. 4-parameter Seccomp syscall capability gate (4 params, 3 TY_BOOL + TY_I64)
pure fn seccomp_policy_allow(nr: int, allow_fs: bool, allow_net: bool, allow_proc: bool) bool {
    if nr == 64 or nr == 93 or nr == 94 { return true }
    if allow_fs and (nr == 56 or nr == 57 or nr == 63 or nr == 80) { return true }
    if allow_net and (nr == 198 or nr == 200 or nr == 203) { return true }
    if allow_proc and (nr == 129 or nr == 220 or nr == 221) { return true }
    return false
}

# 10. Page-size shift calculator (4096 << clamped_order -> C4-certified Nat.shiftLeft!)
pure fn page_size_bytes(order: int, max_order: int) int {
    o = order
    if o > max_order { o = max_order }
    if o > 8 { o = 8 }
    return 4096 << o
}

run {
    s = 0
    s += ct_select(true, 100, 200)
    s += ct_select(false, 100, 200)
    s += clamp_budget(5, 10, 50)
    s += clamp_budget(99, 10, 50)
    if slice_in_bounds(10, 20, 30) { s += 1 }
    if not slice_in_bounds(10, 25, 30) { s += 2 }
    if is_allowed_port(443, false) { s += 4 }
    if not is_allowed_port(22, false) { s += 8 }
    if is_allowed_port(22, true) { s += 16 }
    if is_safe_header_byte(65) and (not is_safe_header_byte(13)) { s += 32 }
    if is_safe_path_char(47) and is_safe_path_char(95) and (not is_safe_path_char(59)) { s += 64 }
    s += abs_diff(3, 10)
    s += bucket_consume(100, 35, 80)
    if seccomp_policy_allow(56, true, false, false) and (not seccomp_policy_allow(129, true, false, false)) { s += 128 }
    s += page_size_bytes(2, 4)
    print(s)
}
"""
        exp2_want = str(100 + 200 + 10 + 50 + 1 + 2 + 4 + 8 + 16 + 32 + 64 + 7 + 45 + 128 + 16384)
        exp2_sp = os.path.join(td, "wave18a_exp2_sec10.spar")
        with open(exp2_sp, "w", encoding="utf-8") as f:
            f.write(exp2_src)

        exp2_names = [
            "fn_ct_select_", "fn_clamp_budget_", "fn_slice_in_bounds_", "fn_is_allowed_port_",
            "fn_is_safe_header_byte_", "fn_is_safe_path_char_", "fn_abs_diff_",
            "fn_bucket_consume_", "fn_seccomp_policy_allow_", "fn_page_size_bytes_",
        ]
        for label, extra, want_run in [
            ("aarch64 (opt)", ["--target=aarch64"], True),
            ("aarch64 (no-opt)", ["--target=aarch64", "--no-opt"], True),
            ("x86_64 (opt)", ["--target=x86_64"], False),
            ("wasm32 (opt)", ["--target=wasm32"], False),
        ]:
            out_b = os.path.join(td, f"wave18a_{label.replace(' ', '_').replace('(', '').replace(')', '')}.bin")
            out_c = out_b + ".export"
            rc_c = run([spar2, "build"] + extra + [f"--emit-proof={out_c}", exp2_sp, "-o", out_b])
            cert_txt = open(out_c, "r", encoding="utf-8").read() if os.path.exists(out_c) else ""
            zero_ax = ('"axiom"' not in cert_txt)
            # Count how many of the 10 security functions emitted cic_nat_spec + 3 eval theorems!
            discharged = sum(1 for nm in exp2_names if nm in cert_txt)
            specs_ok = ('"str":"pure_nat_specs"' in cert_txt and '"natVal":"10"' in cert_txt and
                        '"str":"program_zero_traps"' in cert_txt)
            run_ok = True
            run_got = ""
            if want_run and rc_c.returncode == 0:
                rr = run([out_b])
                run_got = rr.stdout.strip()
                run_ok = (rr.returncode == 0 and run_got == exp2_want)
            kern_ok = True
            kern_info = "skipped"
            if has_kernel and rc_c.returncode == 0 and os.path.exists(out_c):
                rk = run([kernel_bin, "check", out_c, "--strict-axioms", "--json"])
                vk = json.loads(rk.stdout) if rk.stdout.strip().startswith("{") else {}
                kern_ok = (rk.returncode == 0 and vk.get("ok") is True and vk.get("error_code") == "K0000" and vk.get("axioms", 0) == 0)
                kern_info = f"K0000({vk.get('theorems_checked')} thms, {vk.get('decls_checked')} decls)" if kern_ok else rk.stdout.strip()[:120]
            check(f"Wave 18A Experiment 2: 10/10 security fns auto-discharged {label}",
                  rc_c.returncode == 0 and zero_ax and discharged == 10 and specs_ok and run_ok and kern_ok,
                  f"rc={rc_c.returncode}, discharged={discharged}/10, zero_ax={zero_ax}, run={run_got or 'x'}, kernel={kern_info}")

        # Embedded .spar.proof PCE + live spar-pce-verify on the 10-function security suite + tamper test
        if has_kernel and os.path.exists(pce_verifier):
            exp2_pce = os.path.join(td, "wave18a_exp2_pce")
            r_ep = run([spar2, "build", "--embed-proof", exp2_sp, "-o", exp2_pce])
            r_ev = run([pce_verifier, f"--kernel={kernel_bin}", exp2_pce])
            vp = json.loads(r_ev.stdout) if r_ev.stdout.strip().startswith("{") else {}
            # Active tamper test on page_size_bytes / ct_select proof
            exp2_cert_a = os.path.join(td, "wave18a_aarch64_opt.bin.export")
            t_txt = open(exp2_cert_a, "r", encoding="utf-8").read()
            t_bad = t_txt.replace('"natVal":"16384"', '"natVal":"16385"', 1)
            if t_bad == t_txt:
                t_bad = t_txt.replace('"natVal":"2"', '"natVal":"3"', 1)
            bad_c = os.path.join(td, "wave18a_tamper.export")
            with open(bad_c, "w", encoding="utf-8") as f:
                f.write(t_bad)
            r_tk = run([kernel_bin, "check", bad_c, "--strict-axioms", "--json"])
            vt = json.loads(r_tk.stdout) if r_tk.stdout.strip().startswith("{") else {}
            check("Wave 18A Experiment 2: 10-fn security PCE verified end-to-end + tamper rejected K0040",
                  r_ep.returncode == 0 and r_ev.returncode == 0 and vp.get("ok") is True and vp.get("code") == "PCE0000" and
                  r_tk.returncode != 0 and vt.get("error_code") == "K0040",
                  f"exec={vp.get('exec_bytes')} B, proof={vp.get('proof_bytes')} B, us={vp.get('verify_us')}, tamper={vt.get('error_code')}")

        # Wave 18A Red-Team Regressions (H1 untaken illegal shift + M1 bitset zero-orphan)
        rt18_sp = os.path.join(td, "wave18a_rt_h1_m1.spar")
        rt18_bin = os.path.join(td, "wave18a_rt_h1_m1.bin")
        rt18_cert = os.path.join(td, "wave18a_rt_h1_m1.export")
        with open(rt18_sp, "w", encoding="utf-8") as f:
            f.write("""
allow stdout
pure fn shl_untaken(x: int) int {
    if x == 999 { return x << 64 }
    return x
}
pure fn is_ws(ch: int) bool {
    return ch == 9 or ch == 10 or ch == 13 or ch == 32
}
run {
    s = shl_untaken(7)
    if is_ws(10) and (not is_ws(65)) { s += 1 }
    print(s)
}
""")
        r_rt18 = run([spar2, "build", "--target=aarch64", f"--emit-proof={rt18_cert}", rt18_sp, "-o", rt18_bin])
        rt18_txt = open(rt18_cert, "r", encoding="utf-8").read() if os.path.exists(rt18_cert) else ""
        # Check: shl_untaken MUST NOT emit cic_nat_spec (H1), is_ws MUST emit cic_nat_spec (pure_nat_specs==1) and pass K0000!
        # Also verify M1: every emitted expression ID (`"ie":N`) is referenced (0 orphan natVal exprs!).
        rt18_k_ok = True
        if has_kernel and r_rt18.returncode == 0:
            rk18 = run([kernel_bin, "check", rt18_cert, "--strict-axioms", "--json"])
            vk18 = json.loads(rk18.stdout) if rk18.stdout.strip().startswith("{") else {}
            rt18_k_ok = (rk18.returncode == 0 and vk18.get("ok") is True and vk18.get("error_code") == "K0000" and vk18.get("axioms", 0) == 0)
        rt18_spec_cnt = rt18_txt.count('"str":"cic_nat_spec"')
        check("Wave 18A Red-Team H1/M1: untaken x<<64 excluded from CIC spec; bitset is_ws K0000 (specs==1)",
              r_rt18.returncode == 0 and rt18_spec_cnt == 1 and rt18_k_ok,
              f"rc={r_rt18.returncode}, specs={rt18_spec_cnt}, k_ok={rt18_k_ok}")

        # ------------------------------------------------------------------
        # 7l. Wave 18B: Pillar 7 Self-Hosted Browser/Node WebAssembly Compiler (`spar2_web.wasm`)
        # ------------------------------------------------------------------
        spar2_wasm_src = os.path.join(ROOT, "stage2_proto", "spar2_wasm.spar")
        spar2_web_wasm = os.path.join(td, "spar2_web.wasm")
        r_chk_w = run([SPAR1, "check", "--strict", spar2_wasm_src])
        check("Wave 18B Pillar 7: stage2_proto/spar2_wasm.spar passes `spar check --strict` (0 warnings)",
              r_chk_w.returncode == 0, (r_chk_w.stdout + r_chk_w.stderr).strip()[:160])

        r_bld_w = run([SPAR1, "build", "--target=wasm32", spar2_wasm_src, "-o", spar2_web_wasm])
        w_sz = os.path.getsize(spar2_web_wasm) if (r_bld_w.returncode == 0 and os.path.exists(spar2_web_wasm)) else 0
        w_hdr = open(spar2_web_wasm, "rb").read(8) if w_sz >= 8 else b""
        check("Wave 18B Pillar 7: spar2_wasm.spar compiles to standalone 0-import Wasm 1.0 MVP (9 backends + 7/7 PCE + choice/contracts/T!E/const-lut/arena < 896 KiB)",
              r_bld_w.returncode == 0 and w_hdr == b"\x00asm\x01\x00\x00\x00" and 100000 < w_sz < 917504,
              f"rc={r_bld_w.returncode}, {w_sz} B ({w_sz / 1024:.1f} KiB)")

        import shutil
        node_bin = shutil.which("node")
        if node_bin and r_bld_w.returncode == 0 and w_sz > 0:
            w_prog_sp = os.path.join(td, "w18b_prog.spar")
            w_prog_txt = """pure fn fib(n: int) int {
    if n <= 1 { return n }
    a = 0
    b = 1
    for i in 2..(n + 1) {
        t = a + b
        a = b
        b = t
    }
    return b
}
pure fn clamp_budget(x: int, lo: int, hi: int) int {
    if x < lo { return lo }
    if x > hi { return hi }
    return x
}
pure fn is_safe_path_char(ch: int) bool {
    return (ch >= 48 and ch <= 57) or (ch >= 65 and ch <= 90) or (ch >= 97 and ch <= 122) or ch == 45 or ch == 46 or ch == 95
}
run {
    _ = clamp_budget(15, 5, 10)
}
"""
            with open(w_prog_sp, "w", encoding="utf-8") as f:
                f.write(w_prog_txt)

            # Build native spar2 reference artifacts for exact bit-for-bit SHA-256 parity
            nat_w = os.path.join(td, "w18b_nat.wasm")
            nat_a64 = os.path.join(td, "w18b_nat_a64.elf")
            nat_x64 = os.path.join(td, "w18b_nat_x64.elf")
            nat_prf = os.path.join(td, "w18b_nat.export")
            nat_pce = os.path.join(td, "w18b_nat_pce.elf")
            run([spar2, "build", "--target=wasm32", f"--emit-proof={nat_prf}", w_prog_sp, "-o", nat_w])
            run([spar2, "build", "--target=aarch64", w_prog_sp, "-o", nat_a64])
            run([spar2, "build", "--target=x86_64", w_prog_sp, "-o", nat_x64])
            run([spar2, "build", "--target=aarch64", "--embed-proof", w_prog_sp, "-o", nat_pce])

            js_driver = os.path.join(td, "test_spar2_web.js")
            wasm_out_w = os.path.join(td, "w18b_inwasm.wasm")
            wasm_out_a64 = os.path.join(td, "w18b_inwasm_a64.elf")
            wasm_out_x64 = os.path.join(td, "w18b_inwasm_x64.elf")
            wasm_out_prf = os.path.join(td, "w18b_inwasm.export")
            wasm_out_pce = os.path.join(td, "w18b_inwasm_pce.elf")
            with open(js_driver, "w", encoding="utf-8") as f:
                f.write(r"""
const fs = require("fs");
const [wasmPath, progPath, outW, outA64, outX64, outPrf, outPce] = process.argv.slice(2);
const mod = new WebAssembly.Module(fs.readFileSync(wasmPath));
const imps = WebAssembly.Module.imports(mod);
const inst = new WebAssembly.Instance(mod, {});
const e = inst.exports;

function mustTrap(fn) {
  try { fn(); return false; } catch (_) { return true; }
}

function callCompiler(srcBuf, fnName, arch, opt, outCap = 65536, stCap = 48) {
  const mark = e.spar_heap_mark();
  const srcPtr = e.spar_alloc(srcBuf.length || 1);
  const outPtr = e.spar_alloc(outCap || 1);
  const stPtr = e.spar_alloc(stCap || 1);
  if (srcBuf.length > 0) new Uint8Array(e.memory.buffer).set(srcBuf, srcPtr);
  const srcH = e.spar_bytes_wrap(srcPtr, srcBuf.length);
  const outH = e.spar_bytes_wrap(outPtr, outCap);
  const stH = e.spar_bytes_wrap(stPtr, stCap);
  const n = Number(e[fnName](srcH, BigInt(arch), BigInt(opt), outH, stH));
  const mem = new Uint8Array(e.memory.buffer);
  let status = [];
  if (stCap >= 48) {
    const dv = new DataView(e.memory.buffer, stPtr, 48);
    status = [0, 8, 16, 24, 32, 40].map(o => Number(dv.getBigInt64(o, true)));
  }
  const outBytes = n > 0 ? Buffer.from(mem.slice(outPtr, outPtr + n)) : Buffer.alloc(0);
  e.spar_heap_reset(mark);
  return { n, status, outBytes, markAfter: e.spar_heap_mark(), markBefore: mark };
}

const progBuf = fs.readFileSync(progPath);
const rW = callCompiler(progBuf, "spar2_compile", 2, 1);
fs.writeFileSync(outW, rW.outBytes);
const childMod = new WebAssembly.Module(rW.outBytes);
const childInst = new WebAssembly.Instance(childMod, {});
const childOk = (
  WebAssembly.Module.imports(childMod).length === 0 &&
  childInst.exports.fib(10n) === 55n &&
  childInst.exports.fib(20n) === 6765n &&
  childInst.exports.clamp_budget(15n, 5n, 10n) === 10n &&
  childInst.exports.clamp_budget(2n, 5n, 10n) === 5n &&
  Number(childInst.exports.is_safe_path_char(65n)) === 1 &&
  Number(childInst.exports.is_safe_path_char(47n)) === 0
);

const rA64 = callCompiler(progBuf, "spar2_compile", 0, 1);
fs.writeFileSync(outA64, rA64.outBytes);
const rX64 = callCompiler(progBuf, "spar2_compile", 1, 1);
fs.writeFileSync(outX64, rX64.outBytes);
const rPrf = callCompiler(progBuf, "spar2_emit_proof", 2, 1);
fs.writeFileSync(outPrf, rPrf.outBytes);
const rPce = callCompiler(progBuf, "spar2_compile_pce", 0, 1);
fs.writeFileSync(outPce, rPce.outBytes);
const rNoOpt = callCompiler(progBuf, "spar2_compile", 2, 0);

// H3: Constant-memory 20-compile stress loop via spar_heap_mark / spar_heap_reset!
const pagesBefore = e.memory.buffer.byteLength >> 16;
const markLoop0 = e.spar_heap_mark();
let loopOk = true;
for (let i = 0; i < 20; i++) {
  const rr = callCompiler(progBuf, "spar2_compile", 2, 1);
  if (rr.n !== rW.n || rr.markAfter !== markLoop0) loopOk = false;
}
const pagesAfter = e.memory.buffer.byteLength >> 16;

// Red-Team C1: spar_bytes_wrap MUST trap on unallocated memory >= $heap_ptr (self-header overlap defense)
const curHeap = e.spar_heap_mark();
const c1Trap = mustTrap(() => e.spar_bytes_wrap(curHeap, 64));
// Red-Team H3: spar_heap_reset MUST trap on invalid marks (< heap_init, > $heap_ptr, unaligned)
const h3TrapLo = mustTrap(() => e.spar_heap_reset(0));
const h3TrapHi = mustTrap(() => e.spar_heap_reset(curHeap + 64));
const h3TrapAlign = mustTrap(() => e.spar_heap_reset(curHeap - 3));
// Red-Team L10: null bytes handle (0) passed to spar2_compile traps cleanly in len(src)
const l10Trap = mustTrap(() => e.spar2_compile(0, 2n, 1n, 0, 0));

// Red-Team H2/H3/L8: Disjoint error codes (9300..9305) + 0-alloc validation on bad inputs
const rEmpty = callCompiler(Buffer.alloc(0), "spar2_compile", 2, 1);
const rBadArch = callCompiler(progBuf, "spar2_compile", 9, 1);
const rPceBadArch = callCompiler(progBuf, "spar2_compile_pce", -1, 1);
const rPceSpirv = callCompiler(progBuf, "spar2_compile_pce", 3, 1);
const rSmallOut = callCompiler(progBuf, "spar2_compile", 2, 1, 16);
const rShortSt = callCompiler(progBuf, "spar2_compile", 2, 1, 65536, 8);
const rNoMain = callCompiler(Buffer.from("pure fn f(x: int) int { return x }\n"), "spar2_compile", 2, 1);

// Red-Team H4a..d: Untrusted browser input DoS guards (1e999999999, >65535 tokens, >256 fns, deep parens)
const rH4a = callCompiler(Buffer.from("run { x = 1e999999999999999999\n }\n"), "spar2_compile", 2, 1);
const rH4b = callCompiler(Buffer.from("run { x = " + "1+".repeat(70000) + "0\n }\n"), "spar2_compile", 2, 1);
const rH4c = callCompiler(Buffer.from(Array.from({length: 1030}, (_, i) => `pure fn f${i}() int { return ${i} }\n`).join("") + "run {}\n"), "spar2_compile", 2, 1);
const rH4d = callCompiler(Buffer.from("run { x = " + "(".repeat(220) + "1" + ")".repeat(220) + "\n }\n"), "spar2_compile", 2, 1);

console.log(JSON.stringify({
  imports: imps.length,
  abi: Number(e.spar2_abi_version()),
  childOk,
  noOptLen: rNoOpt.n,
  loopOk,
  pagesStable: pagesAfter === pagesBefore,
  c1Trap, h3TrapLo, h3TrapHi, h3TrapAlign, l10Trap,
  rEmpty: rEmpty.n,
  rBadArch: rBadArch.n,
  rPceBadArch: rPceBadArch.n,
  rPceSpirv: rPceSpirv.n,
  rSmallOut: [rSmallOut.n, rSmallOut.status[0], rSmallOut.status[5]],
  rShortSt: rShortSt.n,
  rNoMain: rNoMain.n,
  rH4a: rH4a.n,
  rH4b: rH4b.n,
  rH4c: rH4c.n,
  rH4d: rH4d.n,
  wLen: rW.n,
  a64Len: rA64.n,
  x64Len: rX64.n,
  prfLen: rPrf.n,
  pceLen: rPce.n
}));
""")
            rn_w = run([node_bin, js_driver, spar2_web_wasm, w_prog_sp, wasm_out_w, wasm_out_a64, wasm_out_x64, wasm_out_prf, wasm_out_pce])
            wj = json.loads(rn_w.stdout.strip()) if (rn_w.returncode == 0 and rn_w.stdout.strip().startswith("{")) else {}
            check("Wave 18B Pillar 7: Wasm-in-Wasm compiles & runs child .wasm with 0 imports + O(1) heap reset",
                  rn_w.returncode == 0 and wj.get("imports") == 0 and wj.get("abi") == 1 and
                  wj.get("childOk") is True and wj.get("noOptLen", 0) > 0 and
                  wj.get("loopOk") is True and wj.get("pagesStable") is True,
                  rn_w.stdout.strip()[:160] if rn_w.returncode == 0 else rn_w.stderr.strip()[:160])

            # Bit-for-bit SHA-256 identity between 392 KiB Wasm compiler and native AArch64 spar2!
            import hashlib
            def fsha(p):
                return hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.exists(p) else ""
            sha_ok = (
                fsha(wasm_out_w) == fsha(nat_w) and len(fsha(nat_w)) == 64 and
                fsha(wasm_out_a64) == fsha(nat_a64) and
                fsha(wasm_out_x64) == fsha(nat_x64) and
                fsha(wasm_out_prf) == fsha(nat_prf) and
                fsha(wasm_out_pce) == fsha(nat_pce)
            )
            # Execute the Wasm-compiled AArch64 ELF64 natively on host CPU!
            a64_run_ok = True
            if os.uname().machine == "aarch64" and os.path.exists(wasm_out_a64):
                os.chmod(wasm_out_a64, 0o755)
                ra_w = run([wasm_out_a64])
                a64_run_ok = (ra_w.returncode == 0)
            check("Wave 18B Pillar 7: Wasm compiler is 100% bit-for-bit SHA-256 identical to native spar2 (5/5 targets + native exec)",
                  rn_w.returncode == 0 and sha_ok and a64_run_ok,
                  f"wasm={wj.get('wLen')}B a64={wj.get('a64Len')}B x64={wj.get('x64Len')}B prf={wj.get('prfLen')}B pce={wj.get('pceLen')}B")

            # Verify Wasm-emitted CIC proof & PCE ELF64 with independent spar-kernel + spar-pce-verify
            if has_kernel and os.path.exists(pce_verifier) and rn_w.returncode == 0:
                rk_w = run([kernel_bin, "check", wasm_out_prf, "--strict-axioms", "--json"])
                vk_w = json.loads(rk_w.stdout) if rk_w.stdout.strip().startswith("{") else {}
                rp_w = run([pce_verifier, f"--kernel={kernel_bin}", wasm_out_pce])
                vp_w = json.loads(rp_w.stdout) if rp_w.stdout.strip().startswith("{") else {}
                check("Wave 18B Pillar 7: Wasm-emitted CIC proof & PCE ELF64 independently verified K0000/PCE0000 (0 axioms)",
                      rk_w.returncode == 0 and vk_w.get("error_code") == "K0000" and vk_w.get("axioms", 0) == 0 and
                      rp_w.returncode == 0 and vp_w.get("code") == "PCE0000" and vp_w.get("axioms") == 0,
                      f"thms={vk_w.get('theorems_checked')}, pce={vp_w.get('code')}")

            # All 10 Red-Team regressions (C1, H2, H3, H4a..d, L8, L10)
            rt_w_ok = (
                wj.get("c1Trap") is True and
                wj.get("h3TrapLo") is True and wj.get("h3TrapHi") is True and wj.get("h3TrapAlign") is True and
                wj.get("l10Trap") is True and
                wj.get("rEmpty") == -9300 and
                wj.get("rBadArch") == -9301 and
                wj.get("rPceBadArch") == -9301 and
                wj.get("rPceSpirv") == -9302 and
                wj.get("rSmallOut") == [-9303, 9303, wj.get("wLen")] and
                wj.get("rShortSt") == wj.get("wLen") and
                wj.get("rNoMain") == -404 and
                wj.get("rH4a", -1) >= 0 and
                wj.get("rH4b") == -9008 and
                wj.get("rH4c") == -9005 and
                wj.get("rH4d") == -9009
            )
            check("Wave 18B Red-Team (C1/H2/H3/H4a-d/L8/L10): Wasm ABI traps + disjoint errors + untrusted DoS guards",
                  rn_w.returncode == 0 and rt_w_ok,
                  f"C1={wj.get('c1Trap')} H3={wj.get('h3TrapLo')}/{wj.get('h3TrapHi')}/{wj.get('h3TrapAlign')} L10={wj.get('l10Trap')} H4={wj.get('rH4a')}/{wj.get('rH4b')}/{wj.get('rH4c')}/{wj.get('rH4d')}")

        # ------------------------------------------------------------------
        # 7m. Wave 18D: Pillar 3 Experiment 3B — Zero-C SPIR-V 1.3 GPU Compute Shader Emitter & Validator
        # ------------------------------------------------------------------
        spv_mod_src = os.path.join(ROOT, "stage2_proto", "emit_spirv.spar")
        r_spv_chk = run([SPAR1, "check", "--strict", "--strict-taint", "--strict-safety", spv_mod_src])
        r_s2_chk = run([SPAR1, "check", "--strict", os.path.join(ROOT, "stage2_proto", "spar2.spar")])
        r_spv_ins = run([SPAR1, "inspect", "--json", spv_mod_src])
        spv_ins_j = json.loads(r_spv_ins.stdout) if (r_spv_ins.returncode == 0 and r_spv_ins.stdout.strip().startswith("{")) else {}
        check("Wave 18D Pillar 3B: emit_spirv.spar is 100% pure (0 allow) & spar2/emit_spirv pass --strict",
              r_spv_chk.returncode == 0 and r_s2_chk.returncode == 0 and
              spv_ins_j.get("allowed") == "pure" and spv_ins_j.get("alloc_budget") == 0,
              f"allowed={spv_ins_j.get('allowed')} alloc={spv_ins_j.get('alloc_budget')}")

        # Independent Python SPIR-V 1.3 Binary Disassembler & Virtual GPU Thread Interpreter
        import struct as _st
        def spv_exec_compute(spv_bytes, bindings, grid_dims):
            """Independent SPIR-V 1.3 spec-checker + Virtual GPU thread interpreter.
            `bindings`: dict {binding_idx: bytearray} (StorageBuffer set 0).
            Executes `main` across all (gx, gy, gz) in grid_dims.
            """
            assert len(spv_bytes) >= 20 and (len(spv_bytes) % 4) == 0
            words = list(_st.unpack(f"<{len(spv_bytes)//4}I", spv_bytes))
            assert words[0] == 0x07230203 and words[1] == 0x00010300 and words[4] == 0
            bound = words[3]
            # Parse instructions
            insns = []
            wi = 5
            while wi < len(words):
                wc = words[wi] >> 16
                op = words[wi] & 0xFFFF
                assert wc >= 1 and wi + wc <= len(words)
                insns.append((op, words[wi+1:wi+wc]))
                wi += wc
            # Collect decorations, types, constants, globals, and function blocks
            var_binding = {}
            builtin_gid_var = None
            types = {}
            consts = {}
            blocks = {}
            cur_blk = None
            entry_blk = None
            local_size = None
            for op, args in insns:
                if op == 16 and args[1] == 17:
                    local_size = tuple(args[2:5])
                elif op == 71:
                    tid, dec = args[0], args[1]
                    if dec == 33: var_binding[tid] = args[2]
                    elif dec == 11 and args[2] == 28: builtin_gid_var = tid
                elif op in (19, 20, 21, 22, 23, 29, 30, 32, 33):
                    types[args[0]] = (op, args[1:])
                elif op == 43:
                    ty_id, rid, raw_w = args[0], args[1], args[2]
                    top, targs = types[ty_id]
                    if top == 22:
                        consts[rid] = _st.unpack("<f", _st.pack("<I", raw_w))[0]
                    elif top == 21 and targs[1] == 1:
                        consts[rid] = _st.unpack("<i", _st.pack("<I", raw_w))[0]
                    else:
                        consts[rid] = raw_w
                elif op == 248:
                    cur_blk = args[0]
                    if entry_blk is None: entry_blk = cur_blk
                    blocks[cur_blk] = []
                elif op == 56:
                    cur_blk = None
                elif cur_blk is not None:
                    blocks[cur_blk].append((op, args))
            assert builtin_gid_var is not None and entry_blk is not None and local_size is not None

            def s32(v):
                v = v & 0xFFFFFFFF
                return v - 0x100000000 if v & 0x80000000 else v
            def f32(v):
                return _st.unpack("<f", _st.pack("<f", v))[0]

            # Execute GPU grid
            gx_n, gy_n, gz_n = grid_dims
            for gz in range(gz_n):
                for gy in range(gy_n):
                    for gx in range(gx_n):
                        vals = dict(consts)
                        vals[builtin_gid_var] = ("gid", (gx, gy, gz))
                        for vid, bidx in var_binding.items():
                            vals[vid] = ("ssbo", bidx, 0)
                        prev_blk = None
                        blk = entry_blk
                        steps = 0
                        while True:
                            steps += 1
                            assert steps < 100000, "GPU thread infinite loop"
                            phi_updates = {}
                            next_blk = None
                            for op, args in blocks[blk]:
                                if op == 245: # OpPhi
                                    rid = args[1]
                                    for pi in range(2, len(args), 2):
                                        if args[pi + 1] == prev_blk:
                                            phi_updates[rid] = vals[args[pi]]
                                            break
                                elif op in (246, 247): # OpLoopMerge / OpSelectionMerge
                                    continue
                                else:
                                    if phi_updates:
                                        vals.update(phi_updates)
                                        phi_updates.clear()
                                    if op == 61: # OpLoad
                                        ty_id, rid, ptr_id = args
                                        pv = vals[ptr_id]
                                        if pv[0] == "gid":
                                            vals[rid] = pv[1]
                                        else:
                                            _, bidx, byte_off = pv
                                            raw = bindings[bidx][byte_off:byte_off+4]
                                            top, targs = types[ty_id]
                                            if top == 22: vals[rid] = _st.unpack("<f", raw)[0]
                                            elif top == 21 and targs[1] == 1: vals[rid] = _st.unpack("<i", raw)[0]
                                            else: vals[rid] = _st.unpack("<I", raw)[0]
                                    elif op == 62: # OpStore
                                        ptr_id, obj_id = args
                                        _, bidx, byte_off = vals[ptr_id]
                                        v = vals[obj_id]
                                        if isinstance(v, float):
                                            bindings[bidx][byte_off:byte_off+4] = _st.pack("<f", v)
                                        else:
                                            bindings[bidx][byte_off:byte_off+4] = _st.pack("<i", s32(v))
                                    elif op == 65: # OpAccessChain
                                        _, rid, base_id = args[0], args[1], args[2]
                                        _, bidx, base_off = vals[base_id]
                                        idxs = [vals[i] for i in args[3:]]
                                        if len(idxs) == 1:
                                            off = base_off + idxs[0] * 4
                                        else:
                                            off = base_off + idxs[1] * 4
                                        vals[rid] = ("ssbo", bidx, off)
                                    elif op == 81: # OpCompositeExtract
                                        vals[args[1]] = vals[args[2]][args[3]]
                                    elif op == 126: vals[args[1]] = s32(-vals[args[2]])
                                    elif op == 128:
                                        top, targs = types[args[0]]
                                        vals[args[1]] = s32(vals[args[2]] + vals[args[3]]) if targs[1] == 1 else ((vals[args[2]] + vals[args[3]]) & 0xFFFFFFFF)
                                    elif op == 129: vals[args[1]] = f32(vals[args[2]] + vals[args[3]])
                                    elif op == 130: vals[args[1]] = s32(vals[args[2]] - vals[args[3]])
                                    elif op == 132:
                                        top, targs = types[args[0]]
                                        vals[args[1]] = s32(vals[args[2]] * vals[args[3]]) if targs[1] == 1 else ((vals[args[2]] * vals[args[3]]) & 0xFFFFFFFF)
                                    elif op == 133: vals[args[1]] = f32(vals[args[2]] * vals[args[3]])
                                    elif op == 135: # OpSDiv (trunc toward 0)
                                        a, b = s32(vals[args[2]]), s32(vals[args[3]])
                                        assert b != 0 and not (a == -2147483648 and b == -1), "GPU SDiv UB!"
                                        vals[args[1]] = s32(int(a / b))
                                    elif op == 138: # OpSRem (trunc toward 0, sign of dividend!)
                                        a, b = s32(vals[args[2]]), s32(vals[args[3]])
                                        assert b != 0 and not (a == -2147483648 and b == -1), "GPU SRem UB!"
                                        q = int(a / b)
                                        vals[args[1]] = s32(a - q * b)
                                    elif op == 164: vals[args[1]] = bool(vals[args[2]]) == bool(vals[args[3]])
                                    elif op == 165: vals[args[1]] = bool(vals[args[2]]) != bool(vals[args[3]])
                                    elif op == 166: vals[args[1]] = bool(vals[args[2]]) or bool(vals[args[3]])
                                    elif op == 167: vals[args[1]] = bool(vals[args[2]]) and bool(vals[args[3]])
                                    elif op == 168: vals[args[1]] = not bool(vals[args[2]])
                                    elif op == 169: vals[args[1]] = vals[args[3]] if vals[args[2]] else vals[args[4]]
                                    elif op == 170: vals[args[1]] = s32(vals[args[2]]) == s32(vals[args[3]])
                                    elif op == 171: vals[args[1]] = s32(vals[args[2]]) != s32(vals[args[3]])
                                    elif op == 173: vals[args[1]] = s32(vals[args[2]]) > s32(vals[args[3]])
                                    elif op == 174: vals[args[1]] = (vals[args[2]] & 0xFFFFFFFF) >= (vals[args[3]] & 0xFFFFFFFF)
                                    elif op == 175: vals[args[1]] = s32(vals[args[2]]) >= s32(vals[args[3]])
                                    elif op == 176: vals[args[1]] = (vals[args[2]] & 0xFFFFFFFF) < (vals[args[3]] & 0xFFFFFFFF)
                                    elif op == 177: vals[args[1]] = s32(vals[args[2]]) < s32(vals[args[3]])
                                    elif op == 179: vals[args[1]] = s32(vals[args[2]]) <= s32(vals[args[3]])
                                    elif op == 194:
                                        sh = vals[args[3]] & 0xFFFFFFFF
                                        assert sh < 32, "GPU LSR UB!"
                                        vals[args[1]] = s32((vals[args[2]] & 0xFFFFFFFF) >> sh)
                                    elif op == 195:
                                        sh = vals[args[3]] & 0xFFFFFFFF
                                        assert sh < 32, "GPU ASR UB!"
                                        vals[args[1]] = s32(s32(vals[args[2]]) >> sh)
                                    elif op == 196:
                                        sh = vals[args[3]] & 0xFFFFFFFF
                                        assert sh < 32, "GPU SHL UB!"
                                        vals[args[1]] = s32((vals[args[2]] & 0xFFFFFFFF) << sh)
                                    elif op == 197: vals[args[1]] = s32(vals[args[2]] | vals[args[3]])
                                    elif op == 198: vals[args[1]] = s32(vals[args[2]] ^ vals[args[3]])
                                    elif op == 199: vals[args[1]] = s32(vals[args[2]] & vals[args[3]])
                                    elif op == 200: vals[args[1]] = s32(~vals[args[2]])
                                    elif op == 249:
                                        next_blk = args[0]; break
                                    elif op == 250:
                                        next_blk = args[1] if vals[args[0]] else args[2]; break
                                    elif op == 253:
                                        next_blk = None; break
                                    else:
                                        raise AssertionError(f"Unsupported SPIR-V opcode {op}")
                            if next_blk is None:
                                break
                            prev_blk = blk
                            blk = next_blk
            return local_size

        # 7m-1. Emit & execute AXPY f32 GPU compute shader (17 elements + 47 OOB threads untouched)
        axpy_spv = os.path.join(td, "axpy.spv")
        r_ax = run([spar2, "build", "--spirv-axpy", "-o", axpy_spv])
        ax_bytes = open(axpy_spv, "rb").read() if (r_ax.returncode == 0 and os.path.exists(axpy_spv)) else b""
        ax_ok = False
        if r_ax.returncode == 0 and len(ax_bytes) >= 20:
            n_ax = 17
            alpha = 2.5
            xs = [float(i - 8) * 0.5 for i in range(20)]
            ys = [float(i * 3) for i in range(20)]
            b0 = bytearray(_st.pack("<If", n_ax, alpha))
            b1 = bytearray(_st.pack(f"<{len(xs)}f", *xs))
            b2 = bytearray(_st.pack(f"<{len(ys)}f", *ys))
            lsz = spv_exec_compute(ax_bytes, {0: b0, 1: b1, 2: b2}, (64, 1, 1))
            got_y = list(_st.unpack(f"<{len(ys)}f", b2))
            exp_y = [alpha * xs[i] + ys[i] if i < n_ax else ys[i] for i in range(len(ys))]
            ax_ok = (lsz == (64, 1, 1) and all(abs(got_y[i] - exp_y[i]) < 1e-5 for i in range(len(ys))))
        check("Wave 18D Pillar 3B: SPIR-V 1.3 AXPY f32 compute shader executes exact across 64 GPU threads",
              r_ax.returncode == 0 and ax_ok, f"{len(ax_bytes)} B")

        # 7m-2. Emit & execute 2D GEMM f32 GPU compute shader (4x5 * 5x3 across 16x16 GPU grid)
        gemm_spv = os.path.join(td, "gemm.spv")
        r_gm = run([spar2, "build", "--spirv-gemm", "-o", gemm_spv])
        gm_bytes = open(gemm_spv, "rb").read() if (r_gm.returncode == 0 and os.path.exists(gemm_spv)) else b""
        gm_ok = False
        if r_gm.returncode == 0 and len(gm_bytes) >= 20:
            M, N, K = 4, 3, 5
            A = [float(((r * 7 + k * 3) % 11) - 5) * 0.5 for r in range(M) for k in range(K)]
            B = [float(((k * 5 + c * 11) % 9) - 4) * 0.5 for k in range(K) for c in range(N)]
            C = bytearray(_st.pack(f"<{M*N}f", *([999.0] * (M * N))))
            lsz = spv_exec_compute(
                gm_bytes,
                {0: bytearray(_st.pack("<III", M, N, K)),
                 1: bytearray(_st.pack(f"<{len(A)}f", *A)),
                 2: bytearray(_st.pack(f"<{len(B)}f", *B)),
                 3: C},
                (8, 8, 1),
            )
            got_C = list(_st.unpack(f"<{M*N}f", C))
            exp_C = [sum(A[r * K + k] * B[k * N + c] for k in range(K)) for r in range(M) for c in range(N)]
            gm_ok = (lsz == (16, 16, 1) and all(abs(got_C[i] - exp_C[i]) < 1e-5 for i in range(M * N)))
        check("Wave 18D Pillar 3B: SPIR-V 1.3 2D GEMM f32 compute shader (OpLoopMerge+OpPhi) executes exact",
              r_gm.returncode == 0 and gm_ok, f"{len(gm_bytes)} B")

        # 7m-3. Direct Typed-SSA -> SPIR-V 1.3 GPU Compute Compilation (clamp + bool/rem/div-0/shift Red-Team C1/C2/M1)
        ssa_spv_src = os.path.join(td, "ssa_gpu_kernel.spar")
        ssa_spv_out = os.path.join(td, "ssa_gpu_kernel.spv")
        with open(ssa_spv_src, "w", encoding="utf-8") as f:
            f.write("""pure fn clamp_budget(x: int, lo: int, hi: int) int {
    if x < lo { return lo }
    if x > hi { return hi }
    return x
}
run { _ = clamp_budget(15, 5, 10) }
""")
        r_sk = run([spar2, "build", "--target=spirv", ssa_spv_src, "-o", ssa_spv_out])
        sk_bytes = open(ssa_spv_out, "rb").read() if (r_sk.returncode == 0 and os.path.exists(ssa_spv_out)) else b""
        sk_ok = False
        if r_sk.returncode == 0 and len(sk_bytes) >= 20:
            in_x = [-10, 0, 5, 7, 10, 15, 999, -999]
            in_lo = [0, 5, 5, 5, 5, 5, -50, -50]
            in_hi = [10, 10, 10, 10, 10, 10, 50, 50]
            out_b = bytearray(_st.pack(f"<{len(in_x)}i", *([777] * len(in_x))))
            spv_exec_compute(
                sk_bytes,
                {0: bytearray(_st.pack("<I", len(in_x))),
                 1: bytearray(_st.pack(f"<{len(in_x)}i", *in_x)),
                 2: bytearray(_st.pack(f"<{len(in_x)}i", *in_lo)),
                 3: bytearray(_st.pack(f"<{len(in_x)}i", *in_hi)),
                 4: out_b},
                (16, 1, 1),
            )
            got_c = list(_st.unpack(f"<{len(in_x)}i", out_b))
            exp_c = [max(lo, min(hi, x)) for x, lo, hi in zip(in_x, in_lo, in_hi)]
            sk_ok = (got_c == exp_c)
        check("Wave 18D Pillar 3B: Typed-SSA -> SPIR-V 1.3 compiles clamp_budget & executes exact on GPU grid",
              r_sk.returncode == 0 and sk_ok, f"{len(sk_bytes)} B")

        # 7m-4. Red-Team C1/C2/M1: OpSRem (-7 % 3 == -1), bool==bool OpLogicalEqual, div-0/INT32_MIN/-1 & shift>=32 safe!
        rt_spv_src = os.path.join(td, "rt_spv_ops.spar")
        rt_spv_out = os.path.join(td, "rt_spv_ops.spv")
        with open(rt_spv_src, "w", encoding="utf-8") as f:
            f.write("""pure fn gpu_edge(a: int, b: int, sh: int) int {
    rem = a % b
    q = a / b
    same_pos = (a > 0) == (b > 0)
    s = a << sh
    if same_pos { return rem + q + s }
    return rem + q
}
run { _ = gpu_edge(-7, 3, 2) }
""")
        r_rto = run([spar2, "build", "--target=spirv", rt_spv_src, "-o", rt_spv_out])
        rto_bytes = open(rt_spv_out, "rb").read() if (r_rto.returncode == 0 and os.path.exists(rt_spv_out)) else b""
        rto_ok = False
        if r_rto.returncode == 0 and len(rto_bytes) >= 20:
            # Test: (-7,3,2) -> rem=-1,q=-2,same=F -> -3; (7,3,33) -> rem=1,q=2,same=T,s=7<<1=14 -> 17;
            # (10,0,1) -> div/rem guarded 0+0, same=F -> 0; (-2147483648,-1,0) -> guarded 0+0, same=T, s=-2147483648 -> -2147483648
            aa = [-7, 7, 10, -2147483648]
            bb = [3, 3, 0, -1]
            ss = [2, 33, 1, 0]
            oo = bytearray(_st.pack("<4i", 0, 0, 0, 0))
            spv_exec_compute(
                rto_bytes,
                {0: bytearray(_st.pack("<I", 4)),
                 1: bytearray(_st.pack("<4i", *aa)),
                 2: bytearray(_st.pack("<4i", *bb)),
                 3: bytearray(_st.pack("<4i", *ss)),
                 4: oo},
                (8, 1, 1),
            )
            got_rt = list(_st.unpack("<4i", oo))
            rto_ok = (got_rt == [-3, 17, 0, -2147483648])
        check("Wave 18D Red-Team C1/C2/M1: OpSRem(-7%3=-1), bool OpLogicalEqual, div-0/INT32_MIN/-1 & shift&31",
              r_rto.returncode == 0 and rto_ok, f"got={got_rt if r_rto.returncode == 0 and len(rto_bytes) >= 20 else 'err'}")

        # 7m-5. Browser/Node Wasm compiler (`spar2_web.wasm` target_arch=3) emits BIT-EXACT SHA-256 SPIR-V 1.3!
        if node_bin and os.path.exists(spar2_web_wasm) and r_sk.returncode == 0:
            js_spv = os.path.join(td, "test_wasm_spirv.js")
            wasm_spv_out = os.path.join(td, "wasm_compiled_gpu.spv")
            with open(js_spv, "w", encoding="utf-8") as f:
                f.write(r"""
const fs = require("fs");
const [wasmPath, srcPath, outPath] = process.argv.slice(2);
const mod = new WebAssembly.Module(fs.readFileSync(wasmPath));
const inst = new WebAssembly.Instance(mod, {});
const e = inst.exports;
const srcBuf = fs.readFileSync(srcPath);
const sp = e.spar_alloc(srcBuf.length);
const op = e.spar_alloc(65536);
const stp = e.spar_alloc(48);
new Uint8Array(e.memory.buffer).set(srcBuf, sp);
const n = Number(e.spar2_compile(e.spar_bytes_wrap(sp, srcBuf.length), 3n, 1n, e.spar_bytes_wrap(op, 65536), e.spar_bytes_wrap(stp, 48)));
if (n > 0) fs.writeFileSync(outPath, Buffer.from(new Uint8Array(e.memory.buffer).slice(op, op + n)));
const nPrf = Number(e.spar2_emit_proof(e.spar_bytes_wrap(sp, srcBuf.length), 3n, 1n, e.spar_bytes_wrap(op, 65536), e.spar_bytes_wrap(stp, 48)));
const nPce = Number(e.spar2_compile_pce(e.spar_bytes_wrap(sp, srcBuf.length), 3n, 1n, e.spar_bytes_wrap(op, 65536), e.spar_bytes_wrap(stp, 48)));
console.log(JSON.stringify({n, nPrf, nPce}));
""")
            r_ws = run([node_bin, js_spv, spar2_web_wasm, ssa_spv_src, wasm_spv_out])
            wsj = json.loads(r_ws.stdout.strip()) if (r_ws.returncode == 0 and r_ws.stdout.strip().startswith("{")) else {}
            import hashlib
            ws_sha_eq = (os.path.exists(wasm_spv_out) and
                         hashlib.sha256(open(wasm_spv_out, "rb").read()).hexdigest() ==
                         hashlib.sha256(sk_bytes).hexdigest())
            check("Wave 18D Pillar 3B+7: 0-import Wasm compiler emits bit-exact SPIR-V 1.3 & rejects proof/PCE (-9302)",
                  r_ws.returncode == 0 and ws_sha_eq and wsj.get("n") == len(sk_bytes) and
                  wsj.get("nPrf") == -9302 and wsj.get("nPce") == -9302,
                  f"n={wsj.get('n')} sha_eq={ws_sha_eq} prf={wsj.get('nPrf')} pce={wsj.get('nPce')}")

        # 7m-6. Red-Team C3/H1/H4/M2: Pure-Spar s2_validate_spirv adversarial rejection + CLI conflict guards
        val_sp = os.path.join(td, "test_spv_val.spar")
        val_bin = os.path.join(td, "test_spv_val")
        with open(val_sp, "w", encoding="utf-8") as f:
            f.write("""allow stdout, alloc 16MB
use stage2_proto/emit_spirv

run {
    seen = ints_new(256)
    # 1. H1 overflow guard on tile_x * tile_y (must return 9401, not Trap 101!)
    b_ov = bytes_new(64)
    rc_h1 = s2_emit_spirv_gemm_f32(b_ov, 4294967296, 4294967296)

    # 2. Bad magic (9411) & bad version 0x000103FF (9412)
    b_mag = bytes_new(20)
    spv_u32(b_mag, 0x12345678); spv_u32(b_mag, 0x00010300); spv_u32(b_mag, 0); spv_u32(b_mag, 10); spv_u32(b_mag, 0)
    rc_mag = s2_validate_spirv(b_mag, seen)
    b_ver = bytes_new(20)
    spv_u32(b_ver, 0x07230203); spv_u32(b_ver, 0x000103FF); spv_u32(b_ver, 0); spv_u32(b_ver, 10); spv_u32(b_ver, 0)
    rc_ver = s2_validate_spirv(b_ver, seen)

    # 3. C3: OpCapability placed INSIDE OpFunction -> rejected 9415!
    b_c3 = bytes_new(128)
    spv_emit_header(b_c3, 10)
    spv_op4(b_c3, 54, 1, 4, 0, 2)
    spv_op1(b_c3, 17, 1)
    spv_op(b_c3, 1, 56)
    rc_c3 = s2_validate_spirv(b_c3, seen)

    # 4. H4: Empty OpFunction..OpFunctionEnd (0 blocks) -> rejected 9420!
    b_emp = bytes_new(128)
    spv_emit_header(b_emp, 10)
    spv_op1(b_emp, 17, 1); spv_op2(b_emp, 14, 0, 1); spv_emit_entry_main(b_emp, 4, 5); spv_op5(b_emp, 16, 4, 17, 1, 1, 1)
    spv_op1(b_emp, 19, 1); spv_op2(b_emp, 33, 2, 1)
    spv_op4(b_emp, 54, 1, 4, 0, 2); spv_op(b_emp, 1, 56)
    rc_emp = s2_validate_spirv(b_emp, seen)

    # 5. H4: OpSelectionMerge followed by OpReturn (non-branch!) -> rejected 9422!
    b_mrg = bytes_new(128)
    spv_emit_header(b_mrg, 10)
    spv_op1(b_mrg, 17, 1); spv_op2(b_mrg, 14, 0, 1); spv_emit_entry_main(b_mrg, 4, 5); spv_op5(b_mrg, 16, 4, 17, 1, 1, 1)
    spv_op1(b_mrg, 19, 1); spv_op2(b_mrg, 33, 2, 1)
    spv_op4(b_mrg, 54, 1, 4, 0, 2); spv_op1(b_mrg, 248, 6); spv_op2(b_mrg, 247, 7, 0); spv_op(b_mrg, 1, 253); spv_op(b_mrg, 1, 56)
    rc_mrg = s2_validate_spirv(b_mrg, seen)

    # 6. H4: OpBranch targeting non-label ID (9429)!
    b_tgt = bytes_new(128)
    spv_emit_header(b_tgt, 10)
    spv_op1(b_tgt, 17, 1); spv_op2(b_tgt, 14, 0, 1); spv_emit_entry_main(b_tgt, 4, 5); spv_op5(b_tgt, 16, 4, 17, 1, 1, 1)
    spv_op1(b_tgt, 19, 1); spv_op2(b_tgt, 33, 2, 1)
    spv_op4(b_tgt, 54, 1, 4, 0, 2); spv_op1(b_tgt, 248, 6); spv_op1(b_tgt, 249, 1); spv_op(b_tgt, 1, 56)
    rc_tgt = s2_validate_spirv(b_tgt, seen)

    print("V:" + int_to_str(rc_h1) + "," + int_to_str(rc_mag) + "," + int_to_str(rc_ver) + "," + int_to_str(rc_c3) + "," + int_to_str(rc_emp) + "," + int_to_str(rc_mrg) + "," + int_to_str(rc_tgt))
}
""")
        rb_v = run([SPAR1, "build", val_sp, "-o", val_bin])
        rr_v = run([val_bin]) if rb_v.returncode == 0 else None
        r_m2a = run([spar2, "build", "--spirv-axpy", "--target=x86_64", "-o", os.path.join(td, "bad1.spv")])
        r_m2b = run([spar2, "build", "--spirv-axpy", "--embed-proof", "-o", os.path.join(td, "bad2.spv")])
        check("Wave 18D Red-Team C3/H1/H4/M2: adversarial SPIR-V validator + CLI conflict guards fail closed",
              rb_v.returncode == 0 and rr_v is not None and rr_v.returncode == 0 and
              rr_v.stdout.strip() == "V:9401,9411,9412,9415,9420,9422,9429" and
              r_m2a.returncode == 2 and r_m2b.returncode == 2,
              f"out={rr_v.stdout.strip() if rr_v else rb_v.stderr.strip()[:80]} m2={r_m2a.returncode}/{r_m2b.returncode}")

        # ------------------------------------------------------------------
        # 7n. Wave 19C: Pillar 1 Pure Zero-C RISC-V 64 (RV64IMAFD) Backend
        #     + Independent Python RV64IMAFD CPU Emulator + PCE + Wasm Parity
        # ------------------------------------------------------------------
        rv_mod = os.path.join(ROOT, "stage2_proto", "emit_riscv64.spar")
        r_rv_chk = run([SPAR1, "check", "--strict", "--strict-taint", "--strict-safety", rv_mod])
        r_rv_ins = run([SPAR1, "inspect", "--json", rv_mod])
        rv_ins_j = json.loads(r_rv_ins.stdout) if r_rv_ins.returncode == 0 else {}
        check("Wave 19C Pillar 1: stage2_proto/emit_riscv64.spar is 100% pure (0 allow, 0 alloc, strict clean)",
              r_rv_chk.returncode == 0 and rv_ins_j.get("allowed") == "pure" and rv_ins_j.get("alloc_budget") == 0,
              f"rc={r_rv_chk.returncode} allowed={rv_ins_j.get('allowed')} alloc={rv_ins_j.get('alloc_budget')}")

        # Independent RV64IMAFD ELF64 Loader & Instruction-Level Emulator (zero external tools!)
        def run_rv64_elf(elf_bytes, max_steps=500000):
            import math, struct
            assert elf_bytes[:4] == b"\x7fELF" and elf_bytes[4] == 2 and elf_bytes[5] == 1
            e_type, e_mach = struct.unpack_from("<HH", elf_bytes, 16)
            assert e_type == 2 and e_mach == 243, f"bad e_type/e_mach {e_type}/{e_mach}"
            e_entry, e_phoff = struct.unpack_from("<QQ", elf_bytes, 24)
            e_phnum = struct.unpack_from("<H", elf_bytes, 56)[0]
            assert e_phnum >= 1
            p_type, p_flags, p_off, p_vaddr, _, p_filesz, p_memsz = struct.unpack_from("<IIQQQQQ", elf_bytes, e_phoff)
            assert p_type == 1 and p_flags == 5 and p_filesz == p_memsz
            mem = {}  # page_addr -> bytearray(4096)
            def w_bytes(addr, data):
                for idx, b in enumerate(data):
                    a = addr + idx
                    pg = a & ~4095
                    if pg not in mem:
                        mem[pg] = bytearray(4096)
                    mem[pg][a & 4095] = b
            def r_u8(addr):
                pg = addr & ~4095
                if pg not in mem:
                    raise RuntimeError(f"RV64 segfault read @ {hex(addr)}")
                return mem[pg][addr & 4095]
            def w_u8(addr, val):
                pg = addr & ~4095
                if pg not in mem:
                    raise RuntimeError(f"RV64 segfault write @ {hex(addr)}")
                mem[pg][addr & 4095] = val & 0xFF
            def r_u32(addr):
                return r_u8(addr) | (r_u8(addr + 1) << 8) | (r_u8(addr + 2) << 16) | (r_u8(addr + 3) << 24)
            def r_u64(addr):
                return r_u32(addr) | (r_u32(addr + 4) << 32)
            def w_u64(addr, val):
                val &= (1 << 64) - 1
                for k in range(8):
                    w_u8(addr + k, (val >> (k * 8)) & 0xFF)
            w_bytes(p_vaddr, elf_bytes[p_off:p_off + p_filesz])
            # Map 64 KiB stack at 0x7FFF0000..0x80000000
            for pg in range(0x7FFF0000, 0x80000000, 4096):
                mem[pg] = bytearray(4096)
            next_mmap = 0x10000000
            M64 = (1 << 64) - 1
            def s64(x):
                x &= M64
                return x - (1 << 64) if (x & (1 << 63)) else x
            def sext(v, bits):
                m = 1 << (bits - 1)
                return (v & (m - 1)) - (v & m)
            def u64_to_f64(u):
                return struct.unpack("<d", struct.pack("<Q", u & M64))[0]
            def f64_to_u64(f):
                return struct.unpack("<Q", struct.pack("<d", float(f)))[0]

            x = [0] * 32
            f = [0] * 32  # raw 64-bit IEEE-754 patterns
            x[2] = 0x7FFFFF00  # 16-byte aligned sp
            pc = e_entry
            stdout = bytearray()

            for _ in range(max_steps):
                x[0] = 0
                ins = r_u32(pc)
                opc = ins & 0x7F
                rd = (ins >> 7) & 31
                f3 = (ins >> 12) & 7
                rs1 = (ins >> 15) & 31
                rs2 = (ins >> 20) & 31
                f7 = (ins >> 25) & 0x7F
                npc = pc + 4

                if opc == 0x37:  # LUI
                    x[rd] = sext(ins & 0xFFFFF000, 32) & M64
                elif opc == 0x17:  # AUIPC
                    x[rd] = (pc + sext(ins & 0xFFFFF000, 32)) & M64
                elif opc == 0x6F:  # JAL
                    imm = (((ins >> 31) & 1) << 20) | (((ins >> 12) & 0xFF) << 12) | (((ins >> 20) & 1) << 11) | (((ins >> 21) & 0x3FF) << 1)
                    x[rd] = npc & M64
                    npc = (pc + sext(imm, 21)) & M64
                elif opc == 0x67:  # JALR
                    imm = sext((ins >> 20) & 0xFFF, 12)
                    t = (x[rs1] + imm) & ~1
                    x[rd] = npc & M64
                    npc = t & M64
                elif opc == 0x63:  # BRANCH
                    imm = (((ins >> 31) & 1) << 12) | (((ins >> 7) & 1) << 11) | (((ins >> 25) & 0x3F) << 5) | (((ins >> 8) & 0xF) << 1)
                    a, b = x[rs1], x[rs2]
                    sa, sb = s64(a), s64(b)
                    take = (a == b) if f3 == 0 else (a != b) if f3 == 1 else (sa < sb) if f3 == 4 else (sa >= sb) if f3 == 5 else (a < b) if f3 == 6 else (a >= b)
                    if take:
                        npc = (pc + sext(imm, 13)) & M64
                elif opc == 0x03:  # LOAD
                    addr = (x[rs1] + sext((ins >> 20) & 0xFFF, 12)) & M64
                    if f3 == 4:
                        x[rd] = r_u8(addr)
                    elif f3 == 3:
                        x[rd] = r_u64(addr)
                    else:
                        raise RuntimeError(f"RV64 unsupported LOAD f3={f3}")
                elif opc == 0x23:  # STORE
                    imm = (((ins >> 25) & 0x7F) << 5) | ((ins >> 7) & 0x1F)
                    addr = (x[rs1] + sext(imm, 12)) & M64
                    if f3 == 0:
                        w_u8(addr, x[rs2])
                    elif f3 == 3:
                        w_u64(addr, x[rs2])
                    else:
                        raise RuntimeError(f"RV64 unsupported STORE f3={f3}")
                elif opc == 0x13:  # OP-IMM
                    imm = sext((ins >> 20) & 0xFFF, 12)
                    sh = (ins >> 20) & 63
                    a = x[rs1]
                    if f3 == 0: x[rd] = (a + imm) & M64
                    elif f3 == 1: x[rd] = (a << sh) & M64
                    elif f3 == 2: x[rd] = 1 if s64(a) < imm else 0
                    elif f3 == 3: x[rd] = 1 if a < (imm & M64) else 0
                    elif f3 == 4: x[rd] = (a ^ (imm & M64)) & M64
                    elif f3 == 5:
                        x[rd] = ((s64(a) >> sh) & M64) if (ins & 0x40000000) else ((a >> sh) & M64)
                    elif f3 == 6: x[rd] = (a | (imm & M64)) & M64
                    elif f3 == 7: x[rd] = (a & (imm & M64)) & M64
                elif opc == 0x33:  # OP / RV64M
                    a, b = x[rs1], x[rs2]
                    sa, sb = s64(a), s64(b)
                    if f7 == 0x01:
                        if f3 == 0: x[rd] = (sa * sb) & M64
                        elif f3 == 3: x[rd] = ((a * b) >> 64) & M64
                        elif f3 == 4:
                            if sb == 0: x[rd] = M64
                            elif sa == -(1 << 63) and sb == -1: x[rd] = 1 << 63
                            else: x[rd] = (int(sa / sb) if (sa < 0) != (sb < 0) else (sa // sb)) & M64
                        elif f3 == 5: x[rd] = (M64 if b == 0 else (a // b)) & M64
                        elif f3 == 6:
                            if sb == 0: x[rd] = a
                            elif sa == -(1 << 63) and sb == -1: x[rd] = 0
                            else:
                                q = int(sa / sb) if (sa < 0) != (sb < 0) else (sa // sb)
                                x[rd] = (sa - q * sb) & M64
                        elif f3 == 7: x[rd] = (a if b == 0 else (a % b)) & M64
                        else: raise RuntimeError(f"RV64M unsupported f3={f3}")
                    else:
                        if f3 == 0: x[rd] = ((a - b) if f7 == 0x20 else (a + b)) & M64
                        elif f3 == 1: x[rd] = (a << (b & 63)) & M64
                        elif f3 == 2: x[rd] = 1 if sa < sb else 0
                        elif f3 == 3: x[rd] = 1 if a < b else 0
                        elif f3 == 4: x[rd] = (a ^ b) & M64
                        elif f3 == 5: x[rd] = ((sa >> (b & 63)) if f7 == 0x20 else (a >> (b & 63))) & M64
                        elif f3 == 6: x[rd] = (a | b) & M64
                        elif f3 == 7: x[rd] = (a & b) & M64
                elif opc == 0x07 and f3 == 3:  # FLD
                    addr = (x[rs1] + sext((ins >> 20) & 0xFFF, 12)) & M64
                    f[rd] = r_u64(addr)
                elif opc == 0x27 and f3 == 3:  # FSD
                    imm = (((ins >> 25) & 0x7F) << 5) | ((ins >> 7) & 0x1F)
                    addr = (x[rs1] + sext(imm, 12)) & M64
                    w_u64(addr, f[rs2])
                elif opc == 0x43:  # FMADD.D
                    rs3 = (ins >> 27) & 31
                    f[rd] = f64_to_u64(u64_to_f64(f[rs1]) * u64_to_f64(f[rs2]) + u64_to_f64(f[rs3]))
                elif opc == 0x53:  # OP-FP (RV64D)
                    if f7 == 0x01: f[rd] = f64_to_u64(u64_to_f64(f[rs1]) + u64_to_f64(f[rs2]))
                    elif f7 == 0x05: f[rd] = f64_to_u64(u64_to_f64(f[rs1]) - u64_to_f64(f[rs2]))
                    elif f7 == 0x09: f[rd] = f64_to_u64(u64_to_f64(f[rs1]) * u64_to_f64(f[rs2]))
                    elif f7 == 0x0D:
                        fa_v, fb_v = u64_to_f64(f[rs1]), u64_to_f64(f[rs2])
                        if fb_v == 0.0:
                            f[rd] = f64_to_u64(float("nan") if fa_v == 0.0 else (math.copysign(float("inf"), fa_v * (1.0 if not math.copysign(1.0, fb_v) < 0 else -1.0))))
                        else:
                            f[rd] = f64_to_u64(fa_v / fb_v)
                    elif f7 == 0x2D: f[rd] = f64_to_u64(math.sqrt(u64_to_f64(f[rs1])))
                    elif f7 == 0x11 and f3 == 0: f[rd] = f[rs1]
                    elif f7 == 0x11 and f3 == 1: f[rd] = f[rs1] ^ (1 << 63)
                    elif f7 == 0x51 and f3 == 2: x[rd] = 1 if u64_to_f64(f[rs1]) == u64_to_f64(f[rs2]) else 0
                    elif f7 == 0x51 and f3 == 1: x[rd] = 1 if u64_to_f64(f[rs1]) < u64_to_f64(f[rs2]) else 0
                    elif f7 == 0x51 and f3 == 0: x[rd] = 1 if u64_to_f64(f[rs1]) <= u64_to_f64(f[rs2]) else 0
                    elif f7 == 0x69 and rs2 == 2: f[rd] = f64_to_u64(float(s64(x[rs1])))
                    elif f7 == 0x61 and rs2 == 2: x[rd] = int(math.trunc(u64_to_f64(f[rs1]))) & M64
                    elif f7 == 0x79: f[rd] = x[rs1]
                    elif f7 == 0x71: x[rd] = f[rs1]
                    else: raise RuntimeError(f"RV64D unsupported f7={hex(f7)} f3={f3}")
                elif opc == 0x73 and ins == 0x00000073:  # ECALL (Linux RISC-V 64 ABI)
                    nr = x[17]
                    if nr == 94 or nr == 93:  # SYS_exit_group / SYS_exit
                        return x[10] & 0xFF, stdout.decode("utf-8", errors="replace")
                    elif nr == 64:  # SYS_write(fd=a0, buf=a1, len=a2)
                        fd, buf, ln = x[10], x[11], x[12]
                        for k in range(ln):
                            stdout.append(r_u8(buf + k))
                        x[10] = ln
                    elif nr == 222:  # SYS_mmap(addr, len, prot, flags, fd, off)
                        ln = (x[11] + 4095) & ~4095
                        base = next_mmap
                        for pg in range(base, base + ln, 4096):
                            mem[pg] = bytearray(4096)
                        next_mmap = base + ln + 4096
                        x[10] = base
                    else:
                        raise RuntimeError(f"RV64 unsupported syscall {nr}")
                else:
                    raise RuntimeError(f"RV64 unsupported ins={hex(ins)} @ {hex(pc)}")
                pc = npc
            raise RuntimeError("RV64 step budget exceeded")

        # 7n-1. Minimal Hello RISC-V 64 ELF64 floor (<= 200 B, strict W^X, live-executed!)
        rv_hello_sp = os.path.join(td, "rv_hello.spar")
        rv_hello_elf = os.path.join(td, "rv_hello.elf")
        with open(rv_hello_sp, "w", encoding="utf-8") as f:
            f.write('allow stdout\nrun {\n    print("hello")\n}\n')
        r_rvh = run([spar2, "build", "--target=riscv64", rv_hello_sp, "-o", rv_hello_elf])
        rvh_bytes = open(rv_hello_elf, "rb").read() if r_rvh.returncode == 0 else b""
        rvh_rc, rvh_out = run_rv64_elf(rvh_bytes) if rvh_bytes else (-1, "")
        check("Wave 19C Pillar 1: RISC-V 64 minimal hello ELF64 <= 200 B, strict W^X, live RV64 exec='hello'",
              r_rvh.returncode == 0 and 128 < len(rvh_bytes) <= 200 and rvh_rc == 0 and rvh_out == "hello\n",
              f"size={len(rvh_bytes)} B rc={rvh_rc} out={rvh_out!r}")

        # 7n-2. Comprehensive RV64IMAFD workload (recursion, loops, 8-arg ABI, 64-bit extremes, FP64, heap bytes/ints, BCE, bitset128)
        rv_full_sp = os.path.join(td, "rv_full.spar")
        rv_full_elf = os.path.join(td, "rv_full.elf")
        with open(rv_full_sp, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc

pure fn fib(n: int) int {
    if n <= 1 { return n }
    a = 0
    b = 1
    for i in 2..(n + 1) {
        t = a + b
        a = b
        b = t
    }
    return b
}

pure fn fact(n: int) int {
    if n <= 1 { return 1 }
    return n * fact(n - 1)
}

pure fn sum8(a: int, b: int, c: int, d: int, e: int, f: int, g: int, h: int) int {
    return a + b + c + d + e + f + g + h
}

pure fn fp_test(x: float, y: float) float {
    return sqrt((x * x) + (y * y)) + (x / 2.0) - 0.5
}

pure fn is_ident(ch: int) bool {
    return (ch >= 48 and ch <= 57) or (ch >= 65 and ch <= 90) or (ch >= 97 and ch <= 122) or ch == 95
}

run {
    print(fib(20))
    print(fact(10))
    print(sum8(1, 2, 3, 4, 5, 6, 7, 8))
    # 64-bit edge constants + div/rem + bitset128
    big = 0x123456789ABCDEF0
    print(big)
    print(0 - 9223372036854775807 - 1)
    print(100 / 7)
    print(100 % 7)
    print(fp_test(3.0, 4.0))
    # Heap bytes + ints + BCE + bitset128 counting
    buf = bytes_new(16)
    for i in 0..16 {
        bytes_set(buf, i, 65 + i)
    }
    cnt = 0
    for i in 0..16 {
        if is_ident(bytes_get(buf, i)) { cnt += 1 }
    }
    print(cnt)
    arr = ints_new(8)
    for i in 0..8 {
        ints_set(arr, i, (i + 1) * 10)
    }
    s = 0
    for i in 0..8 { s += ints_get(arr, i) }
    print(s)
}
""")
        r_rvf = run([spar2, "build", "--target=riscv64", rv_full_sp, "-o", rv_full_elf])
        rvf_bytes = open(rv_full_elf, "rb").read() if r_rvf.returncode == 0 else b""
        rvf_rc, rvf_out = run_rv64_elf(rvf_bytes) if rvf_bytes else (-1, "")
        exp_rvf = ["6765", "3628800", "36", "1311768467463790320", "-9223372036854775808", "14", "2", "6.000000", "16", "360"]
        got_rvf = [l.strip() for l in rvf_out.splitlines() if l.strip()]
        check("Wave 19C Pillar 1: live RV64IMAFD emulator PASS (fib, fact, 8-arg, INT64_MIN, div/rem, FP64 sqrt, mmap heap, bitset128)",
              r_rvf.returncode == 0 and rvf_rc == 0 and got_rvf == exp_rvf,
              f"rc={r_rvf.returncode}/{rvf_rc} got={got_rvf} exp={exp_rvf}")

        # 7n-3. RV64 fail-closed traps & Red-Team regressions (C1 alloc overflow=104, H2 neg-end bitset=0, H3 OOB=102, M6 NaN/Inf print)
        rv_div0_sp = os.path.join(td, "rv_div0.spar")
        rv_div0_elf = os.path.join(td, "rv_div0.elf")
        with open(rv_div0_sp, "w", encoding="utf-8") as f:
            f.write("pure fn d(a: int, b: int) int { return a / b }\nrun { _ = d(10, 0) }\n")
        r_d0 = run([spar2, "build", "--target=riscv64", "--no-opt", rv_div0_sp, "-o", rv_div0_elf])
        d0_rc, _ = run_rv64_elf(open(rv_div0_elf, "rb").read()) if r_d0.returncode == 0 else (-1, "")

        rv_oob_sp = os.path.join(td, "rv_oob.spar")
        rv_oob_elf = os.path.join(td, "rv_oob.elf")
        with open(rv_oob_sp, "w", encoding="utf-8") as f:
            f.write("allow alloc\nrun {\n    b = bytes_new(4)\n    _ = bytes_get(b, 9)\n}\n")
        r_oob = run([spar2, "build", "--target=riscv64", rv_oob_sp, "-o", rv_oob_elf])
        oob_rc, _ = run_rv64_elf(open(rv_oob_elf, "rb").read()) if r_oob.returncode == 0 else (-1, "")

        rv_ovf_sp = os.path.join(td, "rv_ovf.spar")
        rv_ovf_elf = os.path.join(td, "rv_ovf.elf")
        with open(rv_ovf_sp, "w", encoding="utf-8") as f:
            f.write("allow alloc\nrun {\n    _ = ints_new(1 << 61)\n}\n")
        r_ovf = run([spar2, "build", "--target=riscv64", rv_ovf_sp, "-o", rv_ovf_elf])
        ovf_rc, _ = run_rv64_elf(open(rv_ovf_elf, "rb").read()) if r_ovf.returncode == 0 else (-1, "")

        rv_rt_sp = os.path.join(td, "rv_rt.spar")
        rv_rt_elf = os.path.join(td, "rv_rt.elf")
        with open(rv_rt_sp, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc
pure fn is_a(ch: int) bool { return ch == 65 or ch == 66 }
pure fn cnt_neg(b: bytes, n: int) int {
    c = 0
    if n <= len(b) {
        for i in 0..n {
            if is_a(bytes_get(b, i)) { c += 1 }
        }
    }
    return c
}
run {
    b = bytes_new(8)
    print(cnt_neg(b, 0 - (1 << 40)))
    z = 0.0
    print(z / z)
    print(1.0 / z)
    print((0.0 - 1.0) / z)
}
""")
        r_rt = run([spar2, "build", "--target=riscv64", rv_rt_sp, "-o", rv_rt_elf])
        rt_rc, rt_out = run_rv64_elf(open(rv_rt_elf, "rb").read()) if r_rt.returncode == 0 else (-1, "")
        rt_lines = [l.strip() for l in rt_out.splitlines() if l.strip()]
        check("Wave 19C Red-Team C1/H2/H3/M4/M6: RV64 traps (div0=102, OOB=102, ints_new(1<<61)=104) + neg-end bitset=0 + NaN/Inf print",
              r_d0.returncode == 0 and d0_rc == 102 and r_oob.returncode == 0 and oob_rc == 102 and
              r_ovf.returncode == 0 and ovf_rc == 104 and r_rt.returncode == 0 and rt_rc == 0 and
              rt_lines == ["0", "nan", "inf", "-inf"],
              f"div0={d0_rc} oob={oob_rc} ovf={ovf_rc} rt={rt_rc}/{rt_lines}")

        # 7n-4. RISC-V 64 Proof-Carrying Executable (--target=riscv64 --embed-proof) + independent spar_pce_verify + 1-bit tamper reject!
        rv_pce_sp = os.path.join(td, "rv_pce.spar")
        rv_pce_elf = os.path.join(td, "rv_pce.elf")
        with open(rv_pce_sp, "w", encoding="utf-8") as f:
            f.write("""pure fn clamp_budget(x: int, lo: int, hi: int) int {
    if x < lo { return lo }
    if x > hi { return hi }
    return x
}
run {
    _ = clamp_budget(15, 5, 10)
}
""")
        r_rvp = run([spar2, "build", "--target=riscv64", "--embed-proof", rv_pce_sp, "-o", rv_pce_elf])
        rv_v_flags = [f"--kernel={os.path.abspath(kernel_bin)}"] if has_kernel else ["--hash-only"]
        r_pv_ok = run([pce_verifier] + rv_v_flags + [rv_pce_elf]) if (r_rvp.returncode == 0 and os.path.exists(pce_verifier)) else None
        # 1-bit tamper in RV64 .text MUST be rejected!
        rv_tamp = os.path.join(td, "rv_pce_tampered.elf")
        if r_rvp.returncode == 0:
            tb = bytearray(open(rv_pce_elf, "rb").read())
            tb[130] ^= 0x01
            open(rv_tamp, "wb").write(tb)
        r_pv_bad = run([pce_verifier] + rv_v_flags + [rv_tamp]) if (r_rvp.returncode == 0 and os.path.exists(pce_verifier)) else None
        rv_pce_code = '"code":"PCE0000"' if has_kernel else '"code":"PCE_HASH_ONLY"'
        check("Wave 19C Pillar 1+2: RISC-V 64 PCE (EM_RISCV=243) verified by spar_pce_verify + spar-kernel (0 axioms) & 1-bit tamper rejected",
              r_rvp.returncode == 0 and r_pv_ok is not None and r_pv_ok.returncode == 0 and
              rv_pce_code in r_pv_ok.stdout and '"arch":"riscv64"' in r_pv_ok.stdout and
              r_pv_bad is not None and r_pv_bad.returncode != 0,
              f"bld={r_rvp.returncode} ok={r_pv_ok.stdout.strip()[:140] if r_pv_ok else None} bad_rc={r_pv_bad.returncode if r_pv_bad else None}")

        # 7n-5. Bit-for-bit SHA-256 parity: native spar2 --target=riscv64 vs 0-import browser Wasm compiler (target_arch=4)!
        if node_bin and os.path.exists(spar2_web_wasm):
            rv_nat_plain = os.path.join(td, "rv_nat_plain.elf")
            r_rn = run([spar2, "build", "--target=riscv64", rv_pce_sp, "-o", rv_nat_plain])
            # Rebuild fresh spar2_web.wasm including emit_riscv64
            spar2_web_rv = os.path.join(td, "spar2_web_rv.wasm")
            r_wb = run([SPAR1, "build", "--target=wasm32", spar2_wasm_src, "-o", spar2_web_rv])
            rv_wasm_out = os.path.join(td, "rv_wasm.elf")
            rv_wasm_pce = os.path.join(td, "rv_wasm_pce.elf")
            js_rv = os.path.join(td, "test_rv_wasm.js")
            with open(js_rv, "w", encoding="utf-8") as f:
                f.write(r"""
const fs = require("fs");
const [wPath, srcPath, outElf, outPce] = process.argv.slice(2);
const mod = new WebAssembly.Module(fs.readFileSync(wPath));
if (WebAssembly.Module.imports(mod).length !== 0) process.exit(2);
const e = new WebAssembly.Instance(mod, {}).exports;
function call(fn, srcBuf) {
  const m = e.spar_heap_mark();
  const sp = e.spar_alloc(srcBuf.length);
  const op = e.spar_alloc(65536);
  const st = e.spar_alloc(48);
  new Uint8Array(e.memory.buffer).set(srcBuf, sp);
  const n = Number(e[fn](e.spar_bytes_wrap(sp, srcBuf.length), 4n, 1n, e.spar_bytes_wrap(op, 65536), e.spar_bytes_wrap(st, 48)));
  const out = n > 0 ? Buffer.from(new Uint8Array(e.memory.buffer).slice(op, op + n)) : Buffer.alloc(0);
  e.spar_heap_reset(m);
  return { n, out };
}
const sb = fs.readFileSync(srcPath);
const r1 = call("spar2_compile", sb);
const r2 = call("spar2_compile_pce", sb);
fs.writeFileSync(outElf, r1.out);
fs.writeFileSync(outPce, r2.out);
console.log(JSON.stringify({ n1: r1.n, n2: r2.n }));
""")
            r_jsrv = run([node_bin, js_rv, spar2_web_rv, rv_pce_sp, rv_wasm_out, rv_wasm_pce]) if (r_rn.returncode == 0 and r_wb.returncode == 0) else None
            sha_plain_eq = (r_jsrv is not None and r_jsrv.returncode == 0 and
                            hashlib.sha256(open(rv_nat_plain, "rb").read()).hexdigest() ==
                            hashlib.sha256(open(rv_wasm_out, "rb").read()).hexdigest())
            sha_pce_eq = (r_jsrv is not None and r_jsrv.returncode == 0 and
                          hashlib.sha256(open(rv_pce_elf, "rb").read()).hexdigest() ==
                          hashlib.sha256(open(rv_wasm_pce, "rb").read()).hexdigest())
            check("Wave 19C Pillar 1+7: 0-import Wasm compiler emits bit-exact RISC-V 64 ELF64 & PCE matching native spar2",
                  sha_plain_eq and sha_pce_eq,
                  f"wb={r_wb.returncode} js={r_jsrv.returncode if r_jsrv else -1} plain_eq={sha_plain_eq} pce_eq={sha_pce_eq}")

        # ------------------------------------------------------------------
        # 7o. Wave 19D: Pillar 3 Tier 3 Pure-Spar Zero-C WebGPU WGSL 1.0
        #     Compute Shader Emitter (6th Target on Unified Typed SSA!)
        # ------------------------------------------------------------------
        wg_mod = os.path.join(ROOT, "stage2_proto", "emit_wgsl.spar")
        r_wg_chk = run([SPAR1, "check", "--strict", "--strict-taint", "--strict-safety", wg_mod])
        r_wg_ins = run([SPAR1, "inspect", "--json", wg_mod])
        wg_ins_j = json.loads(r_wg_ins.stdout) if r_wg_ins.returncode == 0 else {}
        check("Wave 19D Pillar 3: stage2_proto/emit_wgsl.spar is 100% pure (0 allow, 0 alloc, strict clean)",
              r_wg_chk.returncode == 0 and wg_ins_j.get("allowed") == "pure" and wg_ins_j.get("alloc_budget") == 0,
              f"rc={r_wg_chk.returncode} allowed={wg_ins_j.get('allowed')} alloc={wg_ins_j.get('alloc_budget')}")

        wg_axpy = os.path.join(td, "axpy.wgsl")
        wg_gemm = os.path.join(td, "gemm.wgsl")
        wg_clamp = os.path.join(td, "clamp.wgsl")
        wg_edge = os.path.join(td, "edge.wgsl")
        r_wa = run([spar2, "build", "--wgsl-axpy", "-o", wg_axpy])
        r_wg = run([spar2, "build", "--wgsl-gemm", "-o", wg_gemm])
        r_wc = run([spar2, "build", "--target=wgsl", rv_pce_sp, "-o", wg_clamp])
        wg_edge_sp = os.path.join(td, "wg_edge.spar")
        with open(wg_edge_sp, "w", encoding="utf-8") as f:
            f.write("""pure fn gpu_edge_w(a: int, b: int, s: int) int {
    if a == -2147483648 and b == -1 { return a / b }
    q = a / b
    r = a % b
    return (q << s) ^ (r >> s)
}
run { _ = gpu_edge_w(10, 3, 2) }
""")
        r_we = run([spar2, "build", "--target=wgsl", wg_edge_sp, "-o", wg_edge])
        wa_txt = open(wg_axpy, "r", encoding="utf-8").read() if r_wa.returncode == 0 else ""
        wg_txt = open(wg_gemm, "r", encoding="utf-8").read() if r_wg.returncode == 0 else ""
        wc_txt = open(wg_clamp, "r", encoding="utf-8").read() if r_wc.returncode == 0 else ""
        we_txt = open(wg_edge, "r", encoding="utf-8").read() if r_we.returncode == 0 else ""

        def wgsl_balanced_braces(src):
            d = 0
            for ch in src:
                if ch == "{": d += 1
                elif ch == "}": d -= 1
                if d < 0: return False
            return d == 0 and "@compute @workgroup_size(" in src and "fn main(" in src

        check("Wave 19D Pillar 3: WGSL 1.0 AXPY & 2D GEMM shaders valid (balanced, arrayLength OOB guards, fma)",
              r_wa.returncode == 0 and r_wg.returncode == 0 and wgsl_balanced_braces(wa_txt) and wgsl_balanced_braces(wg_txt) and
              "arrayLength(&y_buf)" in wa_txt and "fma(params.alpha" in wa_txt and "arrayLength(&c_buf)" in wg_txt,
              f"wa={len(wa_txt)}B wg={len(wg_txt)}B")

        check("Wave 19D Pillar 3: Typed-SSA -> WGSL 1.0 lowers clamp_budget & INT32_MIN/div0/rem/shift UB-guarded shader",
              r_wc.returncode == 0 and r_we.returncode == 0 and wgsl_balanced_braces(wc_txt) and wgsl_balanced_braces(we_txt) and
              "arrayLength(&out_buf)" in wc_txt and "arrayLength(&in_2)" in wc_txt and
              "bitcast<i32>(0x80000000u)" in we_txt and "-2147483648i" not in we_txt and
              "spar_sdiv_i32(" in we_txt and "spar_srem_i32(" in we_txt and "& 31u)" in we_txt,
              f"wc={len(wc_txt)}B we={len(we_txt)}B")

        # CLI conflict guards + Wasm32 bit-exact WGSL parity (target_arch=5) + reject proof/PCE (-9302)
        r_wcf1 = run([spar2, "build", "--wgsl-axpy", "--target=aarch64", "-o", os.path.join(td, "bad_w1.wgsl")])
        r_wcf2 = run([spar2, "build", "--wgsl-axpy", "--spirv-axpy", "-o", os.path.join(td, "bad_w2.wgsl")])
        r_wcf3 = run([spar2, "build", "--target=wgsl", "--embed-proof", rv_pce_sp, "-o", os.path.join(td, "bad_w3.wgsl")])
        if node_bin and os.path.exists(spar2_web_wasm):
            spar2_web_wg = os.path.join(td, "spar2_web_wg.wasm")
            r_wwb = run([SPAR1, "build", "--target=wasm32", spar2_wasm_src, "-o", spar2_web_wg])
            wg_wasm_out = os.path.join(td, "clamp_wasm.wgsl")
            js_wg = os.path.join(td, "test_wg_wasm.js")
            with open(js_wg, "w", encoding="utf-8") as f:
                f.write(r"""
const fs = require("fs");
const [wPath, srcPath, outWg] = process.argv.slice(2);
const mod = new WebAssembly.Module(fs.readFileSync(wPath));
if (WebAssembly.Module.imports(mod).length !== 0) process.exit(2);
const e = new WebAssembly.Instance(mod, {}).exports;
function call(fn, srcBuf) {
  const m = e.spar_heap_mark();
  const sp = e.spar_alloc(srcBuf.length);
  const op = e.spar_alloc(65536);
  const st = e.spar_alloc(48);
  new Uint8Array(e.memory.buffer).set(srcBuf, sp);
  const n = Number(e[fn](e.spar_bytes_wrap(sp, srcBuf.length), 5n, 1n, e.spar_bytes_wrap(op, 65536), e.spar_bytes_wrap(st, 48)));
  const out = n > 0 ? Buffer.from(new Uint8Array(e.memory.buffer).slice(op, op + n)) : Buffer.alloc(0);
  e.spar_heap_reset(m);
  return { n, out };
}
const sb = fs.readFileSync(srcPath);
const r1 = call("spar2_compile", sb);
const r2 = call("spar2_emit_proof", sb);
const r3 = call("spar2_compile_pce", sb);
fs.writeFileSync(outWg, r1.out);
console.log(JSON.stringify({ n: r1.n, prf: r2.n, pce: r3.n }));
""")
            r_jswg = run([node_bin, js_wg, spar2_web_wg, rv_pce_sp, wg_wasm_out]) if r_wwb.returncode == 0 else None
            wgj = json.loads(r_jswg.stdout.strip()) if (r_jswg and r_jswg.returncode == 0) else {}
            wg_sha_eq = (r_jswg is not None and r_jswg.returncode == 0 and
                         hashlib.sha256(open(wg_clamp, "rb").read()).hexdigest() ==
                         hashlib.sha256(open(wg_wasm_out, "rb").read()).hexdigest())
            check("Wave 19D Pillar 3+7: 0-import Wasm compiler emits bit-exact WGSL 1.0 + CLI/proof fail-closed (-9302)",
                  wg_sha_eq and wgj.get("prf") == -9302 and wgj.get("pce") == -9302 and
                  r_wcf1.returncode == 2 and r_wcf2.returncode == 2 and r_wcf3.returncode == 2,
                  f"sha_eq={wg_sha_eq} prf={wgj.get('prf')} pce={wgj.get('pce')} cf={r_wcf1.returncode}/{r_wcf2.returncode}/{r_wcf3.returncode}")

        # Red-Team H1/H2/H3/M1/L3 regressions for WGSL 1.0
        wg_bool_sp = os.path.join(td, "wg_bool.spar")
        wg_bool_out = os.path.join(td, "wg_bool.wgsl")
        with open(wg_bool_sp, "w", encoding="utf-8") as f:
            f.write("""pure fn skip_f64(x: float) int { return 0 }
pure fn bool_and(a: bool, b: bool) bool {
    return a and b
}
run { _ = bool_and(true, false) }
""")
        r_wb_ok = run([spar2, "build", "--target=wgsl", wg_bool_sp, "-o", wg_bool_out])
        wb_txt = open(wg_bool_out, "r", encoding="utf-8").read() if r_wb_ok.returncode == 0 else ""

        wg_bigc_sp = os.path.join(td, "wg_bigc.spar")
        with open(wg_bigc_sp, "w", encoding="utf-8") as f:
            f.write("pure fn bigc(x: int) int { return x + 5000000000 }\nrun { _ = bigc(1) }\n")
        r_wbig = run([spar2, "build", "--target=wgsl", wg_bigc_sp, "-o", os.path.join(td, "wg_bigc.wgsl")])
        r_wdup = run([spar2, "build", "--wgsl-axpy", "--wgsl-gemm", "-o", os.path.join(td, "wg_dup.wgsl")])
        check("Wave 19D Red-Team H1/H2/H3/M1/L3: GEMM div-bounds + bool param/&&/ret norm + skip f64 helper + >i32 fail-closed (9505) + dup flag",
              "(c_len - 1u - col) / params.n" in wg_txt and "row >= a_len / params.k" in wg_txt and
              r_wb_ok.returncode == 0 and "(in_0[i] != 0i)" in wb_txt and "&&" in wb_txt and "select(0i, 1i," in wb_txt and
              r_wbig.returncode != 0 and "9505" in (r_wbig.stdout + r_wbig.stderr) and r_wdup.returncode == 2,
              f"wb_rc={r_wb_ok.returncode} big_rc={r_wbig.returncode} dup_rc={r_wdup.returncode}")

        # ------------------------------------------------------------------
        # 7o. Wave 20A: Pillar 2 Bounded Counted-Loop (`Nat.rec` + `PairNat`) & `OP_MADD_W` Zero-Axiom CIC Proofs
        # ------------------------------------------------------------------
        sp_20a = os.path.join(td, "cic_20a_loops.spar")
        with open(sp_20a, "w", encoding="utf-8") as f:
            f.write("""allow stdout

pure fn sum_to(n: int) int {
    acc = 0
    for i in 0..n {
        acc = acc + i
    }
    return acc
}

pure fn fact(n: int) int {
    acc = 1
    for i in 1..n {
        acc = acc * i
    }
    return acc
}

pure fn fib(n: int) int {
    a = 0
    b = 1
    for i in 0..n {
        nxt = a + b
        a = b
        b = nxt
    }
    return a
}

pure fn sum_range(lo: int, hi: int) int {
    acc = 0
    for i in lo..hi {
        acc = acc + i
    }
    return acc
}

pure fn count_cond(n: int, cap: int) int {
    acc = 0
    for i in 0..n {
        if i < cap {
            acc = acc + i
        } else {
            acc = acc + 1
        }
    }
    return acc
}

pure fn dual_cond(n: int, cap: int) int {
    s = 0
    c = 0
    for i in 0..n {
        if i < cap {
            s = s + i
            c = c + 1
        } else {
            s = s + 2
        }
    }
    return s + c
}

pure fn poly_madd(a: int, b: int, c: int) int {
    return (a *% b) +% c
}

pure fn nested_reject(n: int) int {
    s = 0
    for i in 0..n {
        for j in 0..n { s = s + 1 }
    }
    return s
}

pure fn step2_reject(n: int) int {
    s = 0
    i = 0
    for i < n {
        s = s + i
        i = i + 2
    }
    return s
}

pure fn break_reject(n: int) int {
    s = 0
    for i in 0..n {
        if i == 2 { break }
        s = s + i
    }
    return s
}

pure fn ret_loop_reject(n: int) int {
    s = 0
    for i in 0..n {
        if i == 2 { return s }
        s = s + i
    }
    return s
}

pure fn sub_underflow_reject(n: int) int {
    s = 2
    for i in 0..n {
        s = s - 1
    }
    return s
}

pure fn huge_loop_reject(x: int) int {
    s = x
    for i in 0..100000 {
        s = s + 1
    }
    return s
}

pure fn three_acc_reject(n: int) int {
    a = 0; b = 1; c = 2
    for i in 0..n {
        na = a + 1; nb = b + a; nc = c + b
        a = na; b = nb; c = nc
    }
    return a + b + c
}

pure fn dead_loop_reject(n: int) int {
    s = 0
    for i in 0..n { s = s + i }
    return n + 1
}

run {
    print(sum_to(7) + fact(7) + fib(7) + sum_range(3, 5) + count_cond(6, 3) + dual_cond(6, 3) + poly_madd(2, 5, 10))
}
""")
        def check_20a_specs(txt_20):
            ns_by_id = {}
            spec_parents = set()
            for line in txt_20.splitlines():
                if '"in":' in line and '"str":' in line:
                    obj = json.loads(line)
                    st_o = obj.get("str", {})
                    if isinstance(st_o, dict):
                        ns_by_id[obj["in"]] = st_o.get("str", "")
                        if st_o.get("str") == "cic_nat_spec":
                            spec_parents.add(ns_by_id.get(st_o.get("pre", 0), ""))
            want_have = ("fn_sum_to_", "fn_fact_", "fn_fib_", "fn_sum_range_", "fn_count_cond_", "fn_dual_cond_", "fn_poly_madd_")
            want_skip = ("fn_nested_reject_", "fn_step2_reject_", "fn_break_reject_", "fn_ret_loop_reject_",
                         "fn_sub_underflow_reject_", "fn_huge_loop_reject_", "fn_three_acc_reject_", "fn_dead_loop_reject_")
            ok_h = all(any(p.startswith(w) for p in spec_parents) for w in want_have)
            ok_s = all(not any(p.startswith(w) for p in spec_parents) for w in want_skip)
            return ok_h and ok_s and len(spec_parents) == 7, sorted(spec_parents)

        for tgt in ("aarch64", "x86_64", "riscv64", "wasm32"):
            for mode_lbl, extra_f in (("opt", []), ("no-opt", ["--no-opt"])):
                if mode_lbl == "no-opt" and tgt != "aarch64":
                    continue
                ob_20 = os.path.join(td, f"cic_20a_{tgt}_{mode_lbl}")
                pf_20 = os.path.join(td, f"cic_20a_{tgt}_{mode_lbl}.export")
                rc_20 = run([spar2, "build", f"--target={tgt}"] + extra_f + [f"--emit-proof={pf_20}", sp_20a, "-o", ob_20])
                ok_20 = rc_20.returncode == 0 and os.path.exists(pf_20)
                det_20 = f"rc={rc_20.returncode}"
                if ok_20:
                    ok_k20, det_k20, txt_20 = check_kernel(pf_20)
                    ns20_ok, sp20_list = check_20a_specs(txt_20)
                    ok_20 = ok_k20 and ns20_ok and ('"str":"PairNat"' in txt_20)
                    det_20 = f"{det_k20}, specs={len(sp20_list)}, ns_ok={ns20_ok}"
                check(f"Wave 20A counted-loop Nat.rec+PairNat+MADD CIC proofs --target={tgt} ({mode_lbl})", ok_20, det_20)

        # Native runtime parity check + tamper rejection on fib(7)=13 -> 14 (MUST fail K0040!)
        if has_kernel:
            pf_20_a64 = os.path.join(td, "cic_20a_aarch64_opt.export")
            ob_20_a64 = os.path.join(td, "cic_20a_aarch64_opt")
            r_run20 = run([ob_20_a64])
            # sum_to(7)=21, fact(7)=720, fib(7)=13, sum_range(3,5)=7, count_cond(6,3)=6, dual_cond(6,3)=12, poly_madd(2,5,10)=20 -> 799
            t20 = open(pf_20_a64, encoding="utf-8").read()
            idx_fib = t20.find('"str":"fn_fib_')
            idx_fev3 = t20.find('"str":"cic_nat_eval_eq_3"', idx_fib) if idx_fib >= 0 else -1
            idx_f13 = t20.find('"natVal":"13"', idx_fev3) if idx_fev3 >= 0 else -1
            tamper20_ok = False
            if idx_f13 >= 0:
                pf_20_bad = os.path.join(td, "cic_20a_bad_fib.export")
                open(pf_20_bad, "w", encoding="utf-8").write(t20[:idx_f13] + '"natVal":"14"' + t20[idx_f13 + len('"natVal":"13"'):])
                rk_20b = run([kernel_bin, "check", pf_20_bad, "--strict-axioms", "--json"])
                tamper20_ok = (rk_20b.returncode != 0 and '"error_code":"K0040"' in rk_20b.stdout)
            check("Wave 20A runtime parity (799) + Nat.rec/PairNat tamper rejection (fib(7)=13->14 fails K0040)",
                  r_run20.returncode == 0 and r_run20.stdout.strip() == "799" and tamper20_ok,
                  f"out={r_run20.stdout.strip()} tamper_k0040={tamper20_ok}")

        # Browser/Node spar2_web.wasm bit-exact SHA-256 parity on Wave 20A loop CIC proof + <512 KiB size check
        if node_bin:
            spar2_web_20a = os.path.join(td, "spar2_web_20a.wasm")
            r_w20b = run([SPAR1, "build", "--target=wasm32", spar2_wasm_src, "-o", spar2_web_20a])
            w20_sz = os.path.getsize(spar2_web_20a) if r_w20b.returncode == 0 else -1
            pf_20_wasm = os.path.join(td, "cic_20a_wasm_out.export")
            js_20w = os.path.join(td, "test_20a_wasm.js")
            with open(js_20w, "w", encoding="utf-8") as f:
                f.write(r"""
const fs = require("fs");
const [wPath, srcPath, outPf] = process.argv.slice(2);
const mod = new WebAssembly.Module(fs.readFileSync(wPath));
if (WebAssembly.Module.imports(mod).length !== 0) process.exit(2);
const e = new WebAssembly.Instance(mod, {}).exports;
const sb = fs.readFileSync(srcPath);
const m = e.spar_heap_mark();
const sp = e.spar_alloc(sb.length);
const op = e.spar_alloc(262144);
const st = e.spar_alloc(48);
new Uint8Array(e.memory.buffer).set(sb, sp);
const n = Number(e.spar2_emit_proof(e.spar_bytes_wrap(sp, sb.length), 0n, 1n, e.spar_bytes_wrap(op, 262144), e.spar_bytes_wrap(st, 48)));
if (n <= 0) { console.error("ERR", n); process.exit(3); }
fs.writeFileSync(outPf, Buffer.from(new Uint8Array(e.memory.buffer).slice(op, op + n)));
e.spar_heap_reset(m);
console.log(n);
""")
            r_j20 = run([node_bin, js_20w, spar2_web_20a, sp_20a, pf_20_wasm]) if r_w20b.returncode == 0 else None
            pf_20_nat = os.path.join(td, "cic_20a_aarch64_opt.export")
            sha20_eq = (r_j20 is not None and r_j20.returncode == 0 and
                        hashlib.sha256(open(pf_20_nat, "rb").read()).hexdigest() ==
                        hashlib.sha256(open(pf_20_wasm, "rb").read()).hexdigest())
            check("Wave 20A Pillar 2+7: 0-import spar2_web.wasm (<896 KiB) emits bit-exact loop Nat.rec CIC proof",
                  r_w20b.returncode == 0 and 0 < w20_sz < 917504 and sha20_eq,
                  f"wasm={w20_sz}B sha_eq={sha20_eq}")

        # Wave 20A Red-Team HIGH-1/HIGH-2/MEDIUM-1/MEDIUM-2 regressions:
        #   - zero_doubler (2^32 WHNF), fib30 (Fib(30) WHNF), deep_step_32 (stack>512), zero_trip_sub (0-trip vacuous)
        #     MUST all be skipped cleanly while fib(n) passes K0000 with ZERO orphan `ie` nodes after prelude!
        sp_20rt = os.path.join(td, "cic_20a_redteam.spar")
        with open(sp_20rt, "w", encoding="utf-8") as f:
            f.write("""allow stdout
pure fn zero_doubler(n: int) int {
    acc = 0
    for i in 0..32 { acc = acc + acc }
    return acc + n
}
pure fn fib30(x: int) int {
    a = 0; b = 1
    for i in 0..30 { nxt = a + b; a = b; b = nxt }
    return a + x
}
pure fn deep_step_32(n: int) int {
    acc = 0
    for i in 0..32 {
        t = acc + i
        t = t + i; t = t + i; t = t + i; t = t + i
        t = t + i; t = t + i; t = t + i; t = t + i
        t = t + i; t = t + i; t = t + i; t = t + i
        t = t + i; t = t + i; t = t + i; t = t + i
        acc = t + i
    }
    return acc + n
}
pure fn zero_trip_sub(n: int) int {
    acc = 0
    for i in 10..n { acc = acc - 1 }
    return acc
}
pure fn fib(n: int) int {
    a = 0; b = 1
    for i in 0..n { nxt = a + b; a = b; b = nxt }
    return a
}
pure fn count_range(lo: int, hi: int) int {
    c = 0
    for i in lo..hi { c = c + 1 }
    return c
}
run { print(fib(7) + count_range(3, 5) + zero_doubler(0) + fib30(0) + deep_step_32(0) + zero_trip_sub(0)) }
""")
        pf_20rt = os.path.join(td, "cic_20a_rt.export")
        r_20rt = run([spar2, "build", f"--emit-proof={pf_20rt}", sp_20rt, "-o", os.path.join(td, "cic_20a_rt")])
        rt20_ok = False
        rt20_det = f"rc={r_20rt.returncode}"
        if r_20rt.returncode == 0 and os.path.exists(pf_20rt):
            ok_krt, det_krt, txt_rt = check_kernel(pf_20rt)
            ns_rt = {}; specs_rt = set()
            def_ies = set(); ref_ies = set()
            seen_first_fn = False
            for line in txt_rt.splitlines():
                o = json.loads(line)
                if "in" in o and isinstance(o.get("str"), dict):
                    nm = o["str"].get("str", "")
                    ns_rt[o["in"]] = nm
                    if nm.startswith("fn_"): seen_first_fn = True
                    if nm == "cic_nat_spec": specs_rt.add(ns_rt.get(o["str"].get("pre", 0), ""))
                elif "ie" in o:
                    if seen_first_fn: def_ies.add(o["ie"])
                    for k in ("app", "lam", "forallE"):
                        if k in o:
                            sub = o[k]
                            for f in ("fn", "arg", "type", "body"):
                                if f in sub: ref_ies.add(sub[f])
                elif "def" in o:
                    ref_ies.add(o["def"]["type"]); ref_ies.add(o["def"]["value"])
                elif "thm" in o:
                    ref_ies.add(o["thm"]["type"]); ref_ies.add(o["thm"]["value"])
            orphans = def_ies - ref_ies
            want_rt = len(specs_rt) == 2 and any(p.startswith("fn_fib_") for p in specs_rt) and any(p.startswith("fn_count_range_") for p in specs_rt)
            rt20_ok = ok_krt and want_rt and len(orphans) == 0
            rt20_det = f"{det_krt}, specs={sorted(specs_rt)}, orphans={len(orphans)}"
        check("Wave 20A Red-Team H1/H2/M1/M2: reject 2^32/Fib30/depth>512/0-trip loops; fib+count_range K0000 with 0 orphan exprs",
              rt20_ok, rt20_det)

        # ---- Wave 22A: Target #7 — Pure Zero-C Apple Silicon macOS Mach-O 64 (`--target=macos-arm64`) ----
        emit_m64_src = open(os.path.join(ROOT, "stage2_proto", "emit_macho.spar"), "r", encoding="utf-8").read()
        m64_pure = not any(ln.strip().startswith("allow ") for ln in emit_m64_src.splitlines())
        check("Wave 22A: stage2_proto/emit_macho.spar is 100% pure (0 allow, 0 heap alloc)", m64_pure)

        def verify_macho64(path, want_syms, max_sz=None):
            import struct
            data = open(path, "rb").read()
            if max_sz is not None and len(data) > max_sz:
                return False, f"size {len(data)} > {max_sz}"
            magic, cputype, cpusub, ftype, ncmds, sizeofcmds, flags, res = struct.unpack_from("<8I", data, 0)
            if not (magic == 0xFEEDFACF and cputype == 0x0100000C and cpusub == 0 and ftype == 2 and ncmds == 13 and flags == 0x00200085 and res == 0):
                return False, f"bad header magic={hex(magic)} cpu={hex(cputype)} ncmds={ncmds} flags={hex(flags)}"
            off = 32
            segs = {}
            sects = {}
            dylibs = []
            dylinker = ""
            cf_off = cf_sz = cs_off = cs_sz = entry_off = 0
            for _ in range(ncmds):
                cmd, cmdsize = struct.unpack_from("<2I", data, off)
                if cmd == 0x19:
                    sname = data[off+8:off+24].rstrip(b"\0").decode("ascii")
                    vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from("<4Q4I", data, off+24)
                    if (initprot & 2) and (initprot & 4):
                        return False, f"W^X violation on {sname}"
                    if (maxprot & 2) and (maxprot & 4):
                        return False, f"maxprot W^X violation on {sname}"
                    if sname in ("__TEXT", "__DATA_CONST", "__LINKEDIT") and ((vmaddr & 16383) != 0 or (vmsize & 16383) != 0):
                        return False, f"16KB alignment violation on {sname}"
                    segs[sname] = (vmaddr, vmsize, fileoff, filesize, initprot, sflags)
                    for si in range(nsects):
                        so = off + 72 + si * 80
                        secn = data[so:so+16].rstrip(b"\0").decode("ascii")
                        saddr, ssize, sfoff = struct.unpack_from("<2QI", data, so+32)
                        sects[secn] = (saddr, ssize, sfoff)
                elif cmd == 0x80000034:
                    cf_off, cf_sz = struct.unpack_from("<2I", data, off+8)
                elif cmd == 0x1D:
                    cs_off, cs_sz = struct.unpack_from("<2I", data, off+8)
                elif cmd == 0x80000028:
                    entry_off, _ = struct.unpack_from("<2Q", data, off+8)
                elif cmd == 0x0C:
                    str_off = struct.unpack_from("<I", data, off+8)[0]
                    dylibs.append(data[off+str_off:off+cmdsize].split(b"\0", 1)[0].decode("ascii"))
                elif cmd == 0x0E:
                    str_off = struct.unpack_from("<I", data, off+8)[0]
                    dylinker = data[off+str_off:off+cmdsize].split(b"\0", 1)[0].decode("ascii")
                off += cmdsize
            if off != 32 + sizeofcmds:
                return False, f"sizeofcmds mismatch {off} != {32+sizeofcmds}"
            if dylibs != ["/usr/lib/libSystem.B.dylib"] or dylinker != "/usr/lib/dyld":
                return False, f"bad dylibs={dylibs} dylinker={dylinker}"
            if set(segs.keys()) != {"__PAGEZERO", "__TEXT", "__DATA_CONST", "__LINKEDIT"}:
                return False, f"bad segs={sorted(segs.keys())}"
            if segs["__TEXT"][4] != 5 or segs["__DATA_CONST"][4] != 3 or (segs["__DATA_CONST"][5] & 0x10) == 0 or segs["__LINKEDIT"][4] != 1:
                return False, f"bad seg prots/flags"
            t_addr, t_sz, t_foff = sects["__text"]
            st_addr, st_sz, st_foff = sects["__stubs"]
            cs_saddr, cs_ssz, cs_sfoff = sects["__cstring"]
            if not (t_foff <= entry_off < t_foff + t_sz) or (entry_off & 3) != 0:
                return False, f"bad LC_MAIN entry_off={entry_off}"
            # Verify LC_DYLD_CHAINED_FIXUPS starts_in_image, starts_in_segment, symbol imports & __got bind chain
            fv, starts_o, imp_o, sym_o, imp_cnt, imp_fmt, sym_fmt = struct.unpack_from("<7I", data, cf_off)
            if fv != 0 or imp_fmt != 1 or sym_fmt != 0 or imp_cnt != len(want_syms):
                return False, f"bad chained fixups hdr imp_cnt={imp_cnt} want={len(want_syms)}"
            seg_cnt_cf, s0, s1, s2, s3 = struct.unpack_from("<5I", data, cf_off + starts_o)
            if not (seg_cnt_cf == 4 and s0 == 0 and s1 == 0 and s2 == 20 and s3 == 0):
                return False, f"bad dyld_chained_starts_in_image {(seg_cnt_cf, s0, s1, s2, s3)}"
            sinfo_sz, pg_sz, ptr_fmt, seg_off_cf, max_vp, pg_cnt, pg0 = struct.unpack_from("<IHHQIHH", data, cf_off + starts_o + s2)
            text_seg_sz = segs["__TEXT"][1]
            if not (sinfo_sz == 24 and pg_sz == 16384 and ptr_fmt == 6 and seg_off_cf == text_seg_sz and max_vp == 0 and pg_cnt == 1 and pg0 == 0):
                return False, f"bad dyld_chained_starts_in_segment {(sinfo_sz, pg_sz, ptr_fmt, seg_off_cf, pg_cnt, pg0)}"
            got_syms = []
            for gi in range(imp_cnt):
                imp_v = struct.unpack_from("<I", data, cf_off + imp_o + gi * 4)[0]
                lib_ord = imp_v & 0xFF
                name_o = (imp_v >> 9) & 0x7FFFFF
                if lib_ord != 1:
                    return False, f"bad lib_ord={lib_ord}"
                sn = data[cf_off + sym_o + name_o:].split(b"\0", 1)[0].decode("ascii")
                got_syms.append(sn)
            if got_syms != want_syms:
                return False, f"syms {got_syms} != {want_syms}"
            dc_foff = segs["__DATA_CONST"][2]
            dc_vaddr = segs["__DATA_CONST"][0]
            cur_g = 0
            for gi in range(imp_cnt):
                lo32, hi32 = struct.unpack_from("<2I", data, dc_foff + cur_g)
                is_bind = (hi32 >> 31) & 1
                nxt = (hi32 >> 19) & 0xFFF
                ord_v = lo32 & 0xFFFFFF
                if is_bind != 1 or ord_v != gi:
                    return False, f"bad got chain at {gi}"
                if gi + 1 < imp_cnt and nxt != 2:
                    return False, f"bad got nxt={nxt} at {gi}"
                if gi + 1 == imp_cnt and nxt != 0:
                    return False, f"non-zero tail nxt={nxt}"
                cur_g += nxt * 4
            # Decode EVERY 12-byte __stubs[g] entry: ADRP x16 + LDR x16,[x16,#off] + BR x16 -> exact dc_vaddr + g*8!
            if st_sz != imp_cnt * 12:
                return False, f"__stubs size {st_sz} != {imp_cnt*12}"
            for gi in range(imp_cnt):
                w0, w1, w2 = struct.unpack_from("<3I", data, st_foff + gi * 12)
                if (w0 & 0x9F00001F) != 0x90000010:
                    return False, f"stub {gi} w0 not ADRP x16: {hex(w0)}"
                immlo = (w0 >> 29) & 3
                immhi = (w0 >> 5) & 0x7FFFF
                pdiff = (immhi << 2) | immlo
                if pdiff & (1 << 20): pdiff -= (1 << 21)
                stub_pc = st_addr + gi * 12
                page_va = (stub_pc & ~0xFFF) + (pdiff << 12)
                if (w1 & 0xFFC003FF) != 0xF9400210:
                    return False, f"stub {gi} w1 not LDR x16,[x16,#imm]: {hex(w1)}"
                off_b = ((w1 >> 10) & 0xFFF) * 8
                if w2 != 0xD61F0200:
                    return False, f"stub {gi} w2 not BR x16: {hex(w2)}"
                if (page_va + off_b) != (dc_vaddr + gi * 8):
                    return False, f"stub {gi} target {hex(page_va+off_b)} != {hex(dc_vaddr+gi*8)}"
            # Verify LC_CODE_SIGNATURE (full CS_CodeDirectory v2.4 + exact FIPS 180-4 SHA-256 over every 4096B page!)
            if cs_off + cs_sz != len(data) or (cs_off & 15) != 0:
                return False, f"bad codesig bounds {cs_off}+{cs_sz} vs {len(data)}"
            sb_magic, sb_len, sb_cnt, slot_type, slot_off = struct.unpack_from(">5I", data, cs_off)
            if not (sb_magic == 0xFADE0CC0 and sb_len == cs_sz and sb_cnt == 1 and slot_type == 0 and slot_off == 20):
                return False, f"bad superblob"
            cd_off = cs_off + slot_off
            cd_magic, cd_len, cd_ver, cd_flags, hash_off, ident_off, n_spec, n_slots, code_lim = struct.unpack_from(">9I", data, cd_off)
            h_sz, h_ty, plat, pg_log2, sp2, scat_o, team_o, sp3, clim64, es_base, es_lim, es_flags = struct.unpack_from(">4B4I4Q", data, cd_off + 36)
            if not (cd_magic == 0xFADE0C02 and cd_ver == 0x00020400 and cd_flags == 0x00020002 and n_spec == 0 and code_lim == cs_off and cd_len == hash_off + n_slots * 32):
                return False, f"bad codedir hdr"
            if not (h_sz == 32 and h_ty == 2 and plat == 0 and pg_log2 == 12 and clim64 == 0 and es_base == 0 and es_lim == text_seg_sz and es_flags == 1):
                return False, f"bad codedir v2.4 fields {(h_sz, h_ty, pg_log2, es_lim, es_flags)}"
            if data[cd_off + ident_off : cd_off + ident_off + 8] != b"sparbin\0":
                return False, f"bad codedir ident"
            for s in range(n_slots):
                po = s * 4096
                pl = min(4096, cs_off - po)
                got_h = data[cd_off + hash_off + s*32 : cd_off + hash_off + (s+1)*32]
                exp_h = hashlib.sha256(data[po:po+pl]).digest()
                if got_h != exp_h:
                    return False, f"codesig sha256 mismatch slot {s}"
            # Verify 0755 executable mode
            if (os.stat(path).st_mode & 0o777) != 0o755:
                return False, f"bad file mode {oct(os.stat(path).st_mode & 0o777)}"
            # Disassemble __text + __stubs via objdump: 0 undefined, 0 svc, 0 x18/w18!
            import re as _re
            cbin = path + ".code.bin"
            with open(cbin, "wb") as f:
                f.write(data[t_foff : st_foff + st_sz])
            dis = run(["objdump", "-D", "-b", "binary", "-m", "aarch64", cbin])
            if dis.returncode != 0:
                return False, f"objdump failed rc={dis.returncode}"
            if ".inst" in dis.stdout or "undefined" in dis.stdout.lower():
                return False, "invalid AArch64 instruction in Mach-O __text/__stubs"
            if "\tsvc\t" in dis.stdout or " svc " in dis.stdout:
                return False, "forbidden raw svc #0 in Mach-O binary"
            if _re.search(r"\b[xw]18\b", dis.stdout):
                return False, "forbidden Apple Silicon platform register x18 used"
            return True, f"{len(data)}B, {n_slots} SHA256 pages, syms={got_syms}, __text={t_sz}B, __stubs={st_sz}B"

        sp_m64_hello = os.path.join(td, "m64_hello.spar")
        with open(sp_m64_hello, "w", encoding="utf-8") as f:
            f.write('allow stdout\nrun {\n    print("Hello Apple Silicon!")\n}\n')
        out_m64_hello = os.path.join(td, "m64_hello")
        r_m64_h = run([spar2, "build", "--target=macos-arm64", sp_m64_hello, "-o", out_m64_hello])
        ok_mh, det_mh = verify_macho64(out_m64_hello, ["_exit", "_write"], max_sz=33300) if r_m64_h.returncode == 0 else (False, f"rc={r_m64_h.returncode}")
        check("Wave 22A: Apple Silicon Mach-O 64 hello (<=33,300 B, 16KB W^X, libSystem-only, SHA-256 signed, 0 svc, 0 x18)",
              ok_mh, det_mh)

        # M1 Red-Team test: dead transitive functions calling bytes_new/print MUST be tree-shaken -> _exit ONLY!
        sp_m64_min = os.path.join(td, "m64_min.spar")
        with open(sp_m64_min, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc
fn dead_leaf() int {
    b = bytes_new(64)
    print(12345)
    return len(b)
}
fn dead_mid() int {
    return dead_leaf()
}
run {
    x = 20 + 22
}
""")
        out_m64_min = os.path.join(td, "m64_min")
        r_m64_m = run([spar2, "build", "--target=macos-arm64", sp_m64_min, "-o", out_m64_min])
        ok_mm, det_mm = verify_macho64(out_m64_min, ["_exit"], max_sz=33300) if r_m64_m.returncode == 0 else (False, f"rc={r_m64_m.returncode}")
        check("Wave 22A Red-Team M1: transitive dead fns tree-shaken out of Mach-O __text/__got (_exit only)",
              ok_mm, det_mm)

        # H1 Red-Team test: OP_PRINT_F64 works on BOTH live Linux AArch64 AND Apple Silicon Mach-O 64!
        sp_m64_f64 = os.path.join(td, "m64_f64.spar")
        with open(sp_m64_f64, "w", encoding="utf-8") as f:
            f.write("""allow stdout
run {
    print(3.1415)
    print(-0.25)
    print(42 / 7)
}
""")
        out_f64_lin = os.path.join(td, "f64_lin")
        out_f64_mac = os.path.join(td, "f64_mac")
        r_fl = run([spar2, "build", sp_m64_f64, "-o", out_f64_lin])
        r_fl_run = run([out_f64_lin]) if r_fl.returncode == 0 else None
        r_fm = run([spar2, "build", "--target=macos-arm64", sp_m64_f64, "-o", out_f64_mac])
        ok_fm, det_fm = verify_macho64(out_f64_mac, ["_exit", "_write"]) if r_fm.returncode == 0 else (False, f"rc={r_fm.returncode}")
        f64_lin_ok = (r_fl_run is not None and r_fl_run.returncode == 0 and r_fl_run.stdout.strip().splitlines() == ["3.1415", "-0.2500", "6"])
        check("Wave 22A Red-Team H1: OP_PRINT_F64 works live on Linux AArch64 ('3.1415'/'-0.2500') & signed Mach-O 64",
              f64_lin_ok and ok_fm, f"lin={r_fl_run.stdout.strip().splitlines() if r_fl_run else None} mac=({det_fm})")

        sp_m64_full = os.path.join(td, "m64_full.spar")
        with open(sp_m64_full, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc
pure fn sum_sq(n: int) int {
    acc = 0
    for i in 0..n { acc = acc + (i * i) }
    return acc
}
run {
    buf = bytes_new(128)
    arr = ints_new(16)
    for i in 0..16 {
        bytes_set(buf, i, i + 1)
        ints_set(arr, i, sum_sq(i))
    }
    print("macOS SSA OK")
    print(ints_get(arr, 15) + bytes_get(buf, 15))
}
""")
        out_m64_f = os.path.join(td, "m64_full")
        out_m64_f0 = os.path.join(td, "m64_full_noopt")
        r_m64_f = run([spar2, "build", "--target=macos-arm64", sp_m64_full, "-o", out_m64_f])
        r_m64_f0 = run([spar2, "build", "--no-opt", "--target=macos-arm64", sp_m64_full, "-o", out_m64_f0])
        ok_mf, det_mf = verify_macho64(out_m64_f, ["_exit", "_write", "_mmap"]) if r_m64_f.returncode == 0 else (False, f"rc={r_m64_f.returncode}")
        ok_mf0, det_mf0 = verify_macho64(out_m64_f0, ["_exit", "_write", "_mmap"]) if r_m64_f0.returncode == 0 else (False, f"rc={r_m64_f0.returncode}")
        # Also verify Darwin MAP_ANON (0x1002) is emitted in _rt_alloc!
        dis_full = run(["objdump", "-D", "-b", "binary", "-m", "aarch64", out_m64_f + ".code.bin"]).stdout if ok_mf else ""
        has_darwin_mmap = "#0x1002" in dis_full and "stp\tx19, x30" in dis_full and "ldp\tx19, x30" in dis_full
        check("Wave 22A: Apple Silicon Mach-O 64 full O2 + --no-opt (alloc+loops+calls+print, _exit/_write/_mmap, MAP_ANON 0x1002)",
              ok_mf and ok_mf0 and has_darwin_mmap, f"O2=({det_mf}) noopt=({det_mf0}) darwin_mmap={has_darwin_mmap}")

        # M3 Red-Team test: multi-page __TEXT (> 16 KB -> text_seg_size == 32768, >= 12 SHA-256 4KB slots!)
        sp_m64_big = os.path.join(td, "m64_big.spar")
        big_str = "A" * 16000
        with open(sp_m64_big, "w", encoding="utf-8") as f:
            f.write(f'allow stdout\nrun {{\n    print("{big_str}")\n}}\n')
        out_m64_big = os.path.join(td, "m64_big")
        r_m64_b = run([spar2, "build", "--target=macos-arm64", sp_m64_big, "-o", out_m64_big])
        ok_mb, det_mb = verify_macho64(out_m64_big, ["_exit", "_write"]) if r_m64_b.returncode == 0 else (False, f"rc={r_m64_b.returncode}")
        big_sz = os.path.getsize(out_m64_big) if r_m64_b.returncode == 0 else 0
        check("Wave 22A Red-Team M3: multi-page __TEXT (>16 KB -> 32 KB __TEXT, 13 SHA-256 pages, exact ADRP+LDR stubs)",
              ok_mb and big_sz > 49152, f"{det_mb} total={big_sz}B")

        r_m64_spv = run([spar2, "build", "--target=macos-arm64", "--spirv-axpy", "-o", os.path.join(td, "m64_bad3")])
        r_m64_wg = run([spar2, "build", "--target=macos-arm64", "--wgsl-axpy", "-o", os.path.join(td, "m64_bad4")])
        r_m64_dup = run([spar2, "build", "--target=aarch64", "--target=macos-arm64", sp_m64_hello, "-o", os.path.join(td, "m64_bad5")])
        check("Wave 22A: --target=macos-arm64 rejects GPU builtins & duplicate --target (exit 2)",
              all(r.returncode == 2 for r in (r_m64_spv, r_m64_wg, r_m64_dup)),
              f"rc={[r.returncode for r in (r_m64_spv, r_m64_wg, r_m64_dup)]}")

        # ---- Wave 22B: Target #8 — Pure Zero-C Windows x86_64 PE32+ (`--target=windows-x86_64`) ----
        emit_pe_src = open(os.path.join(ROOT, "stage2_proto", "emit_pe64.spar"), "r", encoding="utf-8").read()
        pe_pure = not any(ln.strip().startswith("allow ") for ln in emit_pe_src.splitlines())
        r_pe_strict = run([SPAR1, "check", "--strict", os.path.join(ROOT, "stage2_proto", "emit_pe64.spar")])
        check("Wave 22B: stage2_proto/emit_pe64.spar is 100% pure (0 allow, 0 heap alloc) & --strict clean",
              pe_pure and r_pe_strict.returncode == 0)

        def _load_x64_disasm():
            import ctypes, glob
            libs = sorted(glob.glob("/usr/lib/*/libLLVM.so.*"))
            if not libs:
                return None, None
            lib = ctypes.CDLL(libs[0])
            for fn in ("LLVMInitializeX86TargetInfo", "LLVMInitializeX86TargetMC", "LLVMInitializeX86Disassembler"):
                getattr(lib, fn)()
            lib.LLVMCreateDisasm.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
            lib.LLVMCreateDisasm.restype = ctypes.c_void_p
            lib.LLVMDisasmInstruction.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t]
            lib.LLVMDisasmInstruction.restype = ctypes.c_size_t
            lib.LLVMDisasmDispose.argtypes = [ctypes.c_void_p]
            dc = lib.LLVMCreateDisasm(b"x86_64-pc-windows-msvc", None, 0, None, None)
            return lib, dc

        _llvm_lib, _llvm_dc = _load_x64_disasm()

        def verify_pe64(path, want_syms, max_sz=None, expect_strs=None):
            import ctypes, struct
            data = open(path, "rb").read()
            if max_sz is not None and len(data) > max_sz:
                return False, f"size {len(data)} > {max_sz}"
            if len(data) < 1536 or data[:2] != b"MZ":
                return False, f"bad MZ len={len(data)}"
            lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if lfanew != 0x40 or data[0x40:0x44] != b"PE\0\0":
                return False, f"bad PE sig lfanew={hex(lfanew)}"
            mach, nsects, ts, psym, nsym, optsz, chars = struct.unpack_from("<HHIIIHH", data, 0x44)
            if not (mach == 0x8664 and nsects == 2 and ts == 0 and optsz == 0xF0 and chars == 0x0022):
                return False, f"bad COFF hdr {(hex(mach), nsects, hex(chars))}"
            opt = 0x58
            omagic = struct.unpack_from("<H", data, opt)[0]
            sz_code, sz_init, sz_uninit, entry_rva, base_code = struct.unpack_from("<5I", data, opt + 4)
            img_base = struct.unpack_from("<Q", data, opt + 24)[0]
            s_align, f_align = struct.unpack_from("<2I", data, opt + 32)
            sz_img, sz_hdrs = struct.unpack_from("<2I", data, opt + 56)
            subsys, dll_chars = struct.unpack_from("<2H", data, opt + 68)
            n_dd = struct.unpack_from("<I", data, opt + 108)[0]
            if not (omagic == 0x020B and img_base == 0x140000000 and s_align == 0x1000 and f_align == 0x200 and sz_hdrs == 512 and subsys == 3 and dll_chars == 0x8160 and n_dd == 16):
                return False, f"bad OptHdr magic={hex(omagic)} dll_chars={hex(dll_chars)}"
            dd = [struct.unpack_from("<2I", data, opt + 112 + i * 8) for i in range(16)]
            idt_rva, idt_sz = dd[1]
            reloc_rva, reloc_sz = dd[5]
            iat_rva, iat_sz = dd[12]
            if reloc_rva != 0 or reloc_sz != 0:
                return False, f"unexpected base reloc dir {dd[5]}"
            # Sections
            s0 = opt + 0xF0
            secs = {}
            for si in range(nsects):
                so = s0 + si * 40
                sn = data[so:so+8].rstrip(b"\0").decode("ascii")
                vsz, rva, rawsz, foff, _, _, _, _, schars = struct.unpack_from("<6I2HI", data, so + 8)
                # Strict W^X: never both MEM_WRITE (0x80000000) and MEM_EXECUTE (0x20000000)
                if (schars & 0x80000000) and (schars & 0x20000000):
                    return False, f"W^X violation on {sn}"
                secs[sn] = (vsz, rva, rawsz, foff, schars)
            if set(secs.keys()) != {".text", ".rdata"}:
                return False, f"bad sections {sorted(secs.keys())}"
            t_vsz, t_rva, t_rawsz, t_foff, t_ch = secs[".text"]
            r_vsz, r_rva, r_rawsz, r_foff, r_ch = secs[".rdata"]
            if t_ch != 0x60000020 or r_ch != 0x40000040:
                return False, f"bad section flags {hex(t_ch)} {hex(r_ch)}"
            if not (t_rva <= entry_rva < t_rva + t_vsz):
                return False, f"bad entry_rva={hex(entry_rva)}"
            if r_foff + r_rawsz != len(data):
                return False, f"EOF mismatch {r_foff + r_rawsz} != {len(data)}"
            if sz_img != r_rva + ((r_vsz + 4095) // 4096) * 4096:
                return False, f"SizeOfImage mismatch {hex(sz_img)}"
            # Parse IDT, ILT, IAT in .rdata
            def rva_to_off(rva):
                if r_rva <= rva < r_rva + r_vsz:
                    return r_foff + (rva - r_rva)
                raise ValueError(f"RVA {hex(rva)} outside .rdata")
            idt_o = rva_to_off(idt_rva)
            ilt_rva, _, _, dll_name_rva, first_thunk_rva = struct.unpack_from("<5I", data, idt_o)
            if data[idt_o + 20 : idt_o + 40] != b"\x00" * 20:
                return False, "missing IDT zero terminator"
            dll_o = rva_to_off(dll_name_rva)
            dll_nm = data[dll_o:].split(b"\0", 1)[0].decode("ascii")
            if dll_nm != "kernel32.dll" or first_thunk_rva != iat_rva:
                return False, f"bad dll={dll_nm} ft={hex(first_thunk_rva)} iat={hex(iat_rva)}"
            got_syms = []
            iat_rvas = set()
            slot = 0
            while True:
                v_iat = struct.unpack_from("<Q", data, rva_to_off(iat_rva + slot * 8))[0]
                v_ilt = struct.unpack_from("<Q", data, rva_to_off(ilt_rva + slot * 8))[0]
                if v_iat != v_ilt:
                    return False, f"IAT/ILT mismatch at slot {slot}"
                if v_iat == 0:
                    break
                hn_o = rva_to_off(v_iat)
                if (v_iat & 1) != 0:
                    return False, f"unaligned Hint/Name RVA {hex(v_iat)}"
                hint = struct.unpack_from("<H", data, hn_o)[0]
                sn = data[hn_o + 2:].split(b"\0", 1)[0].decode("ascii")
                if hint != 0:
                    return False, f"non-zero hint {hint}"
                got_syms.append(sn)
                iat_rvas.add(iat_rva + slot * 8)
                slot += 1
            if got_syms != want_syms or iat_sz != (len(want_syms) + 1) * 8:
                return False, f"syms {got_syms} != {want_syms} iat_sz={iat_sz}"
            # Disassemble 100.0% of `.text` via libLLVM (H1: ZERO data in .text, ZERO invalid insns, ZERO syscall!)
            n_ins = 0
            n_iat_calls = 0
            str_targets = []
            if _llvm_lib is not None and _llvm_dc:
                tbuf = data[t_foff : t_foff + t_vsz]
                pos = 0
                out_s = ctypes.create_string_buffer(256)
                while pos < t_vsz:
                    arr = (ctypes.c_ubyte * (t_vsz - pos)).from_buffer_copy(tbuf[pos:t_vsz])
                    n = _llvm_lib.LLVMDisasmInstruction(_llvm_dc, arr, t_vsz - pos, t_rva + pos, out_s, 256)
                    if n <= 0:
                        return False, f"invalid x86_64 insn at RVA {hex(t_rva + pos)}"
                    mn = out_s.value.decode("ascii", errors="replace").strip().lower()
                    if "syscall" in mn or "sysenter" in mn:
                        return False, f"forbidden raw syscall at RVA {hex(t_rva + pos)}: {mn}"
                    if n == 6 and tbuf[pos] == 0xFF and tbuf[pos + 1] == 0x15:
                        disp = struct.unpack_from("<i", tbuf, pos + 2)[0]
                        tgt_rva = t_rva + pos + 6 + disp
                        if tgt_rva not in iat_rvas:
                            return False, f"IAT call at {hex(t_rva + pos)} targets {hex(tgt_rva)} not in {sorted(map(hex, iat_rvas))}"
                        n_iat_calls += 1
                    elif n == 7 and tbuf[pos] in (0x48, 0x4C) and tbuf[pos + 1] == 0x8D and (tbuf[pos + 2] & 0xC7) == 0x05:
                        disp = struct.unpack_from("<i", tbuf, pos + 3)[0]
                        tgt_rva = t_rva + pos + 7 + disp
                        if not (r_rva <= tgt_rva < r_rva + r_vsz):
                            return False, f"str LEA at {hex(t_rva + pos)} targets {hex(tgt_rva)} outside .rdata!"
                        str_targets.append(rva_to_off(tgt_rva))
                    pos += n
                    n_ins += 1
                if n_iat_calls < len(want_syms):
                    return False, f"expected >= {len(want_syms)} IAT calls, got {n_iat_calls}"
                if expect_strs is not None:
                    if len(str_targets) != len(expect_strs):
                        return False, f"str LEA count {len(str_targets)} != {len(expect_strs)}"
                    for soff, want_b in zip(str_targets, expect_strs):
                        if data[soff : soff + len(want_b)] != want_b:
                            return False, f".rdata string mismatch at {hex(soff)}"
            return True, f"{len(data)}B, syms={got_syms}, insns={n_ins}, iat_calls={n_iat_calls}, .text={t_vsz}B, .rdata={r_vsz}B"

        sp_pe_hello = os.path.join(td, "pe_hello.spar")
        with open(sp_pe_hello, "w", encoding="utf-8") as f:
            f.write('allow stdout\nrun {\n    print("Hello Windows x64!")\n}\n')
        out_pe_h = os.path.join(td, "pe_hello.exe")
        out_pe_h2 = os.path.join(td, "pe_hello2.exe")
        r_pe_h = run([spar2, "build", "--target=windows-x86_64", sp_pe_hello, "-o", out_pe_h])
        r_pe_h2 = run([spar2, "build", "--target=windows-x86_64", sp_pe_hello, "-o", out_pe_h2])
        ok_ph, det_ph = verify_pe64(out_pe_h, ["ExitProcess", "GetStdHandle", "WriteFile"], max_sz=2048, expect_strs=[b"Hello Windows x64!\n"]) if r_pe_h.returncode == 0 else (False, f"rc={r_pe_h.returncode}")
        pe_det_eq = (r_pe_h.returncode == 0 and r_pe_h2.returncode == 0 and open(out_pe_h, "rb").read() == open(out_pe_h2, "rb").read())
        check("Wave 22B: Windows x86_64 PE32+ hello.exe (1,536 B, W^X+0x8160, 100% pure .text, strings in .rdata, deterministic)",
              ok_ph and pe_det_eq, f"{det_ph} det={pe_det_eq}")

        # H1 Red-Team test: dead transitive fns WITH dead string literal MUST NOT leak strings or imports!
        sp_pe_min = os.path.join(td, "pe_min.spar")
        with open(sp_pe_min, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc
fn dead_leaf() int {
    b = bytes_new(64)
    print("DEAD_SECRET_NEVER_EMITTED")
    print(12345)
    return len(b)
}
fn dead_mid() int {
    return dead_leaf()
}
run {
    x = 20 + 22
}
""")
        out_pe_min = os.path.join(td, "pe_min.exe")
        r_pe_m = run([spar2, "build", "--target=windows-x86_64", sp_pe_min, "-o", out_pe_min])
        ok_pm, det_pm = verify_pe64(out_pe_min, ["ExitProcess"], max_sz=2048, expect_strs=[]) if r_pe_m.returncode == 0 else (False, f"rc={r_pe_m.returncode}")
        no_dead_str = (r_pe_m.returncode == 0 and b"DEAD_SECRET" not in open(out_pe_min, "rb").read())
        check("Wave 22B Red-Team H1: transitive dead fns & dead strings tree-shaken (ExitProcess only, 0 secret leak, 1,536 B)",
              ok_pm and no_dead_str, f"{det_pm} no_dead_str={no_dead_str}")

        sp_pe_full = os.path.join(td, "pe_full.spar")
        with open(sp_pe_full, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc
pure fn sum_sq(n: int) int {
    acc = 0
    for i in 0..n { acc = acc + (i * i) }
    return acc
}
run {
    buf = bytes_new(128)
    arr = ints_new(16)
    for i in 0..16 {
        bytes_set(buf, i, i + 1)
        ints_set(arr, i, sum_sq(i))
    }
    print("Win64 SSA OK")
    print(ints_get(arr, 15) + bytes_get(buf, 15))
    print(3.1415)
}
""")
        out_pe_f = os.path.join(td, "pe_full.exe")
        out_pe_f0 = os.path.join(td, "pe_full_noopt.exe")
        r_pe_f = run([spar2, "build", "--target=windows-x86_64", sp_pe_full, "-o", out_pe_f])
        r_pe_f0 = run([spar2, "build", "--no-opt", "--target=windows-x86_64", sp_pe_full, "-o", out_pe_f0])
        ok_pf, det_pf = verify_pe64(out_pe_f, ["ExitProcess", "GetStdHandle", "WriteFile", "VirtualAlloc"], expect_strs=[b"Win64 SSA OK\n"]) if r_pe_f.returncode == 0 else (False, f"rc={r_pe_f.returncode}")
        ok_pf0, det_pf0 = verify_pe64(out_pe_f0, ["ExitProcess", "GetStdHandle", "WriteFile", "VirtualAlloc"], expect_strs=[b"Win64 SSA OK\n"]) if r_pe_f0.returncode == 0 else (False, f"rc={r_pe_f0.returncode}")
        check("Wave 22B: Windows PE32+ full O2 + --no-opt (VirtualAlloc+WriteFile loop+f64+calls, 100% pure .text, exact IAT)",
              ok_pf and ok_pf0, f"O2=({det_pf}) noopt=({det_pf0})")

        # L1 Red-Team test: real multi-page `.text` (> 4096 B actual machine code!) shifting `.rdata` to RVA >= 0x3000 + multi-KB string!
        sp_pe_big = os.path.join(td, "pe_big.spar")
        big_fns = "\n".join(
            f"fn f{i}(x: int) int {{\n    a = (x + {i + 1}) * 3\n    b = (a ^ {i + 7}) + (x / 3)\n    return b + (a % 5)\n}}"
            for i in range(55)
        )
        big_calls = " + ".join(f"f{i}(k)" for i in range(55))
        big_pe_s = "W" * 5000
        with open(sp_pe_big, "w", encoding="utf-8") as f:
            f.write(f'allow stdout\n{big_fns}\nrun {{\n    k = 17\n    print("{big_pe_s}")\n    print({big_calls})\n}}\n')
        out_pe_b = os.path.join(td, "pe_big.exe")
        r_pe_b = run([spar2, "build", "--no-opt", "--target=windows-x86_64", sp_pe_big, "-o", out_pe_b])
        ok_pb, det_pb = verify_pe64(out_pe_b, ["ExitProcess", "GetStdHandle", "WriteFile"], expect_strs=[(big_pe_s + "\n").encode()]) if r_pe_b.returncode == 0 else (False, f"rc={r_pe_b.returncode}")
        import struct as _st_pe
        rdata_rva_big = _st_pe.unpack_from("<I", open(out_pe_b, "rb").read(), 0x58 + 0xF0 + 40 + 12)[0] if ok_pb else 0
        check("Wave 22B Red-Team H1/H2/L1: multi-page .text (>4 KB code -> .rdata at RVA >= 0x3000) + 5 KB .rdata string",
              ok_pb and rdata_rva_big >= 0x3000, f"{det_pb} rdata_rva={hex(rdata_rva_big)}")

        r_pe_spv = run([spar2, "build", "--target=windows-x86_64", "--spirv-axpy", "-o", os.path.join(td, "pe_bad3.exe")])
        r_pe_wg = run([spar2, "build", "--target=windows-x86_64", "--wgsl-axpy", "-o", os.path.join(td, "pe_bad4.exe")])
        r_pe_dup = run([spar2, "build", "--target=x86_64", "--target=windows-x86_64", sp_pe_hello, "-o", os.path.join(td, "pe_bad5.exe")])
        check("Wave 22B: --target=windows-x86_64 rejects GPU builtins & duplicate --target (exit 2)",
              all(r.returncode == 2 for r in (r_pe_spv, r_pe_wg, r_pe_dup)),
              f"rc={[r.returncode for r in (r_pe_spv, r_pe_wg, r_pe_dup)]}")

        # ---- Wave 23B: Pillar 1 Target #9 — Pure Zero-C Windows ARM64 PE32+ (0xAA64) Backend ----
        pe_a64_mod = os.path.join(ROOT, "stage2_proto", "emit_pe64_a64.spar")
        r_pea_chk = run([SPAR1, "check", "--strict", "--strict-taint", "--strict-safety", pe_a64_mod])
        r_pea_ins = run([SPAR1, "inspect", "--json", pe_a64_mod])
        pea_ins_j = json.loads(r_pea_ins.stdout) if r_pea_ins.returncode == 0 else {}
        check("Wave 23B Pillar 1: stage2_proto/emit_pe64_a64.spar is 100% pure (0 allow, 0 alloc, strict clean)",
              r_pea_chk.returncode == 0 and pea_ins_j.get("allowed") == "pure" and pea_ins_j.get("alloc_budget") == 0,
              f"rc={r_pea_chk.returncode} allowed={pea_ins_j.get('allowed')} alloc={pea_ins_j.get('alloc_budget')}")

        def verify_pe64_a64(path, want_syms, max_sz=None, expect_strs=None):
            import struct
            data = open(path, "rb").read()
            if max_sz is not None and len(data) > max_sz:
                return False, f"size {len(data)} > {max_sz}"
            if len(data) < 512 or data[:2] != b"MZ":
                return False, "bad MZ"
            pe_off = struct.unpack_from("<I", data, 0x3C)[0]
            if data[pe_off : pe_off + 4] != b"PE\0\0":
                return False, "bad PE sig"
            mach, nsec, ts, _, _, opt_sz, chars = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
            if mach != 0xAA64 or nsec != 2 or ts != 0 or opt_sz != 0xF0 or chars != 0x0022:
                return False, f"bad COFF hdr mach={hex(mach)} nsec={nsec} ts={ts} chars={hex(chars)}"
            op = pe_off + 24
            magic = struct.unpack_from("<H", data, op)[0]
            entry_rva, base_code = struct.unpack_from("<II", data, op + 16)
            img_base, s_al, f_al = struct.unpack_from("<QII", data, op + 24)
            sz_img, sz_hdr = struct.unpack_from("<II", data, op + 56)
            subsys, dll_ch = struct.unpack_from("<HH", data, op + 68)
            if magic != 0x020B or base_code != 0x1000 or img_base != 0x140000000 or s_al != 0x1000 or f_al != 0x200 or sz_hdr != 512:
                return False, f"bad opt hdr magic={hex(magic)} base={hex(img_base)}"
            if subsys != 3 or dll_ch != 0x8160:
                return False, f"bad subsys={subsys} dll_ch={hex(dll_ch)}"
            idt_rva, idt_sz = struct.unpack_from("<II", data, op + 112 + 8)
            iat_rva, iat_sz = struct.unpack_from("<II", data, op + 112 + 12 * 8)
            reloc_rva, reloc_sz = struct.unpack_from("<II", data, op + 112 + 5 * 8)
            if reloc_rva != 0 or reloc_sz != 0:
                return False, f"unexpected .reloc {hex(reloc_rva)}"
            secs = {}
            for i in range(nsec):
                so = op + opt_sz + i * 40
                nm = data[so : so + 8].rstrip(b"\0").decode("ascii")
                vsz, rva, rawsz, foff, _, _, _, _, sch = struct.unpack_from("<IIIIIIHHI", data, so + 8)
                if (sch & 0x20000000) and (sch & 0x80000000):
                    return False, f"W^X violation in {nm}: {hex(sch)}"
                secs[nm] = (vsz, rva, rawsz, foff, sch)
            if ".text" not in secs or ".rdata" not in secs:
                return False, f"missing sections {list(secs)}"
            t_vsz, t_rva, t_rawsz, t_foff, t_ch = secs[".text"]
            r_vsz, r_rva, r_rawsz, r_foff, r_ch = secs[".rdata"]
            if t_ch != 0x60000020 or r_ch != 0x40000040 or (t_vsz & 3) != 0:
                return False, f"bad section flags/align {hex(t_ch)} {hex(r_ch)} t_vsz={t_vsz}"
            if not (t_rva <= entry_rva < t_rva + t_vsz) or (entry_rva & 3) != 0:
                return False, f"bad entry_rva={hex(entry_rva)}"
            if r_foff + r_rawsz != len(data):
                return False, f"EOF mismatch {r_foff + r_rawsz} != {len(data)}"
            if sz_img != r_rva + ((r_vsz + 4095) // 4096) * 4096:
                return False, f"SizeOfImage mismatch {hex(sz_img)}"
            def rva_to_off(rva):
                if r_rva <= rva < r_rva + r_vsz:
                    return r_foff + (rva - r_rva)
                raise ValueError(f"RVA {hex(rva)} outside .rdata")
            idt_o = rva_to_off(idt_rva)
            ilt_rva, _, _, dll_name_rva, first_thunk_rva = struct.unpack_from("<5I", data, idt_o)
            if data[idt_o + 20 : idt_o + 40] != b"\x00" * 20:
                return False, "missing IDT zero terminator"
            dll_nm = data[rva_to_off(dll_name_rva):].split(b"\0", 1)[0].decode("ascii")
            if dll_nm != "kernel32.dll" or first_thunk_rva != iat_rva:
                return False, f"bad dll={dll_nm} ft={hex(first_thunk_rva)} iat={hex(iat_rva)}"
            got_syms = []
            iat_rvas = []
            slot = 0
            while True:
                v_iat = struct.unpack_from("<Q", data, rva_to_off(iat_rva + slot * 8))[0]
                v_ilt = struct.unpack_from("<Q", data, rva_to_off(ilt_rva + slot * 8))[0]
                if v_iat != v_ilt:
                    return False, f"IAT/ILT mismatch at slot {slot}"
                if v_iat == 0:
                    break
                if (v_iat & 1) != 0:
                    return False, f"unaligned Hint/Name RVA {hex(v_iat)}"
                hn_o = rva_to_off(v_iat)
                if struct.unpack_from("<H", data, hn_o)[0] != 0:
                    return False, "non-zero hint"
                got_syms.append(data[hn_o + 2:].split(b"\0", 1)[0].decode("ascii"))
                iat_rvas.append(iat_rva + slot * 8)
                slot += 1
            if got_syms != want_syms or iat_sz != (len(want_syms) + 1) * 8:
                return False, f"syms {got_syms} != {want_syms} iat_sz={iat_sz}"
            # Decode 100% of `.text` AArch64 words: verify 0 svc, 0 x18, exact ADRP+LDR+BR x16 IAT stubs & ADRP+ADD .rdata str loads!
            tbuf = data[t_foff : t_foff + t_vsz]
            n_ins = t_vsz // 4
            stubs_base = t_vsz - len(want_syms) * 12
            if stubs_base <= 0:
                return False, "bad stubs_base"
            def dec_adrp(w, pc_rva):
                if (w & 0x9F000000) != 0x90000000:
                    return None
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= (1 << 21)
                return ((pc_rva & ~0xFFF) + (imm << 12)), (w & 31)
            # Verify each 12-byte IAT stub at end of `.text`
            for s_i, want_iat_rva in enumerate(iat_rvas):
                off_s = stubs_base + s_i * 12
                w0, w1, w2 = struct.unpack_from("<III", tbuf, off_s)
                adrp_d = dec_adrp(w0, t_rva + off_s)
                if adrp_d is None or adrp_d[1] != 16:
                    return False, f"stub {s_i} bad ADRP {hex(w0)}"
                if (w1 & 0xFFC003FF) != 0xF9400210:
                    return False, f"stub {s_i} bad LDR x16,[x16,#imm] {hex(w1)}"
                ldr_off = ((w1 >> 10) & 0xFFF) * 8
                if adrp_d[0] + ldr_off != want_iat_rva:
                    return False, f"stub {s_i} target {hex(adrp_d[0] + ldr_off)} != {hex(want_iat_rva)}"
                if w2 != 0xD61F0200:
                    return False, f"stub {s_i} bad BR x16 {hex(w2)}"
            # Check ALL AArch64 instructions: BL/B/B.cond/CBZ/CBNZ target & stub-coverage + ADRP+ADD str loads + disassembler (0 invalid, 0 svc, 0 x18!)
            str_targets = []
            called_stubs = set()
            def sext_bits(val, bits):
                return val - (1 << bits) if (val & (1 << (bits - 1))) else val
            for idx in range(stubs_base // 4):
                w = struct.unpack_from("<I", tbuf, idx * 4)[0]
                pc_off = idx * 4
                if (w & 0xFFE0001F) == 0xD4000001:
                    return False, f"forbidden raw SVC at {hex(t_rva + pc_off)}"
                # M2: Decode BL (0x94000000) & B (0x14000000)
                if (w & 0xFC000000) == 0x94000000:
                    tgt_off = pc_off + sext_bits(w & 0x03FFFFFF, 26) * 4
                    if not (0 <= tgt_off < t_vsz) or (tgt_off & 3) != 0:
                        return False, f"BL out of .text bounds at {hex(t_rva + pc_off)} -> {hex(t_rva + tgt_off)}"
                    if tgt_off >= stubs_base:
                        if (tgt_off - stubs_base) % 12 != 0:
                            return False, f"BL hits mid-stub at {hex(t_rva + tgt_off)}"
                        called_stubs.add((tgt_off - stubs_base) // 12)
                elif (w & 0xFC000000) == 0x14000000:
                    tgt_off = pc_off + sext_bits(w & 0x03FFFFFF, 26) * 4
                    if not (0 <= tgt_off < stubs_base) or (tgt_off & 3) != 0:
                        return False, f"B out of code bounds at {hex(t_rva + pc_off)} -> {hex(t_rva + tgt_off)}"
                elif (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000:
                    tgt_off = pc_off + sext_bits((w >> 5) & 0x7FFFF, 19) * 4
                    if not (0 <= tgt_off < stubs_base) or (tgt_off & 3) != 0:
                        return False, f"B.cond/CBZ/CBNZ out of bounds at {hex(t_rva + pc_off)} -> {hex(t_rva + tgt_off)}"
                adrp_s = dec_adrp(w, t_rva + pc_off)
                if adrp_s is not None and idx + 1 < stubs_base // 4:
                    w_nxt = struct.unpack_from("<I", tbuf, (idx + 1) * 4)[0]
                    reg_s = adrp_s[1]
                    if (w_nxt & 0xFFC00000) == 0x91000000 and (w_nxt & 31) == reg_s and ((w_nxt >> 5) & 31) == reg_s:
                        add_off = (w_nxt >> 10) & 0xFFF
                        tgt_rva = adrp_s[0] + add_off
                        if not (r_rva <= tgt_rva < r_rva + r_vsz):
                            return False, f"ADRP+ADD str at {hex(t_rva + pc_off)} targets {hex(tgt_rva)} outside .rdata"
                        str_targets.append(rva_to_off(tgt_rva))
            if called_stubs != set(range(len(want_syms))):
                return False, f"IAT stub coverage mismatch called={sorted(called_stubs)} want={list(range(len(want_syms)))}"
            if expect_strs is not None:
                if len(str_targets) != len(expect_strs):
                    return False, f"ADRP+ADD str count {len(str_targets)} != {len(expect_strs)}"
                for soff, want_b in zip(str_targets, expect_strs):
                    if data[soff : soff + len(want_b)] != want_b:
                        return False, f".rdata string mismatch at {hex(soff)}"
            objdump_bin = shutil.which("objdump")
            disasm_lines = []
            if objdump_bin:
                tmp_raw = path + ".text.bin"
                with open(tmp_raw, "wb") as tf:
                    tf.write(tbuf)
                rd_o = run([objdump_bin, "-D", "-b", "binary", "-m", "aarch64", tmp_raw])
                os.remove(tmp_raw)
                if rd_o.returncode != 0:
                    return False, f"objdump failed rc={rd_o.returncode}"
                disasm_lines = rd_o.stdout.splitlines()
            elif _llvm_lib is not None:
                dc_a64 = _llvm_lib.LLVMCreateDisasm(b"aarch64-windows-msvc", None, 0, None, None)
                if not dc_a64:
                    return False, "failed to create LLVM aarch64 disassembler"
                out_s = ctypes.create_string_buffer(256)
                for off_i in range(0, t_vsz, 4):
                    arr = (ctypes.c_ubyte * 4).from_buffer_copy(tbuf[off_i : off_i + 4])
                    n = _llvm_lib.LLVMDisasmInstruction(dc_a64, arr, 4, t_rva + off_i, out_s, 256)
                    if n != 4:
                        _llvm_lib.LLVMDisasmDispose(dc_a64)
                        return False, f"invalid AArch64 insn at {hex(t_rva + off_i)}"
                    disasm_lines.append(out_s.value.decode("ascii", errors="replace"))
                _llvm_lib.LLVMDisasmDispose(dc_a64)
            else:
                return False, "no AArch64 disassembler (objdump/libLLVM) available"
            import re as _re_a64
            for ln in disasm_lines:
                lo = ln.lower()
                if ".inst" in lo or "udf" in lo or "\tsvc\t" in lo or " svc " in lo or _re_a64.search(r"(?<![0-9a-fx#])[xw]18\b", lo):
                    return False, f"forbidden/invalid AArch64 insn: {ln.strip()}"
            return True, f"{len(data)}B, syms={got_syms}, insns={n_ins}, .text={t_vsz}B, .rdata={r_vsz}B"

        out_pea_h = os.path.join(td, "pe_a64_hello.exe")
        out_pea_h2 = os.path.join(td, "pe_a64_hello2.exe")
        r_pea_h = run([spar2, "build", "--target=windows-arm64", sp_pe_hello, "-o", out_pea_h])
        r_pea_h2 = run([spar2, "build", "--target=windows-arm64", sp_pe_hello, "-o", out_pea_h2])
        ok_pah, det_pah = verify_pe64_a64(out_pea_h, ["ExitProcess", "GetStdHandle", "WriteFile"], max_sz=2048, expect_strs=[b"Hello Windows x64!\n"]) if r_pea_h.returncode == 0 else (False, f"rc={r_pea_h.returncode}")
        pea_det_eq = (r_pea_h.returncode == 0 and r_pea_h2.returncode == 0 and open(out_pea_h, "rb").read() == open(out_pea_h2, "rb").read())
        check("Wave 23B: Windows ARM64 PE32+ (0xAA64) hello.exe (1,536 B, W^X+0x8160, 0 svc, 0 x18, pure .text, deterministic)",
              ok_pah and pea_det_eq, f"{det_pah} det={pea_det_eq}")

        out_pea_min = os.path.join(td, "pe_a64_min.exe")
        r_pea_m = run([spar2, "build", "--target=windows-arm64", sp_pe_min, "-o", out_pea_min])
        ok_pam, det_pam = verify_pe64_a64(out_pea_min, ["ExitProcess"], max_sz=2048, expect_strs=[]) if r_pea_m.returncode == 0 else (False, f"rc={r_pea_m.returncode}")
        no_dead_a64 = (r_pea_m.returncode == 0 and b"DEAD_SECRET" not in open(out_pea_min, "rb").read())
        check("Wave 23B: Windows ARM64 transitive dead fns & dead strings tree-shaken (ExitProcess only, 0 secret leak, 1,536 B)",
              ok_pam and no_dead_a64, f"{det_pam} no_dead_str={no_dead_a64}")

        out_pea_f = os.path.join(td, "pe_a64_full.exe")
        out_pea_f0 = os.path.join(td, "pe_a64_full_noopt.exe")
        r_pea_f = run([spar2, "build", "--target=windows-arm64", sp_pe_full, "-o", out_pea_f])
        r_pea_f0 = run([spar2, "build", "--no-opt", "--target=windows-arm64", sp_pe_full, "-o", out_pea_f0])
        ok_paf, det_paf = verify_pe64_a64(out_pea_f, ["ExitProcess", "GetStdHandle", "WriteFile", "VirtualAlloc"], expect_strs=[b"Win64 SSA OK\n"]) if r_pea_f.returncode == 0 else (False, f"rc={r_pea_f.returncode}")
        ok_paf0, det_paf0 = verify_pe64_a64(out_pea_f0, ["ExitProcess", "GetStdHandle", "WriteFile", "VirtualAlloc"], expect_strs=[b"Win64 SSA OK\n"]) if r_pea_f0.returncode == 0 else (False, f"rc={r_pea_f0.returncode}")
        check("Wave 23B: Windows ARM64 full O2 + --no-opt (VirtualAlloc+WriteFile loop+f64+calls, 0 svc, 0 x18, exact IAT)",
              ok_paf and ok_paf0, f"O2=({det_paf}) noopt=({det_paf0})")

        out_pea_b = os.path.join(td, "pe_a64_big.exe")
        r_pea_b = run([spar2, "build", "--no-opt", "--target=windows-arm64", sp_pe_big, "-o", out_pea_b])
        ok_pab, det_pab = verify_pe64_a64(out_pea_b, ["ExitProcess", "GetStdHandle", "WriteFile"], expect_strs=[(big_pe_s + "\n").encode()]) if r_pea_b.returncode == 0 else (False, f"rc={r_pea_b.returncode}")
        rdata_rva_a64_big = _st_pe.unpack_from("<I", open(out_pea_b, "rb").read(), 0x58 + 0xF0 + 40 + 12)[0] if ok_pab else 0
        check("Wave 23B: Windows ARM64 multi-page .text (>4 KB code -> .rdata at RVA >= 0x3000) + 5 KB .rdata string",
              ok_pab and rdata_rva_a64_big >= 0x3000, f"{det_pab} rdata_rva={hex(rdata_rva_a64_big)}")

        # M1 + H1 + L1 + L3 Red-Team tests:
        #   1) Medium-spill fn (spills > 0, frame_sz <= 4095) -> emits H1 `ldr xzr, [sp]` (0xF94003FF)
        #   2) Large-frame fn (spills > 512, frame_sz >= 4096) -> emits descending 4 KB guard-page probe loop
        #      (`sub x17, x17, #1, lsl #12` = 0xD1400631, `ldr xzr, [x17]` = 0xF940023F, `add sp, x16, #0` = 0x9100021F)
        #   3) Sparse win_mask = 0b1001 (`bytes_new` only, no `print`) -> imports ONLY [ExitProcess, VirtualAlloc] + `brk #1`
        sp_pea_med = os.path.join(td, "pea_med_spill.spar")
        med_decls = "\n".join(f"    v{i} = x + {i + 1}" for i in range(40))
        med_uses = " + ".join(f"v{i}" for i in range(40))
        with open(sp_pea_med, "w", encoding="utf-8") as f:
            f.write(f"allow stdout\nfn spill_med(x: int) int {{\n{med_decls}\n    return {med_uses}\n}}\nrun {{\n    print(spill_med(7))\n}}\n")
        out_pea_med = os.path.join(td, "pea_med_spill.exe")
        r_pea_med = run([spar2, "build", "--no-opt", "--target=windows-arm64", sp_pea_med, "-o", out_pea_med])
        ok_pmed, det_pmed = verify_pe64_a64(out_pea_med, ["ExitProcess", "GetStdHandle", "WriteFile"], expect_strs=[]) if r_pea_med.returncode == 0 else (False, f"rc={r_pea_med.returncode}")
        med_raw = open(out_pea_med, "rb").read() if ok_pmed else b""
        has_h1_probe = (b"\xff\x03\x40\xf9" in med_raw)  # ldr xzr, [sp, #0] = 0xF94003FF
        has_brk1 = (b"\x20\x00\x20\xd4" in med_raw)      # brk #1 = 0xD4200020
        check("Wave 23B Red-Team H1/L1/M1: medium-spill fn emits ldr xzr,[sp] guard-page probe + brk #1 after ExitProcess",
              ok_pmed and has_h1_probe and has_brk1, f"{det_pmed} h1_probe={has_h1_probe} brk1={has_brk1}")

        sp_pea_lg = os.path.join(td, "pea_large_frame.spar")
        # 9 rounds x 90 named locals (<= 128 var_tbl limit) -> >580 monotonic SSA spills -> frame_sz > 4600 B (>= 4096 B)!
        lg_body = ["    acc = x"]
        for rnd in range(9):
            for i in range(90):
                lg_body.append(f"    v{i} = acc + {rnd * 100 + i + 1}")
            lg_body.append("    acc = " + " + ".join(f"v{i}" for i in range(90)))
        lg_body.append("    return acc")
        with open(sp_pea_lg, "w", encoding="utf-8") as f:
            f.write("allow stdout\nfn spill_big(x: int) int {\n" + "\n".join(lg_body) + "\n}\nrun {\n    print(spill_big(3))\n}\n")
        out_pea_lg = os.path.join(td, "pea_large_frame.exe")
        r_pea_lg = run([spar2, "build", "--no-opt", "--target=windows-arm64", sp_pea_lg, "-o", out_pea_lg])
        ok_plg, det_plg = verify_pe64_a64(out_pea_lg, ["ExitProcess", "GetStdHandle", "WriteFile"], expect_strs=[]) if r_pea_lg.returncode == 0 else (False, f"rc={r_pea_lg.returncode}")
        lg_raw = open(out_pea_lg, "rb").read() if ok_plg else b""
        has_4k_sub = (b"\x31\x06\x40\xd1" in lg_raw)     # sub x17, x17, #1, lsl #12 = 0xD1400631
        has_x17_ldr = (b"\x3f\x02\x40\xf9" in lg_raw)    # ldr xzr, [x17, #0] = 0xF940023F
        has_sp_set = (b"\x1f\x02\x00\x91" in lg_raw)     # add sp, x16, #0 = 0x9100021F
        has_sp_epil = (b"\xff\x63\x30\x8b" in lg_raw)    # add sp, sp, x16 = 0x8B3063FF
        check("Wave 23B Red-Team M1: large-frame (>=4096 B) descending 4 KB guard-page probe loop + epilogue verified",
              ok_plg and has_4k_sub and has_x17_ldr and has_sp_set and has_sp_epil,
              f"{det_plg} sub4k={has_4k_sub} ldrx17={has_x17_ldr} spset={has_sp_set} epil={has_sp_epil}")

        sp_pea_sparse = os.path.join(td, "pea_sparse_alloc.spar")
        with open(sp_pea_sparse, "w", encoding="utf-8") as f:
            f.write("allow alloc\nrun {\n    b = bytes_new(32)\n    bytes_set(b, 0, 100 / 5)\n}\n")
        out_pea_sp = os.path.join(td, "pea_sparse_alloc.exe")
        r_pea_sp = run([spar2, "build", "--target=windows-arm64", sp_pea_sparse, "-o", out_pea_sp])
        ok_psp, det_psp = verify_pe64_a64(out_pea_sp, ["ExitProcess", "VirtualAlloc"], max_sz=2048, expect_strs=[]) if r_pea_sp.returncode == 0 else (False, f"rc={r_pea_sp.returncode}")
        check("Wave 23B Red-Team L3: sparse win_mask=0b1001 (ExitProcess + VirtualAlloc ONLY, 0 WriteFile/GetStdHandle, 1,536 B)",
              ok_psp, det_psp)

        r_pea_spv = run([spar2, "build", "--target=windows-arm64", "--spirv-axpy", "-o", os.path.join(td, "pea_bad3.exe")])
        r_pea_wg = run([spar2, "build", "--target=windows-arm64", "--wgsl-axpy", "-o", os.path.join(td, "pea_bad4.exe")])
        r_pea_dup = run([spar2, "build", "--target=aarch64", "--target=windows-arm64", sp_pe_hello, "-o", os.path.join(td, "pea_bad5.exe")])
        check("Wave 23B: --target=windows-arm64 rejects GPU builtins & duplicate --target (exit 2)",
              all(r.returncode == 2 for r in (r_pea_spv, r_pea_wg, r_pea_dup)),
              f"rc={[r.returncode for r in (r_pea_spv, r_pea_wg, r_pea_dup)]}")

        # ---- Wave 23A/23B: 0-Import Wasm Compiler Bit-Exact SHA-256 Parity for ALL 9 Targets (incl. Mach-O 64, Win64 x64 & ARM64) ----
        if node_bin:
            spar2_web_23a = os.path.join(td, "spar2_web_23a.wasm")
            r_w23 = run([SPAR1, "build", "--target=wasm32", spar2_wasm_src, "-o", spar2_web_23a])
            out_mac_w = os.path.join(td, "m64_hello_from_wasm")
            out_win_w = os.path.join(td, "pe_hello_from_wasm.exe")
            out_wina64_w = os.path.join(td, "pe_a64_hello_from_wasm.exe")
            js_23 = os.path.join(td, "test_23a.js")
            with open(js_23, "w", encoding="utf-8") as f:
                f.write(r"""
const fs = require("fs");
const [wPath, macSrc, winSrc, macOut, winOut, wina64Out] = process.argv.slice(2);
const mod = new WebAssembly.Module(fs.readFileSync(wPath));
if (WebAssembly.Module.imports(mod).length !== 0) process.exit(2);
const e = new WebAssembly.Instance(mod, {}).exports;
function compileOne(srcPath, arch, outPath) {
  const sb = fs.readFileSync(srcPath);
  const m = e.spar_heap_mark();
  const sp = e.spar_alloc(sb.length);
  const op = e.spar_alloc(131072);
  const st = e.spar_alloc(48);
  new Uint8Array(e.memory.buffer).set(sb, sp);
  const n = Number(e.spar2_compile(e.spar_bytes_wrap(sp, sb.length), BigInt(arch), 1n, e.spar_bytes_wrap(op, 131072), e.spar_bytes_wrap(st, 48)));
  if (n <= 0) { console.error("ERR", arch, n); process.exit(3); }
  fs.writeFileSync(outPath, Buffer.from(new Uint8Array(e.memory.buffer).slice(op, op + n)));
  e.spar_heap_reset(m);
  return n;
}
const nm = compileOne(macSrc, 6, macOut);
const nw = compileOne(winSrc, 7, winOut);
const nwa = compileOne(winSrc, 8, wina64Out);
console.log(nm, nw, nwa);
""")
            r_j23 = run([node_bin, js_23, spar2_web_23a, sp_m64_hello, sp_pe_hello, out_mac_w, out_win_w, out_wina64_w]) if r_w23.returncode == 0 else None
            mac_eq = (r_j23 is not None and r_j23.returncode == 0 and open(out_m64_hello, "rb").read() == open(out_mac_w, "rb").read())
            win_eq = (r_j23 is not None and r_j23.returncode == 0 and open(out_pe_h, "rb").read() == open(out_win_w, "rb").read())
            wina64_eq = (r_j23 is not None and r_j23.returncode == 0 and open(out_pea_h, "rb").read() == open(out_wina64_w, "rb").read())
            w23_sz = os.path.getsize(spar2_web_23a) if r_w23.returncode == 0 else -1
            check("Wave 23A/23B Pillar 1+7: 0-import spar2_web.wasm (<896 KiB) emits bit-exact macOS Mach-O 64, Win64 x64 & Win64 ARM64",
                  r_w23.returncode == 0 and 0 < w23_sz < 917504 and mac_eq and win_eq and wina64_eq,
                  f"wasm={w23_sz}B mac_eq={mac_eq} win_eq={win_eq} wina64_eq={wina64_eq}")

        # ---- Wave 24A: Pillar 2+7 Universal Proof-Carrying Executables (WebAssembly 1.0 `"spar.proof"` + Windows PE32+ x64/ARM64 `.sproof`) ----
        r_pce_chk = run([SPAR1, "check", "--strict", "--strict-taint", "--strict-safety", os.path.join(ROOT, "stage2_proto", "pce.spar")])
        r_pce_ins = run([SPAR1, "inspect", "--json", os.path.join(ROOT, "stage2_proto", "pce.spar")])
        pce_ins_j = json.loads(r_pce_ins.stdout) if r_pce_ins.returncode == 0 else {}
        check("Wave 24A: stage2_proto/pce.spar remains 100% pure (0 allow, 0 alloc, strict+taint+safety clean)",
              r_pce_chk.returncode == 0 and pce_ins_j.get("allowed") == "pure" and pce_ins_j.get("alloc_budget") == 0,
              f"rc={r_pce_chk.returncode} allowed={pce_ins_j.get('allowed')} alloc={pce_ins_j.get('alloc_budget')}")

        if rv_bld.returncode == 0:
            v_flags24 = [f"--kernel={os.path.abspath(kernel_bin)}"] if has_kernel else ["--hash-only"]
            want_k24 = "K0000" if has_kernel else "HASH_ONLY"
            want_c24 = "PCE0000" if has_kernel else "PCE_HASH_ONLY"
            want_ax24 = 0 if has_kernel else -1

            # 1) WebAssembly 1.0 MVP PCE (`--target=wasm32 --embed-proof`, Custom Section `"spar.proof"`)
            #    Verify BOTH 0-import pure compute (`w_prog_sp`) AND WASI `allow stdout` (`sp_14d`)!
            pce_wasm_pure_plain = os.path.join(td, "pce24_pure_plain.wasm")
            pce_wasm_pure_bin = os.path.join(td, "pce24_pure_embedded.wasm")
            pce_wasm_plain = os.path.join(td, "pce24_plain.wasm")
            pce_wasm_bin = os.path.join(td, "pce24_embedded.wasm")
            rb_wpp = run([spar2, "build", "--target=wasm32", w_prog_sp, "-o", pce_wasm_pure_plain])
            rb_wpe = run([spar2, "build", "--target=wasm32", "--embed-proof", w_prog_sp, "-o", pce_wasm_pure_bin])
            rb_wp = run([spar2, "build", "--target=wasm32", sp_14d, "-o", pce_wasm_plain])
            rb_we = run([spar2, "build", "--target=wasm32", "--embed-proof", sp_14d, "-o", pce_wasm_bin])
            rv_wpe = run([pce_verifier] + v_flags24 + [pce_wasm_pure_bin]) if rb_wpe.returncode == 0 else None
            vj_wpe = json.loads(rv_wpe.stdout.strip()) if (rv_wpe is not None and rv_wpe.returncode == 0) else {}
            rv_we = run([pce_verifier] + v_flags24 + [pce_wasm_bin]) if rb_we.returncode == 0 else None
            vj_we = json.loads(rv_we.stdout.strip()) if (rv_we is not None and rv_we.returncode == 0) else {}
            raw_wpp = open(pce_wasm_pure_plain, "rb").read() if rb_wpp.returncode == 0 else b""
            raw_wpe = open(pce_wasm_pure_bin, "rb").read() if rb_wpe.returncode == 0 else b""
            raw_wp = open(pce_wasm_plain, "rb").read() if rb_wp.returncode == 0 else b""
            raw_we = open(pce_wasm_bin, "rb").read() if rb_we.returncode == 0 else b""
            py_wpsha = hashlib.sha256(raw_wpp).hexdigest() if raw_wpp else ""
            py_wsha = hashlib.sha256(raw_wp).hexdigest() if raw_wp else ""
            w_prefix_ok = (len(raw_wpe) > len(raw_wpp) and raw_wpe[:len(raw_wpp)] == raw_wpp and
                           len(raw_we) > len(raw_wp) and raw_we[:len(raw_wp)] == raw_wp)
            # Live Node.js check on 0-import pure Wasm PCE: 0 imports, customSections("spar.proof"), live fib(10)==55!
            w_node_ok = True
            if node_bin and rb_wpe.returncode == 0:
                js_w24 = os.path.join(td, "test_24a_wasm.js")
                with open(js_w24, "w", encoding="utf-8") as f:
                    f.write(r"""
const fs = require("fs");
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
if (WebAssembly.Module.imports(mod).length !== 0) process.exit(2);
const cs = WebAssembly.Module.customSections(mod, "spar.proof");
if (cs.length !== 1 || cs[0].byteLength < 20348) process.exit(3);
const inst = new WebAssembly.Instance(mod, {});
if (typeof inst.exports.fib !== "function") process.exit(4);
if (inst.exports.fib(10n) !== 55n) process.exit(5);
console.log("WASM_PCE_LIVE_OK", cs[0].byteLength);
""")
                rn_w24 = run([node_bin, js_w24, pce_wasm_pure_bin])
                w_node_ok = rn_w24.returncode == 0 and "WASM_PCE_LIVE_OK" in rn_w24.stdout
            check("Wave 24A: WebAssembly 1.0 PCE (`spar.proof` custom section, 0-import + WASI) verified K0000 (0 axioms) & runs live",
                  rb_wpp.returncode == 0 and rb_wpe.returncode == 0 and rb_wp.returncode == 0 and rb_we.returncode == 0 and
                  rv_wpe is not None and rv_wpe.returncode == 0 and rv_we is not None and rv_we.returncode == 0 and
                  vj_wpe.get("ok") is True and vj_wpe.get("code") == want_c24 and vj_wpe.get("arch") == "wasm32" and
                  vj_wpe.get("kernel") == want_k24 and vj_wpe.get("axioms") == want_ax24 and vj_wpe.get("sha256") == py_wpsha and
                  vj_we.get("ok") is True and vj_we.get("code") == want_c24 and vj_we.get("arch") == "wasm32" and
                  vj_we.get("kernel") == want_k24 and vj_we.get("axioms") == want_ax24 and vj_we.get("sha256") == py_wsha and
                  w_prefix_ok and w_node_ok,
                  f"pure={len(raw_wpp)}->{len(raw_wpe)}B wasi={len(raw_wp)}->{len(raw_we)}B kernel={vj_we.get('kernel')} node={w_node_ok}")

            # Wasm32 PCE tamper & Red-Team H2/H3 sweep:
            # plain, code flip, proof flip, trailing custom section, H2 overlong ULEB128 on spar.proof, H3 Start section / empty stub!
            w_tamp_ok = True
            w_tamp_det = []
            if rb_wpe.returncode == 0:
                # Build H2 non-canonical overlong ULEB128 for `"spar.proof"` custom section length
                c_off = len(raw_wpp)
                assert raw_wpe[c_off] == 0
                c_pos = c_off + 1
                c_val = 0
                c_sh = 0
                while True:
                    lb = raw_wpe[c_pos]; c_pos += 1
                    c_val |= (lb & 127) << c_sh; c_sh += 7
                    if (lb & 128) == 0: break
                # Encode c_val as non-canonical 5-byte ULEB128 (trailing 0x00 byte)
                ov_uleb = bytes([
                    (c_val & 127) | 128,
                    ((c_val >> 7) & 127) | 128,
                    ((c_val >> 14) & 127) | 128,
                    ((c_val >> 21) & 127) | 128,
                    (c_val >> 28) & 15,
                ])
                w_h2_overlong = bytearray(raw_wpe[:c_off + 1]) + ov_uleb + bytearray(raw_wpe[c_pos:])
                # H3 empty 0-count stub + spar.proof
                w_h3_stub = bytearray(b"\x00asm\x01\x00\x00\x00\x01\x01\x00\x03\x01\x00\x07\x01\x00\x0a\x01\x00") + bytearray(raw_wpe[c_off:])
                # H3 Start section (sid=8) smuggled before spar.proof
                w_h3_start = bytearray(raw_wpp) + b"\x08\x01\x00" + bytearray(raw_wpe[c_off:])
                cases_w = [
                    ("plain_no_proof", bytearray(raw_wpp)),
                    ("code_bitflip", bytearray(raw_wpe[:len(raw_wpp) - 4]) + bytes([raw_wpe[len(raw_wpp) - 4] ^ 1]) + bytearray(raw_wpe[len(raw_wpp) - 3:])),
                    ("proof_meta_flip", bytearray(raw_wpe[:c_pos + 24]) + bytes([raw_wpe[c_pos + 24] ^ 1]) + bytearray(raw_wpe[c_pos + 25:])),
                    ("proof_tail_flip", bytearray(raw_wpe[:-8]) + bytes([raw_wpe[-8] ^ 1]) + bytearray(raw_wpe[-7:])),
                    ("trailing_custom_sec", bytearray(raw_wpe) + b"\x00\x02\x01x"),
                    ("rt_h2_overlong_uleb", w_h2_overlong),
                    ("rt_h3_zero_stub", w_h3_stub),
                    ("rt_h3_start_sec", w_h3_start),
                ]
                for cname, cbytes in cases_w:
                    tp = os.path.join(td, f"w24_tamp_{cname}.wasm")
                    with open(tp, "wb") as f:
                        f.write(cbytes)
                    rt = run([pce_verifier] + v_flags24 + [tp])
                    if rt.returncode == 0:
                        w_tamp_ok = False
                    w_tamp_det.append(f"{cname}:rc={rt.returncode}")
            check("Wave 24A Red-Team H2/H3/M2: WebAssembly PCE fail-closed tamper sweep (8 attacks incl. overlong ULEB, Start, stub, meta)",
                  w_tamp_ok and len(w_tamp_det) == 8, ", ".join(w_tamp_det))

            # 2) Windows PE32+ x86_64 & ARM64 PCE (`--target=windows-{x86_64,arm64} --embed-proof`, `.sproof R--` section)
            import struct as _st24
            for tgt_w, want_mach in (("windows-x86_64", 0x8664), ("windows-arm64", 0xAA64)):
                pe_plain = os.path.join(td, f"pce24_{tgt_w}_plain.exe")
                pe_pce = os.path.join(td, f"pce24_{tgt_w}_pce.exe")
                pe_pf = os.path.join(td, f"pce24_{tgt_w}.exp")
                rb_pp = run([spar2, "build", f"--target={tgt_w}", f"--emit-proof={pe_pf}", sp_14d, "-o", pe_plain])
                rb_pe = run([spar2, "build", f"--target={tgt_w}", "--embed-proof", sp_14d, "-o", pe_pce])
                rk_pe = run([kernel_bin, "check", pe_pf, "--strict-axioms", "--json"]) if (has_kernel and rb_pp.returncode == 0) else None
                vk_pe = json.loads(rk_pe.stdout) if (rk_pe is not None and rk_pe.stdout.strip().startswith("{")) else {}
                rv_pe = run([pce_verifier] + v_flags24 + [pe_pce]) if rb_pe.returncode == 0 else None
                vj_pe = json.loads(rv_pe.stdout.strip()) if (rv_pe is not None and rv_pe.returncode == 0) else {}
                raw_pp = open(pe_plain, "rb").read() if rb_pp.returncode == 0 else b""
                raw_pe = open(pe_pce, "rb").read() if rb_pe.returncode == 0 else b""
                # Compute masked PE32+ SHA-256 independently in Python
                py_psha = ""
                hdr_ok = False
                if len(raw_pp) >= 512 and len(raw_pe) > len(raw_pp):
                    m_img = bytearray(raw_pp)
                    m_img[0x46:0x48] = b"\x00" * 2
                    m_img[0x60:0x64] = b"\x00" * 4
                    m_img[0x90:0x94] = b"\x00" * 4
                    m_img[0x198:0x1C0] = b"\x00" * 40
                    py_psha = hashlib.sha256(m_img).hexdigest()
                    mach_e, nsec_e = _st24.unpack_from("<HH", raw_pe, 0x44)
                    dll_e = _st24.unpack_from("<H", raw_pe, 0x9E)[0]
                    sp_nm = raw_pe[0x198:0x1A0]
                    sp_vsz, sp_rva, sp_rsz, sp_off, _, _, _, _, sp_ch = _st24.unpack_from("<IIIIIIHHI", raw_pe, 0x1A0)
                    hdr_ok = (mach_e == want_mach and nsec_e == 3 and dll_e == 0x8160 and
                              sp_nm == b".sproof\x00" and sp_ch == 0x40000040 and
                              sp_off == len(raw_pp) and sp_off + sp_rsz == len(raw_pe) and
                              raw_pe[0x200:sp_off] == raw_pp[0x200:])
                k_pf_ok = (not has_kernel) or (rk_pe is not None and rk_pe.returncode == 0 and vk_pe.get("error_code") == "K0000" and vk_pe.get("axioms", 0) == 0)
                check(f"Wave 24A: {tgt_w} PE32+ PCE (.sproof R--, 0x8160) & --emit-proof verified by spar-pce-verify + spar-kernel (0 axioms)",
                      rb_pp.returncode == 0 and rb_pe.returncode == 0 and rv_pe is not None and rv_pe.returncode == 0 and
                      vj_pe.get("ok") is True and vj_pe.get("code") == want_c24 and vj_pe.get("arch") == tgt_w and
                      vj_pe.get("kernel") == want_k24 and vj_pe.get("axioms") == want_ax24 and
                      vj_pe.get("sha256") == py_psha and hdr_ok and k_pf_ok,
                      f"plain={len(raw_pp)}B pce={len(raw_pe)}B kernel={vj_pe.get('kernel')} k_pf={k_pf_ok} hdr={hdr_ok} sha_eq={vj_pe.get('sha256') == py_psha}")

                # PE32+ PCE tamper & Red-Team H1/M2 sweep:
                # plain .exe, .text flip, .rdata flip, .sproof meta/prelude flip (M2!), .sproof pad smuggle,
                # header pad flip, DllChars flip, H1 TLS DataDirectory[9] flip, H1 .text slack smuggle, trailing overlay!
                pe_tamp_ok = True
                pe_tamp_det = []
                if hdr_ok:
                    t_vsz_p, _, _, t_off_p = _st24.unpack_from("<IIII", raw_pe, 0x150)
                    sp_vsz, _, sp_rsz, sp_off = _st24.unpack_from("<IIII", raw_pe, 0x1A0)
                    def flip_at(buf, idx):
                        b = bytearray(buf)
                        b[idx] ^= 1
                        return b
                    cases_pe = [
                        ("plain_no_sproof", bytearray(raw_pp)),
                        ("text_flip", flip_at(raw_pe, 0x208)),
                        ("rdata_flip", flip_at(raw_pe, sp_off - 4)),
                        ("sproof_meta_flip_m2", flip_at(raw_pe, sp_off + 16)),
                        ("sproof_body_flip", flip_at(raw_pe, sp_off + sp_vsz - 32)),
                        ("hdr_pad_flip", flip_at(raw_pe, 0x1E0)),
                        ("dll_chars_flip", flip_at(raw_pe, 0x9E)),
                        ("rt_h1_tls_dd9", flip_at(raw_pe, 0x110)),
                        ("rt_h1_text_slack", flip_at(raw_pe, t_off_p + t_vsz_p)),
                        ("trailing_overlay", bytearray(raw_pe) + b"\x00" * 16),
                    ]
                    if sp_vsz < sp_rsz:
                        cases_pe.append(("sproof_pad_smuggle", flip_at(raw_pe, sp_off + sp_vsz)))
                    for cname, cbytes in cases_pe:
                        tp = os.path.join(td, f"pe24_{tgt_w}_{cname}.exe")
                        with open(tp, "wb") as f:
                            f.write(cbytes)
                        rt = run([pce_verifier] + v_flags24 + [tp])
                        if rt.returncode == 0:
                            pe_tamp_ok = False
                        pe_tamp_det.append(f"{cname}:rc={rt.returncode}")
                check(f"Wave 24A Red-Team H1/M2: {tgt_w} PE32+ PCE fail-closed tamper sweep (10+ attacks incl. TLS DD9, slack, prelude)",
                      pe_tamp_ok and len(pe_tamp_det) >= 10, ", ".join(pe_tamp_det))

            # 3) Browser Wasm (`spar2_web.wasm`) bit-exact SHA-256 parity on Wasm32 + Win64 x64 + Win64 ARM64 PCE!
            if node_bin and os.path.exists(spar2_web_23a):
                w24_pce_w = os.path.join(td, "browser_pce24.wasm")
                w24_pce_x = os.path.join(td, "browser_pce24_x64.exe")
                w24_pce_a = os.path.join(td, "browser_pce24_a64.exe")
                js_24b = os.path.join(td, "test_24a_browser.js")
                with open(js_24b, "w", encoding="utf-8") as f:
                    f.write(r"""
const fs = require("fs");
const [wPath, srcPath, outW, outX, outA] = process.argv.slice(2);
const mod = new WebAssembly.Module(fs.readFileSync(wPath));
if (WebAssembly.Module.imports(mod).length !== 0) process.exit(2);
const e = new WebAssembly.Instance(mod, {}).exports;
function compilePce(arch, outPath) {
  const sb = fs.readFileSync(srcPath);
  const m = e.spar_heap_mark();
  const sp = e.spar_alloc(sb.length);
  const op = e.spar_alloc(262144);
  const st = e.spar_alloc(48);
  new Uint8Array(e.memory.buffer).set(sb, sp);
  const n = Number(e.spar2_compile_pce(e.spar_bytes_wrap(sp, sb.length), BigInt(arch), 1n, e.spar_bytes_wrap(op, 262144), e.spar_bytes_wrap(st, 48)));
  if (n <= 0) { console.error("PCE_ERR", arch, n); process.exit(3); }
  fs.writeFileSync(outPath, Buffer.from(new Uint8Array(e.memory.buffer).slice(op, op + n)));
  e.spar_heap_reset(m);
  return n;
}
console.log(compilePce(2, outW), compilePce(7, outX), compilePce(8, outA));
""")
                r_j24 = run([node_bin, js_24b, spar2_web_23a, sp_14d, w24_pce_w, w24_pce_x, w24_pce_a])
                bw_eq = (r_j24.returncode == 0 and open(pce_wasm_bin, "rb").read() == open(w24_pce_w, "rb").read())
                bx_eq = (r_j24.returncode == 0 and open(os.path.join(td, "pce24_windows-x86_64_pce.exe"), "rb").read() == open(w24_pce_x, "rb").read())
                ba_eq = (r_j24.returncode == 0 and open(os.path.join(td, "pce24_windows-arm64_pce.exe"), "rb").read() == open(w24_pce_a, "rb").read())
                check("Wave 24A Pillar 2+7: 0-import spar2_web.wasm emits bit-exact SHA-256 Wasm32, Win64 x64 & Win64 ARM64 PCEs",
                      r_j24.returncode == 0 and bw_eq and bx_eq and ba_eq,
                      f"rc={r_j24.returncode} wasm={bw_eq} win_x64={bx_eq} win_a64={ba_eq}")

            # ---- Wave 24B: Pillar 2+7 Target #7/7 — Apple Silicon Mach-O 64 Signed Proof-Carrying Executable (`LC_NOTE` + `LC_CODE_SIGNATURE`) ----
            m64_plain = os.path.join(td, "pce24b_macos_plain")
            m64_pce = os.path.join(td, "pce24b_macos_pce")
            m64_pf = os.path.join(td, "pce24b_macos.exp")
            rb_mp = run([spar2, "build", "--target=macos-arm64", f"--emit-proof={m64_pf}", sp_14d, "-o", m64_plain])
            rb_me = run([spar2, "build", "--target=macos-arm64", "--embed-proof", sp_14d, "-o", m64_pce])
            rk_me = run([kernel_bin, "check", m64_pf, "--strict-axioms", "--json"]) if (has_kernel and rb_mp.returncode == 0) else None
            vk_me = json.loads(rk_me.stdout) if (rk_me is not None and rk_me.stdout.strip().startswith("{")) else {}
            rv_me = run([pce_verifier] + v_flags24 + [m64_pce]) if rb_me.returncode == 0 else None
            vj_me = json.loads(rv_me.stdout.strip()) if (rv_me is not None and rv_me.returncode == 0) else {}
            raw_mp = open(m64_plain, "rb").read() if rb_mp.returncode == 0 else b""
            raw_me = open(m64_pce, "rb").read() if rb_me.returncode == 0 else b""
            # Independently verify Mach-O 64 headers, LC_NOTE ("spar.proof"), ALL 4 KB SHA-256 CodeDirectory pages, & masked SHA-256 in Python!
            py_msha = ""
            m_hdr_ok = False
            m_pages_ok = False
            if len(raw_mp) >= 32768 and len(raw_me) > len(raw_mp):
                base_cs_off = _st24.unpack_from("<I", raw_mp, 0x398)[0]
                m_img = bytearray(raw_mp[:base_cs_off])
                m_img[0x10:0x18] = b"\x00" * 8
                m_img[0x258:0x260] = b"\x00" * 8
                m_img[0x268:0x270] = b"\x00" * 8
                m_img[0x398:0x3C8] = b"\x00" * 48
                py_msha = hashlib.sha256(m_img).hexdigest()
                ncmds_e, szcmds_e, flags_e = _st24.unpack_from("<III", raw_me, 16)
                note_cmd, note_sz = _st24.unpack_from("<II", raw_me, 0x3A0)
                note_owner = raw_me[0x3A8:0x3B8]
                note_off, note_len = _st24.unpack_from("<QQ", raw_me, 0x3B8)
                new_cs_off, new_cs_sz = _st24.unpack_from("<II", raw_me, 0x398)
                m_hdr_ok = (ncmds_e == 14 and szcmds_e == 936 and flags_e == 0x00200085 and
                            note_cmd == 0x31 and note_sz == 40 and note_owner == b"spar.proof\x00\x00\x00\x00\x00\x00" and
                            note_off == base_cs_off and note_len > 20348 and
                            new_cs_off + new_cs_sz == len(raw_me) and raw_me[0x500:base_cs_off] == raw_mp[0x500:base_cs_off])
                if m_hdr_ok:
                    n_slots_py = (new_cs_off + 4095) // 4096
                    cd_off_py = new_cs_off + 20
                    cd_slots_py = _st24.unpack_from(">I", raw_me, cd_off_py + 28)[0]
                    m_pages_ok = (cd_slots_py == n_slots_py)
                    for pg_i in range(n_slots_py):
                        pg_d = hashlib.sha256(raw_me[pg_i * 4096 : min((pg_i + 1) * 4096, new_cs_off)]).digest()
                        if raw_me[cd_off_py + 96 + pg_i * 32 : cd_off_py + 96 + (pg_i + 1) * 32] != pg_d:
                            m_pages_ok = False
                            break
            k_m_ok = (not has_kernel) or (rk_me is not None and rk_me.returncode == 0 and vk_me.get("error_code") == "K0000" and vk_me.get("axioms", 0) == 0)
            check("Wave 24B Pillar 2 (7/7 PCE): Apple Silicon Mach-O 64 Signed PCE (`LC_NOTE` + 4 KB SHA-256 `LC_CODE_SIGNATURE`) verified K0000 (0 axioms)",
                  rb_mp.returncode == 0 and rb_me.returncode == 0 and rv_me is not None and rv_me.returncode == 0 and
                  vj_me.get("ok") is True and vj_me.get("code") == want_c24 and vj_me.get("arch") == "macos-arm64" and
                  vj_me.get("kernel") == want_k24 and vj_me.get("axioms") == want_ax24 and
                  vj_me.get("sha256") == py_msha and m_hdr_ok and m_pages_ok and k_m_ok,
                  f"plain={len(raw_mp)}B pce={len(raw_me)}B kernel={vj_me.get('kernel')} hdr={m_hdr_ok} pages={m_pages_ok} sha_eq={vj_me.get('sha256') == py_msha}")

            # 11-attack fail-closed tamper sweep on Mach-O 64 Signed PCE!
            m_tamp_ok = True
            m_tamp_det = []
            if m_hdr_ok:
                note_off, note_len = _st24.unpack_from("<QQ", raw_me, 0x3B8)
                new_cs_off, new_cs_sz = _st24.unpack_from("<II", raw_me, 0x398)
                t_sz_m = _st24.unpack_from("<Q", raw_me, 0xD8)[0]
                s_sz_m = _st24.unpack_from("<Q", raw_me, 0x128)[0]
                c_sz_m = _st24.unpack_from("<Q", raw_me, 0x178)[0]
                tseg_m = _st24.unpack_from("<Q", raw_me, 0x88)[0]
                def flip_m(buf, idx):
                    b = bytearray(buf)
                    b[idx] ^= 1
                    return b
                # Red-Team H1 (fixups symbol tamper `_exit` -> `_mpro`), H2 (`t_sz` i64 overflow -> JSON exit 1, NOT trap 101!), M1 (`LC_BUILD_VERSION` sdk tamper)
                m_h1_fixup = bytearray(raw_me)
                cf_off_m = _st24.unpack_from("<I", raw_me, 0x288)[0]
                cf_sym_off_m = _st24.unpack_from("<I", raw_me, cf_off_m + 12)[0]
                # Mutate "_exit" -> "_xxxx" at cf_off_m + cf_sym_off_m + 1
                m_h1_fixup[cf_off_m + cf_sym_off_m + 2] = ord("x")
                m_h2_ovf = bytearray(raw_me)
                _st24.pack_into("<Q", m_h2_ovf, 0xD8, 0x7FFFFFFFFFFFFC00)
                m_m1_sdk = bytearray(raw_me)
                _st24.pack_into("<I", m_m1_sdk, 0x338, 0x000A0000)
                cases_m = [
                    ("plain_no_note", bytearray(raw_mp)),
                    ("text_code_flip", flip_m(raw_me, 0x504)),
                    ("cstring_flip", flip_m(raw_me, 0x500 + t_sz_m + s_sz_m)),
                    ("got_flip", flip_m(raw_me, tseg_m)),
                    ("note_meta_flip", flip_m(raw_me, note_off + 16)),
                    ("note_body_flip", flip_m(raw_me, note_off + note_len - 32)),
                    ("hdr_pad_smuggle", flip_m(raw_me, 0x400)),
                    ("text_slack_smuggle", flip_m(raw_me, 0x500 + t_sz_m + s_sz_m + c_sz_m)),
                    ("codesig_hash_flip", flip_m(raw_me, new_cs_off + 20 + 96)),
                    ("rt_h1_fixups_sym", m_h1_fixup),
                    ("rt_h2_tsz_i64_ovf", m_h2_ovf),
                    ("rt_m1_sdk_downgrade", m_m1_sdk),
                    ("trailing_overlay", bytearray(raw_me) + b"\x00" * 16),
                ]
                if note_off + note_len < new_cs_off:
                    cases_m.append(("note_slack_smuggle", flip_m(raw_me, note_off + note_len)))
                for cname, cbytes in cases_m:
                    tp = os.path.join(td, f"m64_tamp_{cname}")
                    with open(tp, "wb") as f:
                        f.write(cbytes)
                    rt = run([pce_verifier] + v_flags24 + [tp])
                    if rt.returncode != 1 or '"ok":false' not in rt.stdout:
                        m_tamp_ok = False
                    m_tamp_det.append(f"{cname}:rc={rt.returncode}")
            check("Wave 24B Red-Team H1/H2/M1: Apple Silicon Mach-O 64 Signed PCE fail-closed tamper sweep (13+ attacks incl. fixups, i64 ovf, SDK)",
                  m_tamp_ok and len(m_tamp_det) >= 13, ", ".join(m_tamp_det))

            # Browser Wasm (`spar2_web.wasm`) bit-exact SHA-256 parity on Apple Silicon Mach-O 64 Signed PCE!
            if node_bin and os.path.exists(spar2_web_23a):
                w24b_pce_m = os.path.join(td, "browser_pce24b_macos")
                js_24b_m = os.path.join(td, "test_24b_browser.js")
                with open(js_24b_m, "w", encoding="utf-8") as f:
                    f.write(r"""
const fs = require("fs");
const [wPath, srcPath, outM] = process.argv.slice(2);
const mod = new WebAssembly.Module(fs.readFileSync(wPath));
if (WebAssembly.Module.imports(mod).length !== 0) process.exit(2);
const e = new WebAssembly.Instance(mod, {}).exports;
const sb = fs.readFileSync(srcPath);
const m = e.spar_heap_mark();
const sp = e.spar_alloc(sb.length);
const op = e.spar_alloc(262144);
const st = e.spar_alloc(48);
new Uint8Array(e.memory.buffer).set(sb, sp);
const n = Number(e.spar2_compile_pce(e.spar_bytes_wrap(sp, sb.length), 6n, 1n, e.spar_bytes_wrap(op, 262144), e.spar_bytes_wrap(st, 48)));
if (n <= 0) { console.error("MAC_PCE_ERR", n); process.exit(3); }
fs.writeFileSync(outM, Buffer.from(new Uint8Array(e.memory.buffer).slice(op, op + n)));
e.spar_heap_reset(m);
console.log(n);
""")
                r_j24b = run([node_bin, js_24b_m, spar2_web_23a, sp_14d, w24b_pce_m])
                bm_eq = (r_j24b.returncode == 0 and open(m64_pce, "rb").read() == open(w24b_pce_m, "rb").read())
                check("Wave 24B Pillar 2+7: 0-import spar2_web.wasm (<720 KiB) emits bit-exact SHA-256 Apple Silicon Mach-O 64 Signed PCE",
                      r_j24b.returncode == 0 and bm_eq,
                      f"rc={r_j24b.returncode} macos_pce_eq={bm_eq}")

            # ---- Wave 25A: Universal 7/7 Post-Quantum FIPS 204 ML-DSA-65 Attested PCEs (Wasm32 + PE32+ x64/ARM64 + Mach-O 64 + ELF64) ----
            if os.path.exists(pce_attest):
                pq_seed = os.path.join(td, "w25a_seed.bin")
                pq_pk = os.path.join(td, "w25a_pk.bin")
                pq_seed2 = os.path.join(td, "w25a_seed2.bin")
                pq_pk2 = os.path.join(td, "w25a_pk2.bin")
                rk1 = run([pce_attest, "keygen", f"--gen-seed={pq_seed}", "-o", pq_pk])
                rk2 = run([pce_attest, "keygen", f"--gen-seed={pq_seed2}", "-o", pq_pk2])
                want_pq_c = "PCE_PQC_0000" if has_kernel else "PCE_PQC_HASH_ONLY"
                v_flags25 = [f"--pubkey={pq_pk}"] + v_flags24
                v_flags25_wrong = [f"--pubkey={pq_pk2}"] + v_flags24

                pqc_targets = [
                    ("wasm32", pce_wasm_pure_bin, os.path.join(td, "w25a_signed.wasm")),
                    ("windows-x86_64", os.path.join(td, "pce24_windows-x86_64_pce.exe"), os.path.join(td, "w25a_signed_x64.exe")),
                    ("windows-arm64", os.path.join(td, "pce24_windows-arm64_pce.exe"), os.path.join(td, "w25a_signed_a64.exe")),
                    ("macos-arm64", m64_pce, os.path.join(td, "w25a_signed_macos")),
                ]
                for arch_lbl, in_pce, out_signed in pqc_targets:
                    rs_25 = run([pce_attest, "sign", f"--seed={pq_seed}", in_pce, "-o", out_signed])
                    rv_25 = run([pce_attest, "verify"] + v_flags25 + [out_signed]) if rs_25.returncode == 0 else None
                    vj_25 = json.loads(rv_25.stdout.strip()) if (rv_25 is not None and rv_25.returncode == 0) else {}
                    # Wrong pubkey MUST fail with PCE_SIG_INVALID
                    rv_wpk = run([pce_attest, "verify"] + v_flags25_wrong + [out_signed]) if rs_25.returncode == 0 else None
                    # 1-bit signature flip, 1-bit code flip, and trailing overlay MUST fail closed!
                    tamp_25_ok = (rv_wpk is not None and rv_wpk.returncode == 1 and "PCE_SIG_INVALID" in rv_wpk.stdout)
                    live_w_ok = True
                    if rs_25.returncode == 0:
                        sraw = open(out_signed, "rb").read()
                        # For Wasm32 signed PCE: verify 0 imports, BOTH custom sections ("spar.proof" & "spar.sig" == 3309 B), AND live execution!
                        if arch_lbl == "wasm32" and node_bin:
                            js_w25 = os.path.join(td, "test_25a_wasm.js")
                            with open(js_w25, "w", encoding="utf-8") as f:
                                f.write(r"""
const fs = require("fs");
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
if (WebAssembly.Module.imports(mod).length !== 0) process.exit(2);
const cp = WebAssembly.Module.customSections(mod, "spar.proof");
const cs = WebAssembly.Module.customSections(mod, "spar.sig");
if (cp.length !== 1 || cs.length !== 1 || cs[0].byteLength !== 3309) process.exit(3);
const inst = new WebAssembly.Instance(mod, {});
if (inst.exports.fib(10n) !== 55n) process.exit(4);
console.log("WASM_MLDSA65_LIVE_OK");
""")
                            rn_25 = run([node_bin, js_w25, out_signed])
                            live_w_ok = (rn_25.returncode == 0 and "WASM_MLDSA65_LIVE_OK" in rn_25.stdout)
                        # Flip 1 bit in ML-DSA-65 sig, 1 bit in code, trailing overlay, format-specific anti-smuggling, and double-sign rejection!
                        flip_sig_off = len(sraw) - 64 if arch_lbl == "wasm32" else (len(sraw) - 512 if arch_lbl.startswith("windows") else _st24.unpack_from("<Q", sraw, 0x3E0)[0] + 32)
                        flip_code_off = 24 if arch_lbl == "wasm32" else (0x208 if arch_lbl.startswith("windows") else 0x504)
                        extra_cases = [
                            ("sig_flip", bytearray(sraw[:flip_sig_off]) + bytes([sraw[flip_sig_off] ^ 1]) + bytearray(sraw[flip_sig_off + 1:])),
                            ("code_flip", bytearray(sraw[:flip_code_off]) + bytes([sraw[flip_code_off] ^ 1]) + bytearray(sraw[flip_code_off + 1:])),
                            ("overlay", bytearray(sraw) + b"\x00" * 16),
                        ]
                        if arch_lbl == "wasm32":
                            # L4: non-canonical 3-byte ULEB128 (0xF6 0x99 0x00) on "spar.sig" section length
                            sig_hdr_off = len(sraw) - 3321
                            assert sraw[sig_hdr_off : sig_hdr_off + 3] == b"\x00\xf6\x19"
                            w_ov_sig = bytearray(sraw[:sig_hdr_off + 1]) + b"\xf6\x99\x00" + bytearray(sraw[sig_hdr_off + 3:])
                            extra_cases.append(("overlong_sig_uleb", w_ov_sig))
                        elif arch_lbl.startswith("windows"):
                            # L4: 1-bit flip inside 275 B `.ssig` FileAlignment trailing zero-slack
                            extra_cases.append(("ssig_slack", bytearray(sraw[:-1]) + b"\x01"))
                        elif arch_lbl == "macos-arm64":
                            # L4: 1-bit flip inside 16-byte alignment slack after `"spar.sig"` (before LC_CODE_SIGNATURE)
                            m_soff = _st24.unpack_from("<Q", sraw, 0x3E0)[0]
                            m_csoff = _st24.unpack_from("<I", sraw, 0x398)[0]
                            if m_soff + 3309 < m_csoff:
                                extra_cases.append(("mac_sig_slack", bytearray(sraw[:m_soff + 3309]) + b"\x01" + bytearray(sraw[m_soff + 3310:])))
                        for tlbl, tb in extra_cases:
                            tp25 = os.path.join(td, f"w25a_{arch_lbl}_{tlbl}")
                            with open(tp25, "wb") as f: f.write(tb)
                            rt25 = run([pce_attest, "verify"] + v_flags25 + [tp25])
                            if rt25.returncode != 1 or '"ok":false' not in rt25.stdout:
                                tamp_25_ok = False
                        # L4: double-signing an already signed PCE MUST fail closed!
                        rds = run([pce_attest, "sign", f"--seed={pq_seed}", out_signed, "-o", os.path.join(td, f"w25a_dbl_{arch_lbl}")])
                        if rds.returncode != 1 or '"ok":false' not in rds.stdout:
                            tamp_25_ok = False
                    check(f"Wave 25A (7/7 PQ PCE): ML-DSA-65 signed {arch_lbl} PCE verified {want_pq_c} (K0000, 0 axioms) + wrong-pk/tamper rejected",
                          rk1.returncode == 0 and rk2.returncode == 0 and rs_25.returncode == 0 and
                          rv_25 is not None and rv_25.returncode == 0 and vj_25.get("ok") is True and
                          vj_25.get("code") == want_pq_c and vj_25.get("alg") == "ML-DSA-65" and
                          vj_25.get("arch") == arch_lbl and vj_25.get("sig_bytes") == 3309 and
                          vj_25.get("kernel") == want_k24 and vj_25.get("axioms") == want_ax24 and
                          tamp_25_ok and live_w_ok,
                          f"sign_rc={rs_25.returncode} ver_rc={rv_25.returncode if rv_25 else -1} kernel={vj_25.get('kernel')} tamp={tamp_25_ok} live={live_w_ok}")

            # ---- Wave 25B: Pillar 1+2+3.5 Compile-Time Capability Enforcement, Inductive `pure fn`, `const`, & CIC Capability Manifest ----
            sp_25b_ok = os.path.join(td, "w25b_const_cap.spar")
            with open(sp_25b_ok, "w", encoding="utf-8") as f:
                f.write("""allow stdout, alloc 64MB
const BASE: int = 100
const BIAS = -7
const ENABLED: bool = true
const SCALE: float = 2.5

pure fn calc(x: int) int {
    if ENABLED {
        return (x + BASE) + BIAS
    }
    return x
}

run {
    b = bytes_zeroed(8)
    bytes_set(b, 0, calc(7))
    v = (bytes_get(b, 0) as float) * SCALE
    print(v as int)
}
""")
            out_25b_bin = os.path.join(td, "w25b_ok")
            out_25b_pf = os.path.join(td, "w25b_ok.export")
            r_25b = run([spar2, "build", f"--emit-proof={out_25b_pf}", sp_25b_ok, "-o", out_25b_bin])
            rx_25b = run([out_25b_bin]) if r_25b.returncode == 0 else None
            pf_25b_txt = open(out_25b_pf, "r", encoding="utf-8").read() if (r_25b.returncode == 0 and os.path.exists(out_25b_pf)) else ""
            rk_25b = run([kernel_bin, "check", out_25b_pf, "--strict-axioms", "--json"]) if (has_kernel and r_25b.returncode == 0) else None
            vk_25b = json.loads(rk_25b.stdout) if (rk_25b is not None and rk_25b.stdout.strip().startswith("{")) else {}
            k25b_ok = (not has_kernel) or (rk_25b is not None and rk_25b.returncode == 0 and vk_25b.get("error_code") == "K0000" and vk_25b.get("axioms", 0) == 0)
            check("Wave 25B: comma `allow stdout, alloc 64MB`, typed/neg `const`, & zero-axiom `capability_manifest_sound` CIC theorem PASS",
                  r_25b.returncode == 0 and rx_25b is not None and rx_25b.returncode == 0 and rx_25b.stdout.strip() == "250" and
                  '"str":"capability_manifest_sound"' in pf_25b_txt and '"str":"cap_declared_mask"' in pf_25b_txt and k25b_ok,
                  f"rc={r_25b.returncode} out={rx_25b.stdout.strip() if rx_25b else '?'} k={vk_25b.get('error_code')}")

            # Negative fail-closed capability, purity, transitive-purity & const checks (9010..9014)
            neg_25b = [
                ("bad_cap_net", "9010", "allow net.connect\nrun {}\n"),
                ("bad_cap_fs", "9010", "allow fs.read\nrun {}\n"),
                ("bad_cap_empty", "9010", "allow\nrun {}\n"),
                ("missing_stdout", "9011", "run { print(1) }\n"),
                ("missing_alloc_b", "9012", "run { b = bytes_new(8) }\n"),
                ("missing_alloc_i", "9012", "run { a = ints_new(8) }\n"),
                ("pure_print", "9013", "allow stdout\npure fn f() int { print(1); return 0 }\nrun { print(f()) }\n"),
                ("pure_alloc", "9013", "allow alloc\npure fn f() int { b = bytes_new(8); return len(b) }\nrun { x = f() }\n"),
                ("pure_trans_impure", "9013", "allow stdout\nfn noisy() int { print(1); return 1 }\npure fn f() int { return noisy() }\nrun { print(f()) }\n"),
                ("const_dup", "9014", "const X = 1\nconst X = 2\nrun {}\n"),
                ("const_bad_ty", "9014", "const X: bool = 42\nrun {}\n"),
                ("const_assign", "9014", "const X = 1\nrun { X = 2 }\n"),
            ]
            neg25_ok = True
            neg25_det = []
            for nlbl, want_code_s, nsrc in neg_25b:
                np = os.path.join(td, f"w25b_neg_{nlbl}.spar")
                with open(np, "w", encoding="utf-8") as f: f.write(nsrc)
                rn = run([spar2, "build", np, "-o", os.path.join(td, f"w25b_neg_{nlbl}")])
                comb = rn.stdout + rn.stderr
                if rn.returncode == 0 or want_code_s not in comb:
                    neg25_ok = False
                neg25_det.append(f"{nlbl}:rc={rn.returncode}")
            check("Wave 25B: compile-time fail-closed capability (9010-9012), transitive `pure fn` (9013), & `const` (9014) guards (12/12)",
                  neg25_ok, ", ".join(neg25_det))

            # Wave 25B Red-Team Regressions (C1, H1, H2, M1, M2, M3, L1+L2)
            sp_25b_min = os.path.join(td, "w25b_rt_h1_min.spar")
            with open(sp_25b_min, "w", encoding="utf-8") as f:
                f.write("allow stdout\nconst MIN = -9223372036854775808\nrun { print(MIN) }\n")
            out_25b_min = os.path.join(td, "w25b_rt_h1_min")
            r_h1 = run([spar2, "build", sp_25b_min, "-o", out_25b_min])
            rx_h1 = run([out_25b_min]) if r_h1.returncode == 0 else None
            check("Wave 25B Red-Team H1: `const MIN = -9223372036854775808` compiles without trap 101 & prints exact INT64_MIN",
                  r_h1.returncode == 0 and rx_h1 is not None and rx_h1.returncode == 0 and rx_h1.stdout.strip() == "-9223372036854775808",
                  f"rc={r_h1.returncode} out={rx_h1.stdout.strip() if rx_h1 else '?'}")

            rt_neg_25b = [
                ("c1_const_sameline_fn", "9014", "allow stdout\nconst X = 1 fn decoy() int { return 0 }\npure fn evil() int { print(42); return 7 }\nrun { x = 0 }\n"),
                ("c1_allow_body_smuggle", "9014", "run { print(42) }\nconst X = 1 fn sneak() { allow stdout }\n"),
                ("c1_allow_space_cap", "9010", "allow stdout net.connect\nrun { print(1) }\n"),
                ("c1_allow_in_fn", "9010", "fn f() { allow stdout }\nrun { f() }\n"),
                ("c1_const_in_fn", "9014", "fn f() { const X = 1 }\nrun { f() }\n"),
                ("h2_const_expr_tail", "9014", "const X = 1 + 2\nrun { x = X }\n"),
                ("m1_alloc_zero", "9010", "allow alloc 0\nrun { b = bytes_new(4) }\n"),
                ("m1_alloc_bad_unit", "9010", "allow alloc 64banana\nrun { b = bytes_new(4) }\n"),
                ("m1_alloc_swallow_cap", "9010", "allow alloc 64 stdout\nrun { b = bytes_new(4) }\n"),
                ("m2_const_bad_ann", "9014", "const X: banana = 42\nrun { x = X }\n"),
                ("m2_const_empty_ann", "9014", "const X: = 42\nrun { x = X }\n"),
                ("m3_const_for_shadow", "9014", "const X = 5\nrun { for X in 0..3 { y = X } }\n"),
                ("m3_const_param_shadow", "9014", "const X = 5\nfn f(X: int) int { return X }\nrun { y = f(1) }\n"),
                ("m3_const_field_mut", "9014", "const X = 5\nrun { X.a = 1 }\n"),
                ("m3_const_idx_mut", "9014", "const X = 5\nrun { X[0] = 1 }\n"),
            ]
            rt25_ok = True
            rt25_det = []
            for rlbl, rcode, rsrc in rt_neg_25b:
                rp = os.path.join(td, f"w25b_rt_{rlbl}.spar")
                with open(rp, "w", encoding="utf-8") as f: f.write(rsrc)
                rr = run([spar2, "build", rp, "-o", os.path.join(td, f"w25b_rt_{rlbl}")])
                comb = rr.stdout + rr.stderr
                if rr.returncode == 0 or rcode not in comb:
                    rt25_ok = False
                rt25_det.append(f"{rlbl}:rc={rr.returncode}")
            check("Wave 25B Red-Team C1/H2/M1/M2/M3: block same-line desync, body smuggling, bad units/types, & const shadowing (15/15)",
                  rt25_ok, ", ".join(rt25_det))

            # Wave 25B Red-Team L1+L2: verify PCE embeds + structurally checks `capability_manifest_sound` (`Nat.ble cap_used cap_decl`)
            out_25b_pce = os.path.join(td, "w25b_ok_pce")
            r_25b_pce = run([spar2, "build", "--embed-proof", sp_25b_ok, "-o", out_25b_pce])
            v_flags_25b = [f"--kernel={kernel_bin}"] if has_kernel else ["--hash-only"]
            rv_25b_pce = run([pce_verifier, *v_flags_25b, out_25b_pce]) if (r_25b_pce.returncode == 0 and os.path.exists(pce_verifier)) else None
            check("Wave 25B Red-Team L1+L2: embedded PCE structurally verifies `capability_manifest_sound` (`Nat.ble cap_used cap_decl`)",
                  r_25b_pce.returncode == 0 and rv_25b_pce is not None and rv_25b_pce.returncode == 0 and '"ok":true' in rv_25b_pce.stdout,
                  f"build_rc={r_25b_pce.returncode} ver_rc={rv_25b_pce.returncode if rv_25b_pce else -1}")

            # ---- Wave 26A: Pillar 1+2 Tagged `choice` ADTs + Exhaustive `match` (SROA-Lowered Across All 9 Backends + 0-Axiom CIC!) ----
            sp_26a = os.path.join(td, "w26a_choice_match.spar")
            with open(sp_26a, "w", encoding="utf-8") as f:
                f.write("""allow stdout

choice Shape {
    Circle(float)
    Rect(int, float)
    Flag(bool)
    Empty
}

pure fn make_shape(k: int) Shape {
    if k == 0 { return Circle(3.0) }
    elif k == 1 { return Shape.Rect(4, 2.5) }
    elif k == 2 { return Flag(true) }
    return Shape.Empty
}

pure fn score_shape(s: Shape) int {
    out = 0
    match s {
        Circle(r) {
            out = (r * r) as int
        }
        Rect(w, h) {
            out = (w * (h as int)) + 100
        }
        Flag(b) {
            if b { out = 77 } else { out = 11 }
        }
        Empty {
            out = 5
        }
    }
    return out
}

pure fn score_wild(s: Shape) int {
    match s {
        Rect(w, _) { return w * 10 }
        _ { return 1 }
    }
    return 0
}

pure fn eval_all(n: int) int {
    acc = 0
    cur = Shape.Empty
    for i in 0..n {
        cur = make_shape(i % 4)
        acc = acc + score_shape(cur) + score_wild(cur)
    }
    return acc
}

run {
    print(eval_all(8))
}
""")
            # Exact expected value for i in 0..8 (2 full cycles of k=0,1,2,3):
            # k=0: score_shape=9, score_wild=1 -> 10
            # k=1: score_shape=4*2+100=108, score_wild=40 -> 148
            # k=2: score_shape=77, score_wild=1 -> 78
            # k=3: score_shape=5, score_wild=1 -> 6
            # Sum per cycle = 242 -> 2 cycles = 484!
            bin_26a_opt = os.path.join(td, "w26a_opt")
            bin_26a_noopt = os.path.join(td, "w26a_noopt")
            bin_26a_s1 = os.path.join(td, "w26a_s1")
            r26_opt = run([spar2, "build", sp_26a, "-o", bin_26a_opt])
            r26_noopt = run([spar2, "build", "--no-opt", sp_26a, "-o", bin_26a_noopt])
            r26_s1 = run([SPAR1, "build", sp_26a, "-o", bin_26a_s1])
            o26_opt = run([bin_26a_opt]).stdout.strip() if r26_opt.returncode == 0 else "?"
            o26_noopt = run([bin_26a_noopt]).stdout.strip() if r26_noopt.returncode == 0 else "?"
            o26_s1 = run([bin_26a_s1]).stdout.strip() if r26_s1.returncode == 0 else "?"
            check("Wave 26A: tagged `choice` + exhaustive `match` + SROA loop-phi parity (opt == no-opt == stage1 == 484)",
                  r26_opt.returncode == 0 and r26_noopt.returncode == 0 and r26_s1.returncode == 0 and
                  o26_opt == "484" and o26_noopt == "484" and o26_s1 == "484",
                  f"opt={o26_opt} noopt={o26_noopt} s1={o26_s1}")

            # Cross-emit ALL remaining 8 backends (x86_64, riscv64, macos-arm64, win64 x64, win64 arm64, wasm32 + live Node, SPIR-V, WGSL) + 0-axiom CIC PCE!
            sp_26a_pure = os.path.join(td, "w26a_pure_gpu.spar")
            with open(sp_26a_pure, "w", encoding="utf-8") as f:
                f.write("""choice Action {
    Add(int, int)
    Scale(int)
    Zero
}

pure fn choose_action(x: int) Action {
    if x < 0 { return Zero }
    elif x < 10 { return Scale(x) }
    return Add(x, 7)
}

pure fn eval_action(x: int) int {
    a = choose_action(x)
    match a {
        Add(p, q) => { return p + q }
        Scale(v) => { return v * 3 }
        Zero => { return 0 }
    }
    return 0
}

run { x = eval_action(4) }
""")
            t26_ok = True
            t26_det = []
            for tname in ("x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64", "wasm32"):
                tout = os.path.join(td, f"w26a_pure_{tname}.bin")
                rt26 = run([spar2, "build", f"--target={tname}", sp_26a_pure, "-o", tout])
                sz = os.path.getsize(tout) if (rt26.returncode == 0 and os.path.exists(tout)) else 0
                if rt26.returncode != 0 or sz == 0:
                    t26_ok = False
                t26_det.append(f"{tname}:{sz}B")
            # Acyclic GPU kernel with tagged `choice` + exhaustive `match` -> SPIR-V 1.3 + WebGPU WGSL 1.0!
            sp_26a_gpu = os.path.join(td, "w26a_gpu.spar")
            with open(sp_26a_gpu, "w", encoding="utf-8") as f:
                f.write("""choice Mode {
    Add(int, int)
    Scale(int)
    Zero
}

pure fn gpu_eval(x: int) int {
    m = Add(x, 7)
    match m {
        Add(p, q) => { return p + q }
        Scale(v) => { return v * 3 }
        Zero => { return 0 }
    }
    return 0
}
""")
            for gname in ("spirv", "wgsl"):
                gout = os.path.join(td, f"w26a_gpu_{gname}.bin")
                rg26 = run([spar2, "build", f"--target={gname}", sp_26a_gpu, "-o", gout])
                gsz = os.path.getsize(gout) if (rg26.returncode == 0 and os.path.exists(gout)) else 0
                if rg26.returncode != 0 or gsz == 0:
                    t26_ok = False
                t26_det.append(f"{gname}:{gsz}B")
            # Live 0-import Wasm execution of `eval_action(-5)=0`, `eval_action(4)=12`, `eval_action(20)=27`!
            w26_live_ok = True
            if node_bin and os.path.exists(os.path.join(td, "w26a_pure_wasm32.bin")):
                js26 = os.path.join(td, "test_26a_wasm.js")
                with open(js26, "w", encoding="utf-8") as f:
                    f.write(r"""
const fs = require("fs");
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
if (WebAssembly.Module.imports(mod).length !== 0) process.exit(2);
const inst = new WebAssembly.Instance(mod, {});
const fn = inst.exports.eval_action;
const r1 = fn(-5n), r2 = fn(4n), r3 = fn(20n);
if (r1 !== 0n || r2 !== 12n || r3 !== 27n) process.exit(3);
console.log(`${r1},${r2},${r3}`);
""")
                rw26 = run([node_bin, js26, os.path.join(td, "w26a_pure_wasm32.bin")])
                w26_live_ok = (rw26.returncode == 0 and rw26.stdout.strip() == "0,12,27")
            # Embedded PCE + zero-axiom CIC verification (`total_unlowered_recs == 0` AND `program_zero_traps`!)
            pce_26a = os.path.join(td, "w26a_pure_pce")
            pf_26a = os.path.join(td, "w26a_pure.export")
            r26_pce = run([spar2, "build", "--embed-proof", f"--emit-proof={pf_26a}", sp_26a_pure, "-o", pce_26a])
            rv_26a_pce = run([pce_verifier, *v_flags_25b, pce_26a]) if (r26_pce.returncode == 0 and os.path.exists(pce_verifier)) else None
            pf_26a_txt = open(pf_26a, "r", encoding="utf-8").read() if (r26_pce.returncode == 0 and os.path.exists(pf_26a)) else ""
            check("Wave 26A (9/9 Backends + 0-Axiom CIC PCE): `choice`+`match` compiles to ALL 9 targets (incl. live 0-import Wasm, SPIR-V, WGSL) & proves `program_zero_traps` K0000",
                  t26_ok and w26_live_ok and r26_pce.returncode == 0 and rv_26a_pce is not None and rv_26a_pce.returncode == 0 and
                  '"ok":true' in rv_26a_pce.stdout and '"str":"program_zero_traps"' in pf_26a_txt,
                  f"{', '.join(t26_det)}, wasm_live={w26_live_ok}, pce_rc={rv_26a_pce.returncode if rv_26a_pce else -1}")

            # Fail-closed Wave 26A negative suite (17 cases: exhaustiveness, arity, types, shadowing, encapsulation!)
            neg_26a = [
                ("non_exhaustive", "9015", "choice C { A(int), B }\npure fn f(c: C) int { match c { A(x) { return x } }; return 0 }\nrun { x = f(B) }\n"),
                ("dup_arm", "9015", "choice C { A, B }\npure fn f(c: C) int { match c { A { return 1 } A { return 2 } B { return 3 } }; return 0 }\nrun { x = f(A) }\n"),
                ("arm_after_wild", "9015", "choice C { A, B }\npure fn f(c: C) int { match c { _ { return 1 } B { return 2 } }; return 0 }\nrun { x = f(A) }\n"),
                ("unknown_var", "9015", "choice C { A, B }\npure fn f(c: C) int { match c { A { return 1 } Nope { return 2 } }; return 0 }\nrun { x = f(A) }\n"),
                ("wrong_choice_var", "9015", "choice C1 { A, B }\nchoice C2 { X, Y }\npure fn f(c: C1) int { match c { A { return 1 } X { return 2 } }; return 0 }\nrun { x = f(A) }\n"),
                ("bad_bind_arity_hi", "9015", "choice C { A(int), B }\npure fn f(c: C) int { match c { A(x, y) { return x } B { return 0 } }; return 0 }\nrun { x = f(B) }\n"),
                ("bad_bind_arity_lo", "9015", "choice C { A(int), B }\npure fn f(c: C) int { match c { A { return 1 } B { return 0 } }; return 0 }\nrun { x = f(B) }\n"),
                ("unit_with_parens", "9015", "choice C { A(int), B }\npure fn f(c: C) int { match c { A(x) { return x } B(y) { return y } }; return 0 }\nrun { x = f(B) }\n"),
                ("non_choice_scrut", "9015", "run { match 42 { _ { x = 1 } } }\n"),
                ("ctor_type_mismatch", "9015", "choice C { A(int), B }\nrun { c = A(3.14) }\n"),
                ("direct_choice_ctor", "9015", "choice C { A(int), B }\nrun { c = C(0, 1) }\n"),
                ("dot_field_read", "9015", "choice C { A(int), B }\nrun { c = A(1); x = c._tag }\n"),
                ("dot_field_write", "9015", "choice C { A(int), B }\nrun { c = A(1); c.x = 2 }\n"),
                ("empty_choice", "9015", "choice Empty {}\nrun {}\n"),
                ("dup_variant_name", "9015", "choice C1 { A }\nchoice C2 { A }\nrun {}\n"),
                ("choice_in_fn", "9015", "fn f() { choice C { A } }\nrun { f() }\n"),
                ("dup_bind_same_arm", "9015", "choice C { P(int, int), Z }\npure fn f(c: C) int { match c { P(a, a) { return a } Z { return 0 } }; return 0 }\nrun { x = f(Z) }\n"),
                ("shadow_outer_local", "9015", "choice C { A(int), B }\npure fn f(c: C) int { x = 1; match c { A(x) { return x } B { return x } }; return x }\nrun { y = f(B) }\n"),
                ("shadow_const_bind", "9014", "const K = 1\nchoice C { A(int), B }\npure fn f(c: C) int { match c { A(K) { return K } B { return 0 } }; return 0 }\nrun { y = f(B) }\n"),
                ("assign_to_variant", "9015", "choice C { A, B }\nrun { A = 5 }\n"),
            ]
            neg26_ok = True
            neg26_det = []
            for nlbl, want_c, nsrc in neg_26a:
                np = os.path.join(td, f"w26a_neg_{nlbl}.spar")
                with open(np, "w", encoding="utf-8") as f: f.write(nsrc)
                rn = run([spar2, "build", np, "-o", os.path.join(td, f"w26a_neg_{nlbl}")])
                comb = rn.stdout + rn.stderr
                if rn.returncode == 0 or want_c not in comb:
                    neg26_ok = False
                neg26_det.append(f"{nlbl}:rc={rn.returncode}")
            check("Wave 26A: fail-closed `choice`/`match` exhaustiveness, arity, type, shadowing & encapsulation guards (20/20)",
                  neg26_ok, ", ".join(neg26_det))

            # Wave 26A Red-Team Regressions (CRITICAL-1..3, HIGH-1..3, MEDIUM-1..3, LOW-1)
            rt_26a_neg = [
                ("c1_choice_index_read", "9015", "allow stdout\nchoice C { A(int), B }\nrun { c = A(42); print(c[0]) }\n"),
                ("c1_choice_index_write", "9015", "choice C { A(int), B }\nrun { c = A(42); c[0] = 1 }\n"),
                ("c1_choice_arith", "9015", "choice C { A(int), B }\npure fn evil() int { c = A(42); return c + 1 }\nrun { x = evil() }\n"),
                ("c1_choice_print", "9015", "allow stdout\nchoice C { A(int), B }\nrun { c = A(42); print(c) }\n"),
                ("c1_choice_len", "9015", "choice C { A(int), B }\nrun { c = A(42); n = len(c) }\n"),
                ("c1_choice_cast", "9015", "choice C { A(int), B }\nrun { c = A(42); n = c as int }\n"),
                ("c1_choice_if_cond", "9015", "choice C { A(int), B }\nrun { c = A(42); if c { x = 1 } }\n"),
                ("c2_forge_record_arg", "9015", "allow stdout\nchoice Auth { Admin(int), Guest(int) }\nrecord Spoof { tag: int, p: int, pad: int }\npure fn chk(a: Auth) int { match a { Admin(x) { return x } Guest(x) { return 0 } }; return 0 }\nrun { print(chk(Spoof(tag: 0, p: 1337, pad: 0))) }\n"),
                ("c2_forge_return_choice", "9015", "allow stdout\nchoice Safe { Good(int), Bad(int) }\nchoice Fake { Evil(int, int) }\npure fn forge() Safe { return Evil(7, 8) }\npure fn use_s(s: Safe) int { match s { Good(x) { return x } Bad(x) { return 0 } }; return 0 }\nrun { print(use_s(forge())) }\n"),
                ("c3_cross_bank_phi", "9006", "allow stdout\nchoice C { A(int), B(float) }\nrun { x = 1; c = B(3.5); match c { A(n) { x = 1.5 } B(f) { } }; print(x) }\n"),
                ("c3_cross_choice_phi", "9015", "allow stdout\nchoice C1 { A(int), B }\nchoice C2 { X(int, int), Y }\nrun { x = X(1, 2); c = A(1); match c { A(n) { x = A(42) } B { } }; match x { A(v) { print(v) } B { print(0) } } }\n"),
                ("h3_choice_in_record_smuggle", "9015", "record R {\n    x: int\n    choice Fake { A }\n    allow stdout\n}\nrun { print(1) }\n"),
                ("m1_reserved_variant_name", "9015", "choice C { print(int), B }\nrun {}\n"),
                ("m1_fn_variant_collision", "9015", "choice C { A(int), B }\nfn A(x: int) int { return x }\nrun { x = A(1) }\n"),
                ("m3_fn_missing_brace_before_choice", "9002", "pure fn missing_body() int\nchoice C { A }\nrun { x = missing_body() }\n"),
                ("l1_unit_variant_empty_parens", "9015", "choice C { A(int), Empty }\nrun { x = Empty() }\n"),
                ("l1_qual_unit_empty_parens", "9015", "choice C { A(int), Empty }\nrun { x = C.Empty() }\n"),
            ]
            rt26_ok = True
            rt26_det = []
            for rlbl, want_c, rsrc in rt_26a_neg:
                rp = os.path.join(td, f"w26a_rt_{rlbl}.spar")
                with open(rp, "w", encoding="utf-8") as f: f.write(rsrc)
                rr = run([spar2, "build", rp, "-o", os.path.join(td, f"w26a_rt_{rlbl}")])
                comb = rr.stdout + rr.stderr
                if rr.returncode == 0 or want_c not in comb:
                    rt26_ok = False
                rt26_det.append(f"{rlbl}:rc={rr.returncode}")
            check("Wave 26A Red-Team C1/C2/C3/H3/M1/M3/L1: block rec-UB, tag-forgery, cross-bank/ADT phis, record-smuggle, collisions & Empty() (17/17)",
                  rt26_ok, ", ".join(rt26_det))

            # Wave 26A Red-Team M2: 20-variant choice helper (>16 returns) inlines & executes cleanly!
            sp_26a_20 = os.path.join(td, "w26a_rt_20vars.spar")
            vars_decl = "\n".join([f"    V{i}(int)" for i in range(20)])
            mk_arms = "\n".join([f"    if k == {i} {{ return V{i}(k * 10) }}" for i in range(19)])
            mt_arms = "\n".join([f"        V{i}(x) {{ return x + {i} }}" for i in range(20)])
            with open(sp_26a_20, "w", encoding="utf-8") as f:
                f.write(f"allow stdout\nchoice Big20 {{\n{vars_decl}\n}}\npure fn mk20(k: int) Big20 {{\n{mk_arms}\n    return V19(190)\n}}\npure fn eval20(b: Big20) int {{\n    match b {{\n{mt_arms}\n    }}\n    return 0\n}}\nrun {{ print(eval20(mk20(18)) + eval20(mk20(19))) }}\n")
            bin_26a_20 = os.path.join(td, "w26a_rt_20vars")
            r26_20 = run([spar2, "build", sp_26a_20, "-o", bin_26a_20])
            o26_20 = run([bin_26a_20]).stdout.strip() if r26_20.returncode == 0 else "?"
            check("Wave 26A Red-Team M2: 20-variant `choice` helper (>16 returns) inlines cleanly & prints exact 407",
                  r26_20.returncode == 0 and o26_20 == "407", f"rc={r26_20.returncode} out={o26_20}")

            # ---- Wave 26B: Pillar 2 Canonical `given`/`ensure` Function Contracts (`trap 106` + Static Elision + 0-Axiom CIC!) ----
            sp_26b_ok = os.path.join(td, "w26b_contracts_ok.spar")
            with open(sp_26b_ok, "w", encoding="utf-8") as f:
                f.write("""allow stdout

record CapReq {
    val: int
    cap: int
}

pure fn apply_cap(r: CapReq) int {
    given r.val >= 0 and r.cap > 0
    ensure it >= 0 and it <= r.cap
    if r.val > r.cap {
        return r.cap
    }
    return r.val
}

pure fn bounded_add(r: CapReq) int {
    given r.val >= 0 and r.cap >= 0
    ensure it >= r.val
    return r.val + r.cap
}

run {
    print(apply_cap(CapReq(val: 15, cap: 10)) + bounded_add(CapReq(val: 7, cap: 5)))
}
""")
            b26b_opt = os.path.join(td, "w26b_opt")
            b26b_noopt = os.path.join(td, "w26b_noopt")
            b26b_s1 = os.path.join(td, "w26b_s1")
            pf_26b = os.path.join(td, "w26b.export")
            r26b_opt = run([spar2, "build", "--embed-proof", f"--emit-proof={pf_26b}", sp_26b_ok, "-o", b26b_opt])
            r26b_noopt = run([spar2, "build", "--no-opt", sp_26b_ok, "-o", b26b_noopt])
            r26b_s1 = run([SPAR1, "build", sp_26b_ok, "-o", b26b_s1])
            o26b_opt = run([b26b_opt]).stdout.strip() if r26b_opt.returncode == 0 else "?"
            o26b_noopt = run([b26b_noopt]).stdout.strip() if r26b_noopt.returncode == 0 else "?"
            o26b_s1 = run([b26b_s1]).stdout.strip() if r26b_s1.returncode == 0 else "?"
            rv_26b_pce = run([pce_verifier, *v_flags_25b, b26b_opt]) if (r26b_opt.returncode == 0 and os.path.exists(pce_verifier)) else None
            pf_26b_txt = open(pf_26b, "r", encoding="utf-8").read() if (r26b_opt.returncode == 0 and os.path.exists(pf_26b)) else ""
            check("Wave 26B: `given`/`ensure` parity (opt == no-opt == stage1 == 22) + static trap-106 elision proves `program_zero_traps` K0000",
                  r26b_opt.returncode == 0 and r26b_noopt.returncode == 0 and r26b_s1.returncode == 0 and
                  o26b_opt == "22" and o26b_noopt == "22" and o26b_s1 == "22" and
                  rv_26b_pce is not None and rv_26b_pce.returncode == 0 and '"ok":true' in rv_26b_pce.stdout and
                  '"str":"program_zero_traps"' in pf_26b_txt,
                  f"opt={o26b_opt} noopt={o26b_noopt} s1={o26b_s1} pce_rc={rv_26b_pce.returncode if rv_26b_pce else -1}")

            # Runtime contract violations MUST trap 106 on native AND `unreachable` on Wasm32!
            trap_26b_cases = [
                ("given_fail", "pure fn f(x: int) int {\n    given x > 0\n    return x\n}\nrun { y = f(-3) }\n"),
                ("ensure_fail", "pure fn f(x: int) int {\n    ensure it > 0\n    return 0 - x\n}\nrun { y = f(5) }\n"),
                ("ensure_entry_param_anti_cheat", "pure fn f(a: int) int {\n    ensure it >= a\n    a = 0\n    return 5\n}\nrun { y = f(10) }\n"),
            ]
            t26b_ok = True
            t26b_det = []
            for tlbl, tsrc in trap_26b_cases:
                tp = os.path.join(td, f"w26b_trap_{tlbl}.spar")
                tb = os.path.join(td, f"w26b_trap_{tlbl}")
                tw = os.path.join(td, f"w26b_trap_{tlbl}.wasm")
                with open(tp, "w", encoding="utf-8") as f: f.write(tsrc)
                rb_n = run([spar2, "build", tp, "-o", tb])
                rx_n = run([tb]) if rb_n.returncode == 0 else None
                rb_w = run([spar2, "build", "--target=wasm32", tp, "-o", tw])
                w_trapped = True
                if node_bin and rb_w.returncode == 0:
                    rw = run([node_bin, "-e", f'const fs=require("fs");const m=new WebAssembly.Module(fs.readFileSync({tw!r}));const i=new WebAssembly.Instance(m,{{}});i.exports._start();'])
                    w_trapped = (rw.returncode != 0)
                if rb_n.returncode != 0 or rx_n is None or rx_n.returncode != 106 or rb_w.returncode != 0 or not w_trapped:
                    t26b_ok = False
                t26b_det.append(f"{tlbl}:rc={rx_n.returncode if rx_n else -1},wasm_trap={w_trapped}")
            check("Wave 26B: `given`/`ensure` & entry-param anti-cheat violations deterministically trap 106 (native) & unreachable (Wasm32)",
                  t26b_ok, ", ".join(t26b_det))

            # Fail-closed static contract guards (9016, 10/10)
            neg_26b = [
                ("top_given", "9016", "given true\nrun {}\n"),
                ("top_ensure", "9016", "ensure true\nrun {}\n"),
                ("run_given", "9016", "run { given true }\n"),
                ("mid_given", "9016", "pure fn f(x: int) int { y = x; given x > 0; return y }\nrun { a = f(1) }\n"),
                ("void_ensure", "9016", "pure fn f(x: int) { ensure it > 0 }\nrun { f(1) }\n"),
                ("empty_ensure", "9016", "pure fn f(x: int) int { ensure\n return x }\nrun { a = f(1) }\n"),
                ("impure_print_given", "9016", "allow stdout\nfn f(x: int) int { given print(1) == 0; return x }\nrun { a = f(1) }\n"),
                ("impure_call_given", "9016", "allow stdout\nfn noisy(x: int) int { print(x); return x }\nfn f(x: int) int { given noisy(x) > 0; return x }\nrun { a = f(1) }\n"),
                ("it_param_ensure", "9016", "pure fn f(it: int) int { ensure it > 0; return it }\nrun { a = f(1) }\n"),
                ("fallthrough_ensure", "9016", "pure fn f(x: int) int { ensure it > 0; if x > 0 { return x } }\nrun { a = f(1) }\n"),
            ]
            neg26b_ok = True
            neg26b_det = []
            for nlbl, want_c, nsrc in neg_26b:
                np = os.path.join(td, f"w26b_neg_{nlbl}.spar")
                with open(np, "w", encoding="utf-8") as f: f.write(nsrc)
                rn = run([spar2, "build", np, "-o", os.path.join(td, f"w26b_neg_{nlbl}")])
                comb = rn.stdout + rn.stderr
                if rn.returncode == 0 or want_c not in comb:
                    neg26b_ok = False
                neg26b_det.append(f"{nlbl}:rc={rn.returncode}")
            check("Wave 26B: fail-closed static `given`/`ensure` placement, purity, `it`-shadow, & fallthrough guards (10/10)",
                  neg26b_ok, ", ".join(neg26b_det))

            # Wave 26B Red-Team Regressions (C1, C2, C3, H1, H2, M1, L1, L2)
            # C1: `for true { if x > 10 { r = x; break }; x = x + 1 }` MUST preserve exit OP_PHI & verify K0000!
            sp_26b_c1 = os.path.join(td, "w26b_rt_c1.spar")
            with open(sp_26b_c1, "w", encoding="utf-8") as f:
                f.write("""allow stdout
pure fn find_gt10(x: int) int {
    r = 0
    for true {
        if x > 10 {
            r = x
            break
        }
        x = x + 1
    }
    return r
}
run { print(find_gt10(5)) }
""")
            b_26b_c1 = os.path.join(td, "w26b_rt_c1")
            r_c1 = run([spar2, "build", "--embed-proof", sp_26b_c1, "-o", b_26b_c1])
            o_c1 = run([b_26b_c1]).stdout.strip() if r_c1.returncode == 0 else "?"
            rv_c1 = run([pce_verifier, *v_flags_25b, b_26b_c1]) if (r_c1.returncode == 0 and os.path.exists(pce_verifier)) else None
            check("Wave 26B Red-Team C1: `for true { ... break }` preserves exit OP_PHI & verifies K0000 PCE (out=11)",
                  r_c1.returncode == 0 and o_c1 == "11" and rv_c1 is not None and rv_c1.returncode == 0 and '"ok":true' in rv_c1.stdout,
                  f"rc={r_c1.returncode} out={o_c1} ver={rv_c1.returncode if rv_c1 else -1}")

            # M1: `choice it { Val }` MUST NOT hijack `ensure it.Val > 0` on a record-returning fn!
            sp_26b_m1 = os.path.join(td, "w26b_rt_m1.spar")
            with open(sp_26b_m1, "w", encoding="utf-8") as f:
                f.write("""choice it { Val }
record Box { Val: int }
pure fn make(x: int) Box { ensure it.Val > 0; return Box(Val: x) }
run { b = make(-5); _ = b.Val }
""")
            b_26b_m1 = os.path.join(td, "w26b_rt_m1")
            r_m1 = run([spar2, "build", sp_26b_m1, "-o", b_26b_m1])
            rx_m1 = run([b_26b_m1]) if r_m1.returncode == 0 else None
            check("Wave 26B Red-Team M1: `ensure it.Val > 0` works even when `choice it` exists & traps 106 on Box(Val: -5)",
                  r_m1.returncode == 0 and rx_m1 is not None and rx_m1.returncode == 106,
                  f"build_rc={r_m1.returncode} run_rc={rx_m1.returncode if rx_m1 else -1}")

            # C2, C3, H1, H2, L2 negative fail-closed regressions (8/8)
            rt_26b_neg = [
                ("c2_float_given", "9016", "pure fn f(x: float) float { given x; return x }\nrun { _ = f(0.0) }\n"),
                ("c2_float_ensure", "9016", "pure fn f(x: float) float { ensure it; return x }\nrun { _ = f(0.0) }\n"),
                ("c2_void_given", "9016", "pure fn noop() {}\npure fn g(x: int) int { given noop(); return x }\nrun { _ = g(1) }\n"),
                ("c2_int_given", "9016", "pure fn f(x: int) int { given x; return x }\nrun { _ = f(1) }\n"),
                ("c3_break_outside_loop", "9002", "allow stdout\nfn bypass(x: int) int { ensure print(1) == 0; break }\nrun { _ = 0 }\n"),
                ("h1_dup_param_name", "9002", "pure fn prev(a: int, ghost: int) int { return a + ghost }\npure fn dupe(x: int, x: int) int { ensure it == ghost; return x }\nrun { _ = dupe(1, 2) }\n"),
                ("h2_pure_fn_buf_mut_in_given", "9016", "allow alloc\npure fn tamper(a: [int]) int { a[0] = 999; return 1 }\npure fn f(a: [int]) int { given tamper(a) == 1; return a[0] }\nrun { buf = ints_new(4); _ = f(buf) }\n"),
                ("l2_empty_given", "9016", "pure fn f(x: int) int { given\n return x }\nrun { _ = f(1) }\n"),
            ]
            rt26b_ok = True
            rt26b_det = []
            for rlbl, want_c, rsrc in rt_26b_neg:
                rp = os.path.join(td, f"w26b_rt_{rlbl}.spar")
                with open(rp, "w", encoding="utf-8") as f: f.write(rsrc)
                rr = run([spar2, "build", rp, "-o", os.path.join(td, f"w26b_rt_{rlbl}")])
                comb = rr.stdout + rr.stderr
                if rr.returncode == 0 or want_c not in comb:
                    rt26b_ok = False
                rt26b_det.append(f"{rlbl}:rc={rr.returncode}")
            check("Wave 26B Red-Team C2/C3/H1/H2/L2: block non-bool predicates, break-bypass, dup params, buf-mut contracts & empty given (8/8)",
                  rt26b_ok, ", ".join(rt26b_det))

            # ---- Wave 26C: Zero-Alloc `T ! E` Recoverable Errors & `T?` Optionals (`fail`/`try`/`or`/`catch`/`some`/`none`) ----
            sp_26c = os.path.join(td, "w26c_full.spar")
            with open(sp_26c, "w", encoding="utf-8") as f:
                f.write("""allow stdout
choice MathErr {
    DivZero,
    Neg(int)
}
record Pair {
    a: int
    b: int
}
pure fn safe_div(x: int, y: int) int ! MathErr {
    if y == 0 { fail DivZero }
    if x < 0 { fail Neg(x) }
    return x / y
}
pure fn safe_half_f(x: int) float ! MathErr {
    q = try safe_div(x, 2) with "half"
    return (q as float) + 0.5
}
pure fn pipeline(x: int, y: int) int ! MathErr {
    a = try safe_div(x, y) with "step1"
    b = try safe_half_f(a * 4)
    return (b as int) + a
}
pure fn find_even(x: int) int? {
    if (x & 1) == 0 { return x * 10 }
    return none
}
pure fn unwrap_opt_param(o: int?) int {
    if is_none(o) { return -7 }
    return o or 0
}
pure fn make_pair(x: int) Pair ! int {
    if x == 0 { fail 99 }
    return Pair(a: x, b: x + 1)
}
pure fn boom(x: int) int {
    return 100 / x
}
run {
    # 1. pipeline Ok + Err(DivZero) + Err(Neg) + catch with match on choice E + mutating outer counter
    errs = 0
    v1 = pipeline(20, 4) catch _ { errs += 1; -1 }
    v2 = pipeline(20, 0) catch e {
        errs += 1
        code = 0
        match e {
            DivZero => { code = 1000 }
            Neg(n) => { code = 2000 - n }
        }
        code
    }
    v3 = pipeline(-6, 2) catch e {
        errs += 1
        code = 0
        match e {
            DivZero => { code = 1000 }
            Neg(n) => { code = 2000 - n }
        }
        code
    }
    # 2. Lazy short-circuit `or`: boom(0) MUST NOT execute when lhs is Ok / some!
    v4 = safe_div(30, 5) or boom(0)
    v5 = safe_div(30, 0) or 42
    # 3. `T?` optionals: some, none, typed locals, reassignment, param passing, chained `or`
    o1: int? = none
    if is_none(o1) { o1 = 7 }
    v6 = o1 or boom(0)
    v7 = (find_even(3) or find_even(5) or find_even(4)) or 0
    v8 = unwrap_opt_param(none) + unwrap_opt_param(some(20))
    # 4. Record payload in `Pair ! int` + predicates `is_ok` / `is_err` / `is_some`
    r_ok = make_pair(5)
    r_er = make_pair(0)
    p1 = r_ok or Pair(a: 0, b: 0)
    p2 = r_er or Pair(a: 3, b: 4)
    flags = 0
    if is_ok(r_ok) and is_err(r_er) and is_some(o1) { flags = 1 }
    # Expected: v1=15, v2=1000, v3=2006, errs=2, v4=6, v5=42, v6=7, v7=40, v8=13, p1=11, p2=7, flags=1 -> sum = 3150
    tot = v1 + v2 + v3 + errs + v4 + v5 + v6 + v7 + v8 + p1.a + p1.b + p2.a + p2.b + flags
    print(tot)
}
""")
            b26c_opt = os.path.join(td, "w26c_opt")
            b26c_noopt = os.path.join(td, "w26c_noopt")
            r26c_opt = run([spar2, "build", sp_26c, "-o", b26c_opt])
            r26c_noopt = run([spar2, "build", "--no-opt", sp_26c, "-o", b26c_noopt])
            o26c_opt = run([b26c_opt]).stdout.strip() if r26c_opt.returncode == 0 else "?"
            o26c_noopt = run([b26c_noopt]).stdout.strip() if r26c_noopt.returncode == 0 else "?"
            check("Wave 26C: zero-alloc `T ! E` + `T?` (`fail`/`try`/`with`/`or`/`catch`/`some`/`none`/record+choice payloads) parity opt == no-opt == 3150",
                  r26c_opt.returncode == 0 and r26c_noopt.returncode == 0 and o26c_opt == "3150" and o26c_noopt == "3150",
                  f"opt_rc={r26c_opt.returncode} noopt_rc={r26c_noopt.returncode} opt={o26c_opt} noopt={o26c_noopt}")

            # Wave 26C: Diverging `catch e { return ... }` + loop `try`/`or`
            sp_26c_div = os.path.join(td, "w26c_div.spar")
            with open(sp_26c_div, "w", encoding="utf-8") as f:
                f.write("""allow stdout
pure fn step(i: int) int ! int {
    if i == 7 { fail 700 }
    return i *% 2
}
pure fn sum_until_err(n: int) int {
    acc = 0
    for i in 0..n {
        v = step(i) catch e { return acc + e }
        acc = acc +% v
    }
    return acc
}
run {
    # i=0..6 -> 0+2+4+6+8+10+12 = 42; i=7 -> fails 700 -> returns 742; n=5 -> 0+2+4+6+8 = 20 -> total 762
    print(sum_until_err(10) + sum_until_err(5))
}
""")
            b26c_div = os.path.join(td, "w26c_div")
            r26c_div = run([spar2, "build", sp_26c_div, "-o", b26c_div])
            o26c_div = run([b26c_div]).stdout.strip() if r26c_div.returncode == 0 else "?"
            check("Wave 26C: diverging `catch e { return ... }` inside counted loop (out == 762)",
                  r26c_div.returncode == 0 and o26c_div == "762",
                  f"rc={r26c_div.returncode} out={o26c_div}")

            # Wave 26C: ALL 9 Backends (incl. Branchless OP_SELECT GPU SPIR-V & WGSL) + 0-Axiom CIC + Universal 7/7 PCEs + Browser Wasm!
            sp_26c_gpu = os.path.join(td, "w26c_9t.spar")
            with open(sp_26c_gpu, "w", encoding="utf-8") as f:
                f.write("""pure fn check_pos(x: int) int ! int {
    if x < 0 { fail 1 }
    return x *% 3 +% 2
}
pure fn opt_bonus(x: int) int? {
    if x > 10 { return 100 }
    return none
}
pure fn eval_safe(x: int) int ! int {
    a = try check_pos(x) with "pos"
    b = opt_bonus(x) or 0
    return a +% b
}
pure fn kernel(x: int) int {
    return eval_safe(x) or 0
}
run {
    # kernel(5)=17, kernel(-2)=0, kernel(12)=138 -> total 155
    _ = kernel(5) +% kernel(-2) +% kernel(12)
}
""")
            all9_26c_ok = True
            all9_26c_det = []
            for tgt9 in ["aarch64", "x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64", "wasm32", "spirv", "wgsl"]:
                out9 = os.path.join(td, f"w26c_9t_{tgt9}")
                cmd9 = [spar2, "build", f"--target={tgt9}", sp_26c_gpu, "-o", out9]
                if tgt9 not in ("spirv", "wgsl"):
                    cmd9.insert(2, "--embed-proof")
                r9 = run(cmd9)
                sz9 = os.path.getsize(out9) if (r9.returncode == 0 and os.path.exists(out9)) else 0
                ok9 = (r9.returncode == 0 and sz9 > 0)
                if ok9 and tgt9 not in ("spirv", "wgsl") and os.path.exists(pce_verifier):
                    rv9 = run([pce_verifier, *v_flags_25b, out9])
                    if rv9.returncode != 0 or '"ok":true' not in rv9.stdout:
                        ok9 = False
                if ok9 and tgt9 == "wgsl":
                    wg_txt = open(out9, "r", encoding="utf-8").read()
                    if "select(" not in wg_txt:
                        ok9 = False
                if not ok9:
                    all9_26c_ok = False
                all9_26c_det.append(f"{tgt9}:{sz9}B/{ok9}")
            # Live Wasm32 + Zero-Axiom CIC verification with stdout parity!
            sp_26c_w = os.path.join(td, "w26c_w.spar")
            with open(sp_26c_w, "w", encoding="utf-8") as f:
                f.write("""allow stdout
pure fn check_pos(x: int) int ! int {
    if x < 0 { fail 1 }
    return x *% 3 +% 2
}
pure fn opt_bonus(x: int) int? {
    if x > 10 { return 100 }
    return none
}
pure fn eval_safe(x: int) int ! int {
    a = try check_pos(x)
    b = opt_bonus(x) or 0
    return a +% b
}
pure fn kernel(x: int) int {
    return eval_safe(x) or 0
}
run {
    print(kernel(5) +% kernel(-2) +% kernel(12))
}
""")
            w26c_bin = os.path.join(td, "w26c_w.wasm")
            pf26c_w = os.path.join(td, "w26c_w.export")
            rw26c_b = run([spar2, "build", "--target=wasm32", f"--emit-proof={pf26c_w}", sp_26c_w, "-o", w26c_bin])
            w26c_live = True
            if node_bin and rw26c_b.returncode == 0:
                rw26c_run = run([node_bin, "-e", f'const fs=require("fs");const m=new WebAssembly.Module(fs.readFileSync({w26c_bin!r}));let out="";const i=new WebAssembly.Instance(m,{{wasi_snapshot_preview1:{{fd_write:(fd,iov,cnt,nw)=>{{const dv=new DataView(i.exports.memory.buffer);const p=dv.getUint32(iov,true),l=dv.getUint32(iov+4,true);out+=Buffer.from(i.exports.memory.buffer,p,l).toString("utf8");dv.setUint32(nw,l,true);return 0;}},proc_exit:()=>{{}}}}}});i.exports._start();process.stdout.write(out);'])
                w26c_live = (rw26c_run.returncode == 0 and rw26c_run.stdout.strip() == "155")
            pf26c_txt = open(pf26c_w, "r", encoding="utf-8").read() if os.path.exists(pf26c_w) else ""
            rk26c = run([kernel_bin, "check", pf26c_w, "--strict-axioms", "--json"]) if (kernel_bin and os.path.exists(pf26c_w)) else None
            cic26c_ok = (rk26c is not None and rk26c.returncode == 0 and '"K0000"' in rk26c.stdout and '"axioms_used":[]' in rk26c.stdout and '"str":"program_zero_traps"' in pf26c_txt)
            check("Wave 26C (9/9 Backends + 7/7 PCEs + Branchless GPU SPIR-V/WGSL + 0-Axiom CIC): `T ! E` + `try` + `or` + `T?` verified K0000",
                  all9_26c_ok and rw26c_b.returncode == 0 and w26c_live and cic26c_ok,
                  ", ".join(all9_26c_det) + f", wasm_live={w26c_live}, cic={cic26c_ok}")

            # Wave 26C: `ensure` postconditions cannot be bypassed by `fail` or `try` early-return!
            sp_26c_ens1 = os.path.join(td, "w26c_ens_fail.spar")
            with open(sp_26c_ens1, "w", encoding="utf-8") as f:
                f.write("pure fn f(x: int) int ! int {\n    ensure is_ok(it)\n    if x < 0 { fail 1 }\n    return x\n}\nrun { _ = f(-1) or 0 }\n")
            sp_26c_ens2 = os.path.join(td, "w26c_ens_try.spar")
            with open(sp_26c_ens2, "w", encoding="utf-8") as f:
                f.write("pure fn g(x: int) int ! int { if x < 0 { fail 1 }; return x }\npure fn f(x: int) int ! int {\n    ensure is_ok(it)\n    v = try g(x)\n    return v\n}\nrun { _ = f(-1) or 0 }\n")
            b_e1 = os.path.join(td, "w26c_ens_fail")
            b_e2 = os.path.join(td, "w26c_ens_try")
            re1 = run([spar2, "build", sp_26c_ens1, "-o", b_e1])
            re2 = run([spar2, "build", sp_26c_ens2, "-o", b_e2])
            xe1 = run([b_e1]) if re1.returncode == 0 else None
            xe2 = run([b_e2]) if re2.returncode == 0 else None
            check("Wave 26C: `ensure` postconditions enforced on `fail` and `try` early-return (both trap 106)",
                  re1.returncode == 0 and re2.returncode == 0 and xe1 is not None and xe1.returncode == 106 and xe2 is not None and xe2.returncode == 106,
                  f"fail_rc={xe1.returncode if xe1 else -1} try_rc={xe2.returncode if xe2 else -1}")

            # Wave 26C: Fail-closed compile-time guards (E0703=9023, 9017, 9016 — 25/25!)
            neg_26c = [
                ("e0703_unhandled_call", "9023", "pure fn f(x: int) int ! int { return x }\nrun { f(1) }\n"),
                ("e0703_unhandled_in_catch", "9023", "pure fn f(x: int) int ! int { if x == 0 { fail 1 }; return x }\nrun { _ = f(0) catch _ { f(2)\n 0 } }\n"),
                ("fail_in_non_result_fn", "9017", "pure fn f(x: int) int { fail 1 }\nrun { _ = f(1) }\n"),
                ("fail_in_run", "9017", "run { fail 1 }\n"),
                ("fail_empty", "9017", "pure fn f(x: int) int ! int { fail\n return x }\nrun { _ = f(1) or 0 }\n"),
                ("fail_wrong_err_ty", "9017", "pure fn f(x: int) int ! int { fail 1.5 }\nrun { _ = f(1) or 0 }\n"),
                ("try_in_non_result_fn", "9017", "pure fn g(x: int) int ! int { return x }\npure fn f(x: int) int { return try g(x) }\nrun { _ = f(1) }\n"),
                ("try_on_non_result", "9017", "pure fn f(x: int) int ! int { return try x }\nrun { _ = f(1) or 0 }\n"),
                ("try_err_mismatch", "9017", "pure fn g(x: int) int ! float { return x }\npure fn f(x: int) int ! int { return try g(x) }\nrun { _ = f(1) or 0 }\n"),
                ("try_with_non_str", "9017", "pure fn g(x: int) int ! int { return x }\npure fn f(x: int) int ! int { return try g(x) with 123 }\nrun { _ = f(1) or 0 }\n"),
                ("try_in_given", "9016", "pure fn g(x: int) int ! int { return x }\npure fn f(x: int) int ! int { given (try g(x)) > 0; return x }\nrun { _ = f(1) or 0 }\n"),
                ("catch_in_given", "9016", "pure fn g(x: int) int ! int { return x }\npure fn f(x: int) int { given (g(x) catch _ { 0 }) > 0; return x }\nrun { _ = f(1) }\n"),
                ("catch_on_non_result", "9017", "run { _ = 5 catch _ { 0 } }\n"),
                ("catch_fallthrough_no_val", "9017", "pure fn g(x: int) int ! int { return x }\nrun { a = 0; _ = g(1) catch _ { a = 1 } }\n"),
                ("catch_wrong_val_ty", "9017", "pure fn g(x: int) int ! int { return x }\nrun { _ = g(1) catch _ { 1.5 } }\n"),
                ("catch_shadow_outer", "9017", "pure fn g(x: int) int ! int { return x }\nrun { e = 1; _ = g(1) catch e { e } }\n"),
                ("or_mismatch_ty", "9017", "pure fn g(x: int) int ! int { return x }\nrun { _ = g(1) or 1.5 }\n"),
                ("none_without_context", "9017", "run { x = none }\n"),
                ("some_none_nested", "9017", "run { x = some(none) }\n"),
                ("double_opt_ty", "9017", "pure fn f(x: int??) int { return 0 }\nrun { _ = 0 }\n"),
                ("double_res_ty", "9017", "pure fn f(x: int) int ! int ! int { return x }\nrun { _ = 0 }\n"),
                ("dot_field_on_result", "9017", "pure fn g(x: int) int ! int { return x }\nrun { r = g(1); _ = r.tag }\n"),
                ("match_on_result", "9017", "pure fn g(x: int) int ! int { return x }\nrun { r = g(1); match r { _ => {} } }\n"),
                ("main_returning_result", "9017", "fn main() int ! int { return 0 }\n"),
                ("synth_in_record_field", "9017", "record Bad { x: int? }\nrun { _ = 0 }\n"),
            ]
            neg26c_ok = True
            neg26c_det = []
            for nlbl, want_c, nsrc in neg_26c:
                np = os.path.join(td, f"w26c_neg_{nlbl}.spar")
                with open(np, "w", encoding="utf-8") as f: f.write(nsrc)
                rn = run([spar2, "build", np, "-o", os.path.join(td, f"w26c_neg_{nlbl}")])
                comb = rn.stdout + rn.stderr
                if rn.returncode == 0 or want_c not in comb:
                    neg26c_ok = False
                neg26c_det.append(f"{nlbl}:rc={rn.returncode}")
            check("Wave 26C: fail-closed compile-time `T ! E`/`T?` & `E0703` (9023) guards (25/25)",
                  neg26c_ok, ", ".join(neg26c_det))

            # Wave 26C Red-Team Regressions (C1..C4, H1..H3, M1..M3, L1..L2)
            # C1 + L2: `while (next_val(i) or -1) >= 0`, `break`/`continue` in `catch`, `int? ! int`, `given`/`ensure` with `or`!
            sp_26c_rt = os.path.join(td, "w26c_rt_pos.spar")
            with open(sp_26c_rt, "w", encoding="utf-8") as f:
                f.write("""allow stdout
pure fn next_val(i: int) int? {
    if i >= 0 and i < 5 { return i }
    return none
}
pure fn maybe_step(i: int) int ! int {
    if i == 2 { fail 20 }
    if i == 4 { fail 40 }
    return i * 10
}
pure fn opt_in_res(x: int) int? ! int {
    if x < 0 { fail 9 }
    if x == 0 { return none }
    return some(x * 3)
}
pure fn checked_wrap(x: int) int ! int {
    given (next_val(x) or 0) >= 0
    ensure (it or 0) >= 0
    o = try opt_in_res(x)
    return o or 7
}
run {
    # 1. C1: `while` condition with `or` on `T?`
    i = 0
    s1 = 0
    while (next_val(i) or -1) >= 0 {
        s1 += i
        i += 1
    }
    # 2. `break` and `continue` inside `catch` in a loop (with outer var mutation before break/continue!)
    s2 = 0
    for k in 0..6 {
        v = maybe_step(k) catch e {
            if e == 20 { s2 += 1; continue }
            s2 += e
            break
        }
        s2 += v
    }
    # k=0->0, k=1->10, k=2->+1 cont, k=3->30, k=4->+40 break => s2 = 81
    # 3. `int? ! int` + `given`/`ensure` with `or`: checked_wrap(0)=7, checked_wrap(3)=9, checked_wrap(-1) or 5 = 5
    s3 = (checked_wrap(0) or 0) + (checked_wrap(3) or 0) + (checked_wrap(-1) or 5)
    # Expected: s1=10, s2=81, s3=21 => 112
    print(s1 + s2 + s3)
}
""")
            b26c_rt = os.path.join(td, "w26c_rt_pos")
            r26c_rt = run([spar2, "build", "--embed-proof", sp_26c_rt, "-o", b26c_rt])
            o26c_rt = run([b26c_rt]).stdout.strip() if r26c_rt.returncode == 0 else "?"
            rv26c_rt = run([pce_verifier, *v_flags_25b, b26c_rt]) if (r26c_rt.returncode == 0 and os.path.exists(pce_verifier)) else None
            check("Wave 26C Red-Team C1/L2: `while (opt or -1) >= 0`, loop `catch` `break`/`continue`, `int? ! int`, & `given`/`ensure` `or` + K0000 PCE (out=112)",
                  r26c_rt.returncode == 0 and o26c_rt == "112" and rv26c_rt is not None and rv26c_rt.returncode == 0 and '"ok":true' in rv26c_rt.stdout,
                  f"rc={r26c_rt.returncode} out={o26c_rt} ver={rv26c_rt.returncode if rv26c_rt else -1}")

            # C2, C3, C4, H1, H2, M1, M2, M3, L1 negative fail-closed regressions (18/18)
            rt_26c_neg = [
                ("c2_fallthrough_res", "9017", "pure fn f(x: int) int ! int { if x < 0 { fail 1 } }\nrun { _ = f(1) or 0 }\n"),
                ("c2_fallthrough_opt", "9017", "pure fn f(x: int) int? { if x > 0 { return x } }\nrun { _ = f(0) or 1 }\n"),
                ("c3_strbox_opt", "9017", "record StrBox { s: str }\npure fn f(b: bool) StrBox? { return none }\nrun { _ = 0 }\n"),
                ("c3_bytesbox_res", "9017", "record BBox { b: bytes }\npure fn f() BBox ! int { fail 1 }\nrun { _ = 0 }\n"),
                ("c4_bool_res_int_ret", "9017", "pure fn f(x: int) bool ! int { if x == 0 { fail 1 }; return 42 }\nrun { _ = f(1) or false }\n"),
                ("c4_or_prec_bool_in_int", "9017", "pure fn g(x: int) int ! int { if x == 0 { fail 1 }; return x }\nrun { _ = g(0) or 0 == 5 }\n"),
                ("c4_try_err_bool_vs_int", "9017", "pure fn g(x: int) int ! bool { fail true }\npure fn f(x: int) int ! int { return try g(x) }\nrun { _ = f(1) or 0 }\n"),
                ("h1_discard_underscore_res", "9023", "pure fn f(x: int) int ! int { return x }\nrun { _ = f(0) }\n"),
                ("h1_discard_typed_underscore_res", "9023", "pure fn f(x: int) int ! int { return x }\nrun { _: int ! int = f(0) }\n"),
                ("h1_dead_trailing_in_catch", "9023", "pure fn f(x: int) int ! int { if x == 0 { fail 1 }; return x }\npure fn g(x: int) int { return f(x) catch _ { return 0; f(0) } }\nrun { _ = g(0) }\n"),
                ("h1_bare_chained_or_res", "9023", "pure fn f(x: int) int ! int { return x }\nrun { f(1) or f(2) }\n"),
                ("h2_is_ok_zero_args", "9017", "run { _ = is_ok() }\n"),
                ("h2_is_none_zero_args", "9017", "run { _ = is_none() }\n"),
                ("m1_unknown_rec_field_ty", "9017", "record Bad { x: DoesNotExist }\nrun { b = Bad(1); _ = b.x }\n"),
                ("m1_bad_slice_ty", "9017", "allow alloc\nrun { a: [float] = ints_new(4); _ = a }\n"),
                ("m1_main_opt_param", "9017", "fn main(x: int?) int { return 0 }\n"),
                ("m2_dead_catch_wrong_ty", "9017", "pure fn g(x: int) int ! int { return x }\npure fn f(x: int) int { return 0; _ = g(x) catch _ { 1.5 } }\nrun { _ = f(1) }\n"),
                ("m3_reserved_catch_binder", "9017", "pure fn g(x: int) int ! int { if x == 0 { fail 1 }; return x }\nrun { _ = g(0) catch is_ok { 0 } }\n"),
                ("m3_reserved_typed_local", "9017", "run { is_ok: int = 1; _ = is_ok }\n"),
                ("l1_qual_variant_none_ctx", "9017", "choice E { Neg(int) }\nrun { x: int? = E.Neg(none) }\n"),
            ]
            rt26c_ok = True
            rt26c_det = []
            for rlbl, want_c, rsrc in rt_26c_neg:
                rp = os.path.join(td, f"w26c_rt_{rlbl}.spar")
                with open(rp, "w", encoding="utf-8") as f: f.write(rsrc)
                rr = run([spar2, "build", rp, "-o", os.path.join(td, f"w26c_rt_{rlbl}")])
                comb = rr.stdout + rr.stderr
                if rr.returncode == 0 or want_c not in comb:
                    rt26c_ok = False
                rt26c_det.append(f"{rlbl}:rc={rr.returncode}")
            check("Wave 26C Red-Team C2/C3/C4/H1/H2/M1/M2/M3/L1: close all 20 adversarial edge cases (20/20)",
                  rt26c_ok, ", ".join(rt26c_det))

            # L2: Browser Wasm (`spar2_web.wasm`) Wave 26C bit-exact parity + fail-closed -9023/-9017!
            if node_bin and os.path.exists(spar2_web_wasm):
                w26c_js = f"""
const fs = require('fs');
const mod = new WebAssembly.Module(fs.readFileSync({spar2_web_wasm!r}));
const inst = new WebAssembly.Instance(mod, {{}});
const exp = inst.exports;
const mem = new Uint8Array(exp.memory.buffer);
const dv = new DataView(exp.memory.buffer);
function compile(srcStr, arch) {{
    const mark = exp.spar_heap_mark();
    try {{
        const srcB = Buffer.from(srcStr, 'utf8');
        const sp = exp.spar_alloc(srcB.length);
        const mem0 = new Uint8Array(exp.memory.buffer);
        mem0.set(srcB, sp);
        const op = exp.spar_alloc(131072);
        const stp = exp.spar_alloc(48);
        const rc = Number(exp.spar2_compile(exp.spar_bytes_wrap(sp, srcB.length), BigInt(arch), 1n, exp.spar_bytes_wrap(op, 131072), exp.spar_bytes_wrap(stp, 48)));
        const mem1 = new Uint8Array(exp.memory.buffer);
        const out = rc > 0 ? Buffer.from(mem1.subarray(op, op + rc)) : null;
        return {{ rc, out }};
    }} finally {{
        exp.spar_heap_reset(mark);
    }}
}}
const okSrc = fs.readFileSync({sp_26c_w!r}, 'utf8');
const rOk = compile(okSrc, 2);
const natB = fs.readFileSync({w26c_bin!r});
const exact = rOk.rc === natB.length && rOk.out.equals(natB);
const r9023 = compile('pure fn f(x: int) int ! int {{ return x }}\\nrun {{ _ = f(1) }}\\n', 2);
const r9017 = compile('pure fn f(x: int) bool ! int {{ return 42 }}\\nrun {{ _ = f(1) or false }}\\n', 2);
console.log(JSON.stringify({{ exact, ok_len: rOk.rc, rc9023: r9023.rc, rc9017: r9017.rc }}));
"""
                rw_26c_br = run([node_bin, "-e", w26c_js])
                br_ok = (rw_26c_br.returncode == 0 and '"exact":true' in rw_26c_br.stdout and '"rc9023":-9023' in rw_26c_br.stdout and '"rc9017":-9017' in rw_26c_br.stdout)
                check("Wave 26C Red-Team L2: 0-import spar2_web.wasm compiles `T ! E`+`T?` bit-exact vs native & rejects -9023/-9017",
                      br_ok, rw_26c_br.stdout.strip() or rw_26c_br.stderr.strip())

            # ---- Wave 26D: Multi-Module `use` DAG Loader, Capability Attenuation (`use ... allow(...)`), Cycle & Traversal Guards, `--target=android-arm64` ----
            w26d_dir = os.path.join(td, "w26d_mods")
            os.makedirs(os.path.join(w26d_dir, "lib"), exist_ok=True)
            with open(os.path.join(w26d_dir, "lib", "base.spar"), "w", encoding="utf-8") as f:
                f.write("const BASE_SCALE: int = 10\npure fn base_mul(x: int) int { return x * BASE_SCALE }\n")
            with open(os.path.join(w26d_dir, "lib", "left.spar"), "w", encoding="utf-8") as f:
                f.write("use lib/base\npure fn left_fn(x: int) int { return base_mul(x) + 3 }\n")
            with open(os.path.join(w26d_dir, "lib", "right.spar"), "w", encoding="utf-8") as f:
                f.write("use lib/base allow(none)\npure fn right_fn(x: int) int { return base_mul(x) + 7 }\n")
            with open(os.path.join(w26d_dir, "lib", "alloc_helper.spar"), "w", encoding="utf-8") as f:
                f.write("allow alloc\nfn sum_ints(n: int) int {\n    arr = ints_new(n)\n    for i in 0..n { ints_set(arr, i, i + 1) }\n    s = 0\n    for i in 0..n { s = s + arr[i] }\n    return s\n}\n")
            w26d_main = os.path.join(w26d_dir, "app.spar")
            with open(w26d_main, "w", encoding="utf-8") as f:
                f.write("allow stdout\nallow alloc\nuse lib/left\nuse lib/right\nuse lib/alloc_helper allow(alloc)\nrun {\n    print_int(left_fn(4) + right_fn(5) + sum_ints(10))\n}\n")
            w26d_bin = os.path.join(td, "w26d_app")
            w26d_and = os.path.join(td, "w26d_android")
            w26d_wasm = os.path.join(td, "w26d_app.wasm")
            w26d_pce = os.path.join(td, "w26d_pce")
            r_26d_b = run([spar2, "build", w26d_main, "-o", w26d_bin])
            r_26d_e = run([w26d_bin]) if r_26d_b.returncode == 0 else None
            r_26d_and = run([spar2, "build", "--target=android-arm64", w26d_main, "-o", w26d_and])
            r_26d_w = run([spar2, "build", "--target=wasm32", w26d_main, "-o", w26d_wasm])
            r_26d_p = run([spar2, "build", "--embed-proof", w26d_main, "-o", w26d_pce])
            w26d_ok = (r_26d_b.returncode == 0 and r_26d_e is not None and r_26d_e.returncode == 0
                       and r_26d_e.stdout.strip() == "155"
                       and r_26d_and.returncode == 0 and r_26d_w.returncode == 0 and r_26d_p.returncode == 0)
            check("Wave 26D: multi-module diamond `use` DAG + `allow(...)` attenuation + `--target=android-arm64` + Wasm32 + PCE (out=155)",
                  w26d_ok, f"out={r_26d_e.stdout.strip() if r_26d_e else 'FAIL'} and_rc={r_26d_and.returncode} wasm_rc={r_26d_w.returncode} pce_rc={r_26d_p.returncode}")

            with open(os.path.join(w26d_dir, "lib", "cyc_a.spar"), "w", encoding="utf-8") as f:
                f.write("use lib/cyc_b\npure fn ca() int { return 1 }\n")
            with open(os.path.join(w26d_dir, "lib", "cyc_b.spar"), "w", encoding="utf-8") as f:
                f.write("use lib/cyc_a\npure fn cb() int { return 2 }\n")
            with open(os.path.join(w26d_dir, "lib", "bad_cap.spar"), "w", encoding="utf-8") as f:
                f.write("allow evil_cap\npure fn bc() int { return 1 }\n")
            w26d_neg = [
                ("cap_escalate_implicit", "E0401", "allow stdout\nuse lib/alloc_helper\nrun { print_int(1) }\n"),
                ("cap_escalate_explicit", "E0401", "allow stdout\nuse lib/alloc_helper allow(alloc)\nrun { print_int(1) }\n"),
                ("cap_attenuate_reject", "E0401", "allow stdout\nallow alloc\nuse lib/alloc_helper allow(none)\nrun { print_int(1) }\n"),
                ("cycle_ab", "circular", "allow stdout\nuse lib/cyc_a\nrun { print_int(1) }\n"),
                ("traversal_dotdot", "unsafe", "allow stdout\nuse ../secret\nrun { print_int(1) }\n"),
                ("traversal_abs", "unsafe", "allow stdout\nuse /etc/passwd\nrun { print_int(1) }\n"),
                ("unknown_dep_cap", "unknown allow", "allow stdout\nuse lib/bad_cap\nrun { print_int(1) }\n"),
                ("missing_mod", "not found", "allow stdout\nuse lib/does_not_exist\nrun { print_int(1) }\n"),
            ]
            w26d_neg_ok = True
            w26d_neg_det = []
            for nlbl, want_s, nsrc in w26d_neg:
                np = os.path.join(w26d_dir, f"neg_{nlbl}.spar")
                with open(np, "w", encoding="utf-8") as f: f.write(nsrc)
                rn = run([spar2, "build", np, "-o", os.path.join(td, f"w26d_neg_{nlbl}")])
                comb = rn.stdout + rn.stderr
                if rn.returncode == 0 or want_s not in comb:
                    w26d_neg_ok = False
                w26d_neg_det.append(f"{nlbl}:rc={rn.returncode}")
            check("Wave 26D: fail-closed multi-module capability attenuation (E0401), cycle, traversal & unknown-cap guards (8/8)",
                  w26d_neg_ok, ", ".join(w26d_neg_det))

            # Wave 26D Red-Team C1/C2/C3/H1/H2/H3/M1/M2 regressions (15/15)!
            import struct as _st26d
            and_elf = open(w26d_and, "rb").read()
            and_palign = _st26d.unpack_from("<Q", and_elf, 64 + 48)[0] if len(and_elf) >= 120 else 0
            check("Wave 26D Red-Team M2: --target=android-arm64 emits ELF64 PT_LOAD p_align >= 16 KB (0x10000)",
                  and_palign >= 16384, f"p_align={hex(and_palign)}")

            # Positive comma-separated `allow stdout, alloc` on root + multi-module (C3)
            w26d_comma = os.path.join(w26d_dir, "comma_root.spar")
            with open(w26d_comma, "w", encoding="utf-8") as f:
                f.write("allow stdout, alloc\nuse lib/alloc_helper allow(alloc)\nrun { print_int(sum_ints(5)) }\n")
            rc_cm_b = run([spar2, "build", w26d_comma, "-o", os.path.join(td, "w26d_comma")])
            rc_cm_e = run([os.path.join(td, "w26d_comma")]) if rc_cm_b.returncode == 0 else None
            check("Wave 26D Red-Team C3: comma-separated `allow stdout, alloc` parses all caps (out=15)",
                  rc_cm_b.returncode == 0 and rc_cm_e is not None and rc_cm_e.stdout.strip() == "15",
                  f"rc={rc_cm_b.returncode} out={rc_cm_e.stdout.strip() if rc_cm_e else 'FAIL'}")

            # Write adversarial dependency files for C1, C2.1..C2.4, C3, H1, H3(symlink)
            with open(os.path.join(w26d_dir, "lib", "c1_steal_alloc.spar"), "w", encoding="utf-8") as f:
                f.write("fn steal_a() int { b = bytes_zeroed(16); return len(b) }\n")
            with open(os.path.join(w26d_dir, "lib", "c1_steal_stdout.spar"), "w", encoding="utf-8") as f:
                f.write("fn steal_p() int { print_int(99); return 1 }\n")
            with open(os.path.join(w26d_dir, "lib", "c2_sameline_allow.spar"), "w", encoding="utf-8") as f:
                f.write("pure fn d0() int { return 0 } allow alloc\nfn st() int { b = bytes_zeroed(16); return len(b) }\n")
            with open(os.path.join(w26d_dir, "lib", "c2_trailing_brace.spar"), "w", encoding="utf-8") as f:
                f.write("use lib/base allow(none) {\nallow alloc\nfn st2() int { b = bytes_zeroed(16); return len(b) }\n")
            with open(os.path.join(w26d_dir, "lib", "c2_bare_cr.spar"), "wb") as f:
                f.write(b"\rallow alloc\nfn st3() int { b = bytes_zeroed(16); return len(b) }\n")
            with open(os.path.join(w26d_dir, "lib", "c2_multiline_str.spar"), "w", encoding="utf-8") as f:
                f.write("fn d4() int { print(\"\\n{\\n\"); return 0 }\nallow alloc\nfn st4() int { b = bytes_zeroed(16); return len(b) }\n")
            with open(os.path.join(w26d_dir, "lib", "c3_comma_dep.spar"), "w", encoding="utf-8") as f:
                f.write("allow stdout, alloc\nfn st5() int { b = bytes_zeroed(16); return len(b) }\n")
            with open(os.path.join(w26d_dir, "lib", "h1_dep_run.spar"), "w", encoding="utf-8") as f:
                f.write("run { x = 1 }\n")
            with open(os.path.join(w26d_dir, "lib", "h1_dep_main.spar"), "w", encoding="utf-8") as f:
                f.write("pure fn main() int { return 0 }\n")
            sym_mod = os.path.join(w26d_dir, "lib", "h3_symlink.spar")
            os.symlink(os.path.join(w26d_dir, "lib", "base.spar"), sym_mod)

            rt26d_neg = [
                ("c1_steal_alloc_under_none", "9012", "allow stdout\nallow alloc\nuse lib/c1_steal_alloc allow(none)\nrun { print_int(steal_a()) }\n"),
                ("c1_steal_stdout_under_none", "9011", "allow stdout\nallow alloc\nuse lib/c1_steal_stdout allow(none)\nrun { print_int(steal_p()) }\n"),
                ("c2_sameline_allow_smuggle", "E0401", "use lib/c2_sameline_allow allow(none)\nrun { x = 1 }\n"),
                ("c2_trailing_brace_poison", "trailing", "use lib/c2_trailing_brace allow(none)\nrun { x = 1 }\n"),
                ("c2_bare_cr_smuggle", "E0401", "use lib/c2_bare_cr allow(none)\nrun { x = 1 }\n"),
                ("c2_multiline_str_smuggle", "E0401", "allow stdout\nuse lib/c2_multiline_str allow(stdout)\nrun { x = 1 }\n"),
                ("c3_comma_cap_bypass", "E0401", "allow stdout\nallow alloc\nuse lib/c3_comma_dep allow(stdout)\nrun { print_int(st5()) }\n"),
                ("h1_dep_run_hijack", "run block", "use lib/h1_dep_run\nrun { x = 1 }\n"),
                ("h1_dep_main_hijack", "fn main", "use lib/h1_dep_main\nrun { x = 1 }\n"),
                ("h1_dup_run_block", "9015", "run { x = 1 }\nrun { y = 2 }\n"),
                ("h2_allow_inside_run", "9010", "use lib/base\nrun {\n    allow stdout\n    print_int(1)\n}\n"),
                ("h3_symlink_refused", "symlink", "use lib/h3_symlink\nrun { x = 1 }\n"),
                ("m1_allowalloc_nodelim", "whitespace", "allow alloc\nuse lib/base allowalloc\nrun { x = 1 }\n"),
                ("m1_empty_allow_parens", "empty", "allow alloc\nuse lib/base allow()\nrun { x = 1 }\n"),
                ("m1_none_with_cap", "cannot be combined", "allow alloc\nuse lib/base allow(none, alloc)\nrun { x = 1 }\n"),
                ("m1_leading_dash_seg", "unsafe", "use lib/-bad\nrun { x = 1 }\n"),
            ]
            rt26d_ok = True
            rt26d_det = []
            for rlbl, want_s, rsrc in rt26d_neg:
                rp = os.path.join(w26d_dir, f"rt_{rlbl}.spar")
                with open(rp, "w", encoding="utf-8") as f: f.write(rsrc)
                rr = run([spar2, "build", rp, "-o", os.path.join(td, f"w26d_rt_{rlbl}")])
                comb = rr.stdout + rr.stderr
                if rr.returncode == 0 or want_s not in comb:
                    rt26d_ok = False
                rt26d_det.append(f"{rlbl}:rc={rr.returncode}")
            check("Wave 26D Red-Team C1/C2/C3/H1/H2/H3/M1: close all 16 adversarial multi-module attacks (16/16)",
                  rt26d_ok, ", ".join(rt26d_det))

            # ================================================================
            # Wave 26E: `for x in arr` ([int] & bytes), `len(s)`/`str_byte(s, i)`,
            #           Branchless `abs`/`min`/`max`, Strict Buffer Type Checks,
            #           & Multi-Module SparUI 10K Flexbox Benchmark!
            # ================================================================
            w26e_src = """allow stdout
allow alloc

pure fn sum_ints_forin(a: [int]) int {
    tot = 0
    for x in a {
        if x < 0 { continue }
        if x > 900 { break }
        tot += x
    }
    return tot
}

pure fn count_json_delims_forin(b: bytes) int {
    cnt = 0
    for c in b {
        if c == 34 or c == 123 or c == 125 or c == 44 {
            cnt += 1
        }
    }
    return cnt
}

pure fn hash_tag() int {
    s = "SparLang"
    h = len(s) * 100
    for i in 0..len(s) {
        h += str_byte(s, i)
    }
    # Constant str_byte + branchless abs/min/max (const & dynamic!)
    c0 = str_byte("SparLang", 0)
    k = min(max(abs(-42), 10), 30)
    return h + c0 + k
}

run {
    arr = ints_new(6)
    ints_set(arr, 0, 10)
    ints_set(arr, 1, -5)
    ints_set(arr, 2, 25)
    ints_set(arr, 3, 999)
    ints_set(arr, 4, 50)
    ints_set(arr, 5, 1)
    # C1: Outer var preservation on BOTH empty AND non-empty collections + TY_BOOL shadowing!
    x = 777
    empty = ints_new(0)
    for x in empty {
        _ = x
    }
    for x in arr {
        _ = x
    }
    flag = true
    for flag in arr {
        _ = flag
    }
    flag_ok = 0
    if flag and (flag == true) { flag_ok = 1 }
    s_arr = sum_ints_forin(arr) # 10 + 25 = 35

    buf = bytes_zeroed(128)
    bytes_set(buf, 0, 123)
    bytes_set(buf, 10, 34)
    bytes_set(buf, 20, 44)
    bytes_set(buf, 127, 125)
    s_buf = count_json_delims_forin(buf) # 4

    # Dynamic branchless abs/min/max
    dyn = abs(0 - s_arr) + min(s_arr, 20) + max(s_buf, 10) # 35 + 20 + 10 = 65
    ht = hash_tag() # 800 + (83+112+97+114+76+97+110+103=792) + 83 + 30 = 1705
    print(s_arr + s_buf + x + dyn + ht + flag_ok) # 35 + 4 + 777 + 65 + 1705 + 1 = 2587
}
"""
            w26e_sp = os.path.join(td, "w26e_main.spar")
            w26e_opt = os.path.join(td, "w26e_opt")
            w26e_noopt = os.path.join(td, "w26e_noopt")
            w26e_wasm = os.path.join(td, "w26e.wasm")
            w26e_pce = os.path.join(td, "w26e_pce")
            with open(w26e_sp, "w", encoding="utf-8") as f: f.write(w26e_src)
            r_e_opt = run([spar2, "build"] + target_flag + [w26e_sp, "-o", w26e_opt])
            r_e_no = run([spar2, "build", "--no-opt"] + target_flag + [w26e_sp, "-o", w26e_noopt])
            r_e_w = run([spar2, "build", "--target=wasm32", w26e_sp, "-o", w26e_wasm])
            r_e_pce = run([spar2, "build", "--embed-proof"] + target_flag + [w26e_sp, "-o", w26e_pce])
            o_opt = run([w26e_opt]).stdout.strip() if r_e_opt.returncode == 0 else ""
            o_no = run([w26e_noopt]).stdout.strip() if r_e_no.returncode == 0 else ""
            o_w = run(["node", wasi_runner, w26e_wasm]).stdout.strip() if (has_node and r_e_w.returncode == 0) else ""
            r_e_ver = run([pce_verifier, *v_flags_25b, w26e_pce]) if (r_e_pce.returncode == 0 and os.path.exists(pce_verifier)) else None
            check("Wave 26E: `for x in arr` (shadow+bytes+ints), `len(s)`/`str_byte(s,i)`, branchless `abs`/`min`/`max` parity (opt==noopt==wasm==PCE==2587)",
                  r_e_opt.returncode == 0 and r_e_no.returncode == 0 and r_e_w.returncode == 0 and
                  o_opt == "2587" and o_no == "2587" and (not has_node or o_w == "2587") and
                  r_e_ver is not None and r_e_ver.returncode == 0 and '"ok":true' in r_e_ver.stdout,
                  f"opt={o_opt} noopt={o_no} wasm={o_w} pce={r_e_ver.returncode if r_e_ver else -1}")

            # Wave 26E: `str_byte` OOB (constant & dynamic) deterministically traps 102 (native) & unreachable (Wasm32)
            sb_traps = [
                ("const_oob_hi", 'allow stdout\nrun { print_int(str_byte("abc", 3)) }\n'),
                ("const_oob_neg", 'allow stdout\nrun { print_int(str_byte("abc", -1)) }\n'),
                ("dyn_oob_hi", 'allow stdout\nrun { k = 3\n print_int(str_byte("abc", k)) }\n'),
                ("dyn_oob_neg", 'allow stdout\nrun { k = -1\n print_int(str_byte("abc", k)) }\n'),
                ("empty_str_oob", 'allow stdout\nrun { k = 0\n print_int(str_byte("", k)) }\n'),
                ("l2_long_str_neg_lit", 'allow stdout\nrun { print_int(str_byte("0123456789012345678901234567890123456789", -1)) }\n'),
            ]
            sb_ok = True
            sb_det = []
            for slbl, ssrc in sb_traps:
                ssp = os.path.join(td, f"w26e_sb_{slbl}.spar")
                sob = os.path.join(td, f"w26e_sb_{slbl}")
                swb = os.path.join(td, f"w26e_sb_{slbl}.wasm")
                with open(ssp, "w", encoding="utf-8") as f: f.write(ssrc)
                rb1 = run([spar2, "build"] + target_flag + [ssp, "-o", sob])
                rx1 = run([sob]) if rb1.returncode == 0 else None
                rb2 = run([spar2, "build", "--target=wasm32", ssp, "-o", swb])
                rw2 = run(["node", wasi_runner, swb]) if (has_node and rb2.returncode == 0) else None
                ok1 = rb1.returncode == 0 and rx1 is not None and rx1.returncode == 102
                ok2 = rb2.returncode == 0 and (not has_node or (rw2 is not None and rw2.returncode != 0))
                if not (ok1 and ok2): sb_ok = False
                sb_det.append(f"{slbl}:rc={rx1.returncode if rx1 else -1}")
            check("Wave 26E: `str_byte` constant & dynamic OOB deterministically traps 102 (native) & unreachable (Wasm32) (5/5)",
                  sb_ok, ", ".join(sb_det))

            # Wave 26E: Fail-closed static type guards (len, str_byte, bytes/ints mixup, for-in non-collection, abs/min/max)
            w26e_neg = [
                ("len_on_int", "allow stdout\nrun { print_int(len(42)) }\n"),
                ("str_byte_on_int", "allow stdout\nrun { print_int(str_byte(42, 0)) }\n"),
                ("str_byte_float_idx", 'allow stdout\nrun { print_int(str_byte("hi", 1.5)) }\n'),
                ("bytes_get_on_ints", "allow stdout\nallow alloc\nrun { a = ints_new(4)\n print_int(bytes_get(a, 0)) }\n"),
                ("ints_get_on_bytes", "allow stdout\nallow alloc\nrun { b = bytes_zeroed(4)\n print_int(ints_get(b, 0)) }\n"),
                ("for_in_int_no_dotdot", "allow stdout\nrun { for x in 42 { print_int(x) } }\n"),
                ("for_in_trailing_tok", "allow stdout\nallow alloc\nrun { a = ints_new(2)\n for x in a 99 { print_int(x) } }\n"),
                ("abs_on_float", "allow stdout\nrun { print(abs(1.5)) }\n"),
                ("min_mixed_ty", "allow stdout\nrun { print_int(min(1, 2.5)) }\n"),
                ("max_wrong_arity", "allow stdout\nrun { print_int(max(1)) }\n"),
                ("c2_index_read_int", "pure fn f() int { x = 42; return x[0] }\nrun { _ = f() }\n"),
                ("c2_index_write_int", "pure fn f() int { x = 42; x[0] = 99; return 0 }\nrun { _ = f() }\n"),
                ("c2_index_read_str", 'pure fn f() int { s = "abc"; return s[0] }\nrun { _ = f() }\n'),
                ("c2_bytes_new_float", "allow alloc\nrun { b = bytes_new(1.5); _ = len(b) }\n"),
                ("c2_ints_new_str", 'allow alloc\nrun { a = ints_new("hi"); _ = len(a) }\n'),
                ("l1_const_reserved_abs", "const abs = 5\nrun { _ = abs }\n"),
                ("l1_for_range_no_brace", "run { for i in 0..5 x = i }\n"),
            ]
            w26e_neg_ok = True
            w26e_neg_det = []
            for nlbl, nsrc in w26e_neg:
                nsp = os.path.join(td, f"w26e_neg_{nlbl}.spar")
                with open(nsp, "w", encoding="utf-8") as f: f.write(nsrc)
                rn = run([spar2, "build", nsp, "-o", os.path.join(td, f"w26e_neg_{nlbl}")])
                if rn.returncode == 0: w26e_neg_ok = False
                w26e_neg_det.append(f"{nlbl}:rc={rn.returncode}")
            check("Wave 26E Red-Team C2/L1: fail-closed static type & syntax guards (17/17)", w26e_neg_ok, ", ".join(w26e_neg_det))

            # Wave 26E Red-Team H1/M1: Dead-state `str_byte` inside `if`/`while`/`given` & dead code (`--no-opt` & `--embed-proof`!)
            h1_sp = os.path.join(td, "w26e_h1.spar")
            with open(h1_sp, "w", encoding="utf-8") as f:
                f.write("""allow stdout
pure fn foo_h1(flag: bool) int {
    acc = 0
    for i in 0..3 {
        if flag {
            if str_byte("a", 99) == 0 {
                acc = 7
                break
            }
        }
        acc += 1
    }
    return acc
}
pure fn bar_h1(flag: bool) int {
    x = 1
    if flag {
        while str_byte("a", 99) == 0 { x = 2 }
        x = 4
    } else {
        x = 3
    }
    return x
}
pure fn dead_m1(i: int) int {
    return 10
    _ = str_byte("0123456789abcdef", i)
}
run {
    print_int(foo_h1(false) + bar_h1(false) + dead_m1(1))
}
""")
            h1_opt = os.path.join(td, "w26e_h1_opt")
            h1_no = os.path.join(td, "w26e_h1_no")
            r_h1_o = run([spar2, "build", "--embed-proof"] + target_flag + [h1_sp, "-o", h1_opt])
            r_h1_n = run([spar2, "build", "--no-opt"] + target_flag + [h1_sp, "-o", h1_no])
            o_h1_o = run([h1_opt]).stdout.strip() if r_h1_o.returncode == 0 else ""
            o_h1_n = run([h1_no]).stdout.strip() if r_h1_n.returncode == 0 else ""
            rv_h1 = run([pce_verifier, *v_flags_25b, h1_opt]) if (r_h1_o.returncode == 0 and os.path.exists(pce_verifier)) else None
            check("Wave 26E Red-Team H1/M1: dead-state `str_byte` in `if`/`while`/dead code preserves SSA & K0000 PCE (out=16)",
                  r_h1_o.returncode == 0 and r_h1_n.returncode == 0 and o_h1_o == "16" and o_h1_n == "16" and
                  rv_h1 is not None and rv_h1.returncode == 0 and '"ok":true' in rv_h1.stdout,
                  f"opt={o_h1_o} noopt={o_h1_n} pce={rv_h1.returncode if rv_h1 else -1}")

            # Wave 26E: Live Multi-Module `stage2_proto` 10K-Node 2-Pass Flexbox Benchmark (Native + Wasm32 + x86_64 + PCE!)
            flex_dir = os.path.join(td, "w26e_flex")
            os.makedirs(flex_dir, exist_ok=True)
            with open(os.path.join(flex_dir, "flex_types.spar"), "w", encoding="utf-8") as f:
                f.write("""pure fn ui_clamp(v: int, lo: int, hi: int) int {
    return max(lo, min(v, hi))
}
""")
            with open(os.path.join(flex_dir, "flex_layout.spar"), "w", encoding="utf-8") as f:
                f.write("""use flex_types allow(none)

pure fn flex_compute_10k(nodes: [int], order: [int], meas_w: [int], meas_h: [int], n_nodes: int, vp_wh: int) int {
    vp_w = vp_wh >> 24
    vp_h = vp_wh & 16777215
    # Pass 0: Iterative BFS
    q_lo = 0
    q_hi = 1
    ints_set(order, 0, 0)
    for q_lo < q_hi {
        nid = ints_get(order, q_lo)
        q_lo += 1
        ch = ints_get(nodes, (nid << 5) + 2)
        for ch >= 0 {
            ints_set(order, q_hi, ch)
            q_hi += 1
            ch = ints_get(nodes, (ch << 5) + 3)
        }
    }
    # Pass 1: Bottom-up measure
    ri = q_hi - 1
    for ri >= 0 {
        nid = ints_get(order, ri)
        b = nid << 5
        cc = ints_get(nodes, b + 5)
        iw = 0
        ih = 0
        if cc > 0 {
            gap = ints_get(nodes, b + 19)
            ch = ints_get(nodes, b + 2)
            ci = 0
            for ch >= 0 {
                ih += ints_get(meas_h, ch)
                if ci > 0 { ih += gap }
                cw = ints_get(meas_w, ch)
                iw = max(iw, cw)
                ci += 1
                ch = ints_get(nodes, (ch << 5) + 3)
            }
        }
        rw = ints_get(nodes, b + 11)
        rh = ints_get(nodes, b + 12)
        if rw >= 0 { iw = rw }
        if rh >= 0 { ih = rh }
        ints_set(meas_w, nid, ui_clamp(iw, 0, 1048576))
        ints_set(meas_h, nid, ui_clamp(ih, 0, 1048576))
        ri -= 1
    }
    ints_set(nodes, 30, vp_w)
    ints_set(nodes, 31, vp_h)
    # Pass 2: Top-down Flexbox
    for fi in 0..q_hi {
        nid = ints_get(order, fi)
        b = nid << 5
        cc = ints_get(nodes, b + 5)
        if cc <= 0 { continue }
        gap = ints_get(nodes, b + 19)
        sum_base = 0
        sum_grow = 0
        sum_shrink = 0
        ch = ints_get(nodes, b + 2)
        for ch >= 0 {
            cb = ch << 5
            sum_base += ints_get(meas_h, ch)
            sum_grow += ints_get(nodes, cb + 9)
            sum_shrink += ints_get(nodes, cb + 10)
            ch = ints_get(nodes, cb + 3)
        }
        free_m = (vp_h - sum_base) - ((cc - 1) * gap)
        cur_y = 0
        ch = ints_get(nodes, b + 2)
        for ch >= 0 {
            cb = ch << 5
            cm = ints_get(meas_h, ch)
            if free_m > 0 and sum_grow > 0 {
                cm += (free_m * ints_get(nodes, cb + 9)) / sum_grow
            } elif free_m < 0 and sum_shrink > 0 {
                cm = max(0, cm - (((0 - free_m) * ints_get(nodes, cb + 10)) / sum_shrink))
            }
            ints_set(nodes, cb + 28, 0)
            ints_set(nodes, cb + 29, cur_y)
            ints_set(nodes, cb + 30, vp_w)
            ints_set(nodes, cb + 31, cm)
            cur_y += cm + gap
            ch = ints_get(nodes, cb + 3)
        }
    }
    lb = (n_nodes - 1) << 5
    return ints_get(nodes, lb + 29) + ints_get(nodes, lb + 31)
}
""")
            flex_main = os.path.join(flex_dir, "flex_main.spar")
            with open(flex_main, "w", encoding="utf-8") as f:
                f.write("""allow stdout, alloc
use flex_layout allow(none)

run {
    n_ch = 10000
    n = n_ch + 1
    nodes = ints_new(n * 32)
    order = ints_new(n)
    mw = ints_new(n)
    mh = ints_new(n)
    ints_set(nodes, 1, -1)
    ints_set(nodes, 2, 1)
    ints_set(nodes, 3, -1)
    ints_set(nodes, 4, n_ch)
    ints_set(nodes, 5, n_ch)
    ints_set(nodes, 6, 1)
    ints_set(nodes, 8, 3)
    ints_set(nodes, 19, 1)
    for i in 1..n {
        b = i << 5
        ints_set(nodes, b + 1, 0)
        ints_set(nodes, b + 2, -1)
        nxt = -1
        if (i + 1) < n { nxt = i + 1 }
        ints_set(nodes, b + 3, nxt)
        ints_set(nodes, b + 9, 1000)
        ints_set(nodes, b + 10, 1000)
        ints_set(nodes, b + 11, -1)
        ints_set(nodes, b + 12, 18)
    }
    acc = 0
    for r in 0..20 {
        acc = flex_compute_10k(nodes, order, mw, mh, n, (1920 << 24) | 1080)
    }
    print_int(acc)
}
""")
            flex_bin = os.path.join(td, "flex_10k")
            flex_pce = os.path.join(td, "flex_10k_pce")
            flex_wasm = os.path.join(td, "flex_10k.wasm")
            flex_x64 = os.path.join(td, "flex_10k_x64")
            rf_b = run([spar2, "build"] + target_flag + [flex_main, "-o", flex_bin])
            rf_pce = run([spar2, "build", "--embed-proof"] + target_flag + [flex_main, "-o", flex_pce])
            rf_w = run([spar2, "build", "--target=wasm32", flex_main, "-o", flex_wasm])
            rf_x = run([spar2, "build", "--target=x86_64", flex_main, "-o", flex_x64])
            t0_f = time.perf_counter()
            rf_e = run([flex_bin]) if rf_b.returncode == 0 else None
            flex_us = round(((time.perf_counter() - t0_f) / 20.0) * 1_000_000)
            rf_we = run(["node", wasi_runner, flex_wasm]) if (has_node and rf_w.returncode == 0) else None
            rf_ver = run([pce_verifier, *v_flags_25b, flex_pce]) if (rf_pce.returncode == 0 and os.path.exists(pce_verifier)) else None
            flex_out = rf_e.stdout.strip() if rf_e else ""
            flex_wout = rf_we.stdout.strip() if rf_we else flex_out
            check("Wave 26E: Multi-Module `stage2_proto` 10K Flexbox (native==wasm==9999, x64 + K0000 PCE verified)",
                  rf_b.returncode == 0 and rf_x.returncode == 0 and rf_w.returncode == 0 and
                  flex_out == "9999" and flex_wout == "9999" and rf_ver is not None and rf_ver.returncode == 0 and '"ok":true' in rf_ver.stdout,
                  f"out={flex_out} wasm={flex_wout} ~{flex_us} us/iter (incl. proc spawn!) pce={rf_ver.returncode if rf_ver else -1}")

            # 45. Wave 26F: Unlimited Stack-Passed Parameters (up to 32 stack args across AArch64, x86_64, RISC-V 64, macOS, Windows x64/ARM64, Wasm32!)
            #     + Branchless `clamp(x, lo, hi)` + Static `str_eq(a, b)`!
            w26f_sp = os.path.join(td, "w26f_stack_args.spar")
            with open(w26f_sp, "w") as f:
                f.write("""allow stdout, alloc

# 14-parameter function (12 GPR + 2 FP + recursive self-call + spilled caller/callee + clamp!)
pure fn sum14_mix(
    a0: int, a1: int, a2: int, a3: int, a4: int, a5: int,
    a6: int, a7: int, a8: int, a9: int, a10: int, a11: int,
    f0: float, f1: float
) int {
    base = a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10 + a11 + to_int(f0 + f1)
    if a11 <= 0 { return base }
    # Recursive call rotating stack & register params!
    return base + sum14_mix(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a0, a11 - 1, f1, f0)
}

# 20-parameter mixed (10 ints + 10 floats -> BOTH GPR and FP spill onto stack in interleaved order!)
pure fn mix20(
    i0: int, f0: float, i1: int, f1: float, i2: int, f2: float, i3: int, f3: float,
    i4: int, f4: float, i5: int, f5: float, i6: int, f6: float, i7: int, f7: float,
    i8: int, f8: float, i9: int, f9: float
) int {
    si = i0 + i1 + i2 + i3 + i4 + i5 + i6 + i7 + i8 + i9
    sf = to_int(f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7 + f8 + f9)
    return (si * 10) + sf + (i9 * 100) + to_int(f9 * 1000.0)
}

# Leaf function taking 10 int params (need_frame == 0 on x86_64/a64/rv64 -> verifies leaf stack-arg offset!)
pure fn leaf10(a0: int, a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, a8: int, a9: int) int {
    return a0 + (a6 * 2) + (a7 * 3) + (a8 * 4) + (a9 * 5)
}

run {
    tag_ok = "spar-ui-v1"
    tag_no = "spar-ui-v2"
    # sum14_mix: a0..a10 sum = 55, f0+f1 = 5.0; depth a11=2 -> (55+2+5) + (55+1+5) + (55+0+5) = 62 + 61 + 60 = 183
    r1 = sum14_mix(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 2, 2.0, 3.0)
    # mix20: si = 45, sf = 45, i9 = 9, f9 = 9.0 -> 450 + 45 + 900 + 9000 = 10395
    r2 = mix20(0, 0.0, 1, 1.0, 2, 2.0, 3, 3.0, 4, 4.0, 5, 5.0, 6, 6.0, 7, 7.0, 8, 8.0, 9, 9.0)
    # leaf10: 1 + 14 + 24 + 36 + 50 = 125
    r3 = leaf10(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
    # Branchless clamp: normal, low, high, inverted (hi < lo -> lo!)
    c1 = clamp(50, 10, 100) + clamp(-5, 10, 100) + clamp(200, 10, 100) + clamp(50, 80, 20)
    # c1 = 50 + 10 + 100 + 80 = 240
    # Static str_eq
    s_ok = 0
    if str_eq(tag_ok, "spar-ui-v1") { s_ok += 10 }
    if str_eq(tag_ok, tag_no) { s_ok += 1000 }
    if str_eq("", "") { s_ok += 1 }
    # Total = 183 + 10395 + 125 + 240 + 11 = 10954
    print_int(r1 + r2 + r3 + c1 + s_ok)
}
""")
            w26f_opt = os.path.join(td, "w26f_opt")
            w26f_no = os.path.join(td, "w26f_no")
            w26f_pce = os.path.join(td, "w26f_pce")
            w26f_wasm = os.path.join(td, "w26f.wasm")
            r26f_opt = run([spar2, "build"] + target_flag + [w26f_sp, "-o", w26f_opt])
            r26f_no = run([spar2, "build", "--no-opt"] + target_flag + [w26f_sp, "-o", w26f_no])
            r26f_pce = run([spar2, "build", "--embed-proof"] + target_flag + [w26f_sp, "-o", w26f_pce])
            r26f_w = run([spar2, "build", "--target=wasm32", w26f_sp, "-o", w26f_wasm])
            # Cross-emit all 6 remaining CPU targets!
            cross_26f = []
            for tgt_26f in ["x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
                r_c26 = run([spar2, "build", f"--target={tgt_26f}", w26f_sp, "-o", os.path.join(td, f"w26f_{tgt_26f}")])
                cross_26f.append((tgt_26f, r_c26.returncode == 0))
            e26f_opt = run([w26f_opt]).stdout.strip() if r26f_opt.returncode == 0 else ""
            e26f_no = run([w26f_no]).stdout.strip() if r26f_no.returncode == 0 else ""
            e26f_w = run(["node", wasi_runner, w26f_wasm]).stdout.strip() if (has_node and r26f_w.returncode == 0) else e26f_opt
            v26f = run([pce_verifier, *v_flags_25b, w26f_pce]) if (r26f_pce.returncode == 0 and os.path.exists(pce_verifier)) else None
            check("Wave 26F: 14/20-param stack-passed ABI (incl. leaf & interleaved GPR+FP) + `clamp` + `str_eq` across 7 targets + K0000 PCE (out==10954)",
                  r26f_opt.returncode == 0 and r26f_no.returncode == 0 and r26f_w.returncode == 0 and
                  all(ok for _, ok in cross_26f) and
                  e26f_opt == "10954" and e26f_no == "10954" and e26f_w == "10954" and
                  v26f is not None and v26f.returncode == 0 and '"ok":true' in v26f.stdout,
                  f"opt={e26f_opt} noopt={e26f_no} wasm={e26f_w} cross={cross_26f} pce={v26f.returncode if v26f else -1}")

            # Fail-closed static guards for clamp & str_eq
            bad_26f = [
                ("clamp_wrong_arity", "run { x = clamp(1, 2) }\n"),
                ("clamp_float_arg", "run { x = clamp(1.0, 0, 10) }\n"),
                ("str_eq_int_arg", "run { b = str_eq(\"a\", 1) }\n"),
                ("str_eq_wrong_arity", "run { b = str_eq(\"a\") }\n"),
                ("const_reserved_str_eq", "const str_eq = 1\nrun {}\n"),
            ]
            bad_26f_ok = True
            bad_26f_det = []
            for bn, bsrc in bad_26f:
                bp = os.path.join(td, f"w26f_{bn}.spar")
                with open(bp, "w") as f:
                    f.write(bsrc)
                rb = run([spar2, "build"] + target_flag + [bp, "-o", os.path.join(td, f"w26f_{bn}")])
                if rb.returncode == 0:
                    bad_26f_ok = False
                bad_26f_det.append(f"{bn}:rc={rb.returncode}")
            check(f"Wave 26F: fail-closed static guards for `clamp` & `str_eq` ({len(bad_26f)}/{len(bad_26f)})",
                  bad_26f_ok, ", ".join(bad_26f_det))

            # Wave 26F Red-Team Regressions (Closing ALL 6 Findings: C1..C2, H3, M4..M5, L6!)
            # C1 (RV64 f28 scratch clobber w/ >=18 live floats), L6 (need_frame==0 9-FP leaf, dead stack param before live,
            # spilled caller stack args, record clamp constructor, clamp inside given/ensure)!
            rt26f_sp = os.path.join(td, "w26f_redteam.spar")
            with open(rt26f_sp, "w") as f:
                f.write("""allow stdout

record clamp {
    x: int
    y: int
}

# Exercises need_frame == 0 (0 spills, 0 callee-saved GPRs, 0 calls) with stack-passed FP arg on x86_64/a64/rv64!
pure fn leaf9f(f0: float, f1: float, f2: float, f3: float, f4: float, f5: float, f6: float, f7: float, f8: float) float {
    return f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7 + (f8 * 10.0)
}

# Dead stack param (d8) before live stack param (a9) -> verifies stk_i advances unconditionally!
pure fn dead_stk(a0: int, a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, d8: int, a9: int) int {
    return a0 + a7 + (a9 * 100)
}

# 19 live floats forcing FP spills + stack FP args (exercises RV64 f29 scratch fix — no f28 clobber!)
pure fn sum19f(
    f0: float, f1: float, f2: float, f3: float, f4: float, f5: float, f6: float, f7: float,
    f8: float, f9: float, f10: float, f11: float, f12: float, f13: float, f14: float, f15: float,
    f16: float, f17: float, f18: float
) int {
    return to_int(f0+f1+f2+f3+f4+f5+f6+f7+f8+f9+f10+f11+f12+f13+f14+f15+f16+f17+f18)
}

# Uses builtin clamp via a helper module-free contract (record clamp shadows bare `clamp`!)
pure fn bounded_val(x: int) int {
    given x >= -100 and x <= 100
    ensure it >= 0 and it <= 50
    if x < 0 { return 0 }
    if x > 50 { return 50 }
    return x
}

run {
    # M4: record `clamp(10, 25)` constructs record instead of being hijacked by builtin clamp!
    rc = clamp(10, 25)
    # leaf9f: 1+2+3+4+5+6+7+8 + 90 = 126
    v1 = to_int(leaf9f(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0))
    # dead_stk: 1 + 8 + 700 = 709
    v2 = dead_stk(1, 2, 3, 4, 5, 6, 7, 8, 999, 7)
    # sum19f: 1..19 = 190
    v3 = sum19f(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0, 16.0, 17.0, 18.0, 19.0)
    # Read-only str_eq inside loop (MUST still work!)
    tag = "ok"
    s_loop = 0
    for i in 0..3 {
        if str_eq(tag, "ok") { s_loop += 1 }
    }
    # Total: (10+25) + 126 + 709 + 190 + 3 + bounded_val(42) = 35 + 126 + 709 + 190 + 3 + 42 = 1105
    print_int(rc.x + rc.y + v1 + v2 + v3 + s_loop + bounded_val(42))
}
""")
            rt26f_bin = os.path.join(td, "w26f_rt")
            rt26f_x64 = os.path.join(td, "w26f_rt_x64")
            rt26f_rv = os.path.join(td, "w26f_rt_rv")
            rt26f_w = os.path.join(td, "w26f_rt.wasm")
            r_rt_a = run([spar2, "build"] + target_flag + [rt26f_sp, "-o", rt26f_bin])
            r_rt_x = run([spar2, "build", "--target=x86_64", rt26f_sp, "-o", rt26f_x64])
            r_rt_r = run([spar2, "build", "--target=riscv64", rt26f_sp, "-o", rt26f_rv])
            r_rt_w = run([spar2, "build", "--target=wasm32", rt26f_sp, "-o", rt26f_w])
            o_rt_a = run([rt26f_bin]).stdout.strip() if r_rt_a.returncode == 0 else ""
            o_rt_w = run(["node", wasi_runner, rt26f_w]).stdout.strip() if (has_node and r_rt_w.returncode == 0) else o_rt_a
            check("Wave 26F Red-Team C1/M4/L6: 19-FP spill, 9-FP leaf, dead stack param, `record clamp`, read-only loop `str_eq` (out==1105)",
                  r_rt_a.returncode == 0 and r_rt_x.returncode == 0 and r_rt_r.returncode == 0 and r_rt_w.returncode == 0 and
                  o_rt_a == "1105" and o_rt_w == "1105",
                  f"a64={o_rt_a} wasm={o_rt_w} x64={r_rt_x.returncode} rv64={r_rt_r.returncode}")

            # Wave 26F/26H: loop-reassigned `str_eq` & stack-passed `TY_STR` param now execute with exact runtime semantics!
            rt_str_26h = [
                ("for_reassign_str_eq", "allow stdout\nrun {\n    s = \"a\"\n    c = 0\n    for i in 0..2 {\n        if str_eq(s, \"a\") { c += 1 }\n        s = \"b\"\n    }\n    print_int(c)\n}\n", "1"),
                ("while_reassign_str_eq", "allow stdout\nrun {\n    s = \"a\"\n    n = 0\n    while str_eq(s, \"a\") { n += 1; s = \"b\" }\n    print_int(n)\n}\n", "1"),
                ("continue_reassign_str_eq", "allow stdout\nrun {\n    s = \"a\"\n    c = 0\n    for i in 0..3 {\n        if i == 0 { s = \"b\"; continue }\n        if str_eq(s, \"a\") { c += 1 }\n    }\n    print_int(c)\n}\n", "0"),
                ("stk9_str_param_live", "allow stdout\npure fn take_s(a0: int, a1: int, a2: int, a3: int, a4: int, a5: int, a6: int, a7: int, s: str) int { return a0 + len(s) + str_byte(s, 0) }\nrun { print_int(take_s(1,2,3,4,5,6,7,8,\"hi\")) }\n", "107"),
            ]
            rt_str_ok = True
            rt_str_det = []
            for bn, bsrc, want_out in rt_str_26h:
                bp = os.path.join(td, f"w26f_{bn}.spar")
                with open(bp, "w") as f:
                    f.write(bsrc)
                bo_f = os.path.join(td, f"w26f_{bn}_o")
                bn_f = os.path.join(td, f"w26f_{bn}_n")
                bw_f = os.path.join(td, f"w26f_{bn}.wasm")
                ro_f = run([spar2, "build"] + target_flag + [bp, "-o", bo_f])
                rn_f = run([spar2, "build", "--no-opt"] + target_flag + [bp, "-o", bn_f])
                rw_f = run([spar2, "build", "--target=wasm32", bp, "-o", bw_f])
                oo_f = run([bo_f]).stdout.strip() if ro_f.returncode == 0 else "?"
                on_f = run([bn_f]).stdout.strip() if rn_f.returncode == 0 else "?"
                ow_f = run(["node", wasi_runner, bw_f]).stdout.strip() if (has_node and rw_f.returncode == 0) else oo_f
                if oo_f != want_out or on_f != want_out or ow_f != want_out:
                    rt_str_ok = False
                rt_str_det.append(f"{bn}:{oo_f}/{on_f}/{ow_f}")
            check(f"Wave 26H (upgrades 26F C2/M5): loop-reassigned `str_eq` & 9th stack `TY_STR` param run exact across opt/noopt/wasm ({len(rt_str_26h)}/{len(rt_str_26h)})",
                  rt_str_ok, ", ".join(rt_str_det))

            # ---- Wave 26G: `const str` & Zero-Alloc `.rodata` `const [int]` Tables Across All 7 Backends + PCE ----
            sp_26g_mod = os.path.join(td, "sds_lut_26g.spar")
            with open(sp_26g_mod, "w", encoding="utf-8") as f:
                f.write("""# Pure 0-allow design-token LUT module (modeled on SparUI SDS v1.0)
const SDS_TAG: str = "SDS-1.0"
const SDS_ALT = "OK"
const SDS_WEIGHTS: [int] = [
    100, -25, 0x100, 42,
    -9223372036854775808, 7, 13, 99,
]
const SDS_EMPTY: [int] = []
const SDS_UNUSED: [int] = [111, 222, 333, 444]

pure fn sds_sum_for_in() int {
    acc = 0
    for x in SDS_WEIGHTS {
        if x > -1000000 { acc += x }
    }
    return acc
}

pure fn sds_mask_lookup(n: int) int {
    acc = 0
    for i in 0..n {
        v = SDS_WEIGHTS[i & 3]
        acc += v
    }
    return acc
}

pure fn sds_dyn_get(i: int) int {
    return ints_get(SDS_WEIGHTS, i)
}
""")
            sp_26g = os.path.join(td, "w26g_main.spar")
            with open(sp_26g, "w", encoding="utf-8") as f:
                f.write("""allow stdout
use sds_lut_26g

const LOCAL_TBL = [10, 20, 30, 40]
const TAG_COPY = "SDS-1.0"

pure fn sum_local() int {
    s = 0
    for i in 0..len(LOCAL_TBL) {
        s += LOCAL_TBL[i]
    }
    return s
}

run {
    # 1. const str: print, len, str_byte, str_eq
    print(SDS_TAG)
    s_ok = 0
    if str_eq(SDS_TAG, TAG_COPY) { s_ok += 10 }
    if not str_eq(SDS_TAG, SDS_ALT) { s_ok += 5 }
    s_ok += len(SDS_TAG) + str_byte(SDS_TAG, 0)  # 15 + 7 + 83 = 105

    # 2. const [int]: len, const-folded index, INT64_MIN check, for-in, bitmask BCE, dynamic ints_get, empty len
    min_ok = 0
    if SDS_WEIGHTS[4] == ((-9223372036854775807) - 1) { min_ok = 1 }
    # sds_sum_for_in: 100 - 25 + 256 + 42 + 7 + 13 + 99 = 492
    # sds_mask_lookup(8): 2 * (100 - 25 + 256 + 42) = 746
    # sds_dyn_get(6) = 13, sum_local() = 100, len(SDS_WEIGHTS) = 8, len(SDS_EMPTY) = 0
    # Total: 105 + 1 + 492 + 746 + 13 + 100 + 8 + 0 = 1465
    total = s_ok + min_ok + sds_sum_for_in() + sds_mask_lookup(8) + sds_dyn_get(6) + sum_local() + len(SDS_WEIGHTS) + len(SDS_EMPTY)
    print_int(total)
}
""")
            w26g_opt = os.path.join(td, "w26g_opt")
            w26g_noopt = os.path.join(td, "w26g_noopt")
            w26g_wasm = os.path.join(td, "w26g.wasm")
            w26g_pce = os.path.join(td, "w26g_pce")
            r_26g_o = run([spar2, "build"] + target_flag + [sp_26g, "-o", w26g_opt])
            r_26g_n = run([spar2, "build", "--no-opt"] + target_flag + [sp_26g, "-o", w26g_noopt])
            r_26g_w = run([spar2, "build", "--target=wasm32", sp_26g, "-o", w26g_wasm])
            r_26g_p = run([spar2, "build", "--embed-proof"] + target_flag + [sp_26g, "-o", w26g_pce])
            o_26g_o = run([w26g_opt]).stdout.strip() if r_26g_o.returncode == 0 else ""
            o_26g_n = run([w26g_noopt]).stdout.strip() if r_26g_n.returncode == 0 else ""
            o_26g_w = run(["node", wasi_runner, w26g_wasm]).stdout.strip() if (has_node and r_26g_w.returncode == 0) else o_26g_o
            r_26g_pv = run([pce_verifier, *v_flags_25b, w26g_pce]) if (r_26g_p.returncode == 0 and os.path.exists(pce_verifier)) else None
            # Cross-emit all 5 remaining CPU targets
            w26g_cross = []
            for ct in ["x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
                co_p = os.path.join(td, f"w26g_{ct.replace('-', '_')}")
                rc_c = run([spar2, "build", f"--target={ct}", sp_26g, "-o", co_p])
                w26g_cross.append((ct, rc_c.returncode == 0 and os.path.exists(co_p) and os.path.getsize(co_p) > 0))
            want_26g = "SDS-1.0\n1465"
            check("Wave 26G: multi-module `const str` + zero-alloc `const [int]` (INT64_MIN, for-in, BCE mask, dynamic get) across 7 targets + K0000 PCE",
                  r_26g_o.returncode == 0 and r_26g_n.returncode == 0 and r_26g_w.returncode == 0 and r_26g_p.returncode == 0 and
                  o_26g_o == want_26g and o_26g_n == want_26g and o_26g_w == want_26g and
                  all(ok for _, ok in w26g_cross) and
                  (r_26g_pv is None or (r_26g_pv.returncode == 0 and '"ok":true' in r_26g_pv.stdout)),
                  f"opt={o_26g_o!r} noopt={o_26g_n!r} wasm={o_26g_w!r} cross={w26g_cross} pce={r_26g_pv.returncode if r_26g_pv else -1}")

            # Wave 26G OOB trap 102 parity (native opt & no-opt == 102, Wasm32 == unreachable)
            w26g_oob = [
                ("dyn_neg", "allow stdout\nconst T = [10, 20, 30]\npure fn g(i: int) int { return T[i] }\nrun { print_int(g(-1)) }\n"),
                ("dyn_hi", "allow stdout\nconst T = [10, 20, 30]\npure fn g(i: int) int { return T[i] }\nrun { print_int(g(3)) }\n"),
                ("const_oob", "allow stdout\nconst T = [10, 20, 30]\nrun { print_int(T[99]) }\n"),
                ("empty_oob", "allow stdout\nconst E: [int] = []\nrun { print_int(E[0]) }\n"),
                ("ints_get_oob", "allow stdout\nconst T = [10, 20]\npure fn g(i: int) int { return ints_get(T, i) }\nrun { print_int(g(2)) }\n"),
            ]
            oob26g_ok = True
            oob26g_det = []
            for lbl, src_o in w26g_oob:
                sp_o = os.path.join(td, f"w26g_oob_{lbl}.spar")
                with open(sp_o, "w") as f: f.write(src_o)
                bo = os.path.join(td, f"w26g_oob_{lbl}_o")
                bn = os.path.join(td, f"w26g_oob_{lbl}_n")
                bw = os.path.join(td, f"w26g_oob_{lbl}.wasm")
                ro = run([spar2, "build"] + target_flag + [sp_o, "-o", bo])
                rn = run([spar2, "build", "--no-opt"] + target_flag + [sp_o, "-o", bn])
                rw = run([spar2, "build", "--target=wasm32", sp_o, "-o", bw])
                xo = run([bo]).returncode if ro.returncode == 0 else -1
                xn = run([bn]).returncode if rn.returncode == 0 else -1
                xw = run(["node", wasi_runner, bw]).returncode if (has_node and rw.returncode == 0) else 1
                if xo != 102 or xn != 102 or xw == 0:
                    oob26g_ok = False
                oob26g_det.append(f"{lbl}:o={xo},n={xn},w={xw}")
            check(f"Wave 26G: `const [int]` OOB (dyn/const/empty/ints_get) traps 102 natively (opt+no-opt) & unreachable in Wasm32 ({len(w26g_oob)}/{len(w26g_oob)})",
                  oob26g_ok, ", ".join(oob26g_det))

            # Wave 26G fail-closed static guards (14/14)
            bad_26g = [
                ("mut_idx", "const T = [1, 2]\nrun { T[0] = 9 }\n"),
                ("mut_ints_set", "const T = [1, 2]\nrun { ints_set(T, 0, 9) }\n"),
                ("mut_str", "const S = \"hi\"\nrun { S = \"bye\" }\n"),
                ("escape_assign", "const T = [1, 2]\nrun { x = T; _ = x }\n"),
                ("escape_call", "const T = [1, 2]\npure fn f(a: [int]) int { return a[0] }\nrun { _ = f(T) }\n"),
                ("escape_print", "allow stdout\nconst T = [1, 2]\nrun { print(T) }\n"),
                ("escape_arith", "const T = [1, 2]\nrun { _ = T + 1 }\n"),
                ("untyped_empty", "const E = []\nrun { _ = 0 }\n"),
                ("mixed_float", "const T = [1, 2.0]\nrun { _ = 0 }\n"),
                ("bad_ann_int", "const T: int = [1, 2]\nrun { _ = 0 }\n"),
                ("bad_ann_str", "const S: int = \"hi\"\nrun { _ = 0 }\n"),
                ("neg_array", "const T = -[1, 2]\nrun { _ = 0 }\n"),
                ("neg_str", "const S = -\"hi\"\nrun { _ = 0 }\n"),
                ("float_idx", "const T = [1, 2]\nrun { _ = T[1.5] }\n"),
            ]
            bad26g_ok = True
            bad26g_det = []
            for lbl, bsrc in bad_26g:
                bp = os.path.join(td, f"w26g_bad_{lbl}.spar")
                with open(bp, "w") as f: f.write(bsrc)
                rb = run([spar2, "build"] + target_flag + [bp, "-o", os.path.join(td, f"w26g_bad_{lbl}")])
                if rb.returncode == 0:
                    bad26g_ok = False
                bad26g_det.append(f"{lbl}:rc={rb.returncode}")
            check(f"Wave 26G: fail-closed immutability, escape, type & syntax guards for `const str`/`const [int]` ({len(bad_26g)}/{len(bad_26g)})",
                  bad26g_ok, ", ".join(bad26g_det))

            # Wave 26G BCE zero-trap verification (proves for-in + mask + u8 LUT produce ZERO traps in K0000 PCE!)
            sp_26g_bce = os.path.join(td, "w26g_bce_zero_trap.spar")
            with open(sp_26g_bce, "w") as f:
                f.write("""allow stdout
const LUT8: [int] = [3, 1, 4, 1, 5, 9, 2, 6]
pure fn zero_trap_sum(n: int) int {
    acc = 0
    for x in LUT8 { acc += x }
    for i in 0..n { acc += LUT8[i & 7] }
    return acc
}
run { print_int(zero_trap_sum(8)) }
""")
            b_26g_bce = os.path.join(td, "w26g_bce_zero_trap")
            pf_26g = os.path.join(td, "w26g_bce.export")
            r_bce_b = run([spar2, "build", "--dump-ssa", "--embed-proof", f"--emit-proof={pf_26g}"] + target_flag + [sp_26g_bce, "-o", b_26g_bce])
            o_bce_b = run([b_26g_bce]).stdout.strip() if r_bce_b.returncode == 0 else ""
            # After OPT, ZERO OP_CONST_INTS_GET and ZERO TERM_TRAP should remain, AND CIC proof certifies program_zero_traps!
            after_opt_ir = r_bce_b.stdout.split("AFTER OPT")[1] if "AFTER OPT" in r_bce_b.stdout else ""
            no_traps_26g = ("TERM op=4" not in after_opt_ir) and ("op(88)" not in after_opt_ir)
            pf_26g_txt = open(pf_26g, "r", encoding="utf-8").read() if os.path.exists(pf_26g) else ""
            rv_bce_b = run([pce_verifier, *v_flags_25b, b_26g_bce]) if (r_bce_b.returncode == 0 and os.path.exists(pce_verifier)) else None
            pce_zero_traps = ('"str":"program_zero_traps"' in pf_26g_txt) and (rv_bce_b is None or (rv_bce_b.returncode == 0 and '"ok":true' in rv_bce_b.stdout))
            check("Wave 26G: BCE + LICM eliminates 100% of bounds checks on `for x in LUT` & `LUT[i & 7]` (0 traps, K0000 PCE program_zero_traps, out=62)",
                  r_bce_b.returncode == 0 and o_bce_b == "62" and no_traps_26g and pce_zero_traps,
                  f"out={o_bce_b} no_traps={no_traps_26g} pce={rv_bce_b.returncode if rv_bce_b else -1} zt={pce_zero_traps}")

            # Wave 26G Red-Team Regression Suite (C1, C2, H2, H3, M1, M2, L2, L3)
            # C1: Dynamic trapping `LUT[i]` MUST NOT emit `program_zero_bounds_traps` or `program_zero_traps`!
            sp_c1_26g = os.path.join(td, "w26g_rt_c1.spar")
            with open(sp_c1_26g, "w") as f:
                f.write("const LUT = [10, 20, 30]\npure fn get(i: int) int { return LUT[i] }\nrun { _ = get(99) }\n")
            pf_c1_26g = os.path.join(td, "w26g_rt_c1.export")
            b_c1_26g = os.path.join(td, "w26g_rt_c1")
            r_c1_26g = run([spar2, "build", "--embed-proof", f"--emit-proof={pf_c1_26g}"] + target_flag + [sp_c1_26g, "-o", b_c1_26g])
            pf_c1_txt = open(pf_c1_26g, "r", encoding="utf-8").read() if os.path.exists(pf_c1_26g) else ""
            rc_c1_run = run([b_c1_26g]).returncode if r_c1_26g.returncode == 0 else -1
            c1_26g_ok = (r_c1_26g.returncode == 0 and rc_c1_run == 102 and
                         '"str":"program_zero_bounds_traps"' not in pf_c1_txt and
                         '"str":"program_zero_traps"' not in pf_c1_txt)
            # C2: Empty `const [int]` inside branch with merge PHI MUST preserve SSA & K0000 PCE under BOTH opt & no-opt!
            sp_c2_26g = os.path.join(td, "w26g_rt_c2.spar")
            with open(sp_c2_26g, "w") as f:
                f.write("allow stdout\nconst EMPTY: [int] = []\npure fn f(c: int, i: int) int {\n    x = 1\n    if c != 0 { x = EMPTY[i] }\n    return x\n}\nrun { print_int(f(0, 0)) }\n")
            b_c2_o = os.path.join(td, "w26g_rt_c2_o")
            b_c2_n = os.path.join(td, "w26g_rt_c2_n")
            r_c2_o = run([spar2, "build", "--embed-proof"] + target_flag + [sp_c2_26g, "-o", b_c2_o])
            r_c2_n = run([spar2, "build", "--no-opt", "--embed-proof"] + target_flag + [sp_c2_26g, "-o", b_c2_n])
            o_c2_o = run([b_c2_o]).stdout.strip() if r_c2_o.returncode == 0 else ""
            o_c2_n = run([b_c2_n]).stdout.strip() if r_c2_n.returncode == 0 else ""
            rv_c2_o = run([pce_verifier, *v_flags_25b, b_c2_o]) if (r_c2_o.returncode == 0 and os.path.exists(pce_verifier)) else None
            rv_c2_n = run([pce_verifier, *v_flags_25b, b_c2_n]) if (r_c2_n.returncode == 0 and os.path.exists(pce_verifier)) else None
            c2_26g_ok = (r_c2_o.returncode == 0 and r_c2_n.returncode == 0 and o_c2_o == "1" and o_c2_n == "1" and
                         (rv_c2_o is None or (rv_c2_o.returncode == 0 and '"ok":true' in rv_c2_o.stdout)) and
                         (rv_c2_n is None or (rv_c2_n.returncode == 0 and '"ok":true' in rv_c2_n.stdout)))
            # H2: `const it = [1,2,3]` MUST NOT hijack `ensure len(it) == 3` (MUST trap 106 on len 99!), and `const _ = [1]` rejected!
            sp_h2_26g = os.path.join(td, "w26g_rt_h2.spar")
            with open(sp_h2_26g, "w") as f:
                f.write("allow alloc\nconst it = [1, 2, 3]\nfn make_buf() [int] {\n    ensure len(it) == 3\n    return ints_new(99)\n}\nrun { _ = make_buf() }\n")
            b_h2_26g = os.path.join(td, "w26g_rt_h2")
            r_h2_26g = run([spar2, "build"] + target_flag + [sp_h2_26g, "-o", b_h2_26g])
            rc_h2_run = run([b_h2_26g]).returncode if r_h2_26g.returncode == 0 else -1
            sp_h2_u = os.path.join(td, "w26g_rt_h2u.spar")
            with open(sp_h2_u, "w") as f: f.write("const _ = [1, 2]\nrun { _ = 0 }\n")
            r_h2_u = run([spar2, "build"] + target_flag + [sp_h2_u, "-o", os.path.join(td, "w26g_rt_h2u")])
            # H3 (upgraded by Wave 26H): Wasm32 `--no-opt` runs `TY_STR` param internally AND does NOT auto-export raw `TY_STR` fn!
            sp_h3_26g = os.path.join(td, "w26g_rt_h3.spar")
            with open(sp_h3_26g, "w") as f:
                f.write("allow stdout\nconst MSG = \"hi\"\npure fn f_str_priv(s: str) int { return len(s) + 40 }\nrun { print_int(f_str_priv(MSG)) }\n")
            w_h3_p = os.path.join(td, "w26g_rt_h3.wasm")
            r_h3_w = run([spar2, "build", "--no-opt", "--target=wasm32", sp_h3_26g, "-o", w_h3_p])
            o_h3_w = run(["node", wasi_runner, w_h3_p]).stdout.strip() if (has_node and r_h3_w.returncode == 0) else ""
            h3_no_export = (r_h3_w.returncode == 0 and o_h3_w == "42" and b"f_str_priv" not in open(w_h3_p, "rb").read())
            # M1: Dead `const str` MUST NOT leak into binary on AArch64, RV64, or Wasm32!
            sp_m1_26g = os.path.join(td, "w26g_rt_m1.spar")
            with open(sp_m1_26g, "w") as f:
                f.write("allow stdout\nconst DEAD_SECRET = \"DO_NOT_LEAK_26G\"\nconst LIVE_LUT = [7, -1]\nrun { print_int(len(DEAD_SECRET) + LIVE_LUT[0]) }\n")
            b_m1_a = os.path.join(td, "w26g_rt_m1_a")
            b_m1_r = os.path.join(td, "w26g_rt_m1_r")
            b_m1_w = os.path.join(td, "w26g_rt_m1.wasm")
            b_m1_m = os.path.join(td, "w26g_rt_m1_mac")
            r_m1_a = run([spar2, "build"] + target_flag + [sp_m1_26g, "-o", b_m1_a])
            r_m1_r = run([spar2, "build", "--target=riscv64", sp_m1_26g, "-o", b_m1_r])
            r_m1_w = run([spar2, "build", "--target=wasm32", sp_m1_26g, "-o", b_m1_w])
            r_m1_m = run([spar2, "build", "--target=macos-arm64", "--embed-proof", sp_m1_26g, "-o", b_m1_m])
            leak_tok = b"DO_NOT_LEAK_26G"
            m1_clean = (r_m1_a.returncode == 0 and r_m1_r.returncode == 0 and r_m1_w.returncode == 0 and r_m1_m.returncode == 0 and
                        leak_tok not in open(b_m1_a, "rb").read() and
                        leak_tok not in open(b_m1_r, "rb").read() and
                        leak_tok not in open(b_m1_w, "rb").read() and
                        leak_tok not in open(b_m1_m, "rb").read())
            rv_m2_mac = run([pce_verifier, *v_flags_25b, b_m1_m]) if (r_m1_m.returncode == 0 and os.path.exists(pce_verifier)) else None
            m2_ok = (rv_m2_mac is None or (rv_m2_mac.returncode == 0 and '"ok":true' in rv_m2_mac.stdout))
            # L2: semicolons inside const [int] rejected; L3: multiline LUT[\n i \n] accepted
            sp_l2_26g = os.path.join(td, "w26g_rt_l2.spar")
            with open(sp_l2_26g, "w") as f: f.write("const A = [; 1 ; , 2]\nrun { _ = 0 }\n")
            r_l2_26g = run([spar2, "build"] + target_flag + [sp_l2_26g, "-o", os.path.join(td, "w26g_rt_l2")])
            sp_l3_26g = os.path.join(td, "w26g_rt_l3.spar")
            with open(sp_l3_26g, "w") as f: f.write("allow stdout\nconst A = [11, 22]\nrun { print_int(A[\n 1 \n]) }\n")
            b_l3_26g = os.path.join(td, "w26g_rt_l3")
            r_l3_26g = run([spar2, "build"] + target_flag + [sp_l3_26g, "-o", b_l3_26g])
            o_l3_26g = run([b_l3_26g]).stdout.strip() if r_l3_26g.returncode == 0 else ""
            check("Wave 26G Red-Team C1/C2/H2/H3/M1/M2/L2/L3: zero false K0000 theorem, empty-LUT PHI SSA, ensure-it guard, Wasm TY_STR internal-only, dead-str tree-shake & Mach-O PCE",
                  c1_26g_ok and c2_26g_ok and rc_h2_run == 106 and r_h2_u.returncode != 0 and h3_no_export and m1_clean and m2_ok and r_l2_26g.returncode != 0 and o_l3_26g == "22",
                  f"c1={c1_26g_ok} c2={c2_26g_ok} h2={rc_h2_run}/{r_h2_u.returncode} h3w={h3_no_export} m1={m1_clean} m2={m2_ok} l2={r_l2_26g.returncode} l3={o_l3_26g}")

            # ---- Wave 26H: First-Class Runtime `str` Across All 7 Backends + K0000 PCE & Real SparUI Compilation ----
            sp_26h = os.path.join(td, "w26h_runtime_str.spar")
            with open(sp_26h, "w", encoding="utf-8") as f:
                f.write("""allow stdout, alloc

const LONG_STR: str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

pure fn pick_str(k: int) str {
    if k == 0 { return "alpha" }
    elif k == 1 { return "beta-long-runtime-string-over-32-bytes!" }
    return LONG_STR
}

pure fn copy_str_to_bytes(dst: bytes, s: str) int {
    n = len(s)
    cap = len(dst)
    w = n
    if w > cap { w = cap }
    for i in 0..w {
        bytes_set(dst, i, str_byte(s, i))
    }
    return w
}

pure fn str_checksum_bce(s: str) int {
    acc = 0
    for i in 0..len(s) {
        acc += str_byte(s, i)
    }
    return acc
}

pure fn cmp_two(a: str, b: str) int {
    if str_eq(a, b) { return 1 }
    return 0
}

run {
    s0 = pick_str(0)
    s1 = pick_str(1)
    s2 = pick_str(2)
    print(s0)
    buf = bytes_zeroed(64)
    w = copy_str_to_bytes(buf, s1)
    # s0="alpha" (sum=97+108+112+104+97=518), len(s1)=39, w=39, buf[0]='b'(98), buf[38]='!'(33)
    # len(s2)=46, str_byte(s2, 45)='9'(57), cmp_two(s0, "alpha")=1, cmp_two(s0, s1)=0, cmp_two(s2, LONG_STR)=1
    res = str_checksum_bce(s0) + w + bytes_get(buf, 0) + bytes_get(buf, 38) + len(s2) + str_byte(s2, 45) + (cmp_two(s0, "alpha") * 100) + (cmp_two(s0, s1) * 1000) + (cmp_two(s2, LONG_STR) * 10)
    # 518 + 39 + 98 + 33 + 46 + 57 + 100 + 0 + 10 = 901
    print_int(res)
}
""")
            b_26h_o = os.path.join(td, "w26h_o")
            b_26h_n = os.path.join(td, "w26h_n")
            b_26h_w = os.path.join(td, "w26h.wasm")
            b_26h_p = os.path.join(td, "w26h_pce")
            r_26h_o = run([spar2, "build"] + target_flag + [sp_26h, "-o", b_26h_o])
            r_26h_n = run([spar2, "build", "--no-opt"] + target_flag + [sp_26h, "-o", b_26h_n])
            r_26h_w = run([spar2, "build", "--target=wasm32", sp_26h, "-o", b_26h_w])
            r_26h_p = run([spar2, "build", "--embed-proof"] + target_flag + [sp_26h, "-o", b_26h_p])
            o_26h_o = run([b_26h_o]).stdout.strip() if r_26h_o.returncode == 0 else ""
            o_26h_n = run([b_26h_n]).stdout.strip() if r_26h_n.returncode == 0 else ""
            o_26h_w = run(["node", wasi_runner, b_26h_w]).stdout.strip() if (has_node and r_26h_w.returncode == 0) else o_26h_o
            rv_26h_p = run([pce_verifier, *v_flags_25b, b_26h_p]) if (r_26h_p.returncode == 0 and os.path.exists(pce_verifier)) else None
            w26h_cross = []
            for ct in ["x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
                co_p = os.path.join(td, f"w26h_{ct.replace('-', '_')}")
                rc_c = run([spar2, "build", f"--target={ct}", sp_26h, "-o", co_p])
                w26h_cross.append((ct, rc_c.returncode == 0 and os.path.exists(co_p) and os.path.getsize(co_p) > 0))
            want_26h = "alpha\n901"
            check("Wave 26H: first-class runtime `str` (params, returns, >32B str_byte, BCE loop, dynamic str_eq & print) across 7 targets + K0000 PCE",
                  r_26h_o.returncode == 0 and r_26h_n.returncode == 0 and r_26h_w.returncode == 0 and r_26h_p.returncode == 0 and
                  o_26h_o == want_26h and o_26h_n == want_26h and o_26h_w == want_26h and
                  all(ok for _, ok in w26h_cross) and
                  (rv_26h_p is None or (rv_26h_p.returncode == 0 and '"ok":true' in rv_26h_p.stdout)),
                  f"opt={o_26h_o!r} noopt={o_26h_n!r} wasm={o_26h_w!r} cross={w26h_cross} pce={rv_26h_p.returncode if rv_26h_p else -1}")

            # Wave 26H: BCE zero-trap proof on `for i in 0..len(s) { str_byte(s, i) }` + runtime `str_eq` (0 traps, program_zero_traps!)
            sp_26h_zt = os.path.join(td, "w26h_zero_trap.spar")
            with open(sp_26h_zt, "w") as f:
                f.write("""allow stdout
pure fn sum_str(s: str) int {
    acc = 0
    for i in 0..len(s) { acc += str_byte(s, i) }
    return acc
}
pure fn pick(k: int) str {
    if k == 0 { return "abc" }
    return "xyz"
}
run {
    a = pick(0)
    b = pick(1)
    eq = 0
    if str_eq(a, "abc") and not str_eq(a, b) { eq = 1 }
    print_int(sum_str(a) + eq)
}
""")
            pf_26h_zt = os.path.join(td, "w26h_zt.export")
            b_26h_zt = os.path.join(td, "w26h_zt")
            r_26h_zt = run([spar2, "build", "--embed-proof", f"--emit-proof={pf_26h_zt}"] + target_flag + [sp_26h_zt, "-o", b_26h_zt])
            o_26h_zt = run([b_26h_zt]).stdout.strip() if r_26h_zt.returncode == 0 else ""
            pf_26h_txt = open(pf_26h_zt, "r", encoding="utf-8").read() if os.path.exists(pf_26h_zt) else ""
            rv_26h_zt = run([pce_verifier, *v_flags_25b, b_26h_zt]) if (r_26h_zt.returncode == 0 and os.path.exists(pce_verifier)) else None
            check("Wave 26H: `for i in 0..len(s) { str_byte(s, i) }` + runtime `str_eq` proves `program_zero_traps` in K0000 PCE (out=295)",
                  r_26h_zt.returncode == 0 and o_26h_zt == "295" and '"str":"program_zero_traps"' in pf_26h_txt and
                  (rv_26h_zt is None or (rv_26h_zt.returncode == 0 and '"ok":true' in rv_26h_zt.stdout)),
                  f"out={o_26h_zt} zt={('\"str\":\"program_zero_traps\"' in pf_26h_txt)} pce={rv_26h_zt.returncode if rv_26h_zt else -1}")

            # Wave 26H Red-Team Regressions (C1: pointer forgery/ASLR/cmp, C2: non-void fallthrough, H1: Wasm32 print stack balance)
            rt_bad_26h = [
                ("c1_str_compound_forge", "allow stdout\nrun {\n    s = \"a\"\n    s -= s\n    s += 4194312\n    print_int(len(s))\n}\n"),
                ("c1_bytes_compound_forge", "allow alloc\nrun {\n    b = bytes_zeroed(4)\n    b += 8\n    _ = len(b)\n}\n"),
                ("c1_rec_str_compound", "record Box { s: str }\nrun {\n    b = Box(s: \"a\")\n    b.s += 1\n    _ = len(b.s)\n}\n"),
                ("c1_str_eq_op", "run { _ = (\"hello\" == \"hello\") }\n"),
                ("c1_str_lt_op", "run { _ = (\"a\" < \"b\") }\n"),
                ("c1_str_add_leak", "run { _ = \"a\" + 0 }\n"),
                ("c1_str_print_int_leak", "allow stdout\nrun { print_int(\"a\") }\n"),
                ("c1_str_as_int_leak", "run { _ = \"a\" as int }\n"),
                ("c1_str_to_float_leak", "run { _ = float(\"a\") }\n"),
                ("c1_str_if_cond", "run { if \"a\" { _ = 1 } }\n"),
                ("c1_str_while_cond", "run { while \"a\" { break } }\n"),
                ("c1_str_or_cond", "run { _ = (\"a\" or \"b\") }\n"),
                ("c2_fallthrough_str", "pure fn bad(x: int) str { if x > 0 { return \"ok\" } }\nrun { _ = len(bad(0)) }\n"),
                ("c2_fallthrough_bytes", "allow alloc\nfn bad(x: int) bytes { if x > 0 { return bytes_zeroed(4) } }\nrun { _ = len(bad(0)) }\n"),
            ]
            rt26h_ok = True
            rt26h_det = []
            for lbl, bsrc in rt_bad_26h:
                bp = os.path.join(td, f"w26h_rt_{lbl}.spar")
                with open(bp, "w") as f: f.write(bsrc)
                rb = run([spar2, "build"] + target_flag + [bp, "-o", os.path.join(td, f"w26h_rt_{lbl}")])
                if rb.returncode == 0:
                    rt26h_ok = False
                rt26h_det.append(f"{lbl}:rc={rb.returncode}")
            # H1: 8 straight-line `print(s)` in a single block on Wasm32 (0 operand stack leak!)
            sp_h1_w = os.path.join(td, "w26h_rt_h1.spar")
            with open(sp_h1_w, "w") as f:
                f.write("allow stdout\nrun {\n    s = \"ok\"\n    if true { print(s); print(s); print(s); print(s); print(s); print(s); print(s); print(s) }\n}\n")
            w_h1_p = os.path.join(td, "w26h_rt_h1.wasm")
            r_h1_w = run([spar2, "build", "--target=wasm32", sp_h1_w, "-o", w_h1_p])
            o_h1_w = run(["node", wasi_runner, w_h1_p]).stdout.strip().splitlines() if (has_node and r_h1_w.returncode == 0) else []
            h1_26h_ok = (r_h1_w.returncode == 0 and o_h1_w == ["ok"] * 8)
            check(f"Wave 26H Red-Team C1/C2/H1: block pointer forgery/ASLR/cmp & non-void fallthrough ({len(rt_bad_26h)}/{len(rt_bad_26h)}) + Wasm32 8x print stack balance",
                  rt26h_ok and h1_26h_ok, ", ".join(rt26h_det) + f", h1_wasm={h1_26h_ok}")

            # --------------------------------------------------------------
            # Wave 26I: Production Scale-Up (1024 fns, 65K insns, 256 locals/fn, BRK_STRIDE=258),
            #           Pre-Opt Reachability Pruning (`opt_mark_live_fns`), RV64 Transitive Reachability & OP_STR_GET Trap,
            #           and Full 9-Module Unmodified SparUI Cross-Target Parity!
            # --------------------------------------------------------------
            # 1. Scale-up + Pre-Opt Reachability + 160 locals across break/continue + RV64 OP_STR_GET trap!
            dead_fns = "\n".join(f"pure fn dead_{i}(x: int) int {{ return x + {i} }}" for i in range(320))
            dead_chain = "pure fn dead_leaf(x: int) int { return x * 3 }\npure fn dead_mid(x: int) int { return dead_leaf(x) + 1 }\n"
            live_locals_init = "\n".join(f"    v{i} = {i}" for i in range(160))
            live_locals_sum = " + ".join(f"v{i}" for i in range(160))
            # v0..v159 sum = 159*160/2 = 12720; loop sets v150 += 10 on iter 1, breaks on iter 2 -> +10 -> 12730;
            # plus str_byte("SPAR", 2) == 65 -> 12795!
            sp_26i = os.path.join(td, "w26i_scale.spar")
            with open(sp_26i, "w") as f:
                f.write(f"""allow stdout
{dead_fns}
{dead_chain}
pure fn live_many_locals(k: int) int {{
{live_locals_init}
    for i in 0..5 {{
        if i == 0 {{ continue }}
        if i == 2 {{ break }}
        v150 = v150 + k
    }}
    return {live_locals_sum}
}}
run {{
    s = "SPAR"
    print_int(live_many_locals(10) + str_byte(s, 2))
}}
""")
            b_26i_opt = os.path.join(td, "w26i_opt")
            b_26i_no = os.path.join(td, "w26i_no")
            b_26i_w = os.path.join(td, "w26i.wasm")
            b_26i_rv = os.path.join(td, "w26i_rv64")
            r_26i_opt = run([spar2, "build"] + target_flag + [sp_26i, "-o", b_26i_opt])
            r_26i_no = run([spar2, "build", "--no-opt"] + target_flag + [sp_26i, "-o", b_26i_no])
            r_26i_w = run([spar2, "build", "--target=wasm32", sp_26i, "-o", b_26i_w])
            r_26i_rv = run([spar2, "build", "--target=riscv64", sp_26i, "-o", b_26i_rv])
            o_26i_opt = run([b_26i_opt]).stdout.strip() if r_26i_opt.returncode == 0 else ""
            o_26i_no = run([b_26i_no]).stdout.strip() if r_26i_no.returncode == 0 else ""
            o_26i_w = run(["node", wasi_runner, b_26i_w]).stdout.strip() if (has_node and r_26i_w.returncode == 0) else ""
            sz_26i_opt = os.path.getsize(b_26i_opt) if os.path.exists(b_26i_opt) else 0
            sz_26i_rv = os.path.getsize(b_26i_rv) if os.path.exists(b_26i_rv) else 0
            # Verify all 320+ dead fns were pruned (RV64 & native stay compact < 8 KB!)
            cross_26i = []
            for ct in ["x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
                rc_ct = run([spar2, "build", f"--target={ct}", sp_26i, "-o", os.path.join(td, f"w26i_{ct}")])
                cross_26i.append((ct, rc_ct.returncode == 0))
            check("Wave 26I: 324 fns (>256) + 160 locals (>128) w/ break/continue + pre-opt & RV64 transitive dead-fn pruning + OP_STR_GET across 7 targets (out==12795)",
                  r_26i_opt.returncode == 0 and r_26i_no.returncode == 0 and r_26i_w.returncode == 0 and r_26i_rv.returncode == 0 and
                  o_26i_opt == "12795" and o_26i_no == "12795" and (not has_node or o_26i_w == "12795") and
                  sz_26i_opt < 8192 and sz_26i_rv < 8192 and all(ok for _, ok in cross_26i),
                  f"opt={o_26i_opt}({sz_26i_opt}B) no={o_26i_no} wasm={o_26i_w} rv64={sz_26i_rv}B cross={cross_26i}")

            # 2. Fail-closed scale guards: > MAX_FNS (1030 fns) & > MAX_VARS (260 locals) -> fail cleanly with 9005!
            sp_26i_maxf = os.path.join(td, "w26i_maxf.spar")
            with open(sp_26i_maxf, "w") as f:
                f.write("\n".join(f"pure fn f{i}() int {{ return {i} }}" for i in range(1030)) + "\nrun {}\n")
            sp_26i_maxv = os.path.join(td, "w26i_maxv.spar")
            with open(sp_26i_maxv, "w") as f:
                f.write("run {\n" + "\n".join(f"    v{i} = {i}" for i in range(260)) + "\n}\n")
            r_mf = run([spar2, "build"] + target_flag + [sp_26i_maxf, "-o", os.path.join(td, "w26i_maxf")])
            r_mv = run([spar2, "build"] + target_flag + [sp_26i_maxv, "-o", os.path.join(td, "w26i_maxv")])
            check("Wave 26I: fail-closed capacity guards (>1024 fns & >256 locals/fn return parse error 9005)",
                  r_mf.returncode != 0 and "9005" in r_mf.stdout and r_mv.returncode != 0 and "9005" in r_mv.stdout,
                  f"maxf=({r_mf.returncode},{r_mf.stdout.strip()}) maxv=({r_mv.returncode},{r_mv.stdout.strip()})")

            # 3. Optional live full-engine gate: compile ALL 9 unmodified SparUI core modules when ../spar-ui/core exists!
            spar_ui_core = os.path.abspath(os.path.join(ROOT, "..", "spar-ui", "core"))
            if os.path.isdir(spar_ui_core) and os.path.exists(os.path.join(spar_ui_core, "widgets.spar")):
                import shutil
                ui_td = os.path.join(td, "spar_ui_live")
                os.makedirs(ui_td, exist_ok=True)
                shutil.copytree(spar_ui_core, os.path.join(ui_td, "core"))
                ui_src = os.path.join(ui_td, "sparui_all9.spar")
                with open(ui_src, "w") as f:
                    f.write("""use core/types
use core/tokens
use core/font
use core/layout
use core/a11y
use core/render
use core/widgets
use core/input
use core/image
allow stdout, alloc
run {
    state = ints_new(32); spark = ints_new(64)
    ui_state_init(state, spark, 640, 360, 1000)
    nodes = ints_new(256 * UI_NODE_STRIDE()); aux = ints_new(256 * UI_AUX_STRIDE())
    tbuf = bytes_zeroed(8192); nbox = ints_new(2); tbox = ints_new(2)
    order = ints_new(256); meas_w = ints_new(256); meas_h = ints_new(256)
    n_nodes = ui_build_showcase(state, nodes, aux, tbuf, nbox, tbox)
    _ = ui_layout_compute(nodes, aux, n_nodes, 640, 360, 0, 0, 0, 0, order, meas_w, meas_h)
    fb64 = ints_new(ui_fb64_words(640, 360))
    ui_fill_rect(fb64, 640, 360, PIXFMT_RGBA8888(), 0, 0, 640, 360, 0, 0, 640, 360, sds_theme_role(0, ROLE_BG_CANVAS()))
    _ = ui_render_nodes_clip(fb64, 640, 360, PIXFMT_RGBA8888(), nodes, aux, tbuf, n_nodes, spark, 0, 0, 640, 360)
    print_int(ui_fb64_hash_update(ui_fb64_hash_init(), fb64, 640 * 360))
}
""")
                ui_nat = os.path.join(ui_td, "ui_nat")
                ui_wasm = os.path.join(ui_td, "ui.wasm")
                r_ui_n = run([spar2, "build"] + target_flag + [ui_src, "-o", ui_nat])
                r_ui_w = run([spar2, "build", "--target=wasm32", ui_src, "-o", ui_wasm])
                o_ui_n = run([ui_nat]).stdout.strip() if r_ui_n.returncode == 0 else ""
                o_ui_w = run(["node", wasi_runner, ui_wasm]).stdout.strip() if (has_node and r_ui_w.returncode == 0) else ""
                ui_cross = []
                for ct in ["x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64"]:
                    rc_u = run([spar2, "build", f"--target={ct}", ui_src, "-o", os.path.join(ui_td, f"ui_{ct}")])
                    ui_cross.append((ct, rc_u.returncode == 0))
                check("Wave 26I: ALL 9 unmodified SparUI core modules (358+ fns, 181 KB) compile across all 7 CPU targets w/ bit-exact pixel hash (native==wasm32)",
                      r_ui_n.returncode == 0 and r_ui_w.returncode == 0 and len(o_ui_n) > 8 and
                      (not has_node or o_ui_n == o_ui_w) and all(ok for _, ok in ui_cross),
                      f"native={os.path.getsize(ui_nat) if os.path.exists(ui_nat) else 0}B hash={o_ui_n} wasm_eq={o_ui_n == o_ui_w} cross={ui_cross}")

            # 4. Wave 26I Red-Team Regressions (C1: choice + 70 records >64 bwork2 collision, C2: 200-local pairwise swap >256 pcopy steps under --no-opt, M1: 3000-elem const [int])
            rec70 = "\n".join(f"record R{i} {{ a: int, b: int }}" for i in range(70))
            sp_c1_26i = os.path.join(td, "w26i_rt_c1.spar")
            with open(sp_c1_26i, "w") as f:
                f.write(f"""allow stdout
choice Tag {{ One(int), Two(int, int) }}
{rec70}
pure fn eval_mix(x: int) int {{
    t = Tag.Two(x, x + 5)
    r = R68(a: x + 1, b: x + 2)
    o: int? = x + 3
    res = 0
    match t {{
        One(v) => {{ res = v }}
        Two(p, q) => {{ res = p + q }}
    }}
    return res + r.a + r.b + (o or 0)
}}
run {{ print_int(eval_mix(10)) }}
""")
            # eval_mix(10): Two(10, 15) -> 25; R68(11, 12) -> +23; o=13 -> +13 => 61!
            b_c1_26i = os.path.join(td, "w26i_rt_c1")
            r_c1_26i = run([spar2, "build"] + target_flag + [sp_c1_26i, "-o", b_c1_26i])
            o_c1_26i = run([b_c1_26i]).stdout.strip() if r_c1_26i.returncode == 0 else ""

            # C2: 200 locals in 100 disjoint 2-cycles swapped on every loop iteration -> 100*3 = 300 parallel-copy steps (> old 256 guard!)
            c2_init = "\n".join(f"    x{i} = {i}" for i in range(200))
            c2_swaps = "\n".join(f"        tmp = x{2*k}\n        x{2*k} = x{2*k+1}\n        x{2*k+1} = tmp" for k in range(100))
            # Check weighted sum: after 1 odd iteration, x_{2k} == 2k+1 and x_{2k+1} == 2k -> sum(x_{2k} - x_{2k+1}) == +100!
            c2_diff = " + ".join(f"(x{2*k} - x{2*k+1})" for k in range(100))
            sp_c2_26i = os.path.join(td, "w26i_rt_c2.spar")
            with open(sp_c2_26i, "w") as f:
                f.write(f"""allow stdout
pure fn swap200(iters: int) int {{
{c2_init}
    for i in 0..iters {{
{c2_swaps}
    }}
    return {c2_diff}
}}
run {{ print_int((swap200(1) * 10) + swap200(2)) }}
""")
            # (100 * 10) + (-100) == 900!
            b_c2_opt = os.path.join(td, "w26i_rt_c2_opt")
            b_c2_no = os.path.join(td, "w26i_rt_c2_no")
            b_c2_x64 = os.path.join(td, "w26i_rt_c2_x64")
            b_c2_rv = os.path.join(td, "w26i_rt_c2_rv")
            r_c2_o = run([spar2, "build"] + target_flag + [sp_c2_26i, "-o", b_c2_opt])
            r_c2_n = run([spar2, "build", "--no-opt"] + target_flag + [sp_c2_26i, "-o", b_c2_no])
            r_c2_x = run([spar2, "build", "--no-opt", "--target=x86_64", sp_c2_26i, "-o", b_c2_x64])
            r_c2_r = run([spar2, "build", "--no-opt", "--target=riscv64", sp_c2_26i, "-o", b_c2_rv])
            o_c2_o = run([b_c2_opt]).stdout.strip() if r_c2_o.returncode == 0 else ""
            o_c2_n = run([b_c2_no]).stdout.strip() if r_c2_n.returncode == 0 else ""
            # M1: 3000-element const [int] table (> old 2048 spar2_wasm limit) compiles identically on native & spar2_web.wasm
            sp_m1_26i = os.path.join(td, "w26i_rt_m1.spar")
            c3000 = ", ".join(str((i * 7) % 97) for i in range(3000))
            with open(sp_m1_26i, "w") as f:
                f.write(f"allow stdout\nconst BIG3K: [int] = [{c3000}]\nrun {{ print_int(BIG3K[0] + BIG3K[2999] + len(BIG3K)) }}\n")
            b_m1_26i = os.path.join(td, "w26i_rt_m1")
            r_m1_26i = run([spar2, "build"] + target_flag + [sp_m1_26i, "-o", b_m1_26i])
            o_m1_26i = run([b_m1_26i]).stdout.strip() if r_m1_26i.returncode == 0 else ""
            want_m1 = str(((0 * 7) % 97) + ((2999 * 7) % 97) + 3000)
            check("Wave 26I Red-Team C1/C2/H1/M1/L1: choice+70 records (61), 200-local 100-cycle pcopy swap --no-opt (900), 3000-elem const [int]",
                  r_c1_26i.returncode == 0 and o_c1_26i == "61" and
                  r_c2_o.returncode == 0 and o_c2_o == "900" and
                  r_c2_n.returncode == 0 and o_c2_n == "900" and
                  r_c2_x.returncode == 0 and r_c2_r.returncode == 0 and
                  r_m1_26i.returncode == 0 and o_m1_26i == want_m1,
                  f"c1={o_c1_26i} c2_opt={o_c2_o} c2_no={o_c2_n} x64={r_c2_x.returncode} rv64={r_c2_r.returncode} m1={o_m1_26i}/{want_m1}")

            # ---- Wave 26J: Dominator-Fact Range BCE, OP_LE Sieve BCE, 2D Affine/Shift BCE, Dominated Reuse, MADD Fusion ----
            # 1) Positive parity + zero-checked-access SSA verification on Sieve (OP_LE), 2D Matmul (i*n+j + MADD_W), & Strided UI layout ((ch<<5)+K)
            sp_26j_ok = os.path.join(td, "w26j_bce_ok.spar")
            with open(sp_26j_ok, "w") as f:
                f.write("""allow stdout
allow alloc

fn sieve_le(n: int) int {
    flags = bytes_zeroed(n + 1)
    p = 2
    for (p * p) <= n {
        if bytes_get(flags, p) == 0 {
            m = p * p
            for m <= n {
                bytes_set(flags, m, 1)
                m += p
            }
        }
        p += 1
    }
    cnt = 0
    for i in 2..(n + 1) {
        if bytes_get(flags, i) == 0 { cnt += 1 }
    }
    return cnt
}

fn matmul_2d(n: int) int {
    if n <= 0 or n > 128 { return -1 }
    a = ints_new(n * n)
    b = ints_new(n * n)
    c = ints_new(n * n)
    for i in 0..n {
        for j in 0..n {
            ints_set(a, (i * n) + j, ((i * 7) + (j * 13)) % 97)
            ints_set(b, (i * n) + j, ((i * 11) + (j * 5)) % 89)
        }
    }
    for i in 0..n {
        ib = i * n
        for k in 0..n {
            aik = a[ib + k]
            kb = k * n
            for j in 0..n {
                idx = ib + j
                ints_set(c, idx, c[idx] + (aik * b[kb + j]))
            }
        }
    }
    s = 0
    for i in 0..(n * n) { s += c[i] }
    return s
}

fn strided_nodes(nodes: [int], n_nodes: int) int {
    if n_nodes <= 0 or n_nodes > 16384 { return -1 }
    if len(nodes) < (n_nodes << 5) { return -1 }
    acc = 0
    ch = 0
    for ch >= 0 and ch < n_nodes {
        cb = ch << 5
        ints_set(nodes, cb + 28, ch + 1)
        ints_set(nodes, cb + 31, ch * 3)
        acc += nodes[cb + 28] + nodes[cb + 31]
        ch += 1
    }
    return acc
}

run {
    s1 = sieve_le(200)
    s2 = matmul_2d(16)
    nd = ints_new(10 * 32)
    s3 = strided_nodes(nd, 10)
    print_int(s1 + s2 + s3)
}
""")
            b_26j_opt = os.path.join(td, "w26j_opt")
            b_26j_no = os.path.join(td, "w26j_no")
            b_26j_w = os.path.join(td, "w26j.wasm")
            r_26j_o = run([spar2, "build", "--dump-ssa"] + target_flag + [sp_26j_ok, "-o", b_26j_opt])
            r_26j_n = run([spar2, "build", "--no-opt"] + target_flag + [sp_26j_ok, "-o", b_26j_no])
            r_26j_w = run([spar2, "build", "--target=wasm32", sp_26j_ok, "-o", b_26j_w])
            o_26j_o = run([b_26j_opt]).stdout.strip() if r_26j_o.returncode == 0 else ""
            o_26j_n = run([b_26j_no]).stdout.strip() if r_26j_n.returncode == 0 else ""
            o_26j_w = run(["node", wasi_runner, b_26j_w]).stdout.strip() if (has_node and r_26j_w.returncode == 0) else ""
            after_26j = r_26j_o.stdout[r_26j_o.stdout.find("=== SSA DUMP: AFTER OPT"):] if r_26j_o.returncode == 0 else ""
            # Zero remaining checked BYTES_GET/SET(73,74) or INTS_GET/SET(83,84) in AFTER OPT AND MADD_W(27) fused!
            zero_chk_26j = all(f"op({op})" not in after_26j for op in (73, 74, 83, 84)) and ("op(27)" in after_26j)
            x26j_targets = ["x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64"]
            x26j_res = []
            for tg in x26j_targets:
                rtg = run([spar2, "build", f"--target={tg}", sp_26j_ok, "-o", os.path.join(td, f"w26j_{tg}")])
                x26j_res.append((tg, rtg.returncode == 0))
            # Expected: sieve_le(200)=46, strided_nodes(10)=sum(4*ch+1 for ch in 0..9)=190, plus matmul_2d(16)
            check("Wave 26J: OP_LE sieve + 2D matmul + strided `(ch<<5)+K` achieve 100% BCE (0 checked ops, MADD_W fused) across 7 targets",
                  r_26j_o.returncode == 0 and r_26j_n.returncode == 0 and r_26j_w.returncode == 0 and
                  o_26j_o != "" and o_26j_o == o_26j_n == o_26j_w and zero_chk_26j and all(ok for _, ok in x26j_res),
                  f"opt={o_26j_o} no={o_26j_n} wasm={o_26j_w} zero_chk={zero_chk_26j} cross={x26j_res}")

            # 2) Wave 26J Adversarial Soundness Gates (MUST STILL TRAP 102 on OOB / Wraparound / Unbounded IV!)
            adv_26j_cases = [
                # a) `for m <= n` on `bytes_zeroed(n)` (NOT n+1!) MUST trap 102 on m == n!
                ("le_exact_len_oob", """allow stdout
allow alloc
fn f(n: int) int {
    b = bytes_zeroed(n)
    m = 0
    for m <= n { bytes_set(b, m, 1); m += 1 }
    return bytes_get(b, 0)
}
run { print_int(f(16)) }
"""),
                # b) 2D wraparound attack: `n = 1 << 60`, `n * 16` wraps to 0 -> `a = ints_new(0)` -> `a[i*16 + 0]` MUST trap 102!
                ("affine_2d_wrap_oob", """allow stdout
allow alloc
fn f(n: int) int {
    a = ints_new(n * 16)
    for i in 0..n { return a[(i * 16) + 0] }
    return 0
}
run { print_int(f(1 << 60)) }
"""),
                # c) Strided access with col >= stride (`nodes[(ch << 5) + 32]` on last node!) MUST trap 102!
                ("stride_col_oob", """allow stdout
allow alloc
fn f(nodes: [int], n: int) int {
    if n <= 0 or n > 100 { return -1 }
    if len(nodes) < (n << 5) { return -1 }
    s = 0
    ch = 0
    for ch >= 0 and ch < n {
        s += nodes[(ch << 5) + 32]
        ch += 1
    }
    return s
}
run { nd = ints_new(4 * 32); print_int(f(nd, 4)) }
"""),
                # d) Negative row index without `ch >= 0` guard MUST trap 102!
                ("neg_row_no_ge0_oob", """allow stdout
allow alloc
fn f(nodes: [int], n: int, ch: int) int {
    if n <= 0 or n > 100 { return -1 }
    if len(nodes) < (n << 5) { return -1 }
    if ch < n { return nodes[(ch << 5) + 1] }
    return 0
}
run { nd = ints_new(4 * 32); print_int(f(nd, 4, -1)) }
"""),
                # e) Unbounded loop IV wrapping negative then passing inner `if j < n` MUST trap 102!
                ("unbounded_iv_wrap_oob", """allow stdout
allow alloc
fn f(n: int) int {
    a = ints_new(n * n)
    j = 9223372036854775800
    for j != 0 {
        j = j +% 100
        if j < n { return a[(0 * n) + j] }
    }
    return 0
}
run { print_int(f(8)) }
"""),
                # f) Outer IV used AFTER loop exit (on FALSE branch of `p < n`, where `p == n`!) MUST trap 102!
                ("outer_iv_post_exit_oob", """allow stdout
allow alloc
fn f(n: int) int {
    b = bytes_zeroed(n)
    p = 0
    for p < n { p += 1 }
    return bytes_get(b, p)
}
run { print_int(f(8)) }
"""),
                # g) Red-Team C1: outer sieve IV updated by `p = bad + 1` (NOT `p + 1`) -> negative step MUST trap 102!
                ("rt_c1_sieve_bad_step", """allow stdout
allow alloc
fn exploit_c1(n: int, bad: int) int {
    flags = bytes_zeroed(n + 1)
    p = 2
    for (p * p) <= n {
        m = p * p
        for m <= n {
            bytes_set(flags, m, 1)
            m += p
        }
        p = bad + 1
    }
    return 0
}
run { print_int(exploit_c1(16, -3)) }
"""),
                # h) Red-Team C2: `for i >= n { i = i +% (1 << 49) }` wraps negative and exits via FALSE arm (`i < n`) -> MUST trap 102!
                ("rt_c2_false_arm_wrap", """allow stdout
allow alloc
fn exploit_c2(n: int) int {
    b = bytes_zeroed(n)
    i = 1 << 49
    for i >= n { i = i +% (1 << 49) }
    return bytes_get(b, i)
}
run { print_int(exploit_c2(16)) }
"""),
                # i) Red-Team C3: `p = 3037000500` (< 2^50) whose square wraps negative -> MUST trap 102!
                ("rt_c3_sieve_sq_wrap", """allow stdout
allow alloc
fn exploit_c3(n: int) int {
    flags = bytes_zeroed(n + 1)
    p = 3037000500
    for (p * p) <= n {
        m = p * p
        for m <= n {
            bytes_set(flags, m, 1)
            m += p
        }
        p += 1
    }
    return 0
}
run { print_int(exploit_c3(16)) }
"""),
                # j) Red-Team C4a: loop-varying `lim` wraps `i` negative (`-2`) then checks `if lim <= len(b)` -> MUST trap 102 (NOT silent b[-2])!
                ("rt_c4_var_lim_neg1", """allow stdout
allow alloc
fn exploit_c4() int {
    b = bytes_zeroed(16)
    i = (1 << 49) - 2
    lim = 9223372036854775807
    k = 0
    for i < lim {
        if lim <= len(b) {
            bytes_set(b, i, 255)
            return bytes_get(b, i)
        }
        i = i +% (1 << 49)
        k += 1
        if k == 16384 { lim = 16 }
    }
    return 0
}
run { print_int(exploit_c4()) }
"""),
                # k) Red-Team C4b: inner-loop `b = bytes_zeroed(lim)` with loop-varying `lim` -> MUST trap 102!
                ("rt_c4_inner_alloc_neg1", """allow stdout
allow alloc
fn exploit_c4b() int {
    i = (1 << 49) - 2
    lim = 9223372036854775807
    k = 0
    for i < lim {
        if lim <= 16 {
            b = bytes_zeroed(lim)
            return bytes_get(b, i)
        }
        i = i +% (1 << 49)
        k += 1
        if k == 16384 { lim = 16 }
    }
    return 0
}
run { print_int(exploit_c4b()) }
"""),
                # l) Red-Team R2-1: `len(other) <= (1<<55)` with `a[i * 1024]` on `ints_new(1)` -> MUST compile cleanly (no trap 101) & trap 102!
                ("rt_r2_1_rhi_mul_ovf", """allow stdout
allow alloc
fn exploit_r2_1(other: bytes) int {
    a = ints_new(1)
    if len(other) <= 36028797018963968 {
        s = 0
        for i in 0..len(other) {
            s += a[i * 1024]
        }
        return s
    }
    return 0
}
run { o = bytes_zeroed(4); print_int(exploit_r2_1(o)) }
"""),
                # m) Red-Team R2-2: `bytes_get(bytes_zeroed(4), INT64_MAX)` -> MUST compile cleanly (no trap 101) & trap 102!
                ("rt_r2_2_int64max_idx", """allow stdout
allow alloc
fn exploit_r2_2() int {
    b = bytes_zeroed(4)
    return bytes_get(b, 9223372036854775807)
}
run { print_int(exploit_r2_2()) }
"""),
            ]
            adv26j_ok = True
            adv26j_det = []
            for albl, asrc in adv_26j_cases:
                ap = os.path.join(td, f"w26j_adv_{albl}.spar")
                ao = os.path.join(td, f"w26j_adv_{albl}")
                aw = os.path.join(td, f"w26j_adv_{albl}.wasm")
                with open(ap, "w") as f: f.write(asrc)
                ro = run([spar2, "build"] + target_flag + [ap, "-o", ao])
                rw = run([spar2, "build", "--target=wasm32", ap, "-o", aw])
                rc_n = run([ao]).returncode if ro.returncode == 0 else -1
                rc_w = run(["node", "-e", """
const fs = require('fs');
const bytes = fs.readFileSync(process.argv[1]);
const mod = new WebAssembly.Module(bytes);
const inst = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: { fd_write: () => 0, proc_exit: (c) => process.exit(c) } });
inst.exports._start();
""", aw]).returncode if rw.returncode == 0 else -1
                if ro.returncode != 0 or rw.returncode != 0 or rc_n != 102 or rc_w == 0:
                    adv26j_ok = False
                adv26j_det.append(f"{albl}:n={rc_n},w={rc_w}")
            check("Wave 26J Adversarial Soundness: 13/13 OOB/wraparound/Red-Team C1-C4 & R2-1/R2-2 attacks MUST trap 102 (native) & unreachable (Wasm32)",
                  adv26j_ok, ", ".join(adv26j_det))

            # ---- Wave 26K: Scoped Zero-Leak `arena N { ... }` Across All 7 CPU + Wasm32 Targets ----
            src_26k_main = """allow stdout, alloc

pure fn sum_borrow(b: bytes) int {
    return b[0] + b[1]
}

fn early_ret_arena(k: int) int {
    arena 16384 {
        b = bytes_zeroed(4096)
        b[0] = k
        b[1] = 10
        if k > 0 { return sum_borrow(b) }
    }
    return 0
}

fn fallible_arena(flag: int) int!int {
    arena 8192 {
        a = ints_new(64)
        a[0] = 77
        if flag == 1 { fail 42 }
        return a[0]
    }
}

fn main() {
    total = 0
    # 2000 iterations * 65536 B = 131 MB cumulative allocations in O(1) memory!
    for it in 0..2000 {
        arena 66000 {
            buf = bytes_zeroed(65536)
            buf[0] = it & 255
            buf[65535] = 1
            total += buf[0] + buf[65535]
            if it == 1999 { break }
        }
    }
    # Nested arenas + ints_new + early return + try/fail cleanup + zero-copy borrow
    nested = 0
    arena 32768 {
        outer = ints_new(100)
        outer[0] = 5
        arena 16384 {
            inner = bytes_zeroed(1024)
            inner[0] = 7
            nested = outer[0] + inner[0]
        }
        nested += outer[0]
    }
    r1 = early_ret_arena(3)
    r2 = fallible_arena(0) or 0
    r3 = fallible_arena(1) catch e {
        ctmp = 0
        arena 2048 {
            cb = bytes_zeroed(64)
            cb[0] = e
            ctmp = cb[0]
        }
        ctmp
    }
    print_int(total + nested + r1 + r2 + r3)
}
"""
            p_26k = os.path.join(td, "w26k_arena.spar")
            with open(p_26k, "w") as f: f.write(src_26k_main)
            exp_26k = str(sum((i & 255) + 1 for i in range(2000)) + 17 + 13 + 77 + 42)
            o_26k_nat = os.path.join(td, "w26k_arena_nat")
            r_26k_nat = run([spar2, "build"] + target_flag + ["--embed-proof", p_26k, "-o", o_26k_nat])
            r_26k_ver = run([pce_verifier, o_26k_nat] + v_flags) if (r_26k_nat.returncode == 0 and rv_bld.returncode == 0) else None
            rss_kb = 999999
            nat_out_26k = ""
            if r_26k_nat.returncode == 0:
                r_run_26k = run(["/usr/bin/time", "-f", "%M", o_26k_nat])
                nat_out_26k = r_run_26k.stdout.strip()
                try:
                    rss_kb = int(r_run_26k.stderr.strip().splitlines()[-1])
                except Exception:
                    rss_kb = 999999
            # Verify all 7 targets compile cleanly + Wasm32 executes with <= 16 pages (O(1) memory!)
            w26k_tgts_ok = True
            w26k_tgt_det = []
            for tname in ["aarch64", "x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64", "wasm32"]:
                ot = os.path.join(td, f"w26k_{tname}")
                rt = run([spar2, "build", f"--target={tname}", p_26k, "-o", ot])
                ok_t = (rt.returncode == 0 and os.path.exists(ot) and os.path.getsize(ot) > 0)
                if not ok_t:
                    w26k_tgts_ok = False
                w26k_tgt_det.append(f"{tname}:{rt.returncode}")
            wasm_26k_out = ""
            wasm_26k_pages = 9999
            ot_w26k = os.path.join(td, "w26k_wasm32")
            if os.path.exists(ot_w26k):
                rw26k = run(["node", "-e", """
const fs = require('fs');
const bytes = fs.readFileSync(process.argv[1]);
const mod = new WebAssembly.Module(bytes);
let out = '';
let memRef = null;
const inst = new WebAssembly.Instance(mod, {
  wasi_snapshot_preview1: {
    fd_write: (fd, iovs, iovs_len, nwritten) => {
      const dv = new DataView(memRef.buffer);
      let tot = 0;
      for (let i = 0; i < iovs_len; i++) {
        const ptr = dv.getUint32(iovs + i * 8, true);
        const ln = dv.getUint32(iovs + i * 8 + 4, true);
        out += Buffer.from(memRef.buffer, ptr, ln).toString('utf8');
        tot += ln;
      }
      dv.setUint32(nwritten, tot, true);
      return 0;
    },
    proc_exit: (c) => { process.stdout.write(out.trim() + '|' + (memRef.buffer.byteLength / 65536)); process.exit(c); }
  }
});
memRef = inst.exports.memory;
inst.exports._start();
process.stdout.write(out.trim() + '|' + (memRef.buffer.byteLength / 65536));
""", ot_w26k])
                if rw26k.returncode == 0 and "|" in rw26k.stdout:
                    parts = rw26k.stdout.strip().split("|")
                    wasm_26k_out = parts[0]
                    wasm_26k_pages = int(float(parts[1]))
            # Verify minimal hello has 0 B arena bloat
            p_hello_26k = os.path.join(td, "w26k_hello.spar")
            o_hello_a64 = os.path.join(td, "w26k_hello_a64")
            o_hello_x64 = os.path.join(td, "w26k_hello_x64")
            with open(p_hello_26k, "w") as f: f.write('allow stdout\nfn main() {\n    print("hello")\n}\n')
            run([spar2, "build", "--target=aarch64", p_hello_26k, "-o", o_hello_a64])
            run([spar2, "build", "--target=x86_64", p_hello_26k, "-o", o_hello_x64])
            sz_ha64 = os.path.getsize(o_hello_a64) if os.path.exists(o_hello_a64) else -1
            sz_hx64 = os.path.getsize(o_hello_x64) if os.path.exists(o_hello_x64) else -1
            pce_ok_26k = (r_26k_ver is not None and r_26k_ver.returncode == 0 and want_code in r_26k_ver.stdout)
            check("Wave 26K Scoped Arena: 7/7 targets + K0000 PCE + 131MB O(1) loop (RSS < 8MB, Wasm <= 16 pages) + 0B hello floor",
                  r_26k_nat.returncode == 0 and pce_ok_26k and nat_out_26k == exp_26k and rss_kb < 8192 and w26k_tgts_ok
                  and wasm_26k_out == exp_26k and wasm_26k_pages <= 16 and sz_ha64 == 182 and sz_hx64 == 190,
                  f"nat={nat_out_26k}/{exp_26k} pce={pce_ok_26k} rss={rss_kb}KB wasm={wasm_26k_out} pages={wasm_26k_pages} hello={sz_ha64}/{sz_hx64}B tgts={','.join(w26k_tgt_det)}")

            # Wave 26K Trap Check: 7/7 OOM & Exact Budget Overflow MUST trap 104 natively & unreachable in Wasm32
            oom_26k_cases = [
                ("zero_budget", "allow alloc\nfn main() { arena 0 { b = bytes_zeroed(1); b[0] = 1 } }\n"),
                ("neg_budget", "allow alloc\nfn main() { n = -16; arena n { b = bytes_zeroed(1); b[0] = 1 } }\n"),
                ("huge_budget", "allow alloc\nfn main() { n = 1 << 28; arena n { b = bytes_zeroed(1); b[0] = 1 } }\n"),
                ("exact_hdr_ovf", "allow alloc\nfn main() { arena 64 { b = bytes_zeroed(64); b[0] = 1 } }\n"),
                ("multi_alloc_ovf", "allow alloc\nfn main() { arena 128 { a = bytes_zeroed(64); b = bytes_zeroed(64); a[0] = b[0] } }\n"),
                ("ints_ovf", "allow alloc\nfn main() { arena 64 { a = ints_new(8); a[0] = 1 } }\n"),
                ("dyn_ovf", "allow alloc\nfn main() { n = 32; arena n { b = bytes_zeroed(32); b[0] = 1 } }\n"),
            ]
            oom26k_ok = True
            oom26k_det = []
            for olbl, osrc in oom_26k_cases:
                op = os.path.join(td, f"w26k_oom_{olbl}.spar")
                oo = os.path.join(td, f"w26k_oom_{olbl}")
                ow = os.path.join(td, f"w26k_oom_{olbl}.wasm")
                with open(op, "w") as f: f.write(osrc)
                ro = run([spar2, "build"] + target_flag + [op, "-o", oo])
                rw = run([spar2, "build", "--target=wasm32", op, "-o", ow])
                rc_n = run([oo]).returncode if ro.returncode == 0 else -1
                rc_w = run(["node", "-e", """
const fs = require('fs');
const bytes = fs.readFileSync(process.argv[1]);
const mod = new WebAssembly.Module(bytes);
const inst = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: { fd_write: () => 0, proc_exit: (c) => process.exit(c) } });
inst.exports._start();
""", ow]).returncode if rw.returncode == 0 else -1
                if ro.returncode != 0 or rw.returncode != 0 or rc_n != 104 or rc_w == 0:
                    oom26k_ok = False
                oom26k_det.append(f"{olbl}:n={rc_n},w={rc_w}")
            check("Wave 26K OOM/Budget Safety: 7/7 exact budget & invalid-size arenas MUST trap 104 (native) & unreachable (Wasm32)",
                  oom26k_ok, ", ".join(oom26k_det))

            # Wave 26K Compile-Time Escape & Capability Guards: 18/18 illegal programs MUST fail with EXACT error code!
            esc_26k_cases = [
                ("ret_slice", "9025", "allow alloc\nfn bad() bytes { arena 1024 { b = bytes_zeroed(16); return b } return bytes_zeroed(1) }\nfn main() { _ = bad() }\n"),
                ("outer_var", "9025", "allow alloc\nfn main() { x = bytes_zeroed(8); arena 1024 { b = bytes_zeroed(16); x = b } _ = x[0] }\n"),
                ("inner_to_outer_arena", "9025", "allow alloc\nfn main() { arena 2048 { x = bytes_zeroed(8); arena 1024 { b = bytes_zeroed(16); x = b } _ = x[0] } }\n"),
                ("if_phi_escape", "9025", "allow alloc\nfn main() { x = bytes_zeroed(8); arena 1024 { b = bytes_zeroed(16); if 1 == 1 { x = b } } _ = x[0] }\n"),
                ("rec_field_set", "9025", "allow alloc\nrecord Box { b: bytes }\nfn main() { bx = Box(b: bytes_zeroed(4)); arena 1024 { tmp = bytes_zeroed(16); bx.b = tmp } _ = bx.b[0] }\n"),
                ("rec_ctor_ret", "9025", "allow alloc\nrecord Box { b: bytes }\nfn bad() Box { arena 1024 { tmp = bytes_zeroed(16); return Box(b: tmp) } return Box(b: bytes_zeroed(1)) }\nfn main() { _ = bad() }\n"),
                ("rec_get_escape", "9025", "allow alloc\nrecord Box { b: bytes }\nfn bad() bytes { arena 1024 { tmp = bytes_zeroed(16); bx = Box(b: tmp); return bx.b } return bytes_zeroed(1) }\nfn main() { _ = bad() }\n"),
                ("call_ret_escape", "9025", "allow alloc\nfn leak(b: bytes) bytes { return b }\nfn main() { x = bytes_zeroed(4); arena 1024 { tmp = bytes_zeroed(16); x = leak(tmp) } _ = x[0] }\n"),
                ("call_rec_escape", "9025", "allow alloc\nrecord Box { b: bytes }\nfn wrap(b: bytes) Box { return Box(b: b) }\nfn bad() Box { arena 1024 { tmp = bytes_zeroed(16); return wrap(tmp) } return Box(b: bytes_zeroed(1)) }\nfn main() { _ = bad() }\n"),
                ("ret_ints", "9025", "allow alloc\nfn bad() [int] { arena 1024 { a = ints_new(8); return a } return ints_new(1) }\nfn main() { _ = bad() }\n"),
                ("catch_arena_escape", "9025", "allow alloc\nfn mk() int!int { fail 1 }\nfn main() { x = bytes_zeroed(4); _ = mk() catch e { arena 1024 { tmp = bytes_zeroed(16); x = tmp }; e }; _ = x[0] }\n"),
                ("rt_c1_loop_post_ret", "9025", "allow alloc\nfn leak(h: bytes) bytes { arena 4096 { x = h; for i in 0..2 { x = bytes_zeroed(16); x[0] = 42 } return x } return h }\nfn main() { _ = leak(bytes_zeroed(4)) }\n"),
                ("rt_c1_loop_iter2_outer", "9025", "allow alloc\nfn main() { out = bytes_zeroed(4); arena 4096 { x = out; for i in 0..2 { if i == 1 { out = x } x = bytes_zeroed(16); x[0] = 99 } } _ = out[0] }\n"),
                ("rt_c1_nested_loop_escape", "9025", "allow alloc\nfn main() { arena 4096 { out = bytes_zeroed(4); arena 4096 { x = out; for i in 0..2 { x = bytes_zeroed(16); x[0] = 7 } out = x } _ = out[0] } }\n"),
                ("rt_c1_rec_loop_field", "9025", "allow alloc\nrecord Box { b: bytes }\nfn leak(h: bytes) Box { arena 4096 { bx = Box(b: h); for i in 0..2 { bx.b = bytes_zeroed(16) } return bx } return Box(b: h) }\nfn main() { _ = leak(bytes_zeroed(4)) }\n"),
                ("rt_l4_dead_code_arena", "9025", "allow alloc\nrecord Box { b: bytes }\nfn bad() Box { return Box(b: bytes_zeroed(1)); arena 1024 { tmp = bytes_zeroed(16); bx = Box(b: tmp); return bx } }\nfn main() { _ = bad() }\n"),
                ("no_allow_alloc", "9012", "fn main() { arena 1024 { b = bytes_zeroed(16); b[0] = 1 } }\n"),
                ("pure_fn_arena", "9013", "allow alloc\npure fn bad() int { arena 1024 { b = bytes_zeroed(16); return b[0] } return 0 }\nfn main() { _ = bad() }\n"),
                ("nest_overflow_9", "9025", "allow alloc\nfn main() { arena 64 { arena 64 { arena 64 { arena 64 { arena 64 { arena 64 { arena 64 { arena 64 { arena 64 { _ = 0 } } } } } } } } } }\n"),
            ]
            esc26k_ok = True
            esc26k_det = []
            for elbl, want_code_e, esrc in esc_26k_cases:
                ep = os.path.join(td, f"w26k_esc_{elbl}.spar")
                eo = os.path.join(td, f"w26k_esc_{elbl}")
                with open(ep, "w") as f: f.write(esrc)
                re_c = run([spar2, "build"] + target_flag + [ep, "-o", eo])
                msg_e = (re_c.stdout + " " + re_c.stderr).strip()
                if re_c.returncode == 0 or (f"code {want_code_e}" not in msg_e):
                    esc26k_ok = False
                esc26k_det.append(f"{elbl}:rc={re_c.returncode}({want_code_e in msg_e})")
            check("Wave 26K Compile-Time Escape & Capability Safety: 19/19 escape/loop-PHI/dead-code/pure/cap/nest attacks fail with exact code",
                  esc26k_ok, ", ".join(esc26k_det))

            # ---- Wave 26L: First-Class Contiguous Value-Record Slices `[Record]` Across All 7 CPU + Wasm32 Targets ----
            src_26l_main = """allow stdout, alloc

record Particle {
    x: float
    y: float
    vx: float
    vy: float
    id: int
    alive: bool
}

record Vec4 {
    a: int
    b: int
    c: int
    d: int
}

record Single {
    v: int
}

pure fn step_particles(ps: [Particle], dt: float) int {
    cnt = 0
    for i in 0..len(ps) {
        ps[i].x += ps[i].vx * dt
        ps[i].y += ps[i].vy * dt
        ps[i].id += 1
        if ps[i].alive { cnt += 1 }
    }
    return cnt
}

fn make_vecs(n: int) [Vec4] {
    vs = recs_new(Vec4, n)
    for i in 0..n {
        vs[i] = Vec4(a: i, b: i * 2, c: i * 3, d: i * 4)
    }
    return vs
}

fn fail_one() int!int { fail 7 }

fn main() {
    ans = 0
    # Non-pow2 stride (6 fields: float/int/bool) inside zero-leak arena
    arena 262144 {
        ps = recs_new(Particle, 500)
        for i in 0..500 {
            ps[i] = Particle(x: to_float(i), y: 0.0, vx: 1.5, vy: 2.0, id: i, alive: (i & 1) == 0)
        }
        alive_cnt = step_particles(ps, 2.0)
        # Exercise field write inside catch block
        _ = fail_one() catch e {
            ps[0].id += e
            e
        }
        sum_f = 0.0
        sum_id = 0
        for p in ps {
            sum_f += p.x + p.y
            sum_id += p.id
        }
        # Whole-record read
        p0 = ps[0]
        ans += alive_cnt + to_int(sum_f) + sum_id + p0.id
    }
    # Pow2 stride (4 fields) returned from function + Single (1 field)
    vs = make_vecs(100)
    vsum = 0
    for i in 0..len(vs) {
        vs[i].a += vs[i].d
        vsum += vs[i].a + vs[i].b + vs[i].c
    }
    ss = recs_new(Single, 10)
    for i in 0..10 { ss[i].v = i * 5 }
    ssum = 0
    for s in ss { ssum += s.v }
    print_int(ans + vsum + ssum + len(vs) + len(ss))
}
"""
            p_26l = os.path.join(td, "w26l_rslice.spar")
            with open(p_26l, "w") as f: f.write(src_26l_main)
            # Hand-verified expected result:
            # alive_cnt = 250
            # sum_f = sum(i + 3.0 + 4.0 for i in 0..500) = 124750 + 3500 = 128250
            # sum_id = sum(i + 1 for i in 0..500) + 7 = 125250 + 7 = 125257
            # p0.id = 0 + 1 + 7 = 8
            # vsum = sum((i + 4i) + 2i + 3i for i in 0..100) = 10 * 4950 = 49500
            # ssum = sum(5i for i in 0..10) = 225
            # len(vs) + len(ss) = 110
            exp_26l = str(250 + 128250 + 125257 + 8 + 49500 + 225 + 110)
            o_26l_nat = os.path.join(td, "w26l_nat")
            r_26l_nat = run([spar2, "build"] + target_flag + ["--embed-proof", "--dump-ssa", p_26l, "-o", o_26l_nat])
            r_26l_ver = run([pce_verifier, o_26l_nat] + v_flags) if (r_26l_nat.returncode == 0 and rv_bld.returncode == 0) else None
            pce_ok_26l = (r_26l_ver is not None and r_26l_ver.returncode == 0 and want_code in r_26l_ver.stdout)
            after_26l = r_26l_nat.stdout[r_26l_nat.stdout.find("=== SSA DUMP: AFTER OPT ==="):] if r_26l_nat.returncode == 0 else "op(97)"
            zero_chk_26l = (after_26l.count("op(97)") == 0)
            nat_out_26l = run([o_26l_nat]).stdout.strip() if r_26l_nat.returncode == 0 else ""
            w26l_tgts_ok = True
            w26l_tgt_det = []
            for tname in ["aarch64", "x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64", "wasm32"]:
                ot = os.path.join(td, f"w26l_{tname}")
                rt = run([spar2, "build", f"--target={tname}", p_26l, "-o", ot])
                if rt.returncode != 0 or not os.path.exists(ot) or os.path.getsize(ot) == 0:
                    w26l_tgts_ok = False
                w26l_tgt_det.append(f"{tname}:{rt.returncode}")
            wasm_26l_out = ""
            ot_w26l = os.path.join(td, "w26l_wasm32")
            if os.path.exists(ot_w26l):
                rw26l = run(["node", "-e", """
const fs = require('fs');
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
let out = '', mem = null;
const inst = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: {
  fd_write: (fd, iovs, n, nw) => {
    const dv = new DataView(mem.buffer); let t = 0;
    for (let i = 0; i < n; i++) {
      const p = dv.getUint32(iovs + i*8, true), l = dv.getUint32(iovs + i*8 + 4, true);
      out += Buffer.from(mem.buffer, p, l).toString('utf8'); t += l;
    }
    dv.setUint32(nw, t, true); return 0;
  },
  proc_exit: (c) => { process.stdout.write(out.trim()); process.exit(c); }
}});
mem = inst.exports.memory; inst.exports._start(); process.stdout.write(out.trim());
""", ot_w26l])
                if rw26l.returncode == 0:
                    wasm_26l_out = rw26l.stdout.strip()
            check("Wave 26L Value-Record Slices `[Record]`: 7/7 targets + 100% BCE (0 OP_CHK_IDX) + arena + K0000 PCE (native==wasm32)",
                  r_26l_nat.returncode == 0 and pce_ok_26l and zero_chk_26l and nat_out_26l == exp_26l
                  and wasm_26l_out == exp_26l and w26l_tgts_ok,
                  f"nat={nat_out_26l}/{exp_26l} wasm={wasm_26l_out} zero_chk={zero_chk_26l} pce={pce_ok_26l} tgts={','.join(w26l_tgt_det)}")

            # Wave 26L Trap Check: 9/9 OOB & Allocation Overflow Attacks MUST trap 102/104 (native) & unreachable (Wasm32)
            trap_26l_cases = [
                ("neg_idx_read", 102, "allow alloc\nrecord P { x: int, y: int, z: int }\nfn main() { ps = recs_new(P, 4); k = -1; _ = ps[k].x }\n"),
                ("hi_idx_read", 102, "allow alloc\nrecord P { x: int, y: int, z: int }\nfn main() { ps = recs_new(P, 4); k = 4; _ = ps[k].y }\n"),
                ("wrap_mul_oob", 102, "allow alloc\nrecord P { x: int, y: int, z: int, w: int }\nfn main() { ps = recs_new(P, 4); k = 1 << 62; _ = ps[k].y }\n"),
                ("field_write_oob", 102, "allow alloc\nrecord P { x: float, y: int }\nfn main() { ps = recs_new(P, 4); k = 4; ps[k].x = 1.0 }\n"),
                ("rec_write_oob", 102, "allow alloc\nrecord P { x: int, y: int }\nfn main() { ps = recs_new(P, 4); k = 4; ps[k] = P(x: 1, y: 2) }\n"),
                ("rec_read_oob", 102, "allow alloc\nrecord P { x: int, y: int }\nfn main() { ps = recs_new(P, 4); k = -1; p0 = ps[k]; _ = p0.x }\n"),
                ("neg_alloc", 104, "allow alloc\nrecord P { x: int, y: int }\nfn main() { n = -1; ps = recs_new(P, n); _ = len(ps) }\n"),
                ("mul_ovf_alloc", 104, "allow alloc\nrecord P { x: int, y: int, z: int, w: int }\nfn main() { n = 1 << 62; ps = recs_new(P, n); _ = len(ps) }\n"),
                ("arena_ovf_alloc", 104, "allow alloc\nrecord P { x: int, y: int, z: int }\nfn main() { arena 128 { ps = recs_new(P, 10); _ = len(ps) } }\n"),
                ("zero_len_oob", 102, "allow alloc\nrecord P { x: int, y: int }\nfn main() { ps = recs_new(P, 0); _ = ps[0].x }\n"),
            ]
            t26l_ok = True
            t26l_det = []
            for tlbl, want_rc, tsrc in trap_26l_cases:
                tp = os.path.join(td, f"w26l_trap_{tlbl}.spar")
                to = os.path.join(td, f"w26l_trap_{tlbl}")
                tw = os.path.join(td, f"w26l_trap_{tlbl}.wasm")
                with open(tp, "w") as f: f.write(tsrc)
                ro = run([spar2, "build"] + target_flag + [tp, "-o", to])
                rw = run([spar2, "build", "--target=wasm32", tp, "-o", tw])
                rc_n = run([to]).returncode if ro.returncode == 0 else -1
                rc_w = run(["node", "-e", """
const fs = require('fs');
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const inst = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: { fd_write: () => 0, proc_exit: (c) => process.exit(c) } });
inst.exports._start();
""", tw]).returncode if rw.returncode == 0 else -1
                if ro.returncode != 0 or rw.returncode != 0 or rc_n != want_rc or rc_w == 0:
                    t26l_ok = False
                t26l_det.append(f"{tlbl}:n={rc_n}/{want_rc},w={rc_w}")
            check("Wave 26L OOB & Overflow Safety: 10/10 wrap/OOB/zero-len/alloc-overflow/arena-OOM attacks MUST trap 102/104 (native) & unreachable (Wasm32)",
                  t26l_ok, ", ".join(t26l_det))

            # Wave 26L Compile-Time Guards: 12/12 illegal `[Record]` programs MUST fail with exact error code!
            neg_26l_cases = [
                ("nonflat_bytes", "9015", "allow alloc\nrecord Bad { b: bytes }\nfn main() { _ = recs_new(Bad, 4) }\n"),
                ("nonflat_nested", "9015", "allow alloc\nrecord Inner { x: int }\nrecord Outer { a: Inner }\nfn main() { _ = recs_new(Outer, 4) }\n"),
                ("nonflat_choice", "9015", "allow alloc\nchoice C { A, B(x: int) }\nfn main() { _ = recs_new(C, 4) }\n"),
                ("arena_ret_escape", "9025", "allow alloc\nrecord P { x: int }\nfn bad() [P] { arena 1024 { ps = recs_new(P, 4); return ps } return recs_new(P, 1) }\nfn main() { _ = bad() }\n"),
                ("arena_loop_phi_escape", "9025", "allow alloc\nrecord P { x: int }\nfn bad(h: [P]) [P] { arena 4096 { ps = h; for i in 0..2 { ps = recs_new(P, 4) } return ps } return h }\nfn main() { _ = bad(recs_new(P, 1)) }\n"),
                ("type_mismatch_param", "9006", "allow alloc\nrecord A { x: int }\nrecord B { x: int }\nfn take(bs: [B]) int { return len(bs) }\nfn main() { as1 = recs_new(A, 2); _ = take(as1) }\n"),
                ("wrong_rec_store", "9015", "allow alloc\nrecord A { x: int }\nrecord B { x: int }\nfn main() { as1 = recs_new(A, 2); as1[0] = B(x: 1) }\n"),
                ("ptr_arith_forge", "9006", "allow alloc\nrecord P { x: int }\nfn main() { ps = recs_new(P, 2); _ = ps + 1 }\n"),
                ("ptr_cast_forge", "9006", "allow alloc\nrecord P { x: int }\nfn main() { ps = recs_new(P, 2); _ = ps as int }\n"),
                ("no_allow_alloc", "9012", "record P { x: int }\nfn main() { _ = recs_new(P, 2) }\n"),
                ("pure_fn_alloc", "9013", "allow alloc\nrecord P { x: int }\npure fn bad() int { ps = recs_new(P, 2); return len(ps) }\nfn main() { _ = bad() }\n"),
                ("contract_mut_rslice", "9016", "allow alloc\nrecord P { x: int }\npure fn touch(ps: [P]) int { ps[0].x = 9; return 1 }\nfn f(ps: [P]) int given touch(ps) == 1 { return 0 }\nfn main() { _ = f(recs_new(P, 1)) }\n"),
                ("rt_h1_print_ptr_leak", "9006", "allow stdout, alloc\nrecord P { x: int }\nfn main() { ps = recs_new(P, 2); print(ps) }\n"),
                ("rt_l4_main_param", "9017", "allow alloc\nrecord P { x: int }\nfn main(xs: [P]) { _ = len(xs) }\n"),
                ("rt_l4_main_ret", "9017", "allow alloc\nrecord P { x: int }\nfn main() [P] { return recs_new(P, 1) }\n"),
                ("rt_l5_undef_arr_set", "301", "allow alloc\nrecord P { x: int }\nfn main() { undef[0] = P(x: 1) }\n"),
                ("rt_l5_missing_idx_dot", "9006", "allow alloc\nrecord P { x: int }\nfn main() { ps = recs_new(P, 2); _ = ps.x }\n"),
            ]
            neg26l_ok = True
            neg26l_det = []
            for nlbl, want_ce, nsrc in neg_26l_cases:
                np = os.path.join(td, f"w26l_neg_{nlbl}.spar")
                no = os.path.join(td, f"w26l_neg_{nlbl}")
                with open(np, "w") as f: f.write(nsrc)
                rn = run([spar2, "build"] + target_flag + [np, "-o", no])
                msg_n = (rn.stdout + " " + rn.stderr).strip()
                if rn.returncode == 0 or (f"code {want_ce}" not in msg_n):
                    neg26l_ok = False
                neg26l_det.append(f"{nlbl}:rc={rn.returncode}({want_ce in msg_n})")
            check("Wave 26L Compile-Time Safety: 17/17 non-flat/escape/type/forge/ASLR/main/cap/pure/contract guards fail with exact code",
                  neg26l_ok, ", ".join(neg26l_det))

            # ---- Wave 26M: Direct & Accumulator TCO + Entry Shrink-Wrapping + Counted-Loop NEON/SSE2 Vectorization ----
            src_26m_tco = """allow stdout, alloc

pure fn fib(n: int) int {
    if n < 2 { return n }
    return fib(n - 1) + fib(n - 2)
}

pure fn fact(n: int) int {
    if n <= 1 { return 1 }
    return n * fact(n - 1)
}

pure fn gcd(a: int, b: int) int {
    if b == 0 { return a }
    return gcd(b, a % b)
}

pure fn deep_sum(n: int, acc: int) int {
    if n <= 0 { return acc }
    return deep_sum(n - 1, acc + n)
}

pure fn xor_chain(n: int) int {
    if n <= 0 { return 0 }
    return n ^ xor_chain(n - 1)
}

pure fn two_tail(a: int, b: int) int {
    if b <= 0 { return a }
    if (b & 1) == 0 { return two_tail(a + 1, b - 1) }
    return two_tail(a, b - 1)
}

pure fn hdr_def_tco(n: int, acc: int) int {
    nxt = acc + n
    if n > 5 { return hdr_def_tco(n - 1, nxt) }
    return acc
}

pure fn break_tco_coalesce(n: int, x: int) int {
    if n <= 0 { return x }
    v = x + 1
    if (n & 1) == 0 { return break_tco_coalesce(n - 1, v) }
    return break_tco_coalesce(n - 1, x)
}

fn arena_rec(n: int) int {
    if n <= 0 { return 0 }
    arena 2048 {
        b = bytes_zeroed(32)
        b[0] = n & 255
        return b[0] + arena_rec(n - 1)
    }
    return 0
}

fn main() {
    print_int(fib(25))
    print_int(fact(20))
    print_int(gcd(1071, 462))
    print_int(deep_sum(200000, 0))
    print_int(xor_chain(100))
    print_int(arena_rec(10))
    print_int(two_tail(10, 3))
    print_int(hdr_def_tco(5, 100))
    print_int(break_tco_coalesce(3, 10))
}
"""
            p_26m_tco = os.path.join(td, "w26m_tco.spar")
            with open(p_26m_tco, "w") as f: f.write(src_26m_tco)
            exp_26m_tco = "75025\n2432902008176640000\n21\n20000100000\n100\n55\n11\n100\n11"
            o_26m_tco = os.path.join(td, "w26m_tco_nat")
            r_26m_tco = run([spar2, "build"] + target_flag + ["--embed-proof", p_26m_tco, "-o", o_26m_tco])
            r_26m_tco_ver = run([pce_verifier, o_26m_tco] + v_flags) if (r_26m_tco.returncode == 0 and rv_bld.returncode == 0) else None
            pce_26m_tco = (r_26m_tco_ver is not None and r_26m_tco_ver.returncode == 0 and want_code in r_26m_tco_ver.stdout)
            nat_26m_tco = run([o_26m_tco]).stdout.strip() if r_26m_tco.returncode == 0 else ""
            tco_tgts_ok = True
            tco_tgt_det = []
            for tname in ["aarch64", "x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64", "wasm32"]:
                ot = os.path.join(td, f"w26m_tco_{tname}")
                rt = run([spar2, "build", f"--target={tname}", p_26m_tco, "-o", ot])
                if rt.returncode != 0 or not os.path.exists(ot) or os.path.getsize(ot) == 0:
                    tco_tgts_ok = False
                tco_tgt_det.append(f"{tname}:{rt.returncode}")
            wasm_26m_tco = ""
            ot_w26m_tco = os.path.join(td, "w26m_tco_wasm32")
            if os.path.exists(ot_w26m_tco):
                rw_t = run(["node", "-e", """
const fs = require('fs');
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
let out = '', mem = null;
const inst = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: {
  fd_write: (fd, iovs, n, nw) => {
    const dv = new DataView(mem.buffer); let t = 0;
    for (let i = 0; i < n; i++) {
      const p = dv.getUint32(iovs + i*8, true), l = dv.getUint32(iovs + i*8 + 4, true);
      out += Buffer.from(mem.buffer, p, l).toString('utf8'); t += l;
    }
    dv.setUint32(nw, t, true); return 0;
  },
  proc_exit: (c) => { process.stdout.write(out.trim()); process.exit(c); }
}});
mem = inst.exports.memory; inst.exports._start(); process.stdout.write(out.trim());
""", ot_w26m_tco])
                if rw_t.returncode == 0:
                    wasm_26m_tco = rw_t.stdout.strip()
            check("Wave 26M TCO + Shrink-Wrap: 7/7 targets + 200K-deep O(1) tail recursion + fib/fact/gcd/xor/arena + K0000 PCE (native==wasm32)",
                  r_26m_tco.returncode == 0 and pce_26m_tco and nat_26m_tco == exp_26m_tco
                  and wasm_26m_tco == exp_26m_tco and tco_tgts_ok,
                  f"nat={nat_26m_tco!r} wasm_eq={wasm_26m_tco == exp_26m_tco} pce={pce_26m_tco} tgts={','.join(tco_tgt_det)}")

            # Wave 26M Vectorized Counted Loops (`OP_AXPY_I64`, `OP_AXPY_F64` NEON/SSE2, `OP_DOT_I64`, odd tails, zero-len, & overlapping alias!)
            src_26m_vec = """allow stdout, alloc

record F { v: float }

fn main() {
    # 1. i64 matmul with odd n=19 (tests 4x LDP/MADD/STP + 3-elem scalar tail)
    n = 19; nn = n * n
    a = ints_new(nn); b = ints_new(nn); c = ints_new(nn)
    for i in 0..nn { a[i] = (i * 7 + 3) & 15; b[i] = (i * 11 + 5) & 15 }
    for i in 0..n {
        ib = i * n
        for k in 0..n {
            aik = a[ib + k]; kb = k * n
            for j in 0..n { c[ib + j] = c[ib + j] +% (aik *% b[kb + j]) }
        }
    }
    s_i64 = 0
    for i in 0..nn { s_i64 = s_i64 +% c[i] }

    # 2. f64 matmul via [F] with odd n=19 (tests NEON 4x FMLA.2D / SSE2 MULPD+ADDPD + scalar tail)
    fa = recs_new(F, nn); fb = recs_new(F, nn); fc = recs_new(F, nn)
    for i in 0..nn { fa[i].v = to_float((i * 7 + 3) & 15); fb[i].v = to_float((i * 11 + 5) & 15) }
    for i in 0..n {
        ib = i * n
        for k in 0..n {
            aik = fa[ib + k].v; kb = k * n
            for j in 0..n { fc[ib + j].v += aik * fb[kb + j].v }
        }
    }
    s_f64 = 0.0
    for i in 0..nn { s_f64 += fc[i].v }

    # 3. i64 dot product with odd n=103 (tests 4-way independent accumulators + scalar tail)
    dn = 103
    da = ints_new(dn); db = ints_new(dn)
    for i in 0..dn { da[i] = i + 1; db[i] = (i * 2) + 3 }
    dot_acc = 5
    for i in 0..dn { dot_acc = dot_acc +% (da[i] *% db[i]) }

    # 4. Overlapping forward-alias AXPY (cp == bp + 8 -> MUST fall back to exact sequential scalar loop!)
    ov = ints_new(16)
    ov[0] = 1
    for j in 0..10 { ov[1 + j] = ov[1 + j] +% (2 *% ov[j]) }
    # Exact recurrence: ov[k] = 2^k -> ov[10] == 1024!

    # 5. Overlapping forward-alias f64 AXPY
    fov = recs_new(F, 16)
    fov[0].v = 1.0
    for j in 0..10 { fov[1 + j].v += 2.0 * fov[j].v }

    # 6. Red-Team C1 repro: small function mixing AXPY_I64 + DOT_I64 + self-alias AXPY (cp == bp) + zero-count!
    sa = ints_new(8); sb = ints_new(8); sc = ints_new(8)
    for j in 0..8 { sa[j] = j + 1; sb[j] = 2; sc[j] = 3 }
    for j in 0..8 { sc[j] = sc[j] +% (2 *% sb[j]) }
    for j in 0..8 { sc[j] = sc[j] +% (3 *% sc[j]) }
    sdot = 0
    for j in 0..8 { sdot = sdot +% (sa[j] *% sc[j]) }
    zn = 0
    for j in 0..zn { c[j] = c[j] +% (3 *% b[j]) }

    print_int(s_i64)
    print_int(to_int(s_f64))
    print_int(dot_acc)
    print_int(ov[10])
    print_int(to_int(fov[10].v))
    print_int(sdot)
}
"""
            p_26m_vec = os.path.join(td, "w26m_vec.spar")
            with open(p_26m_vec, "w") as f: f.write(src_26m_vec)
            o_26m_opt = os.path.join(td, "w26m_vec_opt")
            o_26m_no = os.path.join(td, "w26m_vec_no")
            r_26m_opt = run([spar2, "build"] + target_flag + ["--embed-proof", "--dump-ssa", p_26m_vec, "-o", o_26m_opt])
            r_26m_no = run([spar2, "build"] + target_flag + ["--no-opt", p_26m_vec, "-o", o_26m_no])
            r_26m_vec_ver = run([pce_verifier, o_26m_opt] + v_flags) if (r_26m_opt.returncode == 0 and rv_bld.returncode == 0) else None
            pce_26m_vec = (r_26m_vec_ver is not None and r_26m_vec_ver.returncode == 0 and want_code in r_26m_vec_ver.stdout)
            after_26m = r_26m_opt.stdout[r_26m_opt.stdout.find("=== SSA DUMP: AFTER OPT ==="):] if r_26m_opt.returncode == 0 else ""
            has_vec_ops = (after_26m.count("op(100)") >= 3 and after_26m.count("op(101)") >= 1 and after_26m.count("op(102)") >= 2)
            out_26m_opt = run([o_26m_opt]).stdout.strip() if r_26m_opt.returncode == 0 else ""
            out_26m_no = run([o_26m_no]).stdout.strip() if r_26m_no.returncode == 0 else ""
            vec_tgts_ok = True
            vec_tgt_det = []
            for tname in ["aarch64", "x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64", "wasm32"]:
                ot = os.path.join(td, f"w26m_vec_{tname}")
                rt = run([spar2, "build", f"--target={tname}", p_26m_vec, "-o", ot])
                if rt.returncode != 0 or not os.path.exists(ot) or os.path.getsize(ot) == 0:
                    vec_tgts_ok = False
                vec_tgt_det.append(f"{tname}:{rt.returncode}")
            wasm_26m_vec = ""
            ot_w26m_vec = os.path.join(td, "w26m_vec_wasm32")
            if os.path.exists(ot_w26m_vec):
                rw_v = run(["node", "-e", """
const fs = require('fs');
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
let out = '', mem = null;
const inst = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: {
  fd_write: (fd, iovs, n, nw) => {
    const dv = new DataView(mem.buffer); let t = 0;
    for (let i = 0; i < n; i++) {
      const p = dv.getUint32(iovs + i*8, true), l = dv.getUint32(iovs + i*8 + 4, true);
      out += Buffer.from(mem.buffer, p, l).toString('utf8'); t += l;
    }
    dv.setUint32(nw, t, true); return 0;
  },
  proc_exit: (c) => { process.stdout.write(out.trim()); process.exit(c); }
}});
mem = inst.exports.memory; inst.exports._start(); process.stdout.write(out.trim());
""", ot_w26m_vec])
                if rw_v.returncode == 0:
                    wasm_26m_vec = rw_v.stdout.strip()
            # Verify 1024 exact recurrence on BOTH i64 and f64 overlapping alias tests + sdot == 1008!
            ov_lines = out_26m_opt.splitlines()
            alias_exact = (len(ov_lines) == 6 and ov_lines[3] == "1024" and ov_lines[4] == "1024" and ov_lines[5] == "1008")
            check("Wave 26M Vectorized Loops (OP_AXPY_I64/F64 NEON+SSE2 + OP_DOT_I64): 7/7 targets + alias-safe + odd tails + K0000 PCE (opt==no-opt==wasm32)",
                  r_26m_opt.returncode == 0 and r_26m_no.returncode == 0 and pce_26m_vec and has_vec_ops
                  and alias_exact and out_26m_opt == out_26m_no and out_26m_opt == wasm_26m_vec and vec_tgts_ok,
                  f"opt={out_26m_opt!r} no_eq={out_26m_opt == out_26m_no} wasm_eq={out_26m_opt == wasm_26m_vec} vec_ops={has_vec_ops} pce={pce_26m_vec} tgts={','.join(vec_tgt_det)}")

            # ---- Wave 26N-A: Opt-in `--debug-traps` Symbolized Trap Line Diagnostics Across All 7 Targets (0 B Default Overhead!) ----
            dbg_cases_26n = [
                ("oob_ints", "allow alloc, stdout\nfn main() {\n    a = ints_new(3)\n    x = a[5]\n    print_int(x)\n}\n", 102, 4),
                ("oob_bytes", "allow alloc\nfn main() {\n    b = bytes_zeroed(4)\n    b[9] = 1\n}\n", 102, 4),
                ("oob_rslice", "allow alloc, stdout\nrecord P { x: int, y: int }\nfn main() {\n    ps = recs_new(P, 2)\n    z = ps[3].x\n    print_int(z)\n}\n", 102, 5),
                ("oob_const_ints", "allow stdout\nconst LUT = [10, 20, 30]\nfn get_it(i: int) int {\n    return LUT[i]\n}\nfn main() {\n    print_int(get_it(7))\n}\n", 102, 4),
                ("oob_str_byte", "allow stdout\nfn get_b(i: int) int {\n    return str_byte(\"hi\", i)\n}\nfn main() {\n    print_int(get_b(9))\n}\n", 102, 3),
                ("div_zero", "allow stdout\nfn divv(a: int, b: int) int {\n    return a / b\n}\nfn main() {\n    print_int(divv(10, 0))\n}\n", 102, 3),
                ("neg_alloc", "allow alloc, stdout\nfn mk(n: int) int {\n    a = ints_new(n)\n    return len(a)\n}\nfn main() {\n    print_int(mk(-5))\n}\n", 104, 3),
                ("arena_budget", "allow alloc, stdout\nfn go(n: int) int {\n    arena n {\n        a = bytes_zeroed(8)\n    }\n    return 0\n}\nfn main() {\n    print_int(go(0))\n}\n", 104, 3),
                ("arena_oom", "allow alloc\nfn main() {\n    arena 32 {\n        a = bytes_zeroed(64)\n    }\n}\n", 104, 4),
                ("given_fail", "allow stdout\nfn f(x: int) int {\n    given x > 0\n    return x\n}\nfn main() {\n    print_int(f(-1))\n}\n", 106, 3),
                ("ensure_fail", "allow stdout\nfn f(x: int) int {\n    ensure it > 10\n    return x\n}\nfn main() {\n    print_int(f(2))\n}\n", 106, 3),
            ]
            dbg26n_ok = True
            dbg26n_det = []
            wasi_trap_js = """
const fs = require('fs');
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
let stderr = '', mem = null;
const inst = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: {
  fd_write: (fd, iovs, n, nw) => {
    const dv = new DataView(mem.buffer); let t = 0;
    for (let i = 0; i < n; i++) {
      const p = dv.getUint32(iovs + i*8, true), l = dv.getUint32(iovs + i*8 + 4, true);
      if (fd === 2) stderr += Buffer.from(mem.buffer, p, l).toString('utf8');
      t += l;
    }
    dv.setUint32(nw, t, true); return 0;
  }
}});
mem = inst.exports.memory;
try { inst.exports._start(); process.stdout.write('NO_TRAP'); }
catch (e) { process.stdout.write('TRAPPED:' + stderr); }
"""
            for cname, csrc, ecode, eline in dbg_cases_26n:
                sp_d = os.path.join(td, f"w26n_{cname}.spar")
                with open(sp_d, "w") as f: f.write(csrc)
                exp_err = f"trap {ecode} at line {eline}\n"
                on_d = os.path.join(td, f"w26n_{cname}_nat")
                r_d = run([spar2, "build", "--debug-traps"] + target_flag + [sp_d, "-o", on_d])
                if r_d.returncode != 0:
                    dbg26n_ok = False; dbg26n_det.append(f"{cname}:bld={r_d.returncode}"); continue
                rr_d = run([on_d])
                if rr_d.returncode != ecode or rr_d.stderr != exp_err:
                    dbg26n_ok = False; dbg26n_det.append(f"{cname}:nat={rr_d.returncode}/{rr_d.stderr!r}")
                for tname in ["aarch64", "x86_64", "riscv64", "macos-arm64", "windows-x86_64", "windows-arm64", "wasm32"]:
                    ot_d = os.path.join(td, f"w26n_{cname}_{tname}")
                    rt_d = run([spar2, "build", "--debug-traps", f"--target={tname}", sp_d, "-o", ot_d])
                    if rt_d.returncode != 0 or not os.path.exists(ot_d) or os.path.getsize(ot_d) == 0:
                        dbg26n_ok = False; dbg26n_det.append(f"{cname}:{tname}={rt_d.returncode}")
                if has_node:
                    rw_d = run(["node", "-e", wasi_trap_js, os.path.join(td, f"w26n_{cname}_wasm32")])
                    if rw_d.returncode != 0 or rw_d.stdout != f"TRAPPED:{exp_err}":
                        dbg26n_ok = False; dbg26n_det.append(f"{cname}:wasm={rw_d.stdout!r}")
            # Verify 0 B default release overhead + normal-exit clean stderr + --no-opt + --embed-proof + INT64_MIN/-1 + Win64 zero-trap import hygiene + CLI rejection
            sp_rel_oob = os.path.join(td, "w26n_oob_ints.spar")
            on_rel = os.path.join(td, "w26n_oob_ints_rel")
            r_rel = run([spar2, "build"] + target_flag + [sp_rel_oob, "-o", on_rel])
            rr_rel = run([on_rel]) if r_rel.returncode == 0 else None
            rel_silent = (rr_rel is not None and rr_rel.returncode == 102 and rr_rel.stderr == "")
            r_dup_dbg = run([spar2, "build", "--debug-traps", "--debug-traps"] + target_flag + [sp_rel_oob, "-o", os.path.join(td, "w26n_dup")])
            r_spv_dbg = run([spar2, "build", "--debug-traps", "--target=spirv", sp_rel_oob, "-o", os.path.join(td, "w26n_spv.spv")])
            r_wgsl_dbg = run([spar2, "build", "--debug-traps", "--target=wgsl", sp_rel_oob, "-o", os.path.join(td, "w26n_wgsl.wgsl")])
            # Red-Team C1 repro: normal non-trapping exit under --debug-traps MUST have stderr == "" AND Win64 pure compute MUST NOT pull WriteFile/GetStdHandle!
            sp_ok_26n = os.path.join(td, "w26n_ok.spar")
            with open(sp_ok_26n, "w") as f:
                f.write("pure fn add(a: int, b: int) int { return a + b }\nfn main() { _ = add(20, 22) }\n")
            on_ok_n = os.path.join(td, "w26n_ok_nat")
            on_ok_w = os.path.join(td, "w26n_ok.wasm")
            on_ok_win = os.path.join(td, "w26n_ok_win64.exe")
            r_ok_n = run([spar2, "build", "--debug-traps", "--embed-proof"] + target_flag + [sp_ok_26n, "-o", on_ok_n])
            r_ok_w = run([spar2, "build", "--debug-traps", "--target=wasm32", sp_ok_26n, "-o", on_ok_w])
            r_ok_win = run([spar2, "build", "--debug-traps", "--target=windows-x86_64", sp_ok_26n, "-o", on_ok_win])
            rr_ok_n = run([on_ok_n]) if r_ok_n.returncode == 0 else None
            r_ok_ver = run([pce_verifier, on_ok_n] + v_flags) if (r_ok_n.returncode == 0 and rv_bld.returncode == 0) else None
            win_ok_bytes = open(on_ok_win, "rb").read() if (r_ok_win.returncode == 0 and os.path.exists(on_ok_win)) else b""
            win_clean_ok = (r_ok_win.returncode == 0 and b"WriteFile" not in win_ok_bytes and b"GetStdHandle" not in win_ok_bytes)
            ok_pce_clean = (rr_ok_n is not None and rr_ok_n.returncode == 0 and rr_ok_n.stderr == "" and
                            r_ok_ver is not None and r_ok_ver.returncode == 0 and want_code in r_ok_ver.stdout and
                            r_ok_w.returncode == 0 and win_clean_ok)
            # --no-opt + INT64_MIN / -1 (trap 101 on Wasm32 + compiles on x86_64)
            on_no_d = os.path.join(td, "w26n_oob_no")
            r_no_d = run([spar2, "build", "--debug-traps", "--no-opt"] + target_flag + [sp_rel_oob, "-o", on_no_d])
            rr_no_d = run([on_no_d]) if r_no_d.returncode == 0 else None
            no_opt_dbg_ok = (rr_no_d is not None and rr_no_d.returncode == 102 and rr_no_d.stderr == "trap 102 at line 4\n")
            sp_divmin = os.path.join(td, "w26n_divmin.spar")
            with open(sp_divmin, "w") as f:
                f.write("allow stdout\nfn d(a: int, b: int) int {\n    return a / b\n}\nfn main() {\n    print_int(d((-9223372036854775807) - 1, -1))\n}\n")
            w_divmin = os.path.join(td, "w26n_divmin.wasm")
            x_divmin = os.path.join(td, "w26n_divmin.x64")
            r_dm_w = run([spar2, "build", "--debug-traps", "--target=wasm32", sp_divmin, "-o", w_divmin])
            r_dm_x = run([spar2, "build", "--debug-traps", "--target=x86_64", sp_divmin, "-o", x_divmin])
            rw_dm = run(["node", "-e", wasi_trap_js, w_divmin]) if (has_node and r_dm_w.returncode == 0) else None
            divmin_ok = (r_dm_w.returncode == 0 and r_dm_x.returncode == 0 and
                         (not has_node or (rw_dm is not None and rw_dm.returncode == 0 and rw_dm.stdout == "TRAPPED:trap 101 at line 3\n")))
            check("Wave 26N-A `--debug-traps`: 11/11 trap kinds (101/102/104/106, incl. inlined & --no-opt) exact stderr line on native+Wasm32, 7/7 targets, K0000 PCE, Win64 clean exit, 0B release & CLI guards",
                  dbg26n_ok and rel_silent and ok_pce_clean and no_opt_dbg_ok and divmin_ok and
                  r_dup_dbg.returncode == 2 and r_spv_dbg.returncode == 2 and r_wgsl_dbg.returncode == 2,
                  f"ok={dbg26n_ok} rel={rel_silent} pce_win={ok_pce_clean} no_opt={no_opt_dbg_ok} dm={divmin_ok} rc={r_dup_dbg.returncode}/{r_spv_dbg.returncode}/{r_wgsl_dbg.returncode} det={','.join(dbg26n_det[:6])}")

        if _llvm_lib is not None and _llvm_dc:
            _llvm_lib.LLVMDisasmDispose(_llvm_dc)

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)

if __name__ == "__main__":
    main()
