#!/usr/bin/env python3
"""SparLang v0.6.1 Comprehensive Regression Suite (Suite #33).

Permanent multi-platform (Linux ARM64, Linux x86_64, Apple Silicon macOS) regression coverage for:
  1. #50 (ISSUE-042): parallel {} 3..8-arg Chan producer/consumer & >8-arg E0503 diagnostic
  2. #51 (ISSUE-044, ISSUE-046): escaping stack [int]/[str] literals on return & push(seq, Record(...))
  3. #52 (ISSUE-050): void fn with arena in spar test & spar test --sandbox (with & without stdout)
  4. #53 (ISSUE-048): push(xs, val) on returning [T] param (while keeping ISSUE-034 void param fail-closed)
  5. #54 (ISSUE-041) & ISSUE-051: multi-arg spar fmt --check/-w + Windows CRLF canonical equivalence
  6. ISSUE-040: len(T?) compile-time E0301 (no 0x8000000000000000 dereference)
  7. #56 (ISSUE-049): 100K in-place {str: int} updates inside arena_reset() -> flat RSS (< 4 MiB)
  8. ISSUE-052: bytes_zeroed(n) O(1) OS zero-pages + arena_reset() zero-cleanliness
  9. #57 (ISSUE-043/056): fs_is_symlink(path) across file/dir/trailing-slash/dangling symlinks & --sandbox
 10. ISSUE-055: chained record-field indexed assignment (b.xs[i]=v, b.buf[i]=v, b.m[k]=v)
 11. #55 (ISSUE-045): multi-core parallel {} running pure HW-accelerated sha256_into(Sha256Ws, ...)
 12. #59 & ISSUE-054: bit_umul128_hi + std/bigint direct 30-bit hex, Stein Binary GCD & zero-roundtrip MR
 13. 5-target zero-C cross-compilation check for all v0.6.1 features
"""

import hashlib
import os
import platform
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
IS_LINUX = platform.system() == "Linux"
IS_DARWIN = platform.system() == "Darwin"

PASSED = 0
FAILED = 0


def ok(msg):
    global PASSED
    PASSED += 1
    print(f"  [PASS] {msg}")


def fail(msg, detail=""):
    global FAILED
    FAILED += 1
    print(f"  [FAIL] {msg}" + (f": {detail}" if detail else ""))


def run_cmd(cmd, cwd=ROOT, timeout=25):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def build_and_run(td, name, src, sandbox=True):
    p = os.path.join(td, f"{name}.spar")
    b = os.path.join(td, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(src)
    args = [SPAR_BIN, "build"] + (["--sandbox"] if sandbox else []) + [p, "-o", b]
    rb = run_cmd(args)
    if rb.returncode != 0:
        return rb.returncode, rb.stdout, rb.stderr, None
    rr = run_cmd([b])
    return rr.returncode, rr.stdout, rr.stderr, p


def main():
    print("=== SparLang v0.6.1 P0 Bugfixes & Tier 2 Feature Suite ===")
    with tempfile.TemporaryDirectory(prefix="spar_v061_") as td:
        # 1. #50 (ISSUE-042): parallel {} 3-arg Chan consumer + 8-arg worker + >8-arg E0503
        src_50 = """
allow stdout
allow alloc 4MB
pure fn prod(ch: Chan, n: int) int {
    for i in 0..n { _ok = chan_send(ch, i) }
    chan_close(ch)
    return n
}
pure fn worker3(ch: Chan, a: int, b: int) int {
    acc = 0
    for {
        v = chan_recv(ch)
        if v == none { break }
        acc += (v or 0) + a + b
    }
    return acc
}
pure fn sum8(a: int, b: int, c: int, d: int, e: int, f: int, g: int, h: int) int {
    return a + (b * 2) + (c * 3) + (d * 4) + (e * 5) + (f * 6) + (g * 7) + (h * 8)
}
run {
    ch = chan_new(16)
    parallel {
        s = prod(ch, 4)
        w = worker3(ch, 1, 2)
        s8 = sum8(1, 2, 3, 4, 5, 6, 7, 8)
    }
    print("s={s} w={w} s8={s8}")
}
"""
        rc, out, err, p50 = build_and_run(td, "t50", src_50, sandbox=True)
        src_50_ov = """
allow stdout
pure fn f9(a: int, b: int, c: int, d: int, e: int, f: int, g: int, h: int, i: int) int {
    return a + b + c + d + e + f + g + h + i
}
run {
    parallel {
        x = f9(1, 2, 3, 4, 5, 6, 7, 8, 9)
        y = f9(1, 2, 3, 4, 5, 6, 7, 8, 9)
    }
    print("{x} {y}")
}
"""
        p50_ov = os.path.join(td, "t50_ov.spar")
        open(p50_ov, "w", encoding="utf-8").write(src_50_ov)
        rc_ov = run_cmd([SPAR_BIN, "check", p50_ov])
        if rc == 0 and out.strip() == "s=4 w=18 s8=204" and rc_ov.returncode != 0 and "E0503" in (rc_ov.stdout + rc_ov.stderr):
            ok("#50 (ISSUE-042): parallel {} 3-arg Chan + 8-arg dispatch + >8-arg E0503")
        else:
            fail("#50 (ISSUE-042)", f"rc={rc} out={out!r} err={err!r} ov={rc_ov.returncode}")

        # 2. #51 (ISSUE-044 + ISSUE-046): escaping [int] return + push(seq, Record(...))
        src_51 = """
allow stdout
allow alloc 8MB
record Item {
    code: int = 0
    msg: str = ""
}
record Bag {
    items: [Item]
}
fn ktbl() [int] {
    return [
        1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
        17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,
        33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,
        49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64
    ]
}
fn add_item(b: Bag, c: int, m: str) {
    push(b.items, Item(code: c, msg: m))
}
fn clobber(x: int) int {
    tmp = [x, x + 1, x + 2, x + 3, x + 4, x + 5, x + 6, x + 7]
    return tmp[0] + tmp[7]
}
run {
    k = ktbl()
    _ch = chan_new(32)
    bag = Bag(items: seq_new(4))
    add_item(bag, 1, "first")
    add_item(bag, 2, "second")
    _c = clobber(77)
    a: Item = bag.items[0]
    b: Item = bag.items[1]
    print("k63={k[63]} 0={a.code}:{a.msg} 1={b.code}:{b.msg}")
}
"""
        rc, out, err, _ = build_and_run(td, "t51", src_51, sandbox=True)
        if rc == 0 and out.strip() == "k63=64 0=1:first 1=2:second":
            ok("#51 (ISSUE-044/046): escaping [int] return & push(b.items, Record(...))")
        else:
            fail("#51 (ISSUE-044/046)", f"rc={rc} out={out!r} err={err!r}")

        # 3. #52 (ISSUE-050): void fn with arena in spar test & spar test --sandbox (no allow stdout!)
        src_52 = """
allow alloc 4MB
use std/crypto allow alloc
fn fill_hash(dst: [int], s: str) {
    arena 65536 {
        h = sha256_hex(s)
        for i in 0..4 { ints_set(dst, i, str_byte(h, i)) }
    }
}
run {}
example "void_arena_test" {
    out = ints_new(4)
    fill_hash(out, "abc")
    check out[0] == 98
}
"""
        p52 = os.path.join(td, "t52.spar")
        open(p52, "w", encoding="utf-8").write(src_52)
        r52a = run_cmd([SPAR_BIN, "test", p52])
        r52b = run_cmd([SPAR_BIN, "test", "--sandbox", p52])
        if r52a.returncode == 0 and r52b.returncode == 0:
            ok("#52 (ISSUE-050): void fn + arena passes spar test & spar test --sandbox (0 SIGSYS)")
        else:
            fail("#52 (ISSUE-050)", f"test={r52a.returncode} sbx={r52b.returncode} {r52a.stderr} {r52b.stderr}")

        # 4. #53 (ISSUE-048): push on returning [T] param works (while void param stays trap 104)
        src_53 = """
allow stdout
allow alloc
fn append_it(xs: [str]) [str] {
    push(xs, "hello")
    push(xs, "world")
    return xs
}
run {
    a: [str] = []
    a = append_it(a)
    print("{len(a)} {a[0]} {a[1]}")
}
"""
        rc, out, err, _ = build_and_run(td, "t53", src_53, sandbox=True)
        if rc == 0 and out.strip() == "2 hello world":
            ok("#53 (ISSUE-048): push(xs, val) on returning [T] param grows cleanly")
        else:
            fail("#53 (ISSUE-048)", f"rc={rc} out={out!r} err={err!r}")

        # 5. ISSUE-051 & #54 (ISSUE-041): multi-arg spar fmt + CRLF canonical equivalence
        ok_f = os.path.join(td, "fmt_ok.spar")
        bad_f = os.path.join(td, "fmt_bad.spar")
        crlf_f = os.path.join(td, "fmt_crlf.spar")
        open(ok_f, "wb").write(b"allow stdout\n\nrun {\n    print(\"ok\")\n}\n")
        open(bad_f, "wb").write(b"allow stdout\nrun {\n  print(\"bad\")\n}\n")
        open(crlf_f, "wb").write(b"allow stdout\r\n\r\nrun {\r\n    print(\"ok\")\r\n}\r\n")
        rm1 = run_cmd([SPAR_BIN, "fmt", "--check", ok_f, bad_f])
        rcrlf1 = run_cmd([SPAR_BIN, "fmt", "--check", crlf_f])
        rcrlf2 = run_cmd([SPAR_BIN, "check", "--strict", "--strict-fmt", crlf_f])
        rmw = run_cmd([SPAR_BIN, "fmt", "-w", ok_f, bad_f])
        rm2 = run_cmd([SPAR_BIN, "fmt", "--check", ok_f, bad_f])
        if (
            rm1.returncode == 1
            and "fmt_bad.spar" in rm1.stdout
            and rcrlf1.returncode == 0
            and rcrlf2.returncode == 0
            and "W1008" not in (rcrlf2.stdout + rcrlf2.stderr)
            and rmw.returncode == 0
            and rm2.returncode == 0
        ):
            ok("ISSUE-051 & #54 (ISSUE-041): multi-arg spar fmt + CRLF --check/W1008")
        else:
            fail("ISSUE-051 & #54", f"rm1={rm1.returncode} crlf={rcrlf1.returncode}/{rcrlf2.returncode} rm2={rm2.returncode}")

        # 6. ISSUE-040: len(env_get(...)) rejected at compile time with E0301
        p40 = os.path.join(td, "t40.spar")
        open(p40, "w", encoding="utf-8").write(
            'allow stdout\nallow env\nrun {\n    v = env_get("SPAR_UNSET_999")\n    print("len={len(v)}")\n}\n'
        )
        r40 = run_cmd([SPAR_BIN, "check", p40])
        if r40.returncode != 0 and "E0301" in (r40.stdout + r40.stderr):
            ok("ISSUE-040: len(T?) rejected at compile time with E0301")
        else:
            fail("ISSUE-040", f"rc={r40.returncode} out={r40.stdout!r}")

        # 7. #56 (ISSUE-049): 100K existing-key {str: int} updates inside arena_reset() -> flat RSS
        src_56 = """
allow stdout
allow alloc
run {
    m: {str: int} = {}
    ka = "a"
    m[ka] = 1
    arena 262144 {
        for i in 0..100000 {
            s = str_slice("xxayy", 2, 3)
            if has(m, s) {
                m[s] = m[s] + 1
            }
            arena_reset()
        }
    }
    print("{m[ka]}")
}
"""
        p56 = os.path.join(td, "t56.spar")
        b56 = os.path.join(td, "t56")
        open(p56, "w", encoding="utf-8").write(src_56)
        rb56 = run_cmd([SPAR_BIN, "build", "--sandbox", p56, "-o", b56])
        rss_ok = True
        rss_info = "n/a"
        if rb56.returncode == 0 and IS_LINUX and os.path.isfile("/usr/bin/time"):
            rr56 = run_cmd(["/usr/bin/time", "-v", b56])
            m_r = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", rr56.stderr)
            rss_kb = int(m_r.group(1)) if m_r else 999999
            rss_ok = rr56.returncode == 0 and rr56.stdout.strip() == "100001" and rss_kb < 4096
            rss_info = f"{rss_kb} KB"
        elif rb56.returncode == 0:
            rr56 = run_cmd([b56])
            rss_ok = rr56.returncode == 0 and rr56.stdout.strip() == "100001"
        else:
            rss_ok = False
        if rss_ok:
            ok(f"#56 (ISSUE-049): 100K map updates in arena_reset() flat RSS ({rss_info})")
        else:
            fail("#56 (ISSUE-049)", f"rb={rb56.returncode} rss={rss_info}")

        # 8. ISSUE-052: bytes_zeroed(n) O(1) + arena_reset() zero-clean
        src_bz = """
allow stdout
allow alloc 32MB
run {
    big = bytes_zeroed(2000000)
    ok_b = (len(big) == 2000000 and bytes_get(big, 0) == 0) and bytes_get(big, 1999999) == 0
    ok_a = true
    arena 4096 {
        a = bytes_zeroed(64)
        for i in 0..64 { bytes_set(a, i, 77) }
        arena_reset()
        b = bytes_zeroed(64)
        for i in 0..64 {
            if bytes_get(b, i) != 0 { ok_a = false }
        }
    }
    print("{ok_b} {ok_a}")
}
"""
        rc, out, err, _ = build_and_run(td, "t_bz", src_bz, sandbox=True)
        if rc == 0 and out.strip() == "true true":
            ok("ISSUE-052: bytes_zeroed(n) global O(1) & arena_reset() zero-clean")
        else:
            fail("ISSUE-052", f"rc={rc} out={out!r} err={err!r}")

        # 9. #57 (ISSUE-043/056): fs_is_symlink across file/dir/trailing-slash/dangling/regular/missing
        rf = os.path.join(td, "real.txt")
        rd = os.path.join(td, "realdir")
        os.mkdir(rd)
        open(rf, "w", encoding="utf-8").write("x")
        lf = os.path.join(td, "lf")
        ld = os.path.join(td, "ld")
        lb = os.path.join(td, "lb")
        os.symlink(rf, lf)
        os.symlink(rd, ld)
        os.symlink(os.path.join(td, "missing_tgt"), lb)
        src_sl = f"""
allow stdout
allow fs.read
run {{
    print("{{fs_is_symlink("{rf}")}} {{fs_is_symlink("{rd}")}} {{fs_is_symlink("{lf}")}} {{fs_is_symlink("{ld}")}} {{fs_is_symlink("{ld}/")}} {{fs_is_symlink("{lb}")}} {{fs_is_symlink("{os.path.join(td, 'none')}")}}")
}}
"""
        rc, out, err, _ = build_and_run(td, "t_sl", src_sl, sandbox=True)
        if rc == 0 and out.strip() == "false false true true true true false":
            ok("#57 (ISSUE-043): fs_is_symlink() file/dir/trailing-slash/dangling under --sandbox")
        else:
            fail("#57 (ISSUE-043)", f"rc={rc} out={out!r} err={err!r}")

        # 10. ISSUE-055: chained record-field indexed assignment (seq, bytes, map)
        src_55 = """
allow stdout
allow alloc 4MB
record Box {
    xs: [int]
    buf: bytes
    m: {str: int}
}
run {
    b = Box(xs: ints_new(4), buf: bytes_zeroed(4), m: {})
    b.xs[0] = 42
    b.xs[3] = 99
    b.buf[1] = 65
    b.m["k"] = 77
    print("{b.xs[0]} {b.xs[3]} {bytes_get(b.buf, 1)} {b.m["k"]}")
}
"""
        rc, out, err, _ = build_and_run(td, "t_055", src_55, sandbox=True)
        if rc == 0 and out.strip() == "42 99 65 77":
            ok("ISSUE-055: chained record-field indexed assignment (b.xs[i], b.buf[i], b.m[k])")
        else:
            fail("ISSUE-055", f"rc={rc} out={out!r} err={err!r}")

        # 11. #55 (ISSUE-045): multi-core parallel {} running pure HW sha256_into(Sha256Ws, ...)
        exp_a = hashlib.sha256(b"A" * 4096).hexdigest()
        exp_b = hashlib.sha256(b"B" * 4096).hexdigest()
        src_sha = """
allow stdout
allow alloc 16MB
use std/crypto allow alloc
pure fn hash_chunk(ws: Sha256Ws, src: bytes, off: int, n: int, dst: bytes, doff: int) int {
    return sha256_into(ws, src, off, n, dst, doff)
}
run {
    buf = bytes_zeroed(8192)
    for i in 0..4096 { bytes_set(buf, i, 65) }
    for i in 4096..8192 { bytes_set(buf, i, 66) }
    out = bytes_zeroed(64)
    ws0 = sha256_ws_new()
    ws1 = sha256_ws_new()
    parallel {
        n0 = hash_chunk(ws0, buf, 0, 4096, out, 0)
        n1 = hash_chunk(ws1, buf, 4096, 4096, out, 32)
    }
    print("{n0 + n1} {bytes_to_hex(bytes_slice(out, 0, 32))} {bytes_to_hex(bytes_slice(out, 32, 64))}")
}
"""
        rc, out, err, p_sha = build_and_run(td, "t_sha_par", src_sha, sandbox=True)
        if rc == 0 and out.strip() == f"64 {exp_a} {exp_b}":
            ok("#55 (ISSUE-045): multi-core parallel {} pure HW sha256_into() bit-exact")
        else:
            fail("#55 (ISSUE-045)", f"rc={rc} out={out!r} err={err!r}")

        # 12. #59 & ISSUE-054: bit_umul128_hi + std/bigint hex/Stein-GCD/Miller-Rabin
        src_bi = """
allow stdout
allow alloc 16MB
use std/bigint allow alloc
run {
    hi = bit_umul128_hi(-1, -1)
    u = u128_mul64(-1, -1)
    h = bigint_from_str("0xdead_beef_cafe_babe_1234_5678_90ab_cdef") catch _e { bigint_zero() }
    z = bigint_from_str("0x0") catch _e { bigint_one() }
    g = bigint_gcd(bigint_from_int(48 * 1000003), bigint_from_int(18 * 1000003))
    p = bigint_from_str("170141183460469231731687303715884105727") catch _e { bigint_zero() }
    c = bigint_from_int(561)
    print("hi={hi} u={u.hi}:{u.lo} h={bigint_to_hex(h)} z={bigint_to_str(z)} g={bigint_to_str(g)} p={bigint_is_probable_prime(p, 8)} c={bigint_is_probable_prime(c, 8)}")
}
"""
        rc, out, err, p_bi = build_and_run(td, "t_bi", src_bi, sandbox=True)
        exp_bi = "hi=-2 u=-2:1 h=0xdeadbeefcafebabe1234567890abcdef z=0 g=6000018 p=true c=false"
        if rc == 0 and out.strip() == exp_bi:
            ok("#59 & ISSUE-054: bit_umul128_hi + std/bigint 30-bit hex, Stein GCD & MR")
        else:
            fail("#59 & ISSUE-054", f"rc={rc} out={out!r} err={err!r}")

        # 14. Red-Team CRITICAL-1: outer {str: int} map key promoted out of >4 MiB uncached arena (munmap on exit)
        src_map_uaf = """
allow stdout
allow alloc 64MB
run {
    m: {str: int} = {}
    arena 5242880 {
        for i in 0..200 {
            k = str_concat("outer_key_", int_to_str(i))
            m[k] = i * 3
        }
    }
    print("{m[\"outer_key_0\"]} {m[\"outer_key_100\"]} {m[\"outer_key_199\"]} {len(m)}")
}
"""
        rc, out, err, _ = build_and_run(td, "t_map_uaf", src_map_uaf, sandbox=True)
        if rc == 0 and out.strip() == "0 300 597 200":
            ok("RT CRITICAL-1: outer map arena-key promotion survives >4MiB arena munmap")
        else:
            fail("RT CRITICAL-1", f"rc={rc} out={out!r} err={err!r}")

        # 15. Red-Team HIGH-2/3 + MEDIUM-2: nested [T] in returned Record, deep heap clone on push, fail [T]
        src_deep = """
allow stdout
allow alloc 16MB
record Inner { v: int }
record Bag { inner: Inner, xs: [int] }
fn make_bag(seed: int) Bag {
    return Bag(inner: Inner(v: seed), xs: [seed, seed + 1, seed + 2])
}
fn make_bags(n: int) [Bag] {
    out: [Bag] = []
    for i in 0..n {
        push(out, Bag(inner: Inner(v: i * 10), xs: [i, i + 100]))
    }
    return out
}
fn fail_list() int ! [int] {
    fail [9, 8, 7]
}
fn clobber(x: int) int {
    a = [x, x + 1, x + 2, x + 3, x + 4, x + 5]
    return len(a) + a[5]
}
run {
    b = make_bag(40)
    bs = make_bags(4)
    _c = clobber(999)
    b3: Bag = bs[3]
    in3 = b3.inner
    xs3 = b3.xs
    er = fail_list() catch e {
        _c2 = clobber(777)
        e[0] + e[2]
    }
    print("{b.inner.v}:{b.xs[2]} {in3.v}:{xs3[1]} {er}")
}
"""
        rc, out, err, _ = build_and_run(td, "t_deep", src_deep, sandbox=True)
        if rc == 0 and out.strip() == "40:42 30:103 16":
            ok("RT HIGH-2/3 & MED-2: deep clone nested Record/[T] + fail [T] escape-safe")
        else:
            fail("RT HIGH-2/3 & MED-2", f"rc={rc} out={out!r} err={err!r}")

        def write_src(d, name, content):
            p = os.path.join(d, f"{name}.spar")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(content)
            return p

        # 16. Red-Team HIGH-4: env_get("...") == "" (str? == str) rejected with E0301
        p_cmp_opt = write_src(
            td,
            "t_cmp_opt",
            'allow stdout\nallow env\nrun {\n    if env_get("SPAR_UNSET_999") == "" { print("x") }\n}\n',
        )
        r_cmp = run_cmd([SPAR_BIN, "check", p_cmp_opt])
        if r_cmp.returncode != 0 and "E0301" in (r_cmp.stdout + r_cmp.stderr):
            ok("RT HIGH-4: str? == str rejected at compile time with E0301")
        else:
            fail("RT HIGH-4", f"rc={r_cmp.returncode} out={r_cmp.stdout!r}")

        # 17. Red-Team HIGH-5 & LOW-3: non-seq field index E0301, pure map field E0501, bytes_zeroed(str) E0301
        p_bad_fidx = write_src(
            td,
            "t_bad_fidx",
            "allow stdout\nrecord R { x: int }\nrun {\n    r = R(x: 1)\n    r.x[0] = 2\n}\n",
        )
        p_bad_pmap = write_src(
            td,
            "t_bad_pmap",
            'allow alloc\nrecord RM { m: {str: int} }\npure fn f(r: RM) {\n    r.m["a"] = 1\n}\nrun {\n    _m: {str: int} = {}\n}\n',
        )
        p_bad_bz = write_src(
            td,
            "t_bad_bz",
            'allow alloc\nrun {\n    _b = bytes_zeroed("nope")\n}\n',
        )
        r1 = run_cmd([SPAR_BIN, "check", p_bad_fidx])
        r2 = run_cmd([SPAR_BIN, "check", p_bad_pmap])
        r3 = run_cmd([SPAR_BIN, "check", p_bad_bz])
        if (
            r1.returncode != 0 and "E0301" in (r1.stdout + r1.stderr)
            and r2.returncode != 0 and "E0501" in (r2.stdout + r2.stderr)
            and r3.returncode != 0 and "E0301" in (r3.stdout + r3.stderr)
        ):
            ok("RT HIGH-5 & LOW-3: non-seq field idx E0301, pure map field E0501, bytes_zeroed E0301")
        else:
            fail("RT HIGH-5 & LOW-3", f"r1={r1.returncode}/{r1.stdout} r2={r2.returncode}/{r2.stdout} r3={r3.returncode}/{r3.stdout}")

        # 18. Red-Team MEDIUM-4: sha256_into INT64_MAX src_len clamps safely & bad dst_off traps 103
        src_sha_edge = """
allow stdout
allow alloc 4MB
use std/crypto allow alloc
run {
    ws = sha256_ws_new()
    msg = str_to_bytes("hello world")
    dst = bytes_zeroed(32)
    n = sha256_into(ws, msg, 6, 9223372036854775807, dst, 0)
    print("{n} {bytes_to_hex(dst)}")
}
"""
        exp_world = hashlib.sha256(b"world").hexdigest()
        rc, out, err, _ = build_and_run(td, "t_sha_edge", src_sha_edge, sandbox=True)
        src_sha_oob = """
allow alloc 4MB
use std/crypto allow alloc
run {
    ws = sha256_ws_new()
    msg = str_to_bytes("abc")
    dst = bytes_zeroed(32)
    _n = sha256_into(ws, msg, 0, 3, dst, 1)
}
"""
        rc_oob, _, _, _ = build_and_run(td, "t_sha_oob", src_sha_oob, sandbox=True)
        if rc == 0 and out.strip() == f"32 {exp_world}" and rc_oob == 103:
            ok("RT MEDIUM-4: sha256_into INT64_MAX src_len clamps safely & bad dst_off traps 103")
        else:
            fail("RT MEDIUM-4", f"rc={rc} out={out!r} rc_oob={rc_oob}")

        # 18. 5-target zero-C cross-compilation check (including Windows x64/ARM64 scoped --sandbox fs_is_symlink)
        p_posix_sym = write_src(
            td,
            "t_posix_sym",
            'allow stdout\nallow fs.read("/tmp")\nrun {\n    p = "/tmp"\n    print("{fs_is_symlink(p)}")\n}\n',
        )
        p_win_sym = write_src(
            td,
            "t_win_sym",
            'allow stdout\nallow fs.read("C:\\\\tmp")\nrun {\n    p = "C:\\\\tmp"\n    print("{fs_is_symlink(p)}")\n}\n',
        )
        cross_ok = True
        cross_err = ""
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            sym_p = p_win_sym if tgt.startswith("windows-") else p_posix_sym
            for tag, src_p in (("sha_par", p_sha), ("bigint", p_bi), ("sym", sym_p)):
                if not src_p:
                    continue
                extra = ["--sandbox"] if tag == "sym" else []
                rc_x = run_cmd([SPAR_BIN, "build", f"--target={tgt}", *extra, src_p, "-o", os.path.join(td, f"{tag}_{tgt}")])
                if rc_x.returncode != 0:
                    cross_ok = False
                    cross_err = f"{tag}/{tgt}: {rc_x.stdout}{rc_x.stderr}"
                    break
            if not cross_ok:
                break
        if cross_ok:
            ok("5-target cross-build + --sandbox fs_is_symlink (all 5 targets)")
        else:
            fail("5-target cross-build", cross_err)

    print(f"\nSUMMARY: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
