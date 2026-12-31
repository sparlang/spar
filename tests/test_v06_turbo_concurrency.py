#!/usr/bin/env python3
"""
Permanent test suite for Project Turbo Part 2 (Wave C):
  - Wave C1: Persistent multi-core Linux AArch64 futex worker pool (parallel{}, par_map, Tensor @, nested/overflow fallback)
  - Wave C2: Zero-GC lock-free Vyukov MPMC bounded channels (Chan: chan_new/send/recv/try_send/try_recv/close/len)
  - Wave C3: x86_64 hardware SHA-NI (sha256_hw_compress) codegen & 5-target cross-build verification
Multi-arch safe (Linux aarch64 and Linux x86_64).
"""
import hashlib
import os
import platform
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
ARCH = platform.machine()
IS_MACOS = platform.system().lower() == "darwin"
if IS_MACOS:
    HOST_TARGET = "macos-arm64"
    if "SPAR_BIN" not in os.environ:
        HOST_SPAR = os.path.join(ROOT, "bin", "spar-macos-arm64")
        if os.path.exists(HOST_SPAR):
            SPAR = HOST_SPAR
elif ARCH in ("x86_64", "AMD64"):
    HOST_TARGET = "x86_64"
    if "SPAR_BIN" not in os.environ:
        HOST_SPAR = os.path.join(ROOT, "bin", "spar-x86_64")
        if os.path.exists(HOST_SPAR):
            SPAR = HOST_SPAR
else:
    HOST_TARGET = "aarch64"

PASSED = 0
FAILED = 0


def run_case(name, fn):
    global PASSED, FAILED
    try:
        fn()
        PASSED += 1
        print(f"  [PASS] {name}")
    except Exception as exc:
        FAILED += 1
        print(f"  [FAIL] {name}: {exc}")


def build_and_run(src_text, sandbox=False, timeout=20, expect_rc=0):
    with tempfile.TemporaryDirectory(prefix="spar_turbo_c_") as td:
        src = os.path.join(td, "prog.spar")
        out = os.path.join(td, "prog")
        with open(src, "w", encoding="utf-8") as f:
            f.write(src_text)
        cmd = [SPAR, "build", f"--target={HOST_TARGET}"]
        if sandbox:
            cmd.append("--sandbox")
        cmd.extend([src, "-o", out])
        b = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=30)
        if b.returncode != 0:
            raise AssertionError(f"build failed ({b.returncode}): {b.stdout}\n{b.stderr}")
        r = subprocess.run([out], cwd=ROOT, capture_output=True, text=True, timeout=timeout)
        if r.returncode != expect_rc:
            raise AssertionError(f"expected rc={expect_rc}, got {r.returncode}\nstdout={r.stdout}\nstderr={r.stderr}")
        return r.stdout, r.stderr


def build_expect_err(src_text, err_code):
    with tempfile.TemporaryDirectory(prefix="spar_turbo_cerr_") as td:
        src = os.path.join(td, "prog.spar")
        out = os.path.join(td, "prog")
        with open(src, "w", encoding="utf-8") as f:
            f.write(src_text)
        b = subprocess.run([SPAR, "build", f"--target={HOST_TARGET}", src, "-o", out], cwd=ROOT, capture_output=True, text=True, timeout=30)
        combined = b.stdout + "\n" + b.stderr
        if b.returncode == 0 or err_code not in combined:
            raise AssertionError(f"expected compile failure containing {err_code}, got rc={b.returncode}\n{combined}")


def test_c1_persistent_pool_parallel_and_sandbox():
    code = """allow stdout
allow alloc

pure fn work(a: int, b: int) int {
    return (a * 31) + (b * 17)
}

run {
    acc = 0
    for i in 0..500 {
        parallel {
            r0 = work(i, 1)
            r1 = work(i, 2)
            r2 = work(i, 3)
            r3 = work(i, 4)
        }
        acc += ((r0 + r1) + r2) + r3
    }
    print(acc)
}
"""
    expected = sum(sum(i * 31 + b * 17 for b in (1, 2, 3, 4)) for i in range(500))
    for sb in (False, True):
        out, _ = build_and_run(code, sandbox=sb)
        assert out.strip() == str(expected), f"sandbox={sb}: got {out.strip()} != {expected}"


def test_c1_nested_parallel_and_overflow_fallback():
    code = """allow stdout
allow alloc

pure fn leaf(x: int) int {
    return x * x + 1
}

pure fn mid(base: int) int {
    parallel {
        a = leaf(base)
        b = leaf(base + 1)
        c = leaf(base + 2)
        d = leaf(base + 3)
    }
    return ((a + b) + c) + d
}

run {
    # 10 outer branches x 4 inner branches = 40 concurrent tasks (exceeds 31 pool workers -> overflow clone fallback!)
    parallel {
        m0 = mid(0)
        m1 = mid(4)
        m2 = mid(8)
        m3 = mid(12)
        m4 = mid(16)
        m5 = mid(20)
        m6 = mid(24)
        m7 = mid(28)
        m8 = mid(32)
        m9 = mid(36)
    }
    tot = (((((m0 + m1) + (m2 + m3)) + ((m4 + m5) + (m6 + m7))) + m8) + m9)
    print(tot)
}
"""
    expected = sum(x * x + 1 for x in range(40))
    out, _ = build_and_run(code, sandbox=True)
    assert out.strip() == str(expected), f"got {out.strip()} != {expected}"


def test_c1_par_map_and_tensor_matmul_pool_reuse():
    code = """allow stdout
allow alloc

pure fn sq(x: int) int {
    return x * x
}

run {
    xs = ints_new(8192)
    for i in 0..8192 { ints_set(xs, i, i) }
    tot = 0
    for k in 0..10 {
        ys = par_map(xs, sq)
        tot += ys[100] + ys[8191]
    }
    print(tot)

    a = tensor_zeros(64, 64)
    b = tensor_zeros(64, 64)
    for i in 0..64 {
        tensor_set(a, i, i, 2.0)
        tensor_set(b, i, i, 3.0)
    }
    tsum = 0
    for k in 0..10 {
        c = a @ b
        if tensor_get(c, 0, 0) > 5.9 and tensor_get(c, 63, 63) < 6.1 {
            tsum += 6
        }
    }
    print(tsum)
}
"""
    exp1 = 10 * (100 * 100 + 8191 * 8191)
    out, _ = build_and_run(code, sandbox=True)
    lines = out.strip().splitlines()
    assert lines == [str(exp1), "60"], f"got {lines}"


def test_c2_chan_exact_cap_1_and_non_pow2():
    code = """allow stdout
allow alloc

run {
    c1 = chan_new(1)
    print(chan_try_send(c1, 42))
    print(chan_try_send(c1, 99))
    print(chan_len(c1))
    print(chan_try_recv(c1) or -1)
    print(chan_len(c1))
    print(chan_try_recv(c1) or -1)

    c3 = chan_new(3)
    print(chan_try_send(c3, 10))
    print(chan_try_send(c3, 20))
    print(chan_try_send(c3, 30))
    print(chan_try_send(c3, 40))
    print(chan_len(c3))
    s = ((chan_try_recv(c3) or 0) + (chan_try_recv(c3) or 0)) + (chan_try_recv(c3) or 0)
    print(s)
    print(chan_len(c3))
    print(chan_try_recv(c3) or -7)
}
"""
    out, _ = build_and_run(code, sandbox=True)
    assert out.strip().splitlines() == [
        "true", "false", "1", "42", "0", "-1",
        "true", "true", "true", "false", "3", "60", "0", "-7"
    ], f"unexpected output: {out}"


def test_c2_chan_spsc_100k_and_close_drain():
    code = """allow stdout
allow alloc

pure fn produce(ch: Chan, n: int) int {
    i = 1
    sent = 0
    for i <= n {
        if chan_send(ch, i) { sent += 1 }
        i += 1
    }
    chan_close(ch)
    chan_close(ch)
    return sent
}

pure fn consume(ch: Chan, dummy: int) int {
    tot = 0
    cnt = 0
    for true {
        v = chan_recv(ch)
        if v == none { break }
        tot += v or 0
        cnt += 1
    }
    return tot + cnt
}

run {
    ch = chan_new(256)
    parallel {
        s = produce(ch, 100000)
        res = consume(ch, 0)
    }
    print(s)
    print(res)
    print(chan_send(ch, 123))
    print(chan_try_send(ch, 123))
    print(chan_recv(ch) or -99)
}
"""
    expected_res = (100000 * 100001 // 2) + 100000
    for sb in (False, True):
        out, _ = build_and_run(code, sandbox=sb)
        assert out.strip().splitlines() == ["100000", str(expected_res), "false", "false", "-99"], f"sb={sb}: {out}"


def test_c2_chan_mpmc_4x4_contention():
    code = """allow stdout
allow alloc

pure fn mprod(ch: Chan, base: int) int {
    i = 1
    for i <= 50000 {
        chan_send(ch, base + i)
        i += 1
    }
    return 50000
}

pure fn mcons(ch: Chan, n: int) int {
    tot = 0
    got = 0
    for got < n {
        v = chan_recv(ch)
        if v == none { break }
        tot += v or 0
        got += 1
    }
    return tot
}

run {
    mc = chan_new(128)
    parallel {
        p1 = mprod(mc, 0)
        p2 = mprod(mc, 50000)
        p3 = mprod(mc, 100000)
        p4 = mprod(mc, 150000)
        k1 = mcons(mc, 50000)
        k2 = mcons(mc, 50000)
        k3 = mcons(mc, 50000)
        k4 = mcons(mc, 50000)
    }
    print(((k1 + k2) + k3) + k4)
    print(chan_len(mc))
}
"""
    expected = 200000 * 200001 // 2
    out, _ = build_and_run(code, sandbox=True)
    assert out.strip().splitlines() == [str(expected), "0"], f"got {out}"


def test_c2_chan_close_wakes_blocked_senders_and_receivers():
    code = """allow stdout
allow alloc

pure fn blocked_sender(ch: Chan, dummy: int) int {
    # Channel cap is 2 and already full; this blocks in futex until chan_close wakes it and returns false!
    ok = chan_send(ch, 999)
    if ok { return 1 }
    return 0
}

pure fn delayed_closer(ch: Chan, dummy: int) int {
    # Spin briefly so sender enters sleep, then close
    s = 0
    for i in 0..200000 { s += i & 1 }
    chan_close(ch)
    return s
}

pure fn blocked_receiver(ch: Chan, dummy: int) int {
    v = chan_recv(ch)
    if v == none { return 77 }
    return v or 0
}

run {
    ch1 = chan_new(2)
    chan_try_send(ch1, 1)
    chan_try_send(ch1, 2)
    parallel {
        r_send = blocked_sender(ch1, 0)
        r_cl = delayed_closer(ch1, 0)
    }
    print(r_send)
    print(chan_recv(ch1) or -1)
    print(chan_recv(ch1) or -1)
    print(chan_recv(ch1) or -1)

    ch2 = chan_new(4)
    parallel {
        r_recv = blocked_receiver(ch2, 0)
        r_cl2 = delayed_closer(ch2, 0)
    }
    print(r_recv)
}
"""
    out, _ = build_and_run(code, sandbox=True)
    assert out.strip().splitlines() == ["0", "1", "2", "-1", "77"], f"got {out}"


def test_c2_chan_int64_min_and_invalid_caps():
    # INT64_MIN sent through channel must NOT hang chan_recv!
    code_min = """allow stdout
allow alloc

run {
    ch = chan_new(4)
    mn = (-9223372036854775807) - 1
    print(chan_send(ch, mn))
    print(chan_send(ch, 55))
    v1 = chan_recv(ch)
    v2 = chan_recv(ch)
    print(v1 == none)
    print(v2 or -1)
}
"""
    out, _ = build_and_run(code_min)
    assert out.strip().splitlines() == ["true", "true", "true", "55"], f"got {out}"

    # Invalid capacities must fail closed with trap 104
    for bad_cap in ("0", "-5", "1048577"):
        code_bad = f"""allow alloc
run {{
    ch = chan_new({bad_cap})
}}
"""
        build_and_run(code_bad, expect_rc=104)


def test_c2_chan_type_and_capability_security():
    # Missing allow alloc -> E0401
    build_expect_err("""allow stdout
run {
    ch = chan_new(4)
    print(chan_len(ch))
}
""", "E0401")

    # Wrong handle type -> E0301
    build_expect_err("""allow alloc
run {
    chan_send(42, 1)
}
""", "E0301")

    build_expect_err("""allow alloc
run {
    x = chan_len(42)
}
""", "E0301")

    # Secret passed to chan_send -> E0407
    build_expect_err("""allow alloc
run {
    ch = chan_new(4)
    s = secret_new("topsecret")
    chan_send(ch, s)
}
""", "E0407")


def test_c2_c3_five_target_cross_builds_and_shani():
    code_chan = """allow stdout
allow alloc

pure fn p(ch: Chan, n: int) int {
    for i in 0..n { chan_send(ch, i) }
    chan_close(ch)
    return n
}

pure fn c(ch: Chan, d: int) int {
    s = 0
    for true {
        v = chan_recv(ch)
        if v == none { break }
        s += v or 0
    }
    return s
}

run {
    ch = chan_new(16)
    parallel {
        a = p(ch, 10)
        b = c(ch, 0)
    }
    print(b)
}
"""
    code_sha = """use std/crypto allow alloc
allow stdout
allow alloc

run {
    b = bytes_new(3)
    bytes_push(b, 97)
    bytes_push(b, 98)
    bytes_push(b, 99)
    print(sha256_hex(b))
}
"""
    targets = ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]
    with tempfile.TemporaryDirectory(prefix="spar_c23_x_") as td:
        sc = os.path.join(td, "chan.spar")
        ss = os.path.join(td, "sha.spar")
        open(sc, "w").write(code_chan)
        open(ss, "w").write(code_sha)
        for t in targets:
            oc = os.path.join(td, f"chan_{t}")
            os_ = os.path.join(td, f"sha_{t}")
            for src, out in ((sc, oc), (ss, os_)):
                r = subprocess.run([SPAR, "build", f"--target={t}", src, "-o", out],
                                   cwd=ROOT, capture_output=True, text=True, timeout=30)
                assert r.returncode == 0, f"target={t} failed: {r.stdout}\n{r.stderr}"
                assert os.path.getsize(out) > 512

        # Verify x86_64 & windows-x86_64 emitted genuine SHA-NI + SSSE3 + SHUF_MASK + FIPS K immediates
        for t in ("x86_64", "windows-x86_64"):
            blob = open(os.path.join(td, f"sha_{t}"), "rb").read()
            assert b"\x0f\x38\xcb" in blob, f"{t}: missing SHA256RNDS2"
            assert b"\x0f\x38\xcc" in blob, f"{t}: missing SHA256MSG1"
            assert b"\x0f\x38\xcd" in blob, f"{t}: missing SHA256MSG2"
            assert b"\x0f\x38\x00" in blob, f"{t}: missing PSHUFB"
            assert b"\x0f\x3a\x0f" in blob, f"{t}: missing PALIGNR"
            assert struct.pack("<I", 0x428a2f98) in blob, f"{t}: missing K[0]"
            assert struct.pack("<I", 0x00010203) in blob, f"{t}: missing SHUF_MASK[0]"
            assert struct.pack("<I", 0x0c0d0e0f) in blob, f"{t}: missing SHUF_MASK[3]"

        # Execute native sha256 binary on current host and verify FIPS 180-4 digest!
        native_sha = os.path.join(td, f"sha_{HOST_TARGET}")
        r = subprocess.run([native_sha], cwd=ROOT, capture_output=True, text=True, timeout=15)
        assert r.returncode == 0, f"native sha failed: rc={r.returncode}"
        assert r.stdout.strip() == hashlib.sha256(b"abc").hexdigest(), f"digest mismatch: {r.stdout.strip()}"


def test_redteam_h2_chan_optional_and_fn_ptr():
    # Red-Team H2: Chan? (ty=34) or-unwrap, record field, param/return, fn pointer returning Chan, and spar doc
    code = """allow stdout
allow alloc

record Box {
    ch: Chan?
}

fn make_chan(cap: int) Chan {
    return chan_new(cap)
}

fn unwrap_chan(opt: Chan?, fallback: Chan) Chan {
    return opt or fallback
}

fn maybe_chan(flag: bool, c: Chan) Chan? {
    if flag { return c }
    return none
}

run {
    f: fn(int) Chan = make_chan
    c1 = f(4)
    c2 = chan_new(4)
    b_none = Box(ch: none)
    b_some = Box(ch: c1)

    u1 = unwrap_chan(b_none.ch, c2)
    u2 = unwrap_chan(b_some.ch, c2)
    u3 = maybe_chan(false, c1) or c2
    u4 = maybe_chan(true, c1) or c2

    chan_try_send(u1, 111)
    chan_try_send(u2, 222)
    chan_try_send(u3, 333)
    chan_try_send(u4, 444)

    print(chan_try_recv(c2) or -1)
    print(chan_try_recv(c2) or -1)
    print(chan_try_recv(c1) or -1)
    print(chan_try_recv(c1) or -1)
}
"""
    out, _ = build_and_run(code)
    assert out.strip().splitlines() == ["111", "333", "222", "444"], f"got {out}"

    # Verify spar doc renders Chan? properly (not "int")
    with tempfile.TemporaryDirectory(prefix="spar_doc_ch_") as td:
        src = os.path.join(td, "d.spar")
        open(src, "w").write(code)
        r = subprocess.run([SPAR, "doc", "--md", src], cwd=ROOT, capture_output=True, text=True, timeout=15)
        assert r.returncode == 0, r.stderr
        assert "Chan?" in r.stdout, f"spar doc missing Chan?: {r.stdout}"


def main():
    print(f"=== Project Turbo Part 2 (Wave C) Concurrency & SHA-NI Suite ({HOST_TARGET}) ===")
    run_case("C1: persistent worker pool 500x 4-way parallel{} (normal + sandbox)", test_c1_persistent_pool_parallel_and_sandbox)
    run_case("C1: nested parallel{} 40-task overflow clone fallback (sandbox)", test_c1_nested_parallel_and_overflow_fallback)
    run_case("C1: par_map + Tensor @ persistent pool reuse (sandbox)", test_c1_par_map_and_tensor_matmul_pool_reuse)
    run_case("C2: Chan exact cap=1 and non-pow2 cap=3 (sandbox)", test_c2_chan_exact_cap_1_and_non_pow2)
    run_case("C2: Chan SPSC 100K msgs + linearizable close drain (normal + sandbox)", test_c2_chan_spsc_100k_and_close_drain)
    run_case("C2: Chan MPMC 4x4 200K msgs under contention (sandbox)", test_c2_chan_mpmc_4x4_contention)
    run_case("C2: Chan close wakes futex-blocked senders & receivers (sandbox)", test_c2_chan_close_wakes_blocked_senders_and_receivers)
    run_case("C2: Chan INT64_MIN no-hang & invalid cap trap 104", test_c2_chan_int64_min_and_invalid_caps)
    run_case("C2: Chan static E0401/E0301/E0407 capability & type safety", test_c2_chan_type_and_capability_security)
    run_case("C2+C3: 5-target cross-builds + x86_64 SHA-NI opcodes + native FIPS digest", test_c2_c3_five_target_cross_builds_and_shani)
    run_case("Red-Team H2: Chan? or-unwrap, record field, param/ret, fn ptr & spar doc", test_redteam_h2_chan_optional_and_fn_ptr)
    print(f"\nSUMMARY: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
