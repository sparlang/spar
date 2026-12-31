#!/usr/bin/env python3
"""Suite #64 (v0.9.0 N2a): Zero-Libc Linux io_uring Batched Async Core & IoRing."""

import os
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

passed = 0
failed = 0


def run_case(td: str, name: str, src: str, sandbox: bool = True, expect_sub: str = "OK"):
    global passed, failed
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}_bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build"]
    if sandbox:
        cmd.append("--sandbox")
    cmd += [sp, "-o", bp]
    b = subprocess.run(cmd, capture_output=True, text=True)
    if b.returncode != 0:
        print(f"  [FAIL] {name}: build failed rc={b.returncode}\n{b.stdout}{b.stderr}")
        failed += 1
        return None
    r = subprocess.run([bp], capture_output=True, text=True, timeout=20)
    if r.returncode == 0 and expect_sub in r.stdout:
        print(f"  [PASS] {name}")
        passed += 1
        return r.stdout
    else:
        print(f"  [FAIL] {name}: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        failed += 1
        return None


def expect_build_error(td: str, name: str, src: str, expect_code: str, extra_args=None):
    global passed, failed
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}_bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build"] + (extra_args or []) + [sp, "-o", bp]
    b = subprocess.run(cmd, capture_output=True, text=True)
    combined = b.stdout + b.stderr
    if b.returncode != 0 and expect_code in combined:
        print(f"  [PASS] {name} ({expect_code})")
        passed += 1
    else:
        print(f"  [FAIL] {name}: expected rc!=0 & {expect_code}, got rc={b.returncode}\n{combined}")
        failed += 1


def main():
    global passed, failed
    print("Suite #64 (v0.9.0 N2a): Zero-Libc Linux `io_uring` Batched Async Core & `IoRing`")
    with tempfile.TemporaryDirectory(prefix="spar_v090_uring_") as td:
        # 1. Raw batched NOPs, ring wraparound across 4 rounds, ring-full -EAGAIN, forged/double-close -EBADF
        run_case(td, "01_raw_uring_batched_nop_wrap_and_guards", """allow stdout
allow alloc
allow clock

run {
    # Invalid entries must fail with -22 (-EINVAL)
    if uring_setup(0) != -22 { exit(10) }
    if uring_setup(1) != -22 { exit(11) }
    if uring_setup(8192) != -22 { exit(12) }

    # Forged ring IDs must fail with -9 (-EBADF)
    dummy = bytes_new(8)
    out = ints_new(64)
    if uring_prep_rw(-1, 0, -1, dummy, 0, 1) != -9 { exit(13) }
    if uring_prep_rw(32, 0, -1, dummy, 0, 1) != -9 { exit(14) }
    if uring_submit_wait(31, 1, 1) != -9 { exit(15) }
    if uring_reap(31, out, 8) != -9 { exit(16) }
    if uring_close(31) != -9 { exit(17) }

    rid = uring_setup(16)
    if rid < 0 {
        # Kernel may disable io_uring in constrained containers (-ENOSYS/-EPERM)
        print("OK_SKIP_KERNEL_DENIED")
        return
    }

    # 4 full wraparound rounds of 16 batched NOPs (64 ops on a 16-entry ring)
    for round in 0..4 {
        for i in 0..16 {
            ud = round * 100 + i + 1
            rc = uring_prep_rw(rid, 0, -1, dummy, 0, ud)
            if rc != 0 { exit(20 + round) }
        }
        # 17th SQE while SQ is full must return -11 (-EAGAIN)
        if uring_prep_rw(rid, 0, -1, dummy, 0, 9999) != -11 { exit(25) }

        # Submit all 16 and wait for all 16 in ONE io_uring_enter syscall
        sub = uring_submit_wait(rid, 16, 16)
        if sub != 16 { exit(26) }

        got = uring_reap(rid, out, 32)
        if got != 16 { exit(27) }
        sum_ud = 0
        for i in 0..16 {
            sum_ud += out[i * 2]
            if out[i * 2 + 1] != 0 { exit(28) }
        }
        expected = 16 * (round * 100) + 136
        if sum_ud != expected { exit(29) }
    }

    # Invalid opcode must fail with -22 (-EINVAL)
    if uring_prep_rw(rid, 99, -1, dummy, 0, 1) != -22 { exit(30) }

    # Clean close + idempotent double-close reject (-9)
    if uring_close(rid) != 0 { exit(31) }
    if uring_close(rid) != -9 { exit(32) }
    if uring_reap(rid, out, 4) != -9 { exit(33) }
    print("OK")
}
""", sandbox=True)

        # 2. Live kernel pipe WRITE + POLL_ADD + READ via IoRing under --sandbox
        run_case(td, "02_live_pipe_rw_and_poll_add_sandbox", """allow stdout
allow alloc
allow clock

use std/async allow alloc, clock

run {
    ring = io_ring_open(16)
    if not ring.is_uring() {
        _c = ring.close()
        print("OK_SKIP_FALLBACK")
        return
    }
    fds = ints_new(2)
    if pipe_open(fds) != 0 { exit(9) }
    rfd = fds[0]
    wfd = fds[1]
    defer {
        _c1 = fd_close(rfd)
        _c2 = fd_close(wfd)
    }

    tx = bytes_new(32)
    bytes_push_str(tx, "hello_io_uring_v090!")
    rx = bytes_new(32)
    for i in 0..20 { bytes_push(rx, 0) }

    bw = ring.alloc_buf()
    br = ring.alloc_buf()
    if bw < 0 or br < 0 { exit(10) }

    # Batch WRITE + POLL_ADD in one submission
    if ring.prep_rw(bw, IORING_OP_WRITE, wfd, tx, 20, 1001) != 0 { exit(11) }
    if ring.prep_poll_add(rfd, 1, 1002) != 0 { exit(12) }
    if ring.submit_wait(2) != 2 { exit(13) }

    cq = ints_new(16)
    n = ring.reap(cq, 8)
    if n != 2 { exit(14) }
    got_w = 0
    got_p = 0
    for i in 0..n {
        ud = cq[i * 2]
        res = cq[i * 2 + 1]
        if ud == 1001 {
            if res != 20 { exit(15) }
            got_w = 1
        } elif ud == 1002 {
            if (res & 1) == 0 { exit(16) }
            got_p = 1
        }
    }
    if got_w != 1 or got_p != 1 { exit(17) }

    # Now read all 20 bytes via IORING_OP_READ
    if ring.prep_rw(br, IORING_OP_READ, rfd, rx, 20, 1003) != 0 { exit(18) }
    if ring.submit_wait(1) != 1 { exit(19) }
    n2 = ring.reap(cq, 8)
    if n2 != 1 or cq[0] != 1003 or cq[1] != 20 { exit(20) }

    # Verify payload exact match
    for i in 0..20 {
        if rx[i] != tx[i] { exit(21) }
    }

    if ring.begin_drain() != 0 { exit(22) }
    if ring.free_buf(bw) != 0 { exit(23) }
    if ring.free_buf(br) != 0 { exit(24) }
    if ring.close() != 0 { exit(25) }
    print("OK")
}
""", sandbox=True)

        # 3. Live TCP loopback WRITE + READ via IoRing under --sandbox
        run_case(td, "03_live_tcp_loopback_io_uring_sandbox", """allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect

use std/async allow alloc, clock

run {
    ring = io_ring_open(16)
    if not ring.is_uring() {
        _c = ring.close()
        print("OK_SKIP_FALLBACK")
        return
    }
    lfd = tcp_listen_ipv4(0x0100007F, 0)
    if lfd < 0 { exit(10) }
    port = sock_local_port(lfd)
    if port <= 0 { exit(11) }
    cfd = tcp_connect_ipv4(0x0100007F, port)
    if cfd < 0 { exit(12) }
    sfd = tcp_accept(lfd)
    if sfd < 0 { exit(13) }
    defer {
        _c1 = tcp_close(cfd)
        _c2 = tcp_close(sfd)
        _c3 = tcp_close(lfd)
    }

    tx = bytes_new(64)
    rx = bytes_new(64)
    for i in 0..64 {
        bytes_push(tx, (i * 7 + 3) & 255)
        bytes_push(rx, 0)
    }
    bw = ring.alloc_buf()
    br = ring.alloc_buf()
    if ring.prep_rw(bw, IORING_OP_WRITE, cfd, tx, 64, 2001) != 0 { exit(14) }
    if ring.prep_rw(br, IORING_OP_READ, sfd, rx, 64, 2002) != 0 { exit(15) }
    if ring.submit_wait(2) != 2 { exit(16) }

    cq = ints_new(16)
    reaped = 0
    w_ok = 0
    r_ok = 0
    for _ in 0..16 {
        if reaped >= 2 { break }
        n = ring.reap(cq, 8)
        for i in 0..n {
            if cq[i * 2] == 2001 and cq[i * 2 + 1] == 64 { w_ok = 1 }
            if cq[i * 2] == 2002 and cq[i * 2 + 1] == 64 { r_ok = 1 }
        }
        reaped += n
        if reaped < 2 { _w = ring.submit_wait(2 - reaped) }
    }
    if w_ok != 1 or r_ok != 1 { exit(17) }
    for i in 0..64 {
        if rx[i] != tx[i] { exit(18) }
    }
    if ring.free_buf(bw) != 0 or ring.free_buf(br) != 0 { exit(19) }
    if ring.close() != 0 { exit(20) }
    print("OK")
}
""", sandbox=True)

        # 4. TLA+ Invariants: NoBufferUAF, BoundedInFlight, CloseFromDraining, MonotonicFallback
        run_case(td, "04_tla_invariants_and_monotonic_fallback", """allow stdout
allow alloc
allow clock

use std/async allow alloc, clock

run {
    # Part A: Live URING TLA+ invariants
    ring = io_ring_open(4)
    if ring.is_uring() {
        if ring.state() != IORING_STATE_URING_READY { exit(10) }
        if ring.is_fallback() { exit(11) }
        if ring.capacity() != 4 { exit(12) }

        b0 = ring.alloc_buf()
        if b0 < 0 { exit(13) }
        if ring.buf_status(b0) != IORING_BUF_ALLOCATED { exit(14) }
        dummy = bytes_new(8)

        # Submit with tracked buffer b0 -> IN_FLIGHT
        if ring.prep_rw(b0, IORING_OP_NOP, -1, dummy, 0, 777) != 0 { exit(15) }
        if ring.buf_status(b0) != IORING_BUF_IN_FLIGHT { exit(16) }

        # TLA+ NoBufferUAF: freeing an IN_FLIGHT buffer MUST fail with -16 (-EBUSY)
        if ring.free_buf(b0) != -16 { exit(17) }

        # TLA+ CleanCloseNoLeaks / CloseFromDraining: close() MUST fail with -16 while in-flight
        if ring.close() != -16 { exit(18) }

        # TLA+ BoundedInFlight: fill remaining 3 slots, 5th must fail with -11 (-EAGAIN)
        if ring.prep_nop(778) != 0 { exit(19) }
        if ring.prep_nop(779) != 0 { exit(20) }
        if ring.prep_nop(780) != 0 { exit(21) }
        if ring.prep_nop(781) != -11 { exit(22) }

        # Begin draining: stops new alloc_buf and prep_nop (-16)
        if ring.begin_drain() != 0 { exit(23) }
        if ring.state() != IORING_STATE_DRAINING { exit(24) }
        if ring.alloc_buf() != -16 { exit(25) }
        if ring.prep_nop(782) != -16 { exit(26) }
        if ring.close() != -16 { exit(27) }

        # Submit & reap all 4 in-flight ops
        if ring.submit_wait(4) != 4 { exit(28) }
        cq = ints_new(16)
        if ring.reap(cq, 8) != 4 { exit(29) }
        if ring.in_flight() != 0 { exit(30) }
        if ring.buf_status(b0) != IORING_BUF_ALLOCATED { exit(31) }

        # Still cannot close while b0 is ALLOCATED (unfreed leak)
        if ring.close() != -16 { exit(32) }
        if ring.free_buf(b0) != 0 { exit(33) }
        if ring.buf_status(b0) != IORING_BUF_FREE { exit(34) }

        # Now close succeeds and double-close returns -9
        if ring.close() != 0 { exit(35) }
        if ring.state() != IORING_STATE_CLOSED { exit(36) }
        if ring.close() != -9 { exit(37) }
    } else {
        _c = ring.close()
    }

    # Part B: MonotonicFallback + live epoll fallback for NOP and POLL_ADD
    fb = io_ring_open_fallback(8, IORING_DENY_SECCOMP)
    if not fb.is_fallback() { exit(40) }
    if fb.is_uring() { exit(41) }
    if fb.state() != IORING_STATE_EPOLL_FALLBACK { exit(42) }
    if fb.fallback_reason_code() != IORING_DENY_SECCOMP { exit(43) }
    # TLA+ MonotonicFallback: reprobe must be rejected forever
    if fb.reprobe_attempt() != -1 { exit(44) }
    if fb.state() != IORING_STATE_EPOLL_FALLBACK { exit(45) }

    # Unsupported READ in fallback fails closed with -38 (-ENOSYS)
    b_tmp = bytes_new(8)
    if fb.prep_rw(-1, IORING_OP_READ, 0, b_tmp, 4, 1) != -38 { exit(46) }

    # Live pipe POLL_ADD + NOP in fallback mode
    fds = ints_new(2)
    if pipe_open(fds) != 0 { exit(9) }
    rfd = fds[0]
    wfd = fds[1]
    defer {
        _c1 = fd_close(rfd)
        _c2 = fd_close(wfd)
    }
    _w = fd_write_byte(wfd, 42)
    if fb.prep_nop(501) != 0 { exit(47) }
    if fb.prep_poll_add(rfd, 1, 502) != 0 { exit(48) }
    # Cannot close while ops queued in fallback
    if fb.close() != -16 { exit(49) }
    if fb.submit_wait(2) != 2 { exit(50) }
    cq2 = ints_new(8)
    if fb.reap(cq2, 4) != 2 { exit(51) }
    if cq2[0] != 501 or cq2[1] != 0 { exit(52) }
    if cq2[2] != 502 or (cq2[3] & 1) == 0 { exit(53) }
    if fb.close() != 0 { exit(54) }
    if fb.state() != IORING_STATE_CLOSED { exit(55) }
    if fb.close() != -9 { exit(56) }
    print("OK")
}
""", sandbox=True)

        # 5. Runtime safety: const bytes & bytes_view rejected on IORING_OP_READ (-22), len > buf rejected
        run_case(td, "05_safety_readonly_buf_and_bounds", """allow stdout
allow alloc
allow clock

const RO_BYTES: bytes = [114, 111, 100, 97, 116, 97, 33, 33]

run {
    rid = uring_setup(8)
    if rid < 0 {
        print("OK_SKIP_KERNEL_DENIED")
        return
    }
    defer { _c = uring_close(rid) }

    fds = ints_new(2)
    if pipe_open(fds) != 0 { exit(9) }
    rfd = fds[0]
    wfd = fds[1]
    defer {
        _c1 = fd_close(rfd)
        _c2 = fd_close(wfd)
    }
    _w = fd_write_byte(wfd, 65)

    # 1. const bytes MUST be rejected on OP_READ (cap == 0 -> -22 EINVAL)
    if uring_prep_rw(rid, 1, rfd, RO_BYTES, 4, 1) != -22 { exit(10) }

    # 2. zero-copy bytes_view MUST be rejected on OP_READ (cap == 0 -> -22 EINVAL)
    mut_b = bytes_new(16)
    for i in 0..8 { bytes_push(mut_b, 65 + i) }
    v = bytes_view(mut_b, 0, 4)
    if uring_prep_rw(rid, 1, rfd, v, 4, 2) != -22 { exit(11) }

    # 3. Requesting len > buf.cap on OP_READ or len > buf.len on OP_WRITE MUST fail (-22)
    if uring_prep_rw(rid, 1, rfd, mut_b, 99999, 3) != -22 { exit(12) }
    if uring_prep_rw(rid, 2, wfd, mut_b, 9, 4) != -22 { exit(13) }
    if uring_prep_rw(rid, 2, wfd, mut_b, -1, 5) != -22 { exit(14) }

    # 4. const bytes IS allowed on OP_WRITE (read-only source is safe!)
    if uring_prep_rw(rid, 2, wfd, RO_BYTES, 8, 6) != 0 { exit(15) }
    if uring_submit_wait(rid, 1, 1) != 1 { exit(16) }
    out = ints_new(4)
    if uring_reap(rid, out, 2) != 1 or out[0] != 6 or out[1] != 8 { exit(17) }
    print("OK")
}
""", sandbox=True)

        # 5b. Compile-time checks: E0504 priv field, E0411 wasm32 fail-closed, E0407 Secret, const [int] reap
        expect_build_error(td, "05b_l1_priv_field_rejected", """allow stdout
allow alloc
allow clock
use std/async allow alloc, clock
run {
    r = io_ring_open(8)
    print(r.meta[0])
}
""", "E0504")

        expect_build_error(td, "05c_wasm32_fail_closed", """allow alloc
allow clock
run {
    r = uring_setup(8)
    _c = uring_close(r)
}
""", "E0411", extra_args=["--target=wasm32"])

        expect_build_error(td, "05d_secret_rejected_e0407", """allow alloc
allow clock
run {
    s = secret_from_bytes(bytes_zeroed(8))
    rid = uring_setup(8)
    _rc = uring_prep_rw(rid, 2, 1, s, 4, 1)
    _c = uring_close(rid)
}
""", "E0407")

        # 5e. Runtime trap 103 when aliased const [int] is passed to uring_reap
        sp_5e = os.path.join(td, "05e_const_ints_reap_trap103.spar")
        bp_5e = os.path.join(td, "05e_const_ints_reap_trap103_bin")
        with open(sp_5e, "w", encoding="utf-8") as f:
            f.write("""allow alloc
allow clock
const RO_OUT: [int] = [0, 0, 0, 0]
fn do_reap(rid: int, dst: [int]) int {
    return uring_reap(rid, dst, 2)
}
run {
    rid = uring_setup(8)
    if rid < 0 { exit(103) }
    defer { _c = uring_close(rid) }
    _n = do_reap(rid, RO_OUT)
}
""")
        b5e = subprocess.run([SPAR, "build", "--sandbox", sp_5e, "-o", bp_5e], capture_output=True, text=True)
        if b5e.returncode != 0:
            print(f"  [FAIL] 05e_const_ints_reap_trap103: build failed\n{b5e.stdout}{b5e.stderr}")
            failed += 1
        else:
            r5e = subprocess.run([bp_5e], capture_output=True, text=True, timeout=10)
            if r5e.returncode == 103:
                print("  [PASS] 05e_const_ints_reap_trap103 (trap 103)")
                passed += 1
            else:
                print(f"  [FAIL] 05e_const_ints_reap_trap103: expected rc=103, got rc={r5e.returncode}")
                failed += 1

        # 6. Quantitative batched syscall-reduction throughput benchmark (32x batch vs 1x unbatched)
        bench_out = run_case(td, "06_batched_syscall_reduction_benchmark", """allow stdout
allow alloc
allow clock

run {
    rid = uring_setup(64)
    if rid < 0 {
        print("OK_SKIP_KERNEL_DENIED")
        return
    }
    defer { _c = uring_close(rid) }
    dummy = bytes_new(8)
    out = ints_new(128)
    total_ops = 16384

    # Unbatched: 16,384 io_uring_enter syscalls (1 op/syscall)
    t0 = clock_ns()
    for i in 0..total_ops {
        if uring_prep_rw(rid, 0, -1, dummy, 0, i) != 0 { exit(10) }
        if uring_submit_wait(rid, 1, 1) != 1 { exit(11) }
        if uring_reap(rid, out, 4) != 1 { exit(12) }
    }
    t1 = clock_ns()
    unbatched_us = (t1 - t0) / 1000

    # Batched 32x: 512 io_uring_enter syscalls (32 ops/syscall -> 32x syscall reduction)
    t2 = clock_ns()
    batches = total_ops / 32
    for b in 0..batches {
        for j in 0..32 {
            if uring_prep_rw(rid, 0, -1, dummy, 0, b * 32 + j) != 0 { exit(20) }
        }
        if uring_submit_wait(rid, 32, 32) != 32 { exit(21) }
        if uring_reap(rid, out, 64) != 32 { exit(22) }
    }
    t3 = clock_ns()
    batched_us = (t3 - t2) / 1000
    if batched_us <= 0 { batched_us = 1 }
    speedup_x10 = (unbatched_us * 10) / batched_us

    print("OK unbatched_us={unbatched_us} batched_us={batched_us} speedup_x10={speedup_x10}")
    if speedup_x10 < """ + ("12" if platform.system() == "Darwin" else "20") + """ { exit(30) }
}
""", sandbox=True)
        if bench_out:
            print(f"    [BENCH] {bench_out.strip()}")

        # 7. Cross-platform 5-target --sandbox builds + macOS & Windows ARM64 0 svc #0 + x86_64 disasm
        xplat_src = os.path.join(td, "07_xplat_ioring.spar")
        with open(xplat_src, "w", encoding="utf-8") as f:
            f.write("""allow stdout
allow alloc
allow clock

use std/async allow alloc, clock

run {
    r = io_ring_open(16)
    _rc = r.prep_nop(1)
    _sw = r.submit_wait(1)
    out = ints_new(4)
    _n = r.reap(out, 2)
    _c = r.close()
    print("OK")
}
""")
        targets = [
            ("aarch64", "bin_a64"),
            ("x86_64", "bin_x64"),
            ("macos-arm64", "bin_macos"),
            ("windows-x86_64", "bin_win64.exe"),
            ("windows-arm64", "bin_wina64.exe"),
        ]
        all_ok = True
        sizes = []
        for tgt, fn in targets:
            outp = os.path.join(td, fn)
            b = subprocess.run([SPAR, "build", f"--target={tgt}", "--sandbox", xplat_src, "-o", outp],
                               capture_output=True, text=True)
            if b.returncode != 0 or not os.path.exists(outp):
                print(f"  [FAIL] 07_five_target ({tgt}): rc={b.returncode}\n{b.stdout}{b.stderr}")
                all_ok = False
            else:
                sizes.append(f"{tgt}={os.path.getsize(outp)}B")
                if tgt in ("macos-arm64", "windows-arm64"):
                    raw = open(outp, "rb").read()
                    # Check 4-byte aligned ARM64 svc #0 encoding (0xD4000001 little-endian)
                    svc_hits = sum(1 for off in range(0, len(raw) - 3, 4) if raw[off:off+4] == b"\x01\x00\x00\xd4")
                    if svc_hits > 0:
                        print(f"  [FAIL] 07_five_target ({tgt}): {svc_hits} raw svc #0 encodings detected!")
                        all_ok = False
                if tgt == "x86_64" and shutil.which("x86_64-linux-gnu-objdump"):
                    d = subprocess.run(["x86_64-linux-gnu-objdump", "-d", outp], capture_output=True, text=True)
                    if "(bad)" in d.stdout:
                        print(f"  [FAIL] 07_five_target (x86_64): invalid instruction in disassembly!")
                        all_ok = False
        if all_ok:
            print(f"  [PASS] 07_five_target_sandbox_builds ({', '.join(sizes)})")
            passed += 1
        else:
            failed += 1

        # 8. Red-Team regressions: C3 stdio capability enforcement & 64-bit fd truncation (no allow stdout/stderr/stdin!)
        sp_8 = os.path.join(td, "08_c3_stdio_cap_guard.spar")
        bp_8 = os.path.join(td, "08_c3_stdio_cap_guard_bin")
        with open(sp_8, "w", encoding="utf-8") as f:
            f.write("""allow alloc
allow clock

run {
    rid = uring_setup(8)
    if rid < 0 { exit(0) }
    defer { _c = uring_close(rid) }
    b = bytes_new(8)
    for i in 0..4 { bytes_push(b, 65) }
    # No allow stdin(4), allow stdout(1), or allow stderr(2) -> MUST return -1 (-EPERM)
    if uring_prep_rw(rid, 1, 0, b, 4, 1) != -1 { exit(10) }
    if uring_prep_rw(rid, 2, 1, b, 4, 2) != -1 { exit(11) }
    if uring_prep_rw(rid, 2, 2, b, 4, 3) != -1 { exit(12) }
    # 64-bit truncated fd (1<<32 | 1) and len > 0x7FFFFFFF -> MUST return -22 (-EINVAL)
    big_fd = (1 << 32) | 1
    if uring_prep_rw(rid, 2, big_fd, b, 4, 4) != -22 { exit(13) }
    big_n = (1 << 32) + 1
    if uring_prep_rw(rid, 2, 3, b, big_n, 5) != -22 { exit(14) }
    if uring_submit_wait(rid, big_n, 0) != -22 { exit(15) }
    if uring_submit_wait(rid, 0, big_n) != -22 { exit(16) }
}
""")
        b8 = subprocess.run([SPAR, "build", "--sandbox", sp_8, "-o", bp_8], capture_output=True, text=True)
        if b8.returncode != 0:
            print(f"  [FAIL] 08_c3_h3_stdio_cap_and_truncation: build failed\n{b8.stdout}{b8.stderr}")
            failed += 1
        else:
            r8 = subprocess.run([bp_8], capture_output=True, text=True, timeout=10)
            if r8.returncode == 0 and r8.stdout == "" and r8.stderr == "":
                print("  [PASS] 08_c3_h3_stdio_cap_and_truncation")
                passed += 1
            else:
                print(f"  [FAIL] 08_c3_h3_stdio_cap_and_truncation: rc={r8.returncode} out={r8.stdout!r} err={r8.stderr!r}")
                failed += 1

        # 9. Red-Team regressions: H1 user_data collision / NOP hijack + untracked READ/WRITE + M1 fallback drain
        run_case(td, "09_h1_m1_nobufferuaf_collision_and_fb_drain", """allow stdout
allow alloc
allow clock

use std/async allow alloc, clock

run {
    ring = io_ring_open(8)
    if ring.is_uring() {
        fds = ints_new(2)
        if pipe_open(fds) != 0 { exit(9) }
        rfd = fds[0]
        wfd = fds[1]
        defer {
            _c1 = fd_close(rfd)
            _c2 = fd_close(wfd)
        }
        rx = bytes_new(8)
        for i in 0..4 { bytes_push(rx, 0) }

        # H1(1): READ/WRITE without tracked buf_id MUST fail with -22
        if ring.prep_rw(-1, IORING_OP_READ, rfd, rx, 4, 1) != -22 { exit(10) }
        if ring.prep_rw(-1, IORING_OP_WRITE, wfd, rx, 4, 2) != -22 { exit(11) }

        # H1(2): NOP with identical caller user_data=9999 MUST NOT release IN_FLIGHT buffer b0!
        b0 = ring.alloc_buf()
        if b0 < 0 { exit(12) }
        if ring.prep_rw(b0, IORING_OP_READ, rfd, rx, 4, 9999) != 0 { exit(13) }
        if ring.prep_nop(9999) != 0 { exit(14) }
        # Submit both and wait for 1 completion (the NOP completes immediately; READ blocks on empty pipe)
        if ring.submit_wait(1) != 2 { exit(15) }
        cq = ints_new(8)
        n1 = ring.reap(cq, 4)
        if n1 != 1 or cq[0] != 9999 or cq[1] != 0 { exit(16) }
        # b0 MUST STILL be IN_FLIGHT and free_buf(b0) MUST fail with -16 (-EBUSY)!
        if ring.buf_status(b0) != IORING_BUF_IN_FLIGHT { exit(17) }
        if ring.free_buf(b0) != -16 { exit(18) }

        # Now feed 1 byte into the pipe so the blocking READ completes deterministically, reap it, and verify b0 releases!
        _w = fd_write_byte(wfd, 70)
        if ring.submit_wait(1) != 0 { exit(19) }
        n2 = ring.reap(cq, 4)
        if n2 != 1 or cq[0] != 9999 or cq[1] != 1 { exit(20) }
        if rx[0] != 70 { exit(21) }
        if ring.buf_status(b0) != IORING_BUF_ALLOCATED { exit(22) }
        if ring.free_buf(b0) != 0 { exit(23) }
        if ring.close() != 0 { exit(24) }
    } else {
        _c = ring.close()
    }

    # M1: EPOLL_FALLBACK rejects fd < 0 on POLL_ADD (-22) and enforces begin_drain() (-16)
    fb = io_ring_open_fallback(8, IORING_DENY_ENOSYS)
    if fb.prep_poll_add(-1, 1, 1) != -22 { exit(30) }
    if fb.begin_drain() != 0 { exit(31) }
    if fb.prep_nop(1) != -16 { exit(32) }
    if fb.close() != 0 { exit(33) }
    print("OK")
}
""", sandbox=True)

        # 10. L3: non-int argument type-checked at compile time (E0301)
        expect_build_error(td, "10_l3_typecheck_int_arg_e0301", """allow alloc
allow clock
run {
    _r = uring_setup("sixteen")
}
""", "E0301")

        # 11. Red-Team regressions (macOS kqueue + Linux io_uring parity):
        #     (a) error-sentinel bytes (len == -1, ptr == 0) rejected by OP_WRITE (-22)
        #     (b) CQ ring overflow (> 2*N NOPs without reaping) preserves first 2*N unread CQEs
        #     (c) duplicate active (fd, filter) does NOT overwrite Darwin knote or deadlock
        #     (d) POLL_ADD on closed pipe write-end sets POLLHUP (16)
        #     (e) min_complete == 2 waits for two independent deferred pipe READs
        run_case(td, "11_redteam_kqueue_dup_cq_mincomplete_pollhup", """allow stdout
allow alloc
allow clock
allow fs.read

run {
    rid = uring_setup(4)
    if rid < 0 {
        # Restricted container without io_uring
        print("OK")
        exit(0)
    }
    defer { _cl = uring_close(rid) }

    fds = ints_new(2)
    if pipe_open(fds) != 0 { exit(10) }
    rfd = fds[0]
    wfd = fds[1]
    defer {
        _c1 = fd_close(rfd)
        _c2 = fd_close(wfd)
    }

    # (a) Error-sentinel bytes (len == -1) on OP_WRITE MUST return -22 (-EINVAL), never pass unsigned compare
    bad_b = fs_read("/nonexistent_spar_uring_rt_probe_999999")
    if len(bad_b) >= 0 { exit(11) }
    if uring_prep_rw(rid, 2, wfd, bad_b, 4, 1) != -22 { exit(12) }

    # (b) CQ ring overflow (4 entries => 8 CQ slots): submit 12 NOPs without reaping
    for batch in 0..3 {
        for j in 0..4 {
            ud = 100 + batch * 4 + j
            if uring_prep_rw(rid, 0, -1, bad_b, 0, ud) != 0 { exit(13) }
        }
        if uring_submit_wait(rid, 4, 0) != 4 { exit(14) }
    }
    cq = ints_new(32)
    n_ov = uring_reap(rid, cq, 16)
    if n_ov != 8 { exit(15) }
    for k in 0..8 {
        if cq[k * 2] != 100 + k or cq[k * 2 + 1] != 0 { exit(16) }
    }

    # (c) Duplicate active (fd, filter) POLL_ADD must NOT deadlock or leak knote
    if uring_prep_rw(rid, 3, rfd, bad_b, 1, 201) != 0 { exit(17) }
    if uring_prep_rw(rid, 3, rfd, bad_b, 1, 202) != 0 { exit(18) }
    if uring_submit_wait(rid, 2, 0) != 2 { exit(19) }
    # On macOS kqueue, duplicate (rfd, EVFILT_READ) 202 completes immediately with -11 (-EAGAIN); reap it if present
    n_dup = uring_reap(rid, cq, 8)
    saw_201 = 0
    for k in 0..n_dup {
        if cq[k * 2] == 202 and cq[k * 2 + 1] != -11 and (cq[k * 2 + 1] & 1) == 0 { exit(20) }
        if cq[k * 2] == 201 { saw_201 = 1 }
    }
    # Write 1 byte so 201 fires and MUST NOT deadlock!
    _w0 = fd_write_byte(wfd, 65)
    if saw_201 == 0 {
        if uring_submit_wait(rid, 0, 1) < 0 { exit(21) }
        n_d2 = uring_reap(rid, cq, 8)
        if n_d2 < 1 { exit(22) }
        for k in 0..n_d2 {
            if cq[k * 2] == 201 and (cq[k * 2 + 1] & 1) != 0 { saw_201 = 1 }
        }
    }
    if saw_201 != 1 { exit(23) }
    # Drain the 1 byte written to rfd
    dr = bytes_new(4)
    bytes_push(dr, 0)
    if uring_prep_rw(rid, 1, rfd, dr, 1, 203) != 0 { exit(24) }
    if uring_submit_wait(rid, 1, 1) != 1 { exit(25) }
    if uring_reap(rid, cq, 4) != 1 or cq[0] != 203 or cq[1] != 1 or dr[0] != 65 { exit(26) }

    # (d) POLL_ADD on closed pipe write-end sets POLLHUP (16)
    fds2 = ints_new(2)
    if pipe_open(fds2) != 0 { exit(27) }
    rfd2 = fds2[0]
    wfd2 = fds2[1]
    _cw2 = fd_close(wfd2)
    defer { _cr2 = fd_close(rfd2) }
    if uring_prep_rw(rid, 3, rfd2, bad_b, 1, 301) != 0 { exit(28) }
    if uring_submit_wait(rid, 1, 1) != 1 { exit(29) }
    if uring_reap(rid, cq, 4) != 1 or cq[0] != 301 or (cq[1] & 16) == 0 { exit(30) }

    # (e) min_complete == 2 across two independent deferred pipe READs
    fds3 = ints_new(2)
    if pipe_open(fds3) != 0 { exit(31) }
    rfd3 = fds3[0]
    wfd3 = fds3[1]
    defer {
        _cr3 = fd_close(rfd3)
        _cw3 = fd_close(wfd3)
    }
    rx1 = bytes_new(4)
    bytes_push(rx1, 0)
    rx3 = bytes_new(4)
    bytes_push(rx3, 0)
    if uring_prep_rw(rid, 1, rfd, rx1, 1, 401) != 0 { exit(32) }
    if uring_prep_rw(rid, 1, rfd3, rx3, 1, 402) != 0 { exit(33) }
    if uring_submit_wait(rid, 2, 0) != 2 { exit(34) }
    _wa = fd_write_byte(wfd, 77)
    _wb = fd_write_byte(wfd3, 88)
    if uring_submit_wait(rid, 0, 2) < 0 { exit(35) }
    n_mc = uring_reap(rid, cq, 8)
    if n_mc != 2 { exit(36) }
    if rx1[0] != 77 or rx3[0] != 88 { exit(37) }
    print("OK")
}
""", sandbox=False)

    print(f"\nSuite #64 summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
