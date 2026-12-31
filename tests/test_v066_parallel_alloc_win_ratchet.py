#!/usr/bin/env python3
"""SparLang v0.6.6 — Parallel Alloc (ISSUE-047), Windows Ratchet (ISSUE-056 Pt 2),
PE32+ 16 MB Stack Reserve & bytes_clear(b) Regression Suite (Suite #38).
"""

import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

sys.path.insert(0, TESTS_DIR)
from test_windows_pe64 import verify_pe64_binary as validate_pe64
from test_windows_arm64 import verify_pe64_arm64_binary as validate_pe64_arm64

PASS = 0
FAIL = 0


def ok(msg):
    global PASS
    PASS += 1
    print(f"  [PASS] {msg}")


def fail(msg):
    global FAIL
    FAIL += 1
    print(f"  [FAIL] {msg}")


def run(cmd, timeout=30):
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)


def build_and_run(td, name, src, sandbox=False, target=None):
    p = os.path.join(td, f"{name}.spar")
    b = os.path.join(td, f"{name}.bin")
    with open(p, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build"]
    if sandbox:
        cmd.append("--sandbox")
    if target:
        cmd.append(f"--target={target}")
    cmd.extend([p, "-o", b])
    rb = run(cmd)
    if rb.returncode != 0:
        return rb.returncode, rb.stdout, rb.stderr, b
    if target is not None:
        return 0, "", "", b
    rr = run([b])
    return rr.returncode, rr.stdout, rr.stderr, b


def check_diag(td, name, src, expect_code, target=None):
    p = os.path.join(td, f"{name}.spar")
    with open(p, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "check", "--strict"]
    if target:
        cmd.append(f"--target={target}")
    cmd.append(p)
    r = run(cmd)
    combined = r.stdout + "\n" + r.stderr
    return r.returncode != 0 and expect_code in combined, combined


def parse_pe_stack_and_bss(data):
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    coff_off = e_lfanew + 4
    num_sections = struct.unpack_from("<H", data, coff_off + 2)[0]
    opt_sz = struct.unpack_from("<H", data, coff_off + 16)[0]
    opt_off = coff_off + 20
    stack_reserve = struct.unpack_from("<Q", data, opt_off + 72)[0]
    stack_commit = struct.unpack_from("<Q", data, opt_off + 80)[0]
    sect_off = opt_off + opt_sz
    bss_vsz = 0
    for i in range(num_sections):
        sh = sect_off + i * 40
        sname = data[sh : sh + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsz = struct.unpack_from("<I", data, sh + 8)[0]
        if sname == ".bss":
            bss_vsz = vsz
    return stack_reserve, stack_commit, bss_vsz


def main():
    td = tempfile.mkdtemp(prefix="spar_v066_")
    try:
        # ------------------------------------------------------------------
        # 1. Item #1: Windows PE32+ 16 MB SizeOfStackReserve + expr_depth >= 96
        # ------------------------------------------------------------------
        hello_src = 'allow stdout\nrun {\n    print("hello")\n}\n'
        for tgt, exp_sz, validator in [
            ("windows-x86_64", 2048, validate_pe64),
            ("windows-arm64", 2560, validate_pe64_arm64),
        ]:
            rc, _, err, binp = build_and_run(td, f"hello_{tgt}", hello_src, target=tgt)
            if rc != 0:
                fail(f"PE32+ hello build failed on {tgt}: {err}")
            else:
                data = open(binp, "rb").read()
                res = validator(data)
                sres, scom, _ = parse_pe_stack_and_bss(data)
                if len(data) == exp_sz and sres == 0x1000000 and scom == 0x10000:
                    ok(f"PE32+ {tgt} hello.exe={len(data)} B, SizeOfStackReserve=0x{sres:x} (16 MB), Commit=0x{scom:x}, disasm OK")
                else:
                    fail(f"PE32+ {tgt} header mismatch: sz={len(data)} (exp {exp_sz}), res=0x{sres:x}, com=0x{scom:x}, val={res}")

        # expr_depth: 80 OK; 140 & 300 -> clean E0109 on both AArch64 and x86_64
        deep_80 = "allow stdout\nrun {\n    x = " + "(" * 80 + "42" + ")" * 80 + "\n    print(\"{x}\")\n}\n"
        rc, out, err, _ = build_and_run(td, "deep_80", deep_80, sandbox=True)
        if rc == 0 and out.strip() == "42":
            ok("expr_depth=80 nested parens compiles & runs cleanly (--sandbox)")
        else:
            fail(f"expr_depth=80 failed: rc={rc} out={out!r} err={err!r}")

        for depth in (140, 300):
            deep_src = "allow stdout\nrun {\n    x = " + "(" * depth + "1" + ")" * depth + "\n    print(\"{x}\")\n}\n"
            for tgt in (None, "x86_64"):
                tlabel = tgt or "aarch64"
                matched, comb = check_diag(td, f"deep_{depth}_{tlabel}", deep_src, "E0109", target=tgt)
                if matched:
                    ok(f"expr_depth={depth} rejected cleanly with E0109 on {tlabel} (0 crash)")
                else:
                    fail(f"expr_depth={depth} on {tlabel} did not emit E0109: {comb[:200]}")

        # ------------------------------------------------------------------
        # 2. Item #2 (ISSUE-047): Multi-core allow alloc inside parallel {}
        # ------------------------------------------------------------------
        # 2a. Multi-core std/bigint + >10,000 BigInt record returns (proves B10 heap return safety!)
        par_bigint_src = """allow stdout
allow alloc
use std/bigint allow alloc

fn worker_pow(base_s: str, exp_n: int, mod_s: str, iters: int) BigInt {
    b = bigint_from_str(base_s) or bigint_from_int(0)
    m = bigint_from_str(mod_s) or bigint_from_int(1)
    acc = bigint_from_int(0)
    one = bigint_from_int(1)
    for i in 0..iters {
        acc = bigint_add(acc, one)
    }
    p = bigint_mod_pow(b, bigint_from_int(exp_n), m) or bigint_from_int(0)
    return bigint_add(p, acc)
}

run {
    parallel {
        r0 = worker_pow("12345678901234567890", 17, "1000000000000000000000007", 3000)
        r1 = worker_pow("98765432109876543210", 19, "1000000000000000000000007", 3000)
        r2 = worker_pow("55555555555555555555", 23, "1000000000000000000000007", 3000)
        r3 = worker_pow("31415926535897932384", 29, "1000000000000000000000007", 3000)
    }
    s0 = bigint_to_str(r0)
    s1 = bigint_to_str(r1)
    s2 = bigint_to_str(r2)
    s3 = bigint_to_str(r3)
    print("{s0}|{s1}|{s2}|{s3}")
}
"""
        # Expected values computed in Python
        mod_v = 1000000000000000000000007
        exp_bi = "|".join([
            str(pow(12345678901234567890, 17, mod_v) + 3000),
            str(pow(98765432109876543210, 19, mod_v) + 3000),
            str(pow(55555555555555555555, 23, mod_v) + 3000),
            str(pow(31415926535897932384, 29, mod_v) + 3000),
        ])
        for sb in (False, True):
            rc, out, err, _ = build_and_run(td, f"par_bigint_{sb}", par_bigint_src, sandbox=sb)
            if rc == 0 and out.strip() == exp_bi:
                ok(f"ISSUE-047: 4-way parallel {{}} std/bigint + 12,000 BigInt record returns exact (sandbox={sb})")
            else:
                fail(f"ISSUE-047 parallel bigint (sandbox={sb}) failed: rc={rc} out={out!r} exp={exp_bi!r} err={err!r}")

        # 2b. Forward-declared allow alloc fn + std/crypto sha256_bytes inside parallel {}
        par_fwd_src = """allow stdout
allow alloc
use std/crypto allow alloc

run {
    parallel {
        a = fwd_hash("alpha")
        b = fwd_hash("beta")
        c = fwd_hash("gamma")
    }
    print("{a}|{b}|{c}")
}

fn fwd_hash(s: str) str {
    buf = bytes_new(32)
    bytes_push_str(buf, s)
    bytes_push_str(buf, ":v066")
    return sha256_hex(str_slice(buf, 0, len(buf)))
}
"""
        import hashlib
        exp_h = "|".join([
            hashlib.sha256(b"alpha:v066").hexdigest(),
            hashlib.sha256(b"beta:v066").hexdigest(),
            hashlib.sha256(b"gamma:v066").hexdigest(),
        ])
        rc, out, err, _ = build_and_run(td, "par_fwd_crypto", par_fwd_src, sandbox=True)
        if rc == 0 and out.strip() == exp_h:
            ok("ISSUE-047: forward-declared allow alloc fn + std/crypto sha256_hex in parallel {} exact (--sandbox)")
        else:
            fail(f"ISSUE-047 fwd crypto failed: rc={rc} out={out!r} exp={exp_h!r} err={err!r}")

        # 2c. 5-target cross-compile + disassembly of parallel {} std/bigint
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            rc, _, err, binp = build_and_run(td, f"par_bi_{tgt}", par_bigint_src, target=tgt)
            if rc != 0:
                fail(f"ISSUE-047 5-target build failed on {tgt}: {err}")
                continue
            data = open(binp, "rb").read()
            if tgt == "windows-x86_64":
                validate_pe64(data)
            elif tgt == "windows-arm64":
                validate_pe64_arm64(data)
            ok(f"ISSUE-047 parallel {{}} std/bigint cross-compiled & verified for {tgt} ({len(data)} B)")

        # 2d. All 10 negative safety guards on BOTH AArch64 and x86_64
        neg_cases = [
            ("e0401_missing_alloc", "allow stdout\nfn mk(n: int) int { b = bytes_new(n); return len(b) }\nrun {\n    parallel {\n        a = mk(8)\n        b = mk(16)\n    }\n    print(\"{a} {b}\")\n}\n", "E0401"),
            ("e0402_pure_fn_par_alloc", "allow stdout\nallow alloc\nfn mk(n: int) int { b = bytes_new(n); return len(b) }\npure fn bad() int {\n    parallel {\n        a = mk(8)\n        b = mk(16)\n    }\n    return a + b\n}\nrun { print(\"{bad()}\") }\n", "E0402"),
            ("e0503_direct_arena", "allow stdout\nallow alloc\nfn use_ar(n: int) int {\n    arena 4096 {\n        b = bytes_new(n)\n        return len(b)\n    }\n}\nrun {\n    parallel {\n        a = use_ar(8)\n        b = use_ar(8)\n    }\n    print(\"{a} {b}\")\n}\n", "E0503"),
            ("e0503_transitive_fwd_arena", "allow stdout\nallow alloc\nrun {\n    parallel {\n        a = f1(8)\n        b = f1(8)\n    }\n    print(\"{a} {b}\")\n}\nfn f1(n: int) int { return f2(n) }\nfn f2(n: int) int {\n    arena 4096 {\n        b = bytes_new(n)\n        return len(b)\n    }\n}\n", "E0503"),
            ("e0503_arena_used", "allow stdout\nallow alloc\nfn au(n: int) int { return arena_used() + n }\nrun {\n    parallel {\n        a = au(1)\n        b = au(2)\n    }\n    print(\"{a} {b}\")\n}\n", "E0503"),
            ("e0503_transitive_arena_calls_par_alloc", "allow stdout\nallow alloc\nfn mk_sq(x: int) int { b = bytes_new(16); return x * x + len(b) }\nfn run_p(n: int) int {\n    parallel {\n        a = mk_sq(n)\n        b = mk_sq(n + 1)\n    }\n    return a + b\n}\nrun {\n    arena 4096 {\n        v = run_p(5)\n        print(\"{v}\")\n    }\n}\n", "E0503"),
            ("e0503_transitive_fwd_stdout", "allow stdout\nallow alloc\nrun {\n    parallel {\n        a = g1(1)\n        b = g1(2)\n    }\n    print(\"{a} {b}\")\n}\nfn g1(n: int) int { return g2(n) }\nfn g2(n: int) int { print(\"{n}\"); return n }\n", "E0503"),
            ("e0503_transitive_arg_count", "allow stdout\nfn ac(n: int) int { return arg_count() + n }\nrun {\n    parallel {\n        a = ac(1)\n        b = ac(2)\n    }\n    print(\"{a} {b}\")\n}\n", "E0503"),
            ("e0503_spawn_result", "allow stdout\nallow alloc\nfn mk_res(n: int) int ! str { return ok(n + 1) }\nrun {\n    parallel {\n        a = 1\n        b = mk_res(2)\n    }\n    print(\"{a}\")\n}\n", "E0503"),
            ("e0503_branch0_result", "allow stdout\nallow alloc\nfn mk_res(n: int) int ! str { return ok(n + 1) }\nrun {\n    parallel {\n        a = mk_res(1)\n        b = 2\n    }\n    print(\"{b}\")\n}\n", "E0503"),
            ("e0503_method_impure_par", "allow stdout\nrecord R {\n    x: int\n    fn say() int { print(\"{x}\"); return x }\n}\nrun {\n    r = R(x: 7)\n    parallel {\n        a = r.say()\n        b = 1\n    }\n    print(\"{a} {b}\")\n}\n", "E0503"),
            ("e0503_method_par_alloc_in_arena", "allow stdout\nallow alloc\nfn mk_sq(n: int) int { b = bytes_new(8); return n * n + len(b) }\nrecord R {\n    x: int\n    fn do_p() int {\n        parallel {\n            a = mk_sq(x)\n            b = mk_sq(x + 1)\n        }\n        return a + b\n    }\n}\nrun {\n    r = R(x: 3)\n    arena 4096 {\n        v = r.do_p()\n        print(\"{v}\")\n    }\n}\n", "E0503"),
            ("e0503_fwd_par_alloc_in_arena", "allow stdout\nallow alloc\nrun {\n    arena 4096 {\n        v = run_fp(4)\n        print(\"{v}\")\n    }\n}\nfn run_fp(n: int) int {\n    parallel {\n        a = mk_fp(n)\n        b = mk_fp(n + 1)\n    }\n    return a + b\n}\nfn mk_fp(n: int) int { b = bytes_new(8); return n + len(b) }\n", "E0503"),
            ("e0405_fwd_par_map_parallel", "allow stdout\nallow alloc\nrun {\n    xs = [1, 2, 3, 4]\n    ys = par_map(xs, fwd_par)\n    print(\"{len(ys)}\")\n}\npure fn sq(n: int) int { return n * n }\npure fn fwd_par(n: int) int {\n    parallel {\n        a = sq(n)\n        b = sq(n + 1)\n    }\n    return a + b\n}\n", "E0405"),
            ("e0503_tensor_set", "allow stdout\nallow alloc\nfn mutate_t(t: Tensor) int {\n    tensor_set(t, 0, 0, 1.0)\n    return 1\n}\nrun {\n    t = tensor_zeros(2, 2)\n    parallel {\n        a = mutate_t(t)\n        b = mutate_t(t)\n    }\n    print(\"{a} {b}\")\n}\n", "E0503"),
        ]
        for cname, csrc, exp_err in neg_cases:
            for tgt in (None, "x86_64"):
                tlabel = tgt or "aarch64"
                matched, comb = check_diag(td, f"{cname}_{tlabel}", csrc, exp_err, target=tgt)
                if matched:
                    ok(f"ISSUE-047 guard {cname} emits {exp_err} on {tlabel}")
                else:
                    fail(f"ISSUE-047 guard {cname} on {tlabel} missed {exp_err}: {comb[:200]}")

        # ------------------------------------------------------------------
        # 3. Item #3 (ISSUE-056 Pt 2): Windows runtime sandbox_restrict_read
        # ------------------------------------------------------------------
        win_ratchet_src = """allow stdout
allow fs.read
allow alloc

run {
    ok1 = sandbox_restrict_read("C:\\\\allowed")
    b = fs_read("C:\\\\allowed\\\\a.txt")
    ls = fs_list_dir("C:\\\\allowed")
    st = fs_lstat("C:\\\\allowed\\\\a.txt")
    sz = fs_stat_size("C:\\\\allowed\\\\a.txt")
    isd = fs_is_dir("C:\\\\allowed")
    iss = fs_is_symlink("C:\\\\allowed\\\\a.txt")
    mm = mmap_readonly("C:\\\\allowed\\\\a.txt")
    print("{ok1} {len(b)} {len(ls)} {len(st)} {sz} {isd} {iss} {len(mm)}")
}
"""
        win_ratchet_scoped_src = """allow stdout
allow fs.read("C:\\\\allowed")
allow alloc

run {
    ok1 = sandbox_restrict_read("C:\\\\allowed\\\\sub")
    b = fs_read("C:\\\\allowed\\\\sub\\\\a.txt")
    print("{ok1} {len(b)}")
}
"""
        for label, src_w in [("standalone", win_ratchet_src), ("scoped", win_ratchet_scoped_src)]:
            for sb in (False, True):
                for tgt, validator, exp_api in [
                    ("windows-x86_64", validate_pe64, "GetFinalPathNameByHandleW"),
                    ("windows-arm64", validate_pe64_arm64, "GetFinalPathNameByHandleA"),
                ]:
                    rc, _, err, binp = build_and_run(td, f"wratchet_{label}_{sb}_{tgt}", src_w, sandbox=sb, target=tgt)
                    if rc != 0:
                        fail(f"ISSUE-056 Pt2 build failed ({label}, sb={sb}, {tgt}): {err}")
                        continue
                    data = open(binp, "rb").read()
                    res = validator(data)
                    sres, scom, bss_vsz = parse_pe_stack_and_bss(data)
                    imports_dict = res.get("imports", {}) if isinstance(res, dict) else {}
                    k32 = imports_dict.get("kernel32.dll", [])
                    has_api = exp_api in k32
                    if has_api and bss_vsz >= 0x4000 and sres == 0x1000000:
                        ok(f"ISSUE-056 Pt2 {tgt} ({label}, sb={sb}): {len(data)} B, {exp_api} in kernel32.dll, .bss=0x{bss_vsz:x}, disasm OK")
                    else:
                        fail(f"ISSUE-056 Pt2 {tgt} ({label}, sb={sb}) check failed: api={has_api} bss=0x{bss_vsz:x} sres=0x{sres:x} k32={k32}")

        # Linux live check: sandbox_restrict_read still works end-to-end
        sub_ok = os.path.join(td, "sub_ok")
        sub_out = os.path.join(td, "sub_out")
        os.makedirs(sub_ok)
        os.makedirs(sub_out)
        with open(os.path.join(sub_ok, "in.txt"), "w") as f:
            f.write("INSIDE")
        with open(os.path.join(sub_out, "out.txt"), "w") as f:
            f.write("SECRET")
        linux_sr_src = f"""allow stdout
allow fs.read
allow alloc
run {{
    bad = sandbox_restrict_read("{os.path.join(td, 'does_not_exist')}")
    good = sandbox_restrict_read("{sub_ok}")
    in_b = fs_read("{os.path.join(sub_ok, 'in.txt')}")
    out_b = fs_read("{os.path.join(sub_out, 'out.txt')}")
    print("{{bad}} {{good}} {{str_slice(in_b, 0, len(in_b))}} {{len(out_b) < 0}}")
}}
"""
        rc, out, err, _ = build_and_run(td, "linux_sr", linux_sr_src, sandbox=True)
        if rc == 0 and out.strip() == "false true INSIDE true":
            ok("ISSUE-056: Linux ARM64 sandbox_restrict_read(--sandbox) live-verified (no regression)")
        else:
            fail(f"Linux sandbox_restrict_read failed: rc={rc} out={out!r} err={err!r}")

        # ------------------------------------------------------------------
        # 4. Item #4: bytes_clear(b) (0 allow, pure fn, bounds invalidation)
        # ------------------------------------------------------------------
        bclear_src = """allow stdout
allow fs.read
allow alloc

pure fn reset_and_len(b: bytes) int {
    bytes_clear(b)
    return len(b)
}

run {
    b = bytes_new(16)
    bytes_push_str(b, "hello world")
    l1 = len(b)
    l2 = reset_and_len(b)
    bytes_push_str(b, "ok!")
    l3 = len(b)
    s3 = str_slice(b, 0, len(b))
    # Clearing an error-sentinel bytes (len == -1 from failed fs_read) must safely reset to 0 and grow!
    eb = fs_read("/nonexistent_spar_v066_path_xyz")
    el1 = len(eb)
    bytes_clear(eb)
    el2 = len(eb)
    bytes_push(eb, 65)
    el3 = len(eb)
    eb0 = bytes_get(eb, 0)
    print("{l1} {l2} {l3} {s3} {el1 < 0} {el2} {el3} {eb0}")
}
"""
        rc, out, err, _ = build_and_run(td, "bytes_clear_ok", bclear_src, sandbox=True)
        if rc == 0 and out.strip() == "11 0 3 ok! true 0 1 65":
            ok("bytes_clear(b): pure fn 0-allow, capacity reuse, and error-sentinel recovery PASS (--sandbox)")
        else:
            fail(f"bytes_clear live test failed: rc={rc} out={out!r} err={err!r}")

        # Bounds-elision soundness: after bytes_clear(b), bytes_get(b, 0) MUST trap 103!
        bclear_trap_src = """allow stdout
allow alloc
run {
    b = bytes_new(8)
    bytes_push(b, 99)
    n = len(b)
    bytes_clear(b)
    if n > 0 {
        v = bytes_get(b, 0)
        print("LEAKED {v}")
    }
}
"""
        rc, out, err, _ = build_and_run(td, "bytes_clear_trap", bclear_trap_src)
        if rc == 103 and "LEAKED" not in out:
            ok("bytes_clear(b): bounds-elision invalidation traps with exit 103 (no stale read)")
        else:
            fail(f"bytes_clear bounds trap failed: rc={rc} out={out!r} err={err!r}")

        # Red-Team #2a: bytes_clear inside for i in 0..len(b) loop MUST trap 103 on i=1!
        bclear_loop_trap = """allow stdout
allow alloc
run {
    b = bytes_new(8)
    bytes_push(b, 11)
    bytes_push(b, 22)
    for i in 0..len(b) {
        v = bytes_get(b, i)
        bytes_clear(b)
        if i > 0 { print("LEAKED {v}") }
    }
}
"""
        rc, out, err, _ = build_and_run(td, "bytes_clear_loop_trap", bclear_loop_trap)
        if rc == 103 and "LEAKED" not in out:
            ok("Red-Team #2a: bytes_clear(b) inside for 0..len(b) loop traps 103 (no bounds-elision bypass)")
        else:
            fail(f"Red-Team #2a loop trap failed: rc={rc} out={out!r} err={err!r}")

        # Red-Team #2b: helper calling bytes_clear(b) invalidates caller's n = len(b) bounds elision!
        bclear_helper_trap = """allow stdout
allow alloc
pure fn clr_h(x: bytes) int {
    bytes_clear(x)
    return 0
}
run {
    b = bytes_new(8)
    bytes_push(b, 77)
    n = len(b)
    _ = clr_h(b)
    for i in 0..n {
        v = bytes_get(b, i)
        print("LEAKED {v}")
    }
}
"""
        rc, out, err, _ = build_and_run(td, "bytes_clear_helper_trap", bclear_helper_trap)
        if rc == 103 and "LEAKED" not in out:
            ok("Red-Team #2b: helper bytes_clear(b) invalidates caller bounds elision -> trap 103")
        else:
            fail(f"Red-Team #2b helper trap failed: rc={rc} out={out!r} err={err!r}")

        # Red-Team #7: bytes_clear(mmap_readonly(p)) + bytes_push MUST grow into RW buffer (0 SIGSEGV)!
        mm_path = os.path.join(sub_ok, "mm.bin")
        with open(mm_path, "wb") as f:
            f.write(b"READONLY_MMAP_DATA")
        bclear_mmap_src = f"""allow stdout
allow fs.read
allow alloc
run {{
    mm = mmap_readonly("{mm_path}")
    l0 = len(mm)
    bytes_clear(mm)
    l1 = len(mm)
    bytes_push(mm, 90)
    bytes_push_str(mm, "OK")
    print("{{l0}} {{l1}} {{len(mm)}} {{str_slice(mm, 0, len(mm))}}")
}}
"""
        rc, out, err, _ = build_and_run(td, "bytes_clear_mmap", bclear_mmap_src, sandbox=True)
        if rc == 0 and out.strip() == "18 0 3 ZOK":
            ok("Red-Team #7: bytes_clear(mmap_readonly) + bytes_push safely grows RW buffer (0 SIGSEGV)")
        else:
            fail(f"Red-Team #7 mmap clear+push failed: rc={rc} out={out!r} err={err!r}")

        # Compile-time arity, type, and Secret checks on both AArch64 and x86_64
        bc_diags = [
            ("bc_0arg", "allow alloc\nrun { bytes_clear() }\n", "E0302"),
            ("bc_2arg", "allow alloc\nrun { b = bytes_new(4); bytes_clear(b, 1) }\n", "E0302"),
            ("bc_str", 'run { bytes_clear("nope") }\n', "E0301"),
            ("bc_secret", "allow alloc\nrun { b = bytes_new(4); s = secret_from_bytes(b); bytes_clear(s) }\n", "E0407"),
        ]
        for cname, csrc, exp_err in bc_diags:
            for tgt in (None, "x86_64"):
                tlabel = tgt or "aarch64"
                matched, comb = check_diag(td, f"{cname}_{tlabel}", csrc, exp_err, target=tgt)
                if matched:
                    ok(f"bytes_clear diagnostic {cname} emits {exp_err} on {tlabel}")
                else:
                    fail(f"bytes_clear diagnostic {cname} on {tlabel} missed {exp_err}: {comb[:200]}")

        # 5-target cross-compile of bytes_clear
        bc_x_src = 'allow stdout\nallow alloc\npure fn clr(b: bytes) int { bytes_clear(b); return len(b) }\nrun { b = bytes_new(8); bytes_push_str(b, "abc"); print("{clr(b)}") }\n'
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            rc, _, err, binp = build_and_run(td, f"bc_{tgt}", bc_x_src, target=tgt)
            if rc != 0:
                fail(f"bytes_clear cross-compile failed on {tgt}: {err}")
                continue
            data = open(binp, "rb").read()
            if tgt == "windows-x86_64":
                validate_pe64(data)
            elif tgt == "windows-arm64":
                validate_pe64_arm64(data)
            ok(f"bytes_clear cross-compiled & validated for {tgt} ({len(data)} B)")

        print(f"\nSUMMARY: {PASS} PASS, {FAIL} FAIL")
        sys.exit(0 if FAIL == 0 else 1)
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
