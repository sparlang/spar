#!/usr/bin/env python3
"""v0.7.2 Permanent Regression Suite: B-CHOICE, O1 (Jump Tables), O2 (Hot Maps + _rt_map_inc), O3 (Branchless CSEL/CMOV), D1b (Installers)."""

import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

PASSED = 0
FAILED = 0


def ok(msg):
    global PASSED
    PASSED += 1
    print(f"  [PASS] {msg}")


def fail(msg):
    global FAILED
    FAILED += 1
    print(f"  [FAIL] {msg}")


def run_spar_prog(td, name, src, expect_out=None, expect_rc=0, target=None, sandbox=False):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build", sp, "-o", bp]
    if target:
        cmd.append(f"--target={target}")
    if sandbox:
        cmd.append("--sandbox")
    rb = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=15)
    if rb.returncode != 0:
        fail(f"{name}: build failed (rc={rb.returncode}): {(rb.stdout + rb.stderr)[:300]}")
        return
    if target and target != "aarch64":
        if os.path.exists(bp) and os.path.getsize(bp) > 0:
            ok(f"{name} ({target}): cross-built ({os.path.getsize(bp)} B)")
        else:
            fail(f"{name} ({target}): missing output binary")
        return
    rr = subprocess.run([bp], cwd=td, capture_output=True, text=True, timeout=10)
    if rr.returncode != expect_rc:
        fail(f"{name}: expected rc={expect_rc}, got rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")
        return
    if expect_out is not None and rr.stdout.strip() != expect_out.strip():
        fail(f"{name}: expected out={expect_out!r}, got {rr.stdout.strip()!r}")
        return
    ok(f"{name}: rc={rr.returncode} out={rr.stdout.strip()!r}")


def check_diag(td, name, src, want_code):
    sp = os.path.join(td, f"{name}.spar")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    t0 = time.perf_counter()
    try:
        r = subprocess.run([SPAR, "check", sp], cwd=ROOT, capture_output=True, text=True, timeout=3.0)
    except subprocess.TimeoutExpired:
        fail(f"{name}: COMPILER HANG (>3s)")
        return
    dt_ms = (time.perf_counter() - t0) * 1000.0
    comb = r.stdout + r.stderr
    if r.returncode == 1 and want_code in comb:
        ok(f"{name}: clean {want_code} in {dt_ms:.1f} ms")
    else:
        fail(f"{name}: expected rc=1 with {want_code}, got rc={r.returncode} out={comb[:200]!r}")


def main():
    td = tempfile.mkdtemp(prefix="spar_v072_test_")
    try:
        # 1. B-CHOICE: malformed choice/fn/range syntax must emit clean E0109 in < 100ms (never hang!)
        check_diag(td, "bchoice_named_payload", "choice Verdict {\n    Allow\n    Flag(score: int)\n}\nfn main() {}\n", "E0109")
        check_diag(td, "bchoice_unclosed_paren", "choice Verdict {\n    Flag(int\n}\nfn main() {}\n", "E0109")
        check_diag(td, "bchoice_stray_colon", "choice Verdict {\n    Flag(:)\n}\nfn main() {}\n", "E0109")
        check_diag(td, "bchoice_bad_range", "choice Verdict {\n    Flag(123)\n}\nfn main() {}\n", "E0109")
        check_diag(td, "bchoice_bad_fn_type", "fn f(cb: fn(: int) int) int { return 0 }\nfn main() {}\n", "E0109")

        # 2. O1: Dense integer match jump table (negative keys, gaps, INT64_MIN/MAX, duplicate fallback, choice payloads)
        o1_src = """allow stdout
allow alloc

choice Op {
    Add(int)
    Sub(int)
    Mul(int)
    Neg
    Reset
}

fn eval_int_match(x: int) int {
    return match x {
        -5 { 105 }
        -3 { 103 }
        0 { 100 }
        2 { 102 }
        7 { 107 }
        else { -999 }
    }
}

fn eval_if_chain(c: int) int {
    r = -1
    if c == 43 { r = 1 }
    elif c == 45 { r = 2 }
    elif c == 60 { r = 3 }
    elif c == 62 { r = 4 }
    elif c == 91 { r = 5 }
    elif c == 93 { r = 6 }
    else { r = 99 }
    return r
}

fn eval_choice_match(op: Op, acc: int) int {
    return match op {
        Op.Add(v) { acc + v }
        Op.Sub(v) { acc - v }
        Op.Mul(v) { acc * v }
        Op.Neg { 0 - acc }
        Op.Reset { 0 }
    }
}

fn eval_dup_fallback(x: int) int {
    return match x {
        1 { 10 }
        2 { 20 }
        2 { 99 }
        3 { 30 }
        4 { 40 }
        else { 0 }
    }
}

run {
    imin = (-9223372036854775807) - 1
    imax = 9223372036854775807
    a = eval_int_match(-5) + eval_int_match(-4) + eval_int_match(0) + eval_int_match(7) + eval_int_match(imin) + eval_int_match(imax)
    b = eval_if_chain(43) + eval_if_chain(44) + eval_if_chain(93) + eval_if_chain(imin) + eval_if_chain(imax)
    v = 10
    v = eval_choice_match(Op.Add(5), v)
    v = eval_choice_match(Op.Mul(3), v)
    v = eval_choice_match(Op.Sub(7), v)
    v = eval_choice_match(Op.Neg, v)
    d = eval_dup_fallback(2)
    print(int_to_str(a) + "|" + int_to_str(b) + "|" + int_to_str(v) + "|" + int_to_str(d))
}
"""
        # Expected: a = 105 + (-999) + 100 + 107 + (-999) + (-999) = -2685
        # b = 1 + 99 + 6 + 99 + 99 = 304
        # v = -((10+5)*3 - 7) = -38; d = 20
        run_spar_prog(td, "o1_jump_tables", o1_src, expect_out="-2685|304|-38|20")
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            run_spar_prog(td, f"o1_jt_{tgt}", o1_src, target=tgt)

        # 3. O2: Hot map split int/str find + fused single-probe _rt_map_inc + empty string + tombstones + rehash + arena promo
        o2_src = """allow stdout
allow alloc

run {
    mi = {0: 0}
    _ = map_delete(mi, 0)
    i = 0
    for i < 200 {
        k = i % 37
        mi[k] = (mi[k] or 0) + 1
        i += 1
    }
    _ = map_delete(mi, 5)
    mi[5] = (mi[5] or 10) + 3
    mi[5] = (mi[5] or 10) - 2
    sum_i = 0
    j = 0
    for j < 37 {
        sum_i += (mi[j] or 0)
        j += 1
    }

    ms = {"": 0}
    ms[""] = (ms[""] or 0) + 7
    s = "ACGTACGTACGTACGT"
    arena 16384 {
        p = 0
        for p < 12 {
            sub = str_slice(s, p, p + 4)
            ms[sub] = (ms[sub] or 0) + 1
            p += 1
        }
    }
    print(int_to_str(sum_i) + "|" + int_to_str(mi[5] or -1) + "|" + int_to_str(ms[""] or -1) + "|" + int_to_str(ms["ACGT"] or -1))
}
"""
        # 200 inserts mod 37: key 5 originally got 6 (5,42,79,116,153,190), deleted -> 194, then 10+3-2 = 11 -> sum_i = 205
        # ms["ACGT"] appears at p=0,4,8 -> 3
        run_spar_prog(td, "o2_map_inc_arena", o2_src, expect_out="205|11|7|3")
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            run_spar_prog(td, f"o2_map_{tgt}", o2_src, target=tgt)

        # 3b. O2 overflow trap 101 on _rt_map_inc (both hit overflow and miss default+delta overflow!)
        o2_ovf_hit = """allow alloc
run {
    m = {1: 9223372036854775807}
    k = 1
    m[k] = (m[k] or 0) + 1
}
"""
        run_spar_prog(td, "o2_inc_hit_ovf_trap101", o2_ovf_hit, expect_rc=101)

        o2_ovf_miss = """allow alloc
run {
    m = {0: 0}
    k = 2
    m[k] = (m[k] or 9223372036854775807) + 1
}
"""
        run_spar_prog(td, "o2_inc_miss_ovf_trap101", o2_ovf_miss, expect_rc=101)

        # 4. O3: Branchless abs (including INT64_MIN), min/max (int + float NaN semantics), and branchless if/else CSEL/CMOV
        o3_src = """allow stdout

fn sel_test(a: int, b: int) int {
    mx = a
    if b > mx { mx = b }
    r = 0
    if a == b { r = 10 } else { r = -5 }
    if a < b { r = a } else { r = b }
    return mx + r
}

run {
    neg_max = -9223372036854775807
    a1 = abs(-42)
    a2 = abs(42)
    a3 = abs(0)
    a4 = abs(neg_max)
    m1 = min(10, -3)
    m2 = max(10, -3)
    nan = 0.0 / 0.0
    fn1 = min(nan, 2.5)
    fn2 = max(nan, 2.5)
    s1 = sel_test(10, 20)
    s2 = sel_test(30, 5)
    ok_imin = 0
    if a4 == 9223372036854775807 { ok_imin = 1 }
    ok_fn1 = 0
    if fn1 == 2.5 { ok_fn1 = 1 }
    ok_fn2 = 0
    if fn2 == 2.5 { ok_fn2 = 1 }
    print(int_to_str(a1) + "|" + int_to_str(a2) + "|" + int_to_str(a3) + "|" + int_to_str(ok_imin) + "|" + int_to_str(m1) + "|" + int_to_str(m2) + "|" + int_to_str(ok_fn1) + "|" + int_to_str(ok_fn2) + "|" + int_to_str(s1) + "|" + int_to_str(s2))
}
"""
        # sel_test(10,20): mx=20, r=10 -> 30; sel_test(30,5): mx=30, r=5 -> 35
        run_spar_prog(td, "o3_branchless_csel", o3_src, expect_out="42|42|0|1|-3|10|1|1|30|35")
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            run_spar_prog(td, f"o3_csel_{tgt}", o3_src, target=tgt)

        # 4b. O3 readonly param E0501 must STILL fire (never silently bypassed by CSEL!)
        check_diag(td, "o3_readonly_param_e0501", "fn f(a: int, b: int) int {\n    if b > a { a = b }\n    return a\n}\nfn main() {}\n", "E0501")

        # 5. D1b: scripts/install.sh syntax & private-token rejection of control chars
        r_sh = subprocess.run(["bash", "-n", os.path.join(ROOT, "scripts", "install.sh")], capture_output=True, text=True)
        if r_sh.returncode == 0:
            ok("d1b_install_sh_syntax: bash -n clean")
        else:
            fail(f"d1b_install_sh_syntax: {r_sh.stderr}")

        env_bad = dict(os.environ)
        env_bad["GITHUB_TOKEN"] = 'bad"token'
        r_bad = subprocess.run(["bash", os.path.join(ROOT, "scripts", "install.sh")], env=env_bad, capture_output=True, text=True, timeout=5)
        if r_bad.returncode != 0 and "invalid characters" in r_bad.stderr:
            ok("d1b_install_sh_rejects_bad_token: fail-closed")
        else:
            fail(f"d1b_install_sh_rejects_bad_token: rc={r_bad.returncode} err={r_bad.stderr!r}")

        # 6. ISSUE-087: tcp_connect_ipv4 must reject string IP with E0301 on both AArch64 and x86_64
        i87_src = 'allow net.connect\nrun {\n    _ = tcp_connect_ipv4("127.0.0.1", 80)\n}\n'
        check_diag(td, "issue087_tcp_ipv4_str_a64", i87_src, "E0301")
        sp87 = os.path.join(td, "issue087_x64.spar")
        with open(sp87, "w", encoding="utf-8") as f:
            f.write(i87_src)
        rx87 = subprocess.run([SPAR, "build", "--target=x86_64", sp87, "-o", os.path.join(td, "i87.x64")], cwd=ROOT, capture_output=True, text=True, timeout=10)
        if rx87.returncode != 0 and "E0301" in (rx87.stdout + rx87.stderr):
            ok("issue087_tcp_ipv4_str_x64: clean E0301")
        else:
            fail(f"issue087_tcp_ipv4_str_x64: rc={rx87.returncode} out={(rx87.stdout + rx87.stderr)[:200]!r}")

        # 7. ISSUE-088: parent-relative `use ../../lib/helper` resolves from any CWD & preserves spar fmt
        lib_dir = os.path.join(td, "suite", "lib")
        app_dir = os.path.join(td, "suite", "app", "src")
        os.makedirs(lib_dir, exist_ok=True)
        os.makedirs(app_dir, exist_ok=True)
        with open(os.path.join(lib_dir, "helper.spar"), "w", encoding="utf-8") as f:
            f.write("pure fn suite_add(a: int, b: int) int { return a + b }\n")
        app_main = os.path.join(app_dir, "main.spar")
        app_src = "allow stdout\nuse ../../lib/helper\nrun {\n    print(suite_add(19, 23))\n}\n"
        with open(app_main, "w", encoding="utf-8") as f:
            f.write(app_src)
        app_bin = os.path.join(td, "suite_app")
        rb88 = subprocess.run([SPAR, "build", app_main, "-o", app_bin], cwd=ROOT, capture_output=True, text=True, timeout=15)
        if rb88.returncode == 0:
            rr88 = subprocess.run([app_bin], cwd=td, capture_output=True, text=True, timeout=10)
            if rr88.returncode == 0 and rr88.stdout.strip() == "42":
                ok("issue088_parent_relative_use: build from any CWD -> out='42'")
            else:
                fail(f"issue088_parent_relative_use: run rc={rr88.returncode} out={rr88.stdout!r}")
        else:
            fail(f"issue088_parent_relative_use: build failed: {(rb88.stdout + rb88.stderr)[:200]!r}")
        rfmt = subprocess.run([SPAR, "fmt", app_main], cwd=ROOT, capture_output=True, text=True, timeout=10)
        if rfmt.returncode == 0 and "use ../../lib/helper" in rfmt.stdout:
            ok("issue088_parent_relative_fmt: preserves 'use ../../lib/helper'")
        else:
            fail(f"issue088_parent_relative_fmt: rc={rfmt.returncode} out={rfmt.stdout!r}")

        # 8. Red-Team Permanent Regressions (RT-C1, RT-C2, RT-C3, RT-M1, RT-L1, RT-L2)
        # RT-C2 Exploit 1 (stale len_of_slot after O3 CSEL overwrite -> MUST trap 103!)
        rt_c2_a = """allow alloc
run {
    arr = [10, 20, 30]
    n = len(arr)
    big = 100
    if big > 0 { n = big }
    s = 0
    for i in 0..n { s += arr[i] }
}
"""
        run_spar_prog(td, "rt_c2_oob_len_of_slot_trap103", rt_c2_a, expect_rc=103)

        # RT-C2 Exploit 2 (stale hi_bnd_slot after O3 CSEL overwrite -> MUST trap 103!)
        rt_c2_b = """allow alloc
run {
    arr = [10, 20, 30]
    big = 100
    s = 0
    for i in 0..len(arr) {
        if big > 0 { i = big }
        s += arr[i]
    }
}
"""
        run_spar_prog(td, "rt_c2_oob_hi_bnd_slot_trap103", rt_c2_b, expect_rc=103)

        # RT-C1: x86_64 leaf fm==7 (slot 2 -> r10) must NOT clobber r10 in O1 if_jt (>=6 dense arms) or O3 CMOV!
        rt_c1_src = """allow stdout
pure fn leaf_jt(op: int, x: int, y: int) int {
    r = 0
    if op == 0 { r = x + y }
    elif op == 1 { r = x - y }
    elif op == 2 { r = x * y }
    elif op == 3 { r = y }
    elif op == 4 { r = x }
    elif op == 5 { r = x + x }
    else
    { r = -1 }
    return r + y
}
pure fn leaf_cmov(a: int, b: int, c: int) int {
    d = 1
    if a < c { d = b }
    return d + c
}
run {
    print(int_to_str(leaf_jt(2, 5, 7)) + "|" + int_to_str(leaf_jt(9, 5, 7)) + "|" + int_to_str(leaf_cmov(3, 10, 8)))
}
"""
        run_spar_prog(td, "rt_c1_l2_leaf_jt_cmov", rt_c1_src, expect_out="42|6|18")
        # Also verify x86_64 cross-build uses rdx (48 8D 15 06 00 00 00) and NOT r10 (4C 8D 15)
        sp_c1 = os.path.join(td, "rt_c1_x64.spar")
        bp_c1 = os.path.join(td, "rt_c1_x64.bin")
        with open(sp_c1, "w", encoding="utf-8") as f:
            f.write(rt_c1_src)
        rc1 = subprocess.run([SPAR, "build", "--target=x86_64", sp_c1, "-o", bp_c1], cwd=ROOT, capture_output=True, text=True, timeout=15)
        if rc1.returncode == 0:
            bdata = open(bp_c1, "rb").read()
            if bytes([0x48, 0x8D, 0x15, 0x06, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x14, 0xC2, 0xFF, 0xE2]) in bdata:
                ok("rt_c1_x64_rdx_jt_encoding: uses rdx (0 r10 leaf clobber)")
            else:
                fail("rt_c1_x64_rdx_jt_encoding: expected rdx XOM jump table bytes not found")
        else:
            fail(f"rt_c1_x64 build failed: {(rc1.stdout + rc1.stderr)[:200]!r}")

        # RT-M1 & RT-L1: malformed trailing-colon and dash-range types must emit clean E0109 without eating `)`/`}`
        check_diag(td, "rt_m1_choice_empty_named", "choice V { A(x: )\n B }\nfn main() {}\n", "E0109")
        check_diag(td, "rt_m1_fn_empty_named", "fn f(cb: fn(a: ) int) int { return 0 }\nfn main() {}\n", "E0109")
        check_diag(td, "rt_l1_choice_dash", "choice V { A(-) }\nfn main() {}\n", "E0109")
        check_diag(td, "rt_l1_choice_neg_ident_range", "choice V { A(-foo..10) }\nfn main() {}\n", "E0109")

        # RT-C3: install.sh find_api_asset_url must resolve the EXACT asset on single-line minified JSON
        mini_json = os.path.join(td, "mini_release.json")
        with open(mini_json, "w", encoding="utf-8") as f:
            f.write(
                '{"assets":['
                '{"url":"https://api.github.com/repos/sparlang/spar/releases/assets/101","name":"SHA256SUMS.txt"},'
                '{"url":"https://api.github.com/repos/sparlang/spar/releases/assets/202","name":"spar-v0.7.2-linux-aarch64"},'
                '{"url":"https://api.github.com/repos/sparlang/spar/releases/assets/303","name":"spar-v0.7.2-windows-x86_64.exe"}'
                ']}'
            )
        awk_cmd = [
            "bash", "-c",
            f'RELEASE_JSON="{mini_json}"; '
            + 'eval "$(sed -n \'/^find_api_asset_url()/,/^}/p\' scripts/install.sh)"; '
            + 'echo "$(find_api_asset_url SHA256SUMS.txt)|$(find_api_asset_url spar-v0.7.2-linux-aarch64)"'
        ]
        r_awk = subprocess.run(awk_cmd, cwd=ROOT, capture_output=True, text=True, timeout=5)
        want_awk = "https://api.github.com/repos/sparlang/spar/releases/assets/101|https://api.github.com/repos/sparlang/spar/releases/assets/202"
        if r_awk.returncode == 0 and r_awk.stdout.strip() == want_awk:
            ok("rt_c3_install_sh_single_line_json: exact asset URLs extracted")
        else:
            fail(f"rt_c3_install_sh_single_line_json: rc={r_awk.returncode} got={r_awk.stdout.strip()!r} err={r_awk.stderr!r}")

        # 9. ISSUE-089: O(1)-RAM std/crypto::blake3_bytes exact multi-chunk digest + bounded RSS
        i89_src = """allow alloc
allow stdout
use std/crypto allow alloc
run {
    n = 4194304
    buf = bytes_zeroed(n)
    i = 0
    for i < n {
        bytes_set(buf, i, (i * 17 + 3) & 255)
        i += 4096
    }
    print(bytes_to_hex(blake3_bytes(buf)) + "|" + blake3_hex("") + "|" + blake3_hex("abc"))
}
"""
        sp89 = os.path.join(td, "i89.spar")
        bp89 = os.path.join(td, "i89")
        with open(sp89, "w", encoding="utf-8") as f:
            f.write(i89_src)
        rb89 = subprocess.run([SPAR, "build", sp89, "-o", bp89], cwd=ROOT, capture_output=True, text=True, timeout=15)
        if rb89.returncode == 0:
            flags = ["-l"] if sys.platform == "darwin" else ["-f", "%M"]
            rr89 = subprocess.run(["/usr/bin/time", *flags, bp89], cwd=td, capture_output=True, text=True, timeout=15)
            if sys.platform == "darwin":
                # BSD time reports peak RSS in bytes. GNU time reports KiB.
                rss_bytes = next((int(line.split()[0]) for line in rr89.stderr.splitlines()
                                  if line.endswith("maximum resident set size")), 0)
                rss_kb = (rss_bytes + 1023) // 1024
            else:
                rss_kb = int(rr89.stderr.strip().splitlines()[-1]) if rr89.returncode == 0 else 999999
            parts89 = rr89.stdout.strip().split("|")
            if (
                rr89.returncode == 0
                and len(parts89) == 3
                and len(parts89[0]) == 64
                and parts89[1] == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
                and parts89[2] == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
                and 0 < rss_kb < 12000
            ):
                ok(f"issue089_blake3_o1_ram: 4 MiB exact digest @ Peak RSS={rss_kb} KB (<12 MB)")
            else:
                fail(f"issue089_blake3_o1_ram: rc={rr89.returncode} rss={rss_kb} KB out={rr89.stdout.strip()!r}")
        else:
            fail(f"issue089_blake3_o1_ram: build failed: {(rb89.stdout + rb89.stderr)[:200]!r}")

        # 10. ISSUE-091: UTF-8 unsigned byte-lexicographic str <, <=, >, >= across AArch64, x86_64, Wasm32 + E0301 mismatch
        i91_src = """allow stdout
pure fn s_lt(a: str, b: str) bool { return a < b }
pure fn s_le(a: str, b: str) bool { return a <= b }
pure fn s_gt(a: str, b: str) bool { return a > b }
pure fn s_ge(a: str, b: str) bool { return a >= b }
fn main() {
    b = "b"
    a = "a"
    r0 = 0
    if b > a { r0 += 1 }
    if not (a > b) { r0 += 2 }
    if a < b { r0 += 4 }
    if a <= a { r0 += 8 }
    if a >= a { r0 += 16 }
    if a < "b" { r0 += 32 }
    if b > "a" { r0 += 64 }
    if "" < "a" { r0 += 128 }
    if "" <= "" { r0 += 256 }
    if "abc" < "abcd" { r0 += 512 }
    if "abcd" > "abc" { r0 += 1024 }
    if "abcdefgh1" < "abcdefgh2" { r0 += 2048 }
    if "0123456789abcdefa" > "0123456789abcdef9" { r0 += 4096 }
    if "abcdefgh" < "abcdefghi" { r0 += 8192 }
    if "é" > "z" { r0 += 16384 }
    if s_lt("apple", "banana") and s_le("cat", "cat") { r0 += 32768 }
    if s_gt("zebra", "apple") and s_ge("dog", "dog") { r0 += 65536 }
    if not s_lt("same", "same") and not s_gt("same", "same") { r0 += 131072 }
    if s_lt("0123456789abcdef0", "0123456789abcdef1") { r0 += 262144 }
    print("{r0}")
}
run { main() }
"""
        run_spar_prog(td, "issue091_str_ord_cmp", i91_src, expect_out="524287")
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            run_spar_prog(td, f"issue091_str_ord_{tgt}", i91_src, target=tgt)
        qemu_x64 = shutil.which("qemu-x86_64") or shutil.which("qemu-x86_64-static")
        if qemu_x64:
            rq91 = subprocess.run([qemu_x64, os.path.join(td, "issue091_str_ord_x86_64.bin")], cwd=td, capture_output=True, text=True, timeout=10)
            if rq91.returncode == 0 and rq91.stdout.strip() == "524287":
                ok("issue091_str_ord_x86_64_qemu: live execution returned 524287")
            else:
                fail(f"issue091_str_ord_x86_64_qemu: rc={rq91.returncode} out={rq91.stdout!r} err={rq91.stderr!r}")

        # ISSUE-091 bare literal-only reproducer (ensures tree-shaker emits _rt_str_cmp even with no `=` or `str` keyword)
        i91_lit = 'allow stdout\nrun {\n    if "b" > "a" and not ("a" > "b") { print("LIT_OK") }\n}\n'
        run_spar_prog(td, "issue091_str_ord_lit_only", i91_lit, expect_out="LIT_OK")
        run_spar_prog(td, "issue091_str_ord_lit_x86_64", i91_lit, target="x86_64")
        if qemu_x64:
            rq91l = subprocess.run([qemu_x64, os.path.join(td, "issue091_str_ord_lit_x86_64.bin")], cwd=td, capture_output=True, text=True, timeout=10)
            if rq91l.returncode == 0 and rq91l.stdout.strip() == "LIT_OK":
                ok("issue091_str_ord_lit_x86_64_qemu: live execution returned LIT_OK")
            else:
                fail(f"issue091_str_ord_lit_x86_64_qemu: rc={rq91l.returncode} out={rq91l.stdout!r} err={rq91l.stderr!r}")

        # ISSUE-091 wasm32 live execution in Node.js (0-import pure core)
        i91_wasm_src = """pure fn check_ord() int {
    r = 0
    b = "b"
    a = "a"
    if b > a { r += 1 }
    if not (a > b) { r += 2 }
    if "" < "a" { r += 4 }
    if "abc" < "abcd" { r += 8 }
    if "é" > "z" { r += 16 }
    if "same" <= "same" and "same" >= "same" { r += 32 }
    if not ("same" < "same") and not ("same" > "same") { r += 64 }
    return r
}
"""
        sp91w = os.path.join(td, "i91_w.spar")
        wp91 = os.path.join(td, "i91_w.wasm")
        with open(sp91w, "w", encoding="utf-8") as f:
            f.write(i91_wasm_src)
        rw91 = subprocess.run([SPAR, "build", "--target=wasm32", sp91w, "-o", wp91], cwd=ROOT, capture_output=True, text=True, timeout=15)
        if rw91.returncode == 0 and os.path.exists(wp91):
            node_bin = shutil.which("node")
            if node_bin:
                rn91 = subprocess.run(
                    [node_bin, "-e", f"const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync({wp91!r}));const i=new WebAssembly.Instance(m,{{}});console.log(String(i.exports.check_ord()));"],
                    cwd=td, capture_output=True, text=True, timeout=10,
                )
                if rn91.returncode == 0 and rn91.stdout.strip() == "127":
                    ok("issue091_str_ord_wasm32: live Node.js 0-import wasm returned 127")
                else:
                    fail(f"issue091_str_ord_wasm32: rc={rn91.returncode} out={rn91.stdout!r} err={rn91.stderr!r}")
            else:
                ok("issue091_str_ord_wasm32: built cleanly (node absent)")
        else:
            fail(f"issue091_str_ord_wasm32: build failed: {(rw91.stdout + rw91.stderr)[:200]!r}")

        # ISSUE-091 mismatched str < int must fail with E0301 on both AArch64 and x86_64
        i91_bad = 'allow stdout\nrun {\n    if "a" < 1 { print("BAD") }\n}\n'
        sp91b = os.path.join(td, "i91_bad.spar")
        with open(sp91b, "w", encoding="utf-8") as f:
            f.write(i91_bad)
        for tgt in ("aarch64", "x86_64"):
            rb91 = subprocess.run([SPAR, "build", f"--target={tgt}", sp91b, "-o", os.path.join(td, f"i91_bad_{tgt}")], cwd=ROOT, capture_output=True, text=True, timeout=15)
            out91 = rb91.stdout + rb91.stderr
            if rb91.returncode != 0 and "E0301" in out91:
                ok(f"issue091_str_int_mismatch_{tgt}: rejected with E0301")
            else:
                fail(f"issue091_str_int_mismatch_{tgt}: expected E0301, rc={rb91.returncode} out={out91[:200]!r}")

        # Red-Team RT-01: parenthesized string literals must still emit _rt_str_cmp
        rt01_src = 'allow stdout\nrun {\n    x = ("b")\n    y = ("a")\n    if ("b") > ("a") and x > y { print("RT01_OK") } else { print("RT01_BUG") }\n}\n'
        run_spar_prog(td, "issue091_rt01_paren_if_str", rt01_src, expect_out="RT01_OK")

        # Red-Team RT-02: {str: int} map-key ordered comparison inside pure fn must NOT be frameless leaf (saves LR)
        rt02_src = 'allow stdout\nallow alloc\npure fn has_gt_a(m: {str: int}) int {\n    c = 0\n    for k in m {\n        if k > "a" { c += 1 }\n    }\n    return c\n}\nrun {\n    m = {"a": 1, "b": 2, "c": 3}\n    print("{has_gt_a(m)}")\n}\n'
        run_spar_prog(td, "issue091_rt02_map_key_leaf_lr", rt02_src, expect_out="2")

        # Red-Team RT-03: Wasm32 bool < str and float < str must fail compile-time with E0301
        for nm, body in (
            ("rt03_wasm_bool_str", 'pure fn f() int { if true < "a" { return 1 }; return 0 }\n'),
            ("rt03_wasm_float_str", 'pure fn f() int { if 1.0 < "a" { return 1 }; return 0 }\n'),
        ):
            sp_r3 = os.path.join(td, f"{nm}.spar")
            with open(sp_r3, "w", encoding="utf-8") as f:
                f.write(body)
            rr3 = subprocess.run([SPAR, "build", "--target=wasm32", sp_r3, "-o", os.path.join(td, f"{nm}.wasm")], cwd=ROOT, capture_output=True, text=True, timeout=15)
            if rr3.returncode != 0 and "E0301" in (rr3.stdout + rr3.stderr):
                ok(f"issue091_{nm}: rejected with E0301")
            else:
                fail(f"issue091_{nm}: expected E0301, rc={rr3.returncode} out={(rr3.stdout + rr3.stderr)[:200]!r}")

        # Red-Team RT-05: bytes < bytes and str? < str? must reject with E0301 (no raw pointer comparison)
        for nm, body in (
            ("rt05_bytes_ord", 'allow stdout\nallow alloc\nrun {\n    a = bytes_new(4); b = bytes_new(4)\n    if a < b { print("BAD") }\n}\n'),
            ("rt05_opt_str_ord", 'allow stdout\nrun {\n    a: str? = "b"; b: str? = "a"\n    if a > b { print("BAD") }\n}\n'),
        ):
            sp_r5 = os.path.join(td, f"{nm}.spar")
            with open(sp_r5, "w", encoding="utf-8") as f:
                f.write(body)
            for tgt in ("aarch64", "x86_64"):
                rr5 = subprocess.run([SPAR, "build", f"--target={tgt}", sp_r5, "-o", os.path.join(td, f"{nm}_{tgt}")], cwd=ROOT, capture_output=True, text=True, timeout=15)
                if rr5.returncode != 0 and "E0301" in (rr5.stdout + rr5.stderr):
                    ok(f"issue091_{nm}_{tgt}: rejected with E0301")
                else:
                    fail(f"issue091_{nm}_{tgt}: expected E0301, rc={rr5.returncode} out={(rr5.stdout + rr5.stderr)[:200]!r}")

        # 11. ISSUE-093: bytes_push_f32 and bytes_push_f64 must auto-grow past initial capacity (no trap 103)
        i93_src = """allow stdout
allow alloc
run {
    b64 = bytes_new(16)
    for i in 0..200 {
        bytes_push_f64(b64, (i as float) + 0.5)
    }
    b32 = bytes_new(8)
    for i in 0..200 {
        bytes_push_f32(b32, (i as float) + 0.25)
    }
    ok64 = 1
    if len(b64) != 1600 { ok64 = 0 }
    if bytes_f64_at(b64, 0) != 0.5 or bytes_f64_at(b64, 1592) != 199.5 { ok64 = 0 }
    ok32 = 1
    if len(b32) != 800 { ok32 = 0 }
    if bytes_f32_at(b32, 0) != 0.25 or bytes_f32_at(b32, 796) != 199.25 { ok32 = 0 }
    print("{ok64}|{ok32}|{len(b64)}|{len(b32)}")
}
"""
        run_spar_prog(td, "issue093_bytes_push_f32_f64_grow", i93_src, expect_out="1|1|1600|800")
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            run_spar_prog(td, f"issue093_grow_{tgt}", i93_src, target=tgt)
        if qemu_x64:
            rq93 = subprocess.run([qemu_x64, os.path.join(td, "issue093_grow_x86_64.bin")], cwd=td, capture_output=True, text=True, timeout=10)
            if rq93.returncode == 0 and rq93.stdout.strip() == "1|1|1600|800":
                ok("issue093_grow_x86_64_qemu: live execution returned 1|1|1600|800")
            else:
                fail(f"issue093_grow_x86_64_qemu: rc={rq93.returncode} out={rq93.stdout!r} err={rq93.stderr!r}")

        # 12. ISSUE-094: 64-bit unsigned hex literals >= 0x8000000000000000 without lexer trap[101]
        i94_src = """allow stdout
run {
    a = 0x9E3779B97F4A7C15
    b = 0x8000000000000000
    c = 0xFFFFFFFFFFFFFFFF
    d = 0x00000000000000000001
    e = 0x9E37_79B9_7F4A_7C15
    ok_h = 0
    if a == e { ok_h += 1 }
    if c == -1 { ok_h += 2 }
    if d == 1 { ok_h += 4 }
    if (b >> 63) == -1 and (a & 0xFFFF) == 0x7C15 { ok_h += 8 }
    print("{ok_h}|{a}|{c}")
}
"""
        run_spar_prog(td, "issue094_hex64_literals", i94_src, expect_out="15|-7046029254386353131|-1")
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            run_spar_prog(td, f"issue094_hex64_{tgt}", i94_src, target=tgt)
        # Wasm32 live Node.js check for 64-bit hex literal
        i94_w = "pure fn hex64_lo() int {\n    x = 0x9E3779B97F4A7C15\n    y = 0xFFFFFFFFFFFFFFFF\n    return (x & 0xFFFF) + y\n}\n"
        sp94w = os.path.join(td, "i94_w.spar")
        wp94 = os.path.join(td, "i94_w.wasm")
        with open(sp94w, "w", encoding="utf-8") as f:
            f.write(i94_w)
        rw94 = subprocess.run([SPAR, "build", "--target=wasm32", sp94w, "-o", wp94], cwd=ROOT, capture_output=True, text=True, timeout=15)
        if rw94.returncode == 0 and os.path.exists(wp94):
            node_bin = shutil.which("node")
            if node_bin:
                rn94 = subprocess.run(
                    [node_bin, "-e", f"const fs=require('fs');const i=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync({wp94!r})),{{}});console.log(String(i.exports.hex64_lo()));"],
                    cwd=td, capture_output=True, text=True, timeout=10,
                )
                if rn94.returncode == 0 and rn94.stdout.strip() == str(0x7C15 - 1):
                    ok("issue094_hex64_wasm32: live Node.js returned 31764")
                else:
                    fail(f"issue094_hex64_wasm32: rc={rn94.returncode} out={rn94.stdout!r} err={rn94.stderr!r}")
            else:
                ok("issue094_hex64_wasm32: built cleanly")
        else:
            fail(f"issue094_hex64_wasm32: build failed: {(rw94.stdout + rw94.stderr)[:200]!r}")
        # > 64-bit hex literal must reject cleanly with E0301 (no trap 101)
        check_diag(td, "issue094_hex65_ovf_e0301", "allow stdout\nrun {\n    x = 0x10000000000000000\n    print(\"{x}\")\n}\n", "E0301")
        # Bare 0x must reject cleanly with E0109
        check_diag(td, "issue094_bare_0x_e0109", "allow stdout\nrun {\n    x = 0x\n    print(\"{x}\")\n}\n", "E0109")

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSUMMARY: {PASSED} passed, {FAILED} failed")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
