#!/usr/bin/env python3
"""
SparLang v0.6.2 Comprehensive Feature & Regression Suite (Suite #34)
Covers:
  1. Track A1: Decoupled FP/GPR regalloc, FMOV #imm8, f64_sqrt, as float, direct-FP cmp (incl. NaN) & [float] store
  2. Track A2: Extended float/int leaf pure fn inlining (SSA locals, non-imm8 literals, overflow trap 101)
  3. Track A3: Zero-copy O(1) str_slice views, mutable bytes copy snapshot & proc_exec NUL-copied slice safety
  4. #62: Growable bytes_push, bytes_push_str, arena growth + OOM trap 104, E0407 Secret guard & 5-target build
  5. #63: Actionable E0301/E0303/E0310/E0311 diagnostics across human, JSON, compact & agent-check formatters
  6. #57 Part 2: Runtime sandbox_restrict_read(dir) bool (standalone + --sandbox Landlock, invalid path, E0401/E0402/E0301/E0407)
  7. #58: Dead string-literal pool DCE across all 5 targets + hot-first Seccomp-BPF & exact 928 B hello --sandbox floor
  8. #60: arg_count/arg_at 0-allow in run{}, E0402 in pure fn, env_get still allow env, reads_argv in spar inspect
"""

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
ARCH = platform.machine()
IS_ARM64 = ARCH in ("aarch64", "arm64")

PASSED = 0
FAILED = 0


def run_cmd(cmd, cwd=None, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, cwd=cwd or ROOT, timeout=timeout)


def build_and_run(src, tmpdir, name="prog", sandbox=False, args=None, expect_rc=0):
    sp = os.path.join(tmpdir, f"{name}.spar")
    bp = os.path.join(tmpdir, name)
    with open(sp, "w") as f:
        f.write(src)
    cmd = [SPAR, "build", sp, "-o", bp]
    if sandbox:
        cmd.append("--sandbox")
    r = run_cmd(cmd)
    if r.returncode != 0:
        raise AssertionError(f"build failed ({name}): {r.stdout}\n{r.stderr}")
    run_args = [bp] + (args or [])
    rr = run_cmd(run_args)
    if expect_rc is not None and rr.returncode != expect_rc:
        raise AssertionError(f"run rc={rr.returncode} (expected {expect_rc}) for {name}: stdout={rr.stdout!r} stderr={rr.stderr!r}")
    return bp, rr


def test(name, fn):
    global PASSED, FAILED
    try:
        detail = fn()
        PASSED += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    except Exception as e:
        FAILED += 1
        print(f"  [FAIL] {name}: {e}")


def t1_fp_regalloc_and_ops():
    with tempfile.TemporaryDirectory(prefix="spar_v062_t1_") as td:
        src = """allow stdout, alloc 1MB

pure fn compute_heavy(n: int, arr: [float]) float {
    # 10 GPR locals + 10 FP locals to stress decoupled d8..d15 + x19..x27 pools + block eviction
    g0 = n + 1
    g1 = n + 2
    g2 = n + 3
    g3 = n + 4
    g4 = n + 5
    g5 = n + 6
    g6 = n + 7
    g7 = n + 8
    g8 = n + 9
    f0 = 0.5
    f1 = 1.0
    f2 = 2.0
    f3 = 4.0
    f4 = 0.25
    f5 = -1.5
    f6 = 3.0
    f7 = 0.125
    acc = 0.0
    for i in 0..n {
        if i > 0 {
            tmp_f = (i as float) * f0
            acc = acc + tmp_f
        } else {
            tmp_i = g0 + g8
            acc = acc + ((tmp_i + 1) as float)
        }
        v = f64_sqrt((arr[i] * f3) + f1)
        arr[i] = v + f4
        if (v + f2) > f3 {
            acc = acc + (f6 + f5 + f7)
        }
    }
    return acc + (((g1 + g2 + g3 + g4 + g5 + g6 + g7) - (g1 + g2 + g3 + g4 + g5 + g6 + g7)) as float)
}

run {
    xs: [float] = [0.0, 2.0, 6.0, 12.0]
    res = compute_heavy(4, xs)
    # NaN direct-FP comparison checks
    nan = 0.0 / 0.0
    c_eq = (nan == nan)
    c_ne = (nan != nan)
    c_lt = (nan < 1.0)
    c_le = (nan <= 1.0)
    c_gt = (nan > 1.0)
    c_ge = (nan >= 1.0)
    b_if = 0
    if nan < 1.0 { b_if = 1 }
    if nan <= 1.0 { b_if = 2 }
    if nan > 1.0 { b_if = 3 }
    if nan >= 1.0 { b_if = 4 }
    if nan == nan { b_if = 5 }
    if nan != nan { b_if += 10 }
    print("{res as int}|{xs[0] as int}|{xs[1] as int}|{xs[2] as int}|{xs[3] as int}|{c_eq}|{c_ne}|{c_lt}|{c_le}|{c_gt}|{c_ge}|{b_if}")
}
"""
        _, rr = build_and_run(src, td, "t1", sandbox=True)
        out = rr.stdout.strip()
        # xs after: sqrt(1)+.25=1.25, sqrt(9)+.25=3.25, sqrt(25)+.25=5.25, sqrt(49)+.25=7.25
        # v>2.0 (v+2>4): i=1(v=3), i=2(v=5), i=3(v=7) -> 3 * (3 - 1.5 + 0.125) = 4.875
        # i=0: g0+g8+1 = 5+13+1 = 19.0; i=1..3: 0.5+1.0+1.5 = 3.0; total = 26.875 -> 26
        assert out == "26|1|3|5|7|false|true|false|false|false|false|10", f"unexpected output: {out}"

        # OOB [float] store must still trap 103
        src_oob = """allow alloc 1MB
run {
    xs: [float] = [1.0, 2.0]
    i = 2
    xs[i] = 3.0
}
"""
        build_and_run(src_oob, td, "t1_oob", expect_rc=103)
    return "decoupled pools + FMOV imm8 + f64_sqrt + as float + NaN fcmp + [float] store + trap 103 OK"


def t2_leaf_pure_inlining():
    with tempfile.TemporaryDirectory(prefix="spar_v062_t2_") as td:
        src = """allow stdout

pure fn eval_a(i: int, j: int) float {
    ij = i + j
    return 1.0 / ((((ij * (ij + 1)) >> 1) + i + 1) as float)
}

pure fn mix_fp(a: int, b: float) float {
    # Non-imm8 literal 3.141592653589793 must NOT clobber param a (x9)!
    k = a + 2
    t = b * 3.141592653589793
    return t + (k as float)
}

pure fn guard_fp(n: int) float {
    if n <= 0 { return 0.5 }
    return (n as float) * 2.5
}

run {
    s = 0.0
    for i in 0..5 {
        for j in 0..5 {
            s = s + eval_a(i, j)
        }
    }
    m = mix_fp(10, 2.0)
    g0 = guard_fp(0)
    g1 = guard_fp(4)
    print("{(s * 10000.0) as int}|{(m * 100.0) as int}|{(g0 * 10.0) as int}|{(g1 * 10.0) as int}")
}
"""
        _, rr = build_and_run(src, td, "t2", sandbox=True)
        out = rr.stdout.strip()
        # mix_fp(10, 2.0) = 6.2831853... + 12.0 = 18.2831853 -> 1828
        # guard_fp(0) = 0.5 -> 5; guard_fp(4) = 10.0 -> 100
        parts = out.split("|")
        assert len(parts) == 4 and parts[1] == "1828" and parts[2] == "5" and parts[3] == "100", f"bad inline output: {out}"

        # Overflow inside inlined leaf pure fn must still trap 101
        src_ovf = """allow stdout
pure fn boom(a: int, b: int) float {
    c = a + b
    return c as float
}
run {
    x = 9223372036854775807
    y = 1
    z = boom(x, y)
    print(z)
}
"""
        build_and_run(src_ovf, td, "t2_ovf", expect_rc=101)
    return f"eval_a + non-imm8 mix_fp (x16-safe) + guard_fp + trap 101 OK ({out})"


def t3_zerocopy_str_slice_and_proc():
    with tempfile.TemporaryDirectory(prefix="spar_v062_t3_") as td:
        src = """allow stdout
allow alloc 1MB
allow proc("/bin/echo")

run {
    # 1. Zero-copy str_slice on immutable str
    base = "hello_world_sparlang_v062"
    v1 = str_slice(base, 6, 11)
    v2 = base[12..20]
    v3 = str_slice(base, 0, 0)

    # 2. Copying snapshot on mutable bytes (mutating buf afterward must NOT corrupt snap!)
    buf = bytes_new(16)
    bytes_push_str(buf, "ABCDEF")
    snap = str_slice(buf, 1, 5)
    bytes_set(buf, 1, 88)
    bytes_set(buf, 2, 89)

    # 3. Arena escape of zero-copy slice of arena string
    escaped = ""
    arena 4096 {
        local_s = str_concat("prefix_", "middle_suffix")
        escaped = str_slice(local_s, 7, 13)
    }

    # 4. proc_exec with zero-copy str_slice as bin and argv (non-NUL-terminated original buffer!)
    big_bin = "XX/bin/echoYY"
    bin_sl = str_slice(big_bin, 2, 11)
    big_arg = "AAhello_sliceBB"
    arg_sl = str_slice(big_arg, 2, 13)
    rc_out = [0]
    p_out = proc_exec(bin_sl, [bin_sl, arg_sl], [], rc_out)

    print("{v1}|{v2}|{len(v3)}|{snap}|{escaped}|{rc_out[0]}|{str_trim(p_out)}")
}
"""
        _, rr = build_and_run(src, td, "t3", sandbox=False)
        out = rr.stdout.strip()
        assert out == "world|sparlang|0|BCDE|middle|0|hello_slice", f"unexpected output: {out}"
    return "O(1) str_slice + mutable bytes snapshot + arena escape + proc_exec slice NUL-copy OK"


def t4_growable_bytes_and_push_str():
    with tempfile.TemporaryDirectory(prefix="spar_v062_t4_") as td:
        src = """allow stdout
allow alloc 2MB

run {
    # 1. Start tiny (cap=4), grow past 10,000 bytes via bytes_push & bytes_push_str
    b = bytes_new(4)
    for i in 0..500 {
        bytes_push(b, 65 + (i % 26))
    }
    for i in 0..200 {
        bytes_push_str(b, "0123456789")
    }
    bytes_push_str(b, "")
    # Self-append bytes_push_str(b, b)
    before = len(b)
    bytes_push_str(b, b)
    after = len(b)

    # 2. Arena-scoped growable bytes (flat RSS + nested arena safety)
    ar_len = 0
    arena 65536 {
        ab = bytes_new(4)
        for i in 0..100 {
            bytes_push_str(ab, "hello_arena_")
        }
        ar_len = len(ab)
    }

    s_head = str_slice(b, 0, 5)
    s_mid = str_slice(b, 500, 510)
    print("{before}|{after}|{ar_len}|{s_head}|{s_mid}")
}
"""
        _, rr = build_and_run(src, td, "t4", sandbox=True)
        out = rr.stdout.strip()
        assert out == "2500|5000|1200|ABCDE|0123456789", f"unexpected output: {out}"

        # 3. Arena OOM trap 104 when growing beyond arena budget
        src_oom = """allow alloc 1MB
run {
    arena 512 {
        b = bytes_new(16)
        for i in 0..2000 {
            bytes_push(b, 65)
        }
    }
}
"""
        build_and_run(src_oom, td, "t4_oom", expect_rc=104)

        # 4. E0407 Secret guard on bytes_push and bytes_push_str
        src_sec = """allow alloc 1MB
run {
    raw = bytes_new(8)
    bytes_push(raw, 65)
    sec = secret_from_bytes(raw)
    out = bytes_new(8)
    bytes_push_str(out, sec)
}
"""
        sp_sec = os.path.join(td, "t4_sec.spar")
        with open(sp_sec, "w") as f:
            f.write(src_sec)
        rc_sec = run_cmd([SPAR, "check", sp_sec])
        assert rc_sec.returncode != 0 and "E0407" in rc_sec.stdout, f"expected E0407: {rc_sec.stdout}"

        # 5. Cross-target compilation of growable bytes + bytes_push_str + arena tcp_read
        src_cross = """allow stdout
allow alloc 1MB
allow net.connect
run {
    b = bytes_new(4)
    bytes_push(b, 65)
    bytes_push_str(b, "BC")
    arena 8192 {
        _ = bytes_new(8)
    }
    print(len(b))
}
"""
        sp_c = os.path.join(td, "t4_cross.spar")
        with open(sp_c, "w") as f:
            f.write(src_cross)
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            out_b = os.path.join(td, f"cross_{tgt}")
            rc_t = run_cmd([SPAR, "build", f"--target={tgt}", sp_c, "-o", out_b])
            assert rc_t.returncode == 0 and os.path.getsize(out_b) > 0, f"cross {tgt} failed: {rc_t.stdout}\n{rc_t.stderr}"
    return "bytes_push auto-grow + bytes_push_str + self-append + arena OOM 104 + E0407 + 5 targets OK"


def t5_actionable_diagnostics():
    with tempfile.TemporaryDirectory(prefix="spar_v062_t5_") as td:
        src = """allow stdout

pure fn add2(a: int, b: int) int {
    return a + b
}

run {
    x = missing_ident_xyz + 1
    y = ghost_helper_fn(1)
    z = add2(1, 2, 3)
    w = add2(1, "not_an_int")
    print(x + y + z + w)
}
"""
        sp = os.path.join(td, "t5.spar")
        with open(sp, "w") as f:
            f.write(src)

        # 1. Human mode
        rh = run_cmd([SPAR, "check", sp])
        assert rh.returncode != 0
        for want in ("'missing_ident_xyz'", "'ghost_helper_fn'", "'add2': expected 2, got 3", "expected 'int', got 'str'"):
            assert want in rh.stdout, f"human diag missing {want!r}:\n{rh.stdout}"

        # 2. --diag=json mode
        rj = run_cmd([SPAR, "check", "--diag=json", sp])
        assert rj.returncode != 0
        jlines = [json.loads(l) for l in rj.stdout.splitlines() if l.strip().startswith("{")]
        jmsgs = " || ".join(d["message"] for d in jlines)
        for want in ("'missing_ident_xyz'", "'ghost_helper_fn'", "'add2': expected 2, got 3", "expected 'int', got 'str'"):
            assert want in jmsgs, f"json diag missing {want!r}: {jmsgs}"

        # 3. --compact mode
        rc = run_cmd([SPAR, "check", "--compact", sp])
        assert rc.returncode != 0
        for want in ("'missing_ident_xyz'", "'ghost_helper_fn'", "'add2': expected 2, got 3", "expected 'int', got 'str'"):
            assert want in rc.stdout, f"compact diag missing {want!r}:\n{rc.stdout}"

        # 4. agent-check --json mode (NDJSON: diagnostics lines + final summary or single object)
        ra = run_cmd([SPAR, "agent-check", "--json", sp])
        assert ra.returncode != 0
        alines = [json.loads(l) for l in ra.stdout.splitlines() if l.strip().startswith("{")]
        atech = " || ".join(
            (d.get("technical", "") or d.get("message", ""))
            for obj in alines
            for d in (obj.get("diagnostics", []) if "diagnostics" in obj else [obj])
        )
        for want in ("'missing_ident_xyz'", "'ghost_helper_fn'", "'add2': expected 2, got 3", "expected 'int', got 'str'"):
            assert want in atech, f"agent-check diag missing {want!r}: {atech}"
    return "E0301/E0303/E0310/E0311 actionable across human/JSON/compact/agent-check OK"


def t6_sandbox_restrict_read():
    with tempfile.TemporaryDirectory(prefix="spar_v062_t6_") as td:
        dir_a = os.path.join(td, "allowed_dir")
        dir_b = os.path.join(td, "blocked_dir")
        os.makedirs(dir_a)
        os.makedirs(dir_b)
        fa = os.path.join(dir_a, "ok.txt")
        fb = os.path.join(dir_b, "secret.txt")
        with open(fa, "w") as f:
            f.write("ALLOWED_DATA")
        with open(fb, "w") as f:
            f.write("SECRET_DATA")

        src = f"""allow stdout
allow fs.read
allow alloc 1MB

run {{
    # Before restriction: both readable
    b0 = fs_read("{fb}")
    ok_bad = sandbox_restrict_read("/nonexistent_spar_dir_xyz_9999")
    ok_empty = sandbox_restrict_read("")
    ok_res = sandbox_restrict_read("{dir_a}")
    a1 = fs_read("{fa}")
    b1 = fs_read("{fb}")
    print("{{len(b0)}}|{{ok_bad}}|{{ok_empty}}|{{ok_res}}|{{str_slice(a1, 0, len(a1))}}|{{len(b1)}}")
}}
"""
        # Test BOTH standalone AND under --sandbox (stacked Landlock + Seccomp 444..446!)
        for sb in (False, True):
            tag = "t6_sb" if sb else "t6_plain"
            _, rr = build_and_run(src, td, tag, sandbox=sb)
            out = rr.stdout.strip()
            assert out == "11|false|false|true|ALLOWED_DATA|-1", f"sandbox={sb} unexpected: {out}"

        # Compile-time checks: E0401 without allow fs.read, E0402 in pure fn, E0301 on int
        for label, code, want_err in [
            ("no_allow", 'allow stdout\nrun {\n    _ = sandbox_restrict_read("/tmp")\n}\n', "E0401"),
            ("pure_fn", 'allow fs.read\npure fn f() bool {\n    return sandbox_restrict_read("/tmp")\n}\nrun {}\n', "E0402"),
            ("bad_ty", 'allow fs.read\nrun {\n    _ = sandbox_restrict_read(123)\n}\n', "E0301"),
        ]:
            sp = os.path.join(td, f"t6_{label}.spar")
            with open(sp, "w") as f:
                f.write(code)
            r = run_cmd([SPAR, "check", sp])
            assert r.returncode != 0 and want_err in r.stdout, f"{label} expected {want_err}: {r.stdout}"

        # Cross-target build check (macOS & Windows fail-closed stubs compile cleanly)
        sp_x = os.path.join(td, "t6_cross.spar")
        with open(sp_x, "w") as f:
            f.write('allow stdout\nallow fs.read\nrun {\n    print(sandbox_restrict_read("/tmp"))\n}\n')
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            ob = os.path.join(td, f"t6_{tgt}")
            rt = run_cmd([SPAR, "build", f"--target={tgt}", sp_x, "-o", ob])
            assert rt.returncode == 0, f"cross {tgt} failed: {rt.stdout}\n{rt.stderr}"
    return "standalone + --sandbox stacked Landlock + invalid paths + E0401/E0402/E0301 + 5 targets OK"


def t7_dead_string_dce_and_seccomp():
    with tempfile.TemporaryDirectory(prefix="spar_v062_t7_") as td:
        sentinel = "DEAD_SENTINEL_V062_MUST_BE_ELIMINATED_" + ("Q" * 128)
        mod_p = os.path.join(td, "dead_mod.spar")
        with open(mod_p, "w") as f:
            f.write(f"""pure fn used_fn() str {{
    return "LIVE_ONLY_V062"
}}

pure fn unused_dead_fn() str {{
    return "{sentinel}"
}}
""")
        src = """allow stdout
use dead_mod

run {
    print(used_fn())
}
"""
        sp = os.path.join(td, "t7_dce.spar")
        with open(sp, "w") as f:
            f.write(src)

        targets = ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]
        for tgt in targets:
            ob = os.path.join(td, f"t7_{tgt}")
            r = run_cmd([SPAR, "build", f"--target={tgt}", sp, "-o", ob])
            assert r.returncode == 0, f"build {tgt} failed: {r.stdout}\n{r.stderr}"
            data = open(ob, "rb").read()
            assert b"LIVE_ONLY_V062" in data, f"live string missing on {tgt}"
            assert b"DEAD_SENTINEL_V062_MUST_BE_ELIMINATED_" not in data, f"dead string leaked on {tgt}!"

        # Verify exact minimal hello --sandbox floor: 928 B on Linux aarch64, 33,332 B on macOS arm64
        host_os = platform.system()
        if IS_ARM64 and host_os in ("Linux", "Darwin"):
            expected_sz = 33332 if host_os == "Darwin" else 928
            min_h = os.path.join(td, "min_hello.spar")
            min_b = os.path.join(td, "min_hello_sb")
            with open(min_h, "w") as f:
                f.write('allow stdout\nrun {\n    print("hello")\n}\n')
            r = run_cmd([SPAR, "build", min_h, "--sandbox", "-o", min_b])
            assert r.returncode == 0
            sz = os.path.getsize(min_b)
            assert sz == expected_sz, f"hello --sandbox floor drifted on {host_os}: {sz} B (expected {expected_sz} B)"
            rr = run_cmd([min_b])
            assert rr.returncode == 0 and rr.stdout.strip() == "hello"
            return f"dead string pool DCE verified on all 5 targets + exact {expected_sz} B hello --sandbox floor ({host_os}) OK"
    return "dead string pool DCE verified on all 5 targets OK"


def t8_zero_allow_argv_and_inspect():
    with tempfile.TemporaryDirectory(prefix="spar_v062_t8_") as td:
        # 1. 0 allow env & 0 allow alloc for arg_count()/arg_at() in run{}
        src = """allow stdout

run {
    n = arg_count()
    if n >= 2 {
        print("{n}:{arg_at(1)}")
    } else {
        print("{n}:none")
    }
}
"""
        sp = os.path.join(td, "t8_argv.spar")
        with open(sp, "w") as f:
            f.write(src)
        _, rr = build_and_run(src, td, "t8_argv", sandbox=True, args=["spar_v062_arg"])
        assert rr.stdout.strip() == "2:spar_v062_arg", f"unexpected argv out: {rr.stdout}"

        # 2. spar inspect --json reports reads_argv: true vs false
        ri1 = run_cmd([SPAR, "inspect", "--json", sp])
        assert ri1.returncode == 0
        j1 = json.loads(ri1.stdout)
        assert j1.get("reads_argv") is True, f"expected reads_argv=true: {j1}"

        sp_no = os.path.join(td, "t8_noargv.spar")
        with open(sp_no, "w") as f:
            f.write('allow stdout\nrun {\n    print("hi")\n}\n')
        ri2 = run_cmd([SPAR, "inspect", "--json", sp_no])
        assert ri2.returncode == 0
        j2 = json.loads(ri2.stdout)
        assert j2.get("reads_argv") is False, f"expected reads_argv=false: {j2}"

        # 3. pure fn calling arg_count / arg_at -> E0402
        for fn_body in ("return arg_count()", "return len(arg_at(0))"):
            sp_p = os.path.join(td, "t8_pure.spar")
            with open(sp_p, "w") as f:
                f.write(f"allow stdout\npure fn bad() int {{\n    {fn_body}\n}}\nrun {{\n    print(bad())\n}}\n")
            rp = run_cmd([SPAR, "check", sp_p])
            assert rp.returncode != 0 and "E0402" in rp.stdout, f"expected E0402 for {fn_body}: {rp.stdout}"

        # 4. env_get without allow env -> STILL E0401!
        sp_e = os.path.join(td, "t8_env.spar")
        with open(sp_e, "w") as f:
            f.write('allow stdout\nrun {\n    _ = env_get("PATH")\n}\n')
        re_ = run_cmd([SPAR, "check", sp_e])
        assert re_.returncode != 0 and "E0401" in re_.stdout, f"expected E0401 on env_get: {re_.stdout}"
    return "0-allow argv in run{} + --sandbox + reads_argv inspect + pure E0402 + env_get E0401 OK"


def t9_redteam_regressions():
    import struct
    with tempfile.TemporaryDirectory(prefix="spar_v062_t9_") as td:
        # RT-02: bytes_push and bytes_push_str on failed fs_read sentinel (len == -1) must trap 103 (never underflow!)
        src_bp = """allow fs.read
allow alloc 1MB
run {
    b = fs_read("/nonexistent_spar_v062_sentinel_path")
    bytes_push(b, 65)
}
"""
        build_and_run(src_bp, td, "rt02_bp", expect_rc=103)

        src_bps = """allow fs.read
allow alloc 1MB
run {
    b = fs_read("/nonexistent_spar_v062_sentinel_path")
    bytes_push_str(b, "hello")
}
"""
        build_and_run(src_bps, td, "rt02_bps", expect_rc=103)

        # RT-01: macOS Mach-O with >1050 dead strings (crossing 16 KiB __DATA_CONST boundary) + .bss arena!
        # Verify Mach-O __DATA vmaddr matches patched .bss adrp target!
        mod_lines = ["pure fn live_hi() str {\n    return \"LIVE_RT01\"\n}\n"]
        mod_lines.append("pure fn dead_many() str {\n")
        for i in range(1100):
            mod_lines.append(f'    s{i} = "DEAD_STR_RT01_{i:04d}"\n')
        mod_lines.append('    return "END"\n}\n')
        with open(os.path.join(td, "dead_big.spar"), "w") as f:
            f.writelines(mod_lines)
        sp_mac = os.path.join(td, "rt01_mac.spar")
        ob_mac = os.path.join(td, "rt01_mac")
        with open(sp_mac, "w") as f:
            f.write("allow stdout\nallow alloc 1MB\nuse dead_big\nrun {\n    arena 4096 {\n        print(live_hi())\n    }\n}\n")
        rm = run_cmd([SPAR, "build", "--target=macos-arm64", sp_mac, "-o", ob_mac])
        assert rm.returncode == 0, f"RT-01 macos build failed: {rm.stdout}\n{rm.stderr}"
        mdata = open(ob_mac, "rb").read()
        assert b"DEAD_STR_RT01_" not in mdata, "RT-01 dead strings leaked into macOS binary"
        # Parse Mach-O LC_SEGMENT_64 commands to verify __DATA_CONST vmsize == 16384 (1 page, not 2!)
        ncmds = struct.unpack_from("<I", mdata, 16)[0]
        off = 32
        dc_vmsz = None
        for _ in range(ncmds):
            cmd, cmdsz = struct.unpack_from("<II", mdata, off)
            if cmd == 0x19:
                segname = mdata[off + 8:off + 24].split(b"\x00", 1)[0]
                vmaddr, vmsize = struct.unpack_from("<QQ", mdata, off + 24)
                if segname == b"__DATA_CONST":
                    dc_vmsz = vmsize
            off += cmdsz
        assert dc_vmsz == 16384, f"RT-01 __DATA_CONST vmsize={dc_vmsz} (expected 16384 after DCE)"

        # RT-03: Linux x86_64 --sandbox with 0-allow arg_at() must include SYS_mmap (9) in BPF allowlist
        sp_x64 = os.path.join(td, "rt03_x64.spar")
        ob_x64 = os.path.join(td, "rt03_x64")
        with open(sp_x64, "w") as f:
            f.write('allow stdout\nrun {\n    if arg_count() > 0 {\n        print(arg_at(0))\n    }\n}\n')
        rx = run_cmd([SPAR, "build", "--target=x86_64", "--sandbox", sp_x64, "-o", ob_x64])
        assert rx.returncode == 0, f"RT-03 x64 build failed: {rx.stdout}\n{rx.stderr}"
        xdata = open(ob_x64, "rb").read()
        # BPF instruction: BPF_JMP|BPF_JEQ|BPF_K (0x0015), jt=0, jf=1, k=9 (SYS_mmap on x86_64)
        assert struct.pack("<HBBI", 0x15, 0, 1, 9) in xdata, "RT-03 x86_64 --sandbox missing SYS_mmap (9) for zero-allow arg_at!"

        # RT-05c: bytes_push_str E0301 reports expected/got type
        sp_e = os.path.join(td, "rt05c.spar")
        with open(sp_e, "w") as f:
            f.write('allow alloc 1MB\nrun {\n    bytes_push_str(123, "hi")\n}\n')
        re_ = run_cmd([SPAR, "check", sp_e])
        assert re_.returncode != 0 and "expected 'bytes', got 'int'" in re_.stdout, f"RT-05c bad diag: {re_.stdout}"
    return "RT-01 (macOS DCE .bss 16KB), RT-02 (fs_read -1 sentinel trap 103), RT-03 (x64 --sandbox SYS_mmap), RT-05c OK"


def main():
    print(f"=== SparLang v0.6.2 Speed, Security & DX Suite (compiler={SPAR}) ===")
    test("1. Decoupled FP/GPR regalloc, FMOV #imm8, f64_sqrt, as float, NaN fcmp & [float] store", t1_fp_regalloc_and_ops)
    test("2. Extended float/int leaf pure fn inlining (SSA locals, non-imm8 x16 safety, trap 101)", t2_leaf_pure_inlining)
    test("3. Zero-copy O(1) str_slice, mutable bytes snapshot, arena escape & proc_exec slice safety", t3_zerocopy_str_slice_and_proc)
    test("4. #62: Growable bytes_push, bytes_push_str, arena OOM 104, E0407 & 5-target build", t4_growable_bytes_and_push_str)
    test("5. #63: Actionable E0301/E0303/E0310/E0311 across human/JSON/compact/agent-check", t5_actionable_diagnostics)
    test("6. #57 Part 2: Runtime sandbox_restrict_read (standalone + --sandbox Landlock + 5 targets)", t6_sandbox_restrict_read)
    test("7. #58: Dead string-literal pool DCE (all 5 targets) & exact 928 B hello --sandbox floor", t7_dead_string_dce_and_seccomp)
    test("8. #60: Zero-allow arg_count/arg_at in run{}, pure E0402, env_get E0401 & reads_argv inspect", t8_zero_allow_argv_and_inspect)
    test("9. Red-Team Regressions (RT-01 macOS DCE .bss, RT-02 sentinel trap 103, RT-03 x64 mmap, RT-05c)", t9_redteam_regressions)
    print(f"\nSUMMARY: {PASSED} PASS, {FAILED} FAIL ({PASSED + FAILED} total)")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
