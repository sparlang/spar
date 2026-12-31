#!/usr/bin/env python3
"""
Suite #100 (Wave 17B — Pillar 3.5): Domain-Typed Taint Sinks (`--strict-taint` v2)

Tests the 5 zero-cost nominal domain string types:
  - FilePath   (ty 40, opt 50) <- sanitize_filepath(...)
  - ShellArg   (ty 41, opt 51) <- sanitize_shell_arg(...)
  - SqlParam   (ty 42, opt 52) <- sanitize_sql_param(...)
  - HtmlText   (ty 43, opt 53) <- sanitize_html_text(...)
  - HeaderVal  (ty 44, opt 54) <- sanitize_header_val(...)

Verifies across BOTH Linux AArch64 (native execution) AND `--target=x86_64`
(cross-compile typecheck + ELF64) AND `--target=wasm32` (fail-closed E0411).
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
ARCH = platform.machine().lower()

passed = 0
failed = 0


def ok(name):
    global passed
    passed += 1
    print(f"  [PASS] {name}")


def fail(name, detail=""):
    global failed
    failed += 1
    print(f"  [FAIL] {name}: {detail}")


def run_spar(args, cwd=None, timeout=30):
    return subprocess.run(
        [SPAR] + args,
        cwd=cwd or ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def expect_diag(td, name, src, code, extra_flags=None, check_x64=True):
    sp = os.path.join(td, f"{name}.spar")
    bp_a = os.path.join(td, f"{name}_a64.bin")
    bp_x = os.path.join(td, f"{name}_x64.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    flags = extra_flags or []
    ra = run_spar(["build", sp, "-o", bp_a] + flags)
    out_a = ra.stdout + "\n" + ra.stderr
    if ra.returncode == 0 or code not in out_a:
        fail(f"{name} (native)", f"expected {code}, rc={ra.returncode}, out={out_a.strip()[:240]}")
        return
    if check_x64:
        rx = run_spar(["build", sp, "-o", bp_x, "--target=x86_64"] + flags)
        out_x = rx.stdout + "\n" + rx.stderr
        if rx.returncode == 0 or code not in out_x:
            fail(f"{name} (x86_64)", f"expected {code}, rc={rx.returncode}, out={out_x.strip()[:240]}")
            return
    ok(name)


def expect_build_both(td, name, src, extra_flags=None, expected_stdout=None, run_args=None):
    sp = os.path.join(td, f"{name}.spar")
    bp_a = os.path.join(td, f"{name}_a64.bin")
    bp_x = os.path.join(td, f"{name}_x64.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    flags = extra_flags or []
    ra = run_spar(["build", sp, "-o", bp_a] + flags)
    if ra.returncode != 0:
        fail(f"{name} (native build)", f"rc={ra.returncode}: {ra.stdout}\n{ra.stderr}")
        return
    rx = run_spar(["build", sp, "-o", bp_x, "--target=x86_64"] + flags)
    if rx.returncode != 0:
        fail(f"{name} (x86_64 build)", f"rc={rx.returncode}: {rx.stdout}\n{rx.stderr}")
        return
    if not os.path.exists(bp_x) or os.path.getsize(bp_x) < 128:
        fail(f"{name} (x86_64 ELF)", "missing or tiny output")
        return
    if expected_stdout is not None:
        rr = subprocess.run([bp_a] + (run_args or []), capture_output=True, text=True, timeout=15)
        if rr.returncode != 0 or rr.stdout != expected_stdout:
            fail(f"{name} (run)", f"rc={rr.returncode}, got={rr.stdout!r}, want={expected_stdout!r}")
            return
    ok(name)


def main():
    td = tempfile.mkdtemp(prefix="spar_wave17b_domain_")
    try:
        sample_file = os.path.join(td, "hello.txt")
        out_file = os.path.join(td, "written.txt")
        with open(sample_file, "w", encoding="utf-8") as f:
            f.write("wave17b-payload")

        print("=== Wave 17B: Domain-Typed Taint Sinks (`--strict-taint` v2) ===")

        # ------------------------------------------------------------------
        # 1. Positive flows & runtime execution across all 5 domain types
        # ------------------------------------------------------------------
        expect_build_both(
            td,
            "01_filepath_fs_sinks_strict",
            f"""
allow stdout, fs.read, fs.write, alloc

fn read_checked(p: FilePath) Tainted<bytes> {{
    return fs_read_nofollow(p, 4096)
}}

run {{
    raw = taint("{sample_file}")
    fp = sanitize_filepath(raw)
    data = read_checked(fp)
    print(len(sanitize(data)))
    outp = sanitize_filepath("{out_file}")
    buf = bytes_new(8)
    bytes_push_str(buf, "ok17b")
    n = fs_write_nofollow(outp, buf)
    print(n)
    fd = fd_open_ro_nofollow(outp)
    if fd >= 0 {{
        print("fd_ok")
    }}
}}
""",
            extra_flags=["--strict-taint"],
            expected_stdout="15\n5\nfd_ok\n",
        )

        expect_build_both(
            td,
            "02_shell_arg_proc_sinks_strict",
            """
allow stdout, proc, alloc

fn run_cmd(cmd: ShellArg) int {
    lim = ints_new(2)
    rco = ints_new(1)
    _ = proc_exec(cmd, ["/bin/true"], lim, rco)
    return rco[0]
}

run {
    raw = taint("/bin/true")
    sa = sanitize_shell_arg(raw)
    rc = run_cmd(sa)
    print(rc)
}
""",
            extra_flags=["--strict-taint"],
            expected_stdout="0\n",
        )

        expect_build_both(
            td,
            "03_sql_html_header_user_functions_and_records",
            """
allow stdout, alloc

record HttpReq {
    path: FilePath
    sql: SqlParam
    html: HtmlText
    hdr: HeaderVal
}

fn db_query(p: SqlParam) int {
    return len(p)
}

fn render_html(h: HtmlText) int {
    return h[0]
}

fn set_header(v: HeaderVal) bool {
    return v == "application/json" and v < "z"
}

run {
    req = HttpReq(
        path: sanitize_filepath(taint("/etc/hosts")),
        sql: sanitize_sql_param(taint("alice")),
        html: sanitize_html_text(taint("Hi")),
        hdr: sanitize_header_val(taint("application/json")),
    )
    print(db_query(req.sql))
    print(render_html(req.html))
    if set_header(req.hdr) { print("hdr_ok") }
    print(sanitize(req.path))
    p2 = sanitize_filepath("/etc/hosts")
    if req.path == p2 { print("eq_ok") }
    idx = bytes_find_byte(req.path, 104, 0)
    print(idx)
    c = bytes_crc32_update(0, req.sql, 0, len(req.sql))
    if c != 0 { print("crc_ok") }
}
""",
            extra_flags=["--strict-taint"],
            expected_stdout="5\n72\nhdr_ok\n/etc/hosts\neq_ok\n5\ncrc_ok\n",
        )

        expect_build_both(
            td,
            "04_domain_optional_result_upcast_arena",
            """
allow stdout, alloc

fn maybe_fp(flag: bool) FilePath? {
    if flag { return sanitize_filepath("/tmp/a") }
    return none
}

fn res_sql(ok_flag: bool) SqlParam ! str {
    if ok_flag { return sanitize_sql_param("42") }
    fail "bad"
}

fn accept_tainted(t: Tainted<str>) int {
    return len(t)
}

fn make_in_arena() FilePath {
    arena {
        base = "/var/log"
        p = sanitize_filepath(base + "/app")
        return p
    }
}

run {
    a = maybe_fp(true) or sanitize_filepath("/tmp/b")
    b = maybe_fp(false) or sanitize_filepath("/tmp/b")
    print(sanitize(a))
    print(sanitize(b))
    q = res_sql(true) or sanitize_sql_param("0")
    print(sanitize(q))
    print(accept_tainted(a))
    t2 = taint(q)
    print(sanitize(t2))
    ar = make_in_arena()
    print(sanitize(ar))
    interp = "p={a}"
    print(sanitize(interp))
}
""",
            extra_flags=["--strict-taint"],
            expected_stdout="/tmp/a\n/tmp/b\n42\n6\n42\n/var/log/app\np=/tmp/a\n",
        )

        # Verify `inspect --trust --json` counts domain sanitizers in trust_boundaries.taint_sanitizers
        sp_ins = os.path.join(td, "05_inspect_trust.spar")
        with open(sp_ins, "w", encoding="utf-8") as f:
            f.write("""
allow stdout, alloc
run {
    a = sanitize_filepath(taint("/a"))
    b = sanitize_shell_arg(taint("x"))
    c = sanitize_sql_param(taint("y"))
    d = sanitize_html_text(taint("z"))
    e = sanitize_header_val(taint("w"))
    print(len(a) + len(b) + len(c) + len(d) + len(e))
}
""")
        ri = run_spar(["inspect", "--trust", "--json", sp_ins])
        if ri.returncode != 0:
            fail("05_inspect_trust_json", f"rc={ri.returncode}: {ri.stdout}\n{ri.stderr}")
        else:
            try:
                j = json.loads(ri.stdout)
                ts = j.get("trust_boundaries", {}).get("taint_sanitizers", -1)
                if ts == 5:
                    ok("05_inspect_trust_json (taint_sanitizers == 5)")
                else:
                    fail("05_inspect_trust_json", f"expected taint_sanitizers=5, got {ts} in {j}")
            except Exception as ex:
                fail("05_inspect_trust_json", f"bad json: {ex} / {ri.stdout[:200]}")

        # ------------------------------------------------------------------
        # 2. Cross-domain fail-closed rejections (E0413) on BOTH aarch64 & x86_64
        # ------------------------------------------------------------------
        expect_diag(
            td, "06_reject_html_into_fs_read",
            """
allow fs.read, alloc
run {
    h = sanitize_html_text(taint("/etc/passwd"))
    _ = fs_read(h)
}
""",
            "E0413",
        )

        expect_diag(
            td, "07_reject_html_into_fs_read_nofollow",
            """
allow fs.read, alloc
run {
    h = sanitize_html_text(taint("/etc/passwd"))
    _ = fs_read_nofollow(h, 64)
}
""",
            "E0413",
        )

        expect_diag(
            td, "08_reject_filepath_into_proc_exec",
            """
allow proc, alloc
run {
    p = sanitize_filepath(taint("/bin/sh"))
    lim = ints_new(2)
    rco = ints_new(1)
    _ = proc_exec(p, ["/bin/sh"], lim, rco)
}
""",
            "E0413",
        )

        expect_diag(
            td, "09_reject_shell_arg_into_fs_mkdir",
            """
allow fs.write, alloc
run {
    s = sanitize_shell_arg(taint("/tmp/x"))
    _ = fs_mkdir(s, 493)
}
""",
            "E0413",
        )

        expect_diag(
            td, "10_reject_sql_into_unix_connect",
            """
allow net, alloc
run {
    q = sanitize_sql_param(taint("/tmp/sock"))
    _ = unix_connect(q)
}
""",
            "E0413",
        )

        expect_diag(
            td, "11_reject_filepath_into_fs_write_data_arg",
            """
allow fs.write, alloc
run {
    p = sanitize_filepath(taint("/tmp/x"))
    _ = fs_write_nofollow(p, p)
}
""",
            "E0413",
        )

        expect_diag(
            td, "12_reject_html_into_sql_param",
            """
allow alloc
fn db_q(p: SqlParam) int { return len(p) }
run {
    h = sanitize_html_text(taint("1"))
    _ = db_q(h)
}
""",
            "E0413",
        )

        expect_diag(
            td, "13_reject_plain_str_into_domain_param",
            """
allow alloc
fn db_q(p: SqlParam) int { return len(p) }
run {
    s = "1 OR 1=1"
    _ = db_q(s)
}
""",
            "E0413",
        )

        expect_diag(
            td, "14_reject_tainted_str_into_domain_param",
            """
allow alloc
fn render(h: HtmlText) int { return len(h) }
run {
    t = taint("<b>x</b>")
    _ = render(t)
}
""",
            "E0413",
        )

        expect_diag(
            td, "15_reject_domain_into_plain_str_var",
            """
allow alloc
fn take_str(s: str) int { return len(s) }
run {
    fp = sanitize_filepath(taint("/etc/hosts"))
    _ = take_str(fp)
}
""",
            "E0413",
        )

        expect_diag(
            td, "16_reject_domain_into_print",
            """
allow stdout, alloc
run {
    hv = sanitize_header_val(taint("X-Test: 1"))
    print(hv)
}
""",
            "E0413",
        )

        expect_diag(
            td, "17_reject_domain_into_env_get",
            """
allow env, alloc
run {
    fp = sanitize_filepath(taint("HOME"))
    _ = env_get(fp)
}
""",
            "E0413",
        )

        expect_diag(
            td, "18_reject_domain_into_bytes_push_str",
            """
allow alloc
run {
    b = bytes_new(16)
    h = sanitize_html_text(taint("x"))
    bytes_push_str(b, h)
}
""",
            "E0413",
        )

        expect_diag(
            td, "19_reject_domain_into_map_key",
            """
allow alloc
run {
    m: {str: int} = {}
    fp = sanitize_filepath(taint("k"))
    m[fp] = 1
}
""",
            "E0413",
        )

        # ------------------------------------------------------------------
        # 3. Smuggling defenses (concat / slice / trim / interp / view / join / +=)
        # ------------------------------------------------------------------
        expect_diag(
            td, "20_smuggle_filepath_plus_lit_loses_domain",
            """
allow fs.read, alloc
run {
    fp = sanitize_filepath(taint("/tmp"))
    smuggled = fp + "/../../etc/passwd"
    _ = fs_read_nofollow(smuggled, 64)
}
""",
            "E0413",
        )

        expect_diag(
            td, "21_smuggle_filepath_plus_filepath_loses_domain",
            """
allow fs.read, alloc
run {
    a = sanitize_filepath(taint("/tmp"))
    b = sanitize_filepath(taint("/../etc/passwd"))
    smuggled = a + b
    _ = fs_read_nofollow(smuggled, 64)
}
""",
            "E0413",
        )

        expect_diag(
            td, "22_smuggle_const_slice_loses_domain",
            """
allow fs.read, alloc
run {
    fp = sanitize_filepath(taint("/tmp/ok"))
    s = fp[0..4]
    _ = fs_read_nofollow(s, 64)
}
""",
            "E0413",
        )

        expect_diag(
            td, "23_smuggle_var_slice_loses_domain",
            """
allow fs.read, alloc
run {
    fp = sanitize_filepath(taint("/tmp/ok"))
    hi = 4
    s = fp[0..hi]
    _ = fs_read_nofollow(s, 64)
}
""",
            "E0413",
        )

        expect_diag(
            td, "24_smuggle_str_slice_builtin_loses_domain",
            """
allow alloc
fn db_q(p: SqlParam) int { return len(p) }
run {
    q = sanitize_sql_param(taint("abcdef"))
    s = str_slice(q, 0, 3)
    _ = db_q(s)
}
""",
            "E0413",
        )

        expect_diag(
            td, "25_smuggle_str_trim_loses_domain",
            """
allow alloc
fn db_q(p: SqlParam) int { return len(p) }
run {
    q = sanitize_sql_param(taint(" abc "))
    s = str_trim(q)
    _ = db_q(s)
}
""",
            "E0413",
        )

        expect_diag(
            td, "26_smuggle_str_interp_stays_tainted",
            """
allow stdout, alloc
run {
    fp = sanitize_filepath(taint("/tmp/a"))
    s = "prefix_{fp}"
    print(s)
}
""",
            "E0413",
        )

        expect_diag(
            td, "27_smuggle_bytes_view_stays_tainted",
            """
allow alloc
fn take_bytes(b: bytes) int { return len(b) }
run {
    fp = sanitize_filepath(taint("/tmp/a"))
    v = bytes_view(fp, 0, 4)
    _ = take_bytes(v)
}
""",
            "E0413",
        )

        expect_diag(
            td, "28_smuggle_compound_plus_eq_rejected",
            """
allow alloc
run {
    fp = sanitize_filepath(taint("/tmp"))
    fp += "/../etc"
}
""",
            "E0413",
        )

        expect_diag(
            td, "29_smuggle_match_mixed_domains_loses_domain",
            """
allow fs.read, alloc
run {
    k = 1
    x = match k {
        1 { sanitize_filepath(taint("/tmp/a")) }
        else { sanitize_html_text(taint("<b>")) }
    }
    _ = fs_read_nofollow(x, 64)
}
""",
            "E0413",
        )

        expect_diag(
            td, "30_smuggle_match_domain_and_plain_str_loses_domain",
            """
allow fs.read, alloc
run {
    k = 1
    x = match k {
        1 { sanitize_filepath(taint("/tmp/a")) }
        else { "/etc/passwd" }
    }
    _ = fs_read_nofollow(x, 64)
}
""",
            "E0413",
        )

        expect_diag(
            td, "31_smuggle_opt_domain_or_plain_str_loses_domain",
            """
allow fs.read, alloc
fn maybe_fp() FilePath? { return none }
run {
    x = maybe_fp() or "/etc/passwd"
    _ = fs_read_nofollow(x, 64)
}
""",
            "E0413",
        )

        expect_diag(
            td, "32_smuggle_opt_str_or_domain_loses_domain",
            """
allow fs.read, alloc
fn maybe_str() str? { return "/etc/passwd" }
run {
    x = maybe_str() or sanitize_filepath("/tmp/safe")
    _ = fs_read_nofollow(x, 64)
}
""",
            "E0413",
        )

        expect_diag(
            td, "33_smuggle_opt_tainted_or_domain_loses_domain",
            """
allow fs.read, alloc
fn maybe_t() Tainted<str>? { return taint("/etc/passwd") }
run {
    x = maybe_t() or sanitize_filepath("/tmp/safe")
    _ = fs_read_nofollow(x, 64)
}
""",
            "E0413",
        )

        expect_diag(
            td, "34_reject_secret_into_sanitize_filepath",
            """
allow alloc
run {
    sec = secret_new(8)
    _ = sanitize_filepath(sec)
}
""",
            "E0407",
        )

        # ------------------------------------------------------------------
        # 4. Wasm32 fail-closed E0411 gate
        # ------------------------------------------------------------------
        sp_w = os.path.join(td, "35_wasm32_domain_gate.spar")
        out_w = os.path.join(td, "35_wasm32_domain_gate.wasm")
        with open(sp_w, "w", encoding="utf-8") as f:
            f.write("""
fn id_fp(p: FilePath) FilePath { return p }
run { }
""")
        rw = run_spar(["build", "--target=wasm32", sp_w, "-o", out_w])
        if rw.returncode != 0 and "E0411" in (rw.stdout + rw.stderr):
            ok("35_wasm32_domain_type_fail_closed_E0411")
        else:
            fail("35_wasm32_domain_type_fail_closed_E0411", f"rc={rw.returncode}, out={(rw.stdout+rw.stderr)[:200]}")

        # ------------------------------------------------------------------
        # 5. Binary floor invariance (680 B / 928 B / 568 B)
        # ------------------------------------------------------------------
        hello_sp = os.path.join(td, "hello_floor.spar")
        with open(hello_sp, "w", encoding="utf-8") as f:
            f.write('allow stdout\nrun { print("hello") }\n')
        floors = [
            ("aarch64_floor", ["--target=aarch64"], 680),
            ("aarch64_sandbox_floor", ["--target=aarch64", "--sandbox"], 928),
            ("x86_64_floor", ["--target=x86_64"], 568),
        ]
        for fname, fflags, want_sz in floors:
            bp = os.path.join(td, f"{fname}.bin")
            r = run_spar(["build", hello_sp, "-o", bp] + fflags)
            sz = os.path.getsize(bp) if os.path.exists(bp) else -1
            if r.returncode == 0 and sz == want_sz:
                ok(f"36_{fname} ({sz} B == {want_sz} B)")
            else:
                fail(f"36_{fname}", f"rc={r.returncode}, got={sz} B, want={want_sz} B")

        # ------------------------------------------------------------------
        # 6. Red-Team Audit Regressions (C1..C3, H1..H2, M1..M3, L1..L2)
        # ------------------------------------------------------------------
        expect_diag(
            td, "37_rt_c1_str_trim_opt_domain_rejected",
            """
allow fs.read, alloc
run {
    h = sanitize_html_text(taint("/etc/passwd"))
    oh: HtmlText? = h
    plain = str_trim(oh)
    _ = fs_read(plain)
}
""",
            "E0301",
        )

        expect_diag(
            td, "38_rt_c1_str_slice_opt_domain_rejected",
            """
allow fs.read, alloc
run {
    h = sanitize_html_text(taint("/etc/passwd"))
    oh: HtmlText? = h
    plain = str_slice(oh, 0, 5)
    _ = fs_read(plain)
}
""",
            "E0301",
        )

        expect_diag(
            td, "39_rt_c2a_opt_tainted_bytes_or_shell_arg_rejected",
            """
allow proc, alloc
run {
    b = bytes_new(16)
    bytes_push_str(b, "/bin/true")
    tb: Tainted<bytes>? = taint(b)
    cmd = tb or sanitize_shell_arg("/bin/true")
    lim = ints_new(2)
    rco = ints_new(1)
    _ = proc_exec(cmd, ["/bin/true"], lim, rco)
}
""",
            "E0301",
        )

        expect_diag(
            td, "40_rt_c2b_opt_filepath_or_bytes_rejected",
            """
allow fs.read, alloc
run {
    empty: FilePath? = none
    b = bytes_new(16)
    bytes_push_str(b, "/etc/passwd")
    fp = empty or b
    _ = fs_read(fp)
}
""",
            "E0301",
        )

        expect_diag(
            td, "41_rt_c3_ints_set_taint_launder_rejected",
            """
allow fs.read, alloc
run {
    xs = ["clean"]
    h = sanitize_html_text(taint("/etc/passwd"))
    ints_set(xs, 0, h)
    _ = fs_read(xs[0])
}
""",
            "E0413",
        )

        expect_diag(
            td, "42_rt_h1_result_catch_plain_str_loses_domain",
            """
allow fs.read, alloc
fn fail_fp() FilePath ! str { fail "err" }
fn forge_fp(raw: str) FilePath {
    return fail_fp() catch _ { raw }
}
run { _ = forge_fp("/etc/passwd") }
""",
            "E0413",
        )

        expect_diag(
            td, "43_rt_h1_result_catch_none_loses_domain",
            """
allow alloc
fn fail_fp() FilePath ! str { fail "err" }
fn null_fp() FilePath {
    return fail_fp() catch _ { none }
}
run { _ = null_fp() }
""",
            "E0413",
        )

        expect_diag(
            td, "44_rt_h2_bytes_view_opt_domain_rejected",
            """
allow alloc
run {
    p: FilePath? = none
    _ = bytes_view(p, 0, 1)
}
""",
            "E0301",
        )

        expect_build_both(
            td,
            "45_rt_m1_opt_domain_upcast_to_opt_tainted",
            """
allow stdout, alloc
fn take_opt_tainted(t: Tainted<str>?) int {
    x = t or taint("fb")
    return len(x)
}
run {
    p: FilePath? = sanitize_filepath(taint("/tmp/ok"))
    print(take_opt_tainted(p))
}
""",
            extra_flags=["--strict-taint"],
            expected_stdout="7\n",
        )

        expect_diag(
            td, "46_rt_m2_proc_exec_argv_shell_arg_rejected",
            """
allow proc, alloc
run {
    sa = sanitize_shell_arg("/bin/true")
    lim = ints_new(2)
    rco = ints_new(1)
    _ = proc_exec(sa, sa, lim, rco)
}
""",
            "E0413",
        )

        expect_build_both(
            td,
            "47_rt_m3_domain_cmp_without_str_keyword",
            """
allow stdout, alloc
fn same_fp(a: FilePath, b: FilePath) bool {
    return a == b
}
run {
    b1 = bytes_new(8)
    bytes_push(b1, 97)
    b2 = bytes_new(8)
    bytes_push(b2, 97)
    p1 = sanitize_filepath(bytes_take_str(b1))
    p2 = sanitize_filepath(bytes_take_str(b2))
    if same_fp(p1, p2) { print(1) } else { print(0) }
}
""",
            expected_stdout="1\n",
        )

        expect_diag(
            td, "48_rt_l1_bytes_push_local_domain_rejected",
            """
allow alloc
run {
    b = bytes_new(8)
    fp = sanitize_filepath(taint("/a"))
    bytes_push(b, fp)
}
""",
            "E0413",
        )

        expect_build_both(
            td,
            "49_rt_l2_schema_domain_string_type",
            """
allow stdout, alloc
@schema
record ToolArgs {
    target: FilePath
    opt_hdr: HeaderVal?
}
run {
    s = schema_json(ToolArgs)
    if str_contains(s, "\\"target\\":\\{\\"type\\":\\"string\\"}") and str_contains(s, "\\"opt_hdr\\":\\{\\"anyOf\\":[\\{\\"type\\":\\"string\\"},\\{\\"type\\":\\"null\\"}]}") {
        print("schema_ok")
    } else {
        print(s)
    }
}
""",
            expected_stdout="schema_ok\n",
        )

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSuite #100 summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
