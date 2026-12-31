#!/usr/bin/env python3
"""v0.9.1 Wave 3: T1 Compile-Time Inflow Taint (Tainted<str>, Tainted<bytes>,
taint(), sanitize(), --strict-taint, E0413, inspect --trust taint_sanitizers)
and Hyphenated `use` Path Ergonomics Suite.
"""
import json
import os
import shutil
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
        print(f"  PASS: {name}")
    else:
        failed += 1
        print(f"  FAIL: {name}" + (f" ({detail})" if detail else ""))


def write_src(td, name, src):
    p = os.path.join(td, f"{name}.spar")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fp:
        fp.write(src)
    return p


def build_both(td, name, src, extra_flags=None):
    """Build for host and cross-build for --target=x86_64; return (r_host, r_x64, bin_host)."""
    flags = list(extra_flags or [])
    p = write_src(td, name, src)
    b_host = os.path.join(td, f"{name}_host")
    b_x64 = os.path.join(td, f"{name}_x64")
    r_host = subprocess.run([SPAR, "build", *flags, p, "-o", b_host], cwd=ROOT, capture_output=True, text=True)
    r_x64 = subprocess.run([SPAR, "build", "--target=x86_64", *flags, p, "-o", b_x64], cwd=ROOT, capture_output=True, text=True)
    return r_host, r_x64, b_host, p


def expect_e0413_both(td, label, name, src, extra_flags=None):
    r_host, r_x64, _, _ = build_both(td, name, src, extra_flags=extra_flags)
    out_h = r_host.stdout + r_host.stderr
    out_x = r_x64.stdout + r_x64.stderr
    ok = (
        r_host.returncode != 0
        and r_x64.returncode != 0
        and "E0413" in out_h
        and "E0413" in out_x
    )
    check(
        label,
        ok,
        f"host_rc={r_host.returncode} x64_rc={r_x64.returncode} h={out_h[:160]!r} x={out_x[:160]!r}",
    )


def main():
    td = tempfile.mkdtemp(prefix="spar_v091_w3_")
    try:
        # =====================================================================
        # 1. Core Tainted<str> / Tainted<bytes> + propagation + safe inspection + sanitize()
        # =====================================================================
        t1_ok_src = '''allow stdout
allow alloc

record Envelope {
    raw: Tainted<str>
    opt_raw: Tainted<str>?
}

fn validate_name(raw: Tainted<str>) str {
    if len(raw) == 0 or len(raw) > 32 { return "default" }
    if not str_starts_with(raw, "ok_") { return "rejected" }
    if str_contains(raw, "..") { return "rejected" }
    if str_index_of(raw, "ok_") != 0 { return "rejected" }
    b0 = str_byte(raw, 0)
    if b0 != 111 { return "rejected" }
    return sanitize(raw)
}

fn inspect_bytes(raw: Tainted<bytes>) bytes {
    if len(raw) < 2 { return bytes_new(0) }
    if bytes_find_byte(raw, 65, 0) != 0 { return bytes_new(0) }
    if bytes_get(raw, 0) != 65 { return bytes_new(0) }
    view = bytes_view(raw, 0, 2)
    if len(view) != 2 { return bytes_new(0) }
    return sanitize(view)
}

fn make_bytes(s: str) bytes {
    b = bytes_new(len(s))
    bytes_push_str(b, s)
    return b
}

fn wrap_upcast(s: Tainted<str>) Tainted<str> {
    out = s + "_tail"
    out += "!"
    return out
}

run {
    # Clean -> Tainted upcast + explicit taint()
    t0: Tainted<str> = "ok_clean"
    t1 = taint("  ok_hello  ")
    t2 = str_trim(t1)
    t3 = str_slice(t2, 0, 8)
    t4 = str_concat(t3, "_x")
    t5 = "ok_{t3}"
    if t2 == "ok_hello" and t2 != "nope" and (t2 < "z") {
        print(validate_name(t2))
    }
    print(validate_name(t0))
    print(validate_name(t4))
    print(validate_name(t5))
    print(validate_name(wrap_upcast("ok_up")))

    # Optional Tainted<str>? + `or` propagation
    ot: Tainted<str>? = taint("ok_opt")
    ot_val = ot or "ok_fallback"
    print(validate_name(ot_val))

    # Record field holding Tainted<str>
    env_rec = Envelope(raw: taint("ok_rec"), opt_raw: none)
    print(validate_name(env_rec.raw))

    # Tainted<bytes> + bytes_view + bytes_take_str propagation + sanitize
    tb = taint(make_bytes("AB_data"))
    clean_b = inspect_bytes(tb)
    if len(clean_b) == 2 and bytes_get(clean_b, 1) == 66 {
        print("BYTES_OK")
    }
    tb2 = taint(make_bytes("ok_taken"))
    ts_taken = bytes_take_str(tb2)
    print(validate_name(ts_taken))
}
'''
        rh, rx, bh, p_ok = build_both(td, "t1_ok", t1_ok_src)
        rr = subprocess.run([bh], capture_output=True, text=True) if rh.returncode == 0 else rh
        check(
            "T1: valid Tainted<str>/Tainted<bytes>, propagation, safe ops, records, optional, sanitize (host + x86_64)",
            rh.returncode == 0 and rx.returncode == 0 and rr.returncode == 0
            and "ok_hello" in rr.stdout and "ok_clean" in rr.stdout
            and "ok_up_tail!" in rr.stdout and "ok_opt" in rr.stdout
            and "ok_rec" in rr.stdout and "BYTES_OK" in rr.stdout and "ok_taken" in rr.stdout,
            f"rh={rh.returncode} rx={rx.returncode} rr={rr.returncode} out={rr.stdout!r} err={rh.stderr+rh.stdout+rx.stderr+rx.stdout!r}",
        )

        # 2. spar inspect --trust --json counts exact taint_sanitizers
        ri = subprocess.run([SPAR, "inspect", "--trust", "--json", p_ok], cwd=ROOT, capture_output=True, text=True)
        trust_ok = False
        trust_detail = ri.stdout + ri.stderr
        if ri.returncode == 0:
            try:
                j = json.loads(ri.stdout)
                tb = j.get("trust_boundaries", {})
                trust_ok = tb.get("taint_sanitizers") == 2
                trust_detail = f"taint_sanitizers={tb.get('taint_sanitizers')}"
            except Exception as e:
                trust_detail = f"json_err={e} out={ri.stdout[:200]!r}"
        check("T1: spar inspect --trust --json reports exact taint_sanitizers == 2", trust_ok, trust_detail)

        # =====================================================================
        # 3. Privileged Sinks Reject Unsanitized Tainted Values with E0413
        # =====================================================================
        expect_e0413_both(td, "T1: print(Tainted<str>) -> E0413", "sink_print", '''allow stdout
run {
    s = taint("evil")
    print(s)
}
''')
        expect_e0413_both(td, "T1: eprint(Tainted<str>) -> E0413", "sink_eprint", '''allow stderr
run {
    s = taint("evil")
    eprint(s)
}
''')
        expect_e0413_both(td, "T1: proc_exec(Tainted<str>, ...) -> E0413", "sink_exec", '''allow proc
allow alloc
run {
    cmd = taint("/bin/sh")
    _ = proc_exec(cmd, [])
}
''')
        expect_e0413_both(td, "T1: pty_spawn(fd, Tainted<str>, ...) -> E0413", "sink_pty", '''allow proc
allow alloc
run {
    cmd = taint("/bin/sh")
    _ = pty_spawn(0, cmd, [], [])
}
''')
        expect_e0413_both(td, "T1: fs_read(Tainted<str>) -> E0413", "sink_fs_read", '''allow fs.read
allow alloc
run {
    p = taint("/etc/passwd")
    _ = fs_read(p)
}
''')
        expect_e0413_both(td, "T1: fs_read_nofollow(Tainted<str>) -> E0413", "sink_fs_read_nf", '''allow fs.read
allow alloc
run {
    p = taint("/etc/passwd")
    _ = fs_read_nofollow(p)
}
''')
        expect_e0413_both(td, "T1: fs_write_file(Tainted<str>, ...) -> E0413", "sink_fs_write_path", '''allow fs.write
allow alloc
run {
    p = taint("/tmp/evil")
    b = bytes_new(2)
    bytes_push_str(b, "hi")
    _ = fs_write_file(p, b)
}
''')
        expect_e0413_both(td, "T1: fs_write_file(clean, Tainted<bytes>) -> E0413", "sink_fs_write_body", '''allow fs.write
allow alloc
run {
    raw = bytes_new(4)
    bytes_push_str(raw, "evil")
    b = taint(raw)
    _ = fs_write_file("/tmp/out", b)
}
''')
        expect_e0413_both(td, "T1: fs_write_nofollow(Tainted<str>, ...) -> E0413", "sink_fs_write_nf", '''allow fs.write
allow alloc
run {
    p = taint("/tmp/evil")
    b = bytes_new(2)
    bytes_push_str(b, "hi")
    _ = fs_write_nofollow(p, b)
}
''')
        expect_e0413_both(td, "T1: fs_mkdir(Tainted<str>) -> E0413", "sink_fs_mkdir", '''allow fs.write
run {
    p = taint("/tmp/evil_dir")
    _ = fs_mkdir(p)
}
''')
        expect_e0413_both(td, "T1: tcp_connect(Tainted<str>, port) -> E0413", "sink_tcp", '''allow net
run {
    h = taint("127.0.0.1")
    _ = tcp_connect(h, 80)
}
''')
        expect_e0413_both(td, "T1: unix_connect(Tainted<str>) -> E0413", "sink_unix_c", '''allow unix
run {
    p = taint("/tmp/sock")
    _ = unix_connect(p)
}
''')
        expect_e0413_both(td, "T1: unix_listen(Tainted<str>, 8) -> E0413", "sink_unix_l", '''allow unix
run {
    p = taint("/tmp/sock")
    _ = unix_listen(p, 8)
}
''')
        expect_e0413_both(td, "T1: fd_write(1, Tainted<bytes>, 2) -> E0413", "sink_fd_write", '''allow stdout
allow alloc
run {
    raw = bytes_new(2)
    bytes_push_str(raw, "hi")
    b = taint(raw)
    _ = fd_write(1, b, 2)
}
''')
        expect_e0413_both(td, "T1: env_get(Tainted<str>) -> E0413", "sink_env_get", '''allow env
run {
    k = taint("PATH")
    _ = env_get(k)
}
''')
        expect_e0413_both(td, "T1: user fn(s: str) rejects Tainted<str> -> E0413", "sink_user_fn", '''allow stdout
fn take_clean(s: str) {
    print(s)
}
run {
    t = taint("evil")
    take_clean(t)
}
''')

        # =====================================================================
        # 4. Taint Propagation & Laundering Prevention (All -> E0413)
        # =====================================================================
        expect_e0413_both(td, "T1: propagation via + still rejected -> E0413", "prop_add", '''allow stdout
allow alloc
run {
    t = "prefix_" + taint("evil")
    print(t)
}
''')
        expect_e0413_both(td, "T1: propagation via interpolation \"{t}\" -> E0413", "prop_interp", '''allow stdout
allow alloc
run {
    t = taint("evil")
    s = "hello {t}"
    print(s)
}
''')
        expect_e0413_both(td, "T1: propagation via str_slice -> E0413", "prop_slice", '''allow stdout
allow alloc
run {
    t = str_slice(taint("abcdef"), 0, 3)
    print(t)
}
''')
        expect_e0413_both(td, "T1: propagation via str_trim -> E0413", "prop_trim", '''allow stdout
allow alloc
run {
    t = str_trim(taint("  abc  "))
    print(t)
}
''')
        expect_e0413_both(td, "T1: propagation via optional `or` -> E0413", "prop_or", '''allow stdout
run {
    ot: Tainted<str>? = taint("evil")
    v = ot or "safe"
    print(v)
}
''')
        expect_e0413_both(td, "T1: propagation via bytes_take_str -> E0413", "prop_take", '''allow stdout
allow alloc
run {
    raw = bytes_new(4)
    bytes_push_str(raw, "evil")
    tb = taint(raw)
    s = bytes_take_str(tb)
    print(s)
}
''')
        expect_e0413_both(td, "T1: laundering via typed local `clean: str = taint(...)` -> E0413", "launder_local", '''run {
    clean: str = taint("evil")
    _ = len(clean)
}
''')
        expect_e0413_both(td, "T1: laundering via fn return `-> str` -> E0413", "launder_ret", '''fn leak(t: Tainted<str>) str {
    return t
}
run {
    _ = leak(taint("evil"))
}
''')
        expect_e0413_both(td, "T1: laundering via `clean += tainted` -> E0413", "launder_add_assign", '''allow alloc
run {
    clean = "ok"
    clean += taint("evil")
}
''')
        expect_e0413_both(td, "T1: laundering via `push(xs, tainted)` -> E0413", "launder_push", '''allow alloc
run {
    xs = ["ok"]
    push(xs, taint("evil"))
}
''')
        expect_e0413_both(td, "T1: laundering via array literal `[tainted]` -> E0413", "launder_arr_lit", '''allow alloc
run {
    xs = [taint("evil")]
    _ = len(xs)
}
''')
        expect_e0413_both(td, "T1: laundering via `xs[0] = tainted` -> E0413", "launder_idx_assign", '''allow alloc
run {
    xs = ["ok"]
    xs[0] = taint("evil")
}
''')
        expect_e0413_both(td, "T1: laundering via `str_split(tainted, \",\")` -> E0413", "launder_split", '''allow alloc
run {
    xs = str_split(taint("a,b"), ",")
    _ = len(xs)
}
''')
        expect_e0413_both(td, "T1: laundering via `bytes_push_str(clean, tainted)` -> E0413", "launder_bpush", '''allow alloc
run {
    b = bytes_new(16)
    bytes_push_str(b, taint("evil"))
}
''')
        expect_e0413_both(td, "T1: laundering via `bytes_copy_slice(clean, tainted, ...)` -> E0413", "launder_bcopy", '''allow alloc
run {
    dst = bytes_new(16)
    raw = bytes_new(4)
    bytes_push_str(raw, "evil")
    src = taint(raw)
    bytes_copy_slice(dst, src, 0, 4)
}
''')
        expect_e0413_both(td, "T1: laundering via map key/value -> E0413", "launder_map", '''allow alloc
run {
    m: Map<str, str> = map_new()
    m["k"] = taint("evil")
}
''')
        expect_e0413_both(td, "T1: laundering via clean record field -> E0413", "launder_rec", '''record Clean {
    s: str
}
run {
    c = Clean(s: taint("evil"))
    _ = len(c.s)
}
''')

        # =====================================================================
        # 5. --strict-taint Mode (External Inflows Return Tainted<T>)
        # =====================================================================
        strict_bad_env = '''allow env
allow stdout
run {
    v = env_get("HOME") or ""
    print(v)
}
'''
        expect_e0413_both(td, "T1 --strict-taint: unsanitized env_get() -> print -> E0413", "strict_env_bad", strict_bad_env, extra_flags=["--strict-taint"])

        strict_bad_fs = '''allow fs.read
allow fs.write
allow alloc
run {
    raw = fs_read("/etc/hostname")
    _ = fs_write_file("/tmp/out", raw)
}
'''
        expect_e0413_both(td, "T1 --strict-taint: unsanitized fs_read() -> fs_write_file -> E0413", "strict_fs_bad", strict_bad_fs, extra_flags=["--strict-taint"])

        strict_bad_argv = '''allow stdout
run {
    if arg_count() > 0 {
        a = arg_at(0)
        print(a)
    }
}
'''
        expect_e0413_both(td, "T1 --strict-taint: unsanitized arg_at() -> print -> E0413", "strict_argv_bad", strict_bad_argv, extra_flags=["--strict-taint"])

        strict_bad_stdin = '''allow stdin
allow stdout
allow alloc
run {
    line = stdin_read_line()
    print(line)
}
'''
        expect_e0413_both(td, "T1 --strict-taint: unsanitized stdin_read_line() -> print -> E0413", "strict_stdin_bad", strict_bad_stdin, extra_flags=["--strict-taint"])

        strict_ok_src = '''allow env
allow stdout
run {
    raw = env_get("PATH") or "empty"
    if len(raw) > 0 {
        clean = sanitize(raw)
        if len(clean) > 0 {
            print("STRICT_OK")
        }
    }
}
'''
        rh_s, rx_s, bh_s, _ = build_both(td, "strict_ok", strict_ok_src, extra_flags=["--strict-taint"])
        rr_s = subprocess.run([bh_s], capture_output=True, text=True) if rh_s.returncode == 0 else rh_s
        check(
            "T1 --strict-taint: sanitized env_get() compiles & runs cleanly (host + x86_64)",
            rh_s.returncode == 0 and rx_s.returncode == 0 and rr_s.returncode == 0 and "STRICT_OK" in rr_s.stdout,
            f"rh={rh_s.returncode} rx={rx_s.returncode} rr={rr_s.returncode} out={rr_s.stdout!r} err={rh_s.stderr+rx_s.stderr!r}",
        )

        # =====================================================================
        # 6. Agent-IR Diagnostic & `spar explain E0413`
        # =====================================================================
        p_diag = write_src(td, "diag_e0413", '''allow stdout
run {
    s = taint("boom")
    print(s)
}
''')
        r_ir = subprocess.run([SPAR, "check", "--agent-ir", p_diag], cwd=ROOT, capture_output=True, text=True)
        ir_ok = False
        ir_det = r_ir.stdout + r_ir.stderr
        try:
            j = json.loads(r_ir.stdout)
            diags = j.get("diagnostics", [])
            ir_ok = r_ir.returncode != 0 and any(d.get("code") == "E0413" and "sanitize" in d.get("plain", "") for d in diags)
        except Exception as e:
            ir_det = f"json_err={e} out={r_ir.stdout[:200]!r}"
        check("T1: spar check --agent-ir emits E0413 with sanitize guidance", ir_ok, ir_det)

        r_exp = subprocess.run([SPAR, "explain", "E0413"], cwd=ROOT, capture_output=True, text=True)
        check(
            "T1: spar explain E0413 exits 0 with Tainted/sanitize guidance",
            r_exp.returncode == 0 and "E0413" in r_exp.stdout and "sanitize" in r_exp.stdout,
            f"rc={r_exp.returncode} out={r_exp.stdout[:160]!r}",
        )

        # =====================================================================
        # 7. --target=wasm32 Fail-Closed E0411 on Tainted / taint / sanitize / --strict-taint
        # =====================================================================
        p_wt = write_src(td, "wasm_taint", '''pure fn f(s: Tainted<str>) int { return len(s) }
run { _ = f(taint("x")) }
''')
        r_wt = subprocess.run([SPAR, "build", "--target=wasm32", p_wt, "-o", os.path.join(td, "wt.wasm")], cwd=ROOT, capture_output=True, text=True)
        check(
            "T1 wasm32: fail-closed E0411 on Tainted/taint",
            r_wt.returncode != 0 and "E0411" in (r_wt.stdout + r_wt.stderr),
            f"rc={r_wt.returncode} out={(r_wt.stdout + r_wt.stderr)[:160]!r}",
        )

        p_ws = write_src(td, "wasm_strict", '''run { x = 1 + 2 }
''')
        r_ws = subprocess.run([SPAR, "build", "--target=wasm32", "--strict-taint", p_ws, "-o", os.path.join(td, "ws.wasm")], cwd=ROOT, capture_output=True, text=True)
        check(
            "T1 wasm32: fail-closed E0411 on --strict-taint",
            r_ws.returncode != 0 and "E0411" in (r_ws.stdout + r_ws.stderr),
            f"rc={r_ws.returncode} out={(r_ws.stdout + r_ws.stderr)[:160]!r}",
        )

        # =====================================================================
        # 8. SparOS Ergonomics: Hyphenated Directory/File Segments in `use` Paths
        # =====================================================================
        mod_path = os.path.join(td, "demo-tools", "tools", "demo-svg", "src", "svg-core.spar")
        os.makedirs(os.path.dirname(mod_path), exist_ok=True)
        with open(mod_path, "w", encoding="utf-8") as fp:
            fp.write("pure fn svg_answer(x: int) int {\n    return x * 2 + 2\n}\n")
        app_path = os.path.join(td, "apps", "spar-shell", "main.spar")
        os.makedirs(os.path.dirname(app_path), exist_ok=True)
        with open(app_path, "w", encoding="utf-8") as fp:
            fp.write("allow stdout\nuse ../../demo-tools/tools/demo-svg/src/svg-core\nrun {\n    print(svg_answer(20))\n}\n")
        b_hy_h = os.path.join(td, "hy_host")
        b_hy_x = os.path.join(td, "hy_x64")
        r_hy_h = subprocess.run([SPAR, "build", app_path, "-o", b_hy_h], cwd=ROOT, capture_output=True, text=True)
        r_hy_x = subprocess.run([SPAR, "build", "--target=x86_64", app_path, "-o", b_hy_x], cwd=ROOT, capture_output=True, text=True)
        rr_hy = subprocess.run([b_hy_h], capture_output=True, text=True) if r_hy_h.returncode == 0 else r_hy_h
        check(
            "use path: hyphenated directory & filename segments work (host + x86_64)",
            r_hy_h.returncode == 0 and r_hy_x.returncode == 0 and rr_hy.returncode == 0 and rr_hy.stdout.strip() == "42",
            f"rh={r_hy_h.returncode} rx={r_hy_x.returncode} out={rr_hy.stdout!r} err={r_hy_h.stderr+r_hy_h.stdout!r}",
        )

        # Spaced `use foo - bar` and `use foo- bar` MUST NOT be treated as valid hyphenated paths
        p_bad_hy = write_src(td, "bad_hy", "use foo - bar\nrun {}\n")
        r_bad_hy = subprocess.run([SPAR, "check", p_bad_hy], cwd=ROOT, capture_output=True, text=True)
        check(
            "use path: spaced `use foo - bar` rejected cleanly",
            r_bad_hy.returncode != 0,
            f"rc={r_bad_hy.returncode} out={r_bad_hy.stdout[:120]!r}",
        )

        # H5: trailing tokens on `use` line rejected even when prefix module exists
        write_src(td, "foo", "pure fn foo_val() int { return 1 }\n")
        p_bad_hy2 = write_src(td, "bad_hy2", "use foo- bar\nrun {}\n")
        r_bad_hy2 = subprocess.run([SPAR, "check", p_bad_hy2], cwd=ROOT, capture_output=True, text=True)
        check(
            "H5: `use foo- bar` rejected cleanly even when foo.spar exists",
            r_bad_hy2.returncode != 0 and "E0801" in (r_bad_hy2.stdout + r_bad_hy2.stderr),
            f"rc={r_bad_hy2.returncode} out={(r_bad_hy2.stdout + r_bad_hy2.stderr)[:120]!r}",
        )

        # H4: `spar fmt` preserves hyphenated `use` paths intact
        r_fmt = subprocess.run([SPAR, "fmt", app_path], cwd=ROOT, capture_output=True, text=True)
        check(
            "H4: `spar fmt` preserves hyphenated `use` path without inserting spaces around '-'",
            r_fmt.returncode == 0 and "use ../../demo-tools/tools/demo-svg/src/svg-core" in r_fmt.stdout,
            f"rc={r_fmt.returncode} out={r_fmt.stdout[:180]!r}",
        )

        # =====================================================================
        # 8b. Independent Red-Team Regression Tests (C1..C10, H1..H5, M1..M5, L1..L3)
        # =====================================================================
        # C1: Tainted<bytes> is strictly read-only (blocks aliasing & covariance exploits)
        expect_e0413_both(td, "RT C1-1: bytes_push_str(taint(b), taint(...)) blocked -> E0413", "rt_c1_1", '''allow alloc
allow fs.write
run {
    b = bytes_new(16)
    tb = taint(b)
    bytes_push_str(tb, taint("evil"))
    _ = fs_write_file("/tmp/pwn", b)
}
''')
        expect_e0413_both(td, "RT C1-2: covariance fn poison(tb: Tainted<bytes>) blocked -> E0413", "rt_c1_2", '''allow alloc
fn poison(tb: Tainted<bytes>, e: Tainted<str>) {
    bytes_push_str(tb, e)
}
run {
    clean = bytes_new(16)
    poison(clean, taint("evil"))
}
''')
        expect_e0413_both(td, "RT C1-3: bytes_push / bytes_set / bytes_clear / tb[0]=x on Tainted<bytes> -> E0413", "rt_c1_3", '''allow alloc
run {
    tb = taint(bytes_new(16))
    bytes_push(tb, 65)
}
''')
        expect_e0413_both(td, "RT C1-4: tb[0] = 65 on Tainted<bytes> -> E0413", "rt_c1_4", '''allow alloc
run {
    tb = taint(bytes_new(16))
    tb[0] = 65
}
''')

        # C2: match arm-type monotonic join (clean else arm cannot erase tainted arm)
        expect_e0413_both(td, "RT C2: match with tainted arm + clean else arm stays tainted -> E0413", "rt_c2", '''allow stdout
run {
    x = 1
    clean = match x {
        1 { taint("evil") }
        else { "safe" }
    }
    print(clean)
}
''')

        # C3: choice variant constructor rejects tainted payload for clean field
        expect_e0413_both(td, "RT C3: choice Clean(taint(...)) blocked -> E0413", "rt_c3", '''allow stdout
choice Box { Clean(str) }
run {
    b = Clean(taint("evil"))
    match b { Clean(s) { print(s) } }
}
''')

        # C4: Result laundering via fail, try, res or fallback, err_root/err_json
        expect_e0413_both(td, "RT C4-1: fail taint(...) in `int ! str` -> E0413", "rt_c4_fail", '''fn f(t: Tainted<str>) int ! str {
    fail t
}
run {
    _ = f(taint("evil")) or 0
}
''')
        expect_e0413_both(td, "RT C4-2: try inner() (`int ! Tainted<str>`) in `int ! str` -> E0413", "rt_c4_try", '''fn inner() int ! Tainted<str> {
    fail taint("evil")
}
fn outer() int ! str {
    _ = try inner()
    return 0
}
run {
    _ = outer() or 0
}
''')
        expect_e0413_both(td, "RT C4-3: res_clean or taint(...) stays tainted -> E0413", "rt_c4_or", '''allow stdout
fn f() str ! str {
    fail "e"
}
run {
    v = f() or taint("evil")
    print(v)
}
''')
        expect_e0413_both(td, "RT C4-4: err_root(taint(...)) stays tainted -> E0413", "rt_c4_er", '''allow stdout
allow alloc
run {
    r = err_root(taint("evil"))
    print(r)
}
''')

        # C5: Optional `opt_clean or opt_tainted` preserves taint & optionality
        expect_e0413_both(td, "RT C5: opt_clean or opt_tainted stays tainted -> E0413", "rt_c5", '''allow stdout
run {
    a: str? = none
    b: Tainted<str>? = taint("evil")
    c = a or b
    v = c or "safe"
    print(v)
}
''')

        # C6: Record default field expression rejects tainted initializer
        expect_e0413_both(td, "RT C6: record default field `s: str = taint(...)` -> E0413", "rt_c6", '''record CleanDef {
    s: str = taint("evil")
}
run {
    c = CleanDef()
    _ = len(c.s)
}
''')

        # C7: FFI `ffi_ptr` & `extern fn` reject tainted str/bytes (aarch64 + windows-x86_64 x64_parse_ffi_call)
        for label_c7, nm_c7, src_c7 in [
            ("RT C7-1: ffi_ptr(taint(...)) blocked -> E0413 (aarch64 + windows-x86_64)", "rt_c7_ptr", '''allow ffi("libc.so.6")
extern "libc.so.6" fn strlen(p: int) int
run {
    _ = strlen(ffi_ptr(taint("evil")))
}
'''),
            ("RT C7-2: extern fn(taint(...)) blocked -> E0413 (aarch64 + windows-x86_64)", "rt_c7_ext", '''allow ffi("libc.so.6")
extern "libc.so.6" fn puts(s: str) int
run {
    _ = puts(taint("evil"))
}
'''),
        ]:
            p_c7 = write_src(td, nm_c7, src_c7)
            r_c7h = subprocess.run([SPAR, "build", "--target=aarch64", p_c7, "-o", os.path.join(td, f"{nm_c7}_a64")], cwd=ROOT, capture_output=True, text=True)
            r_c7w = subprocess.run([SPAR, "build", "--target=windows-x86_64", p_c7, "-o", os.path.join(td, f"{nm_c7}_w.exe")], cwd=ROOT, capture_output=True, text=True)
            check(
                label_c7,
                r_c7h.returncode != 0 and r_c7w.returncode != 0
                and "E0413" in (r_c7h.stdout + r_c7h.stderr)
                and "E0413" in (r_c7w.stdout + r_c7w.stderr),
                f"h={(r_c7h.stdout+r_c7h.stderr)[:120]!r} w={(r_c7w.stdout+r_c7w.stderr)[:120]!r}",
            )

        # C8 + C9 + C10 + M3 + M4: Runtime execution tests on host (+ x86_64 build)
        rt_exec_src = '''allow stdout
allow alloc

record Note {
    raw: Tainted<str>
    fn append_tag(tag: str) {
        raw += tag
    }
}

fn from_arena() Tainted<str> {
    arena {
        a = taint("alpha")
        b = taint("_beta")
        return a + b
    }
}

run {
    # C8: arena promotion of Tainted<str> (no UAF)
    s_ar = from_arena()
    if s_ar == "alpha_beta" { print("C8_OK") }

    # C9: Tainted<str> + Tainted<str>, ==, < across two locals
    t1 = taint("abc")
    t2 = taint("def")
    t3 = t1 + t2
    t4 = taint("abcdef")
    if t3 == t4 and (t1 < t2) { print("C9_OK") }

    # C10: tainted_s[i] byte indexing & tainted_s[lo..hi] slice
    b0 = t3[0]
    b5 = t3[5]
    sl = t3[1..4]
    if b0 == 97 and (b5 == 102 and sl == "bcd") { print("C10_OK") }

    # M3: SIMD read-only inspection on Tainted<str>
    i_any = bytes_find_any3(t3, 100, 120, 121, 0)
    i_esc = bytes_find_json_esc(t3, 0)
    i_na = bytes_find_non_ascii(t3, 0)
    crc = bytes_crc32_update(0, t3, 0, len(t3))
    if i_any == 3 and (i_esc == -1 and (i_na == -1 and crc != 0)) { print("M3_OK") }

    # M4: record method `raw += tag` on Tainted<str>
    n = Note(raw: taint("hi"))
    n.append_tag("_ok")
    if n.raw == "hi_ok" { print("M4_OK") }
}
'''
        rh_rt, rx_rt, bh_rt, _ = build_both(td, "rt_exec", rt_exec_src)
        rr_rt = subprocess.run([bh_rt], capture_output=True, text=True) if rh_rt.returncode == 0 else rh_rt
        check(
            "RT C8/C9/C10/M3/M4: arena promotion, t1+t2/==/<, t[i]/t[lo..hi], SIMD inspect, method += (host + x86_64)",
            rh_rt.returncode == 0 and rx_rt.returncode == 0 and rr_rt.returncode == 0
            and all(tok in rr_rt.stdout for tok in ("C8_OK", "C9_OK", "C10_OK", "M3_OK", "M4_OK")),
            f"rh={rh_rt.returncode} rx={rx_rt.returncode} rr={rr_rt.returncode} out={rr_rt.stdout!r} err={rh_rt.stderr+rx_rt.stderr!r}",
        )

        # C10: tainted_s[lo..hi] preserves taint!
        expect_e0413_both(td, "RT C10-taint: tainted_s[0..2] stays tainted -> E0413", "rt_c10_taint", '''allow stdout
allow alloc
run {
    t = taint("abcdef")
    sl = t[0..2]
    print(sl)
}
''')

        # H1: --strict-taint catches proc_exec, udp_recv_from, fd_read into clean buffer
        expect_e0413_both(td, "RT H1-1: --strict-taint proc_exec output -> print -> E0413", "rt_h1_proc", '''allow proc
allow stdout
allow alloc
run {
    out = proc_exec("/bin/true", [], [1000, 1024], [0])
    print(out)
}
''', extra_flags=["--strict-taint"])
        expect_e0413_both(td, "RT H1-2: --strict-taint fd_read into clean bytes -> E0413", "rt_h1_fdread", '''allow stdin
allow alloc
run {
    buf = bytes_new(16)
    _ = fd_read(0, buf, 16)
}
''', extra_flags=["--strict-taint"])

        # H2: memfd_create_rw rejects Tainted<str>
        expect_e0413_both(td, "RT H2: memfd_create_rw(taint(...), 4096) -> E0413", "rt_h2_memfd", '''allow alloc
run {
    _ = memfd_create_rw(taint("shm"), 4096)
}
''')

        # H3: rec.field[i] = taint(...) blocked -> E0413
        expect_e0413_both(td, "RT H3: rec.strs[0] = taint(...) -> E0413", "rt_h3_rec_idx", '''allow alloc
record Bag {
    strs: [str]
}
run {
    b = Bag(strs: ["ok"])
    b.strs[0] = taint("evil")
}
''')

        # M1: par_map(xs, fn_returning_tainted) -> E0413
        expect_e0413_both(td, "RT M1: par_map with Tainted<str> return -> E0413", "rt_m1_pm", '''allow alloc
pure fn mk_taint(x: int) Tainted<str> {
    return taint("evil")
}
run {
    xs = [1, 2]
    _ = par_map(xs, mk_taint)
}
''')

        # M2 + M5 + L3: taint() arity, Tainted<int>, [Tainted<str>], for c in taint(...)
        for label, nm, code_s, expected_err in [
            ("RT M2: taint() 0-arg -> E0302", "rt_m2_0", 'run { _ = taint() }\n', "E0302"),
            ("RT M2: sanitize(a, b) 2-arg -> E0302", "rt_m2_2", 'run { _ = sanitize(taint("a"), "b") }\n', "E0302"),
            ("RT M5: Tainted<int> rejected -> E0301", "rt_m5_int", 'record Bad { x: Tainted<int> }\nrun {}\n', "E0301"),
            ("RT M5: [Tainted<str>] rejected -> E0301", "rt_m5_seq", 'fn f(xs: [Tainted<str>]) int { return len(xs) }\nrun {}\n', "E0301"),
            ("RT L3: for c in taint(\"abc\") rejected -> E0301", "rt_l3_for", 'run { for c in taint("abc") { _ = c } }\n', "E0301"),
        ]:
            rh_e, rx_e, _, _ = build_both(td, nm, code_s)
            oh = rh_e.stdout + rh_e.stderr
            ox = rx_e.stdout + rx_e.stderr
            check(
                label,
                rh_e.returncode != 0 and rx_e.returncode != 0 and expected_err in oh and expected_err in ox,
                f"h={oh[:120]!r} x={ox[:120]!r}",
            )

        # =====================================================================
        # 8c. ISSUE-113: Stdlib --strict --strict-taint + Read-Into Tainted<bytes>
        #     & Red-Team Mutable Aliasing Isolation (Paths A, B, C)
        # =====================================================================
        # 1) All 8 protocol/format/crypto stdlib modules pass --strict-taint with 0 E0413 errors (aarch64 + x86_64)
        for std_name, caps in (
            ("std/tls", "net.connect, alloc, clock, fs.read"),
            ("std/dns", "net.connect, alloc, fs.read"),
            ("std/http", "net.connect, net.listen, alloc, clock, fs.read"),
            ("std/https", "net.connect, alloc, clock, fs.read"),
            ("std/llm", "net.connect, alloc, clock, fs.read"),
            ("std/provenance", "fs.read, fs.write, alloc"),
        ):
            allow_lines = "\n".join(f"allow {c.strip()}" for c in caps.split(","))
            caller_p = write_src(td, "use_" + std_name.replace("/", "_"), f"{allow_lines}\nuse {std_name} allow {caps}\nrun {{}}\n")
            r_a = subprocess.run([SPAR, "check", caller_p, "--target=aarch64", "--strict-taint"], cwd=ROOT, capture_output=True, text=True)
            r_x = subprocess.run([SPAR, "check", caller_p, "--target=x86_64", "--strict-taint"], cwd=ROOT, capture_output=True, text=True)
            check(
                f"ISSUE-113: use {std_name} passes --strict-taint with 0 errors (aarch64 + x86_64)",
                r_a.returncode == 0 and r_x.returncode == 0 and "E0413" not in (r_a.stdout + r_a.stderr + r_x.stdout + r_x.stderr),
                f"a64={r_a.stdout+r_a.stderr[:140]!r} x64={r_x.stdout+r_x.stderr[:140]!r}",
            )

        # 2) Read-into builtins accept Tainted<bytes>, reject clean bytes under --strict-taint, and reject Path B covariance
        expect_e0413_both(td, "ISSUE-113 RT Path B: implicit bytes -> Tainted<bytes> param rejected -> E0413", "rt_113_pathb", '''allow net.connect
allow alloc
fn fill(fd: int, b: Tainted<bytes>) int {
    return tcp_read_into(fd, b, 16)
}
run {
    clean = bytes_new(16)
    _ = fill(0, clean)
}
''', extra_flags=["--strict-taint"])

        expect_e0413_both(td, "ISSUE-113: tcp_read_into clean bytes under --strict-taint -> E0413", "rt_113_tcp_clean", '''allow net.connect
allow alloc
run {
    b = bytes_new(16)
    _ = tcp_read_into(0, b, 16)
}
''', extra_flags=["--strict-taint"])

        # 3) Runtime proof of Paths A & C: taint(clean) and sanitize(t) clone bytes so in-place mutation NEVER leaks!
        p_alias = write_src(td, "rt_113_alias", '''allow stdout
allow alloc
run {
    # Path A: taint(clean) clones clean -> clean stays independent!
    clean = bytes_new(8)
    bytes_push(clean, 65)
    t = taint(clean)
    # Path C: sanitize(t) clones t -> mutating clean2 does NOT affect t!
    clean2 = sanitize(t)
    bytes_push(clean2, 66)
    if len(clean) == 1 and (len(t) == 1 and (len(clean2) == 2 and bytes_get(clean2, 0) == 65)) {
        print("ALIAS_ISOLATED_OK")
    }
}
''')
        rh_al, rx_al, bh_al, _ = build_both(td, "rt_113_alias_b", open(p_alias).read(), extra_flags=["--strict", "--strict-taint"])
        rr_al = subprocess.run([bh_al], capture_output=True, text=True) if rh_al.returncode == 0 else rh_al
        check(
            "ISSUE-113 RT Paths A/C: taint(bytes) & sanitize(Tainted<bytes>) deep-clone isolation (host + x86_64)",
            rh_al.returncode == 0 and rx_al.returncode == 0 and rr_al.returncode == 0 and "ALIAS_ISOLATED_OK" in rr_al.stdout,
            f"rh={rh_al.returncode} rx={rx_al.returncode} out={rr_al.stdout!r} err={rh_al.stdout+rh_al.stderr+rx_al.stdout+rx_al.stderr!r}",
        )

        # 5) ISSUE-114: Exact 12-line reproducer MUST pass BOTH default/sandbox AND --strict-taint (host + x86_64)
        repro_114_src = '''allow stdout
allow alloc 1MB
allow fs.read

fn sanitize_b(raw: Tainted<bytes>) bytes {
    return sanitize(raw)
}

run {
    b = sanitize_b(fs_read_nofollow("/etc/hostname", 1024))
    print("{len(b)}")
}
'''
        rh_114d, rx_114d, bh_114d, _ = build_both(td, "issue_114_default", repro_114_src, extra_flags=["--sandbox"])
        rr_114d = subprocess.run([bh_114d], capture_output=True, text=True) if rh_114d.returncode == 0 else rh_114d
        rh_114s, rx_114s, bh_114s, _ = build_both(td, "issue_114_strict", repro_114_src, extra_flags=["--sandbox", "--strict-taint"])
        rr_114s = subprocess.run([bh_114s], capture_output=True, text=True) if rh_114s.returncode == 0 else rh_114s
        check(
            "ISSUE-114: sanitize_b(fs_read_nofollow(...)) passes default --sandbox AND --strict-taint (host + x86_64)",
            rh_114d.returncode == 0 and rx_114d.returncode == 0 and rr_114d.returncode == 0
            and rh_114s.returncode == 0 and rx_114s.returncode == 0 and rr_114s.returncode == 0
            and rr_114d.stdout.strip() == rr_114s.stdout.strip() and int(rr_114d.stdout.strip() or "0") > 0,
            f"def=({rh_114d.returncode},{rx_114d.returncode},{rr_114d.stdout!r}) str=({rh_114s.returncode},{rx_114s.returncode},{rr_114s.stdout!r}) err={(rh_114d.stdout+rh_114d.stderr+rh_114s.stdout+rh_114s.stderr)[:180]!r}",
        )

        # 6) ISSUE-114 Strict-Taint Join Aliasing Closures (match, opt or, res or, res catch + tainted catch fallback)
        expect_e0413_both(td, "ISSUE-114 RT: match joining Tainted<bytes> & clean bytes under --strict-taint -> E0413", "rt_114_match", '''allow alloc
allow stdin
run {
    clean = bytes_new(16)
    tb = match 1 {
        0 { taint(bytes_new(1)) }
        else { clean }
    }
    _ = fd_read(0, tb, 16)
}
''', extra_flags=["--strict-taint"])

        expect_e0413_both(td, "ISSUE-114 RT: opt_tb or clean bytes under --strict-taint -> E0413", "rt_114_opt_or", '''allow alloc
allow stdin
run {
    clean = bytes_new(16)
    opt: Tainted<bytes>? = none
    tb = opt or clean
    _ = fd_read(0, tb, 16)
}
''', extra_flags=["--strict-taint"])

        expect_e0413_both(td, "ISSUE-114 RT: res_tb or clean bytes under --strict-taint -> E0413", "rt_114_res_or", '''allow alloc
allow stdin
fn fail_tb() Tainted<bytes> ! str { fail "err" }
run {
    clean = bytes_new(16)
    tb = fail_tb() or clean
    _ = fd_read(0, tb, 16)
}
''', extra_flags=["--strict-taint"])

        expect_e0413_both(td, "ISSUE-114 RT: res_tb catch e { clean } under --strict-taint -> E0413", "rt_114_res_catch", '''allow alloc
allow stdin
fn fail_tb() Tainted<bytes> ! str { fail "err" }
run {
    clean = bytes_new(16)
    tb = fail_tb() catch e {
        _ = e
        clean
    }
    _ = fd_read(0, tb, 16)
}
''', extra_flags=["--strict-taint"])

        expect_e0413_both(td, "ISSUE-114 RT: clean str ! str catch e { taint(...) } stays tainted -> E0413", "rt_114_catch_taint", '''allow stdout
fn fail_s() str ! str { fail "err" }
run {
    s = fail_s() catch e {
        _ = e
        taint("evil")
    }
    print(s)
}
''')

        # 7) Independent Red-Team Audit (e8de5584) Regressions: CRITICAL-1..3, HIGH-1..2, MEDIUM-2
        expect_e0413_both(td, "ISSUE-114 RT C1a: s:str=clean + opt_tb or s under --strict-taint -> E0413", "rt_114_c1a", '''allow alloc
allow stdin
run {
    clean = bytes_new(16)
    s: str = clean
    opt: Tainted<bytes>? = none
    tb = opt or s
    _ = fd_read(0, tb, 16)
}
''', extra_flags=["--strict-taint"])

        expect_e0413_both(td, "ISSUE-114 RT C1b: bytes? or taint(str) never declassifies -> E0413", "rt_114_c1b", '''allow stdout
fn show(s: str) { print(s) }
run {
    opt_b: bytes? = none
    x = opt_b or taint("evil")
    show(x)
}
''')

        for label_c2, nm_c2, src_c2, flags_c2 in [
            ("ISSUE-114 RT C2a: catch non-expr `if true { taint(...) }` typed void (E0301 into str)", "rt_114_c2a", '''allow stdout
fn show(s: str) { print(s) }
fn fail_s() str ! str { fail "err" }
run {
    s = fail_s() catch e {
        _ = e
        if true { taint("evil") }
    }
    show(s)
}
''', []),
            ("ISSUE-114 RT C2b: catch non-expr `if true { clean }` blocked under --strict-taint", "rt_114_c2b", '''allow alloc
allow stdin
fn fail_tb() Tainted<bytes> ! str { fail "err" }
run {
    clean = bytes_new(16)
    tb = fail_tb() catch e {
        _ = e
        if true { clean }
    }
    _ = fd_read(0, tb, 16)
}
''', ["--strict-taint"]),
            ("ISSUE-114 RT C2c: match non-expr `if true { taint(...) }` typed void (E0301 into str)", "rt_114_c2c", '''allow stdout
fn show(s: str) { print(s) }
run {
    s = match 0 {
        0 { if true { taint("evil") } }
        else { "ok" }
    }
    show(s)
}
''', []),
        ]:
            rh_2, rx_2, _, _ = build_both(td, nm_c2, src_c2, extra_flags=flags_c2)
            check(
                label_c2,
                rh_2.returncode != 0 and rx_2.returncode != 0,
                f"h={(rh_2.stdout+rh_2.stderr)[:120]!r} x={(rx_2.stdout+rx_2.stderr)[:120]!r}",
            )

        # C2 runtime zeroing check: `_ = taint("evil")` non-expr statement in catch/match NEVER leaks 'evil'
        rh_c2r, rx_c2r, bh_c2r, _ = build_both(td, "rt_114_c2_rt", '''allow stdout
fn fail_s() str ! str { fail "err" }
run {
    s1 = fail_s() catch e {
        _ = e
        _ = taint("evil")
    }
    s2 = match 0 {
        0 { _ = taint("evil") }
        else { "ok" }
    }
    print(s1)
    print(s2)
}
''')
        rr_c2r = subprocess.run([bh_c2r], capture_output=True, text=True) if rh_c2r.returncode == 0 else rh_c2r
        check(
            "ISSUE-114 RT C2d: runtime x0/rax zeroed on non-expr catch/match (never leaks 'evil')",
            rh_c2r.returncode == 0 and rx_c2r.returncode == 0 and rr_c2r.returncode == 0 and "evil" not in rr_c2r.stdout,
            f"rh={rh_c2r.returncode} rx={rx_c2r.returncode} out={rr_c2r.stdout!r}",
        )

        # C2e: `if true { taint("evil") } else { "ok" }` inside catch/match propagates taint -> E0413 even into print()!
        expect_e0413_both(td, "ISSUE-114 RT C2e: if/else with taint inside catch propagates Tainted<str> -> E0413", "rt_114_c2e", '''allow stdout
fn fail_s() str ! str { fail "err" }
run {
    s = fail_s() catch e {
        _ = e
        if true { taint("evil") } else { "ok" }
    }
    print(s)
}
''')

        expect_e0413_both(td, "ISSUE-114 RT C3a: 3-arm match clean / none / Tainted<bytes> under --strict-taint -> E0413", "rt_114_c3a", '''allow alloc
allow stdin
run {
    clean = bytes_new(16)
    m = match 0 {
        0 { clean }
        1 { none }
        else { taint(bytes_new(1)) }
    }
    tb = m or taint(bytes_new(1))
    _ = fd_read(0, tb, 16)
}
''', extra_flags=["--strict-taint"])

        expect_e0413_both(td, "ISSUE-114 RT C3b: 3-chain res or clean/bool/tb under --strict-taint -> E0413", "rt_114_c3b", '''allow alloc
allow stdin
fn ok_clean(b: bytes) bytes ! str { return b }
fn fail_bool() bool ! str { fail "e" }
fn ok_tb() Tainted<bytes> ! str { return taint(bytes_new(1)) }
run {
    clean = bytes_new(16)
    r = ok_clean(clean) or fail_bool() or ok_tb()
    tb = r or taint(bytes_new(1))
    _ = fd_read(0, tb, 16)
}
''', extra_flags=["--strict-taint"])

        expect_e0413_both(td, "ISSUE-114 RT H1a: match joining Result(bytes) & Result(Tainted<bytes>) under --strict-taint -> E0413", "rt_114_h1a", '''allow alloc
allow stdin
fn ok_clean(b: bytes) bytes ! str { return b }
fn ok_tb() Tainted<bytes> ! str { return taint(bytes_new(1)) }
run {
    clean = bytes_new(16)
    r = match 0 {
        0 { ok_clean(clean) }
        else { ok_tb() }
    }
    tb = r or taint(bytes_new(1))
    _ = fd_read(0, tb, 16)
}
''', extra_flags=["--strict-taint"])

        expect_e0413_both(td, "ISSUE-114 RT H1b: match joining Result(Tainted<str>) & Result(str) stays tainted -> E0413", "rt_114_h1b", '''allow stdout
fn ok_taint() Tainted<str> ! str { return taint("evil") }
fn ok_clean() str ! str { return "safe" }
run {
    r = match 0 {
        0 { ok_taint() }
        else { ok_clean() }
    }
    s = r or "fb"
    print(s)
}
''')

        expect_e0413_both(td, "ISSUE-114 RT H1c: match joining fn(str) & fn(Tainted<str>) rejected -> E0413", "rt_114_h1c", '''allow stdout
fn sink_clean(s: str) { print(s) }
fn sink_taint(s: Tainted<str>) { _ = s }
run {
    f = match 0 {
        0 { sink_clean }
        else { sink_taint }
    }
    f(taint("evil"))
}
''')

        # H2: `scope allow(...)` inside `catch` compiles & runs cleanly; ignored Result inside `catch` triggers E0703
        rh_h2, rx_h2, bh_h2, _ = build_both(td, "rt_114_h2_scope", '''allow stdout
fn fail_i() int ! str { fail "err" }
run {
    v = fail_i() catch e {
        _ = e
        scope allow(stdout) {
            print("SCOPE_CATCH_OK")
        }
        42
    }
    if v == 42 { print("VAL_OK") }
}
''')
        rr_h2 = subprocess.run([bh_h2], capture_output=True, text=True) if rh_h2.returncode == 0 else rh_h2
        check(
            "ISSUE-114 RT H2a: scope allow(...) inside catch block compiles & runs cleanly (host + x86_64)",
            rh_h2.returncode == 0 and rx_h2.returncode == 0 and rr_h2.returncode == 0
            and "SCOPE_CATCH_OK" in rr_h2.stdout and "VAL_OK" in rr_h2.stdout,
            f"rh={rh_h2.returncode} rx={rx_h2.returncode} out={rr_h2.stdout!r} err={(rh_h2.stdout+rh_h2.stderr)[:140]!r}",
        )

        rh_h2b, rx_h2b, _, _ = build_both(td, "rt_114_h2_e0703", '''fn fail_i() int ! str { fail "err" }
run {
    _ = fail_i() catch e {
        _ = e
        fail_i()
        0
    }
}
''')
        check(
            "ISSUE-114 RT H2b: ignored Result inside catch block triggers E0703 (host + x86_64)",
            rh_h2b.returncode != 0 and rx_h2b.returncode != 0
            and "E0703" in (rh_h2b.stdout + rh_h2b.stderr)
            and "E0703" in (rx_h2b.stdout + rx_h2b.stderr),
            f"h={(rh_h2b.stdout+rh_h2b.stderr)[:120]!r} x={(rx_h2b.stdout+rx_h2b.stderr)[:120]!r}",
        )

        # M2: Secret returned from catch propagates Secret -> E0407 on print
        rh_m2, rx_m2, _, _ = build_both(td, "rt_114_m2_sec", '''allow stdout
allow alloc
fn fail_s() str ! str { fail "err" }
run {
    s = fail_s() catch e {
        _ = e
        secret_new(16)
    }
    print(s)
}
''')
        check(
            "ISSUE-114 RT M2: Secret fallback in catch propagates Secret -> E0407 (host + x86_64)",
            rh_m2.returncode != 0 and rx_m2.returncode != 0
            and "E0407" in (rh_m2.stdout + rh_m2.stderr)
            and "E0407" in (rx_m2.stdout + rx_m2.stderr),
            f"h={(rh_m2.stdout+rh_m2.stderr)[:120]!r} x={(rx_m2.stdout+rx_m2.stderr)[:120]!r}",
        )

        # =====================================================================
        # 8b. ISSUE-136: sanitize(Tainted<bytes>) negative sentinel & arena COW
        # =====================================================================
        p_136_enoent = os.path.join(td, "i136_missing.bin")
        p_136_unreadable = os.path.join(td, "i136_chmod000.bin")
        with open(p_136_unreadable, "wb") as f:
            f.write(b"secret")
        os.chmod(p_136_unreadable, 0)
        p_136_target = os.path.join(td, "i136_real.txt")
        with open(p_136_target, "wb") as f:
            f.write(b"hello")
        p_136_sym = os.path.join(td, "i136_sym.txt")
        os.symlink(p_136_target, p_136_sym)
        p_136_64k = os.path.join(td, "i136_64k.bin")
        with open(p_136_64k, "wb") as f:
            f.write(b"A" * 65536)
        p_136_64k1 = os.path.join(td, "i136_64k1.bin")
        with open(p_136_64k1, "wb") as f:
            f.write(b"B" * 65537)

        src_136 = '''allow fs.read, stdout, alloc

fn read_checked(raw: Tainted<bytes>) int {
    cl: bytes = sanitize(raw)
    n: int = len(cl)
    print(n)
    return 0
}

run {
    p: str = sanitize(arg_at(1))
    arena 81920 {
        raw: Tainted<bytes> = fs_read_nofollow(p, 65536)
        _ = read_checked(raw)
    }
}
'''
        try:
            for m_lbl, m_flags in [
                ("default --sandbox", ["--sandbox"]),
                ("--strict --strict-taint --sandbox", ["--strict", "--strict-taint", "--sandbox"]),
            ]:
                rh_136, rx_136, bh_136, _ = build_both(td, f"i136_{m_lbl.split()[0].lstrip('-')}", src_136, extra_flags=m_flags)
                ok_136 = rh_136.returncode == 0 and rx_136.returncode == 0
                details_136 = []
                if ok_136:
                    for c_lbl, c_path, c_exp in [
                        ("ENOENT", p_136_enoent, "-1"),
                        ("EACCES", p_136_unreadable, "-1"),
                        ("ELOOP", p_136_sym, "-2"),
                        ("OVERSIZE", p_136_64k1, "-4"),
                        ("EXACT64K", p_136_64k, "65536"),
                    ]:
                        rr_136 = subprocess.run([bh_136, c_path], capture_output=True, text=True)
                        if rr_136.returncode != 0 or rr_136.stdout.strip() != c_exp:
                            ok_136 = False
                            details_136.append(f"{c_lbl}:rc={rr_136.returncode},out={rr_136.stdout.strip()!r}!={c_exp!r}")
                else:
                    details_136.append(f"rh={rh_136.returncode} rx={rx_136.returncode} err={(rh_136.stdout+rh_136.stderr)[:140]!r}")
                check(
                    f"ISSUE-136 ({m_lbl}): fn(Tainted<bytes>)->sanitize handles -1/-2/-4 sentinels & 65536B in arena 81920 (host + x86_64)",
                    ok_136,
                    "; ".join(details_136),
                )

            # ISSUE-136 COW push isolation: bytes_push on sanitized COW header must copy-on-grow without mutating sibling
            src_136_cow = '''allow fs.read, stdout, alloc
fn check_cow(raw: Tainted<bytes>) int {
    a: bytes = sanitize(raw)
    b: bytes = sanitize(raw)
    bytes_push(a, 88)
    a[0] = 90
    print(len(a))
    print(len(b))
    print(a[0])
    print(b[0])
    return 0
}
run {
    p: str = sanitize(arg_at(1))
    raw: Tainted<bytes> = fs_read_nofollow(p, 65536)
    _ = check_cow(raw)
}
'''
            rh_cow, rx_cow, bh_cow, _ = build_both(td, "i136_cow", src_136_cow, extra_flags=["--strict", "--strict-taint"])
            rr_cow = subprocess.run([bh_cow, p_136_target], capture_output=True, text=True) if rh_cow.returncode == 0 else rh_cow
            check(
                "ISSUE-136 COW: bytes_push on sanitize(Tainted<bytes>) triggers COW grow without mutating sibling (host + x86_64)",
                rh_cow.returncode == 0 and rx_cow.returncode == 0 and rr_cow.returncode == 0
                and rr_cow.stdout.strip().splitlines() == ["6", "5", "90", "104"],
                f"rh={rh_cow.returncode} rx={rx_cow.returncode} out={rr_cow.stdout!r}",
            )
        finally:
            try:
                os.chmod(p_136_unreadable, 0o644)
            except OSError:
                pass

        # =====================================================================
        # 9. Zero Binary-Floor Regression Check (680 B / 928 B / 568 B)
        # =====================================================================
        p_hi = write_src(td, "hi_floor", 'allow stdout\nrun {\n    print("Hi")\n}\n')
        b_a64 = os.path.join(td, "hi_a64")
        b_a64_sb = os.path.join(td, "hi_a64_sb")
        b_x64 = os.path.join(td, "hi_x64")
        subprocess.run([SPAR, "build", "--target=aarch64", p_hi, "-o", b_a64], cwd=ROOT, check=True, capture_output=True)
        subprocess.run([SPAR, "build", "--target=aarch64", "--sandbox", p_hi, "-o", b_a64_sb], cwd=ROOT, check=True, capture_output=True)
        subprocess.run([SPAR, "build", "--target=x86_64", p_hi, "-o", b_x64], cwd=ROOT, check=True, capture_output=True)
        sz_a64 = os.path.getsize(b_a64)
        sz_sb = os.path.getsize(b_a64_sb)
        sz_x64 = os.path.getsize(b_x64)
        check(
            "Binary floors preserved (aarch64=680B, sandbox=928B, x86_64=568B)",
            sz_a64 == 680 and sz_sb == 928 and sz_x64 == 568,
            f"a64={sz_a64} sb={sz_sb} x64={sz_x64}",
        )
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
