#!/usr/bin/env python3
"""Comprehensive Spar compiler CLI, examples, x86_64 parity, and audit reproducer suite.

Tests:
  PART A — CLI & Examples Functional Tests ([PASS]):
    1. All 10 examples/*.spar (+ examples/milestone5_app/main.spar) pass `spar check`.
    2. All 13 CLI subcommands smoke-tested.
    3. All compiler flags verified (--sandbox, --prove, --cached, --cbom, --strict-pqc,
       --strip-view, --target=x86_64).
    4. x86_64 working parity suite (valid static W^X EM_X86_64 ELF64 binaries).
    5. x86_64 feature-gap matrix probe (AArch64 vs x86_64 across 10 features).

  PART B — Live Compiler & CLI Audit Reproducers ([AUDIT_HOLE]) & Fixed Regressions ([PASS]):
    2 self-contained live reproducers verifying remaining P2 compiler/CLI holes (B10, B13)
    plus 11 permanent P0/P1 regression tests (B01-B09, B11, B12).

Usage:
  python3 tests/test_compiler_cli_x64.py [--json-out=<path>]
"""

import ctypes
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
EXAMPLES_DIR = os.path.join(ROOT, "examples")
HOST_ARCH = platform.machine().lower()
HOST_ELF_MACHINE = 183 if HOST_ARCH in ("aarch64", "arm64") else (62 if HOST_ARCH in ("x86_64", "amd64") else 183)
HOST_ELF_NAME = "EM_AARCH64" if HOST_ELF_MACHINE == 183 else "EM_X86_64"

RESULTS = []


def run_cmd(args, input_text=None, timeout=30, cwd=ROOT):
    # `bin/spar` hardcodes /tmp/spar_run_exec.bin and /tmp/spar_prove_exec.bin for
    # `run`/`test`/`sim`/`check --prove`, which can transiently hit ETXTBSY if
    # another process invokes `spar` concurrently. Retry briefly on that race.
    max_attempts = 20 if (args and args[0] == SPAR) else 1
    for attempt in range(max_attempts):
        r = subprocess.run(
            args,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
        )
        if r.returncode != 0 and "cannot write temporary" in (r.stdout + r.stderr):
            time.sleep(0.05 + 0.02 * (attempt % 5))
            continue
        return r
    return r


def record(name, category, status, ms, detail):
    RESULTS.append(
        {
            "name": name,
            "category": category,
            "status": status,
            "ms": round(ms, 2),
            "detail": detail,
        }
    )
    tag = f"[{status}]"
    print(f"  {tag:12s} ({ms:6.1f} ms) {name}")
    if detail:
        for line in detail.splitlines():
            print(f"               {line}")


def run_pass_case(name, category, fn):
    t0 = time.perf_counter()
    try:
        detail = fn() or ""
        ms = (time.perf_counter() - t0) * 1000.0
        record(name, category, "PASS", ms, detail)
    except Exception as exc:
        ms = (time.perf_counter() - t0) * 1000.0
        record(name, category, "FAIL", ms, f"{type(exc).__name__}: {exc}")


def run_audit_case(name, category, fn):
    t0 = time.perf_counter()
    try:
        detail = fn()
        ms = (time.perf_counter() - t0) * 1000.0
        if detail is None:
            record(name, category, "FAIL", ms, "Audit reproducer returned None")
        else:
            record(name, category, "AUDIT_HOLE", ms, detail)
    except Exception as exc:
        ms = (time.perf_counter() - t0) * 1000.0
        record(name, category, "FAIL", ms, f"Reproducer did not trigger expected hole: {type(exc).__name__}: {exc}")


def verify_static_wx_elf64(path, expected_machine, max_bytes=None, require_bytes=None):
    """Parse ELF64 header + program headers and assert static, W^X, and expected e_machine."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 64:
        raise AssertionError(f"ELF too short ({len(data)} bytes)")
    if data[:4] != b"\x7fELF":
        raise AssertionError(f"Bad ELF magic: {data[:4]!r}")
    ei_class = data[4]
    ei_data = data[5]
    if ei_class != 2 or ei_data != 1:
        raise AssertionError(f"Expected ELF64 LSB (2,1), got ({ei_class},{ei_data})")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_machine != expected_machine:
        raise AssertionError(f"Expected e_machine={expected_machine}, got {e_machine}")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    if e_phnum < 1:
        raise AssertionError("No program headers")
    pt_loads = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        if p_type == 3:  # PT_INTERP
            raise AssertionError("Expected static ELF64 (no PT_INTERP), found PT_INTERP")
        if p_type == 1:  # PT_LOAD
            pt_loads += 1
            if (p_flags & 2) and (p_flags & 1):  # PF_W | PF_X
                raise AssertionError(f"W^X violation in PT_LOAD[{i}]: p_flags=0x{p_flags:x}")
    if pt_loads == 0:
        raise AssertionError("No PT_LOAD segments found")
    if max_bytes is not None and len(data) > max_bytes:
        raise AssertionError(f"Binary size {len(data)} > limit {max_bytes} bytes")
    if require_bytes is not None:
        for label, needle in require_bytes:
            if needle not in data:
                raise AssertionError(f"Missing expected byte sequence for {label}: {needle.hex()}")
    return len(data), pt_loads, data


def make_strict_json_loads(raw_text):
    def _reject_const(token):
        raise ValueError(f"Non-standard JSON constant: {token}")
    return json.loads(raw_text, parse_constant=_reject_const)


# =============================================================================
# PART A — CLI & EXAMPLES FUNCTIONAL TESTS
# =============================================================================

def run_part_a_examples():
    print("\n=== PART A.1: All 10 examples/*.spar (+ milestone5_app) pass `spar check` ===")
    example_relpaths = [
        "examples/algorithms.spar",
        "examples/floats_and_math.spar",
        "examples/hello.spar",
        "examples/phase2_parallel_and_maps.spar",
        "examples/records_and_packing.spar",
        "examples/sandboxed_ai_agent.spar",
        "examples/sandboxed_http_service.spar",
        "examples/self_hosted_demo.spar",
        "examples/visual_notebook_pipeline.spar",
        "examples/milestone5_app/main.spar",
    ]
    for rel in example_relpaths:
        full_p = os.path.join(ROOT, rel)

        def _check(p=full_p, rpath=rel):
            assert os.path.isfile(p), f"Missing example: {p}"
            r = run_cmd([SPAR, "check", p])
            assert r.returncode == 0, f"exit={r.returncode}: {r.stdout} {r.stderr}"
            assert r.stdout.strip().startswith("OK "), f"Unexpected output: {r.stdout}"
            return r.stdout.strip()

        run_pass_case(f"spar check {rel}", "examples", _check)

    # Also verify milestone5_app/math_utils.spar helper module checks cleanly
    def _check_math_utils():
        p = os.path.join(ROOT, "examples/milestone5_app/math_utils.spar")
        r = run_cmd([SPAR, "check", p])
        assert r.returncode == 0, f"exit={r.returncode}: {r.stdout} {r.stderr}"
        return r.stdout.strip()

    run_pass_case("spar check examples/milestone5_app/math_utils.spar", "examples", _check_math_utils)


def _verify_native_host_bin(path):
    """Verify compiled host binary is strict W^X ELF64 (Linux) or Mach-O 64 (macOS)."""
    raw = open(path, "rb").read()
    if raw[:4] == b"\xcf\xfa\xed\xfe":
        ncmds = struct.unpack_from("<I", raw, 16)[0]
        off = 32
        segs = 0
        found_cs = False
        dylibs = []
        for _ in range(ncmds):
            cmd, csz = struct.unpack_from("<II", raw, off)
            if cmd == 0x1D:
                found_cs = True
            elif cmd == 0x0C:
                noff = struct.unpack_from("<I", raw, off + 8)[0]
                dylibs.append(raw[off + noff : off + csz].split(b"\x00", 1)[0].decode("ascii"))
            elif cmd == 0x19:
                segs += 1
                maxp, initp = struct.unpack_from("<II", raw, off + 56)
                assert (initp & 6) != 6 and (maxp & 6) != 6, "Mach-O W^X violation"
            off += csz
        assert found_cs and dylibs == ["/usr/lib/libSystem.B.dylib"]
        return len(raw), segs, "Mach-O 64"
    sz, loads, _ = verify_static_wx_elf64(path, expected_machine=HOST_ELF_MACHINE)
    return sz, loads, HOST_ELF_NAME


def _macho_text_size(path):
    raw = open(path, "rb").read()
    ncmds = struct.unpack_from("<I", raw, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", raw, off)
        if cmd == 0x19 and raw[off + 8 : off + 24].split(b"\x00", 1)[0] == b"__TEXT":
            nsects = struct.unpack_from("<I", raw, off + 64)[0]
            soff = off + 72
            for _s in range(nsects):
                if raw[soff : soff + 16].split(b"\x00", 1)[0] == b"__text":
                    return struct.unpack_from("<Q", raw, soff + 40)[0]
                soff += 80
        off += csz
    raise AssertionError(f"missing __TEXT,__text in {path}")


def run_part_a_cli_subcommands():
    print("\n=== PART A.2: All 13 CLI Subcommands Smoke-Tested ===")
    td = tempfile.mkdtemp(prefix="spar_cli_sub_")
    try:
        # 1. build
        def _cmd_build():
            out_bin = os.path.join(td, "hello_native")
            r = run_cmd([SPAR, "build", os.path.join(EXAMPLES_DIR, "hello.spar"), "-o", out_bin])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, loads, fmt_name = _verify_native_host_bin(out_bin)
            rx = run_cmd([out_bin])
            assert rx.returncode == 0 and "Port=8080" in rx.stdout and "sum=45" in rx.stdout, rx.stdout + rx.stderr
            return f"built {sz} B (segs={loads}, {fmt_name}), ran OK ({rx.stdout.strip()})"

        run_pass_case("CLI[1/13]: spar build", "cli_subcommands", _cmd_build)

        # 2. run
        def _cmd_run():
            r = run_cmd([SPAR, "run", os.path.join(EXAMPLES_DIR, "algorithms.spar")])
            assert r.returncode == 0, r.stdout + r.stderr
            assert len(r.stdout.strip()) > 0, "Expected non-empty stdout"
            return f"exit=0, stdout_lines={len(r.stdout.strip().splitlines())}"

        run_pass_case("CLI[2/13]: spar run", "cli_subcommands", _cmd_run)

        # 3. test
        def _cmd_test():
            p = os.path.join(td, "test_smoke.spar")
            with open(p, "w") as f:
                f.write('pure fn sq(x: int) int {\n    return x * x\n}\nexample "sq_ok" {\n    sq(6) == 36\n}\nrun {}\n')
            r = run_cmd([SPAR, "test", p])
            assert r.returncode == 0, r.stdout + r.stderr
            assert "All 1 example block(s) passed." in r.stdout, r.stdout
            return r.stdout.strip()

        run_pass_case("CLI[3/13]: spar test", "cli_subcommands", _cmd_test)

        # 4. check (plain + --diag=json)
        def _cmd_check():
            src_p = os.path.join(EXAMPLES_DIR, "records_and_packing.spar")
            r1 = run_cmd([SPAR, "check", src_p])
            assert r1.returncode == 0 and r1.stdout.startswith("OK "), r1.stdout + r1.stderr
            r2 = run_cmd([SPAR, "check", "--diag=json", src_p])
            assert r2.returncode == 0, r2.stdout + r2.stderr
            j = make_strict_json_loads(r2.stdout)
            assert j.get("ok") is True and "proven_checks" in j, j
            return f"plain={r1.stdout.strip()} | json={r2.stdout.strip()}"

        run_pass_case("CLI[4/13]: spar check + --diag=json", "cli_subcommands", _cmd_check)

        # 5. inspect --json
        def _cmd_inspect():
            r = run_cmd([SPAR, "inspect", "--json", os.path.join(EXAMPLES_DIR, "algorithms.spar")])
            assert r.returncode == 0, r.stdout + r.stderr
            j = make_strict_json_loads(r.stdout)
            assert "functions" in j and len(j["functions"]) >= 3, j
            return f"functions={len(j['functions'])}, keys={sorted(j.keys())}"

        run_pass_case("CLI[5/13]: spar inspect --json", "cli_subcommands", _cmd_inspect)

        # 6. ir --out
        def _cmd_ir():
            scir_p = os.path.join(td, "hello.scir")
            r0 = run_cmd([SPAR, "ir", os.path.join(EXAMPLES_DIR, "hello.spar")])
            assert r0.returncode == 0 and "SparIR module:" in r0.stdout, r0.stdout + r0.stderr
            r1 = run_cmd([SPAR, "ir", os.path.join(EXAMPLES_DIR, "hello.spar"), "--out", scir_p])
            assert r1.returncode == 0 and os.path.isfile(scir_p), r1.stdout + r1.stderr
            raw = open(scir_p, "rb").read()
            assert raw[:4] == b"SCIR" and raw[4:6] == b"\x00\x01", raw[:8]
            return f"summary='{r0.stdout.strip()}' | scir={len(raw)} B (magic=SCIR v1)"

        run_pass_case("CLI[6/13]: spar ir --out", "cli_subcommands", _cmd_ir)

        # 7. doc --json / --md / --schema
        def _cmd_doc():
            p = os.path.join(td, "doc_sample.spar")
            with open(p, "w") as f:
                f.write(
                    '@schema\n'
                    'record Item {\n'
                    '    name: str\n'
                    '    qty: int\n'
                    '}\n'
                    '# Doubles an integer\n'
                    'pure fn dbl(x: int) int {\n'
                    '    return x * 2\n'
                    '}\n'
                    'run {}\n'
                )
            rj = run_cmd([SPAR, "doc", "--json", p])
            assert rj.returncode == 0, rj.stdout + rj.stderr
            dj = make_strict_json_loads(rj.stdout)
            assert "functions" in dj and len(dj["functions"]) >= 1, dj

            rm = run_cmd([SPAR, "doc", "--md", p])
            assert rm.returncode == 0 and "dbl" in rm.stdout, rm.stdout + rm.stderr

            rs = run_cmd([SPAR, "doc", "--schema", p])
            assert rs.returncode == 0, rs.stdout + rs.stderr
            ds = make_strict_json_loads(rs.stdout)
            assert "Item" in rs.stdout, ds
            return f"doc --json OK ({len(dj['functions'])} fn), --md OK ({len(rm.stdout)} B), --schema OK"

        run_pass_case("CLI[7/13]: spar doc --json / --md / --schema", "cli_subcommands", _cmd_doc)

        # 8. fmt / --check / --strip-comments
        def _cmd_fmt():
            p = os.path.join(td, "fmt_sample.spar")
            with open(p, "w") as f:
                f.write("# comment line\nallow stdout\npure fn add2(a: int, b: int) int {\nreturn a+b\n}\nrun {\nprint(\"{add2(2, 3)}\")\n}\n")
            rf = run_cmd([SPAR, "fmt", p])
            assert rf.returncode == 0 and "return a + b" in rf.stdout, rf.stdout + rf.stderr
            p_clean = os.path.join(td, "fmt_clean.spar")
            with open(p_clean, "w") as f:
                f.write(rf.stdout)
            rc_dirty = run_cmd([SPAR, "fmt", "--check", p])
            assert rc_dirty.returncode != 0, "Expected fmt --check to fail on unformatted input"
            rc_clean = run_cmd([SPAR, "fmt", "--check", p_clean])
            assert rc_clean.returncode == 0, rc_clean.stdout + rc_clean.stderr
            rs = run_cmd([SPAR, "fmt", "--strip-comments", p])
            assert rs.returncode == 0 and "# comment line" not in rs.stdout, rs.stdout + rs.stderr
            # Formatted non-generic file still compiles and runs!
            rr = run_cmd([SPAR, "run", p_clean])
            assert rr.returncode == 0 and rr.stdout.strip() == "5", rr.stdout + rr.stderr
            return "fmt, --check (dirty!=0, clean==0), --strip-comments, and formatted run all OK"

        run_pass_case("CLI[8/13]: spar fmt / --check / --strip-comments", "cli_subcommands", _cmd_fmt)

        # 9. query --deps
        def _cmd_query():
            p = os.path.join(td, "query_sample.spar")
            with open(p, "w") as f:
                f.write(
                    "pure fn leaf(x: int) int {\n    return x + 1\n}\n"
                    "pure fn mid(x: int) int {\n    return leaf(x) * 2\n}\n"
                    "pure fn top(x: int) int {\n    return mid(x) + 3\n}\n"
                    "run {}\n"
                )
            rq = run_cmd([SPAR, "query", "--deps", "top", p])
            assert rq.returncode == 0, rq.stdout + rq.stderr
            jq = make_strict_json_loads(rq.stdout)
            raw_s = json.dumps(jq)
            assert "mid" in raw_s and "leaf" in raw_s, jq
            return f"query --deps top -> {rq.stdout.strip()}"

        run_pass_case("CLI[9/13]: spar query --deps", "cli_subcommands", _cmd_query)

        # 10. agent-check --json
        def _cmd_agent_check():
            r_ok = run_cmd([SPAR, "agent-check", "--json", os.path.join(EXAMPLES_DIR, "algorithms.spar")])
            assert r_ok.returncode == 0, r_ok.stdout + r_ok.stderr
            j_ok = make_strict_json_loads(r_ok.stdout)
            assert j_ok.get("ok") is True and len(j_ok.get("functions", [])) >= 3, j_ok

            bad_p = os.path.join(td, "bad_cap.spar")
            with open(bad_p, "w") as f:
                f.write('run {\n    print("missing cap")\n}\n')
            r_err = run_cmd([SPAR, "agent-check", "--json", bad_p])
            assert r_err.returncode != 0, "Expected E0401 failure"
            j_err = make_strict_json_loads(r_err.stdout.strip().splitlines()[0])
            assert j_err.get("code") == "E0401" and "patch" in j_err, j_err
            return f"ok_fns={len(j_ok['functions'])}, err_patch={j_err['patch']}"

        run_pass_case("CLI[10/13]: spar agent-check --json", "cli_subcommands", _cmd_agent_check)

        # 11. repl
        def _cmd_repl():
            r = run_cmd([SPAR, "repl", "-q"], input_text="x = 20 + 22\nprint(\"{x}\")\n:quit\n")
            assert r.returncode == 0, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"
            assert "42" in r.stdout, f"Expected 42 in repl output: {r.stdout!r}"
            return f"repl evaluated 20+22 -> {r.stdout.strip()!r}"

        run_pass_case("CLI[11/13]: spar repl", "cli_subcommands", _cmd_repl)

        # 12. sim --seed=42
        def _cmd_sim():
            p = os.path.join(td, "sim_det.spar")
            with open(p, "w") as f:
                f.write(
                    "allow stdout\nallow clock\n"
                    "run {\n"
                    "    a = sim_is_active()\n"
                    "    r1 = sim_rand()\n"
                    "    r2 = sim_rand()\n"
                    "    t = clock_ns()\n"
                    "    print(\"{a}:{r1}:{r2}:{t}\")\n"
                    "}\n"
                )
            s1 = run_cmd([SPAR, "sim", "--seed=42", p])
            s2 = run_cmd([SPAR, "sim", "--seed=42", p])
            s3 = run_cmd([SPAR, "sim", "--seed=99", p])
            assert s1.returncode == 0 and s2.returncode == 0 and s3.returncode == 0, s1.stdout + s1.stderr
            assert s1.stdout == s2.stdout and s1.stdout.startswith("true:"), f"s1={s1.stdout!r} s2={s2.stdout!r}"
            assert s1.stdout != s3.stdout, "Different seeds produced identical sim_rand output"
            return f"seed=42 deterministic ({s1.stdout.strip()}), seed=99 differs ({s3.stdout.strip()})"

        run_pass_case("CLI[12/13]: spar sim --seed=42", "cli_subcommands", _cmd_sim)

        # 13. view (--tui, --json, --html)
        def _cmd_view():
            tr_path = os.path.join(td, "demo.spartrace")
            gen_src = os.path.join(td, "gen_trace.spar")
            with open(gen_src, "w") as f:
                f.write(
                    f'allow stdout\nallow clock\nallow alloc\nallow fs.read("{td}")\nallow fs.write("{td}")\n'
                    'use std/trace allow clock, alloc, fs.read, fs.write\n'
                    'use std/view allow clock, alloc, fs.read, fs.write\n'
                    'run {\n'
                    '    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))\n'
                    '    tr.init(16384)\n'
                    '    sid = view_section_begin(tr, "CLI View Smoke")\n'
                    '    t0 = tr.span_start_ns()\n'
                    '    view_md(tr, "Hello from spar view")\n'
                    '    view_metric(tr, "acc", 0.9875)\n'
                    '    view_section_end(tr, sid, t0, "CLI View Smoke")\n'
                    '    data = tr.finalize()\n'
                    f'    _w = trace_save_file("{tr_path}", data) catch e {{ 0 }}\n'
                    '    print("TRACE_OK")\n'
                    '}\n'
                )
            rg = run_cmd([SPAR, "run", gen_src])
            assert rg.returncode == 0 and "TRACE_OK" in rg.stdout, rg.stdout + rg.stderr
            assert os.path.isfile(tr_path), "Trace file not created"

            rtui = run_cmd([SPAR, "view", "--tui", tr_path])
            assert rtui.returncode == 0 and "CLI View Smoke" in rtui.stdout, rtui.stdout + rtui.stderr

            rjson = run_cmd([SPAR, "view", "--json", tr_path])
            assert rjson.returncode == 0, rjson.stdout + rjson.stderr
            jv = make_strict_json_loads(rjson.stdout)
            assert jv.get("format") == "spartrace" and len(jv.get("events", [])) >= 3, jv

            html_out = os.path.join(td, "view_out.html")
            rhtml = run_cmd([SPAR, "view", f"--html={html_out}", tr_path])
            assert rhtml.returncode == 0 and os.path.isfile(html_out), rhtml.stdout + rhtml.stderr
            hdata = open(html_out).read()
            assert "<!doctype html>" in hdata and "CLI View Smoke" in hdata, "Invalid HTML output"
            return f"tui={len(rtui.stdout)} B, json_events={len(jv['events'])}, html={len(hdata)} B"

        run_pass_case("CLI[13/13]: spar view (--tui, --json, --html)", "cli_subcommands", _cmd_view)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_part_a_compiler_flags():
    print("\n=== PART A.3: Compiler Flags Verification ===")
    td = tempfile.mkdtemp(prefix="spar_flags_")
    try:
        # 1. --sandbox
        def _flag_sandbox():
            out_b = os.path.join(td, "sb_hello")
            r1 = run_cmd([SPAR, "build", "--sandbox", os.path.join(EXAMPLES_DIR, "hello.spar"), "-o", out_b])
            assert r1.returncode == 0, r1.stdout + r1.stderr
            sz, _, fmt_name = _verify_native_host_bin(out_b)
            r2 = run_cmd([out_b])
            assert r2.returncode == 0 and "Port=8080" in r2.stdout and "sum=45" in r2.stdout, r2.stdout + r2.stderr
            r3 = run_cmd([SPAR, "run", "--sandbox", os.path.join(EXAMPLES_DIR, "algorithms.spar")])
            assert r3.returncode == 0, r3.stdout + r3.stderr
            return f"build --sandbox ({sz} B, {fmt_name}) + run --sandbox OK"

        run_pass_case("Flag: --sandbox", "compiler_flags", _flag_sandbox)

        # 2. --prove
        def _flag_prove():
            ok_p = os.path.join(td, "prove_ok.spar")
            bad_p = os.path.join(td, "prove_bad.spar")
            with open(ok_p, "w") as f:
                f.write(
                    "pure fn clamp_pct(price: int, pct: int) int {\n"
                    "    given price >= 0\n"
                    "    given price <= 1000000000000\n"
                    "    given pct >= 0\n"
                    "    given pct <= 100\n"
                    "    ensure it >= 0\n"
                    "    return price - ((price * pct) / 100)\n"
                    "}\nrun {}\n"
                )
            with open(bad_p, "w") as f:
                f.write(
                    "pure fn bad_pct(price: int, pct: int) int {\n"
                    "    given price >= 0\n"
                    "    given pct >= 0\n"
                    "    ensure it >= 0\n"
                    "    return price - ((price * pct) / 100)\n"
                    "}\nrun {}\n"
                )
            r_ok = run_cmd([SPAR, "check", "--prove", "--diag=json", ok_p])
            assert r_ok.returncode == 0, r_ok.stdout + r_ok.stderr
            j_ok = make_strict_json_loads(r_ok.stdout)
            assert j_ok.get("ok") is True and j_ok.get("proved_fns") == 1, j_ok

            r_bad = run_cmd([SPAR, "check", "--prove", "--diag=json", bad_p])
            assert r_bad.returncode == 1, r_bad.stdout + r_bad.stderr
            j_bad = make_strict_json_loads(r_bad.stdout)
            assert j_bad.get("code") == "E0605" and j_bad["counterexample"]["result"] < 0, j_bad
            return f"verified proved_fns=1; caught E0605 counterexample={j_bad['counterexample']}"

        run_pass_case("Flag: --prove", "compiler_flags", _flag_prove)

        # 3. --cached
        def _flag_cached():
            salt = (os.getpid() * 31 + int(time.time() * 1000)) % 90000 + 10000
            base = (
                f"pure fn add_salt(x: int) int {{\n    return x + {salt}\n}}\n"
                f'example "salt_ok" {{\n    add_salt(5) == {salt + 5}\n}}\n'
                "run {}\n"
            )
            p1 = os.path.join(td, "cache1.spar")
            p2 = os.path.join(td, "cache2.spar")
            p3 = os.path.join(td, "cache3.spar")
            with open(p1, "w") as f:
                f.write(base)
            with open(p2, "w") as f:
                f.write("# comment only\n" + base)
            with open(p3, "w") as f:
                f.write(base.replace(f"x + {salt}", f"(x + {salt - 1}) + 1"))
            cache_files = []
            try:
                r1 = run_cmd([SPAR, "test", "--cached", p1])
                assert r1.returncode == 0 and "Cached PASS" not in r1.stdout, r1.stdout + r1.stderr
                r2 = run_cmd([SPAR, "test", "--cached", p1])
                assert r2.returncode == 0 and "Cached PASS" in r2.stdout, r2.stdout + r2.stderr
                m = re.search(r"0x([0-9a-fA-F]+)", r2.stdout)
                if m:
                    cache_files.append(f"/tmp/spar_cache_{m.group(1)}.ok")
                r3 = run_cmd([SPAR, "test", "--cached", p2])
                assert r3.returncode == 0 and "Cached PASS" in r3.stdout, r3.stdout + r3.stderr
                r4 = run_cmd([SPAR, "test", "--cached", p3])
                assert r4.returncode == 0 and "Cached PASS" not in r4.stdout, r4.stdout + r4.stderr
                r5 = run_cmd([SPAR, "test", "--cached", p3])
                assert r5.returncode == 0 and "Cached PASS" in r5.stdout, r5.stdout + r5.stderr
                m2 = re.search(r"0x([0-9a-fA-F]+)", r5.stdout)
                if m2:
                    cache_files.append(f"/tmp/spar_cache_{m2.group(1)}.ok")
                return "cold miss -> warm hit -> comment hit -> logic edit miss -> re-cached OK"
            finally:
                for cf in cache_files:
                    if os.path.exists(cf):
                        os.unlink(cf)

        run_pass_case("Flag: --cached", "compiler_flags", _flag_cached)

        # 4. --cbom
        def _flag_cbom():
            p = os.path.join(td, "cbom_prog.spar")
            cbom_out = os.path.join(td, "out.cbom.json")
            bin_out = os.path.join(td, "cbom_bin")
            with open(p, "w") as f:
                f.write(
                    "allow alloc\nuse std/crypto allow alloc\n"
                    "run {\n"
                    "    d = bytes_new(32)\n    z = bytes_new(32)\n    xp = bytes_new(32)\n"
                    "    for i in 0..32 { bytes_push(d, i)\n bytes_push(z, i + 1)\n bytes_push(xp, i + 2) }\n"
                    "    hpk = bytes_new(1232)\n    hsk = bytes_new(2448)\n"
                    "    _k = hybrid_kem_keygen(d, z, xp, hpk, hsk)\n"
                    "    _h = blake3_hex(d)\n"
                    "}\n"
                )
            ri = run_cmd([SPAR, "inspect", "--cbom", p])
            assert ri.returncode == 0, ri.stdout + ri.stderr
            j1 = make_strict_json_loads(ri.stdout)
            names = [c["name"] for c in j1.get("components", [])]
            assert j1.get("bomFormat") == "CycloneDX" and j1.get("pqcReady") is True, j1
            assert "BLAKE3" in names and "X25519MLKEM768" in names, names

            rb = run_cmd([SPAR, "build", f"--cbom={cbom_out}", p, "-o", bin_out])
            assert rb.returncode == 0 and os.path.isfile(cbom_out), rb.stdout + rb.stderr
            j2 = make_strict_json_loads(open(cbom_out).read())
            assert j2.get("bomFormat") == "CycloneDX" and j2.get("pqcReady") is True, j2
            return f"CycloneDX pqcReady=true, components={names}"

        run_pass_case("Flag: --cbom", "compiler_flags", _flag_cbom)

        # 5. --strict-pqc
        def _flag_strict_pqc():
            p_ok = os.path.join(td, "pqc_ok.spar")
            p_bad = os.path.join(td, "pqc_bad.spar")
            with open(p_ok, "w") as f:
                f.write(
                    "allow alloc\nuse std/crypto allow alloc\n"
                    "run {\n"
                    "    d = bytes_new(32)\n    z = bytes_new(32)\n    xp = bytes_new(32)\n"
                    "    for i in 0..32 { bytes_push(d, i)\n bytes_push(z, i + 1)\n bytes_push(xp, i + 2) }\n"
                    "    hpk = bytes_new(1232)\n    hsk = bytes_new(2448)\n"
                    "    _k = hybrid_kem_keygen(d, z, xp, hpk, hsk)\n"
                    "}\n"
                )
            with open(p_bad, "w") as f:
                f.write(
                    'allow alloc\nuse std/crypto allow alloc\n'
                    'run {\n'
                    '    p = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")\n'
                    '    _k = x25519_public_key(p)\n'
                    '}\n'
                )
            r_ok = run_cmd([SPAR, "check", "--strict-pqc", p_ok])
            assert r_ok.returncode == 0, r_ok.stdout + r_ok.stderr
            r_bad = run_cmd([SPAR, "check", "--strict-pqc", p_bad])
            assert r_bad.returncode != 0 and "E0408" in (r_bad.stdout + r_bad.stderr), r_bad.stdout + r_bad.stderr
            return "hybrid-pqc accepted (rc=0); classical-only X25519 rejected with E0408"

        run_pass_case("Flag: --strict-pqc", "compiler_flags", _flag_strict_pqc)

        # 6. --strip-view
        def _flag_strip_view():
            src = os.path.join(EXAMPLES_DIR, "visual_notebook_pipeline.spar")
            b_full = os.path.join(td, "nb_full")
            b_strip = os.path.join(td, "nb_strip")
            r1 = run_cmd([SPAR, "build", "--sandbox", src, "-o", b_full])
            r2 = run_cmd([SPAR, "build", "--sandbox", "--strip-view", src, "-o", b_strip])
            assert r1.returncode == 0 and r2.returncode == 0, r1.stdout + r1.stderr + r2.stdout + r2.stderr
            sz_full = os.path.getsize(b_full)
            sz_strip = os.path.getsize(b_strip)
            if sys.platform == "darwin":
                tx_full = _macho_text_size(b_full)
                tx_strip = _macho_text_size(b_strip)
                assert tx_strip < tx_full and sz_strip <= sz_full, (
                    f"Expected stripped __text ({tx_strip}) < full ({tx_full})"
                )
            else:
                assert sz_strip < sz_full, f"Expected stripped ({sz_strip}) < full ({sz_full})"
            rx = run_cmd([b_strip])
            assert rx.returncode == 0, rx.stdout + rx.stderr
            return f"full={sz_full} B -> --strip-view={sz_strip} B (-{sz_full - sz_strip} B), ran OK"

        run_pass_case("Flag: --strip-view", "compiler_flags", _flag_strip_view)

        # 7. --target=x86_64
        def _flag_target_x64():
            min_p = os.path.join(td, "min_hello.spar")
            with open(min_p, "w") as f:
                f.write('allow stdout\nrun {\n    print("Hello, Spar!")\n}\n')
            out_x64 = os.path.join(td, "flag_x64_hello")
            r = run_cmd([SPAR, "build", "--target=x86_64", min_p, "-o", out_x64])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, loads, _ = verify_static_wx_elf64(out_x64, expected_machine=62, max_bytes=600)
            return f"EM_X86_64 static W^X ELF64, {sz} B (<=600 B), PT_LOAD={loads}"

        run_pass_case("Flag: --target=x86_64", "compiler_flags", _flag_target_x64)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_part_a_x86_64_parity():
    print("\n=== PART A.4: x86_64 Working Parity Suite (Static W^X EM_X86_64 ELF64) ===")
    td = tempfile.mkdtemp(prefix="spar_x64_parity_")
    try:
        # 1. hello (minimal <= 600 B + examples/hello.spar)
        def _x64_hello():
            min_p = os.path.join(td, "min_hello.spar")
            with open(min_p, "w") as f:
                f.write('allow stdout\nrun {\n    print("Hello, Spar!")\n}\n')
            out_min = os.path.join(td, "min_hello_x64")
            r1 = run_cmd([SPAR, "build", "--target=x86_64", min_p, "-o", out_min])
            assert r1.returncode == 0, r1.stdout + r1.stderr
            sz_min, loads_min, _ = verify_static_wx_elf64(out_min, expected_machine=62, max_bytes=600)

            out_ex = os.path.join(td, "ex_hello_x64")
            r2 = run_cmd([SPAR, "build", "--target=x86_64", os.path.join(EXAMPLES_DIR, "hello.spar"), "-o", out_ex])
            assert r2.returncode == 0, r2.stdout + r2.stderr
            sz_ex, loads_ex, _ = verify_static_wx_elf64(out_ex, expected_machine=62)
            return f"minimal hello={sz_min} B (<=600 B, PT_LOAD={loads_min}); examples/hello.spar={sz_ex} B (PT_LOAD={loads_ex}), static W^X EM_X86_64"

        run_pass_case("x86_64 parity: hello (<=600 B)", "x86_64_parity", _x64_hello)

        # 2. floats (SSE2)
        def _x64_floats():
            out = os.path.join(td, "floats_x64")
            r = run_cmd([SPAR, "build", "--target=x86_64", os.path.join(EXAMPLES_DIR, "floats_and_math.spar"), "-o", out])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, loads, _ = verify_static_wx_elf64(
                out, expected_machine=62, require_bytes=[("SSE2 movq xmm0, rax", b"\x66\x48\x0f\x6e\xc0")]
            )
            return f"{sz} B, static W^X EM_X86_64 + SSE2 verified"

        run_pass_case("x86_64 parity: floats (SSE2)", "x86_64_parity", _x64_floats)

        # 3. records
        def _x64_records():
            out = os.path.join(td, "records_x64")
            r = run_cmd([SPAR, "build", "--target=x86_64", os.path.join(EXAMPLES_DIR, "records_and_packing.spar"), "-o", out])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, loads, _ = verify_static_wx_elf64(out, expected_machine=62)
            return f"{sz} B, static W^X EM_X86_64, PT_LOAD={loads}"

        run_pass_case("x86_64 parity: records", "x86_64_parity", _x64_records)

        # 4. choices / T!E / defer / try...with
        def _x64_choice_err_defer_try():
            p = os.path.join(td, "choice_defer_try.spar")
            out = os.path.join(td, "choice_defer_try_x64")
            with open(p, "w") as f:
                f.write(
                    "allow stdout\n"
                    "choice Outcome {\n"
                    "    Ok(int)\n"
                    "    Err(int)\n"
                    "}\n"
                    "fn leaf(x: int) int ! str {\n"
                    "    if x < 0 { fail \"negative\" }\n"
                    "    return x * 2\n"
                    "}\n"
                    "fn mid(x: int) int ! str {\n"
                    "    defer { print(\"cleanup\") }\n"
                    "    v = try leaf(x) with \"in mid\"\n"
                    "    return v + 1\n"
                    "}\n"
                    "run {\n"
                    "    o = Outcome.Ok(21)\n"
                    "    match o {\n"
                    "        Ok(v) { print(\"{v}\") }\n"
                    "        Err(e) { print(\"{e}\") }\n"
                    "    }\n"
                    "    res = mid(10) catch err {\n"
                    "        print(err)\n"
                    "        -1\n"
                    "    }\n"
                    "    print(\"{res}\")\n"
                    "}\n"
                )
            r = run_cmd([SPAR, "build", "--target=x86_64", p, "-o", out])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, loads, _ = verify_static_wx_elf64(out, expected_machine=62)
            return f"{sz} B, static W^X EM_X86_64 (choice + T!E + defer + try...with)"

        run_pass_case("x86_64 parity: choices / T!E / defer / try...with", "x86_64_parity", _x64_choice_err_defer_try)

        # 5. --sandbox (AUDIT_ARCH_X86_64)
        def _x64_sandbox():
            out = os.path.join(td, "sandbox_x64")
            r = run_cmd([SPAR, "build", "--target=x86_64", "--sandbox", os.path.join(EXAMPLES_DIR, "records_and_packing.spar"), "-o", out])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, loads, _ = verify_static_wx_elf64(
                out, expected_machine=62, require_bytes=[("AUDIT_ARCH_X86_64 (0xC000003E)", b"\x3e\x00\x00\xc0")]
            )
            return f"{sz} B, static W^X EM_X86_64 + AUDIT_ARCH_X86_64 seccomp-bpf"

        run_pass_case("x86_64 parity: --sandbox (AUDIT_ARCH_X86_64)", "x86_64_parity", _x64_sandbox)

        # 6. @schema
        def _x64_schema():
            p = os.path.join(td, "schema_x64.spar")
            out = os.path.join(td, "schema_x64_bin")
            with open(p, "w") as f:
                f.write(
                    "allow stdout\n"
                    "@schema\n"
                    "choice Role {\n    User\n    Admin\n}\n"
                    "@schema\n"
                    "record Account {\n    name: str\n    role: Role\n    active: bool\n}\n"
                    "run {\n    s = schema_json(Account)\n    print(s)\n}\n"
                )
            r = run_cmd([SPAR, "build", "--target=x86_64", p, "-o", out])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, loads, data = verify_static_wx_elf64(out, expected_machine=62)
            assert b"Account" in data or b"active" in data, "Schema string not embedded in ELF"
            return f"{sz} B, static W^X EM_X86_64 with @schema JSON embedded"

        run_pass_case("x86_64 parity: @schema", "x86_64_parity", _x64_schema)

        # 7. generics <T> + trait/impl
        def _x64_generics_traits():
            p = os.path.join(td, "gen_trait_x64.spar")
            out = os.path.join(td, "gen_trait_x64_bin")
            with open(p, "w") as f:
                f.write(
                    "allow stdout\n"
                    "trait Scorable {\n"
                    "    pure fn score() int\n"
                    "}\n"
                    "record Player {\n"
                    "    pts: int\n"
                    "}\n"
                    "impl Scorable for Player {\n"
                    "    pure fn score() int {\n"
                    "        return pts * 10\n"
                    "    }\n"
                    "}\n"
                    "pure fn id<T>(x: T) T {\n"
                    "    return x\n"
                    "}\n"
                    "pure fn bonus<U: Scorable>(u: U) int {\n"
                    "    return u.score() + 5\n"
                    "}\n"
                    "run {\n"
                    "    p = Player(pts: id<int>(7))\n"
                    "    b = bonus<Player>(p)\n"
                    "    print(\"{b}\")\n"
                    "}\n"
                )
            r = run_cmd([SPAR, "build", "--target=x86_64", "--sandbox", p, "-o", out])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, loads, _ = verify_static_wx_elf64(
                out, expected_machine=62, require_bytes=[("AUDIT_ARCH_X86_64", b"\x3e\x00\x00\xc0")]
            )
            return f"{sz} B, static W^X EM_X86_64 (generics <T> + trait/impl + --sandbox)"

        run_pass_case("x86_64 parity: generics <T> + trait/impl", "x86_64_parity", _x64_generics_traits)

        # 8. multi-module std/path + std/json + std/log (sandboxed agent pattern)
        def _x64_std_path_json():
            p = os.path.join(td, "std_pj_x64.spar")
            out = os.path.join(td, "std_pj_x64_bin")
            with open(p, "w") as f:
                f.write(
                    'allow stdout\nallow env\nallow alloc\nallow fs.read("/tmp")\n'
                    "use std/path\nuse std/json\nuse std/log allow stdout\n"
                    "@schema\nrecord ReviewOut {\n    path: str\n    ok: bool\n}\n"
                    "run {\n"
                    '    joined = path_join("src/app", "main.spar")\n'
                    '    obj = "\\{" + json_kv_str("path", joined) + "," + json_kv_bool("ok", true) + "\\}"\n'
                    "    log_info(schema_json(ReviewOut))\n"
                    "    print(obj)\n"
                    "}\n"
                )
            r = run_cmd([SPAR, "build", "--target=x86_64", "--sandbox", p, "-o", out])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, loads, _ = verify_static_wx_elf64(
                out, expected_machine=62, require_bytes=[("AUDIT_ARCH_X86_64", b"\x3e\x00\x00\xc0")]
            )
            return f"{sz} B, static W^X EM_X86_64 + AUDIT_ARCH_X86_64 (std/path + std/json + std/log + @schema)"

        run_pass_case("x86_64 parity: multi-module std/path + std/json + std/log", "x86_64_parity", _x64_std_path_json)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_part_a_x86_64_gap_matrix():
    print("\n=== PART A.5: x86_64 Feature-Gap Matrix Probe (AArch64 vs x86_64) ===")
    td = tempfile.mkdtemp(prefix="spar_x64_gap_")
    try:
        probes = [
            (
                "Tensor",
                "allow alloc\nallow stdout\nrun {\n    t = tensor_zeros(2, 2)\n    tensor_set(t, 0, 0, 3.5)\n    print(\"{tensor_get(t, 0, 0)}\")\n}\n",
            ),
            (
                "maps {k:v}",
                'allow alloc\nallow stdout\nrun {\n    m = {"a": 1, "b": 2}\n    v = m["a"]\n    print("{v}")\n}\n',
            ),
            (
                "parallel",
                "allow stdout\npure fn f1(x: int) int { return x + 1 }\npure fn f2(x: int) int { return x + 2 }\nrun {\n    a = 0\n    b = 0\n    parallel {\n        a = f1(10)\n        b = f2(20)\n    }\n    print(\"{a + b}\")\n}\n",
            ),
            (
                "epoll_new",
                "allow alloc\nallow clock\nallow stdout\nrun {\n    ep = epoll_new()\n    print(\"{ep}\")\n}\n",
            ),
            (
                "proc_exec",
                'allow proc\nallow alloc\nallow stdout\nrun {\n    st = ints_new(2)\n    s = proc_exec("/bin/echo", ["echo", "hi"], st, ints_new(1))\n    print(s)\n}\n',
            ),
            (
                "Secret",
                "allow alloc\nallow stdout\nrun {\n    s = secret_new(16)\n    n = len(s)\n    _z = secret_zero(s)\n    print(\"{n}\")\n}\n",
            ),
            (
                "mmap_readonly",
                'allow alloc\nallow fs.read("/etc")\nallow stdout\nrun {\n    b = mmap_readonly("/etc/hosts")\n    print("{len(b)}")\n}\n',
            ),
            (
                "scope timeout",
                "allow clock\nallow stdout\nrun {\n    scope timeout(50) {\n        print(\"{scope_expired()}\")\n    }\n}\n",
            ),
            (
                "allow ffi",
                'allow stdout\nallow ffi("libm.so.6")\nextern "libm.so.6" fn cos(x: float) float\nrun {\n    y = cos(0.0)\n    print("{y}")\n}\n',
            ),
            (
                "rand_bytes",
                "allow alloc\nallow stdout\nrun {\n    b = bytes_new(16)\n    n = rand_bytes(b, 16)\n    print(\"{n}\")\n}\n",
            ),
        ]

        def _probe_matrix():
            lines = []
            x64_ok = []
            x64_gap = []
            for idx, (feat, code) in enumerate(probes):
                sp = os.path.join(td, f"gap_{idx}.spar")
                a64_out = os.path.join(td, f"gap_{idx}_a64")
                x64_out = os.path.join(td, f"gap_{idx}_x64")
                with open(sp, "w") as f:
                    f.write(code)
                ra = run_cmd([SPAR, "build", "--target=aarch64", sp, "-o", a64_out])
                assert ra.returncode == 0, f"Baseline AArch64 build failed for {feat}: {ra.stdout} {ra.stderr}"
                rx = run_cmd([SPAR, "build", "--target=x86_64", sp, "-o", x64_out])
                if rx.returncode == 0:
                    sz = os.path.getsize(x64_out)
                    x64_ok.append(feat)
                    lines.append(f"{feat:15s}: aarch64=OK | x86_64=OK ({sz} B)")
                else:
                    msg = (rx.stdout + rx.stderr).strip().splitlines()
                    first_err = msg[0] if msg else f"exit={rx.returncode}"
                    x64_gap.append(feat)
                    lines.append(f"{feat:15s}: aarch64=OK | x86_64=FAIL ({first_err})")
            summary = f"matrix: {len(x64_ok)}/10 compile on x86_64 ({x64_ok}), {len(x64_gap)}/10 fail ({x64_gap})"
            return summary + "\n" + "\n".join(lines)

        run_pass_case("x86_64 feature-gap matrix probe (10 features)", "x86_64_gap_matrix", _probe_matrix)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _load_x64_llvm_disasm():
    candidates = [
        "/usr/lib/aarch64-linux-gnu/libLLVM-18.so",
        "/usr/lib/aarch64-linux-gnu/libLLVM.so.18.1",
        "/usr/lib/x86_64-linux-gnu/libLLVM-18.so",
        "/usr/lib/x86_64-linux-gnu/libLLVM.so.18.1",
        "/usr/lib/llvm-18/lib/libLLVM.so.1",
        "/opt/homebrew/opt/llvm/lib/libLLVM.dylib",
        "/usr/local/opt/llvm/lib/libLLVM.dylib",
        "libLLVM-18.so",
        "libLLVM.so.18.1",
    ]
    lib = None
    for p in candidates:
        if p.startswith("/") and not os.path.exists(p):
            continue
        try:
            lib = ctypes.CDLL(p)
            break
        except OSError:
            continue
    if lib is None:
        return None, None
    lib.LLVMInitializeX86TargetInfo()
    lib.LLVMInitializeX86TargetMC()
    lib.LLVMInitializeX86Disassembler()
    lib.LLVMCreateDisasm.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    lib.LLVMCreateDisasm.restype = ctypes.c_void_p
    lib.LLVMDisasmInstruction.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t
    ]
    lib.LLVMDisasmInstruction.restype = ctypes.c_size_t
    dc = lib.LLVMCreateDisasm(b"x86_64-unknown-linux-gnu", None, 0, None, None)
    return lib, dc


def _disasm_x64_elf_text(lib, dc, path):
    """Disassemble exact x86_64 ELF64 .text section (up to .rodata / BPF) via libLLVM-18."""
    with open(path, "rb") as f:
        raw = f.read()
    e_phoff = struct.unpack_from("<Q", raw, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 54)
    phdrs = []
    for i in range(e_phnum):
        phdrs.append(struct.unpack_from("<IIQQQQQQ", raw, e_phoff + i * e_phentsize))
    # Walk backwards over compiler-emitted .rodata string entries [bytes, NUL, pad, data_vaddr, slen]
    pos = len(raw)
    bpf_hdr = struct.pack("<HBBIHBBI", 0x20, 0, 0, 4, 0x15, 1, 0, 0xC000003E)
    bidx = raw.rfind(bpf_hdr)
    if bidx != -1:
        pos = bidx
    while pos >= 0x110:
        dv, slen = struct.unpack_from("<QQ", raw, pos - 16)
        dv_off = dv - 0x400000
        if 0x100 <= dv_off < pos - 16 and slen < 10_000_000:
            expected_desc = (dv_off + slen + 1 + 7) & ~7
            if expected_desc == pos - 16 and raw[dv_off + slen] == 0:
                pos = dv_off
                continue
        break
    text = raw[0x100:pos]
    buf = ctypes.create_string_buffer(256)
    insns = []
    off = 0
    invalid = 0
    clen = len(text)
    while off < clen:
        if clen - off < 8 and all(b == 0 for b in text[off:]):
            break
        n = lib.LLVMDisasmInstruction(dc, ctypes.c_char_p(text[off:]), clen - off, 0x400100 + off, buf, 256)
        if n == 0:
            invalid += 1
            off += 1
        else:
            insns.append((0x400100 + off, buf.value.decode().strip()))
            off += n
    return phdrs, insns, invalid


def _x64_exec_runners():
    """Return list of (label, cmd_prefix) capable of running x86_64 Linux binaries."""
    runners = []
    if HOST_ARCH in ("x86_64", "amd64"):
        runners.append(("native-x86_64", []))
    else:
        qemu = shutil.which("qemu-x86_64") or shutil.which("qemu-x86_64-static")
        if qemu:
            runners.append(("qemu64-sse2", [qemu, "-cpu", "qemu64"]))
            runners.append(("qemu-haswell-avx2", [qemu, "-cpu", "Haswell"]))
    return runners


def run_part_a_wave4a_x86_64_opt():
    print("\n=== PART A.6: Wave 4A x86_64 Track 3 Scalar Optimizer + CPUID-Guarded AVX2/FMA Tensor Gate ===")
    td = tempfile.mkdtemp(prefix="spar_w4a_x64_")
    lib, dc = _load_x64_llvm_disasm()
    runners = _x64_exec_runners()
    try:
        # 1. Exact 568 B x86_64 minimal hello floor + pure stage1/enc_x64.spar (0 allow)
        def _w4a_floor_and_purity():
            p = os.path.join(td, "hello_min.spar")
            out = os.path.join(td, "hello_min_x64")
            with open(p, "w") as f:
                f.write('allow stdout\nrun {\n    print("hello")\n}\n')
            r = run_cmd([SPAR, "build", "--target=x86_64", p, "-o", out])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, loads, _ = verify_static_wx_elf64(out, expected_machine=62, max_bytes=568)
            assert sz == 568, f"Expected exact 568 B minimal x86_64 hello, got {sz} B"
            insns_note = "libLLVM unavailable"
            if lib is not None and dc is not None:
                _, insns, inv = _disasm_x64_elf_text(lib, dc, out)
                assert inv == 0, f"Invalid x86_64 insns in 568 B hello: {inv}"
                insns_note = f"{len(insns)} insns, 0 invalid"
            ri = run_cmd([SPAR, "inspect", "--json", os.path.join(ROOT, "stage1", "enc_x64.spar")])
            assert ri.returncode == 0, ri.stdout + ri.stderr
            ji = make_strict_json_loads(ri.stdout)
            assert ji.get("allowed") == "pure" and ji.get("alloc_budget") == 0, ji
            return f"minimal hello=568 B exact (PT_LOAD={loads}, {insns_note}); stage1/enc_x64.spar pure (0 allow)"

        run_pass_case("Wave 4A[1/3]: Exact 568 B x86_64 hello floor & pure stage1/enc_x64.spar", "wave4a_x64", _w4a_floor_and_purity)

        # 2. CPUID-guarded 256-bit AVX2+FMA Tensor kernels + tensor-only .bss PT_LOAD #1 + libLLVM disasm
        def _w4a_tensor_avx2_disasm_and_exec():
            p = os.path.join(td, "tensor_w4a.spar")
            out = os.path.join(td, "tensor_w4a_x64")
            # Tensor-only binary (NO env, NO arena, NO async, NO ret_copy, NO prove!) -> MUST still get .bss PT_LOAD #1!
            with open(p, "w") as f:
                f.write(
                    "allow alloc\n"
                    "allow stdout\n"
                    "fn check_size(n: int) int {\n"
                    "    a = tensor_zeros(1, n)\n"
                    "    b = tensor_zeros(1, n)\n"
                    "    for i in 0..n {\n"
                    "        tensor_set(a, 0, i, (i + 1) as float)\n"
                    "        tensor_set(b, 0, i, 2.0)\n"
                    "    }\n"
                    "    c = tensor_add(a, b)\n"
                    "    d = tensor_sub(c, b)\n"
                    "    e = tensor_mul(d, b)\n"
                    "    f = tensor_scale_add(a, 2.0, 1.0)\n"
                    "    s = tensor_sum(e)\n"
                    "    dp = tensor_dot(a, b)\n"
                    "    sf = tensor_sum(f)\n"
                    "    exp_s = (n * (n + 1)) as float\n"
                    "    exp_sf = ((n * (n + 1)) + n) as float\n"
                    "    if s != exp_s or dp != exp_s or sf != exp_sf {\n"
                    "        return 1\n"
                    "    }\n"
                    "    return 0\n"
                    "}\n"
                    "run {\n"
                    "    err = 0\n"
                    "    sizes = [0, 1, 3, 4, 5, 7, 8, 15, 16, 17, 64, 65]\n"
                    "    for n in sizes {\n"
                    "        err += check_size(n)\n"
                    "    }\n"
                    "    m1 = tensor_zeros(3, 5)\n"
                    "    m2 = tensor_zeros(5, 19)\n"
                    "    for r in 0..3 {\n"
                    "        for k in 0..5 { tensor_set(m1, r, k, 1.0) }\n"
                    "    }\n"
                    "    for k in 0..5 {\n"
                    "        for c in 0..19 { tensor_set(m2, k, c, 2.0) }\n"
                    "    }\n"
                    "    m3 = m1 @ m2\n"
                    "    if tensor_sum(m3) != 570.0 { err += 1 }\n"
                    '    print("W4A_OK={err}")\n'
                    "}\n"
                )
            r = run_cmd([SPAR, "build", "--target=x86_64", p, "-o", out])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, loads, _ = verify_static_wx_elf64(out, expected_machine=62)
            if lib is None or dc is None:
                if sys.platform != "darwin":
                    raise AssertionError("libLLVM-18.so required for Wave 4A disassembly")
                return f"{sz} B EM_X86_64 static W^X ELF64 (PT_LOAD={loads}, no libLLVM on Darwin)"
            phdrs, insns, inv = _disasm_x64_elf_text(lib, dc, out)
            assert inv == 0, f"Found {inv} invalid x86_64 instructions in tensor binary"
            has_bss = any(pt == 1 and pf == 6 and pv == 0x4000000 for pt, pf, _, pv, _, _, _, _ in phdrs)
            assert has_bss, f"Tensor-only binary missing RW .bss PT_LOAD #1 @ 0x800000: {phdrs}"
            mnems = [s.split()[0] for _, s in insns]
            required = [
                "cpuid", "xgetbv", "vmovupd", "vaddpd", "vsubpd", "vmulpd",
                "vbroadcastsd", "vfmadd213pd", "vfmadd231pd", "vmovsd", "vfmadd231sd",
                "vxorpd", "vextractf128", "vhaddpd", "vzeroupper",
            ]
            missing = [m for m in required if mnems.count(m) == 0]
            assert not missing, f"Missing expected AVX2/FMA/CPUID mnemonics: {missing}"
            assert mnems.count("vmovapd") == 0, "Unsafe 32B-aligned vmovapd emitted on 16B-aligned tensor buffer!"
            exec_notes = []
            for label, prefix in runners:
                rx = run_cmd(prefix + [out])
                assert rx.returncode == 0 and "W4A_OK=0" in rx.stdout, f"{label}: rc={rx.returncode} out={rx.stdout!r} err={rx.stderr!r}"
                exec_notes.append(f"{label}=OK")
            exec_str = ", ".join(exec_notes) if exec_notes else "exec=cross-host (no qemu-x86_64)"
            return (
                f"{sz} B, .bss@0x800000=YES, {len(insns)} insns (0 invalid, 0 vmovapd, "
                f"cpuid={mnems.count('cpuid')}, xgetbv={mnems.count('xgetbv')}, "
                f"vmovupd={mnems.count('vmovupd')}, vfmadd231pd={mnems.count('vfmadd231pd')}, "
                f"vzeroupper={mnems.count('vzeroupper')}); {exec_str}"
            )

        run_pass_case("Wave 4A[2/3]: CPUID-guarded AVX2/FMA Tensor kernels + .bss PT_LOAD #1 + libLLVM disasm", "wave4a_x64", _w4a_tensor_avx2_disasm_and_exec)

        # 3. Track 3 scalar optimizer: frameless leaf, callee-saved promo, Granlund-Montgomery, INT64_MIN/-1, arena 64B SSE2 zero-fill
        def _w4a_scalar_opt_and_edge_cases():
            p = os.path.join(td, "scalar_w4a.spar")
            out = os.path.join(td, "scalar_w4a_x64")
            with open(p, "w") as f:
                f.write(
                    "allow alloc\n"
                    "allow stdout\n"
                    "pure fn leaf_sum(a: int, b: int) int {\n"
                    "    s = a\n"
                    "    for i in 0..10 {\n"
                    "        if i < b {\n"
                    "            s += 3\n"
                    "        } else {\n"
                    "            s -= 1\n"
                    "        }\n"
                    "    }\n"
                    "    return s\n"
                    "}\n"
                    "pure fn gm_div_mod(x: int, y: int) int {\n"
                    "    q7 = x / 7\n"
                    "    r7 = x % 7\n"
                    "    q8 = x / 8\n"
                    "    r8 = x % 8\n"
                    "    qm = x % -1\n"
                    "    qd = x / y\n"
                    "    rd = x % y\n"
                    "    return (((q7 + r7) + (q8 + r8)) + (qm + (qd + rd)))\n"
                    "}\n"
                    "pure fn sum8(a: int, b: int, c: int, d: int, e: int, f: int, g: int, h: int) int {\n"
                    "    return (((a + b) + (c + d)) + ((e + f) + (g + h)))\n"
                    "}\n"
                    "run {\n"
                    "    min64 = 1 << 63\n"
                    "    m0 = min64 % -1\n"
                    "    ar_ok = 0\n"
                    "    arena 65536 {\n"
                    "        zs = ints_new(32)\n"
                    '        txt = "a" + "b"\n'
                    "        for k in 0..32 {\n"
                    "            if zs[k] != 0 { ar_ok = 1 }\n"
                    "        }\n"
                    "        if len(txt) != 2 { ar_ok = 2 }\n"
                    "    }\n"
                    "    l = leaf_sum(13, 5)\n"
                    "    g = gm_div_mod(100, 3)\n"
                    "    s8 = sum8(1, 2, 3, 4, 5, 6, 7, 8)\n"
                    '    print("W4A_OK={m0},{ar_ok},{l},{g},{s8}")\n'
                    "}\n"
                )
            r = run_cmd([SPAR, "build", "--target=x86_64", p, "-o", out])
            assert r.returncode == 0, r.stdout + r.stderr
            sz, _, _ = verify_static_wx_elf64(out, expected_machine=62)
            if lib is None or dc is None:
                if sys.platform != "darwin":
                    raise AssertionError("libLLVM-18.so required for Wave 4A scalar disassembly")
                return f"{sz} B EM_X86_64 static W^X ELF64 (no libLLVM on Darwin)"
            _, insns, inv = _disasm_x64_elf_text(lib, dc, out)
            assert inv == 0, f"Found {inv} invalid x86_64 instructions in scalar binary"
            mnems = [s.split()[0] for _, s in insns]
            texts = [s for _, s in insns]
            assert any(s == "movq\t%rdi, %r8" for s in texts), "Expected frameless leaf rdi->r8 promotion"
            assert any("leaq\t-40(%rbp), %rsp" in s for s in texts), "Expected mode-8 callee-saved epilogue leaq -40(%rbp), %rsp"
            assert mnems.count("imulq") >= 2, "Expected Granlund-Montgomery imulq"
            assert mnems.count("pxor") >= 1 and mnems.count("movups") >= 4, "Expected 64B SSE2 arena zero-fill (pxor + movups)"
            assert mnems.count("negq") >= 1 and mnems.count("idivq") >= 1, "Expected hardened dynamic idivq with negq INT64_MIN/-1 guard"

            # Also compile trap 101 (INT64_MIN / -1) and trap 102 (x / 0) binaries and verify 0 invalid insns
            p101 = os.path.join(td, "trap101.spar")
            b101 = os.path.join(td, "trap101_x64")
            with open(p101, "w") as f:
                f.write("pure fn d(a: int, b: int) int { return a / b }\nrun { _x = d(1 << 63, -1) }\n")
            assert run_cmd([SPAR, "build", "--target=x86_64", p101, "-o", b101]).returncode == 0
            _, _, inv101 = _disasm_x64_elf_text(lib, dc, b101)
            assert inv101 == 0

            p102 = os.path.join(td, "trap102.spar")
            b102 = os.path.join(td, "trap102_x64")
            with open(p102, "w") as f:
                f.write("pure fn d(a: int, b: int) int { return a / b }\nrun { _x = d(42, 0) }\n")
            assert run_cmd([SPAR, "build", "--target=x86_64", p102, "-o", b102]).returncode == 0
            _, _, inv102 = _disasm_x64_elf_text(lib, dc, b102)
            assert inv102 == 0

            exec_notes = []
            for label, prefix in runners:
                rx = run_cmd(prefix + [out])
                assert rx.returncode == 0 and "W4A_OK=0,0,23,66,36" in rx.stdout, f"{label}: {rx.returncode} {rx.stdout!r}"
                r101 = run_cmd(prefix + [b101])
                assert r101.returncode == 101, f"{label} INT64_MIN/-1 expected 101, got {r101.returncode}"
                r102 = run_cmd(prefix + [b102])
                assert r102.returncode == 102, f"{label} x/0 expected 102, got {r102.returncode}"
                exec_notes.append(f"{label}=OK(101/102)")
            exec_str = ", ".join(exec_notes) if exec_notes else "exec=cross-host (no qemu-x86_64)"
            return (
                f"{sz} B, {len(insns)} insns (0 invalid; frameless leaf + mode-8 callee-saved + "
                f"GM imulq={mnems.count('imulq')} + SSE2 arena movups={mnems.count('movups')}); {exec_str}"
            )

        run_pass_case("Wave 4A[3/3]: Track 3 scalar optimizer, Granlund-Montgomery, INT64_MIN/-1 & 64B SSE2 arena", "wave4a_x64", _w4a_scalar_opt_and_edge_cases)

        # 4. Round-12 W4A-1..4 regressions: bool and/or c_skip reset, optional param != mode 7, choice->Result match spill guard
        def _w4a_round12_regressions():
            # W4A-1: (a and b) == (not a) and (a or b) != (not b) across all 4 bool combos
            p_bool = os.path.join(td, "w4a1_bool.spar")
            b_bool_host = os.path.join(td, "w4a1_bool_host")
            b_bool_x64 = os.path.join(td, "w4a1_bool_x64")
            with open(p_bool, "w") as f:
                f.write(
                    "allow stdout\n"
                    "pure fn chk_and(a: bool, b: bool) bool {\n"
                    "    return (a and b) == (not a)\n"
                    "}\n"
                    "pure fn chk_or(a: bool, b: bool) bool {\n"
                    "    return (a or b) != (not b)\n"
                    "}\n"
                    "run {\n"
                    "    r00 = chk_and(false, false)\n"
                    "    r01 = chk_and(false, true)\n"
                    "    r10 = chk_and(true, false)\n"
                    "    r11 = chk_and(true, true)\n"
                    "    o00 = chk_or(false, false)\n"
                    "    o01 = chk_or(false, true)\n"
                    "    o10 = chk_or(true, false)\n"
                    "    o11 = chk_or(true, true)\n"
                    '    print("BOOL={r00},{r01},{r10},{r11}|{o00},{o01},{o10},{o11}")\n'
                    "}\n"
                )
            expected_bool = "BOOL=false,false,true,false|true,true,false,true"
            assert run_cmd([SPAR, "build", p_bool, "-o", b_bool_host]).returncode == 0
            rh = run_cmd([b_bool_host])
            assert rh.returncode == 0 and expected_bool in rh.stdout, f"host bool mismatch: {rh.stdout!r}"
            assert run_cmd([SPAR, "build", "--target=x86_64", p_bool, "-o", b_bool_x64]).returncode == 0
            verify_static_wx_elf64(b_bool_x64, expected_machine=62)
            if lib is not None and dc is not None:
                _, insns_b, inv_b = _disasm_x64_elf_text(lib, dc, b_bool_x64)
                assert inv_b == 0, f"W4A-1 invalid insns: {inv_b}"
                b_texts = [s for _, s in insns_b]
                # With st[88] reset after and/or, cmp MUST push/pop lhs rax rather than c_skipping to stale rhs local!
                assert b_texts.count("pushq\t%rax") >= 2 and b_texts.count("popq\t%rax") >= 2, (
                    "W4A-1: expected pushq %rax / popq %rax around (a and b) == (not a) and (a or b) != (not b)"
                )
            elif sys.platform != "darwin":
                raise AssertionError("libLLVM-18.so required for W4A-1 disassembly")

            # W4A-2: str? and [str]? params MUST NOT be assigned mode == 7 frameless leaf
            p_opt = os.path.join(td, "w4a2_opt.spar")
            b_opt_x64 = os.path.join(td, "w4a2_opt_x64")
            with open(p_opt, "w") as f:
                f.write(
                    "allow stdout\n"
                    "allow alloc\n"
                    "pure fn opt_str_take(s: str?) str {\n"
                    '    return s or "def"\n'
                    "}\n"
                    "pure fn opt_seq_take(xs: [str]?) int {\n"
                    "    if xs == none { return 0 }\n"
                    "    return 1\n"
                    "}\n"
                    "run {\n"
                    '    v1 = opt_str_take("hi")\n'
                    "    v2 = opt_str_take(none)\n"
                    "    v3 = opt_seq_take(none)\n"
                    '    print("OPT={v1},{v2},{v3}")\n'
                    "}\n"
                )
            assert run_cmd([SPAR, "build", "--target=x86_64", p_opt, "-o", b_opt_x64]).returncode == 0
            verify_static_wx_elf64(b_opt_x64, expected_machine=62)
            if lib is not None and dc is not None:
                _, insns_o, inv_o = _disasm_x64_elf_text(lib, dc, b_opt_x64)
                assert inv_o == 0, f"W4A-2 invalid insns: {inv_o}"
                o_texts = [s for _, s in insns_o]
                # Neither opt_str_take nor opt_seq_take may use frameless leaf rdi->r8 promotion!
                assert not any(s == "movq\t%rdi, %r8" for s in o_texts), (
                    "W4A-2: optional param function was misclassified as mode==7 frameless leaf!"
                )
            elif sys.platform != "darwin":
                raise AssertionError("libLLVM-18.so required for W4A-2 disassembly")

            # W4A-3: choice carrying Result matched with x = r MUST NOT spill locals below rsp in mode 4/5/6
            p_mat = os.path.join(td, "w4a3_match_res.spar")
            b_mat_host = os.path.join(td, "w4a3_match_host")
            b_mat_x64 = os.path.join(td, "w4a3_match_x64")
            with open(p_mat, "w") as f:
                f.write(
                    "allow stdout\n"
                    "allow alloc\n"
                    "choice Box { Res(int ! str), Empty }\n"
                    "fn mk_ok(v: int) int ! str {\n"
                    "    if v < 0 { fail \"neg\" }\n"
                    "    return v * 2\n"
                    "}\n"
                    "fn extract_res(b: Box) int {\n"
                    "    match b {\n"
                    "        Res(r) {\n"
                    "            x = r\n"
                    "            return x catch _e { -1 }\n"
                    "        }\n"
                    "        Empty {\n"
                    "            return -2\n"
                    "        }\n"
                    "    }\n"
                    "    return -3\n"
                    "}\n"
                    "run {\n"
                    "    a = extract_res(Res(mk_ok(21)))\n"
                    "    c = extract_res(Empty)\n"
                    '    print("MAT={a},{c}")\n'
                    "}\n"
                )
            assert run_cmd([SPAR, "build", p_mat, "-o", b_mat_host]).returncode == 0
            rmh = run_cmd([b_mat_host])
            assert rmh.returncode == 0 and "MAT=42,-2" in rmh.stdout, f"host match res failed: {rmh.stdout!r}"
            assert run_cmd([SPAR, "build", "--target=x86_64", p_mat, "-o", b_mat_x64]).returncode == 0
            verify_static_wx_elf64(b_mat_x64, expected_machine=62)
            if lib is not None and dc is not None:
                _, insns_m, inv_m = _disasm_x64_elf_text(lib, dc, b_mat_x64)
                assert inv_m == 0, f"W4A-3 invalid insns: {inv_m}"
                # Verify every rbp-relative local access inside any frame stays within that frame's subq $FSZ, %rsp!
                cur_fsz = 0
                for _, txt in insns_m:
                    if txt == "pushq\t%rbp":
                        cur_fsz = 0
                    elif txt.startswith("subq\t$") and txt.endswith(", %rsp"):
                        m_sub = re.match(r"subq\t\$(0x[0-9a-fA-F]+|\d+), %rsp", txt)
                        if m_sub:
                            cur_fsz += int(m_sub.group(1), 0)
                    elif "(%rbp)" in txt and cur_fsz > 0:
                        m_off = re.search(r"-(\d+|0x[0-9a-fA-F]+)\(%rbp\)", txt)
                        if m_off:
                            off_val = int(m_off.group(1), 0)
                            assert off_val <= cur_fsz, (
                                f"W4A-3 stack spill below %rsp: accessed -{off_val}(%rbp) with frame size {cur_fsz} B ({txt})"
                            )
            elif sys.platform != "darwin":
                raise AssertionError("libLLVM-18.so required for W4A-3 disassembly")

            exec_notes = []
            for label, prefix in runners:
                rx1 = run_cmd(prefix + [b_bool_x64])
                assert rx1.returncode == 0 and expected_bool in rx1.stdout, f"{label} W4A-1: {rx1.stdout!r}"
                rx2 = run_cmd(prefix + [b_opt_x64])
                assert rx2.returncode == 0 and "OPT=hi,def,0" in rx2.stdout, f"{label} W4A-2: {rx2.stdout!r}"
                rx3 = run_cmd(prefix + [b_mat_x64])
                assert rx3.returncode == 0 and "MAT=42,-2" in rx3.stdout, f"{label} W4A-3: {rx3.stdout!r}"
                exec_notes.append(f"{label}=OK")
            exec_str = ", ".join(exec_notes) if exec_notes else "exec=cross-host (no qemu-x86_64)"
            return f"W4A-1 (bool c_skip), W4A-2 (str?/[str]? != mode 7), W4A-3 (match Result 0 spills) verified; {exec_str}"

        run_pass_case("Wave 4A[4/4]: Round-12 regressions (W4A-1 bool c_skip, W4A-2 opt param, W4A-3 match Result spill)", "wave4a_x64", _w4a_round12_regressions)
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# PART B — LIVE COMPILER & CLI AUDIT REPRODUCERS ([AUDIT_HOLE]) & REGRESSIONS
# =============================================================================

def run_part_b_audit_reproducers():
    print("\n=== PART B: Compiler & CLI Regressions ([PASS]) & Remaining P2 Audit Reproducers ([AUDIT_HOLE]) ===")
    td = tempfile.mkdtemp(prefix="spar_audit_")
    try:
        # B.1 (FIXED P1 regression): `spar inspect --json` succeeds with valid JSON on larger examples
        def _b1_inspect_json_regression():
            targets = [
                os.path.join(EXAMPLES_DIR, "sandboxed_ai_agent.spar"),
                os.path.join(EXAMPLES_DIR, "visual_notebook_pipeline.spar"),
            ]
            details = []
            for tp in targets:
                r = run_cmd([SPAR, "inspect", "--json", tp])
                assert r.returncode == 0, (
                    f"Expected rc=0 on {os.path.basename(tp)}, got rc={r.returncode}: {r.stdout} {r.stderr}"
                )
                j = make_strict_json_loads(r.stdout)
                assert isinstance(j, dict) and "functions" in j and len(j["functions"]) > 0, (
                    f"Unexpected inspect JSON for {os.path.basename(tp)}: {j}"
                )
                details.append(f"{os.path.basename(tp)}: rc=0 (functions={len(j['functions'])})")
            return "; ".join(details)

        run_pass_case("B01 [regression]: `spar inspect --json` succeeds on larger examples", "regression", _b1_inspect_json_regression)

        # B.2 (FIXED P1 regression): `spar fmt` preserves `use std/json`, generics `<T>`, idempotence, and indentation
        def _b2_fmt_generics_and_indent_regression():
            p = os.path.join(td, "fmt_reg.spar")
            p_fmt = os.path.join(td, "fmt_reg_after.spar")
            src = (
                "allow stdout\n"
                "allow alloc\n"
                "use std/json\n"
                "record Box<T> {\n"
                "    val: T\n"
                "}\n"
                "record Holder {\n"
                "    items: Box<int>\n"
                "    count: int\n"
                "}\n"
                "pure fn id<T>(x: T) T {\n"
                "    return x\n"
                "}\n"
                "pure fn foo(p: bool, q: bool) bool {\n"
                "    return p and q\n"
                "}\n"
                "run {\n"
                "    a = 1\n"
                "    b = 2\n"
                "    c = 5\n"
                "    d = 3\n"
                "    ok = foo(a < b, c > (d + 1))\n"
                "    h = Holder(items: Box<int>(val: id<int>(42)), count: 1)\n"
                '    s = "\\{" + json_kv_int("v", h.items.val) + "," + json_kv_bool("ok", ok) + "\\}"\n'
                "    print(s)\n"
                "}\n"
            )
            with open(p, "w") as f:
                f.write(src)
            r_pre = run_cmd([SPAR, "check", p])
            assert r_pre.returncode == 0, f"Pre-fmt check failed: {r_pre.stdout} {r_pre.stderr}"

            rf1 = run_cmd([SPAR, "fmt", p])
            assert rf1.returncode == 0, rf1.stdout + rf1.stderr
            out1 = rf1.stdout
            assert "use std/json" in out1 and "use std / json" not in out1, f"use path mangled:\n{out1}"
            assert "fn id<T>(x: T) T" in out1 and "fn id < T >" not in out1, f"generic fn mangled:\n{out1}"
            assert "    items: Box<int>\n    count: int\n}" in out1, f"indentation drifted after items: Box<int>:\n{out1}"
            assert (
                "    ok = foo(a < b, c > (d + 1))\n"
                "    h = Holder(items: Box<int>(val: id<int>(42)), count: 1)"
            ) in out1, f"indentation drifted after foo(a < b, c > (d + 1)):\n{out1}"

            with open(p_fmt, "w") as f:
                f.write(out1)

            rf2 = run_cmd([SPAR, "fmt", p_fmt])
            assert rf2.returncode == 0, rf2.stdout + rf2.stderr
            assert rf2.stdout == out1, f"spar fmt is not idempotent:\n--- pass 1 ---\n{out1}\n--- pass 2 ---\n{rf2.stdout}"

            rf_chk = run_cmd([SPAR, "fmt", "--check", p_fmt])
            assert rf_chk.returncode == 0, rf_chk.stdout + rf_chk.stderr

            r_post = run_cmd([SPAR, "check", p_fmt])
            assert r_post.returncode == 0, f"Post-fmt check failed: {r_post.stdout} {r_post.stderr}"
            return "use std/json, fn id<T>(x: T) T, idempotence, re-check, and post-generic/comparison indentation all OK"

        run_pass_case("B02 [regression]: `spar fmt` preserves `use`, generics `<T>`, idempotence, and indentation", "regression", _b2_fmt_generics_and_indent_regression)

        # B.3 (FIXED P1 regression): `spar test --cached` rejects broken `run {}` & isolates `--sandbox`
        def _b3_test_cached_regression():
            salt = (os.getpid() * 37 + int(time.time() * 1000)) % 90000 + 10000
            p = os.path.join(td, "cache_reg.spar")
            good_src = (
                f"pure fn add1(x: int) int {{\n    return x + {salt}\n}}\n"
                f'example "a" {{\n    add1(1) == {salt + 1}\n}}\n'
                "run {}\n"
            )
            broken_src = (
                f"pure fn add1(x: int) int {{\n    return x + {salt}\n}}\n"
                f'example "a" {{\n    add1(1) == {salt + 1}\n}}\n'
                "run {\n    _boom = totally_undefined_identifier_xyz\n}\n"
            )
            cache_files = []
            try:
                with open(p, "w") as f:
                    f.write(good_src)
                r1 = run_cmd([SPAR, "test", "--cached", p])
                assert r1.returncode == 0 and "Cached PASS" not in r1.stdout, r1.stdout + r1.stderr

                r2 = run_cmd([SPAR, "test", "--cached", p])
                assert r2.returncode == 0 and "Cached PASS" in r2.stdout, r2.stdout + r2.stderr
                m = re.search(r"0x([0-9a-fA-F]+)", r2.stdout)
                if m:
                    cache_files.append(f"/tmp/spar_cache_{m.group(1)}.ok")

                # `--sandbox` must NOT reuse the unsandboxed cache hit
                r_sb1 = run_cmd([SPAR, "test", "--cached", "--sandbox", p])
                assert r_sb1.returncode == 0 and "Cached PASS" not in r_sb1.stdout, (
                    f"Expected --sandbox cold miss (no reuse of unsandboxed cache), got: {r_sb1.stdout} {r_sb1.stderr}"
                )
                r_sb2 = run_cmd([SPAR, "test", "--cached", "--sandbox", p])
                assert r_sb2.returncode == 0 and "Cached PASS" in r_sb2.stdout, r_sb2.stdout + r_sb2.stderr
                m_sb = re.search(r"0x([0-9a-fA-F]+)", r_sb2.stdout)
                if m_sb:
                    cache_files.append(f"/tmp/spar_cache_{m_sb.group(1)}.ok")

                with open(p, "w") as f:
                    f.write(broken_src)
                rc_chk = run_cmd([SPAR, "check", p])
                assert rc_chk.returncode != 0, "Expected broken run{} to fail spar check"

                r_bad = run_cmd([SPAR, "test", "--cached", p])
                assert r_bad.returncode != 0 and "Cached PASS" not in r_bad.stdout, (
                    f"Expected broken run{{}} to fail `spar test --cached`, got rc={r_bad.returncode}: {r_bad.stdout} {r_bad.stderr}"
                )
                return f"broken run{{}} rejected (rc={r_bad.returncode}) & --sandbox isolated from unsandboxed cache"
            finally:
                for cf in cache_files:
                    if os.path.exists(cf):
                        os.unlink(cf)

        run_pass_case("B03 [regression]: `spar test --cached` fails on broken `run {}` & isolates `--sandbox`", "regression", _b3_test_cached_regression)

        # B.4 (FIXED P1 regression): `spar ir --out` writes ULEB128 len 9 for `_spar_run`, succeeds on medium files with mode 0o644
        def _b4_ir_out_regression():
            scir_small = os.path.join(td, "small.scir")
            r1 = run_cmd([SPAR, "ir", os.path.join(EXAMPLES_DIR, "hello.spar"), "--out", scir_small])
            assert r1.returncode == 0 and os.path.isfile(scir_small), r1.stdout + r1.stderr
            raw = open(scir_small, "rb").read()
            assert raw[:4] == b"SCIR", f"Bad SCIR magic: {raw[:4]!r}"
            assert b"\x09_spar_run" in raw and b"\x08_spar_run" not in raw, (
                f"Expected b'\\x09_spar_run' (len 9) in {scir_small}"
            )
            mode_small = os.stat(scir_small).st_mode & 0o777
            assert mode_small == 0o644, f"Expected 0o644 on small.scir, got {oct(mode_small)}"

            scir_med = os.path.join(td, "med.scir")
            r2 = run_cmd([SPAR, "ir", os.path.join(EXAMPLES_DIR, "sandboxed_ai_agent.spar"), "--out", scir_med])
            assert r2.returncode == 0 and os.path.isfile(scir_med), r2.stdout + r2.stderr
            raw2 = open(scir_med, "rb").read()
            assert raw2[:4] == b"SCIR" and b"\x09_spar_run" in raw2, "Invalid SCIR on sandboxed_ai_agent.spar"
            mode_med = os.stat(scir_med).st_mode & 0o777
            assert mode_med == 0o644, f"Expected 0o644 on med.scir, got {oct(mode_med)}"
            return f"hello.scir={len(raw)} B (\\x09_spar_run, {oct(mode_small)}), sandboxed_ai_agent.scir={len(raw2)} B ({oct(mode_med)})"

        run_pass_case("B04 [regression]: `spar ir --out` emits len-9 `_spar_run` & mode 0o644 on medium files", "regression", _b4_ir_out_regression)

        # B.5 (FIXED P1 regression): `spar repl` supports generic `<T>` and `trait` definitions
        def _b5_repl_generics_traits_regression():
            repl_in = (
                "trait Greet { pure fn hi() int }\n"
                "pure fn id<T>(x: T) T { return x }\n"
                'print("REPL_OK={id<int>(777)}")\n'
                ":quit\n"
            )
            r = run_cmd([SPAR, "repl", "-q"], input_text=repl_in)
            comb = r.stdout + r.stderr
            assert r.returncode == 0, f"Expected rc=0, got rc={r.returncode}: {comb!r}"
            assert "REPL_OK=777" in r.stdout, f"Expected REPL_OK=777 in stdout, got: {r.stdout!r}"
            assert "error[E0" not in comb, f"Unexpected compiler error in repl output: {comb!r}"
            return "repl evaluated trait + generic id<int>(777) -> REPL_OK=777 (0 errors)"

        run_pass_case("B05 [regression]: `spar repl` supports generic `<T>` & `trait` definitions", "regression", _b5_repl_generics_traits_regression)

        # B.6 (FIXED P1 regression): `spar check --prove --target=x86_64` catches E0605 & proves 3-int-param `clamp`
        def _b6_prove_x64_and_3param_regression():
            bad_contract = os.path.join(td, "bad_contract_x64.spar")
            with open(bad_contract, "w") as f:
                f.write(
                    "pure fn broken(x: int) int {\n"
                    "    given x >= 0\n"
                    "    ensure it < 0\n"
                    "    return x + 1\n"
                    "}\nrun {}\n"
                )
            r_x64_bad = run_cmd([SPAR, "check", "--prove", "--target=x86_64", bad_contract])
            comb_bad = r_x64_bad.stdout + r_x64_bad.stderr
            assert r_x64_bad.returncode == 1 and "E0605" in comb_bad, (
                f"Expected rc=1 with E0605 on --target=x86_64, got rc={r_x64_bad.returncode}: {comb_bad}"
            )

            clamp_p = os.path.join(td, "clamp_3param.spar")
            with open(clamp_p, "w") as f:
                f.write(
                    "pure fn clamp(x: int, lo: int, hi: int) int {\n"
                    "    given lo <= hi\n"
                    "    ensure it >= lo\n"
                    "    ensure it <= hi\n"
                    "    if x < lo {\n"
                    "        return lo\n"
                    "    }\n"
                    "    if x > hi {\n"
                    "        return hi\n"
                    "    }\n"
                    "    return x\n"
                    "}\nrun {}\n"
                )
            r_x64_ok = run_cmd([SPAR, "check", "--prove", "--diag=json", "--target=x86_64", clamp_p])
            assert r_x64_ok.returncode == 0, f"clamp proof failed: {r_x64_ok.stdout} {r_x64_ok.stderr}"
            j_ok = make_strict_json_loads(r_x64_ok.stdout)
            assert j_ok.get("ok") is True and j_ok.get("proved_fns") == 1, j_ok
            return "broken contract caught with E0605 (rc=1) on --target=x86_64; 3-param clamp proved (proved_fns=1)"

        run_pass_case("B06 [regression]: `spar check --prove --target=x86_64` catches E0605 & proves 3-param `clamp`", "regression", _b6_prove_x64_and_3param_regression)

        # B.7 (FIXED P0 regression): Nested `defer` on AArch64 executes each defer once in LIFO order
        def _b7_nested_defer_lifo_regression():
            p = os.path.join(td, "nested_defer.spar")
            with open(p, "w") as f:
                f.write(
                    "allow stdout\n"
                    "fn demo() {\n"
                    '    defer { print("outer") }\n'
                    "    if true {\n"
                    '        defer { print("inner") }\n'
                    '        print("body")\n'
                    "    }\n"
                    '    print("mid")\n'
                    "}\n"
                    "run {\n"
                    "    demo()\n"
                    "}\n"
                )
            r = run_cmd([SPAR, "run", p])
            assert r.returncode == 0, r.stdout + r.stderr
            lines = [ln.strip() for ln in r.stdout.strip().splitlines() if ln.strip()]
            expected = ["body", "inner", "mid", "outer"]
            assert lines == expected, f"Expected LIFO single-execution {expected}, got {lines}"
            return f"output={' | '.join(lines)} (exact LIFO single-execution)"

        run_pass_case("B07 [regression]: Nested `defer` on AArch64 executes once in LIFO order", "regression", _b7_nested_defer_lifo_regression)

        # B.8 (FIXED P0 regression): Leaf fn comparing local strings (`a == b`) returns cleanly without SIGSEGV
        def _b8_leaf_str_eq_regression():
            p = os.path.join(td, "leaf_str_eq.spar")
            out = os.path.join(td, "leaf_str_eq_bin")
            with open(p, "w") as f:
                f.write(
                    "allow stdout\n"
                    "pure fn cmp_local(x: int) int {\n"
                    '    a = "hello"\n'
                    '    b = "hello"\n'
                    "    if a == b {\n"
                    "        return x + 1\n"
                    "    }\n"
                    "    return x\n"
                    "}\n"
                    "run {\n"
                    '    print("{cmp_local(41)}")\n'
                    "}\n"
                )
            rb = run_cmd([SPAR, "build", p, "-o", out])
            assert rb.returncode == 0, rb.stdout + rb.stderr
            rx = run_cmd([out])
            assert rx.returncode == 0, f"Expected rc=0, got rc={rx.returncode} out={rx.stdout!r} err={rx.stderr!r}"
            stdout = rx.stdout.strip()
            assert stdout == "42", f"Expected stdout '42', got {stdout!r}"
            return f"compiled & ran cleanly: rc=0, stdout={stdout!r}"

        run_pass_case("B08 [regression]: Leaf fn comparing local strings (`a == b`) succeeds", "regression", _b8_leaf_str_eq_regression)

        # B.9 (FIXED P0 regression): `scope timeout` + `return` restores outer deadline
        def _b9_scope_timeout_return_regression():
            p = os.path.join(td, "scope_leak.spar")
            with open(p, "w") as f:
                f.write(
                    "allow stdout\nallow clock\n"
                    "fn early_ret() int {\n"
                    "    scope timeout(1) {\n"
                    "        for not scope_expired() {\n"
                    "            _t = clock_ns()\n"
                    "        }\n"
                    "        return 7\n"
                    "    }\n"
                    "    return 0\n"
                    "}\n"
                    "run {\n"
                    "    before = scope_expired()\n"
                    "    v = early_ret()\n"
                    "    after = scope_expired()\n"
                    '    print("before={before} v={v} after={after}")\n'
                    "}\n"
                )
            r = run_cmd([SPAR, "run", p])
            assert r.returncode == 0, r.stdout + r.stderr
            out = r.stdout.strip()
            expected = "before=false v=7 after=false"
            assert out == expected, f"Expected {expected!r}, got {out!r}"
            return f"deadline restored across return: {out}"

        run_pass_case("B09 [regression]: `scope timeout` + `return` restores outer deadline", "regression", _b9_scope_timeout_return_regression)

        # B.10 (FIXED P2+R4 regression): Safe deep `record` & `choice` returns (zero-syscall atomic .bss ring)
        def _b10_safe_record_choice_return_regression():
            p = os.path.join(td, "safe_rec_choice.spar")
            with open(p, "w") as f:
                f.write(
                    "allow stdout\n"
                    "record Inner {\n    x: int\n    y: int\n}\n"
                    "record Outer {\n    tag: int\n    inner: Inner\n}\n"
                    "choice Boxed {\n    Empty\n    Wrap(Inner)\n}\n"
                    "fn clobber(a: int) int {\n"
                    "    x1 = a + 1\n    x2 = x1 + 2\n    x3 = x2 + 3\n    return x3\n"
                    "}\n"
                    "fn mk_inner(v: int) Inner {\n"
                    "    return Inner(x: v, y: v + 1)\n"
                    "}\n"
                    "fn mk_outer(t: int, v: int) Outer {\n"
                    "    return Outer(tag: t, inner: Inner(x: v, y: v + 1))\n"
                    "}\n"
                    "fn mk_wrap(v: int) Boxed {\n"
                    "    return Wrap(Inner(x: v, y: v + 2))\n"
                    "}\n"
                    "run {\n"
                    "    p1 = mk_inner(111)\n"
                    "    p2 = mk_inner(222)\n"
                    "    o1 = mk_outer(1, 333)\n"
                    "    _c = clobber(999)\n"
                    "    o2 = mk_outer(2, 444)\n"
                    "    w1 = mk_wrap(555)\n"
                    "    _c2 = clobber(888)\n"
                    "    wv = match w1 {\n"
                    "        Empty { -1 }\n"
                    "        Wrap(inn) { inn.x * 1000 + inn.y }\n"
                    "    }\n"
                    '    print("p1={p1.x},{p1.y} p2={p2.x},{p2.y} o1={o1.tag}:{o1.inner.x},{o1.inner.y} o2={o2.tag}:{o2.inner.x},{o2.inner.y} w={wv}")\n'
                    "}\n"
                )
            b_sb = os.path.join(td, "safe_rec_sb")
            rb = run_cmd([SPAR, "build", "--sandbox", p, "-o", b_sb])
            assert rb.returncode == 0, rb.stdout + rb.stderr
            rx = run_cmd([b_sb])
            assert rx.returncode == 0, rx.stdout + rx.stderr
            out = rx.stdout.strip()
            expected = "p1=111,112 p2=222,223 o1=1:333,334 o2=2:444,445 w=555557"
            assert out == expected, f"Expected {expected!r}, got {out!r}"
            # Also verify --target=x86_64 compiles cleanly
            b_x64 = os.path.join(td, "safe_rec_x64")
            rx64 = run_cmd([SPAR, "build", "--target=x86_64", p, "-o", b_x64])
            assert rx64.returncode == 0 and os.path.isfile(b_x64), rx64.stdout + rx64.stderr
            return f"flat+nested record+choice return intact under --sandbox & compiles on x86_64: {out}"

        run_pass_case("B10 [regression]: Deep `record` & `choice` returns survive calls (AArch64 `--sandbox` + `x86_64`)", "regression", _b10_safe_record_choice_return_regression)

        # B.11 (FIXED P1 regression): `--strip-view` preserves user-defined `fn view_custom()`
        def _b11_strip_view_preserves_user_fn_regression():
            p = os.path.join(td, "strip_user_view.spar")
            b_norm = os.path.join(td, "suv_norm")
            b_strip = os.path.join(td, "suv_strip")
            with open(p, "w") as f:
                f.write(
                    "allow stdout\n"
                    "pure fn view_custom(x: int) int {\n"
                    "    return x + 42\n"
                    "}\n"
                    "run {\n"
                    "    v = view_custom(10)\n"
                    '    print("{v}")\n'
                    "}\n"
                )
            r1 = run_cmd([SPAR, "build", p, "-o", b_norm])
            r2 = run_cmd([SPAR, "build", "--strip-view", p, "-o", b_strip])
            assert r1.returncode == 0 and r2.returncode == 0, r1.stdout + r2.stdout
            x1 = run_cmd([b_norm])
            x2 = run_cmd([b_strip])
            assert x1.returncode == 0 and x1.stdout.strip() == "52", f"normal={x1.stdout!r}"
            assert x2.returncode == 0 and x2.stdout.strip() == "52", f"expected preserved 52, got {x2.stdout!r}"
            return f"normal='{x1.stdout.strip()}', --strip-view='{x2.stdout.strip()}' (user fn view_custom preserved)"

        run_pass_case("B11 [regression]: `--strip-view` preserves user-defined `fn view_custom()`", "regression", _b11_strip_view_preserves_user_fn_regression)

        # B.12 (FIXED P1 regression): `sv_render_json` emits valid RFC 8259 JSON for >1e12 and NaN
        def _b12_sv_render_json_rfc8259_regression():
            tr_p = os.path.join(td, "bad_floats.spartrace")
            gen_p = os.path.join(td, "gen_bad_floats.spar")
            with open(gen_p, "w") as f:
                f.write(
                    f'allow stdout\nallow clock\nallow alloc\nallow fs.read("{td}")\nallow fs.write("{td}")\n'
                    'use std/trace allow clock, alloc, fs.read, fs.write\n'
                    'use std/view allow clock, alloc, fs.read, fs.write\n'
                    'run {\n'
                    '    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))\n'
                    '    tr.init(8192)\n'
                    '    big = 2000000000000.0\n'
                    '    z = 0.0\n'
                    '    nanv = z / z\n'
                    '    view_metric(tr, "huge_val", big)\n'
                    '    view_metric(tr, "nan_val", nanv)\n'
                    '    data = tr.finalize()\n'
                    f'    _w = trace_save_file("{tr_p}", data) catch e {{ 0 }}\n'
                    '}\n'
                )
            rg = run_cmd([SPAR, "run", gen_p])
            assert rg.returncode == 0 and os.path.isfile(tr_p), rg.stdout + rg.stderr
            rv = run_cmd([SPAR, "view", "--json", tr_p])
            assert rv.returncode == 0, rv.stdout + rv.stderr
            assert '"value":2000000000000.0' in rv.stdout, f"Expected 2000000000000.0 in JSON: {rv.stdout}"
            assert '"value":null' in rv.stdout, f"Expected null for NaN in JSON: {rv.stdout}"
            doc = make_strict_json_loads(rv.stdout)
            by_name = {ev.get("name"): ev.get("value") for ev in doc.get("events", []) if "name" in ev}
            assert by_name.get("huge_val") == 2000000000000.0, by_name
            assert "nan_val" in by_name and by_name["nan_val"] is None, by_name
            return "strict RFC 8259 JSON parsed cleanly: huge_val=2000000000000.0, nan_val=null"

        run_pass_case("B12 [regression]: `sv_render_json` emits valid RFC 8259 JSON for >1e12 & NaN", "regression", _b12_sv_render_json_rfc8259_regression)

        # B.13 (FIXED P2+R4 regression): `examples/sandboxed_ai_agent.spar` builds cleanly on `--target=x86_64 --sandbox` with static W^X + NX stack
        def _b13_x64_ai_agent_regression():
            out = os.path.join(td, "ai_agent_x64")
            r = run_cmd([SPAR, "build", "--target=x86_64", "--sandbox", os.path.join(EXAMPLES_DIR, "sandboxed_ai_agent.spar"), "-o", out])
            comb = r.stdout + r.stderr
            assert r.returncode == 0 and os.path.isfile(out), f"Expected clean x86_64 build, got rc={r.returncode}: {comb[:400]}"
            verify_static_wx_elf64(out, 62)
            sz = os.path.getsize(out)
            return f"EM_X86_64 static W^X ELF64 built cleanly ({sz:,} B, Landlock+Seccomp)"

        run_pass_case("B13 [regression]: `examples/sandboxed_ai_agent.spar` builds cleanly on `--target=x86_64 --sandbox` (static W^X)", "regression", _b13_x64_ai_agent_regression)

        # B.14 (P2 CMP-07 regression): Call-site arity (`E0311`) & argument type (`E0301`) checking on AArch64 & x86_64
        def _b14_cmp07_call_arity_and_type_regression():
            p_arity = os.path.join(td, "bad_arity.spar")
            with open(p_arity, "w") as f:
                f.write("pure fn add2(a: int, b: int) int {\n    return a + b\n}\nrun {\n    _x = add2(1)\n}\n")
            p_type = os.path.join(td, "bad_argtype.spar")
            with open(p_type, "w") as f:
                f.write('pure fn need_str(s: str) int {\n    return len(s)\n}\nrun {\n    _x = need_str(42)\n}\n')
            for target_args in (["--target=aarch64"], ["--target=x86_64"]):
                ra = run_cmd([SPAR, "check", *target_args, p_arity])
                assert ra.returncode != 0 and "E0311" in (ra.stdout + ra.stderr), ra.stdout + ra.stderr
                rt = run_cmd([SPAR, "check", *target_args, p_type])
                assert rt.returncode != 0 and "E0301" in (rt.stdout + rt.stderr), rt.stdout + rt.stderr
            return "E0311 (wrong arity) & E0301 (arg type mismatch) enforced on both AArch64 and x86_64"

        run_pass_case("B14 [regression]: `CMP-07` enforces call-site arity (`E0311`) & argument types (`E0301`) on AArch64 & `x86_64`", "regression", _b14_cmp07_call_arity_and_type_regression)

        # B.15 (P2+R4 regression): `str_slice` NUL-safe durable I/O, embedded-NUL `-22`, `tcp_set_timeout(-5)==-22`, pure `allow stdout` `--sandbox` strings
        def _b15_r4_durable_io_timeout_seccomp_regression():
            p_sb_str = os.path.join(td, "sb_pure_str.spar")
            b_sb_str = os.path.join(td, "sb_pure_str_bin")
            with open(p_sb_str, "w") as f:
                f.write(
                    'allow stdout\n'
                    'fn boom() int ! str {\n    fail "boom"\n}\n'
                    'run {\n'
                    '    s = "a" + "b"\n'
                    '    t = str_trim("  ok  ")\n'
                    '    ej = ""\n'
                    '    _v = boom() catch e {\n        ej = err_json(e)\n        0\n    }\n'
                    '    print("{s}:{t}:{ej}")\n'
                    '}\n'
                )
            rb1 = run_cmd([SPAR, "build", "--sandbox", p_sb_str, "-o", b_sb_str])
            assert rb1.returncode == 0, rb1.stdout + rb1.stderr
            rx1 = run_cmd([b_sb_str])
            assert rx1.returncode == 0 and 'ab:ok:{"error":"boom"' in rx1.stdout, rx1.stdout + rx1.stderr

            p_io = os.path.join(td, "r4_io_to.spar")
            b_io = os.path.join(td, "r4_io_to_bin")
            with open(p_io, "w") as f:
                f.write(
                    f'allow stdout\nallow alloc\nallow fs.read("{td}")\nallow fs.write("{td}")\nallow net.connect\n'
                    'run {\n'
                    f'    full = "{td}/slice_a.txt_EXTRA_TAIL"\n'
                    f'    p1 = str_slice(full, 0, {len(td) + len("/slice_a.txt")})\n'
                    f'    full2 = "{td}/slice_b.txt_EXTRA_TAIL"\n'
                    f'    p2 = str_slice(full2, 0, {len(td) + len("/slice_b.txt")})\n'
                    '    b1 = bytes_new(4)\n'
                    '    bytes_push(b1, 65)\n'
                    '    bytes_push(b1, 66)\n'
                    '    b2 = bytes_new(4)\n'
                    '    bytes_push(b2, 67)\n'
                    '    bytes_push(b2, 68)\n'
                    '    w1 = fs_write_file_sync(p1, b1)\n'
                    '    w2 = fs_append_file(p1, b2)\n'
                    '    rn = fs_rename(p1, p2)\n'
                    '    rdb = fs_read(p2)\n'
                    '    rd = str_slice(rdb, 0, len(rdb))\n'
                    '    nb = bytes_new(4)\n'
                    '    bytes_push(nb, 120)\n'
                    '    bytes_push(nb, 0)\n'
                    '    bytes_push(nb, 121)\n'
                    '    nul_rc = fs_write_file(str_slice(nb, 0, len(nb)), b1)\n'
                    '    neg_to = tcp_set_timeout(1, -5)\n'
                    '    print("R4={w1},{w2},{rn},{rd},{nul_rc},{neg_to}")\n'
                    '}\n'
                )
            rb2 = run_cmd([SPAR, "build", "--sandbox", p_io, "-o", b_io])
            assert rb2.returncode == 0, rb2.stdout + rb2.stderr
            rx2 = run_cmd([b_io])
            assert rx2.returncode == 0 and "R4=2,2,0,ABCD,-22,-22" in rx2.stdout, rx2.stdout + rx2.stderr
            assert not os.path.exists(f"{td}/slice_a.txt_EXTRA_TAIL")
            assert not os.path.exists(f"{td}/slice_b.txt_EXTRA_TAIL")
            assert os.path.isfile(f"{td}/slice_b.txt")
            return "pure allow-stdout --sandbox strings/err_json ok; str_slice durable I/O + NUL=-22 + timeout(-5)=-22 ok"

        run_pass_case("B15 [regression]: Round-4 `str_slice` durable I/O, NUL `-22`, `tcp_set_timeout(-5)`, pure-stdout `--sandbox` strings", "regression", _b15_r4_durable_io_timeout_seccomp_regression)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def parse_args(argv):
    json_out = None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a.startswith("--json-out="):
            json_out = a[len("--json-out="):]
        elif a == "--json-out" and i + 1 < len(argv):
            i += 1
            json_out = argv[i]
        i += 1
    return json_out


def main():
    json_out = parse_args(sys.argv)
    print(f"Running Spar Compiler CLI, Examples, x86_64 Parity & Audit Suite ({SPAR})")

    run_part_a_examples()
    run_part_a_cli_subcommands()
    run_part_a_compiler_flags()
    run_part_a_x86_64_parity()
    run_part_a_x86_64_gap_matrix()
    run_part_a_wave4a_x86_64_opt()
    run_part_b_audit_reproducers()

    passed = sum(1 for c in RESULTS if c["status"] == "PASS")
    failed = sum(1 for c in RESULTS if c["status"] == "FAIL")
    audit_holes = sum(1 for c in RESULTS if c["status"] == "AUDIT_HOLE")

    summary = {
        "suite": "compiler_cli_x64",
        "passed": passed,
        "failed": failed,
        "audit_holes": audit_holes,
        "cases": RESULTS,
    }

    print(f"\nSUMMARY: passed={passed}, failed={failed}, audit_holes={audit_holes}, total={len(RESULTS)}")

    if json_out:
        parent = os.path.dirname(os.path.abspath(json_out))
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        with open(json_out, "w") as f:
            json.dump(summary, f, indent=2)
        print(f"Wrote JSON results to {json_out}")

    sys.exit(1 if failed > 0 else 0)


if __name__ == "__main__":
    main()
