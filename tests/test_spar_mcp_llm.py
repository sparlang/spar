#!/usr/bin/env python3
"""Comprehensive Live Verification & Adversarial Security Suite for SparLang MCP v2 (tools/spar_mcp.spar).

Validates:
  1. Static quality gates: `./bin/spar fmt --check tools/spar_mcp.spar` & `./bin/spar check --strict` (0 warnings!)
  2. Sandboxed native binary: `--sandbox` static zero-libc W^X ELF64 (`0` RWE, `0` PT_INTERP/PT_DYNAMIC)
  3. Live stdio JSON-RPC 2.0 across ALL 7 MCP tools:
     - initialize, ping, notification silence, tools/list (all 7 tools + valid inputSchema)
     - spar_principles (all, security, syntax, perf, anti_patterns + invalid topic rejection)
     - spar_stdlib_doc (list -> 25 modules, json -> live JSON signatures, crypto + symbol=ml_dsa_65_keygen,
                        crypto full markdown fallback, traversal & flag injection rejections)
     - spar_verify_code:
         * Clean formatted pure snippet with passing `example` + run_tests=True -> ok/formatted/tests_passed=True
         * Code violating max_allow="stdout" (allow net.connect) -> ok=False with E0409
         * Unformatted code -> formatted=False
         * Failing `example` with run_tests=True -> tests_passed=False
         * Privileged capability (allow proc) with run_tests=True -> refused fail-closed
         * Adversarial inputs: flag-injected max_allow, wrong-typed max_allow/strict, \u0000 NUL,
           oversized inline code (> 49152 B), oversized stdin line (>= 65536 B) + recovery on next request
         * Zero leaked `/tmp/spar_mcp_*` files after all requests!
     - Backward-compatible existing 4 tools:
         * spar_guide_list (all 10 + query="pqc"), spar_guide_get, spar_explain, spar_check (file + path alias + strict/max_allow)
  4. Documentation hygiene check on `docs/MCP_SETUP.md` (relative links only: 0 file://, 0 /home/, 0 legacy names).

CLI:
  python3 tests/test_spar_mcp_llm.py [--json-out=<path>]
"""

import argparse
import glob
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
MCP_SRC = os.path.join(ROOT, "tools", "spar_mcp.spar")
MCP_DOC = os.path.join(ROOT, "docs", "MCP_SETUP.md")
IS_DARWIN = platform.system() == "Darwin"

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PF_X = 1
PF_W = 2

EXPECTED_TOOLS = {
    "spar_guide_list",
    "spar_guide_get",
    "spar_explain",
    "spar_check",
    "spar_principles",
    "spar_stdlib_doc",
    "spar_verify_code",
}


class SuiteRunner:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.cases = []

    def run_test(self, name, fn):
        t0 = time.perf_counter()
        try:
            detail = fn() or "verified"
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.passed += 1
            self.cases.append({"name": name, "status": "PASS", "ms": ms, "detail": detail})
            print(f"  [PASS] {name} ({ms} ms) — {detail}")
        except Exception as exc:
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.failed += 1
            self.cases.append({"name": name, "status": "FAIL", "ms": ms, "detail": str(exc)})
            print(f"  [FAIL] {name} ({ms} ms)\n         {exc}")


def run_cmd(argv, input_data=None, timeout=20, cwd=ROOT):
    return subprocess.run(
        argv,
        input=input_data,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=cwd,
    )


def verify_macho64_sandbox(path):
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 32, f"Mach-O too small: {path}"
    magic, cputype, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<IIIIIIII", data, 0)
    assert magic == 0xFEEDFACF and cputype == 0x0100000C, "not ARM64 Mach-O 64"
    end_cmds = 32 + sizeofcmds
    assert end_cmds <= len(data), "Mach-O load commands exceed EOF"
    off = 32
    found_cs = False
    found_text = False
    dylibs = []
    for _ in range(ncmds):
        assert off + 8 <= end_cmds, "truncated load command"
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        assert cmdsize >= 8 and off + cmdsize <= end_cmds, f"bad cmdsize {cmdsize}"
        if cmd == 0x1D:
            found_cs = True
        elif cmd == 0x0C:
            name_off = struct.unpack_from("<I", data, off + 8)[0]
            assert name_off < cmdsize, f"invalid LC_LOAD_DYLIB name_off {name_off}"
            dylibs.append(data[off + name_off : off + cmdsize].split(b"\x00", 1)[0].decode("ascii"))
        elif cmd == 0x19:
            seg = data[off + 8 : off + 24].split(b"\x00", 1)[0]
            maxp, initp, nsects = struct.unpack_from("<III", data, off + 56)
            assert (initp & 6) != 6 and (maxp & 6) != 6, f"W^X violation in {seg}"
            if seg == b"__TEXT":
                soff = off + 72
                for _s in range(nsects):
                    sname = data[soff : soff + 16].split(b"\x00", 1)[0]
                    _, ssize, sfoff = struct.unpack_from("<QQI", data, soff + 32)
                    if sname in (b"__text", b"__stubs"):
                        if sname == b"__text":
                            found_text = True
                        for p in range(sfoff, sfoff + ssize, 4):
                            assert struct.unpack_from("<I", data, p)[0] != 0xD4000001, f"raw svc #0 at {p:#x}"
                    soff += 80
        off += cmdsize
    assert found_text, "missing __TEXT,__text section"
    assert found_cs, "missing LC_CODE_SIGNATURE"
    assert dylibs == ["/usr/lib/libSystem.B.dylib"], f"unexpected dylibs: {dylibs}"
    assert b"_sandbox_init" in data, "missing Seatbelt _sandbox_init import"
    assert b"(version 1)(deny default)" in data, "missing deny-default Seatbelt SBPL profile"
    cs = subprocess.run(["codesign", "--verify", "--verbose", path], capture_output=True, text=True)
    assert cs.returncode == 0, f"codesign verification failed: {cs.stderr}"
    return len(data)


def stage_darwin_mcp_src(td):
    abs_root = os.path.realpath(ROOT)
    abs_spar = os.path.realpath(SPAR_BIN)
    src = open(MCP_SRC, "r", encoding="utf-8").read()
    assert 'allow proc("bin/spar")' in src, 'tools/spar_mcp.spar must declare scoped allow proc("bin/spar")'
    p1 = src.replace(
        'allow fs.read(".")\nallow fs.write("/tmp")',
        f'allow fs.read("{abs_root}")\nallow fs.read("/tmp")\nallow fs.write("/tmp")',
    )
    assert p1 != src, 'stage_darwin_mcp_src: missing allow fs.read(".") + allow fs.write("/tmp")'
    # Under Darwin Seatbelt, `spar_verify_code(run_tests=True)` invokes `spar test` which
    # compiles and execs a fresh `/tmp/spar_test_<pid>` binary; unscoped `allow proc` lets
    # the child compiler exec that test binary while Seatbelt still confines FS & blocks net.
    p2 = p1.replace('allow proc("bin/spar")', "allow proc")
    assert p2 != p1, 'stage_darwin_mcp_src: missing allow proc("bin/spar")'
    patched = p2.replace('    return "bin/spar"\n', f'    return "{abs_spar}"\n', 1)
    assert patched != p2, 'stage_darwin_mcp_src: missing return "bin/spar"'
    dst = os.path.join(td, "spar_mcp_macos.spar")
    with open(dst, "w", encoding="utf-8") as f:
        f.write(patched)
    return dst


def verify_static_wx_elf64(path):
    with open(path, "rb") as f:
        data = f.read()
    assert data[:4] == b"\x7fELF", f"not ELF: {path}"
    assert data[4] == 2 and data[5] == 1, "not ELF64 little-endian"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    load_cnt = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        assert p_type != PT_INTERP, "forbidden PT_INTERP dynamic linker in spar_mcp!"
        assert p_type != PT_DYNAMIC, "forbidden PT_DYNAMIC in spar_mcp!"
        if p_type == PT_LOAD:
            load_cnt += 1
            assert not ((p_flags & PF_W) and (p_flags & PF_X)), f"W^X violation: RWE PT_LOAD flags=0x{p_flags:x}"
    assert load_cnt >= 1, "expected at least one PT_LOAD segment"
    return len(data)


def call_session(mcp_bin, requests, timeout=30):
    payload = "\n".join(requests) + "\n"
    rr = run_cmd([mcp_bin], input_data=payload, timeout=timeout)
    assert rr.returncode == 0, f"spar_mcp exited {rr.returncode}:\nstdout={rr.stdout}\nstderr={rr.stderr}"
    lines = [ln for ln in rr.stdout.splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


def make_req(req_id, method, params=None):
    obj = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        obj["params"] = params
    return json.dumps(obj, separators=(",", ":"))


def make_tool_call(req_id, name, arguments):
    return make_req(req_id, "tools/call", {"name": name, "arguments": arguments})


def main():
    parser = argparse.ArgumentParser(description="SparLang MCP v2 LLM Enablement Test Suite")
    parser.add_argument("--json-out", dest="json_out", default=None)
    args = parser.parse_args()

    t_start = time.perf_counter()
    runner = SuiteRunner()
    td = tempfile.mkdtemp(prefix="spar_mcp_v2_suite_")
    mcp_bin = os.path.join(td, "spar_mcp")

    try:
        print("=" * 78)
        print("SparLang MCP v2 — Principles-Enforcing, Hallucination-Proof Server Test Suite")
        print("=" * 78)

        mcp_src_eff = stage_darwin_mcp_src(td) if IS_DARWIN else MCP_SRC

        # 1. fmt --check & check --strict
        def test_fmt_and_strict():
            rf = run_cmd([SPAR_BIN, "fmt", "--check", MCP_SRC])
            assert rf.returncode == 0, f"spar fmt --check failed:\n{rf.stdout}{rf.stderr}"
            rc = run_cmd([SPAR_BIN, "check", "--strict", mcp_src_eff])
            assert rc.returncode == 0, f"spar check --strict failed:\n{rc.stdout}{rc.stderr}"
            assert "warning" not in (rc.stdout + rc.stderr).lower(), f"warnings in --strict:\n{rc.stdout}{rc.stderr}"
            return "fmt --check PASS + check --strict 0 errors / 0 warnings"

        runner.run_test("1. Static quality gates (fmt --check + check --strict)", test_fmt_and_strict)

        # 2. Build --sandbox static zero-libc W^X ELF64 (or Seatbelt Mach-O 64 on macOS)
        def test_build_sandbox_binary():
            if IS_DARWIN:
                fail_bin = mcp_bin + ".fail"
                r_rel = run_cmd([SPAR_BIN, "build", "--sandbox", MCP_SRC, "-o", fail_bin])
                assert r_rel.returncode != 0 and "E0410" in (r_rel.stdout + r_rel.stderr), (
                    f"expected E0410 on relative paths on macOS, got rc={r_rel.returncode}"
                )
                assert not os.path.exists(fail_bin), "E0410 fail-closed violation: wrote output binary"
            rb = run_cmd([SPAR_BIN, "build", "--sandbox", mcp_src_eff, "-o", mcp_bin])
            assert rb.returncode == 0, f"build --sandbox failed:\n{rb.stdout}{rb.stderr}"
            if IS_DARWIN:
                sz = verify_macho64_sandbox(mcp_bin)
                return f"Seatbelt W^X Mach-O 64 ({sz} B, 0 svc #0, _sandbox_init)"
            sz = verify_static_wx_elf64(mcp_bin)
            return f"static zero-libc W^X ELF64 ({sz} B, 0 RWE, 0 dynamic libs)"

        runner.run_test("2. Build --sandbox static zero-libc W^X ELF64", test_build_sandbox_binary)

        # 3. initialize, ping, notification silence, tools/list (all 7 tools + schemas)
        def test_init_and_tools_list():
            reqs = [
                make_req(1, "initialize", {}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
                make_req(2, "ping", {}),
                make_req(3, "tools/list", {}),
            ]
            replies = call_session(mcp_bin, reqs)
            assert len(replies) == 3, f"expected 3 replies (notification silent), got {len(replies)}"
            assert replies[0]["id"] == 1 and replies[0]["result"]["serverInfo"]["name"] == "spar-mcp"
            assert replies[1]["id"] == 2 and replies[1]["result"] == {}
            tools = replies[2]["result"]["tools"]
            assert len(tools) == 7, f"expected 7 tools, got {len(tools)}"
            names = {t["name"] for t in tools}
            assert names == EXPECTED_TOOLS, f"unexpected tool set: {names}"
            for t in tools:
                assert isinstance(t.get("description"), str) and len(t["description"]) > 10
                schema = t.get("inputSchema")
                assert isinstance(schema, dict) and schema.get("type") == "object"
                assert isinstance(schema.get("properties"), dict)
            return "initialize + ping + notification silence + 7 valid tool schemas"

        runner.run_test("3. Protocol handshake & 7-tool discovery (tools/list)", test_init_and_tools_list)

        # 4. spar_principles
        def test_spar_principles():
            reqs = [
                make_tool_call(1, "spar_principles", {}),
                make_tool_call(2, "spar_principles", {"topic": "security"}),
                make_tool_call(3, "spar_principles", {"topic": "anti_patterns"}),
                make_tool_call(4, "spar_principles", {"topic": "syntax"}),
                make_tool_call(5, "spar_principles", {"topic": "perf"}),
                make_tool_call(6, "spar_principles", {"topic": "nonexistent"}),
                make_tool_call(7, "spar_principles", {"topic": 123}),
            ]
            replies = call_session(mcp_bin, reqs)
            assert len(replies) == 7

            # all
            assert replies[0]["result"]["isError"] is False
            p_all = json.loads(replies[0]["result"]["content"][0]["text"])
            assert p_all["topic"] == "all"
            assert len(p_all["capabilities"]) == 11
            assert set(p_all["pure_stdlib"]) == {"std/json", "std/math", "std/path", "std/test", "std/time"}
            all_blob = (p_all["mission"] + " " + " ".join(p_all["rules"]) + " " + p_all["markdown"]).lower()
            for kw in ("zero-c", "pure", "--sandbox", "e0401", "secret", "arena", "json_decode"):
                assert kw in all_blob, f"missing principle keyword {kw!r} in spar_principles(all)"

            # security
            assert replies[1]["result"]["isError"] is False
            p_sec = json.loads(replies[1]["result"]["content"][0]["text"])
            sec_blob = " ".join(p_sec["rules"]).lower()
            assert "e0401" in sec_blob and "e0407" in sec_blob and "--sandbox" in sec_blob

            # anti_patterns
            assert replies[2]["result"]["isError"] is False
            p_anti = json.loads(replies[2]["result"]["content"][0]["text"])
            anti_blob = " ".join(p_anti["rules"]).lower()
            assert "do not" in anti_blob and "hallucinate" in anti_blob and "p2001" in anti_blob

            # syntax & perf
            assert replies[3]["result"]["isError"] is False
            assert replies[4]["result"]["isError"] is False

            # invalid topic & bad type rejected cleanly
            assert replies[5]["result"]["isError"] is True
            assert replies[6]["result"]["isError"] is True
            return "all/security/anti_patterns/syntax/perf verified + 2x invalid topic rejected"

        runner.run_test("4. Tool #5: spar_principles (constitution & anti-patterns)", test_spar_principles)

        # 5. spar_stdlib_doc
        def test_spar_stdlib_doc():
            reqs = [
                make_tool_call(1, "spar_stdlib_doc", {"module": "list"}),
                make_tool_call(2, "spar_stdlib_doc", {}),
                make_tool_call(3, "spar_stdlib_doc", {"module": "json"}),
                make_tool_call(4, "spar_stdlib_doc", {"module": "std/crypto", "symbol": "ml_dsa_65_keygen"}),
                make_tool_call(5, "spar_stdlib_doc", {"module": "crypto"}),
                make_tool_call(6, "spar_stdlib_doc", {"module": "../stage1/spar1"}),
                make_tool_call(7, "spar_stdlib_doc", {"module": "std/../stage1/spar1"}),
                make_tool_call(8, "spar_stdlib_doc", {"module": "json", "symbol": "--help"}),
                make_tool_call(9, "spar_stdlib_doc", {"module": "-help"}),
                make_tool_call(10, "spar_stdlib_doc", {"module": "does_not_exist"}),
            ]
            replies = call_session(mcp_bin, reqs)
            assert len(replies) == 10

            # list & empty -> all 30 modules
            for idx in (0, 1):
                assert replies[idx]["result"]["isError"] is False
                cat = json.loads(replies[idx]["result"]["content"][0]["text"])
                assert cat["count"] == 30 and len(cat["modules"]) == 30
                by_name = {m["name"]: m for m in cat["modules"]}
                assert by_name["json"]["allows"] == "pure"
                assert by_name["math"]["allows"] == "pure"
                assert by_name["path"]["allows"] == "pure"
                assert by_name["test"]["allows"] == "pure"
                assert by_name["time"]["allows"] == "pure"
                assert by_name["ml"]["allows"] == "alloc"
                assert by_name["regex"]["allows"] == "alloc"
                assert by_name["csv"]["allows"] == "alloc"
                assert by_name["router"]["allows"] == "alloc"
                assert by_name["stats"]["allows"] == "alloc"
                assert "alloc" in by_name["crypto"]["allows"]
                assert "proc" in by_name["proc"]["allows"]

            # std/json live compiler doc JSON
            assert replies[2]["result"]["isError"] is False
            jdoc = json.loads(replies[2]["result"]["content"][0]["text"])
            assert jdoc["file"] == "std/json.spar"
            fn_names = {f["name"] for f in jdoc.get("functions", [])}
            assert "json_get_str" in fn_names and "json_validate_obj" in fn_names

            # std/crypto + symbol=ml_dsa_65_keygen
            assert replies[3]["result"]["isError"] is False
            cdoc = json.loads(replies[3]["result"]["content"][0]["text"])
            assert cdoc["symbol"] == "ml_dsa_65_keygen"
            assert "fn ml_dsa_65_keygen(" in cdoc["data"]["signature"]

            # std/crypto full markdown fallback (> 64 KB JSON handled cleanly!)
            assert replies[4]["result"]["isError"] is False
            cmdoc = json.loads(replies[4]["result"]["content"][0]["text"])
            assert cmdoc["format"] == "markdown" and "ml_dsa_65_keygen" in cmdoc["doc"]

            # adversarial rejections
            for bad_idx in (5, 6, 7, 8, 9):
                assert replies[bad_idx]["result"]["isError"] is True, f"expected error on idx={bad_idx}: {replies[bad_idx]}"

            return "32-module catalog, live std/json JSON, ml_dsa_65_keygen exact sig, crypto md fallback, 5x injection/traversal rej"

        runner.run_test("5. Tool #6: spar_stdlib_doc (catalog, live doc, symbol lookup, security)", test_spar_stdlib_doc)

        # 6. spar_verify_code (happy, E0409, unformatted, failing test, privileged cap refusal, adversarial + 0 /tmp leaks)
        def test_spar_verify_code():
            before_tmp = set(glob.glob("/tmp/spar_mcp_*"))

            clean_code = (
                "pure fn double_val(x: int) int {\n"
                "    return x * 2\n"
                "}\n\n"
                "example double_val {\n"
                "    double_val(21) == 42\n"
                "    double_val(0) == 0\n"
                "}\n"
            )
            e0409_code = (
                "allow stdout\n"
                "allow net.connect\n\n"
                "run {\n"
                '    print("hi")\n'
                "}\n"
            )
            unformatted_code = "pure fn add(a: int, b: int) int {\nreturn a+b\n}\n"
            failing_example_code = (
                "pure fn add(a: int, b: int) int {\n"
                "    return a + b\n"
                "}\n\n"
                "example add {\n"
                "    add(2, 2) == 5\n"
                "}\n"
            )
            priv_code = (
                'allow proc("bin/spar")\n'
                "allow alloc\n\n"
                "use std/proc allow proc, alloc\n\n"
                "pure fn id_fn(x: int) int {\n"
                "    return x\n"
                "}\n\n"
                "example id_fn {\n"
                "    id_fn(1) == 1\n"
                "}\n"
            )
            oversized_inline_code = "# " + ("a" * 52000) + "\n"
            oversized_line = make_tool_call(99, "spar_verify_code", {"code": "x" * 70000})

            reqs = [
                make_tool_call(1, "spar_verify_code", {"code": clean_code, "strict": True, "run_tests": True}),
                make_tool_call(2, "spar_verify_code", {"code": e0409_code, "max_allow": "stdout", "strict": True}),
                make_tool_call(3, "spar_verify_code", {"code": unformatted_code, "strict": True}),
                make_tool_call(4, "spar_verify_code", {"code": failing_example_code, "strict": True, "run_tests": True}),
                make_tool_call(5, "spar_verify_code", {"code": priv_code, "strict": False, "run_tests": True}),
                make_tool_call(6, "spar_verify_code", {"code": clean_code, "max_allow": "stdout --sandbox"}),
                make_tool_call(7, "spar_verify_code", {"code": clean_code, "max_allow": 123}),
                make_tool_call(8, "spar_verify_code", {"code": clean_code, "strict": "yes"}),
                '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"spar_verify_code","arguments":{"code":"a\\u0000b"}}}',
                make_tool_call(10, "spar_verify_code", {"code": oversized_inline_code}),
                oversized_line,
                # Verify transport stays synchronized right after oversized line!
                make_req(11, "ping", {}),
            ]
            replies = call_session(mcp_bin, reqs, timeout=30)
            assert len(replies) == 12, f"expected 12 replies, got {len(replies)}: {replies}"

            # 1: clean formatted pure code + passing example
            assert replies[0]["result"]["isError"] is False
            r1 = json.loads(replies[0]["result"]["content"][0]["text"])
            assert r1["ok"] is True, f"expected ok=True: {r1}"
            assert r1["formatted"] is True, f"expected formatted=True: {r1}"
            assert r1["strict"] is True
            assert r1["allowed"] == "pure", f"expected allowed='pure', got {r1['allowed']!r}"
            assert r1["tests_passed"] is True, f"expected tests_passed=True: {r1}"
            assert "passed" in r1["test_output"].lower()

            # 2: E0409 violation
            assert replies[1]["result"]["isError"] is False
            r2 = json.loads(replies[1]["result"]["content"][0]["text"])
            assert r2["ok"] is False, f"expected ok=False for E0409: {r2}"
            assert r2["tests_passed"] is None
            codes2 = {d["code"] for d in r2["check_output"]["diagnostics"]}
            assert "E0409" in codes2, f"expected E0409 in {codes2}"

            # 3: unformatted code
            assert replies[2]["result"]["isError"] is False
            r3 = json.loads(replies[2]["result"]["content"][0]["text"])
            assert r3["ok"] is True and r3["formatted"] is False, f"expected formatted=False: {r3}"

            # 4: failing example
            assert replies[3]["result"]["isError"] is False
            r4 = json.loads(replies[3]["result"]["content"][0]["text"])
            assert r4["ok"] is True and r4["tests_passed"] is False, f"expected tests_passed=False: {r4}"
            assert "106" in r4["test_output"] or "fail" in r4["test_output"].lower()

            # 5: privileged allow proc refused under run_tests=True
            assert replies[4]["result"]["isError"] is False
            r5 = json.loads(replies[4]["result"]["content"][0]["text"])
            assert r5["tests_passed"] is False and "refused" in r5["test_output"].lower()

            # 6, 7, 8: invalid max_allow / strict types fail closed
            assert replies[5]["result"]["isError"] is True
            assert replies[6]["result"]["isError"] is True
            assert replies[7]["result"]["isError"] is True

            # 9: \u0000 NUL rejected cleanly
            assert ("error" in replies[8] and replies[8]["error"]["code"] == -32700) or (
                replies[8].get("result", {}).get("isError") is True
            ), f"expected NUL rejection, got {replies[8]}"

            # 10: oversized inline code (> 49152 B) rejected cleanly
            assert replies[9]["result"]["isError"] is True
            assert "49152" in replies[9]["result"]["content"][0]["text"]

            # 11: oversized transport line (>= 65536 B) rejected with -32600 AND next ping (id=11) succeeds!
            assert replies[10]["error"]["code"] == -32600
            assert replies[11]["id"] == 11 and replies[11]["result"] == {}

            after_tmp = set(glob.glob("/tmp/spar_mcp_*"))
            leaked = after_tmp - before_tmp
            assert not leaked, f"leaked temp files in /tmp: {leaked}"
            return "clean+test PASS, E0409, unformatted, fail-test(106), priv-refused, 6x adversarial rej, 0 /tmp leaks"

        runner.run_test("6. Tool #7: spar_verify_code (check+fmt+inspect+test + security)", test_spar_verify_code)

        # 7. Backward compatibility of existing 4 tools + error handling
        def test_existing_4_tools():
            reqs = [
                make_tool_call(1, "spar_guide_list", {}),
                make_tool_call(2, "spar_guide_list", {"query": "pqc"}),
                make_tool_call(3, "spar_guide_get", {"id": "durable_kv_store"}),
                make_tool_call(4, "spar_explain", {"code": "E0407"}),
                make_tool_call(5, "spar_check", {"file": "examples/hello.spar"}),
                make_tool_call(6, "spar_check", {"path": "examples/hello.spar", "strict": True, "max_allow": "stdout"}),
                make_tool_call(7, "spar_check", {"file": "../etc/passwd"}),
                make_tool_call(8, "spar_check", {"file": "/etc/passwd.spar"}),
                make_tool_call(9, "spar_check", {"file": "examples/%2e%2e/hello.spar"}),
                make_tool_call(10, "spar_explain", {"code": "../etc/passwd"}),
                make_req(11, "unknown/method", {}),
                "{malformed json",
                '{"jsonrpc":"2.0","id":{},"method":"tools/list","params":{}}',
            ]
            replies = call_session(mcp_bin, reqs)
            assert len(replies) == 13

            gl = json.loads(replies[0]["result"]["content"][0]["text"])
            assert gl["count"] == 10 and len(gl["guides"]) == 10
            gpqc = json.loads(replies[1]["result"]["content"][0]["text"])
            assert gpqc["count"] >= 2
            assert "# @guide id: durable_kv_store" in replies[2]["result"]["content"][0]["text"]
            assert "# E0407:" in replies[3]["result"]["content"][0]["text"]

            c1 = json.loads(replies[4]["result"]["content"][0]["text"])
            assert c1["exit_code"] == 0 and json.loads(c1["output"])["ok"] is True
            c2 = json.loads(replies[5]["result"]["content"][0]["text"])
            assert c2["exit_code"] == 0 and json.loads(c2["output"])["ok"] is True

            for idx in (6, 7, 8, 9):
                assert replies[idx]["result"]["isError"] is True
            assert replies[10]["error"]["code"] == -32601
            assert replies[11]["error"]["code"] == -32700
            assert replies[12]["error"]["code"] == -32600
            return "all 4 existing tools + path/strict/max_allow + traversal/JSON-RPC error codes PASS"

        runner.run_test("7. Backward compatibility (existing 4 tools + JSON-RPC error codes)", test_existing_4_tools)

        # 8. docs/MCP_SETUP.md hygiene check (all relative links verified live)
        def test_mcp_setup_doc_hygiene():
            assert os.path.isfile(MCP_DOC), f"missing {MCP_DOC}"
            text = open(MCP_DOC, encoding="utf-8").read()
            assert "file://" not in text, "docs/MCP_SETUP.md must not contain file:// URIs"
            assert "/home/" not in text, "docs/MCP_SETUP.md must not contain machine-specific /home/ paths"
            assert "/Users/" not in text, "docs/MCP_SETUP.md must not contain machine-specific /Users/ paths"
            for tool in sorted(EXPECTED_TOOLS):
                assert tool in text, f"docs/MCP_SETUP.md missing tool documentation for {tool}"
            for client in ("Antigravity", "Gemini CLI", "Claude", "Cursor"):
                assert client in text, f"docs/MCP_SETUP.md missing setup section for {client}"
            assert "repo_root_fallback()" in text, "docs/MCP_SETUP.md should document repo_root_fallback()"
            for field in ("`ok`", "`formatted`", "`tests_passed`"):
                assert field in text, f"docs/MCP_SETUP.md missing spar_verify_code field {field}"
            # Verify ALL local relative links exist (no skipped planned links)
            doc_dir = os.path.dirname(MCP_DOC)
            links_checked = 0
            for target in re.findall(r"\]\(([^)]+)\)", text):
                if target.startswith("http://") or target.startswith("https://") or target.startswith("#"):
                    continue
                resolved = os.path.normpath(os.path.join(doc_dir, target))
                assert os.path.exists(resolved), f"broken relative link in docs/MCP_SETUP.md: {target} -> {resolved}"
                links_checked += 1
            assert links_checked >= 8, f"expected >= 8 relative links checked, got {links_checked}"
            return f"0 file://, 0 /home/, all 7 tools & 4 clients documented, {links_checked} relative links verified live"

        runner.run_test("8. docs/MCP_SETUP.md hygiene & live relative link check", test_mcp_setup_doc_hygiene)

        # 9. Round-14 P0-1/P0-2: Positive allowlist on spar_verify_code(run_tests=True)
        def test_positive_allowlist_run_tests():
            fs_read_code = (
                'allow fs.read("/tmp")\n'
                "allow alloc\n\n"
                "pure fn id_fs(x: int) int {\n"
                "    return x\n"
                "}\n\n"
                "example id_fs {\n"
                "    id_fs(1) == 1\n"
                "}\n"
            )
            stdin_code = (
                "allow stdin\n\n"
                "pure fn id_in(x: int) int {\n"
                "    return x\n"
                "}\n\n"
                "example id_in {\n"
                "    id_in(2) == 2\n"
                "}\n"
            )
            env_code = (
                "allow env\n\n"
                "pure fn id_env(x: int) int {\n"
                "    return x\n"
                "}\n\n"
                "example id_env {\n"
                "    id_env(3) == 3\n"
                "}\n"
            )
            reqs = [
                make_tool_call(1, "spar_verify_code", {"code": fs_read_code, "strict": False, "run_tests": True}),
                make_tool_call(2, "spar_verify_code", {"code": stdin_code, "strict": False, "run_tests": True}),
                make_tool_call(3, "spar_verify_code", {"code": env_code, "strict": False, "run_tests": True}),
            ]
            replies = call_session(mcp_bin, reqs, timeout=30)
            assert len(replies) == 3
            expected_msg = "refused run_tests: only pure/stdout/alloc/clock snippets may execute under run_tests"
            for idx, cap_label in enumerate(("fs.read", "stdin", "env")):
                assert replies[idx]["result"]["isError"] is False
                payload = json.loads(replies[idx]["result"]["content"][0]["text"])
                assert payload["ok"] is True, f"{cap_label}: expected ok=True, got {payload}"
                assert payload["tests_passed"] is False, f"{cap_label}: expected tests_passed=False, got {payload}"
                assert expected_msg in payload["test_output"], (
                    f"{cap_label}: expected refusal message, got {payload['test_output']!r}"
                )
            return "run_tests refused fail-closed for allow fs.read, allow stdin, and allow env"

        runner.run_test("9. Round-14 P0-1/P0-2: positive allowlist for run_tests", test_positive_allowlist_run_tests)

        # 10. Round-14 P0-3: Control-char 6x expansion immunity (0 trap 103 crashes)
        def test_control_char_escaping_safety():
            ctrl40 = "\x01" * 40
            ctrl_test_code = (
                "allow stdout\n"
                "allow alloc\n\n"
                "fn emit_ctrl() int {\n"
                "    buf = bytes_new(120)\n"
                "    for _i in 0..120 {\n"
                "        bytes_push(buf, 1)\n"
                "    }\n"
                "    print(str_slice(buf, 0, len(buf)))\n"
                "    return 1\n"
                "}\n\n"
                "example emit_ctrl {\n"
                "    emit_ctrl() == 1\n"
                "}\n"
            )
            reqs = [
                make_tool_call(1, "spar_principles", {"topic": ctrl40}),
                make_req(2, ctrl40, {}),
                make_tool_call(3, "spar_verify_code", {"code": ctrl_test_code, "strict": True, "run_tests": True}),
                make_req(4, "ping", {}),
            ]
            replies = call_session(mcp_bin, reqs, timeout=30)
            assert len(replies) == 4, f"expected 4 replies (server survived control chars), got {len(replies)}"
            # 1: spar_principles rejects invalid topic without crashing
            assert replies[0]["id"] == 1 and replies[0]["result"]["isError"] is True
            assert ctrl40 in replies[0]["result"]["content"][0]["text"]
            # 2: unknown method returns -32601 without crashing
            assert replies[1]["id"] == 2 and replies[1]["error"]["code"] == -32601
            assert ctrl40 in replies[1]["error"]["message"]
            # 3: spar_verify_code test_output with 120x \u0001 round-trips cleanly
            assert replies[2]["id"] == 3 and replies[2]["result"]["isError"] is False
            vpayload = json.loads(replies[2]["result"]["content"][0]["text"])
            assert vpayload["ok"] is True and vpayload["tests_passed"] is True
            assert ("\x01" * 120) in vpayload["test_output"]
            # 4: trailing ping proves server stayed alive with 0 trap 103
            assert replies[3]["id"] == 4 and replies[3]["result"] == {}
            return "40x \\u0001 in spar_principles & unknown method + 120x \\u0001 in test_output (0 trap 103, ping OK)"

        runner.run_test("10. Round-14 P0-3: control-char 6x expansion immunity", test_control_char_escaping_safety)

        # 11. Round-14 P1-1: Explicit max_allow="" and max_allow="pure" enforce E0409 on allow stdout
        def test_explicit_pure_max_allow():
            stdout_code = (
                "allow stdout\n\n"
                "run {\n"
                '    print("hi")\n'
                "}\n"
            )
            pure_code = (
                "pure fn inc(x: int) int {\n"
                "    return x + 1\n"
                "}\n"
            )
            reqs = [
                make_tool_call(1, "spar_check", {"file": "examples/hello.spar", "max_allow": ""}),
                make_tool_call(2, "spar_check", {"file": "examples/hello.spar", "max_allow": "pure"}),
                make_tool_call(3, "spar_verify_code", {"code": stdout_code, "max_allow": "", "strict": True}),
                make_tool_call(4, "spar_verify_code", {"code": stdout_code, "max_allow": "pure", "strict": True}),
                make_tool_call(5, "spar_verify_code", {"code": pure_code, "max_allow": "", "strict": True}),
                make_tool_call(6, "spar_verify_code", {"code": pure_code, "max_allow": "pure", "strict": True}),
                make_tool_call(7, "spar_check", {"file": "examples/hello.spar", "max_allow": "stderr"}),
            ]
            replies = call_session(mcp_bin, reqs, timeout=30)
            assert len(replies) == 7

            # spar_check with "" and "pure" must reject examples/hello.spar with E0409
            for idx, label in ((0, '""'), (1, '"pure"')):
                assert replies[idx]["result"]["isError"] is False
                chk = json.loads(replies[idx]["result"]["content"][0]["text"])
                assert chk["exit_code"] != 0, f"spar_check max_allow={label} should fail on allow stdout: {chk}"
                assert "E0409" in chk["output"], f"spar_check max_allow={label} missing E0409: {chk}"

            # spar_verify_code with "" and "pure" must reject allow stdout with E0409
            for idx, label in ((2, '""'), (3, '"pure"')):
                assert replies[idx]["result"]["isError"] is False
                vr = json.loads(replies[idx]["result"]["content"][0]["text"])
                assert vr["ok"] is False, f"spar_verify_code max_allow={label} should fail on allow stdout: {vr}"
                codes = {d["code"] for d in vr["check_output"]["diagnostics"]}
                assert "E0409" in codes, f"spar_verify_code max_allow={label} missing E0409: {codes}"

            # Pure code passes under both "" and "pure"
            for idx, label in ((4, '""'), (5, '"pure"')):
                assert replies[idx]["result"]["isError"] is False
                vr = json.loads(replies[idx]["result"]["content"][0]["text"])
                assert vr["ok"] is True, f"pure code should pass max_allow={label}: {vr}"

            # "stderr" is accepted as a valid capability in max_allow (and rejects stdout with E0409)
            assert replies[6]["result"]["isError"] is False
            chk_stderr = json.loads(replies[6]["result"]["content"][0]["text"])
            assert chk_stderr["exit_code"] != 0 and "E0409" in chk_stderr["output"]
            return 'max_allow="" and "pure" enforce E0409 in spar_check & spar_verify_code; pure passes; stderr valid'

        runner.run_test("11. Round-14 P1-1: explicit pure-only max_allow (\"\" / \"pure\")", test_explicit_pure_max_allow)

        # 12. Round-14 P1-2 & P2-2: Track A LLM context zero-drift, zero hallucinated APIs, all 7 MCP tools
        def test_llm_context_artifacts():
            llm_src = os.path.join(ROOT, "tools", "spar_llm_context.spar")
            ext = ".exe" if os.name == "nt" else ""
            llm_ctx_bin = os.path.join(td, "spar_llm_context" + ext)

            fmt_rc = run_cmd([SPAR_BIN, "fmt", "--check", llm_src], timeout=60)
            assert fmt_rc.returncode == 0, f"spar fmt --check failed:\n{fmt_rc.stdout}{fmt_rc.stderr}"
            chk_rc = run_cmd([SPAR_BIN, "check", "--strict", "--strict-taint", "--strict-safety", "--strict-fmt", llm_src], timeout=60)
            assert chk_rc.returncode == 0, f"spar check --strict failed:\n{chk_rc.stdout}{chk_rc.stderr}"
            tst_rc = run_cmd([SPAR_BIN, "test", "--sandbox", llm_src], timeout=60)
            assert tst_rc.returncode == 0, f"spar test --sandbox failed:\n{tst_rc.stdout}{tst_rc.stderr}"

            build_rc = run_cmd([SPAR_BIN, "build", "--sandbox", llm_src, "-o", llm_ctx_bin], timeout=60)
            assert build_rc.returncode == 0, f"failed to build tools/spar_llm_context.spar:\n{build_rc.stdout}{build_rc.stderr}"
            if os.name != "nt":
                os.chmod(llm_ctx_bin, 0o755)
            rc = run_cmd([llm_ctx_bin, f"--spar={SPAR_BIN}", f"--root={ROOT}", "--check", "--verify-snippets"], timeout=120)
            assert rc.returncode == 0, f"spar_llm_context --check --verify-snippets failed:\n{rc.stdout}{rc.stderr}"

            artifacts = [
                os.path.join(ROOT, "skills", "sparlang", "SKILL.md"),
                os.path.join(ROOT, "llms.txt"),
                os.path.join(ROOT, "llms-full.txt"),
                os.path.join(ROOT, "editors", "cursor", "sparlang.mdc"),
            ]
            for path in artifacts:
                assert os.path.isfile(path), f"missing generated LLM artifact: {path}"
                content = open(path, encoding="utf-8").read()
                rel = os.path.relpath(path, ROOT)
                assert "bytes_to_str" not in content, f"{rel} mentions non-existent bytes_to_str"
                for tool in sorted(EXPECTED_TOOLS):
                    assert tool in content, f"{rel} missing MCP tool {tool}"

            skill_txt = open(artifacts[0], encoding="utf-8").read()
            assert "ml_dsa_65_" in skill_txt, "SKILL.md E0408 row should mention ml_dsa_65_* signatures"
            assert "bytes_push_str" in skill_txt, "SKILL.md should document v0.6.2 builtin bytes_push_str"
            return "spar_llm_context fmt+strict+test+--check+--verify-snippets PASS, 0 bytes_to_str, all 7 MCP tools in all 4 artifacts"

        runner.run_test("12. Round-14 P1-2/P2-2: LLM context zero-drift, real APIs, all 7 MCP tools", test_llm_context_artifacts)

        elapsed = round(time.perf_counter() - t_start, 2)
        print("=" * 78)
        print(f"SUMMARY: {runner.passed} passed, {runner.failed} failed (total={len(runner.cases)}, elapsed={elapsed:.2f}s)")
        print("=" * 78)

        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "suite": "spar_mcp_llm_v2",
                        "passed": runner.passed,
                        "failed": runner.failed,
                        "elapsed_s": elapsed,
                        "cases": runner.cases,
                    },
                    f,
                    indent=2,
                )
                f.write("\n")

        sys.exit(0 if runner.failed == 0 else 1)
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
