#!/usr/bin/env python3
"""Live stdio LSP 3.17 test suite for tools/spar_lsp.spar and editors/vscode/."""

import glob
import json
import os
import platform
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SPAR_BIN = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
LSP_SRC = os.path.join(ROOT, "tools", "spar_lsp.spar")
IS_DARWIN = platform.system() == "Darwin"


def encode_lsp(payload_bytes: bytes) -> bytes:
    header = f"Content-Length: {len(payload_bytes)}\r\n\r\n".encode("ascii")
    return header + payload_bytes


def send_json(proc: subprocess.Popen, obj: dict) -> None:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    assert proc.stdin is not None
    proc.stdin.write(encode_lsp(body))
    proc.stdin.flush()


def send_raw(proc: subprocess.Popen, data: bytes) -> None:
    assert proc.stdin is not None
    proc.stdin.write(data)
    proc.stdin.flush()


def _read_exact(fd: int, n: int, deadline: float) -> bytes:
    chunks = []
    got = 0
    while got < n:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"Timed out reading {n} bytes (got {got})")
        r, _, _ = select.select([fd], [], [], rem)
        if not r:
            raise TimeoutError(f"Timed out waiting for fd {fd} ({got}/{n} bytes)")
        chunk = os.read(fd, n - got)
        if not chunk:
            raise EOFError(f"Unexpected EOF after {got}/{n} bytes")
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def _read_line(fd: int, deadline: float) -> bytes:
    buf = bytearray()
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("Timed out reading LSP header line")
        r, _, _ = select.select([fd], [], [], rem)
        if not r:
            raise TimeoutError("Timed out waiting for LSP header line")
        ch = os.read(fd, 1)
        if not ch:
            raise EOFError("Unexpected EOF reading LSP header line")
        buf.extend(ch)
        if ch == b"\n":
            return bytes(buf)


def recv_json(proc: subprocess.Popen, timeout: float = 10.0) -> dict:
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    deadline = time.monotonic() + timeout
    content_length = None
    while True:
        line = _read_line(fd, deadline)
        if line in (b"\r\n", b"\n"):
            if content_length is not None:
                break
            continue
        decoded = line.decode("ascii", errors="replace").strip()
        if ":" in decoded:
            k, v = decoded.split(":", 1)
            if k.strip().lower() == "content-length":
                content_length = int(v.strip())
    assert content_length is not None and content_length > 0, f"bad content-length: {content_length}"
    raw_body = _read_exact(fd, content_length, deadline)
    return json.loads(raw_body.decode("utf-8"))


def verify_macho64_sandbox(bin_path: str) -> int:
    data = open(bin_path, "rb").read()
    assert len(data) >= 32, "Mach-O binary too small"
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
    cs = subprocess.run(["codesign", "--verify", "--verbose", bin_path], capture_output=True, text=True)
    assert cs.returncode == 0, f"codesign verification failed: {cs.stderr}"
    return len(data)


def stage_darwin_lsp_src(td: str) -> str:
    abs_root = os.path.realpath(ROOT)
    abs_spar = os.path.realpath(SPAR_BIN)
    src = open(LSP_SRC, "r", encoding="utf-8").read()
    p1 = src.replace('allow fs.read(".")', f'allow fs.read("{abs_root}")')
    assert p1 != src, 'stage_darwin_lsp_src: missing allow fs.read(".")'
    p2 = p1.replace('allow proc("bin/spar")', f'allow proc("{abs_spar}")')
    assert p2 != p1, 'stage_darwin_lsp_src: missing allow proc("bin/spar")'
    patched = p2.replace('    return "bin/spar"\n', f'    return "{abs_spar}"\n', 1)
    assert patched != p2, 'stage_darwin_lsp_src: missing return "bin/spar"'
    dst = os.path.join(td, "spar_lsp_macos.spar")
    with open(dst, "w", encoding="utf-8") as f:
        f.write(patched)
    return dst


def verify_static_wx_elf(bin_path: str) -> int:
    sz = os.path.getsize(bin_path)
    assert sz > 0, "binary is empty"
    r = subprocess.run(["readelf", "-lW", bin_path], capture_output=True, text=True, check=True)
    for line in r.stdout.splitlines():
        if "LOAD" in line:
            assert "RWE" not in line, f"W^X violation in ELF segment: {line}"
        assert "INTERP" not in line, f"unexpected dynamic linker PT_INTERP: {line}"
        assert "DYNAMIC" not in line, f"unexpected PT_DYNAMIC segment: {line}"
    return sz


def run_suite() -> int:
    passed = 0
    failed = 0
    results = []

    def check(name: str, fn):
        nonlocal passed, failed
        try:
            detail = fn()
            passed += 1
            results.append((name, "PASS", detail or "ok"))
            print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
        except Exception as exc:
            failed += 1
            results.append((name, "FAIL", str(exc)))
            print(f"  [FAIL] {name}: {exc}")

    print("=== SparLang Zero-C LSP Test Suite (tools/spar_lsp.spar) ===")

    tmp_parent = "/tmp" if IS_DARWIN else None
    with tempfile.TemporaryDirectory(prefix="spar_lsp_suite_", dir=tmp_parent) as td:
        lsp_src_eff = stage_darwin_lsp_src(td) if IS_DARWIN else LSP_SRC
        lsp_bin = os.path.join(td, "spar_lsp")

        # 1. Source hygiene: fmt --check & check --strict
        def t_fmt_and_strict():
            r_fmt = subprocess.run([SPAR_BIN, "fmt", "--check", LSP_SRC], cwd=ROOT, capture_output=True, text=True)
            assert r_fmt.returncode == 0, f"spar fmt --check failed: {r_fmt.stdout} {r_fmt.stderr}"
            r_chk = subprocess.run([SPAR_BIN, "check", "--strict", lsp_src_eff], cwd=ROOT, capture_output=True, text=True)
            assert r_chk.returncode == 0, f"spar check --strict failed: {r_chk.stdout} {r_chk.stderr}"
            r_insp = subprocess.run([SPAR_BIN, "inspect", "--json", lsp_src_eff], cwd=ROOT, capture_output=True, text=True)
            assert r_insp.returncode == 0, f"spar inspect --json failed: {r_insp.stdout} {r_insp.stderr}"
            insp = json.loads(r_insp.stdout)
            allowed_str = insp.get("allowed", "")
            allowed = [c.strip() for c in allowed_str.split(",") if c.strip()]
            assert "net.listen" not in allowed, f"spar_lsp must not declare net.listen: {allowed}"
            assert "net.connect" not in allowed, f"spar_lsp must not declare net.connect: {allowed}"
            assert "stdin" in allowed, f"spar_lsp must declare stdin: {allowed}"
            return f"{r_chk.stdout.strip()} | zero-network allowed={allowed_str}"

        check("1. spar fmt --check & spar check --strict", t_fmt_and_strict)

        # 2. Build --sandbox static zero-libc W^X ELF64 (or Seatbelt Mach-O 64 on macOS)
        def t_build_sandbox():
            if IS_DARWIN:
                fail_bin = lsp_bin + ".fail"
                r_rel = subprocess.run(
                    [SPAR_BIN, "build", LSP_SRC, "--sandbox", "-o", fail_bin],
                    cwd=ROOT, capture_output=True, text=True,
                )
                assert r_rel.returncode != 0 and "E0410" in (r_rel.stdout + r_rel.stderr), (
                    f"expected E0410 on relative paths on macOS, got rc={r_rel.returncode}"
                )
                assert not os.path.exists(fail_bin), "E0410 fail-closed violation: wrote output binary"
            rb = subprocess.run(
                [SPAR_BIN, "build", lsp_src_eff, "--sandbox", "-o", lsp_bin],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            assert rb.returncode == 0, f"build --sandbox failed: {rb.stdout} {rb.stderr}"
            if IS_DARWIN:
                sz = verify_macho64_sandbox(lsp_bin)
                return f"{sz} B Seatbelt W^X Mach-O 64 (0 svc #0)"
            sz = verify_static_wx_elf(lsp_bin)
            return f"{sz} B static W^X ELF64"

        check("2. Build --sandbox static zero-libc W^X ELF64", t_build_sandbox)
        if not os.path.exists(lsp_bin):
            print("Aborting live session tests because binary build failed.")
            return 1

        # Launch live stdio LSP server
        proc = subprocess.Popen(
            [lsp_bin],
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        lsp_pid = proc.pid

        valid_uri = f"file://{td}/demo.spar"
        valid_src = (
            "allow stdout\n"
            "\n"
            "use std/path\n"
            "\n"
            "record Packet {\n"
            "    port: 1..65535 = 8080\n"
            "    retries: 0..10 = 3\n"
            "    check retries <= 10\n"
            "}\n"
            "\n"
            "choice Status {\n"
            "    Ok(int)\n"
            "    Err(str)\n"
            "}\n"
            "\n"
            "trait Printable {\n"
            "    fn label(self) str\n"
            "}\n"
            "\n"
            "pure fn add_positive(a: int, b: int) int {\n"
            "    given a >= 0 and b >= 0\n"
            "    ensure it >= a\n"
            "    return a + b\n"
            "}\n"
            "\n"
            "run {\n"
            "    total = add_positive(10, 20)\n"
            "    joined = path_join(\"/tmp\", \"demo.spar\")\n"
            "    print(joined + \":\" + int_to_str(total))\n"
            "}\n"
        )

        # 3. initialize + initialized
        def t_initialize():
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"processId": os.getpid(), "rootUri": f"file://{ROOT}", "capabilities": {}},
            })
            resp = recv_json(proc)
            assert resp["id"] == 1
            res = resp["result"]
            assert res["serverInfo"]["name"] == "spar-lsp"
            caps = res["capabilities"]
            assert caps["textDocumentSync"]["change"] == 1
            assert caps["hoverProvider"] is True
            assert caps["definitionProvider"] is True
            assert caps["documentSymbolProvider"] is True
            assert caps["documentFormattingProvider"] is True
            assert "." in caps["completionProvider"]["triggerCharacters"]
            assert "(" in caps["signatureHelpProvider"]["triggerCharacters"]
            assert "quickfix" in caps["codeActionProvider"]["codeActionKinds"]
            send_json(proc, {"jsonrpc": "2.0", "method": "initialized", "params": {}})
            return f"server={res['serverInfo']['name']} v{res['serverInfo']['version']}"

        check("3. LSP initialize + initialized handshake", t_initialize)

        # 4. textDocument/didOpen (valid file -> 0 diagnostics)
        def t_did_open_valid():
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": valid_uri,
                        "languageId": "spar",
                        "version": 1,
                        "text": valid_src,
                    }
                },
            })
            notif = recv_json(proc)
            assert notif["method"] == "textDocument/publishDiagnostics"
            assert notif["params"]["uri"] == valid_uri
            assert notif["params"]["diagnostics"] == [], f"expected 0 diags, got {notif['params']['diagnostics']}"
            return "0 diagnostics on valid file"

        check("4. textDocument/didOpen valid file -> 0 diagnostics", t_did_open_valid)

        # 5. textDocument/didChange with E0401 + W1001
        def t_did_change_diags():
            broken_src = (
                "fn noisy(x: int) int {\n"
                "    unused_val = 42\n"
                "    print(\"leak\")\n"
                "    return x\n"
                "}\n"
                "\n"
                "run {\n"
                "    _r = noisy(1)\n"
                "}\n"
            )
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": {"uri": valid_uri, "version": 2},
                    "contentChanges": [{"text": broken_src}],
                },
            })
            notif = recv_json(proc)
            assert notif["method"] == "textDocument/publishDiagnostics"
            diags = notif["params"]["diagnostics"]
            codes = {d["code"]: d for d in diags}
            assert "E0401" in codes, f"missing E0401 in {diags}"
            assert "W1001" in codes, f"missing W1001 in {diags}"
            assert codes["E0401"]["severity"] == 1
            assert codes["E0401"]["source"] == "sparlang"
            assert codes["W1001"]["severity"] == 2
            assert codes["W1001"]["range"]["start"]["line"] == 1  # 0-indexed line 2 (`unused_val = 42`)
            assert codes["W1001"]["range"]["start"]["character"] == 4
            # Restore valid buffer
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": {"uri": valid_uri, "version": 3},
                    "contentChanges": [{"text": valid_src}],
                },
            })
            clean = recv_json(proc)
            assert clean["params"]["diagnostics"] == []
            return f"codes={sorted(codes.keys())}"

        check("5. textDocument/didChange live E0401 + W1001 diagnostics", t_did_change_diags)

        # 6. textDocument/hover on pure fn and record
        def t_hover():
            # Line 26: `    total = add_positive(10, 20)` -> hover on `add_positive` (col 14)
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": {"uri": valid_uri},
                    "position": {"line": 26, "character": 14},
                },
            })
            r1 = recv_json(proc)
            assert r1["id"] == 2
            val1 = r1["result"]["contents"]["value"]
            assert "pure fn add_positive" in val1, f"missing signature in hover: {val1}"
            assert "given" in val1 and "ensure" in val1, f"missing contracts in hover: {val1}"

            # Line 4: `record Packet {` -> hover on `Packet` (col 8)
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": {"uri": valid_uri},
                    "position": {"line": 4, "character": 8},
                },
            })
            r2 = recv_json(proc)
            assert r2["id"] == 3
            val2 = r2["result"]["contents"]["value"]
            assert "Packet" in val2 and "packed" in val2, f"missing record layout in hover: {val2}"

            # Empty line -> null
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": {"uri": valid_uri},
                    "position": {"line": 1, "character": 0},
                },
            })
            r3 = recv_json(proc)
            assert r3["id"] == 4 and r3["result"] is None
            return "pure fn contracts + packed record layout + null"

        check("6. textDocument/hover (pure fn, record layout, empty)", t_hover)

        # 7. textDocument/definition (same-file + imported std/path)
        def t_definition():
            # Same-file callsite: line 26 `add_positive` -> def at line 19, col 8
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "textDocument/definition",
                "params": {
                    "textDocument": {"uri": valid_uri},
                    "position": {"line": 26, "character": 15},
                },
            })
            r1 = recv_json(proc)
            assert r1["id"] == 5
            loc1 = r1["result"]
            assert loc1["uri"] == valid_uri
            assert loc1["range"]["start"]["line"] == 19
            assert loc1["range"]["start"]["character"] == 8

            # Cross-module callsite: line 27 `path_join` -> std/path.spar
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "textDocument/definition",
                "params": {
                    "textDocument": {"uri": valid_uri},
                    "position": {"line": 27, "character": 16},
                },
            })
            r2 = recv_json(proc)
            assert r2["id"] == 6
            loc2 = r2["result"]
            assert loc2 is not None and loc2["uri"].endswith("/std/path.spar"), f"unexpected loc2: {loc2}"
            assert loc2["range"]["start"]["line"] == 11  # 0-indexed line 12 of std/path.spar
            return "same-file + imported std/path.spar"

        check("7. textDocument/definition (same-file + std/path)", t_definition)

        # 8. textDocument/documentSymbol
        def t_doc_symbols():
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "textDocument/documentSymbol",
                "params": {"textDocument": {"uri": valid_uri}},
            })
            r = recv_json(proc)
            assert r["id"] == 7
            syms = {s["name"]: s["kind"] for s in r["result"]}
            assert syms.get("Packet") == 23, f"missing record Packet (23): {syms}"
            assert syms.get("Status") == 10, f"missing choice Status (10): {syms}"
            assert syms.get("Printable") == 11, f"missing trait Printable (11): {syms}"
            assert syms.get("add_positive") == 12, f"missing fn add_positive (12): {syms}"
            assert syms.get("run") == 12, f"missing run (12): {syms}"
            assert syms.get("allow stdout") == 14, f"missing allow stdout (14): {syms}"
            return f"{len(syms)} symbols"

        check("8. textDocument/documentSymbol (record/choice/trait/fn/run/allow)", t_doc_symbols)

        # 9. textDocument/formatting
        def t_formatting():
            messy_uri = f"file://{td}/messy.spar"
            messy_src = "allow stdout\nfn   double_it( x:int )   int {\nreturn x*2\n}\nrun {\nprint(int_to_str(double_it(5)))\n}\n"
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": messy_uri,
                        "languageId": "spar",
                        "version": 1,
                        "text": messy_src,
                    }
                },
            })
            _diag = recv_json(proc)
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "textDocument/formatting",
                "params": {"textDocument": {"uri": messy_uri}, "options": {"tabSize": 4, "insertSpaces": True}},
            })
            r = recv_json(proc)
            assert r["id"] == 8
            edits = r["result"]
            assert len(edits) == 1, f"expected 1 TextEdit, got {edits}"
            new_text = edits[0]["newText"]
            assert "fn double_it(x: int) int {" in new_text
            assert "    return x * 2" in new_text
            # Verify idempotence: formatting already-canonical source returns []
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": {"uri": messy_uri, "version": 2},
                    "contentChanges": [{"text": new_text}],
                },
            })
            _diag2 = recv_json(proc)
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "textDocument/formatting",
                "params": {"textDocument": {"uri": messy_uri}, "options": {"tabSize": 4, "insertSpaces": True}},
            })
            r2 = recv_json(proc)
            assert r2["id"] == 9 and r2["result"] == []
            return "canonical edit + idempotent []"

        check("9. textDocument/formatting (canonical TextEdit + idempotence)", t_formatting)

        # 10. textDocument/codeAction (--fix-safe quickfix + context.only/diagnostics short-circuit)
        def t_code_action():
            warn_uri = f"file://{td}/warn_fix.spar"
            warn_src = (
                "allow stdout\n"
                "\n"
                "fn calc(x: int) int {\n"
                "    stale = 99\n"
                "    return x + 1\n"
                "}\n"
                "\n"
                "run {\n"
                "    print(int_to_str(calc(4)))\n"
                "}\n"
            )
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": warn_uri,
                        "languageId": "spar",
                        "version": 1,
                        "text": warn_src,
                    }
                },
            })
            diag = recv_json(proc)
            assert any(d["code"] == "W1001" for d in diag["params"]["diagnostics"])

            # P2-3: context.only excluding quickfix -> immediate []
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 1001,
                "method": "textDocument/codeAction",
                "params": {
                    "textDocument": {"uri": warn_uri},
                    "range": {"start": {"line": 3, "character": 4}, "end": {"line": 3, "character": 9}},
                    "context": {"only": ["refactor"], "diagnostics": diag["params"]["diagnostics"]},
                },
            })
            r_ref = recv_json(proc)
            assert r_ref["id"] == 1001 and r_ref["result"] == [], f"expected [] for non-quickfix only: {r_ref}"

            # P2-3: non-empty context.diagnostics with zero fixable codes -> immediate []
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 1002,
                "method": "textDocument/codeAction",
                "params": {
                    "textDocument": {"uri": warn_uri},
                    "range": {"start": {"line": 3, "character": 4}, "end": {"line": 3, "character": 9}},
                    "context": {"diagnostics": [{"code": "E0401", "message": "non-fixable"}]},
                },
            })
            r_nf = recv_json(proc)
            assert r_nf["id"] == 1002 and r_nf["result"] == [], f"expected [] for non-fixable diags: {r_nf}"

            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "textDocument/codeAction",
                "params": {
                    "textDocument": {"uri": warn_uri},
                    "range": {"start": {"line": 3, "character": 4}, "end": {"line": 3, "character": 9}},
                    "context": {"only": ["quickfix"], "diagnostics": diag["params"]["diagnostics"]},
                },
            })
            r = recv_json(proc)
            assert r["id"] == 10
            actions = r["result"]
            assert len(actions) == 1, f"expected 1 quickfix action, got {actions}"
            act = actions[0]
            assert act["kind"] == "quickfix"
            edits = act["edit"]["changes"][warn_uri]
            assert len(edits) == 1
            assert "_stale = 99" in edits[0]["newText"], f"fix did not prefix _: {edits[0]['newText']}"
            assert not os.path.exists(os.path.join(td, "warn_fix.spar")), "LSP must not write directly to user file"
            return "quickfix WorkspaceEdit + context.only/non-fixable short-circuit"

        check("10. textDocument/codeAction (W1001 --fix-safe quickfix + P2-3 filter)", t_code_action)

        # 11. textDocument/didClose clears diagnostics
        def t_did_close():
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didClose",
                "params": {"textDocument": {"uri": valid_uri}},
            })
            notif = recv_json(proc)
            assert notif["method"] == "textDocument/publishDiagnostics"
            assert notif["params"]["uri"] == valid_uri
            assert notif["params"]["diagnostics"] == []
            return "published empty diagnostics []"

        check("11. textDocument/didClose clears diagnostics", t_did_close)

        # 12. Adversarial security & protocol robustness (non-fatal JSON-RPC errors + P0-2 fail-closed framing)
        def t_adversarial():
            # 12a. Malformed JSON -> -32700
            bad_body = b"{not valid json"
            send_raw(proc, encode_lsp(bad_body))
            r_parse = recv_json(proc)
            assert r_parse["error"]["code"] == -32700, f"expected -32700, got {r_parse}"

            # 12b. Unknown notification (no id) -> MUST BE SILENT
            send_json(proc, {"jsonrpc": "2.0", "method": "$/unknownNotification", "params": {}})
            # Immediately send unknown request with id=11 -> reply must be for id=11 (-32601)
            send_json(proc, {"jsonrpc": "2.0", "id": 11, "method": "custom/doesNotExist", "params": {}})
            r_unk = recv_json(proc)
            assert r_unk["id"] == 11 and r_unk["error"]["code"] == -32601, f"expected -32601 for id 11, got {r_unk}"

            # 12c. JSON-RPC conformance: string id ("req-42") and integer id 0
            send_json(proc, {"jsonrpc": "2.0", "id": "req-42", "method": "custom/strId", "params": {}})
            r_sid = recv_json(proc)
            assert r_sid["id"] == "req-42" and r_sid["error"]["code"] == -32601, f"string id failed: {r_sid}"
            send_json(proc, {"jsonrpc": "2.0", "id": 0, "method": "custom/zeroId", "params": {}})
            r_zid = recv_json(proc)
            assert r_zid["id"] == 0 and r_zid["error"]["code"] == -32601, f"zero id failed: {r_zid}"

            # 12d. Optional Content-Type header + out-of-bounds/negative position -> null
            ct_body = json.dumps({
                "jsonrpc": "2.0",
                "id": 120,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": {"uri": valid_uri},
                    "position": {"line": -10, "character": 99999},
                },
            }).encode("utf-8")
            send_raw(
                proc,
                f"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {len(ct_body)}\r\n\r\n".encode("ascii")
                + ct_body,
            )
            r_ct = recv_json(proc)
            assert r_ct["id"] == 120 and r_ct["result"] is None, f"expected null for OOB pos, got {r_ct}"

            # 12e. Path traversal URIs rejected (-32602): raw .., %2e%2e, ..%2F, NUL %00, non-file scheme
            for idx, bad_uri in enumerate([
                "file:///tmp/../etc/passwd",
                "file:///tmp/%2e%2e/etc/passwd",
                "file:///tmp/..%2Fetc%2Fpasswd",
                "file:///tmp/evil%00.spar",
                "http://example.com/a.spar",
            ], start=12):
                send_json(proc, {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "textDocument/hover",
                    "params": {
                        "textDocument": {"uri": bad_uri},
                        "position": {"line": 0, "character": 0},
                    },
                })
                r_sec = recv_json(proc)
                assert r_sec["id"] == idx and r_sec["error"]["code"] == -32602, (
                    f"URI {bad_uri!r} was not rejected with -32602: {r_sec}"
                )

            # 12f. P0-2 Fail-closed framing: oversized/negative/duplicate Content-Length WITH body + injected frame
            injected = encode_lsp(json.dumps({
                "jsonrpc": "2.0",
                "id": 777,
                "method": "initialize",
                "params": {},
            }).encode("utf-8"))
            for label, bad_payload in [
                ("oversized CL + body", b"Content-Length: 99999999\r\n\r\n" + b"X" * 32 + injected),
                ("duplicate CL + body", b"Content-Length: 10\r\nContent-Length: 20\r\n\r\n" + b"0123456789" + injected),
                ("negative CL + body", b"Content-Length: -5\r\n\r\n" + b"YYYY" + injected),
            ]:
                pf = subprocess.Popen([lsp_bin], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                send_raw(pf, bad_payload)
                r_err = recv_json(pf)
                assert r_err["error"]["code"] == -32600, f"{label}: expected -32600, got {r_err}"
                rc_f = pf.wait(timeout=5)
                assert rc_f == 1, f"{label}: expected fail-closed exit(1), got {rc_f}"
                rest_out = pf.stdout.read() if pf.stdout else b""
                assert rest_out == b"", f"{label}: injected frame must not execute, got extra stdout {rest_out!r}"

            # 12g. Large document (>35 functions, >5 KB documentSymbol payload) + didSave
            big_uri = f"file://{td}/big_outline.spar"
            big_lines = ["allow stdout\n"]
            for k in range(36):
                big_lines.append(f"pure fn helper_fn_{k}(x: int) int {{\n    return x + {k}\n}}\n")
            big_lines.append("run {\n    print(int_to_str(helper_fn_0(1)))\n}\n")
            big_src = "\n".join(big_lines)
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didSave",
                "params": {"textDocument": {"uri": big_uri}, "text": big_src},
            })
            big_diag = recv_json(proc)
            assert big_diag["params"]["diagnostics"] == []
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 121,
                "method": "textDocument/documentSymbol",
                "params": {"textDocument": {"uri": big_uri}},
            })
            r_big_syms = recv_json(proc)
            assert r_big_syms["id"] == 121 and len(r_big_syms["result"]) == 38, (
                f"expected 38 symbols (1 allow + 36 fn + 1 run), got {len(r_big_syms['result'])}"
            )

            return "fail-closed P0-2 (oversized/dup/neg+injected), str/0 ids, -32700/-32601, 5 bad URIs, 38-sym didSave"

        check("12. Adversarial security, P0-2 fail-closed framing & JSON-RPC conformance", t_adversarial)

        # 13. P0-1 + P1-1: Formatting >70 KiB .spar file (zero 64 KiB truncation, linear O(L) JSON)
        def t_large_formatting():
            huge_uri = f"file://{td}/huge_fmt.spar"
            chunks = ["allow stdout\n"]
            # ~1500 messy functions -> >80 KiB raw source
            for k in range(1500):
                chunks.append(f"pure fn   bulk_fn_{k:04d}( x:int )   int {{\nreturn x+{k}\n}}\n")
            chunks.append("run {\nprint(int_to_str(bulk_fn_1499(1)))\n}\n")
            huge_src = "".join(chunks)
            assert len(huge_src.encode("utf-8")) > 70000, f"test file too small: {len(huge_src)}"
            t0 = time.monotonic()
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": huge_uri,
                        "languageId": "spar",
                        "version": 1,
                        "text": huge_src,
                    }
                },
            })
            _hdiag = recv_json(proc, timeout=20.0)
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 130,
                "method": "textDocument/formatting",
                "params": {"textDocument": {"uri": huge_uri}, "options": {"tabSize": 4, "insertSpaces": True}},
            })
            rf = recv_json(proc, timeout=20.0)
            elapsed = time.monotonic() - t0
            assert rf["id"] == 130
            edits = rf["result"]
            assert len(edits) == 1, f"expected 1 edit, got {len(edits)}"
            nt = edits[0]["newText"]
            assert len(nt.encode("utf-8")) > 70000, f"formatted output truncated at {len(nt)} B!"
            assert "pure fn bulk_fn_1499(x: int) int {" in nt, "tail function missing (truncated!)"
            assert "    print(int_to_str(bulk_fn_1499(1)))" in nt, "tail run block missing (truncated!)"
            return f"{len(nt)} B formatted (>70 KiB intact) in {elapsed:.2f}s"

        check("13. P0-1/P1-1 >70 KiB formatting (zero 64 KiB truncation, linear O(L))", t_large_formatting)

        # 14. P0-4: Subdirectory sibling `use` resolution (clean on-disk + dirty buffer + stage1/spar1.spar)
        def t_subdir_sibling_use():
            # 14a. Real workspace subdirectory file with many sibling `use` imports: stage1/spar1.spar
            s1_path = os.path.join(ROOT, "stage1", "spar1.spar")
            s1_uri = f"file://{s1_path}"
            s1_src = open(s1_path, "r", encoding="utf-8").read()
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": s1_uri,
                        "languageId": "spar",
                        "version": 1,
                        "text": s1_src,
                    }
                },
            })
            s1_diag = recv_json(proc, timeout=15.0)
            s1_codes = [d["code"] for d in s1_diag["params"]["diagnostics"]]
            assert "E0801" not in s1_codes, f"false E0801 on stage1/spar1.spar: {s1_diag}"
            assert s1_diag["params"]["diagnostics"] == [], f"unexpected diags on stage1/spar1.spar: {s1_diag}"

            # 14b. Temp subdir sub/a.spar importing sibling `use b` (clean + dirty edit + exact line numbers)
            sub_dir = os.path.join(td, "sub")
            os.makedirs(sub_dir, exist_ok=True)
            b_path = os.path.join(sub_dir, "b.spar")
            a_path = os.path.join(sub_dir, "a.spar")
            with open(b_path, "w", encoding="utf-8") as fh:
                fh.write("pure fn helper_b(x: int) int {\n    return x + 7\n}\n")
            a_src = "allow stdout\nuse b\nrun {\n    print(int_to_str(helper_b(3)))\n}\n"
            with open(a_path, "w", encoding="utf-8") as fh:
                fh.write(a_src)
            a_uri = f"file://{a_path}"
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {"uri": a_uri, "languageId": "spar", "version": 1, "text": a_src}
                },
            })
            a_diag1 = recv_json(proc)
            assert a_diag1["params"]["diagnostics"] == [], f"clean sub/a.spar failed: {a_diag1}"

            # Dirty edit on sub/a.spar with sibling `use b` + warning on exact line 3 (0-indexed)
            a_dirty = "allow stdout\nuse b\nrun {\n    unused_sib = 1\n    print(int_to_str(helper_b(4)))\n}\n"
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": {"uri": a_uri, "version": 2},
                    "contentChanges": [{"text": a_dirty}],
                },
            })
            a_diag2 = recv_json(proc)
            a_codes = {d["code"]: d for d in a_diag2["params"]["diagnostics"]}
            assert "E0801" not in a_codes, f"dirty sub/a.spar produced false E0801: {a_diag2}"
            assert "W1001" in a_codes, f"dirty sub/a.spar missed W1001: {a_diag2}"
            assert a_codes["W1001"]["range"]["start"]["line"] == 3, f"line shift on dirty rewrite: {a_codes['W1001']}"

            # 14c. P2-5: path_to_uri percent-encodes space/%/#/? in definition URIs
            sp_dir = os.path.join(td, "dir space#1")
            os.makedirs(sp_dir, exist_ok=True)
            sp_b = os.path.join(sp_dir, "sib.spar")
            sp_a = os.path.join(sp_dir, "main.spar")
            with open(sp_b, "w", encoding="utf-8") as fh:
                fh.write("pure fn sp_fn(x: int) int {\n    return x + 1\n}\n")
            sp_a_src = "allow stdout\nuse sib\nrun {\n    print(int_to_str(sp_fn(5)))\n}\n"
            with open(sp_a, "w", encoding="utf-8") as fh:
                fh.write(sp_a_src)
            sp_a_uri = f"file://{td}/dir%20space%231/main.spar"
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": sp_a_uri, "languageId": "spar", "version": 1, "text": sp_a_src}},
            })
            _sp_diag = recv_json(proc)
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 145,
                "method": "textDocument/definition",
                "params": {"textDocument": {"uri": sp_a_uri}, "position": {"line": 3, "character": 22}},
            })
            r_sp_def = recv_json(proc)
            assert r_sp_def["id"] == 145 and r_sp_def["result"] is not None, f"definition in space# dir failed: {r_sp_def}"
            def_uri = r_sp_def["result"]["uri"]
            assert "dir%20space%231/sib.spar" in def_uri, f"path_to_uri did not percent-encode space/#: {def_uri}"
            return "stage1/spar1.spar (0 diags) + sub/a.spar clean & dirty + P2-5 %20/%23 URI encoding"

        check("14. P0-4 Subdirectory sibling `use` resolution (clean + dirty)", t_subdir_sibling_use)

        # 15. P2-1/P2-2/P2-6: UTF-16 multibyte hover/def, ch>len(line), empty/1-line/CRLF, didSave "" & didChange missing text
        def t_utf16_and_edge_cases():
            # 15a. Multibyte UTF-8 line (2-byte é + 4-byte 🚀 surrogate pair)
            u_uri = f"file://{td}/utf16_demo.spar"
            call_line = '    print("caf\u00e9 \U0001f680 " + int_to_str(add_two(2, 3)))'
            u_src = (
                "allow stdout\n"
                "\n"
                "pure fn add_two(a: int, b: int) int {\n"
                "    return a + b\n"
                "}\n"
                "\n"
                "run {\n"
                + call_line + "\n"
                "}\n"
            )
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": u_uri, "languageId": "spar", "version": 1, "text": u_src}},
            })
            u_diag = recv_json(proc)
            assert u_diag["params"]["diagnostics"] == [], f"utf16_demo diags: {u_diag}"

            prefix_before_sym = call_line[:call_line.index("add_two")]
            u16_col = len(prefix_before_sym.encode("utf-16-le")) // 2
            byte_col = len(prefix_before_sym.encode("utf-8"))
            assert u16_col != byte_col, "test setup requires UTF-16 col != UTF-8 byte col"

            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 150,
                "method": "textDocument/hover",
                "params": {"textDocument": {"uri": u_uri}, "position": {"line": 7, "character": u16_col + 2}},
            })
            r_uh = recv_json(proc)
            assert r_uh["id"] == 150 and r_uh["result"] is not None
            assert "add_two" in r_uh["result"]["contents"]["value"], f"UTF-16 hover missed add_two: {r_uh}"

            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 151,
                "method": "textDocument/definition",
                "params": {"textDocument": {"uri": u_uri}, "position": {"line": 7, "character": u16_col + 2}},
            })
            r_ud = recv_json(proc)
            assert r_ud["id"] == 151 and r_ud["result"]["range"]["start"]["line"] == 2

            # P2-6: ch > len(line) must return null (not clamp to last token on line)
            line_u16_len = len(call_line.encode("utf-16-le")) // 2
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 152,
                "method": "textDocument/hover",
                "params": {"textDocument": {"uri": u_uri}, "position": {"line": 2, "character": 500}},
            })
            r_oob = recv_json(proc)
            assert r_oob["id"] == 152 and r_oob["result"] is None, f"ch > len(line) should be null: {r_oob}"
            assert line_u16_len > 0

            # 15b. P2-2: didChange missing "text" must NOT clobber docs[uri]
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {"textDocument": {"uri": u_uri, "version": 2}, "contentChanges": [{}]},
            })
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 153,
                "method": "textDocument/documentSymbol",
                "params": {"textDocument": {"uri": u_uri}},
            })
            r_pres = recv_json(proc)
            assert r_pres["id"] == 153 and any(s["name"] == "add_two" for s in r_pres["result"]), (
                f"didChange missing text clobbered buffer: {r_pres}"
            )

            # 15c. P2-2: didSave with explicit empty "" text MUST update docs[uri] to ""
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didSave",
                "params": {"textDocument": {"uri": u_uri}, "text": ""},
            })
            _empty_save_diag = recv_json(proc)
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 154,
                "method": "textDocument/documentSymbol",
                "params": {"textDocument": {"uri": u_uri}},
            })
            r_esym = recv_json(proc)
            assert r_esym["id"] == 154 and r_esym["result"] == [], f"didSave empty text did not clear doc: {r_esym}"

            # 15d. Empty "", 1-line no-newline, and \r\n CRLF files
            empty_uri = f"file://{td}/empty.spar"
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": empty_uri, "languageId": "spar", "version": 1, "text": ""}},
            })
            _ed = recv_json(proc)
            send_json(proc, {"jsonrpc": "2.0", "id": 155, "method": "textDocument/formatting", "params": {"textDocument": {"uri": empty_uri}}})
            assert recv_json(proc)["result"] == []

            oneline_uri = f"file://{td}/oneline.spar"
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": oneline_uri, "languageId": "spar", "version": 1, "text": "pure fn one() int { return 1 }"}},
            })
            _od = recv_json(proc)
            send_json(proc, {"jsonrpc": "2.0", "id": 156, "method": "textDocument/documentSymbol", "params": {"textDocument": {"uri": oneline_uri}}})
            r_os = recv_json(proc)
            assert len(r_os["result"]) == 1 and r_os["result"][0]["name"] == "one"

            crlf_uri = f"file://{td}/crlf.spar"
            crlf_src = "allow stdout\r\npure fn crlf_fn(x: int) int {\r\n    return x + 1\r\n}\r\nrun {\r\n    print(int_to_str(crlf_fn(2)))\r\n}\r\n"
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": crlf_uri, "languageId": "spar", "version": 1, "text": crlf_src}},
            })
            r_cd = recv_json(proc)
            assert r_cd["params"]["diagnostics"] == [], f"CRLF diagnostics failed: {r_cd}"
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 157,
                "method": "textDocument/hover",
                "params": {"textDocument": {"uri": crlf_uri}, "position": {"line": 5, "character": 22}},
            })
            r_ch = recv_json(proc)
            assert r_ch["result"] is not None and "crlf_fn" in r_ch["result"]["contents"]["value"]
            return "UTF-16 emoji hover/def, ch>len null, didChange/didSave edge cases, empty/1-line/CRLF"

        check("15. P2-1/P2-2/P2-6 UTF-16 positions, didSave/didChange & CRLF/empty/1-line", t_utf16_and_edge_cases)

        # 16. P1-4: >64 KiB diagnostic truncation surfaces explicit E0000 instead of silent []
        def t_diag_truncation():
            noisy_uri = f"file://{td}/noisy_64k.spar"
            lines = ["allow stdout\n", "fn lots_of_warnings() int {\n"]
            for k in range(300):
                lines.append(f"    unused_var_long_identifier_name_{k:04d} = {k}\n")
            lines.append("    return 0\n}\nrun {\n    print(int_to_str(lots_of_warnings()))\n}\n")
            noisy_src = "".join(lines)
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": noisy_uri, "languageId": "spar", "version": 1, "text": noisy_src}},
            })
            notif = recv_json(proc, timeout=15.0)
            diags = notif["params"]["diagnostics"]
            assert any(d.get("code") == "E0000" and d.get("severity") == 1 for d in diags), (
                f"expected E0000 truncation error diagnostic, got {len(diags)} diags: {diags[:3]}"
            )
            return "emitted line-0 E0000 error on >64 KiB diagnostics output"

        check("16. P1-4 >64 KiB diagnostics truncation surfaces explicit E0000 error", t_diag_truncation)

        # 19. Wave 26N-B: textDocument/completion + Stage 2 keyword hover
        def t_completion_and_kw_hover():
            comp_uri = f"file://{td}/comp_26n.spar"
            comp_src = (
                "allow stdout, alloc\n"
                "const MAX_ITEMS = 64\n"
                "record Vec2 { x: float, y: float }\n"
                "pure fn compute_norm(v: Vec2, scale: float) float {\n"
                "    given scale > 0.0\n"
                "    ensure it >= 0.0\n"
                "    return (v.x * scale) + v.y\n"
                "}\n"
                "fn main() {\n"
                "    arena 4096 {\n"
                "        ps = recs_new(Vec2, 4)\n"
                "        _ = comp\n"
                "        _ = rec\n"
                "        _ = ar\n"
                "    }\n"
                "}\n"
            )
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": comp_uri, "languageId": "spar", "version": 1, "text": comp_src}},
            })
            _ = recv_json(proc)

            # Prefix 'comp' -> live in-doc pure fn `compute_norm`
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 1901,
                "method": "textDocument/completion",
                "params": {"textDocument": {"uri": comp_uri}, "position": {"line": 11, "character": 16}},
            })
            r1 = recv_json(proc)
            labels1 = [it["label"] for it in r1["result"]]
            assert "compute_norm" in labels1, f"missing compute_norm in {labels1}"

            # Prefix 'rec' -> `recs_new` builtin + `record` keyword
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 1902,
                "method": "textDocument/completion",
                "params": {"textDocument": {"uri": comp_uri}, "position": {"line": 12, "character": 15}},
            })
            r2 = recv_json(proc)
            labels2 = [it["label"] for it in r2["result"]]
            assert "recs_new" in labels2 and "record" in labels2, f"missing recs_new/record in {labels2}"

            # Prefix 'ar' -> `arena` keyword
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 1903,
                "method": "textDocument/completion",
                "params": {"textDocument": {"uri": comp_uri}, "position": {"line": 13, "character": 14}},
            })
            r3 = recv_json(proc)
            labels3 = [it["label"] for it in r3["result"]]
            assert "arena" in labels3, f"missing arena in {labels3}"

            # Negative position -> safe []
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 1904,
                "method": "textDocument/completion",
                "params": {"textDocument": {"uri": comp_uri}, "position": {"line": -5, "character": -1}},
            })
            r4 = recv_json(proc)
            assert r4["result"] == [], f"expected [] for negative pos: {r4}"

            # Stage 2 keyword hover on `arena` (line 9, col 6) and `recs_new` (line 10, col 15)
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 1905,
                "method": "textDocument/hover",
                "params": {"textDocument": {"uri": comp_uri}, "position": {"line": 9, "character": 6}},
            })
            rh1 = recv_json(proc)
            assert rh1["result"] is not None and "arena" in rh1["result"]["contents"]["value"] and "9025" in rh1["result"]["contents"]["value"]

            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 1906,
                "method": "textDocument/hover",
                "params": {"textDocument": {"uri": comp_uri}, "position": {"line": 10, "character": 15}},
            })
            rh2 = recv_json(proc)
            assert rh2["result"] is not None and "recs_new" in rh2["result"]["contents"]["value"]
            return "in-doc fn + builtin + keyword completions & Stage 2 arena/recs_new hover"

        check("19. Wave 26N-B textDocument/completion & Stage 2 keyword hover", t_completion_and_kw_hover)

        # 20. Wave 26N-B: textDocument/signatureHelp (in-doc fn, builtin, nested calls/string commas, OOB)
        def t_signature_help():
            sig_uri = f"file://{td}/sig_26n.spar"
            sig_src = (
                "use std/path\n"
                "pure fn mix3(a: int, b: str, c: int) int {\n"
                "    return a + c\n"
                "}\n"
                "fn main() {\n"
                "    _ = mix3(1, \"a,b,c\", 3)\n"
                "    _ = recs_new(Vec2, 16)\n"
                "    _ = path_join(\"a\", \"b\")\n"
                "    _ = mix3(clamp(1, 2, 3), \"hi\", 9)\n"
                "}\n"
            )
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": sig_uri, "languageId": "spar", "version": 1, "text": sig_src}},
            })
            _ = recv_json(proc)

            # Inside mix3(1, "a,b,c", 3) at char 25 (3rd arg after string containing commas!) -> activeParameter == 2!
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2001,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": sig_uri}, "position": {"line": 5, "character": 25}},
            })
            rs1 = recv_json(proc)
            sh1 = rs1["result"]
            assert sh1 is not None and sh1["activeParameter"] == 2, f"expected activeParameter=2: {sh1}"
            assert "mix3(a: int, b: str, c: int)" in sh1["signatures"][0]["label"]
            assert len(sh1["signatures"][0]["parameters"]) == 3

            # Builtin recs_new(Vec2, 16) at char 23 -> activeParameter == 1
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2002,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": sig_uri}, "position": {"line": 6, "character": 23}},
            })
            rs2 = recv_json(proc)
            sh2 = rs2["result"]
            assert sh2 is not None and sh2["activeParameter"] == 1 and "recs_new" in sh2["signatures"][0]["label"]

            # Imported std/path `path_join("a", "b")` at char 24 -> activeParameter == 1
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2003,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": sig_uri}, "position": {"line": 7, "character": 24}},
            })
            rs3 = recv_json(proc)
            sh3 = rs3["result"]
            assert sh3 is not None and sh3["activeParameter"] == 1 and "path_join" in sh3["signatures"][0]["label"]

            # Nested call `mix3(clamp(1, 2, 3), "hi", 9)`:
            #   inside clamp at char 23 -> clamp activeParameter == 1
            #   after clamp(...) at char 35 -> mix3 activeParameter == 2
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2004,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": sig_uri}, "position": {"line": 8, "character": 23}},
            })
            rs4 = recv_json(proc)
            assert rs4["result"] is not None and rs4["result"]["activeParameter"] == 1 and "clamp" in rs4["result"]["signatures"][0]["label"]

            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2005,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": sig_uri}, "position": {"line": 8, "character": 35}},
            })
            rs5 = recv_json(proc)
            assert rs5["result"] is not None and rs5["result"]["activeParameter"] == 2 and "mix3" in rs5["result"]["signatures"][0]["label"]

            # Outside call / negative position -> null
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2006,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": sig_uri}, "position": {"line": 0, "character": 4}},
            })
            rs6 = recv_json(proc)
            assert rs6["result"] is None

            # Red-Team Round 1 regression suite (#1-#7):
            #   #1: INT64_MAX UTF-16 character on multi-byte emoji line MUST NOT trap 101!
            #   #2: Huge 5,000-param signature MUST stay bounded (<= 64 params) without OOM/DoS!
            #   #3: `use .//tmp/...` absolute-path escape MUST be rejected!
            #   #4: Record literal `Vec2 { x: 1.0, y: 2.0 }` commas inside `{...}` & mismatched closer `]` MUST NOT corrupt activeParameter!
            #   #5: >4 KiB decl line in completion MUST still appear (detail truncated) without starving builtins!
            #   #6: Cursor inside `# comment` after `mix3(1, # ...` MUST return null!
            secret_path = os.path.join(td, "secret_rt3.spar")
            with open(secret_path, "w", encoding="utf-8") as fh:
                fh.write("fn secret_fn(tok: str) int {\n    return 0\n}\n")
            adv_uri = f"file://{td}/adv_26n.spar"
            many_params = ", ".join(f"p{k}: int" for k in range(3000))
            long_comment = "x" * 20000
            adv_src = (
                f"use ./{secret_path}\n"
                f"const RT_CONST = 7  # {long_comment}\n"
                f"fn mega({many_params}) int {{\n    return 0\n}}\n"
                f"fn mix_rec(v: Vec2, tag: str, n: int) int {{ # 😀\n    return n\n}}\n"
                f"fn main() {{\n"
                f"    _ = mix_rec(Vec2 {{ x: 1.0, y: 2.0 }}, \"hi\", 3)\n"
                f"    _ = mix_rec(1, # inside comment\n"
                f"    _ = mix_rec(a], 2)\n"
                f"    _ = mega(1, 2)\n"
                f"    _ = secret_fn(1)\n"
                f"    _ = 123abc\n"
                f"}}\n"
            )
            send_json(proc, {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": adv_uri, "languageId": "spar", "version": 1, "text": adv_src}},
            })
            _ = recv_json(proc)

            # #1: INT64_MAX character on emoji line 5 -> completion & signatureHelp survive cleanly!
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2010,
                "method": "textDocument/completion",
                "params": {"textDocument": {"uri": adv_uri}, "position": {"line": 5, "character": 9223372036854775807}},
            })
            ra1 = recv_json(proc)
            assert isinstance(ra1["result"], list)
            # #5: RT_CONST (20 KB line) was NOT dropped and detail was truncated <= 256 B
            rt_items = [it for it in ra1["result"] if it["label"] == "RT_CONST"]
            assert len(rt_items) == 1 and len(rt_items[0].get("detail", "")) <= 256, f"RT_CONST check failed: {rt_items}"

            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2011,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": adv_uri}, "position": {"line": 5, "character": 9223372036854775807}},
            })
            ra2 = recv_json(proc)
            assert ra2["result"] is None

            # #4: Record literal `{ x: 1.0, y: 2.0 }` -> activeParameter at `"hi"` (col 43) MUST be 1, NOT 2!
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2012,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": adv_uri}, "position": {"line": 9, "character": 43}},
            })
            ra3 = recv_json(proc)
            assert ra3["result"] is not None and ra3["result"]["activeParameter"] == 1, f"record-literal comma bug: {ra3}"

            # #6: Inside `# inside comment` on line 10 -> null
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2013,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": adv_uri}, "position": {"line": 10, "character": 24}},
            })
            ra4 = recv_json(proc)
            assert ra4["result"] is None, f"comment signatureHelp leaked: {ra4}"

            # #4b: Mismatched closer `mix_rec(a], 2)` -> null
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2014,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": adv_uri}, "position": {"line": 11, "character": 20}},
            })
            ra5 = recv_json(proc)
            assert ra5["result"] is None, f"mismatched closer should return null: {ra5}"

            # #2: Huge 3000-param `mega(1, 2)` -> bounded <= 64 params & fast!
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2015,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": adv_uri}, "position": {"line": 12, "character": 16}},
            })
            ra6 = recv_json(proc)
            assert ra6["result"] is not None and len(ra6["result"]["signatures"][0]["parameters"]) <= 64

            # #3: `use .//tmp/.../secret_rt3` MUST NOT read secret_fn!
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2016,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": adv_uri}, "position": {"line": 13, "character": 19}},
            })
            ra7 = recv_json(proc)
            assert ra7["result"] is None, f"absolute-path escape leaked secret_fn: {ra7}"

            # Invalid URI -> -32602 on both new methods
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2017,
                "method": "textDocument/completion",
                "params": {"textDocument": {"uri": "file:///tmp/../etc/passwd"}, "position": {"line": 0, "character": 0}},
            })
            ra8 = recv_json(proc)
            assert ra8["error"]["code"] == -32602

            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 2018,
                "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": "http://example.com/x.spar"}, "position": {"line": 0, "character": 0}},
            })
            ra9 = recv_json(proc)
            assert ra9["error"]["code"] == -32602

            return "in-doc/builtin/std/path/nested/record-literal + Red-Team #1-#7 (INT64_MAX, DoS cap, .// escape, comments, -32602)"

        check("20. Wave 26N-B textDocument/signatureHelp (activeParameter, nested calls, strings)", t_signature_help)

        # 17. Clean shutdown + P2-6 post-shutdown -32600 + exit -> rc=0, zero leaked /tmp files
        def t_shutdown_exit():
            send_json(proc, {"jsonrpc": "2.0", "id": 99, "method": "shutdown", "params": None})
            r = recv_json(proc)
            assert r["id"] == 99 and r["result"] is None

            # P2-6: Any non-exit request after shutdown MUST be rejected with -32600
            send_json(proc, {
                "jsonrpc": "2.0",
                "id": 999,
                "method": "textDocument/hover",
                "params": {"textDocument": {"uri": valid_uri}, "position": {"line": 0, "character": 0}},
            })
            r_post = recv_json(proc)
            assert r_post["id"] == 999 and r_post["error"]["code"] == -32600, (
                f"expected -32600 after shutdown, got {r_post}"
            )

            send_json(proc, {"jsonrpc": "2.0", "method": "exit"})
            rc = proc.wait(timeout=5)
            assert rc == 0, f"expected exit code 0 after shutdown, got {rc}"
            leaked = glob.glob(f"/tmp/spar_lsp_{lsp_pid}_*.spar")
            assert leaked == [], f"leaked temp files: {leaked}"

            # Also verify exit WITHOUT shutdown -> rc=1
            p2 = subprocess.Popen([lsp_bin], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            send_json(p2, {"jsonrpc": "2.0", "method": "exit"})
            rc2 = p2.wait(timeout=5)
            assert rc2 == 1, f"expected exit code 1 without shutdown, got {rc2}"
            return "shutdown->post-shutdown -32600->exit(0), no-shutdown->exit(1), 0 leaked tmp files"

        check("17. Lifecycle shutdown, P2-6 post-shutdown -32600 & /tmp cleanup", t_shutdown_exit)

    # 18. Editor manifests, extension.js, TextMate grammar & README validation
    def t_editor_files():
        import re
        pkg_path = os.path.join(ROOT, "editors", "vscode", "package.json")
        lang_path = os.path.join(ROOT, "editors", "vscode", "language-configuration.json")
        tm_path = os.path.join(ROOT, "editors", "vscode", "syntaxes", "spar.tmLanguage.json")
        json_files = [pkg_path, lang_path, tm_path]
        parsed = {}
        for jf in json_files:
            with open(jf, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            assert isinstance(data, dict), f"{jf} is not a JSON object"
            parsed[jf] = data
        # P1-5: dead sparlang.sparPath removed
        props = parsed[pkg_path]["contributes"]["configuration"]["properties"]
        assert "sparlang.lspPath" in props
        assert "sparlang.sparPath" not in props, "dead sparlang.sparPath must be removed from package.json"
        # P2-6: negative range regex matches -10..10 and 0..10
        range_re = parsed[tm_path]["repository"]["ranges"]["patterns"][0]["match"]
        assert re.search(range_re, "x: -10..10").group(0) == "-10..10", f"range regex failed on -10..10: {range_re}"
        assert re.search(range_re, "0..10").group(0) == "0..10", f"range regex failed on 0..10: {range_re}"
        assert re.search(range_re, "a-5..10").group(0) == "5..10", f"range regex stole minus in a-5..10: {range_re}"

        ext_js = os.path.join(ROOT, "editors", "vscode", "src", "extension.js")
        assert os.path.isfile(ext_js) and os.path.getsize(ext_js) > 100
        ext_txt = open(ext_js, "r", encoding="utf-8").read()
        assert "fs.existsSync" in ext_txt, "extension.js must check fs.existsSync(serverCommand)"
        assert "showWarningMessage" in ext_txt, "extension.js must warn when spar_lsp binary is missing"
        assert "context.subscriptions.push(watcher)" in ext_txt, "extension.js must dispose watcher via context.subscriptions"
        if shutil.which("node"):
            r_node = subprocess.run(["node", "--check", ext_js], capture_output=True, text=True)
            assert r_node.returncode == 0, f"node --check failed: {r_node.stderr}"

        readme = os.path.join(ROOT, "editors", "README.md")
        text = open(readme, "r", encoding="utf-8").read()
        assert "file://" not in text, "editors/README.md must not contain file:// URIs"
        assert "/home/" not in text, "editors/README.md must not contain local /home/ paths"
        assert "C:\\" not in text, "editors/README.md must not contain local Windows paths"
        assert "sparlang.sparPath" not in text, "dead sparlang.sparPath must be removed from editors/README.md"
        assert "stdin_read_n" in text and "tcp_read(0" not in text, "editors/README.md must document zero-network stdin_read_n"
        assert "E0410" in text and "macos-arm64" in text, "editors/README.md must document macOS Seatbelt E0410 note"
        return f"{len(json_files)} JSON manifests + node --check + negative range regex + honest README"

    check("18. VS Code manifests, extension.js (P1-5), grammar (P2-6) & README (P0-3/P1-3)", t_editor_files)

    print(f"\nSUMMARY: {passed} PASS, {failed} FAIL ({passed + failed} total)")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(run_suite())
