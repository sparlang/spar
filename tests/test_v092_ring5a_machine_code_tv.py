#!/usr/bin/env python3
"""Suite #82: Ring 5A (100% Native Pure-SparLang Machine-Code Translation Validation) + ISSUE-109 Fix.

Verifies:
  1. Ring 5A AArch64: literal emitted machine-code purity & zero-trap proofs (`_insns`, `0` svc/brk/safety-trap/indirect-br, explicit `_contract_guards`) + pure-SparLang AArch64 ISA CPU <-> Source AST translation validation (`_tv_eq_0..3`, `16` verified vectors across arithmetic, bitwise, branching, and `given`-guarded `@proved` functions), checked zero-axiom by `spar-kernel --strict-axioms`!
  2. Ring 5A `x86_64`: literal emitted variable-length `x86_64` machine-code purity & zero-trap proofs across all 5 `@proved` functions (including array indexing `safe_get`), verified by `spar-kernel --strict-axioms`!
  3. Ring 5A negative/tamper checks: tampering any emitted `_tv_ast_*` or `_svc_insns` in `.cert.export` is rejected with `K0040` by `spar-kernel --strict-axioms`!
  4. `ISSUE-109` (`P0-Bug`) regression: `len(buf)` cached BEFORE `tcp_read_into(fd, buf, n)` MUST reflect the updated length AFTER `tcp_read_into` (both default opt and `--opt=0`)!
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
SPAR_KERNEL = os.environ.get("SPAR_KERNEL_BIN", "")
HAS_KERNEL = bool(SPAR_KERNEL) and os.path.exists(SPAR_KERNEL)

PASSED = 0
FAILED = 0


def run_test(name, fn):
    global PASSED, FAILED
    try:
        fn()
        print(f"  [PASS] {name}")
        PASSED += 1
    except Exception as e:
        print(f"  [FAIL] {name}: {e}")
        FAILED += 1


def _parse_cert_defs(cert_path: str):
    names, exprs, defs = {}, {}, {}
    lines = [ln.strip() for ln in open(cert_path, encoding="utf-8") if ln.strip()]
    for ln in lines:
        obj = json.loads(ln)
        assert "axiom" not in obj, f"Axiom found in cert: {ln}"
        if "in" in obj:
            names[obj["in"]] = obj["str"]["str"]
        if "ie" in obj and "natVal" in obj:
            exprs[obj["ie"]] = int(obj["natVal"])
        if "def" in obj:
            nm = names.get(obj["def"]["name"], "")
            val = exprs.get(obj["def"]["value"])
            if nm and val is not None:
                defs[nm] = val
    if HAS_KERNEL:
        r = subprocess.run([SPAR_KERNEL, "check", cert_path, "--strict-axioms", "--json"], capture_output=True, text=True)
        assert r.returncode == 0, f"spar-kernel rejected {cert_path}:\n{r.stdout}\n{r.stderr}"
        v = json.loads(r.stdout.strip())
        assert v["ok"] is True and v["error_code"] == "K0000" and v["axioms_used"] == [], v
    return defs, "\n".join(lines)


DEMO_SRC = """allow stdout
allow alloc 1MB

@proved
pure fn add_mix(a: int, b: int) int {
    given a >= -1000 and a <= 1000
    given b >= -1000 and b <= 1000
    t = (a + b) * 3
    return t - (a - b)
}

@proved
pure fn clamp_u8(x: int) int {
    if x < 0 { return 0 }
    elif x > 255 { return 255 }
    else { return x }
}

@proved
pure fn max3(a: int, b: int, c: int) int {
    m = a
    if b > m { m = b }
    if c > m { m = c }
    return m
}

@proved
pure fn bit_pack(lo: int, hi: int) int {
    given lo >= 0 and lo <= 255
    given hi >= 0 and hi <= 255
    return (hi << 8) | (lo & 255)
}

@proved
pure fn safe_get(xs: [int], i: int) int {
    if i < 0 or i >= len(xs) { return -1 }
    return xs[i]
}

run {
    xs = [10, 20, 30]
    print("{add_mix(5, 7)}|{clamp_u8(-5)}|{clamp_u8(42)}|{max3(7, 3, 9)}|{bit_pack(42, 13)}|{safe_get(xs, 1)}")
}
"""


def test_ring5a_aarch64_machine_code_and_tv():
    td = tempfile.mkdtemp(prefix="spar_s82_a64_")
    try:
        p = os.path.join(td, "demo.spar")
        exe = os.path.join(td, "demo_a64")
        open(p, "w", encoding="utf-8").write(DEMO_SRC)
        r = subprocess.run([SPAR, "build", p, "--target=aarch64", "--cert", "-o", exe], capture_output=True, text=True)
        assert r.returncode == 0, f"AArch64 --cert failed:\n{r.stdout}\n{r.stderr}"
        defs, txt = _parse_cert_defs(exe + ".cert.export")
        assert defs.get("ring5_machine_code_verified_fns") == 5, defs
        assert defs.get("ring5_tv_cases_verified", 0) >= 16, defs
        assert defs.get("add_mix_f0_insns", 0) >= 20 and defs.get("add_mix_f0_svc_insns") == 0
        assert defs.get("add_mix_f0_contract_guards") == 2 and defs.get("add_mix_f0_tv_cases_verified") == 4
        assert defs.get("clamp_u8_f1_tv_cases_verified") == 4
        assert defs.get("max3_f2_tv_cases_verified") == 4
        assert defs.get("bit_pack_f3_tv_cases_verified") == 4
        assert defs.get("safe_get_f4_insns", 0) >= 20 and defs.get("safe_get_f4_trap_branches") == 0
        assert "add_mix_f0_tv_eq_0" in txt and "bit_pack_f3_machine_code_pure_and_trap_free" in txt

        # Execute on native aarch64 host
        import platform
        if platform.machine() in ("aarch64", "arm64"):
            out = subprocess.check_output([exe], text=True).strip()
            assert out == "38|0|42|9|3370|20", f"Unexpected output: {out}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_ring5a_x86_64_machine_code_scan():
    td = tempfile.mkdtemp(prefix="spar_s82_x64_")
    try:
        p = os.path.join(td, "demo.spar")
        exe = os.path.join(td, "demo_x64")
        open(p, "w", encoding="utf-8").write(DEMO_SRC)
        r = subprocess.run([SPAR, "build", p, "--target=x86_64", "--cert", "-o", exe], capture_output=True, text=True)
        assert r.returncode == 0, f"x86_64 --cert failed:\n{r.stdout}\n{r.stderr}"
        defs, txt = _parse_cert_defs(exe + ".cert.export")
        assert defs.get("ring5_machine_code_verified_fns") == 5, defs
        assert defs.get("add_mix_f0_insns", 0) >= 20 and defs.get("add_mix_f0_svc_insns") == 0
        assert defs.get("add_mix_f0_contract_guards") == 2
        assert defs.get("safe_get_f4_insns", 0) >= 20 and defs.get("safe_get_f4_trap_branches") == 0
        assert "max3_f2_machine_code_pure_and_trap_free" in txt
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_ring5a_tv_tamper_rejected():
    if not HAS_KERNEL:
        return
    td = tempfile.mkdtemp(prefix="spar_s82_tamper_")
    try:
        p = os.path.join(td, "t.spar")
        exe = os.path.join(td, "t")
        open(p, "w", encoding="utf-8").write("""@proved
pure fn double_pos(x: int) int {
    given x >= 0 and x <= 100
    return x + x
}
run { _ = double_pos(7) }
""")
        subprocess.check_call([SPAR, "build", p, "--target=aarch64", "--cert", "-o", exe], stdout=subprocess.DEVNULL)
        cert = exe + ".cert.export"
        txt = open(cert, encoding="utf-8").read()
        # Tamper the machine-code output of tv_asm_m1 (`"natVal":"2"` -> `"natVal":"99"`) -> MUST fail K0040!
        idx = txt.find("_tv_asm_m1")
        assert idx > 0
        # Find the next natVal after _tv_asm_m1
        nv_i = txt.find("\"natVal\":\"", idx)
        nv_e = txt.find("\"", nv_i + 10)
        assert nv_i > 0 and nv_e > nv_i
        tampered = txt[:nv_i + 10] + "99999" + txt[nv_e:]
        tpath = os.path.join(td, "tampered.cert.export")
        open(tpath, "w", encoding="utf-8").write(tampered)
        r = subprocess.run([SPAR_KERNEL, "check", tpath, "--strict-axioms", "--json"], capture_output=True, text=True)
        assert r.returncode != 0
        v = json.loads(r.stdout.strip())
        assert not v["ok"] and v["error_code"] == "K0040", v
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_ring5a_redteam_edge_cases():
    """Lock Red-Team fixes: Windows x86_64 0x2D stack guard, short-circuit `and`, `>> 1`, and 63-bit mask."""
    td = tempfile.mkdtemp(prefix="spar_s82_rt_")
    try:
        p = os.path.join(td, "rt.spar")
        exe_a64 = os.path.join(td, "rt_a64")
        exe_win = os.path.join(td, "rt_win.exe")
        open(p, "w", encoding="utf-8").write("""allow stdout

@proved
pure fn edge_ops(a: int, b: int) int {
    given a >= -1000 and a <= 1000
    given b >= -1000 and b <= 1000
    if b > 0 {
        if a > 0 and (a / b) > 0 {
            return (a >> 1) & 9223372036854775807
        }
    }
    if a == 0 or (b >= 0 and b <= 50) {
        return a + b
    }
    return a - b
}

run {
    print(edge_ops(42, 13))
}
""")
        subprocess.check_call([SPAR, "build", p, "--target=aarch64", "--cert", "-o", exe_a64], stdout=subprocess.DEVNULL)
        defs_a, _ = _parse_cert_defs(exe_a64 + ".cert.export")
        assert defs_a.get("ring5_machine_code_verified_fns") == 1, defs_a
        assert defs_a.get("edge_ops_f0_tv_cases_verified", 0) >= 4, defs_a
        assert defs_a.get("edge_ops_f0_contract_guards") == 2, defs_a

        # Windows x86_64 --cert (exercises Windows x64 prologue + 0x2D stack probe decoder!)
        subprocess.check_call([SPAR, "build", p, "--target=windows-x86_64", "--cert", "-o", exe_win], stdout=subprocess.DEVNULL)
        defs_w, _ = _parse_cert_defs(exe_win + ".cert.export")
        assert defs_w.get("ring5_machine_code_verified_fns") == 1, defs_w
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_issue_109_tcp_read_into_len_invalidation():
    """ISSUE-109 (P0-Bug): len(buf) read before & after tcp_read_into (incl. inside `for` loops!) MUST see updated length."""
    td = tempfile.mkdtemp(prefix="spar_s82_i109_")
    try:
        # Find a free loopback port
        s0 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s0.bind(("127.0.0.1", 0))
        port = s0.getsockname()[1]
        s0.close()

        p = os.path.join(td, "i109.spar")
        open(p, "w", encoding="utf-8").write(f"""allow stdout
allow alloc 1MB
allow net.listen
run {{
    srv = tcp_listen_local({port})
    buf = bytes_new(256)
    cfd = tcp_accept(srv)
    before = len(buf)
    tot = 0
    for _i in 0..2 {{
        rc = tcp_read_into(cfd, buf, 3)
        if rc > 0 {{ tot = len(buf) }}
    }}
    after = len(buf)
    print("{{before}}|{{tot}}|{{after}}")
    _ = tcp_close(cfd)
    _ = tcp_close(srv)
}}
""")
        for opt_flag in ([], ["--opt=0"]):
            exe = os.path.join(td, "i109" + ("_o0" if opt_flag else ""))
            subprocess.check_call([SPAR, "build", p] + opt_flag + ["-o", exe], stdout=subprocess.DEVNULL)
            proc = subprocess.Popen([exe], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            sent = False
            for _ in range(50):
                try:
                    c = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                    c.sendall(b"HELLO")
                    c.close()
                    sent = True
                    break
                except OSError:
                    time.sleep(0.02)
            assert sent, "Client failed to connect to SparLang tcp_listen_local"
            out, err = proc.communicate(timeout=5)
            assert proc.returncode == 0, f"i109 exited {proc.returncode}: {err}"
            assert out.strip() == "0|5|5", f"ISSUE-109 regression ({opt_flag}): got {out.strip()!r}, expected '0|5|5'"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    print("Suite #82: Ring 5A Native Pure-SparLang Machine-Code Translation Validation + ISSUE-109 Fix")
    run_test("Ring 5A AArch64: machine-code purity + 16 live ISA<->AST translation validation proofs", test_ring5a_aarch64_machine_code_and_tv)
    run_test("Ring 5A x86_64: variable-length machine-code purity & zero-trap proofs (5/5 @proved fns)", test_ring5a_x86_64_machine_code_scan)
    run_test("Ring 5A Red-Team edges: Windows x64 0x2D, short-circuit and, >>1 & 63-bit mask TV", test_ring5a_redteam_edge_cases)
    run_test("Ring 5A tamper check: tampered TV proof output rejected with K0040 by spar-kernel", test_ring5a_tv_tamper_rejected)
    run_test("ISSUE-109 (P0-Bug): tcp_read_into invalidates len(buf) incl. inside `for` loops (default & --opt=0)", test_issue_109_tcp_read_into_len_invalidation)
    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
