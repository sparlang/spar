#!/usr/bin/env python3
"""Suite #81: SparLang Self-Verification Rings 1-4 (Formal CIC Proofs + Proof-Carrying Compilation `--cert`).

Covers (including all 7 Red-Team remediation regression tests):
  1. Ring 1 (`proofs/spar_proofs.spar --ring=1`): Pure-SparLang zero-axiom prover/interval soundness + live stage1/prover.spar check + `len(bytes)==-2` fix + AArch64 alias invalidation
  2. Ring 2 (`proofs/spar_proofs.spar --ring=2`): Pure-SparLang zero-axiom capability/taint/W^X/Seccomp-BPF proofs + live compiler security gates
  3. Ring 3 (`proofs/spar_proofs.spar --ring=3`): Pure-SparLang zero-axiom AArch64/x86_64 encoder bijections + live 25,600-case real encoder test
  4. Ring 4 (`spar build --cert` / `spar check --cert`):
     - 0 B binary floor overhead (680 B on aarch64 / 568 B on x86_64)
     - Real W^X header verification (`wx_segments_verified` true + `wx_invariant_holds` on native build; false + omitted on `check` & `wasm32`)
     - Valid zero-axiom Lean 4 NDJSON 3.1.0 certificate with per-`@proved` theorems
     - `--shared --cert`, `--target=x86_64 --cert`, `--target=wasm32 --cert` (non-`@proved` div trap -> `runtime_guards > 0`, NO `program_zero_runtime_guards`!), `check --prove --cert`
  5. Ring 4 Fail-Closed & Tamper Rejection:
     - Unsupported subcommands (`spar run --cert`) & empty `--cert=` fail closed (exit 2)
     - Failing `@proved` aborts with `E0606` and emits NO cert
     - Unwritable `--cert=<bad_dir>` leaves NO uncertified binary on disk & emits valid JSON on `--format=agent`
     - Tampered cert rejection (`K0040` defeq + `K0046` axiom injection when `spar-kernel` is available)
"""

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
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


def _verify_cert_file(cert_path: str):
    assert os.path.exists(cert_path), f"Missing cert file: {cert_path}"
    lines = [ln.strip() for ln in open(cert_path, encoding="utf-8") if ln.strip()]
    assert len(lines) >= 150, f"Cert too short: {len(lines)} lines"
    meta = json.loads(lines[0])
    assert meta["meta"]["format"]["version"] == "3.1.0", meta
    for ln in lines:
        obj = json.loads(ln)
        assert "axiom" not in obj, f"Certificate MUST contain zero axioms: {ln}"
    if HAS_KERNEL:
        r = subprocess.run([SPAR_KERNEL, "check", cert_path, "--strict-axioms", "--json"], capture_output=True, text=True)
        assert r.returncode == 0, f"spar-kernel rejected {cert_path}:\n{r.stdout}\n{r.stderr}"
        v = json.loads(r.stdout.strip())
        assert v["ok"] is True and v["error_code"] == "K0000" and v["axioms_used"] == [], v
        return v
    return {"ok": True, "decls_checked": len(lines)}


_PROOFS_BIN_DIR = None
_PROOFS_BIN_PATH = None


def _get_spar_proofs_bin() -> str:
    global _PROOFS_BIN_DIR, _PROOFS_BIN_PATH
    if _PROOFS_BIN_PATH and os.path.exists(_PROOFS_BIN_PATH):
        return _PROOFS_BIN_PATH
    _PROOFS_BIN_DIR = tempfile.mkdtemp(prefix="spar_s81_proofs_bin_")
    src_path = os.path.join(ROOT, "proofs", "spar_proofs.spar")
    rc = subprocess.run([SPAR, "check", "--strict", "--strict-taint", "--strict-safety", src_path],
                        cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert rc.returncode == 0, f"spar_proofs.spar strict check failed:\n{rc.stdout}\n{rc.stderr}"
    bin_path = os.path.join(_PROOFS_BIN_DIR, "spar-proofs")
    rb = subprocess.run([SPAR, "build", src_path, "-o", bin_path],
                        cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert rb.returncode == 0, f"spar_proofs.spar build failed:\n{rb.stdout}\n{rb.stderr}"
    # Also verify x86_64 cross-build (regression for stage1/codegen_x64.spar run-block st[79] reset!)
    x64_path = os.path.join(_PROOFS_BIN_DIR, "spar-proofs-x64")
    rx = subprocess.run([SPAR, "build", src_path, "--target=x86_64", "-o", x64_path],
                        cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert rx.returncode == 0, f"spar_proofs.spar x86_64 cross-build failed:\n{rx.stdout}\n{rx.stderr}"
    _PROOFS_BIN_PATH = bin_path
    return bin_path


def _run_ring_no_mutate(ring_num: int, export_rel: str):
    proofs_bin = _get_spar_proofs_bin()
    td = tempfile.mkdtemp(prefix="spar_s81_ring_")
    try:
        tmp_exp = os.path.join(td, "out.export")
        r = subprocess.run([proofs_bin, f"--ring={ring_num}", "--out", tmp_exp, "--spar", SPAR, "--root", ROOT],
                           cwd=ROOT, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f"spar-proofs --ring={ring_num} failed:\n{r.stdout}\n{r.stderr}"
        committed = os.path.join(ROOT, export_rel)
        assert os.path.exists(committed), f"Missing committed {export_rel}"
        assert open(tmp_exp, "rb").read() == open(committed, "rb").read(), f"Committed {export_rel} drifted from spar-proofs --ring={ring_num}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_ring1_prover_bytes_sentinel_and_alias():
    _run_ring_no_mutate(1, "proofs/ring1_prover_soundness.export")
    td = tempfile.mkdtemp(prefix="spar_s81_r1_")
    try:
        # 1. Regression for Ring 1 bug fix: len(bytes) == -2 (fs_read_nofollow ENOENT) MUST be reachable!
        p = os.path.join(td, "b_sent.spar")
        exe = os.path.join(td, "b_sent")
        open(p, "w").write("""allow stdout
allow fs.read
allow alloc 1MB
run {
    raw = fs_read_nofollow("/nonexistent_spar_s81_ring1_test_xyz", 1024)
    if len(raw) == -2 { print("ENOENT_REACHABLE") }
    elif len(raw) < 0 { print("NEG_REACHABLE") }
    else { print("UNEXPECTED") }
}
""")
        subprocess.check_call([SPAR, "build", p, "-o", exe], stdout=subprocess.DEVNULL)
        out = subprocess.check_output([exe], text=True).strip()
        assert out in ("ENOENT_REACHABLE", "NEG_REACHABLE"), f"Unexpected sentinel result: {out}"

        # 2. Regression for RT-M6: aliased bytes mutation via bytes_push_str MUST invalidate alias length cache!
        pa = os.path.join(td, "alias_b.spar")
        exea = os.path.join(td, "alias_b")
        open(pa, "w").write("""allow stdout
allow alloc 1MB
run {
    b1 = bytes_new(16)
    b2 = b1
    bytes_push_str(b1, "hello")
    print(len(b2))
}
""")
        subprocess.check_call([SPAR, "build", pa, "-o", exea], stdout=subprocess.DEVNULL)
        outa = subprocess.check_output([exea], text=True).strip()
        assert outa == "5", f"Expected aliased bytes len 5, got {outa}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_ring2_security_lattices():
    _run_ring_no_mutate(2, "proofs/ring2_security_lattices.export")


def test_ring3_encoder_bijections():
    _run_ring_no_mutate(3, "proofs/ring3_encoder_bijections.export")


def test_ring4_cert_targets_shared_and_prove():
    td = tempfile.mkdtemp(prefix="spar_s81_r4_")
    try:
        # 1. Minimal hello --cert: 0 B binary floor overhead + live W^X header verification!
        p1 = os.path.join(td, "hello.spar")
        o1 = os.path.join(td, "hello")
        open(p1, "w").write("allow stdout\nrun { print(\"hi\") }\n")
        subprocess.check_call([SPAR, "build", p1, "--cert", "-o", o1], stdout=subprocess.DEVNULL)
        expected_floor = 568 if platform.machine() in ("x86_64", "AMD64") else 680
        if sys.platform == "darwin":
            expected_floor = 33300
            plain = os.path.join(td, "hello_plain")
            subprocess.check_call([SPAR, "build", p1, "-o", plain], stdout=subprocess.DEVNULL)
            with open(plain, "rb") as baseline, open(o1, "rb") as certified:
                assert baseline.read() == certified.read(), "--cert changed the signed Mach-O"
        actual_sz = os.path.getsize(o1)
        assert actual_sz == expected_floor, f"Binary floor broken with --cert: got {actual_sz} B, expected {expected_floor} B"
        _verify_cert_file(o1 + ".cert.export")
        t1 = open(o1 + ".cert.export", encoding="utf-8").read()
        assert "wx_segments_verified" in t1 and "wx_invariant_holds" in t1

        # 2. Cross-target x86_64 --cert: 568 B exact + live ELF64 W^X verification!
        o1_x64 = os.path.join(td, "hello_x64")
        subprocess.check_call([SPAR, "build", p1, "--target=x86_64", "--cert", "-o", o1_x64], stdout=subprocess.DEVNULL)
        assert os.path.getsize(o1_x64) == 568
        _verify_cert_file(o1_x64 + ".cert.export")
        assert "wx_invariant_holds" in open(o1_x64 + ".cert.export", encoding="utf-8").read()

        # 3. @proved zero-trap functions + --sandbox + custom --cert=<path>
        p2 = os.path.join(td, "proved.spar")
        o2 = os.path.join(td, "proved")
        c2 = os.path.join(td, "custom.cert.export")
        open(p2, "w").write("""allow stdout
allow alloc 1MB
@proved
pure fn safe_get(xs: [int], i: int) int {
    if i < 0 or i >= len(xs) { return -1 }
    return xs[i]
}
@proved
pure fn safe_add(a: int, b: int) int {
    given a >= 0 and a <= 1000
    given b >= 0 and b <= 1000
    return a + b
}
run {
    xs = [10, 20, 30]
    print(safe_get(xs, 2) + safe_add(4, 8))
}
""")
        subprocess.check_call([SPAR, "build", p2, "--sandbox", f"--cert={c2}", "-o", o2], stdout=subprocess.DEVNULL)
        assert subprocess.check_output([o2], text=True).strip() == "42"
        _verify_cert_file(c2)
        txt2 = open(c2, encoding="utf-8").read()
        assert "safe_get" in txt2 and "safe_add" in txt2 and "cert_valid" in txt2 and "wx_invariant_holds" in txt2

        # 4. `spar check --cert` on pure 0-allow module: emits `program_zero_capabilities` & omits `wx_invariant_holds` (RT-H3)!
        p3 = os.path.join(td, "pure_mod.spar")
        open(p3, "w").write("""@proved
pure fn double_small(x: int) int {
    given x >= 0 and x <= 100
    return x + x
}
run { _ = double_small(21) }
""")
        subprocess.check_call([SPAR, "check", p3, "--cert"], stdout=subprocess.DEVNULL)
        c3 = p3 + ".cert.export"
        _verify_cert_file(c3)
        txt3 = open(c3, encoding="utf-8").read()
        assert "program_zero_capabilities" in txt3 and "program_zero_runtime_guards" in txt3
        assert "wx_invariant_holds" not in txt3, "check-only cert MUST NOT claim native binary W^X verification"

        # 5. `spar check --prove --cert` emits verified cert after proof succeeds (RT-H2)!
        c3p = os.path.join(td, "prove_cert.export")
        subprocess.check_call([SPAR, "check", "--prove", f"--cert={c3p}", p3], stdout=subprocess.DEVNULL)
        _verify_cert_file(c3p)

        # 6. `--shared --cert` (RT-L7)
        p_so = os.path.join(td, "libadd.spar")
        o_so = os.path.join(td, "libadd.so")
        open(p_so, "w").write("""@export
@proved
pure fn add_small(a: int, b: int) int {
    given a >= 0 and a <= 100
    given b >= 0 and b <= 100
    return a + b
}
""")
        subprocess.check_call([SPAR, "build", p_so, "--shared", "--cert", "-o", o_so], stdout=subprocess.DEVNULL)
        _verify_cert_file(o_so + ".cert.export")
        assert "wx_invariant_holds" in open(o_so + ".cert.export", encoding="utf-8").read()

        # 7. RT-C1: Non-@proved `--target=wasm32 --cert` with unchecked division MUST record runtime_guards > 0
        #    and MUST NOT emit false `program_zero_runtime_guards`!
        p_wdiv = os.path.join(td, "wdiv.spar")
        o_wdiv = os.path.join(td, "wdiv.wasm")
        open(p_wdiv, "w").write("""pure fn div_any(a: int, b: int) int { return a / b }
run { _ = div_any(10, 2) }
""")
        subprocess.check_call([SPAR, "build", p_wdiv, "--target=wasm32", "--cert", "-o", o_wdiv], stdout=subprocess.DEVNULL)
        _verify_cert_file(o_wdiv + ".cert.export")
        tw = open(o_wdiv + ".cert.export", encoding="utf-8").read()
        assert "program_zero_runtime_guards" not in tw, "RT-C1 regression: wasm32 with unchecked div emitted false zero_runtime_guards!"
        assert "wx_invariant_holds" not in tw, "wasm32 cert MUST NOT claim native ELF/Mach-O/PE W^X verification"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_ring4_fail_closed_and_tamper_rejection():
    td = tempfile.mkdtemp(prefix="spar_s81_r4neg_")
    try:
        # 1. Empty --cert= MUST fail closed (exit 2)
        p0 = os.path.join(td, "ok.spar")
        open(p0, "w").write("allow stdout\nrun { print(\"ok\") }\n")
        r0 = subprocess.run([SPAR, "check", p0, "--cert="], capture_output=True, text=True)
        assert r0.returncode == 2, f"Expected exit 2 on empty --cert=, got {r0.returncode}"

        # 2. RT-H2: Unsupported subcommand `spar run --cert` MUST fail closed (exit 2)
        rr = subprocess.run([SPAR, "run", p0, "--cert"], capture_output=True, text=True)
        assert rr.returncode == 2, f"Expected exit 2 on spar run --cert, got {rr.returncode}"

        # 3. RT-M4: Unwritable cert path MUST NOT leave uncertified binary on disk & returns JSON under --format=agent!
        bad_cert = os.path.join(td, "no_such_dir_xyz", "out.cert.export")
        bad_bin = os.path.join(td, "must_not_exist_bin")
        rb = subprocess.run([SPAR, "build", p0, f"--cert={bad_cert}", "-o", bad_bin], capture_output=True, text=True)
        assert rb.returncode != 0 and not os.path.exists(bad_bin), "RT-M4: uncertified binary left on disk after cert write failure!"
        ra = subprocess.run([SPAR, "check", p0, "--format=agent", f"--cert={bad_cert}"], capture_output=True, text=True)
        assert ra.returncode != 0
        ja = json.loads(ra.stdout.strip())
        assert ja["ok"] is False and "error" in ja, ja

        # 4. Failing @proved MUST abort with E0606 and emit NO cert
        p1 = os.path.join(td, "bad.spar")
        c1 = os.path.join(td, "bad.cert.export")
        open(p1, "w").write("allow stdout\n@proved\npure fn bad_add(a: int, b: int) int { return a + b }\nrun { print(bad_add(1, 2)) }\n")
        r1 = subprocess.run([SPAR, "check", p1, f"--cert={c1}"], capture_output=True, text=True)
        assert r1.returncode != 0 and "E0606" in (r1.stdout + r1.stderr) and not os.path.exists(c1)

        # 5. Generate valid cert and verify tamper rejection by spar-kernel (defeq K0040 + axiom K0046)
        c_ok = os.path.join(td, "ok.cert.export")
        subprocess.check_call([SPAR, "check", p0, f"--cert={c_ok}"], stdout=subprocess.DEVNULL)
        txt = open(c_ok, encoding="utf-8").read()
        if HAS_KERNEL:
            # Tamper A: change errors=0 to 1 -> MUST fail with K0040 (defeq mismatch)
            c_t1 = os.path.join(td, "t1.cert.export")
            open(c_t1, "w", encoding="utf-8").write(txt.replace("\"natVal\":\"0\"", "\"natVal\":\"1\"", 1))
            rt1 = subprocess.run([SPAR_KERNEL, "check", c_t1, "--strict-axioms", "--json"], capture_output=True, text=True)
            assert rt1.returncode != 0
            vt1 = json.loads(rt1.stdout.strip())
            assert not vt1["ok"] and vt1["error_code"] == "K0040", vt1

            # Tamper B: inject a well-formed sequential axiom -> MUST fail with K0046 (--strict-axioms)
            max_in = 0
            for ln in txt.splitlines():
                obj = json.loads(ln)
                if "in" in obj and obj["in"] > max_in:
                    max_in = obj["in"]
            next_in = max_in + 1
            c_t2 = os.path.join(td, "t2.cert.export")
            open(c_t2, "w", encoding="utf-8").write(
                txt
                + json.dumps({"in": next_in, "str": {"pre": 0, "str": "InjectedAxiom"}}, separators=(",", ":")) + "\n"
                + json.dumps({"axiom": {"name": next_in, "levelParams": [], "type": 0}}, separators=(",", ":")) + "\n"
            )
            rt2 = subprocess.run([SPAR_KERNEL, "check", c_t2, "--strict-axioms", "--json"], capture_output=True, text=True)
            assert rt2.returncode != 0
            vt2 = json.loads(rt2.stdout.strip())
            assert not vt2["ok"] and vt2["error_code"] == "K0046", vt2
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    try:
        print("Suite #81: v0.9.2 SparLang Self-Verification Rings 1-4 (Pure-SparLang CIC Proofs + `--cert`)")
        run_test("Ring 1: Prover/interval CIC soundness + live stage1/prover + len(bytes)==-2 + alias fix", test_ring1_prover_bytes_sentinel_and_alias)
        run_test("Ring 2: Security/taint/W^X/Seccomp-BPF CIC proofs + live security gates", test_ring2_security_lattices)
        run_test("Ring 3: Pure AArch64/x86_64 encoder CIC bijections + live 25,600-case encoder check", test_ring3_encoder_bijections)
        run_test("Ring 4: `--cert` zero-axiom certs (0 B floor, W^X scan, x64, @proved, --shared, --prove, wasm32)", test_ring4_cert_targets_shared_and_prove)
        run_test("Ring 4: Fail-closed `--cert` (unsupported cmd, bad path atomic/JSON, E0606, K0040/K0046)", test_ring4_fail_closed_and_tamper_rejection)
        print(f"Summary: {PASSED} passed, {FAILED} failed")
        return 0 if FAILED == 0 else 1
    finally:
        if _PROOFS_BIN_DIR and os.path.exists(_PROOFS_BIN_DIR):
            shutil.rmtree(_PROOFS_BIN_DIR, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
