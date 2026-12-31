#!/usr/bin/env python3
"""Spar Horizon A & B + Round-7 Red-Team Verification Suite:
  Section 1 — NIST FIPS 204 ML-DSA-65 (std/crypto.spar)
    1.1: Bit-exact FIPS 204 keygen (1952B pk, 4032B sk), deterministic & hedged signing (3309B sig),
         non-empty ctx ("spar.provenance/v1"), verification under normal & --sandbox,
         plus bit-exact SHA-256 cross-check of pk/sk/sig for seed 00..1f (rnd=0)
    1.2: Adversarial ML-DSA-65 rejections: tampered msg/ctx/sig/pk, len(ctx)==256,
         non-zero trailing hint padding, out-of-order/duplicate hint index,
         out_pk==out_sk buffer aliasing -> -1 & zeroed, negative len(ctx)/len(msg) (fs_read == -1)
  Section 2 — Opt-In Signed Provenance Manifests (std/provenance.spar)
    2.1: Live --sandbox prov_hash_file (BLAKE3), prov_sign_ml_dsa_65 & prov_sign_ed25519,
         atomic prov_write_file (no .tmp left behind), prov_verify_file with require_pqc=true
         (accepts ML-DSA-65, rejects Ed25519) and uppercase expected_pubkey_hex
    2.2: Adversarial provenance & Round-7A regressions: duplicate JSON key (plain & \\u0073ubject),
         unknown top-level key, missing field, wrong types, negative clean_rows/quarantined_rows,
         NUL byte in fields/JSON, uppercase m.sig_hex, wrong-length expected_pubkey_hex,
         tampered field/file, AND prov_hash_file("/tmp") / fs_read("/tmp") directory -> len==-1 (no OOM trap 104)
  Section 3 — Pure-Spar Static [min, max] Interval Prover & Broadened --prove
    3.1: Sound static proofs (double_bounded, branch checks -> runtime_checks==0),
         compile-time disproofs (E0605, E0604), and broadened --prove float NaN & contract
         counterexamples in BOTH --diag=json AND --format=agent envelope
    3.2: ALL Round-7B Soundness Regression Gates (MUST NEVER ELIDE TRAPS!):
         bytes_get(buf, i+1), match/catch/or/parallel with d=0, reused inner-block slot,
         for i in 0..0, loop mutation d=1 -> d:int=0, len(fs_read("/nonexistent"))+1,
         wrapping *% & *= signed overflow, INT64_MIN/2 & min(10, INT64_MIN),
         and check len(no_such_var) >= 0 -> E0303
  Section 4 — Swarm Deterministic Simulation (spar sim --runs) & ML-DSA-65 CBOM / --strict-pqc
    4.1: spar sim --runs=25 --seed=100 --fault-rate=250 --sandbox (sim_fault_bps==250, arg_count==1,
         SPAR_SIM_SEED precedence), failing negative seed --seed=-5 --runs=5 replay hint,
         bad CLI flags exit 2, --view=<trace> auto-TUI (and missing --view exits non-zero)
    4.2: CycloneDX 1.6 --cbom & --strict-pqc (E0408): pure ML-DSA-65 + ML-KEM-768 passes
         ("ML-DSA-65", "FIPS-204", pqcReady=true, cryptoProfile="pure-pqc"), while
         rsa_pkcs1v15_verify and ecdsa_p384_verify (alone or mixed with ml_dsa_65_sign)
         trigger E0408 and emit "RSA"/"ECDSA-P384" with pqcReady=false

Runs completely locally (offline-safe, deterministic, < 15s) against bin/spar.
Never modifies compiler, stdlib, or docs sources; leaves zero /tmp/ files behind.

CLI:
  python3 tests/test_horizon_pqc_prover_sim.py [--json-out=<path>]
"""

import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

# Bit-exact NIST FIPS 204 ML-DSA-65 SHA-256 reference digests for xi = 00 01 .. 1f, rnd = 00..00
EXPECTED_MLDSA65_PK_SHA256 = "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"
EXPECTED_MLDSA65_SK_SHA256 = "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063"
EXPECTED_MLDSA65_SIG_SHA256 = "ec6579a36d226fa38c783c77a2b55ff845d54b104cb1f248e2af76f526f9d39d"
EXPECTED_MLDSA65_SIG_EMPTY_SHA256 = "77b1e979eb90529a25a10996259c26d6dc2ea900f8751f20395a523b1347c51a"


class SuiteRunner:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.cases = []

    def run_test(self, name, category, fn):
        t0 = time.perf_counter()
        try:
            detail = fn() or "verified"
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.passed += 1
            self.cases.append({
                "name": name,
                "category": category,
                "status": "PASS",
                "ms": ms,
                "detail": str(detail),
            })
            print(f"  [PASS] {name} ({ms:.1f}ms) — {detail}")
        except Exception as e:
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.failed += 1
            self.cases.append({
                "name": name,
                "category": category,
                "status": "FAIL",
                "ms": ms,
                "detail": f"{type(e).__name__}: {e}",
            })
            print(f"  [FAIL] {name} ({ms:.1f}ms) — {type(e).__name__}: {e}")


def run_cmd(args, env=None, timeout=25, cwd=ROOT):
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        cwd=cwd,
    )


def write_src(td, filename, code):
    path = os.path.join(td, filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(code)
    return path


def build_spar(td, src_path, bin_name=None, sandbox=False, extra_flags=None, timeout=25):
    if bin_name is None:
        suffix = "_sb" if sandbox else ""
        bin_name = os.path.splitext(os.path.basename(src_path))[0] + suffix + ".bin"
    out_bin = os.path.join(td, bin_name)
    cmd = [SPAR_BIN, "build"]
    if sandbox:
        cmd.append("--sandbox")
    if extra_flags:
        cmd.extend(extra_flags)
    cmd.extend([src_path, "-o", out_bin])
    rb = run_cmd(cmd, timeout=timeout)
    assert rb.returncode == 0, f"build failed ({cmd}):\n{rb.stdout}\n{rb.stderr}"
    return out_bin


def build_and_run(td, src_path, bin_name=None, sandbox=False, env=None, timeout=25):
    out_bin = build_spar(td, src_path, bin_name=bin_name, sandbox=sandbox, timeout=timeout)
    return run_cmd([out_bin], env=env, timeout=timeout)


def parse_json_lines(text):
    objs = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            objs.append(json.loads(line))
    return objs


def strict_json_loads(text):
    def _reject(c):
        raise ValueError(f"Non-RFC8259 JSON constant: {c}")
    return json.loads(text, parse_constant=_reject)


# =============================================================================
# SECTION 1 — NIST FIPS 204 ML-DSA-65 (std/crypto.spar)
# =============================================================================

def test_mldsa65_fips204_keygen_sign_verify():
    td = tempfile.mkdtemp(prefix="spar_h_mldsa_ok_")
    try:
        src = write_src(td, "mldsa65_vec.spar", """allow stdout
allow alloc
use std/crypto allow alloc

run {
    xi = bytes_new(32)
    rnd0 = bytes_new(32)
    rnd_hedged = bytes_new(32)
    for i in 0..32 {
        bytes_push(xi, i)
        bytes_push(rnd0, 0)
        bytes_push(rnd_hedged, i + 1)
    }

    pk = bytes_new(1952)
    sk = bytes_new(4032)
    rc = ml_dsa_65_keygen(xi, pk, sk)
    if (rc != 0) or ((len(pk) != 1952) or (len(sk) != 4032)) {
        print("FAIL_KEYGEN rc={rc} pk={len(pk)} sk={len(sk)}")
        exit(1)
    }

    msg = str_to_bytes("spar-fips204-ml-dsa-65-vector")
    ctx = str_to_bytes("spar.provenance/v1")

    sig_det = ml_dsa_65_sign(sk, msg, ctx, rnd0) catch e { bytes_new(0) }
    if len(sig_det) != 3309 {
        print("FAIL_SIG_DET_LEN {len(sig_det)}")
        exit(2)
    }
    if not ml_dsa_65_verify(pk, msg, ctx, sig_det) {
        print("FAIL_VERIFY_DET")
        exit(3)
    }

    sig_empty = ml_dsa_65_sign(sk, bytes_new(0), bytes_new(0), rnd0) catch e { bytes_new(0) }
    if (len(sig_empty) != 3309) or (not ml_dsa_65_verify(pk, bytes_new(0), bytes_new(0), sig_empty)) {
        print("FAIL_VERIFY_EMPTY")
        exit(4)
    }

    sig_hedged = ml_dsa_65_sign(sk, msg, ctx, rnd_hedged) catch e { bytes_new(0) }
    if (len(sig_hedged) != 3309) or (not ml_dsa_65_verify(pk, msg, ctx, sig_hedged)) {
        print("FAIL_VERIFY_HEDGED")
        exit(5)
    }
    if ct_eq_bytes(sig_det, sig_hedged) {
        print("FAIL_HEDGED_EQ_DET")
        exit(6)
    }

    print("PK_SHA256=" + bytes_to_hex(sha256_bytes(pk)))
    print("SK_SHA256=" + bytes_to_hex(sha256_bytes(sk)))
    print("SIG_SHA256=" + bytes_to_hex(sha256_bytes(sig_det)))
    print("SIG_EMPTY_SHA256=" + bytes_to_hex(sha256_bytes(sig_empty)))
    print("HEDGED_OK=true")
}
""")
        r_norm = build_and_run(td, src, sandbox=False)
        assert r_norm.returncode == 0, f"normal run failed ({r_norm.returncode}): {r_norm.stdout}{r_norm.stderr}"

        r_sb = build_and_run(td, src, sandbox=True)
        assert r_sb.returncode == 0, f"sandbox run failed ({r_sb.returncode}): {r_sb.stdout}{r_sb.stderr}"
        assert r_norm.stdout == r_sb.stdout, f"normal vs --sandbox mismatch:\n{r_norm.stdout}\nvs\n{r_sb.stdout}"

        kv = {}
        for line in r_norm.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()

        assert kv.get("PK_SHA256") == EXPECTED_MLDSA65_PK_SHA256, f"pk sha256 mismatch: {kv}"
        assert kv.get("SK_SHA256") == EXPECTED_MLDSA65_SK_SHA256, f"sk sha256 mismatch: {kv}"
        assert kv.get("SIG_SHA256") == EXPECTED_MLDSA65_SIG_SHA256, f"sig sha256 mismatch: {kv}"
        assert kv.get("SIG_EMPTY_SHA256") == EXPECTED_MLDSA65_SIG_EMPTY_SHA256, f"sig_empty sha256 mismatch: {kv}"
        assert kv.get("HEDGED_OK") == "true", kv
        return (
            f"1952B pk / 4032B sk / 3309B sig bit-exact FIPS 204 SHA-256 verified "
            f"(det + hedged + ctx + empty; normal & --sandbox identical)"
        )
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_mldsa65_adversarial_rejections():
    td = tempfile.mkdtemp(prefix="spar_h_mldsa_adv_")
    try:
        missing_path = os.path.join(td, "does_not_exist.bin")
        src = write_src(td, "mldsa65_adv.spar", f"""allow stdout
allow alloc
allow fs.read("{td}")
use std/crypto allow alloc

fn copy_bytes(b: bytes) bytes {{
    n = len(b)
    out = bytes_new(n + 16)
    for i in 0..n {{
        bytes_push(out, bytes_get(b, i))
    }}
    return out
}}

run {{
    xi = bytes_new(32)
    rnd0 = bytes_new(32)
    for i in 0..32 {{
        bytes_push(xi, i)
        bytes_push(rnd0, 0)
    }}
    pk = bytes_new(1952)
    sk = bytes_new(4032)
    if ml_dsa_65_keygen(xi, pk, sk) != 0 {{ exit(1) }}

    msg = str_to_bytes("spar-fips204-ml-dsa-65-vector")
    ctx = str_to_bytes("spar.provenance/v1")
    sig = ml_dsa_65_sign(sk, msg, ctx, rnd0) catch e {{ bytes_new(0) }}
    if not ml_dsa_65_verify(pk, msg, ctx, sig) {{ exit(2) }}

    # 1. Tampered msg
    bad_msg = copy_bytes(msg)
    bytes_set(bad_msg, 0, bytes_get(bad_msg, 0) ^ 1)
    if ml_dsa_65_verify(pk, bad_msg, ctx, sig) {{ exit(10) }}

    # 2. Tampered ctx
    bad_ctx = copy_bytes(ctx)
    bytes_set(bad_ctx, 0, bytes_get(bad_ctx, 0) ^ 1)
    if ml_dsa_65_verify(pk, msg, bad_ctx, sig) {{ exit(11) }}

    # 3. Tampered sig (c_tilde and z)
    bad_sig1 = copy_bytes(sig)
    bytes_set(bad_sig1, 0, bytes_get(bad_sig1, 0) ^ 1)
    if ml_dsa_65_verify(pk, msg, ctx, bad_sig1) {{ exit(12) }}
    bad_sig2 = copy_bytes(sig)
    bytes_set(bad_sig2, 100, bytes_get(bad_sig2, 100) ^ 1)
    if ml_dsa_65_verify(pk, msg, ctx, bad_sig2) {{ exit(13) }}

    # 4. Tampered pk (rho and t1)
    bad_pk1 = copy_bytes(pk)
    bytes_set(bad_pk1, 0, bytes_get(bad_pk1, 0) ^ 1)
    if ml_dsa_65_verify(bad_pk1, msg, ctx, sig) {{ exit(14) }}
    bad_pk2 = copy_bytes(pk)
    bytes_set(bad_pk2, 64, bytes_get(bad_pk2, 64) ^ 1)
    if ml_dsa_65_verify(bad_pk2, msg, ctx, sig) {{ exit(15) }}

    # 5. len(ctx) == 256 -> sign fails & verify returns false
    ctx256 = bytes_new(256)
    for i in 0..256 {{ bytes_push(ctx256, 65) }}
    s256_ok = false
    _s256 = ml_dsa_65_sign(sk, msg, ctx256, rnd0) catch e {{
        s256_ok = true
        bytes_new(0)
    }}
    if not s256_ok {{ exit(16) }}
    if ml_dsa_65_verify(pk, msg, ctx256, sig) {{ exit(17) }}

    # 6. Non-zero trailing hint padding (hoff=3248, omega=55, k=6)
    bad_hint_pad = copy_bytes(sig)
    used_hints = bytes_get(bad_hint_pad, 3248 + 60)
    if used_hints >= 55 {{
        # Force a controlled 1-hint vector with non-zero padding byte at index 1
        for hi in 0..61 {{ bytes_set(bad_hint_pad, 3248 + hi, 0) }}
        bytes_set(bad_hint_pad, 3248, 7)
        for hr in 0..6 {{ bytes_set(bad_hint_pad, (3248 + 55) + hr, 1) }}
        bytes_set(bad_hint_pad, 3248 + 1, 1)
    }} else {{
        bytes_set(bad_hint_pad, 3248 + used_hints, 1)
    }}
    if ml_dsa_65_verify(pk, msg, ctx, bad_hint_pad) {{ exit(18) }}

    # 7. Out-of-order & duplicate hint index
    bad_hint_ord = copy_bytes(sig)
    for hi in 0..61 {{ bytes_set(bad_hint_ord, 3248 + hi, 0) }}
    bytes_set(bad_hint_ord, 3248 + 0, 20)
    bytes_set(bad_hint_ord, 3248 + 1, 10)
    for hr in 0..6 {{ bytes_set(bad_hint_ord, (3248 + 55) + hr, 2) }}
    if ml_dsa_65_verify(pk, msg, ctx, bad_hint_ord) {{ exit(19) }}

    bad_hint_dup = copy_bytes(sig)
    for hi in 0..61 {{ bytes_set(bad_hint_dup, 3248 + hi, 0) }}
    bytes_set(bad_hint_dup, 3248 + 0, 12)
    bytes_set(bad_hint_dup, 3248 + 1, 12)
    for hr in 0..6 {{ bytes_set(bad_hint_dup, (3248 + 55) + hr, 2) }}
    if ml_dsa_65_verify(pk, msg, ctx, bad_hint_dup) {{ exit(20) }}

    # 8. out_pk == out_sk buffer aliasing -> returns -1 & zeroed
    alias_buf = bytes_new(4032)
    alias_rc = ml_dsa_65_keygen(xi, alias_buf, alias_buf)
    if alias_rc != -1 {{ exit(21) }}
    nonzero = 0
    for ai in 0..len(alias_buf) {{
        if bytes_get(alias_buf, ai) != 0 {{ nonzero += 1 }}
    }}
    if nonzero != 0 {{ exit(22) }}

    # 9. Negative len(msg) / len(ctx) from failed fs_read (len == -1)
    neg_buf = fs_read("{missing_path}")
    if len(neg_buf) != -1 {{ exit(23) }}
    neg_msg_rej = false
    _sm = ml_dsa_65_sign(sk, neg_buf, ctx, rnd0) catch e {{
        neg_msg_rej = true
        bytes_new(0)
    }}
    if not neg_msg_rej {{ exit(24) }}
    neg_ctx_rej = false
    _sc = ml_dsa_65_sign(sk, msg, neg_buf, rnd0) catch e {{
        neg_ctx_rej = true
        bytes_new(0)
    }}
    if not neg_ctx_rej {{ exit(25) }}
    if ml_dsa_65_verify(pk, neg_buf, ctx, sig) {{ exit(26) }}
    if ml_dsa_65_verify(pk, msg, neg_buf, sig) {{ exit(27) }}

    print("ALL_MLDSA_ADV_OK")
}}
""")
        r = build_and_run(td, src, sandbox=True)
        assert r.returncode == 0 and "ALL_MLDSA_ADV_OK" in r.stdout, (
            f"adversarial test failed (rc={r.returncode}): {r.stdout}{r.stderr}"
        )
        return "all 9 adversarial ML-DSA-65 gates rejected cleanly under --sandbox"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# SECTION 2 — Opt-In Signed Provenance Manifests (std/provenance.spar)
# =============================================================================

def test_provenance_live_sandbox_lifecycle():
    td = tempfile.mkdtemp(prefix="spar_h_prov_ok_")
    try:
        bin_file = os.path.join(td, "pipeline.bin")
        in_file = os.path.join(td, "input.csv")
        out_file = os.path.join(td, "output.parquet")
        pqc_manifest = os.path.join(td, "run_pqc.sparprov.json")
        ed_manifest = os.path.join(td, "run_ed.sparprov.json")

        with open(bin_file, "wb") as f:
            f.write(b"ELF_MOCK_BINARY_PAYLOAD_V1")
        with open(in_file, "wb") as f:
            f.write(b"id,amount\n1,100\n2,250\n")
        with open(out_file, "wb") as f:
            f.write(b"PAR1_CLEAN_OUTPUT_BYTES_0123456789")

        src = write_src(td, "prov_lifecycle.spar", f"""allow stdout
allow alloc
allow fs.read("{td}")
allow fs.write("{td}")
use std/crypto allow alloc
use std/provenance allow alloc, fs.read, fs.write

fn ascii_upper(s: str) str {{
    n = len(s)
    out = bytes_new(n + 1)
    for i in 0..n {{
        c = str_byte(s, i)
        if (c >= 97) and (c <= 122) {{
            bytes_push(out, c - 32)
        }} else {{
            bytes_push(out, c)
        }}
    }}
    return str_slice(out, 0, n)
}}

run {{
    h_bin = prov_hash_file("{bin_file}") catch e {{ "ERR" }}
    h_in = prov_hash_file("{in_file}") catch e {{ "ERR" }}
    h_out = prov_hash_file("{out_file}") catch e {{ "ERR" }}
    if (len(h_bin) != 64) or ((len(h_in) != 64) or (len(h_out) != 64)) {{ exit(1) }}

    base = ProvenanceManifest(
        schema_version: "spar.provenance/v1",
        subject: "etl-batch-2026",
        binary_blake3: h_bin,
        model_blake3: "",
        input_blake3: h_in,
        output_blake3: h_out,
        clean_rows: 1024,
        quarantined_rows: 7,
        sig_alg: "",
        pubkey_hex: "",
        sig_hex: ""
    )

    # 1. ML-DSA-65 sign -> atomic write -> verify with require_pqc=true & UPPERCASE expected_pubkey_hex
    xi = bytes_new(32)
    rnd0 = bytes_new(32)
    for i in 0..32 {{
        bytes_push(xi, i + 3)
        bytes_push(rnd0, 0)
    }}
    pk = bytes_new(1952)
    sk = bytes_new(4032)
    if ml_dsa_65_keygen(xi, pk, sk) != 0 {{ exit(2) }}

    signed_pqc = prov_sign_ml_dsa_65(base, sk, pk, rnd0) catch e {{ exit(3) }}
    if signed_pqc.sig_alg != "ml-dsa-65" {{ exit(4) }}
    w1 = prov_write_file("{pqc_manifest}", signed_pqc) catch e {{ -1 }}
    if w1 <= 0 {{ exit(5) }}

    pk_upper = ascii_upper(bytes_to_hex(pk))
    v_pqc = prov_verify_file("{pqc_manifest}", pk_upper, true) catch e {{ exit(6) }}
    if (v_pqc.subject != "etl-batch-2026") or ((v_pqc.clean_rows != 1024) or (v_pqc.quarantined_rows != 7)) {{ exit(7) }}
    if v_pqc.output_blake3 != h_out {{ exit(8) }}

    # 2. Ed25519 sign -> atomic write -> accepted when require_pqc=false, REJECTED when require_pqc=true
    ed_seed = bytes_new(32)
    for i in 0..32 {{ bytes_push(ed_seed, 255 - i) }}
    ed_pk_upper = ascii_upper(bytes_to_hex(ed25519_public_key(ed_seed)))
    signed_ed = prov_sign_ed25519(base, ed_seed) catch e {{ exit(9) }}
    if signed_ed.sig_alg != "ed25519" {{ exit(10) }}
    w2 = prov_write_file("{ed_manifest}", signed_ed) catch e {{ -1 }}
    if w2 <= 0 {{ exit(11) }}

    v_ed_ok = prov_verify_file("{ed_manifest}", ed_pk_upper, false) catch e {{ exit(12) }}
    if v_ed_ok.sig_alg != "ed25519" {{ exit(13) }}

    ed_pqc_rejected = false
    _v_ed_bad = prov_verify_file("{ed_manifest}", ed_pk_upper, true) catch e {{
        ed_pqc_rejected = true
        base
    }}
    if not ed_pqc_rejected {{ exit(14) }}

    print("PROV_LIFECYCLE_OK blake3_out=" + h_out)
}}
""")
        r = build_and_run(td, src, sandbox=True)
        assert r.returncode == 0 and "PROV_LIFECYCLE_OK" in r.stdout, (
            f"provenance lifecycle failed (rc={r.returncode}): {r.stdout}{r.stderr}"
        )
        assert os.path.isfile(pqc_manifest), "PQC manifest file missing"
        assert os.path.isfile(ed_manifest), "Ed25519 manifest file missing"
        assert not os.path.exists(pqc_manifest + ".tmp"), "Leftover .tmp after atomic PQC prov_write_file!"
        assert not os.path.exists(ed_manifest + ".tmp"), "Leftover .tmp after atomic Ed25519 prov_write_file!"

        doc_pqc = strict_json_loads(open(pqc_manifest, "r", encoding="utf-8").read())
        assert doc_pqc["schema_version"] == "spar.provenance/v1"
        assert doc_pqc["sig_alg"] == "ml-dsa-65"
        assert len(doc_pqc["pubkey_hex"]) == 1952 * 2
        assert len(doc_pqc["sig_hex"]) == 3309 * 2
        return "live --sandbox BLAKE3 + ML-DSA-65 & Ed25519 atomic write/verify, require_pqc & uppercase pubkey OK"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_provenance_adversarial_and_round7a_regressions():
    td = tempfile.mkdtemp(prefix="spar_h_prov_adv_")
    try:
        art_file = os.path.join(td, "artifact.dat")
        good_json_path = os.path.join(td, "good.sparprov.json")
        pk_hex_path = os.path.join(td, "pk.hex")
        with open(art_file, "wb") as f:
            f.write(b"ORIGINAL_ARTIFACT_CONTENT")

        # Step 1: Produce a real ML-DSA-65 signed manifest so we can mutate it cleanly
        gen_src = write_src(td, "prov_gen.spar", f"""allow stdout
allow alloc
allow fs.read("{td}")
allow fs.write("{td}")
use std/crypto allow alloc
use std/provenance allow alloc, fs.read, fs.write

run {{
    h = prov_hash_file("{art_file}") catch e {{ exit(1) }}
    xi = bytes_new(32)
    rnd0 = bytes_new(32)
    for i in 0..32 {{ bytes_push(xi, i + 9); bytes_push(rnd0, 0) }}
    pk = bytes_new(1952)
    sk = bytes_new(4032)
    if ml_dsa_65_keygen(xi, pk, sk) != 0 {{ exit(2) }}
    m = ProvenanceManifest(
        schema_version: "spar.provenance/v1",
        subject: "release-v1",
        binary_blake3: h,
        model_blake3: "",
        input_blake3: h,
        output_blake3: h,
        clean_rows: 50,
        quarantined_rows: 2,
        sig_alg: "",
        pubkey_hex: "",
        sig_hex: ""
    )
    sm = prov_sign_ml_dsa_65(m, sk, pk, rnd0) catch e {{ exit(3) }}
    _w = prov_write_file("{good_json_path}", sm) catch e {{ exit(4) }}
    _wp = fs_write_file("{pk_hex_path}", str_to_bytes(sm.pubkey_hex))
    print("GEN_OK")
}}
""")
        rg = build_and_run(td, gen_src, sandbox=True)
        assert rg.returncode == 0 and "GEN_OK" in rg.stdout, f"gen failed: {rg.stdout}{rg.stderr}"

        good_raw = open(good_json_path, "r", encoding="utf-8").read().strip()
        good_obj = strict_json_loads(good_raw)
        pk_hex = open(pk_hex_path, "r", encoding="utf-8").read().strip()

        def write_raw(name, raw_bytes):
            p = os.path.join(td, name)
            with open(p, "wb") as f:
                f.write(raw_bytes)
            return p

        # Build all adversarial manifest files
        # 1. Duplicate JSON key (plain)
        f_dup_plain = write_raw(
            "dup_plain.json",
            (good_raw[:-1] + ',"subject":"evil"}\n').encode("utf-8"),
        )
        # 2. Duplicate JSON key via Unicode escape (\u0073ubject)
        f_dup_uesc = write_raw(
            "dup_uesc.json",
            (good_raw[:-1] + ',"\\u0073ubject":"evil"}\n').encode("utf-8"),
        )
        # 3. Unknown top-level key
        f_unknown = write_raw(
            "unknown_key.json",
            (good_raw[:-1] + ',"extra_field":"nope"}\n').encode("utf-8"),
        )
        # 4. Missing required field
        missing_obj = dict(good_obj)
        del missing_obj["output_blake3"]
        f_missing = write_raw("missing_field.json", (json.dumps(missing_obj) + "\n").encode("utf-8"))
        # 5. Wrong field types (string for int, int for string)
        wt1 = dict(good_obj)
        wt1["clean_rows"] = "50"
        f_wrong_type1 = write_raw("wrong_type1.json", (json.dumps(wt1) + "\n").encode("utf-8"))
        wt2 = dict(good_obj)
        wt2["subject"] = 12345
        f_wrong_type2 = write_raw("wrong_type2.json", (json.dumps(wt2) + "\n").encode("utf-8"))
        # 6. Negative clean_rows & negative quarantined_rows
        neg1 = dict(good_obj)
        neg1["clean_rows"] = -1
        f_neg_clean = write_raw("neg_clean.json", (json.dumps(neg1) + "\n").encode("utf-8"))
        neg2 = dict(good_obj)
        neg2["quarantined_rows"] = -5
        f_neg_quar = write_raw("neg_quar.json", (json.dumps(neg2) + "\n").encode("utf-8"))
        # 7. NUL byte in file (raw NUL) and via \u0000 escape
        f_nul_raw = write_raw(
            "nul_raw.json",
            good_raw.replace("release-v1", "release\x00v1").encode("utf-8"),
        )
        f_nul_esc = write_raw(
            "nul_esc.json",
            good_raw.replace("release-v1", "release\\u0000v1").encode("utf-8"),
        )
        # 8. Uppercase m.sig_hex
        up_sig = dict(good_obj)
        up_sig["sig_hex"] = good_obj["sig_hex"].upper()
        f_upper_sig = write_raw("upper_sig.json", (json.dumps(up_sig) + "\n").encode("utf-8"))
        # 9. Tampered manifest field (clean_rows changed after signing)
        tamp = dict(good_obj)
        tamp["clean_rows"] = 51
        f_tampered = write_raw("tampered.json", (json.dumps(tamp) + "\n").encode("utf-8"))

        # Tamper artifact file for file-hash mismatch check
        tampered_art = os.path.join(td, "artifact_tampered.dat")
        with open(tampered_art, "wb") as f:
            f.write(b"TAMPERED_ARTIFACT_CONTENT")

        # Step 2: Single live --sandbox Spar binary verifying ALL adversarial rejections + Round-7A /tmp dir read
        chk_src = write_src(td, "prov_adv_chk.spar", f"""allow stdout
allow alloc
allow fs.read
allow fs.write
use std/crypto allow alloc
use std/provenance allow alloc, fs.read, fs.write

fn must_reject_file(path: str, exp_pk: str, code: int) {{
    dummy = ProvenanceManifest()
    rejected = false
    _m = prov_verify_file(path, exp_pk, true) catch e {{
        rejected = true
        dummy
    }}
    if not rejected {{
        print("FAIL_NOT_REJECTED code={{code}} path={{path}}")
        exit(code)
    }}
}}

run {{
    pk_hex = "{pk_hex}"
    # Sanity: valid manifest passes
    good_m = prov_verify_file("{good_json_path}", pk_hex, true) catch e {{ exit(1) }}

    # 1..9 file-based adversarial rejections
    must_reject_file("{f_dup_plain}", pk_hex, 10)
    must_reject_file("{f_dup_uesc}", pk_hex, 11)
    must_reject_file("{f_unknown}", pk_hex, 12)
    must_reject_file("{f_missing}", pk_hex, 13)
    must_reject_file("{f_wrong_type1}", pk_hex, 14)
    must_reject_file("{f_wrong_type2}", pk_hex, 15)
    must_reject_file("{f_neg_clean}", pk_hex, 16)
    must_reject_file("{f_neg_quar}", pk_hex, 17)
    must_reject_file("{f_nul_raw}", pk_hex, 18)
    must_reject_file("{f_nul_esc}", pk_hex, 19)
    must_reject_file("{f_upper_sig}", pk_hex, 20)
    must_reject_file("{f_tampered}", pk_hex, 21)

    # Wrong-length expected_pubkey_hex (short 32B hex & odd-length hex)
    must_reject_file("{good_json_path}", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", 22)
    must_reject_file("{good_json_path}", "abc", 23)

    # Tampered artifact file digest does not match verified manifest output_blake3
    h_bad_art = prov_hash_file("{tampered_art}") catch e {{ exit(24) }}
    if h_bad_art == good_m.output_blake3 {{ exit(25) }}

    # In-memory NUL byte in ProvenanceManifest.subject rejected by prov_verify_manifest & prov_write_file
    nul_b = bytes_new(8)
    bytes_push(nul_b, 97)
    bytes_push(nul_b, 0)
    bytes_push(nul_b, 98)
    nul_str = str_slice(nul_b, 0, 3)
    bad_nul_m = ProvenanceManifest(
        schema_version: "spar.provenance/v1",
        subject: nul_str,
        binary_blake3: good_m.binary_blake3,
        model_blake3: "",
        input_blake3: good_m.input_blake3,
        output_blake3: good_m.output_blake3,
        clean_rows: 1,
        quarantined_rows: 0,
        sig_alg: good_m.sig_alg,
        pubkey_hex: good_m.pubkey_hex,
        sig_hex: good_m.sig_hex
    )
    nul_ver_rej = false
    _okv = prov_verify_manifest(bad_nul_m, pk_hex, true) catch e {{
        nul_ver_rej = true
        false
    }}
    if not nul_ver_rej {{ exit(26) }}
    nul_wr_rej = false
    _okw = prov_write_file("{os.path.join(td, 'should_not_exist.json')}", bad_nul_m) catch e {{
        nul_wr_rej = true
        -1
    }}
    if not nul_wr_rej {{ exit(27) }}

    # In-memory negative row counts rejected by prov_verify_manifest
    bad_neg_m = ProvenanceManifest(
        schema_version: "spar.provenance/v1",
        subject: "neg-test",
        binary_blake3: good_m.binary_blake3,
        model_blake3: "",
        input_blake3: good_m.input_blake3,
        output_blake3: good_m.output_blake3,
        clean_rows: -3,
        quarantined_rows: 0,
        sig_alg: good_m.sig_alg,
        pubkey_hex: good_m.pubkey_hex,
        sig_hex: good_m.sig_hex
    )
    neg_ver_rej = false
    _okn = prov_verify_manifest(bad_neg_m, pk_hex, true) catch e {{
        neg_ver_rej = true
        false
    }}
    if not neg_ver_rej {{ exit(28) }}

    # Round-7A regression: fs_read("/tmp") & prov_hash_file("/tmp") directory -> len==-1 cleanly (NO OOM trap 104!)
    dir_raw = fs_read("/tmp")
    if len(dir_raw) != -1 {{ exit(29) }}
    dir_hash_rej = false
    _dh = prov_hash_file("/tmp") catch e {{
        dir_hash_rej = true
        ""
    }}
    if not dir_hash_rej {{ exit(30) }}

    print("ALL_PROV_ADV_AND_R7A_OK")
}}
""")
        r = build_and_run(td, chk_src, sandbox=True)
        assert r.returncode == 0 and "ALL_PROV_ADV_AND_R7A_OK" in r.stdout, (
            f"provenance adversarial/R7A failed (rc={r.returncode}): {r.stdout}{r.stderr}"
        )
        assert not os.path.exists(os.path.join(td, "should_not_exist.json"))
        return "all 15 adversarial provenance gates + Round-7A /tmp directory read (no trap 104) verified"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# SECTION 3 — Pure-Spar Static [min, max] Interval Prover & Broadened --prove
# =============================================================================

def test_static_prover_disproofs_and_broadened_prove():
    td = tempfile.mkdtemp(prefix="spar_h_prove_ok_")
    try:
        # 1. double_bounded statically proved (statically_proved >= 1, runtime_checks == 0)
        p_db = write_src(td, "double_bounded.spar", """pure fn double_bounded(x: int) int {
    given x >= 0
    given x <= 100
    ensure it >= 0
    ensure it <= 200
    return x + x
}
run {
    _r = double_bounded(42)
}
""")
        r_db_prove = run_cmd([SPAR_BIN, "check", "--prove", "--diag=json", p_db])
        assert r_db_prove.returncode == 0, r_db_prove.stdout + r_db_prove.stderr
        j_db_prove = strict_json_loads(r_db_prove.stdout)
        assert j_db_prove.get("ok") is True and j_db_prove.get("statically_proved", 0) >= 1, j_db_prove
        assert j_db_prove.get("bounded_proved") == 0, j_db_prove

        r_db_chk = run_cmd([SPAR_BIN, "check", "--diag=json", p_db])
        assert r_db_chk.returncode == 0, r_db_chk.stdout + r_db_chk.stderr
        j_db_chk = strict_json_loads(r_db_chk.stdout)
        assert j_db_chk.get("ok") is True and j_db_chk.get("runtime_checks") == 0, j_db_chk

        r_db_ag = run_cmd([SPAR_BIN, "check", "--prove", "--format=agent", p_db])
        assert r_db_ag.returncode == 0, r_db_ag.stdout + r_db_ag.stderr
        j_db_ag = strict_json_loads(r_db_ag.stdout)
        assert j_db_ag.get("ok") is True and j_db_ag.get("statically_proved", 0) >= 1, j_db_ag
        assert j_db_ag.get("diagnostics") == [], j_db_ag

        # 2. Branch refinement: if x >= 10 { check x >= 5 } else { check x < 10 } -> runtime_checks == 0
        p_br = write_src(td, "branch_refine.spar", """pure fn branch_refine(x: int) int {
    if x >= 10 {
        check x >= 5
        return x
    } else {
        check x < 10
        return x
    }
}
run {
    _r = branch_refine(7)
}
""")
        r_br = run_cmd([SPAR_BIN, "check", "--diag=json", p_br])
        assert r_br.returncode == 0, r_br.stdout + r_br.stderr
        j_br = strict_json_loads(r_br.stdout)
        assert j_br.get("ok") is True and j_br.get("runtime_checks") == 0 and j_br.get("proven_checks", 0) >= 2, j_br

        # 3. Compile-time disproofs: E0605 (ensure), E0605 (check), E0604 (div-by-zero)
        p_d1 = write_src(td, "disproof_ensure.spar", """pure fn bad_ensure(x: int) int {
    given x >= 10
    ensure it < 5
    return x
}
run { _r = bad_ensure(10) }
""")
        r_d1 = run_cmd([SPAR_BIN, "check", "--diag=json", p_d1])
        assert r_d1.returncode != 0, f"expected E0605 for impossible ensure: {r_d1.stdout}"
        d1_codes = [d.get("code") for d in parse_json_lines(r_d1.stdout)]
        assert "E0605" in d1_codes, f"expected E0605, got {d1_codes}: {r_d1.stdout}"

        p_d2 = write_src(td, "disproof_check.spar", """pure fn bad_check(x: int) int {
    if x >= 10 {
        check x < 5
    }
    return x
}
run { _r = bad_check(10) }
""")
        r_d2 = run_cmd([SPAR_BIN, "check", "--diag=json", p_d2])
        assert r_d2.returncode != 0, f"expected E0605 for impossible check: {r_d2.stdout}"
        d2_codes = [d.get("code") for d in parse_json_lines(r_d2.stdout)]
        assert "E0605" in d2_codes, f"expected E0605, got {d2_codes}: {r_d2.stdout}"

        p_d3 = write_src(td, "disproof_div0.spar", """pure fn bad_div0() int {
    x = 0
    return 10 / x
}
run { _r = bad_div0() }
""")
        r_d3 = run_cmd([SPAR_BIN, "check", "--diag=json", p_d3])
        assert r_d3.returncode != 0, f"expected E0604 for 10/x (x=0): {r_d3.stdout}"
        d3_codes = [d.get("code") for d in parse_json_lines(r_d3.stdout)]
        assert "E0604" in d3_codes, f"expected E0604, got {d3_codes}: {r_d3.stdout}"

        # 4. Broadened --prove: float NaN counterexample in BOTH --diag=json AND --format=agent
        p_nan = write_src(td, "bad_float_nan.spar", """pure fn bad_float(x: float) float {
    ensure it >= 0.0
    return x * x
}
run { _r = bad_float(1.0) }
""")
        r_nan_j = run_cmd([SPAR_BIN, "check", "--prove", "--diag=json", p_nan])
        assert r_nan_j.returncode == 1, f"expected --prove failure for float NaN: {r_nan_j.stdout}{r_nan_j.stderr}"
        j_nan = json.loads(r_nan_j.stdout)
        assert j_nan.get("code") == "E0605", j_nan
        assert math.isnan(j_nan["counterexample"]["x"]) and math.isnan(j_nan["counterexample"]["result"]), j_nan

        r_nan_a = run_cmd([SPAR_BIN, "check", "--prove", "--format=agent", p_nan])
        assert r_nan_a.returncode == 1, f"expected --prove --format=agent failure for NaN: {r_nan_a.stdout}"
        a_nan = json.loads(r_nan_a.stdout)
        assert a_nan.get("ok") is False and isinstance(a_nan.get("diagnostics"), list) and len(a_nan["diagnostics"]) == 1, a_nan
        assert a_nan["diagnostics"][0].get("code") == "E0605", a_nan
        assert math.isnan(a_nan["diagnostics"][0]["counterexample"]["x"]), a_nan

        # 5. Broadened --prove: integer contract counterexample in BOTH --diag=json AND --format=agent
        p_ce = write_src(td, "bad_contract_int.spar", """pure fn bad_sub(a: int, b: int) int {
    given a >= 0
    given b >= 0
    ensure it >= 0
    return a - b
}
run { _r = bad_sub(5, 2) }
""")
        r_ce_j = run_cmd([SPAR_BIN, "check", "--prove", "--diag=json", p_ce])
        assert r_ce_j.returncode == 1, r_ce_j.stdout + r_ce_j.stderr
        j_ce = strict_json_loads(r_ce_j.stdout)
        assert j_ce.get("code") == "E0605" and j_ce["counterexample"]["result"] < 0, j_ce

        r_ce_a = run_cmd([SPAR_BIN, "check", "--prove", "--format=agent", p_ce])
        assert r_ce_a.returncode == 1, r_ce_a.stdout + r_ce_a.stderr
        a_ce = strict_json_loads(r_ce_a.stdout)
        assert a_ce.get("ok") is False and len(a_ce.get("diagnostics", [])) == 1, a_ce
        assert a_ce["diagnostics"][0].get("code") == "E0605" and a_ce["diagnostics"][0]["counterexample"]["result"] < 0, a_ce

        return (
            "double_bounded & branch checks runtime_checks=0; E0605/E0604 disproofs; "
            "float NaN & int counterexamples verified in --diag=json & --format=agent"
        )
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_round7b_prover_soundness_gates():
    td = tempfile.mkdtemp(prefix="spar_h_r7b_")
    try:
        missing_file = os.path.join(td, "nonexistent_r7b.dat")

        # All 9 trap-102 soundness cases that MUST NOT elide div-by-zero checks!
        trap102_cases = [
            ("bytes_get_idx", """allow alloc
fn f(buf: bytes, i: int) int {
    return 100 / bytes_get(buf, i + 1)
}
run {
    buf = bytes_new(4)
    bytes_push(buf, 5)
    bytes_push(buf, 0)
    _x = f(buf, 0)
}
"""),
            ("match_d0", """choice Opt {
    Zero
    Two
}
fn f(o: Opt) int {
    d = 1
    match o {
        Zero { d = 0 }
        Two { d = 2 }
    }
    return 100 / d
}
run { _x = f(Zero) }
"""),
            ("catch_d0", """fn failer() int ! str {
    fail "boom"
}
fn f() int {
    d = 1
    _v = failer() catch e {
        d = 0
        0
    }
    return 100 / d
}
run { _x = f() }
"""),
            ("or_d0", """fn failer() int ! str {
    fail "boom"
}
fn f() int {
    d = 1
    d = failer() or 0
    return 100 / d
}
run { _x = f() }
"""),
            ("parallel_d0", """allow threads
pure fn zero_fn() int { return 0 }
pure fn one_fn() int { return 1 }
fn f() int {
    d = 1
    parallel {
        d = zero_fn()
        _y = one_fn()
    }
    return 100 / d
}
run { _x = f() }
"""),
            ("reused_slot", """fn f(c: bool) int {
    if true {
        tmp = 42
    }
    d = 0
    if c {
        d = 1
    }
    return 100 / d
}
run { _x = f(false) }
"""),
            ("for_0_0", """fn f(d: int) int {
    for i in 0..0 {
        if d == 0 { return 0 }
    }
    return 100 / d
}
run { _x = f(0) }
"""),
            ("loop_mut_rebind", """fn f() int {
    d = 1
    for i in 0..2 {
        if i == 1 { return 100 / d }
        d: int = 0
    }
    return 0
}
run { _x = f() }
"""),
            ("fs_read_len_neg1", f"""allow alloc
allow fs.read("{td}")
run {{
    _x = 100 / (len(fs_read("{missing_file}")) + 1)
}}
"""),
        ]

        for label, code in trap102_cases:
            p = write_src(td, f"r7b_{label}.spar", code)
            rr = build_and_run(td, p, sandbox=False)
            assert rr.returncode == 102, (
                f"Round-7B gate {label} MUST trap 102, got rc={rr.returncode}: {rr.stdout}{rr.stderr}"
            )

        # Wrapping *% and *= signed overflow MUST NOT falsely prove >= 0 (runtime_checks >= 1 AND runtime trap 104)
        overflow_cases = [
            ("wrap_mul_pct", """pure fn wrap_mul(x: int) int {
    given x >= 1
    y = x *% x
    check y >= 0
    return y
}
run { _r = wrap_mul(3037000500) }
"""),
            ("mul_eq_ovf", """pure fn mul_eq(x: int) int {
    given x >= 1
    y = x
    y *= x
    check y >= 0
    return y
}
run { _r = mul_eq(3037000500) }
"""),
        ]
        for label, code in overflow_cases:
            p = write_src(td, f"r7b_{label}.spar", code)
            rc_chk = run_cmd([SPAR_BIN, "check", "--diag=json", p])
            assert rc_chk.returncode == 0, rc_chk.stdout + rc_chk.stderr
            j_chk = strict_json_loads(rc_chk.stdout)
            assert j_chk.get("runtime_checks", 0) >= 1, f"{label} falsely proved >= 0 statically: {j_chk}"
            rr = build_and_run(td, p, sandbox=False)
            assert rr.returncode == 104, f"{label} must trap 104 at runtime, got rc={rr.returncode}"

        # INT64_MIN / 2 and min(10, INT64_MIN) MUST NOT falsely prove >= INT64_MIN/2 + 1 or >= INT64_MIN + 1
        int64_min_cases = [
            ("int64min_div2", """pure fn div2_check(x: int) int {
    y = x / 2
    check y >= -4611686018427387903
    return y
}
run { _r = div2_check(1 << 63) }
"""),
            ("int64min_min", """pure fn min_check(x: int) int {
    y = min(10, x)
    check y >= -9223372036854775807
    return y
}
run { _r = min_check(1 << 63) }
"""),
        ]
        for label, code in int64_min_cases:
            p = write_src(td, f"r7b_{label}.spar", code)
            rc_chk = run_cmd([SPAR_BIN, "check", "--diag=json", p])
            assert rc_chk.returncode == 0, rc_chk.stdout + rc_chk.stderr
            j_chk = strict_json_loads(rc_chk.stdout)
            assert j_chk.get("runtime_checks", 0) >= 1, f"{label} falsely proved statically: {j_chk}"
            rr = build_and_run(td, p, sandbox=False)
            assert rr.returncode == 104, f"{label} must trap 104 on INT64_MIN, got rc={rr.returncode}"

        # check len(no_such_var) >= 0 -> compile error E0303 (must NOT skip parse_expr!)
        p_e0303 = write_src(td, "r7b_check_e0303.spar", """run {
    check len(no_such_var) >= 0
}
""")
        r_e0303 = run_cmd([SPAR_BIN, "check", "--diag=json", p_e0303])
        assert r_e0303.returncode != 0, f"expected E0303 for undefined var in check len(): {r_e0303.stdout}"
        codes = [d.get("code") for d in parse_json_lines(r_e0303.stdout)]
        assert "E0303" in codes, f"expected E0303, got {codes}: {r_e0303.stdout}"

        return "9x trap-102 gates + 2x *%/*= overflow gates + 2x INT64_MIN gates + E0303 check-parse gate all sound"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# SECTION 4 — Swarm Deterministic Simulation (spar sim --runs) & CBOM/--strict-pqc
# =============================================================================

def test_swarm_sim_runs_flags_and_view():
    td = tempfile.mkdtemp(prefix="spar_h_sim_")
    try:
        # 1. spar sim --runs=25 --seed=100 --fault-rate=250 --sandbox + SPAR_SIM_SEED precedence + arg_count==1
        p_ok = write_src(td, "sim_25.spar", """allow stdout
allow clock
allow env
run {
    if sim_fault_bps() != 250 { exit(10) }
    if arg_count() != 1 { exit(11) }
    s = sim_seed()
    if (s < 100) or (s > 124) { exit(12) }
    r = sim_rand()
    if r < 0 { exit(13) }
}
""")
        env_override = dict(os.environ)
        env_override["SPAR_SIM_SEED"] = "999999"
        r_ok = run_cmd(
            [SPAR_BIN, "sim", "--runs=25", "--seed=100", "--fault-rate=250", "--sandbox", p_ok],
            env=env_override,
        )
        assert r_ok.returncode == 0, f"sim --runs=25 failed (rc={r_ok.returncode}): {r_ok.stdout}{r_ok.stderr}"
        assert "OK spar sim: 25/25 runs passed (seeds 100..124)" in r_ok.stdout, r_ok.stdout

        # 2. Failing negative seed --seed=-5 --runs=5 -> non-zero exit + exact replay hint + replay works
        p_fail = write_src(td, "sim_neg_fail.spar", """allow stdout
run {
    s = sim_seed()
    if s == -3 {
        print("SIM_FAIL_SEED={s}")
        exit(7)
    }
}
""")
        r_fail = run_cmd([SPAR_BIN, "sim", "--seed=-5", "--runs=5", "--fault-rate=150", p_fail])
        assert r_fail.returncode == 7, f"expected exit 7 on seed -3, got {r_fail.returncode}: {r_fail.stdout}"
        expected_hint = (
            f"FAIL spar sim: failed on seed -3 (run 3/5, exit=7) — "
            f"replay with: spar sim --seed=-3 --fault-rate=150 {p_fail}"
        )
        assert expected_hint in r_fail.stdout, f"missing exact replay hint:\nGOT: {r_fail.stdout}\nEXP: {expected_hint}"

        r_replay = run_cmd([SPAR_BIN, "sim", "--seed=-3", "--fault-rate=150", p_fail])
        assert r_replay.returncode == 7 and "SIM_FAIL_SEED=-3" in r_replay.stdout, r_replay.stdout

        # 3. Bad CLI flag validation -> all exit 2
        bad_invocations = [
            ["sim", "--runs=0", p_ok],
            ["sim", "--fault-rate=10001", p_ok],
            ["sim", "--seed=abc", p_ok],
            ["sim", "--runs"],
            ["sim", "--fault-rate"],
            ["sim", "--seed"],
            ["sim", "--view"],
        ]
        for bad_args in bad_invocations:
            rb = run_cmd([SPAR_BIN] + bad_args)
            assert rb.returncode == 2, f"expected exit 2 for {bad_args}, got {rb.returncode}: {rb.stdout}{rb.stderr}"

        # 4. --view=<trace> auto-renders TUI, and missing --view file exits non-zero
        trace_path = os.path.join(td, "sim_flight.spartrace")
        missing_trace = os.path.join(td, "no_such.spartrace")
        p_view = write_src(td, "sim_with_view.spar", f"""allow stdout
allow clock
allow alloc
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write
use std/view allow clock, alloc, fs.read, fs.write

run {{
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(16384)
    sid = view_section_begin(tr, "Horizon Sim Trace")
    t0 = tr.span_start_ns()
    view_md(tr, "Seed verified")
    view_section_end(tr, sid, t0, "Horizon Sim Trace")
    data = tr.finalize()
    _w = trace_save_file("{trace_path}", data) catch e {{ exit(5) }}
}}
""")
        r_view = run_cmd([SPAR_BIN, "sim", "--seed=7", "--runs=2", f"--view={trace_path}", p_view])
        assert r_view.returncode == 0, f"sim --view failed (rc={r_view.returncode}): {r_view.stdout}{r_view.stderr}"
        assert "OK spar sim: 2/2 runs passed (seeds 7..8)" in r_view.stdout, r_view.stdout
        assert "Horizon Sim Trace" in r_view.stdout, f"TUI did not auto-render trace section:\n{r_view.stdout}"

        r_miss_view = run_cmd([SPAR_BIN, "sim", "--seed=7", f"--view={missing_trace}", p_ok])
        assert r_miss_view.returncode != 0, f"missing --view file should exit non-zero: {r_miss_view.stdout}"
        assert "cannot read --view trace file" in (r_miss_view.stdout + r_miss_view.stderr), r_miss_view.stdout

        return "25-run --sandbox swarm sim (SPAR_SIM_SEED precedence, arg_count==1), neg-seed replay, 7x bad-flag exit=2, --view TUI & missing-view error OK"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_cbom_mldsa65_and_strict_pqc():
    td = tempfile.mkdtemp(prefix="spar_h_cbom_")
    try:
        # 1. Pure PQC: ML-DSA-65 + ML-KEM-768 -> passes --strict-pqc, pure-pqc CBOM
        p_pure = write_src(td, "pure_pqc.spar", """allow alloc
use std/crypto allow alloc
run {
    d = bytes_new(32)
    z = bytes_new(32)
    for i in 0..32 {
        bytes_push(d, i)
        bytes_push(z, i + 1)
    }
    ek = bytes_new(1184)
    dk = bytes_new(2400)
    _k1 = ml_kem_768_keygen(d, z, ek, dk)
    pk = bytes_new(1952)
    sk = bytes_new(4032)
    _k2 = ml_dsa_65_keygen(d, pk, sk)
}
""")
        r_p_chk = run_cmd([SPAR_BIN, "check", "--strict-pqc", p_pure])
        assert r_p_chk.returncode == 0, f"pure PQC failed --strict-pqc: {r_p_chk.stdout}{r_p_chk.stderr}"

        r_p_cbom = run_cmd([SPAR_BIN, "inspect", "--cbom", p_pure])
        assert r_p_cbom.returncode == 0, r_p_cbom.stdout + r_p_cbom.stderr
        cb_pure = strict_json_loads(r_p_cbom.stdout)
        assert cb_pure.get("bomFormat") == "CycloneDX" and cb_pure.get("specVersion") == "1.6", cb_pure
        assert cb_pure.get("pqcReady") is True and cb_pure.get("cryptoProfile") == "pure-pqc", cb_pure
        comp_map = {c["name"]: c["cryptoProperties"] for c in cb_pure.get("components", [])}
        assert "ML-DSA-65" in comp_map and comp_map["ML-DSA-65"].get("standard") == "FIPS-204", comp_map
        assert comp_map["ML-DSA-65"].get("quantumResistant") is True, comp_map
        assert "ML-KEM-768" in comp_map and comp_map["ML-KEM-768"].get("standard") == "FIPS-203", comp_map

        # Also verify build --cbom=<path> writes identical CycloneDX 1.6 JSON
        cbom_file = os.path.join(td, "pure.cbom.json")
        build_spar(td, p_pure, extra_flags=[f"--cbom={cbom_file}"])
        cb_disk = strict_json_loads(open(cbom_file, "r", encoding="utf-8").read())
        assert cb_disk.get("pqcReady") is True and cb_disk.get("cryptoProfile") == "pure-pqc", cb_disk

        # 2. Classical RSA alone, ECDSA-P384 alone, and BOTH mixed with ml_dsa_65_sign -> E0408 + pqcReady=false
        classical_cases = [
            ("rsa_only", "RSA", """allow alloc
use std/crypto allow alloc
run {
    b = bytes_new(32)
    for i in 0..32 { bytes_push(b, 1) }
    _ok = rsa_pkcs1v15_verify(b, b, 1, b, b)
}
""", False),
            ("ecdsa_p384_only", "ECDSA-P384", """allow alloc
use std/crypto allow alloc
run {
    b = bytes_new(32)
    for i in 0..32 { bytes_push(b, 1) }
    _ok = ecdsa_p384_verify(b, b, b, b)
}
""", False),
            ("mixed_mldsa_rsa", "RSA", """allow alloc
use std/crypto allow alloc
run {
    b = bytes_new(32)
    for i in 0..32 { bytes_push(b, 1) }
    _s = ml_dsa_65_sign(b, b, b, b) catch e { bytes_new(0) }
    _ok = rsa_pkcs1v15_verify(b, b, 1, b, b)
}
""", True),
            ("mixed_mldsa_p384", "ECDSA-P384", """allow alloc
use std/crypto allow alloc
run {
    b = bytes_new(32)
    for i in 0..32 { bytes_push(b, 1) }
    _s = ml_dsa_65_sign(b, b, b, b) catch e { bytes_new(0) }
    _ok = ecdsa_p384_verify(b, b, b, b)
}
""", True),
        ]

        for label, expected_alg, code, has_mldsa in classical_cases:
            p = write_src(td, f"{label}.spar", code)
            r_strict = run_cmd([SPAR_BIN, "check", "--strict-pqc", "--diag=json", p])
            assert r_strict.returncode != 0, f"{label} should fail --strict-pqc: {r_strict.stdout}"
            codes = [d.get("code") for d in parse_json_lines(r_strict.stdout)]
            assert "E0408" in codes, f"{label} expected E0408, got {codes}: {r_strict.stdout}"

            r_cb = run_cmd([SPAR_BIN, "inspect", "--cbom", p])
            assert r_cb.returncode == 0, r_cb.stdout + r_cb.stderr
            cb = strict_json_loads(r_cb.stdout)
            assert cb.get("bomFormat") == "CycloneDX" and cb.get("specVersion") == "1.6", cb
            assert cb.get("pqcReady") is False, f"{label} expected pqcReady=false: {cb}"
            cmap = {c["name"]: c["cryptoProperties"] for c in cb.get("components", [])}
            assert expected_alg in cmap and cmap[expected_alg].get("quantumResistant") is False, cmap
            if has_mldsa:
                assert "ML-DSA-65" in cmap and cmap["ML-DSA-65"].get("standard") == "FIPS-204", cmap

        return "pure-pqc (ML-DSA-65 FIPS-204 + ML-KEM-768 FIPS-203) OK; RSA & ECDSA-P384 (alone & mixed) E0408 + pqcReady=false"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description="Spar Horizon PQC, Prover, and Swarm Sim Test Suite")
    parser.add_argument("--json-out", default="", help="Optional path to write JSON summary")
    args = parser.parse_args()

    assert os.path.isfile(SPAR_BIN) and os.access(SPAR_BIN, os.X_OK), f"SPAR_BIN not executable: {SPAR_BIN}"

    runner = SuiteRunner()
    t_start = time.perf_counter()

    print("=" * 78)
    print("SECTION 1 — NIST FIPS 204 ML-DSA-65 (std/crypto.spar)")
    print("=" * 78)
    runner.run_test(
        "1.1: Bit-exact FIPS 204 ML-DSA-65 keygen/sign/verify (det & hedged, ctx, normal & --sandbox, SHA-256)",
        "mldsa65",
        test_mldsa65_fips204_keygen_sign_verify,
    )
    runner.run_test(
        "1.2: Adversarial ML-DSA-65 rejections (tamper, ctx=256, hints, aliasing, negative len)",
        "mldsa65",
        test_mldsa65_adversarial_rejections,
    )

    print("\n" + "=" * 78)
    print("SECTION 2 — Opt-In Signed Provenance Manifests (std/provenance.spar)")
    print("=" * 78)
    runner.run_test(
        "2.1: Live --sandbox provenance lifecycle (BLAKE3, ML-DSA-65 & Ed25519, atomic write, require_pqc, uppercase pk)",
        "provenance",
        test_provenance_live_sandbox_lifecycle,
    )
    runner.run_test(
        "2.2: Adversarial provenance & Round-7A regressions (dup/\\u0073ubject, schema, NUL, upper sig, /tmp dir read)",
        "provenance",
        test_provenance_adversarial_and_round7a_regressions,
    )

    print("\n" + "=" * 78)
    print("SECTION 3 — Pure-Spar Static [min, max] Interval Prover & Broadened --prove")
    print("=" * 78)
    runner.run_test(
        "3.1: Sound static proofs, compile-time disproofs (E0605/E0604), & broadened --prove NaN/agent counterexamples",
        "prover",
        test_static_prover_disproofs_and_broadened_prove,
    )
    runner.run_test(
        "3.2: All Round-7B soundness regression gates (9x trap-102, *%/*= overflow, INT64_MIN, E0303 check-parse)",
        "prover",
        test_round7b_prover_soundness_gates,
    )

    print("\n" + "=" * 78)
    print("SECTION 4 — Swarm Deterministic Simulation (spar sim --runs) & ML-DSA-65 CBOM / --strict-pqc")
    print("=" * 78)
    runner.run_test(
        "4.1: spar sim --runs=25 --sandbox (fault_bps, arg_count, SPAR_SIM_SEED), neg-seed replay, bad flags, --view",
        "sim_cbom",
        test_swarm_sim_runs_flags_and_view,
    )
    runner.run_test(
        "4.2: CycloneDX 1.6 --cbom & --strict-pqc (E0408) for ML-DSA-65, ML-KEM-768, RSA, & ECDSA-P384",
        "sim_cbom",
        test_cbom_mldsa65_and_strict_pqc,
    )

    elapsed = round(time.perf_counter() - t_start, 2)
    print("\n" + "=" * 78)
    print(
        f"SUMMARY: passed={runner.passed}  failed={runner.failed}  "
        f"total={len(runner.cases)}  elapsed={elapsed:.2f}s"
    )
    print("=" * 78)

    if args.json_out:
        payload = {
            "suite": "horizon_pqc_prover_sim",
            "passed": runner.passed,
            "failed": runner.failed,
            "elapsed_s": elapsed,
            "cases": runner.cases,
        }
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")

    sys.exit(0 if runner.failed == 0 else 1)


if __name__ == "__main__":
    main()
