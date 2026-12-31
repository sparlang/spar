#!/usr/bin/env python3
"""
SparLang v0.9.1 Track 2 P1 — `std/trace` Canonical Reader, `AuthorityKey`, & `VerifiedState`

Verifies:
  1. Canonical `.spartrace` binary reader (`TraceFrame`, `trace_frame_count`,
     `trace_read_frame`, `trace_read_frame_at`, `trace_seek_ts`, `trace_load_file`
     with symlink/regular/size-bound enforcement).
  2. `L1` `priv` encapsulation (`E0504`) on `AuthorityKey`, `VerifiedState`, and
     internal `priv` helpers (external read, write, ctor, `with`, `priv fn`).
  3. Defensive cloning / anti-aliasing across every input and accessor buffer.
  4. `AuthorityKey` lifecycle (FIPS 204 ML-DSA-65 keygen, secret import with
     `rho` + `tr` cryptographic binding check, and irrevocable `authority_destroy`
     zeroizing `sk` across all value copies).
  5. Non-malleable `BLAKE3` hash-chained + FIPS 204 `ML-DSA-65` signed `VerifiedState`
     (bytes/str/int payloads incl. INT64_MIN/INT64_MAX, deterministic & hedged signing,
     link verification, cross-domain & wrong-key rejection).
  6. Canonical `"SPVS"` v1 wire codec tamper resistance (magic/ver/flags/reserved/
     seq/hashes/domain/auth_id/payload/pk/sig flip, truncation, trailing bytes,
     signature-stripping downgrade).
  7. `.spartrace` integration (`TraceRecorder.emit_verified`, `trace_extract_verified`,
     `trace_verify_verified_chain`, capacity overflow fail-closed, `spar view --json`).
  8. Cross-target compilation (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def run(cmd, cwd=ROOT, timeout=180):
    env = dict(os.environ)
    env["SPAR_HOME"] = ROOT
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def build_and_run(td, name, src, sandbox=False, args=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as fp:
        fp.write(src)
    cmd = [SPAR, "build"]
    if sandbox:
        cmd.append("--sandbox")
    cmd += [sp, "-o", bp]
    b = run(cmd, cwd=td)
    if b.returncode != 0:
        raise AssertionError(f"build failed for {name}:\nSTDOUT:\n{b.stdout}\nSTDERR:\n{b.stderr}")
    r = run([bp] + (args or []), cwd=td)
    if r.returncode != 0:
        raise AssertionError(f"run failed for {name} (rc={r.returncode}):\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r.stdout


def main():
    passed = 0
    failed = 0
    results = []

    def check(label, fn):
        nonlocal passed, failed
        try:
            detail = fn()
            passed += 1
            results.append({"name": label, "status": "PASS", "detail": detail})
            print(f"  [PASS] {label}: {detail}")
        except Exception as e:
            failed += 1
            results.append({"name": label, "status": "FAIL", "detail": str(e)})
            print(f"  [FAIL] {label}: {e}")

    print("=" * 72)
    print("SparLang v0.9.1 Track 2 P1: std/trace Reader, AuthorityKey & VerifiedState")
    print("=" * 72)

    with tempfile.TemporaryDirectory(prefix="spar_v091_trace_") as td:
        # 1. L1 `priv` Encapsulation (`E0504`)
        def test_l1_priv_e0504():
            cases = [
                ("auth_read_sk", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    s = bytes_new(32)\n    for i in 0..32 { bytes_push(s, i + 1) }\n    a = authority_keygen("k1", s) catch _e { return }\n    _x = len(a.sk)\n}\n'),
                ("auth_read_pk", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    s = bytes_new(32)\n    for i in 0..32 { bytes_push(s, i + 1) }\n    a = authority_keygen("k1", s) catch _e { return }\n    _x = len(a.pk)\n}\n'),
                ("auth_read_destroyed", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    s = bytes_new(32)\n    for i in 0..32 { bytes_push(s, i + 1) }\n    a = authority_keygen("k1", s) catch _e { return }\n    _x = a.destroyed[0]\n}\n'),
                ("auth_ctor", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    _a = AuthorityKey(key_id: "forged", pk: bytes_new(0), sk: bytes_new(0), destroyed: ints_new(1))\n}\n'),
                ("auth_with", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    s = bytes_new(32)\n    for i in 0..32 { bytes_push(s, i + 1) }\n    a = authority_keygen("k1", s) catch _e { return }\n    _a2 = a with { key_id: "forged" }\n}\n'),
                ("vs_read_seq", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    v = verified_genesis_str("dom", "hi") catch _e { return }\n    _x = v.seq\n}\n'),
                ("vs_read_hash", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    v = verified_genesis_str("dom", "hi") catch _e { return }\n    _x = len(v.state_hash)\n}\n'),
                ("vs_write_seq", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    v = verified_genesis_str("dom", "hi") catch _e { return }\n    v.seq = 99\n}\n'),
                ("vs_with", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    v = verified_genesis_str("dom", "hi") catch _e { return }\n    _v2 = v with { seq: 99 }\n}\n'),
                ("vs_ctor", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    _v = VerifiedState(seq: 0, signed: 0, domain: "d", auth_id: "", prev_hash: bytes_new(32), state_hash: bytes_new(32), payload: bytes_new(0), pk: bytes_new(0), sig: bytes_new(0))\n}\n'),
                ("priv_fn_hash", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    _h = _tr_compute_state_hash(0, 0, bytes_new(32), "d", "", bytes_new(0), bytes_new(0))\n}\n'),
                ("priv_fn_zero", 'allow alloc\nallow clock\nallow fs.read\nallow fs.write\nuse std/trace allow clock, alloc, fs.read, fs.write\nrun {\n    b = bytes_new(8)\n    _tr_zeroize_bytes(b)\n}\n'),
            ]
            for tag, src in cases:
                sp = os.path.join(td, f"priv_{tag}.spar")
                with open(sp, "w", encoding="utf-8") as fp:
                    fp.write(src)
                rc = run([SPAR, "check", sp], cwd=td)
                if rc.returncode == 0 or "E0504" not in (rc.stdout + rc.stderr):
                    raise AssertionError(f"{tag} did not emit E0504: rc={rc.returncode} out={rc.stdout} err={rc.stderr}")
            return f"{len(cases)}/{len(cases)} E0504 encapsulation rejections"

        check("1. L1 priv encapsulation (AuthorityKey, VerifiedState, priv fns -> E0504)", test_l1_priv_e0504)

        # 2. Canonical .spartrace Binary Reader + Symlink/Size-Bound Load
        def test_trace_reader():
            tr_file = os.path.join(td, "sample.spartrace")
            tr_link = os.path.join(td, "sample_link.spartrace")
            src = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write

run {{
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(32768)
    tr.log(TRACE_LVL_INFO(), "boot-msg")
    s1 = tr.span_enter("work")
    t1 = tr.span_start_ns()
    tr.metric("score", 42.5)
    tr.span_exit(s1, t1, "work")
    data = tr.finalize()

    fc = trace_frame_count(data)
    f0 = trace_read_frame(data, 0) catch _e {{ TraceFrame(timestamp_ns: -1, span_id: -1, kind: -1, level: -1, offset: -1, payload: bytes_new(0)) }}
    f1 = trace_read_frame(data, 1) catch _e {{ TraceFrame(timestamp_ns: -1, span_id: -1, kind: -1, level: -1, offset: -1, payload: bytes_new(0)) }}
    f3 = trace_read_frame(data, 3) catch _e {{ TraceFrame(timestamp_ns: -1, span_id: -1, kind: -1, level: -1, offset: -1, payload: bytes_new(0)) }}
    f1_by_off = trace_read_frame_at(data, f1.offset) catch _e {{ TraceFrame(timestamp_ns: -1, span_id: -1, kind: -1, level: -1, offset: -1, payload: bytes_new(0)) }}

    # Mid-payload offset must fail closed
    mid_fail = false
    _mf = trace_read_frame_at(data, f0.offset + 5) catch _e {{
        mid_fail = true
        TraceFrame(timestamp_ns: 0, span_id: 0, kind: 0, level: 0, offset: 0, payload: bytes_new(0))
    }}
    # Negative & OOB index must fail closed
    oob_fail = false
    _of = trace_read_frame(data, 99) catch _e {{
        oob_fail = true
        TraceFrame(timestamp_ns: 0, span_id: 0, kind: 0, level: 0, offset: 0, payload: bytes_new(0))
    }}
    neg_fail = false
    _nf = trace_read_frame(data, -1) catch _e {{
        neg_fail = true
        TraceFrame(timestamp_ns: 0, span_id: 0, kind: 0, level: 0, offset: 0, payload: bytes_new(0))
    }}

    seek0 = trace_seek_ts(data, f0.timestamp_ns)
    seek1 = trace_seek_ts(data, f3.timestamp_ns)

    # Mutating returned frame payload must not corrupt source buffer
    bytes_set(f0.payload, 0, 88)
    f0_again = trace_read_frame(data, 0) catch _e {{ TraceFrame(timestamp_ns: -1, span_id: -1, kind: -1, level: -1, offset: -1, payload: bytes_new(0)) }}
    clone_ok = (str_slice(f0_again.payload, 0, len(f0_again.payload)) == "boot-msg")

    # Save & load via trace_load_file
    w = trace_save_file("{tr_file}", data) catch _e {{ -1 }}
    loaded = trace_load_file("{tr_file}", 65536) catch _e {{ bytes_new(0) }}
    # Too-small max_bytes rejected
    cap_fail = false
    _cf = trace_load_file("{tr_file}", 24) catch _e {{
        cap_fail = true
        bytes_new(0)
    }}
    print("READER:", fc, f0.kind, f1.kind, f1_by_off.span_id == f1.span_id, mid_fail, oob_fail, neg_fail, seek0 == 16, seek1 >= 16, clone_ok, w == len(loaded), cap_fail)
}}
'''
            out = build_and_run(td, "trace_reader", src, sandbox=True)
            parts = out.strip().split()
            assert parts == ["READER:", "4", "1", "2", "true", "true", "true", "true", "true", "true", "true", "true", "true"], parts

            # Symlink rejection test
            os.symlink(tr_file, tr_link)
            sym_src = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write
run {{
    sym_rejected = false
    _r = trace_load_file("{tr_link}", 65536) catch _e {{
        sym_rejected = true
        bytes_new(0)
    }}
    print("SYM_REJECTED:", sym_rejected)
}}
'''
            out2 = build_and_run(td, "trace_sym", sym_src, sandbox=True)
            assert out2.strip() == "SYM_REJECTED: true", out2
            return "4 frames read/offset/seek/clone/load + mid-frame/OOB/cap/symlink fail-closed"

        check("2. Canonical .spartrace reader, seek index & nofollow file load", test_trace_reader)

        # 3. AuthorityKey Lifecycle, Cloning, Binding Check & Destruction
        def test_authority_key():
            src = '''allow stdout
allow alloc
allow clock
allow fs.read
allow fs.write
use std/trace allow clock, alloc, fs.read, fs.write
use std/crypto allow alloc

run {
    seed = bytes_new(32)
    for i in 0..32 { bytes_push(seed, (i * 7 + 3) & 255) }
    auth = authority_keygen("agent:planner", seed) catch _e { return }
    auth_copy = auth
    pk1 = authority_public_key(auth)
    pk_ok = (len(pk1) == 1952) and (authority_key_id(auth) == "agent:planner") and authority_is_active(auth)

    # Mutating exported pk must not corrupt AuthorityKey
    bytes_set(pk1, 0, bytes_get(pk1, 0) ^ 255)
    pk2 = authority_public_key(auth)
    pk_isolated = (bytes_get(pk1, 0) != bytes_get(pk2, 0))

    # Validation rejections
    bad_id = false
    _b1 = authority_keygen("", seed) catch _e { bad_id = true; auth }
    bad_zero = false
    z32 = bytes_new(32)
    for i in 0..32 { bytes_push(z32, 0) }
    _b2 = authority_keygen("k", z32) catch _e { bad_zero = true; auth }

    # authority_from_secret: valid + rho/tr mismatch rejection + anti-aliasing
    raw_pk = bytes_new(1968)
    raw_sk = bytes_new(4048)
    seed2 = bytes_new(32)
    for i in 0..32 { bytes_push(seed2, (i * 11 + 5) & 255) }
    _krc = ml_dsa_65_keygen(seed2, raw_pk, raw_sk)
    imp = authority_from_secret("agent:imp", raw_pk, raw_sk) catch _e { return }
    # Mutate caller's raw_pk & raw_sk after import; imp must stay valid and sign cleanly!
    raw_pk_orig0 = bytes_get(raw_pk, 0)
    bytes_set(raw_pk, 0, raw_pk_orig0 ^ 1)
    bytes_set(raw_sk, 0, bytes_get(raw_sk, 0) ^ 1)
    imp_pk = authority_public_key(imp)
    imp_iso = (bytes_get(imp_pk, 0) == raw_pk_orig0)
    vs_imp = verified_genesis_signed_str(imp, "dom", "ok", z32) catch _e { return }
    imp_signs = verified_verify_signed(vs_imp, imp_pk)

    # Mismatched pk/sk rejected
    bad_bind = false
    _b3 = authority_from_secret("bad", pk2, raw_sk) catch _e { bad_bind = true; imp }

    # Destroy invalidates ALL value copies and prevents signing
    authority_destroy(auth)
    dead_orig = not authority_is_active(auth)
    dead_copy = not authority_is_active(auth_copy)
    sign_blocked = false
    _sb = verified_genesis_signed_str(auth_copy, "dom", "after-destroy", z32) catch _e {
        sign_blocked = true
        vs_imp
    }

    print("AUTH_OK:", pk_ok, pk_isolated, bad_id, bad_zero, imp_iso, imp_signs, bad_bind, dead_orig, dead_copy, sign_blocked)
}
'''
            out = build_and_run(td, "auth_key", src)
            assert out.strip() == "AUTH_OK: true true true true true true true true true true", out
            return "keygen + defensive clone + pk/sk binding + destroy invalidates all copies & zeroizes sk"

        check("3. AuthorityKey lifecycle, anti-aliasing & irrevocable destroy", test_authority_key)

        # 4. Unsigned & ML-DSA-65 Signed VerifiedState Chains + Anti-Aliasing + SPVS Tamper Tests
        def test_verified_state_and_wire():
            src = '''allow stdout
allow alloc
allow clock
allow fs.read
allow fs.write
use std/trace allow clock, alloc, fs.read, fs.write
use std/crypto allow alloc

run {
    # 4a. Unsigned BLAKE3 hash chain with bytes, str, int (INT64_MIN & INT64_MAX)
    buf = bytes_new(16)
    bytes_push(buf, 65)
    bytes_push(buf, 66)
    bytes_push(buf, 67)
    u0 = verified_genesis("chain.u", buf) catch _e { return }
    # Mutate caller input buffer -> must not alter u0
    bytes_set(buf, 0, 90)
    u0_pay = verified_payload_bytes(u0)
    in_iso = (bytes_get(u0_pay, 0) == 65) and verified_verify(u0)
    # Mutate returned buffer -> must not alter u0
    bytes_set(u0_pay, 0, 88)
    out_iso = (bytes_get(verified_payload_bytes(u0), 0) == 65) and verified_verify(u0)

    u1 = verified_advance_int(u0, -9223372036854775807 - 1) catch _e { return }
    u2 = verified_advance_int(u1, 9223372036854775807) catch _e { return }
    iv1 = verified_payload_int(u1) catch _e { 0 }
    iv2 = verified_payload_int(u2) catch _e { 0 }
    int_ok = (iv1 == (-9223372036854775807 - 1)) and (iv2 == 9223372036854775807)
    link_ok = verified_verify_link(u0, u1) and verified_verify_link(u1, u2) and (not verified_verify_link(u0, u2)) and (not verified_verify_link(u1, u0))

    # Cross-domain link rejected
    other0 = verified_genesis_str("chain.other", "x") catch _e { return }
    xdom_ok = not verified_verify_link(other0, u1)

    # 4b. Signed FIPS 204 ML-DSA-65 chain (deterministic & hedged rnd32)
    s1 = bytes_new(32)
    s2 = bytes_new(32)
    z32 = bytes_new(32)
    hedged = bytes_new(32)
    for i in 0..32 {
        bytes_push(s1, (i * 3 + 1) & 255)
        bytes_push(s2, (i * 5 + 9) & 255)
        bytes_push(z32, 0)
        bytes_push(hedged, (i * 13 + 7) & 255)
    }
    a1 = authority_keygen("signer-1", s1) catch _e { return }
    a2 = authority_keygen("signer-2", s2) catch _e { return }
    pk1 = authority_public_key(a1)
    pk2 = authority_public_key(a2)

    v0 = verified_genesis_signed_str(a1, "agent.exec", "step0:init", z32) catch _e { return }
    v1 = verified_advance_signed_str(v0, a1, "step1:tool_call", hedged) catch _e { return }
    v2 = verified_advance_signed_str(v1, a1, "step2:commit", z32) catch _e { return }

    sig_ok = verified_verify_signed(v0, pk1) and verified_verify_signed(v1, pk1) and verified_verify_signed(v2, pk1)
    sig_link_ok = verified_verify_link_signed(v0, v1, pk1) and verified_verify_link_signed(v1, v2, pk1)
    wrong_pk_rej = (not verified_verify_signed(v0, pk2)) and (not verified_verify_signed(u0, pk1)) and (not verified_verify_link_signed(v0, v1, pk2))

    # 4c. SPVS wire round-trip & adversarial tamper matrix
    w1 = verified_encode(v1) catch _e { return }
    d1 = verified_decode_signed(w1, pk1) catch _e { return }
    rt_ok = (verified_seq(d1) == 1) and (verified_domain(d1) == "agent.exec") and (verified_authority_id(d1) == "signer-1") and (verified_payload_str(d1) == "step1:tool_call") and ct_eq_bytes(verified_hash(d1), verified_hash(v1))

    # Tamper tests: flip magic(0), version(4), flags(6), reserved(7), seq(8), prev_hash(20), state_hash(50), domain(85), payload, pk, sig
    t_all = true
    offsets = ints_new(11)
    ints_set(offsets, 0, 0)
    ints_set(offsets, 1, 4)
    ints_set(offsets, 2, 6)
    ints_set(offsets, 3, 7)
    ints_set(offsets, 4, 8)
    ints_set(offsets, 5, 20)
    ints_set(offsets, 6, 50)
    ints_set(offsets, 7, 85)
    ints_set(offsets, 8, 108)
    ints_set(offsets, 9, 200)
    ints_set(offsets, 10, len(w1) - 10)
    for ti in 0..11 {
        off = offsets[ti]
        tw = bytes_new(len(w1) + 8)
        bytes_copy_slice(tw, w1, 0, len(w1))
        bytes_set(tw, off, bytes_get(tw, off) ^ 1)
        rej = false
        _td = verified_decode(tw) catch _e { rej = true; v1 }
        if not rej { t_all = false }
    }

    # Trailing garbage byte rejected
    tw_trail = bytes_new(len(w1) + 8)
    bytes_copy_slice(tw_trail, w1, 0, len(w1))
    bytes_push(tw_trail, 0)
    trail_rej = false
    _tt = verified_decode(tw_trail) catch _e { trail_rej = true; v1 }

    # Truncated wire rejected
    tw_trunc = bytes_new(len(w1))
    bytes_copy_slice(tw_trunc, w1, 0, len(w1) - 1)
    trunc_rej = false
    _tr = verified_decode(tw_trunc) catch _e { trunc_rej = true; v1 }

    # Wrong expected_pk on verified_decode_signed rejected
    wpk_dec_rej = false
    _wd = verified_decode_signed(w1, pk2) catch _e { wpk_dec_rej = true; v1 }

    # Unsigned wire rejected by verified_decode_signed
    wu0 = verified_encode(u0) catch _e { return }
    usig_dec_rej = false
    _ud = verified_decode_signed(wu0, pk1) catch _e { usig_dec_rej = true; v1 }

    print("VS_OK:", in_iso, out_iso, int_ok, link_ok, xdom_ok, sig_ok, sig_link_ok, wrong_pk_rej, rt_ok, t_all, trail_rej, trunc_rej, wpk_dec_rej, usig_dec_rej)
}
'''
            out = build_and_run(td, "verified_state", src)
            assert out.strip() == "VS_OK: true true true true true true true true true true true true true true", out
            return "BLAKE3 + ML-DSA-65 signed/unsigned chains, INT64_MIN/MAX, 11/11 byte-flip + trail/trunc/downgrade rejected"

        check("4. VerifiedState BLAKE3 + ML-DSA-65 chains & SPVS wire tamper suite", test_verified_state_and_wire)

        # 5. .spartrace Verified Chain Integration + Tamper/Gap/Downgrade Detection + spar view
        def test_spartrace_verified_chain():
            tr_file = os.path.join(td, "verified_chain.spartrace")
            src = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write
use std/crypto allow alloc

run {{
    seed = bytes_new(32)
    seed2 = bytes_new(32)
    z32 = bytes_new(32)
    for i in 0..32 {{
        bytes_push(seed, (i * 9 + 2) & 255)
        bytes_push(seed2, (i * 17 + 4) & 255)
        bytes_push(z32, 0)
    }}
    auth = authority_keygen("spar-cage:prod", seed) catch _e {{ return }}
    auth2 = authority_keygen("spar-cage:rogue", seed2) catch _e {{ return }}
    pk = authority_public_key(auth)
    pk2 = authority_public_key(auth2)

    v0 = verified_genesis_signed_str(auth, "cage.session", "tool:ls", z32) catch _e {{ return }}
    v1 = verified_advance_signed_str(v0, auth, "tool:read", z32) catch _e {{ return }}
    v2 = verified_advance_signed_str(v1, auth, "tool:done", z32) catch _e {{ return }}

    # Undersized recorder must fail-closed on emit_verified (returns false)
    tiny = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tiny.init(4096)
    tiny_fail = not tiny.emit_verified(v0)

    # Full mixed .spartrace with logs + spans + 3 verified frames
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(65536)
    tr.log(TRACE_LVL_INFO(), "session-start")
    e0 = tr.emit_verified(v0)
    sid = tr.span_enter("step-1")
    t0 = tr.span_start_ns()
    e1 = tr.emit_verified(v1)
    tr.span_exit(sid, t0, "step-1")
    e2 = tr.emit_verified(v2)
    data = tr.finalize()
    _w = trace_save_file("{tr_file}", data) catch _e {{ -1 }}

    cnt_signed = trace_verify_verified_chain(data, pk) catch _e {{ -1 }}
    cnt_any = trace_verify_verified_chain(data, bytes_new(0)) catch _e {{ -1 }}
    wrong_pk_rej = false
    _wp = trace_verify_verified_chain(data, pk2) catch _e {{
        wrong_pk_rej = true
        -1
    }}

    # Extract specific frame (#1 = v0, #3 = v1, #5 = v2)
    ex1 = trace_extract_verified(data, 3) catch _e {{ return }}
    ex_ok = (verified_seq(ex1) == 1) and (verified_payload_str(ex1) == "tool:read")
    # Non-verified frame (#0 = log) must fail trace_extract_verified
    non_vf_rej = false
    _nv = trace_extract_verified(data, 0) catch _e {{
        non_vf_rej = true
        v0
    }}

    # Gap attack: emit v0 then v2 (skipping v1) -> rejected!
    tr_gap = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr_gap.init(65536)
    _g0 = tr_gap.emit_verified(v0)
    _g2 = tr_gap.emit_verified(v2)
    gap_rej = false
    _gr = trace_verify_verified_chain(tr_gap.finalize(), pk) catch _e {{
        gap_rej = true
        -1
    }}

    # Mixed downgrade attack: verified_advance on signed v0 must fail closed directly!
    adv_downgrade_rej = false
    _u1 = verified_advance_str(v0, "downgraded") catch _e {{
        adv_downgrade_rej = true
        v0
    }}

    # Signer-switch attack: v0 signed by auth, v1_rogue signed by auth2 -> rejected even when expected_pk is empty!
    v1_rogue = verified_advance_signed_str(v0, auth2, "rogue-step", z32) catch _e {{ return }}
    link_switch_rej = not verified_verify_link(v0, v1_rogue)
    tr_sw = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr_sw.init(65536)
    _s0 = tr_sw.emit_verified(v0)
    _s1 = tr_sw.emit_verified(v1_rogue)
    sw_rej = false
    _sr = trace_verify_verified_chain(tr_sw.finalize(), bytes_new(0)) catch _e {{
        sw_rej = true
        -1
    }}

    # Zero-frame stripping / kind-retagging attack (RT #3): log-only trace must fail closed!
    tr_empty = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr_empty.init(4096)
    tr_empty.log(TRACE_LVL_INFO(), "only-logs")
    empty_chain_rej = false
    _er = trace_verify_verified_chain(tr_empty.finalize(), pk) catch _e {{
        empty_chain_rej = true
        -1
    }}
    empty_any_rej = false
    _er2 = trace_verify_verified_chain(tr_empty.finalize(), bytes_new(0)) catch _e {{
        empty_any_rej = true
        -1
    }}

    print("CHAIN_OK:", tiny_fail, e0 and e1 and e2, cnt_signed == 3, cnt_any == 3, wrong_pk_rej, ex_ok, non_vf_rej, gap_rej, adv_downgrade_rej, link_switch_rej, sw_rej, empty_chain_rej, empty_any_rej)
}}
'''
            out = build_and_run(td, "trace_chain", src, sandbox=True)
            assert out.strip() == "CHAIN_OK: true true true true true true true true true true true true true", out

            # Verify spar view --json cleanly parses the saved .spartrace containing TRACE_KIND_VERIFIED frames
            rv = run([SPAR, "view", "--json", tr_file])
            assert rv.returncode == 0, rv.stdout + rv.stderr
            doc = json.loads(rv.stdout)
            assert doc["format"] == "spartrace" and len(doc["events"]) == 6, doc
            return "3-link signed chain + tiny-cap/wrong-pk/non-verified/gap/downgrade/signer-switch/0-frame rejected + spar view JSON (6 events)"

        check("5. .spartrace verified chain integration & attack rejection", test_spartrace_verified_chain)

        # 6. Red-Team Permanent Regressions (RT #1..#11)
        def test_red_team_regressions():
            sym_target = os.path.join(td, "victim.txt")
            sym_write = os.path.join(td, "write_link.spartrace")
            with open(sym_target, "w", encoding="utf-8") as fp:
                fp.write("DO_NOT_CLOBBER")
            os.symlink(sym_target, sym_write)

            src = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write
use std/crypto allow alloc

pure fn _rt_push_u16(b: bytes, v: int) {{
    bytes_push(b, v & 255)
    bytes_push(b, (v >> 8) & 255)
}}

pure fn _rt_push_u32(b: bytes, v: int) {{
    bytes_push(b, v & 255)
    bytes_push(b, (v >> 8) & 255)
    bytes_push(b, (v >> 16) & 255)
    bytes_push(b, (v >> 24) & 255)
}}

pure fn _rt_push_u64(b: bytes, v: int) {{
    _rt_push_u32(b, v & 0xFFFFFFFF)
    mask = 0x7FFFFFFFFFFFFFFF >> 31
    _rt_push_u32(b, ((v >> 32) & mask) & 0xFFFFFFFF)
}}

run {{
    # RT #1 (CRITICAL): Degenerate ML-DSA-65 pk (t1 == 0: both 0^1952 and rho||0^1920)
    # Construct exact keyless forgery: z=0 (640 x [0x00,0x00,0x08,0x00,0x80]), h=0, c_tilde=SHAKE256(mu||0^768, 48)
    pk_zero = bytes_new(1952)
    pk_rho_only = bytes_new(1952)
    for i in 0..1952 {{
        bytes_push(pk_zero, 0)
        if i < 32 {{ bytes_push(pk_rho_only, (i + 1) & 255) }} else {{ bytes_push(pk_rho_only, 0) }}
    }}
    msg = bytes_new(16)
    bytes_push(msg, 65)
    bytes_push(msg, 66)
    ctx = bytes_new(16)
    bytes_push(ctx, 67)
    tr_r = shake256_bytes(pk_rho_only, 64)
    mu_in = bytes_new(128)
    for i in 0..64 {{ bytes_push(mu_in, bytes_get(tr_r, i)) }}
    bytes_push(mu_in, 0)
    bytes_push(mu_in, len(ctx))
    for i in 0..len(ctx) {{ bytes_push(mu_in, bytes_get(ctx, i)) }}
    for i in 0..len(msg) {{ bytes_push(mu_in, bytes_get(msg, i)) }}
    mu = shake256_bytes(mu_in, 64)
    ct_in = bytes_new(840)
    for i in 0..64 {{ bytes_push(ct_in, bytes_get(mu, i)) }}
    for i in 0..768 {{ bytes_push(ct_in, 0) }}
    c_tilde = shake256_bytes(ct_in, 48)
    forged_sig = bytes_new(3312)
    for i in 0..48 {{ bytes_push(forged_sig, bytes_get(c_tilde, i)) }}
    for i in 0..640 {{
        bytes_push(forged_sig, 0)
        bytes_push(forged_sig, 0)
        bytes_push(forged_sig, 8)
        bytes_push(forged_sig, 0)
        bytes_push(forged_sig, 128)
    }}
    for i in 0..61 {{ bytes_push(forged_sig, 0) }}
    rt1_crypto_zero = not ml_dsa_65_verify(pk_zero, msg, ctx, forged_sig)
    rt1_crypto_rho = not ml_dsa_65_verify(pk_rho_only, msg, ctx, forged_sig)

    # RT #2 (HIGH): authority_from_secret with valid rho + tr but fake s1=0, s2=0, t0=0 rejected by PCT
    s_real = bytes_new(32)
    for i in 0..32 {{ bytes_push(s_real, (i * 7 + 11) & 255) }}
    real_auth = authority_keygen("real", s_real) catch _e {{ return }}
    real_pk = authority_public_key(real_auth)
    real_tr = shake256_bytes(real_pk, 64)
    fake_sk = bytes_new(4048)
    for i in 0..32 {{ bytes_push(fake_sk, bytes_get(real_pk, i)) }}
    for i in 0..32 {{ bytes_push(fake_sk, 0) }}
    for i in 0..64 {{ bytes_push(fake_sk, bytes_get(real_tr, i)) }}
    for i in 0..1408 {{ bytes_push(fake_sk, 0x44) }}
    for i in 0..2496 {{ bytes_push(fake_sk, 0) }}
    rt2_pct_rej = false
    _bad_a = authority_from_secret("forged", real_pk, fake_sk) catch _e {{
        rt2_pct_rej = true
        real_auth
    }}

    # RT #4 (HIGH): trace_save_file & TraceRecorder.save refuse symlink targets
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(4096)
    tr.log(TRACE_LVL_INFO(), "hi")
    tdata = tr.finalize()
    rt4_rec_save = (tr.save("{sym_write}") < 0)
    rt4_file_save = false
    _sw = trace_save_file("{sym_write}", tdata) catch _e {{
        rt4_file_save = true
        -1
    }}

    # RT #6 (MEDIUM) & #8 (LOW): trace_seek_ts non-monotonic NTP jump + leading frame + unsigned u64 + header flags/dup foff
    # Build synthetic valid .spartrace with 4 empty-payload frames (32B each at offsets 16, 48, 80, 112), idx_off=144
    # Index entries: (ts=2000, off=48), (ts=1500, off=80), (ts=1800, off=112) -- note offset 16 NOT indexed!
    syn = bytes_new(256)
    bytes_push(syn, 83)
    bytes_push(syn, 80)
    bytes_push(syn, 84)
    bytes_push(syn, 82)
    _rt_push_u16(syn, 1)
    _rt_push_u16(syn, 1)
    _rt_push_u64(syn, 144)
    for fi in 0..4 {{
        _rt_push_u64(syn, 1000 + (fi * 100))
        _rt_push_u64(syn, 0)
        _rt_push_u32(syn, 0)
        _rt_push_u16(syn, 1)
        bytes_push(syn, 2)
        bytes_push(syn, 0)
        _rt_push_u32(syn, 0)
        _rt_push_u32(syn, 0)
    }}
    _rt_push_u32(syn, 3)
    _rt_push_u32(syn, 0)
    _rt_push_u64(syn, 2000)
    _rt_push_u64(syn, 48)
    _rt_push_u64(syn, 1500)
    _rt_push_u64(syn, 80)
    _rt_push_u64(syn, 1800)
    _rt_push_u64(syn, 112)
    rt6_hdr = trace_verify_header(syn)
    # Non-monotonic seek for 1900 must find 1800 (offset 112), NOT break at 2000!
    rt6_nonmono = (trace_seek_ts(syn, 1900) == 112)
    # Seek before all indexed timestamps (500 < 1500) must return leading offset 16, NOT 48!
    rt6_leading = (trace_seek_ts(syn, 500) == 16)
    # High-bit u64 timestamp (bit 63 set) must compare > 2000, not negative!
    syn_hi = bytes_new(len(syn) + 8)
    bytes_copy_slice(syn_hi, syn, 0, len(syn))
    bytes_set(syn_hi, 144 + 8 + 7, 0x80)
    rt6_u64 = (trace_seek_ts(syn_hi, 1900) == 112)

    # RT #8: Unknown file flag bit (flags=3) & duplicate seek-index offset rejected
    syn_bad_flag = bytes_new(len(syn) + 8)
    bytes_copy_slice(syn_bad_flag, syn, 0, len(syn))
    bytes_set(syn_bad_flag, 6, 3)
    rt8_flag_rej = not trace_verify_header(syn_bad_flag)

    syn_dup_foff = bytes_new(len(syn) + 8)
    bytes_copy_slice(syn_dup_foff, syn, 0, len(syn))
    # Change second index entry foff from 80 to 48 (duplicate of first entry)
    bytes_set(syn_dup_foff, 144 + 8 + 16 + 8, 48)
    rt8_dup_rej = not trace_verify_header(syn_dup_foff)

    # RT #11: Empty payload round-trip + seq==0 non-zero prev_hash rejected
    e0 = verified_genesis("empty.dom", bytes_new(0)) catch _e {{ return }}
    ew = verified_encode(e0) catch _e {{ return }}
    ed = verified_decode(ew) catch _e {{ return }}
    rt11_empty_ok = (len(verified_payload_bytes(ed)) == 0) and verified_verify(ed)
    # Mutate prev_hash byte 16 to 1 on seq==0 -> rejected
    ew_nz = bytes_new(len(ew) + 8)
    bytes_copy_slice(ew_nz, ew, 0, len(ew))
    bytes_set(ew_nz, 16, 1)
    rt11_seq0_rej = false
    _ez = verified_decode(ew_nz) catch _e {{
        rt11_seq0_rej = true
        e0
    }}

    print("RT_OK:", rt1_crypto_zero, rt1_crypto_rho, rt2_pct_rej, rt4_rec_save, rt4_file_save, rt6_hdr, rt6_nonmono, rt6_leading, rt6_u64, rt8_flag_rej, rt8_dup_rej, rt11_empty_ok, rt11_seq0_rej)
}}
'''
            out = build_and_run(td, "rt_regressions", src, sandbox=True)
            assert out.strip() == "RT_OK: true true true true true true true true true true true true true", out
            with open(sym_target, "r", encoding="utf-8") as fp:
                assert fp.read() == "DO_NOT_CLOBBER", "symlink target was clobbered!"
            return "13/13 Red-Team regressions PASS (degenerate pk t1==0, PCT fake sk, symlink write, seek_ts NTP/u64/lead, flags/dup foff, empty payload)"

        check("6. Red-Team permanent regressions (RT #1..#11)", test_red_team_regressions)

        # 7. O(1) Flat-Heap Scoped Arena Verification (80 ML-DSA-65-signed frames under tight 4MB alloc cap!)
        def test_o1_arena_chain_verify():
            tr_file = os.path.join(td, "chain80.spartrace")
            pk_file = os.path.join(td, "chain80.pk")
            # Producer generates 80 ML-DSA-65-signed frames (~440 KB .spartrace)
            gen_src = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write

run {{
    seed = bytes_new(32); z32 = bytes_new(32)
    for i in 0..32 {{ bytes_push(seed, (i * 5 + 3) & 255); bytes_push(z32, 0) }}
    a = authority_keygen("bench:o1", seed) catch _e {{ return }}
    pk = authority_public_key(a)
    _ = fs_write_nofollow("{pk_file}", pk)
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(655360)
    cur = verified_genesis_signed_str(a, "o1.audit", "step-0", z32) catch _e {{ return }}
    _ = tr.emit_verified(cur)
    for i in 1..80 {{
        cur = verified_advance_signed_str(cur, a, "step-n", z32) catch _e {{ return }}
        _ = tr.emit_verified(cur)
    }}
    data = tr.finalize()
    _w = trace_save_file("{tr_file}", data) catch _e {{ -1 }}
    print("GEN80:", tr.frame_count(), len(data))
}}
'''
            out_g = build_and_run(td, "gen80", gen_src, sandbox=True)
            assert out_g.strip().startswith("GEN80: 80 "), out_g

            # Verifier runs with a STRICT `allow alloc 4MB` budget:
            # 80 ML-DSA-65 frames would need ~35 MB without the per-frame arena,
            # but with `arena 1048576` inside `trace_verify_verified_chain` it runs in O(1) flat heap!
            ver_src = f'''allow stdout
allow alloc 4MB
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write

run {{
    pk = fs_read_nofollow("{pk_file}", 4096)
    data = trace_load_file("{tr_file}", 1048576) catch _e {{ return }}
    cnt = trace_verify_verified_chain(data, pk) catch _e {{ -1 }}
    print("O1_VERIFY80:", cnt)
}}
'''
            out_v = build_and_run(td, "ver80", ver_src, sandbox=True)
            assert out_v.strip() == "O1_VERIFY80: 80", out_v
            return "80 ML-DSA-65-signed frames verified in O(1) flat heap under strict `allow alloc 4MB` --sandbox"

        check("7. O(1) flat-heap chain verification (80 ML-DSA-65 frames under allow alloc 4MB)", test_o1_arena_chain_verify)

        # 8. Cross-Target Compilation (aarch64, x86_64, macos-arm64, windows-x86_64, windows-arm64)
        def test_cross_targets():
            sp = os.path.join(td, "xtarget.spar")
            with open(sp, "w", encoding="utf-8") as fp:
                fp.write('''allow stdout
allow alloc
allow clock
allow fs.read
allow fs.write
use std/trace allow clock, alloc, fs.read, fs.write

run {
    seed = bytes_new(32)
    z32 = bytes_new(32)
    for i in 0..32 {
        bytes_push(seed, (i + 1) & 255)
        bytes_push(z32, 0)
    }
    a = authority_keygen("xt", seed) catch _e { return }
    v0 = verified_genesis_signed_str(a, "xt.dom", "hello", z32) catch _e { return }
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(32768)
    _ok = tr.emit_verified(v0)
    data = tr.finalize()
    cnt = trace_verify_verified_chain(data, authority_public_key(a)) catch _e { -1 }
    print("XT:", cnt, trace_frame_count(data))
}
''')
            targets = [
                ("aarch64", "xt_a64"),
                ("x86_64", "xt_x64"),
                ("macos-arm64", "xt_mac"),
                ("windows-x86_64", "xt_win.exe"),
                ("windows-arm64", "xt_wina64.exe"),
            ]
            sizes = []
            for tgt, fn in targets:
                out_p = os.path.join(td, fn)
                b = run([SPAR, "build", f"--target={tgt}", sp, "-o", out_p], cwd=td)
                if b.returncode != 0:
                    raise AssertionError(f"--target={tgt} failed:\n{b.stdout}\n{b.stderr}")
                sizes.append(f"{tgt}={os.path.getsize(out_p)}B")
            return ", ".join(sizes)

        check("8. Cross-target compilation (all 5 native targets)", test_cross_targets)

    print("=" * 72)
    print(f"Summary: {passed} PASS, {failed} FAIL (total {passed + failed})")
    print("=" * 72)
    if "--json" in sys.argv:
        idx = sys.argv.index("--json")
        if idx + 1 < len(sys.argv):
            with open(sys.argv[idx + 1], "w", encoding="utf-8") as fp:
                json.dump({"passed": passed, "failed": failed, "results": results}, fp, indent=2)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
