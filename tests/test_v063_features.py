#!/usr/bin/env python3
"""Suite #35: SparLang v0.6.3 Soundness, Single-Syscall fs_lstat, Zero-Alloc Ed25519 & Dead Root-Fn String DCE."""

import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

PASSED = 0
FAILED = 0


def check(cond, msg):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  [PASS] {msg}")
    else:
        FAILED += 1
        print(f"  [FAIL] {msg}")


def run_cmd(args, cwd=ROOT, timeout=30):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def write_src(td, name, body):
    p = os.path.join(td, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(body)
    return p


def test_issue057_typed_binding_soundness(td):
    print("\n--- Test 1: ISSUE-057 Typed Local, Reassignment, Return, Record & Parallel Soundness ---")
    bad_cases = [
        ("typed_int_str", 'allow stdout\nrun {\n    x: int = "oops"\n    print("{x}")\n}\n', "expected 'int', got 'str'"),
        ("typed_str_int", 'allow stdout\nrun {\n    x: str = 42\n    print("{x}")\n}\n', "expected 'str', got 'int'"),
        ("typed_float_int", 'allow stdout\nrun {\n    x: float = 1\n    print("{x}")\n}\n', "expected 'float', got 'int'"),
        ("reassign_int_str", 'allow stdout\nrun {\n    x = 1\n    x = "oops"\n    print("{x}")\n}\n', "expected 'int', got 'str'"),
        ("return_mismatch", 'allow stdout\nfn bad() int {\n    return "oops"\n}\nrun {\n    print("{bad()}")\n}\n', "expected 'int', got 'str'"),
        ("record_lit_mismatch", 'allow stdout\nrecord Pt {\n    x: int\n}\nrun {\n    p = Pt(x: "oops")\n    print("{p.x}")\n}\n', "expected 'int', got 'str'"),
        ("record_field_assign", 'allow stdout\nrecord Pt {\n    x: int\n}\nrun {\n    p = Pt(x: 1)\n    p.x = "oops"\n    print("{p.x}")\n}\n', "expected 'int', got 'str'"),
        ("parallel_typed_mismatch", 'allow stdout\npure fn mk_s() str { return "hi" }\nrun {\n    parallel {\n        a: int = mk_s()\n        b: int = 2\n    }\n    print("{a} {b}")\n}\n', "expected 'int', got 'str'"),
        ("record_from_int_lit", 'allow stdout\nrecord Item {\n    id: int\n}\nrun {\n    a: Item = 42\n    print("{a.id}")\n}\n', "E0301"),
        ("str_from_int_seq", 'allow stdout\nallow alloc\nrun {\n    xs = ints_new(2)\n    s: str = xs[0]\n    print("{s}")\n}\n', "expected 'str', got 'int'"),
    ]
    for name, code, expect in bad_cases:
        sp = write_src(td, f"{name}.spar", code)
        for tgt in ("aarch64", "x86_64"):
            r = run_cmd([SPAR, "check", "--strict", f"--target={tgt}", sp])
            out = r.stdout + r.stderr
            check(r.returncode != 0 and "E0301" in out and expect in out,
                  f"ISSUE-057 {name} rejected on {tgt} ({expect})")

    # JSON diagnostic output for ISSUE-057 reproducer
    sp_j = write_src(td, "repro057.spar", 'allow stdout\nrun {\n    x: int = "oops"\n    y = x + 1\n    print("{y}")\n}\n')
    rj = run_cmd([SPAR, "check", "--strict", "--diag=json", sp_j])
    check(rj.returncode != 0 and "E0301" in rj.stdout and "expected 'int', got 'str'" in rj.stdout,
          "ISSUE-057 --diag=json emits structured E0301")

    # Secret mismatch must emit E0407 (NOT duplicate E0301)
    sp_sec = write_src(td, "sec_nodup.spar", 'allow stdout\nallow alloc\nrun {\n    raw = bytes_new(4)\n    s = secret_from_bytes(raw)\n    x: int = s\n    print("{x}")\n}\n')
    rs = run_cmd([SPAR, "check", "--strict", sp_sec])
    sout = rs.stdout + rs.stderr
    check(rs.returncode != 0 and "E0407" in sout and "E0301" not in sout,
          "Secret -> int emits E0407 without duplicate E0301")

    # Valid idioms MUST continue to compile and run cleanly:
    # erased [Record] indexing, {str: str} map reassignment, fallible T ! E returns, Optional none
    valid_sp = write_src(td, "valid_soundness.spar", """allow stdout
allow alloc

record Item {
    id: int
}

fn fallible_ok(v: int) int ! str {
    if v < 0 { fail "neg" }
    return v + 1
}

run {
    xs = seq_new(4)
    push(xs, Item(id: 77))
    a: Item = xs[0]
    m: {str: str} = {}
    m["k"] = "v"
    m = {}
    m["k2"] = "ok"
    r = fallible_ok(41) or 0
    o: str? = none
    o = "hi"
    print("{a.id}:{m["k2"]}:{r}:{o or ""}")
}
""")
    bp = os.path.join(td, "valid_soundness")
    rb = run_cmd([SPAR, "build", valid_sp, "-o", bp])
    check(rb.returncode == 0, f"valid erased-seq/map/fallible/optional builds cleanly: {rb.stderr}")
    rr = run_cmd([bp])
    check(rr.returncode == 0 and rr.stdout.strip() == "77:ok:42:hi",
          f"valid idioms runtime output exact: {rr.stdout.strip()}")


def test_issue058_fs_lstat_and_nofollow(td):
    print("\n--- Test 2: ISSUE-058 O_NOFOLLOW Hardening & Single-Syscall fs_lstat ---")
    wdir = os.path.join(td, "lstat_tree")
    os.makedirs(wdir, exist_ok=True)
    f_reg = os.path.join(wdir, "hello.txt")
    with open(f_reg, "wb") as f:
        f.write(b"0123456789abcdef")
    f_hl = os.path.join(wdir, "hello_hardlink.txt")
    os.link(f_reg, f_hl)
    d_sub = os.path.join(wdir, "subdir")
    os.makedirs(d_sub, exist_ok=True)
    s_file = os.path.join(wdir, "link_file")
    os.symlink(f_reg, s_file)
    s_dir = os.path.join(wdir, "link_dir")
    os.symlink(d_sub, s_dir)
    s_dang = os.path.join(wdir, "link_dangling")
    os.symlink(os.path.join(wdir, "does_not_exist"), s_dang)
    f_000 = os.path.join(wdir, "mode000.txt")
    with open(f_000, "wb") as f:
        f.write(b"secret123")
    os.chmod(f_000, 0)
    d_000 = os.path.join(wdir, "dir000")
    os.makedirs(d_000, exist_ok=True)
    os.chmod(d_000, 0)

    sp = write_src(td, "test_lstat.spar", """allow stdout
allow alloc
allow fs.read

run {
    p = arg_at(1)
    st = fs_lstat(p)
    id = fs_is_dir(p)
    ss = fs_stat_size(p)
    print("{st[0]}|{st[1]}|{st[2]}|{st[3]}|{st[4]}|{st[5]}|{id}|{ss}")
}
""")
    b_def = os.path.join(td, "test_lstat_def")
    b_sbx = os.path.join(td, "test_lstat_sbx")
    try:
        r1 = run_cmd([SPAR, "build", sp, "-o", b_def])
        r2 = run_cmd([SPAR, "build", "--sandbox", sp, "-o", b_sbx])
        check(r1.returncode == 0 and r2.returncode == 0,
              f"fs_lstat builds default & --sandbox cleanly: {r1.stderr} {r2.stderr}")

        for label, binp in (("default", b_def), ("sandbox", b_sbx)):
            # 1. Regular file
            rr = run_cmd([binp, f_reg])
            parts = rr.stdout.strip().split("|")
            check(rr.returncode == 0 and len(parts) == 8 and parts[0] == "1" and parts[1] == "16"
                  and int(parts[2]) > 0 and int(parts[3]) > 0 and (int(parts[4]) & 0xF000) == 0x8000
                  and parts[5] == "0" and parts[6] == "false" and parts[7] == "16",
                  f"{label}: regular file lstat + fs_stat_size exact ({rr.stdout.strip()})")
            reg_dev, reg_ino = parts[2], parts[3]

            # 2. Hardlink shares exact (dev, ino)
            rr_hl = run_cmd([binp, f_hl])
            p_hl = rr_hl.stdout.strip().split("|")
            check(rr_hl.returncode == 0 and p_hl[0] == "1" and p_hl[2] == reg_dev and p_hl[3] == reg_ino,
                  f"{label}: hardlink (dev, ino) matches regular file")

            # 3. Directory (with and without trailing '/')
            for suffix in ("", "/"):
                rr_d = run_cmd([binp, d_sub + suffix])
                p_d = rr_d.stdout.strip().split("|")
                check(rr_d.returncode == 0 and p_d[0] == "2" and (int(p_d[4]) & 0xF000) == 0x4000
                      and p_d[5] == "0" and p_d[6] == "true" and p_d[7] == "-1",
                      f"{label}: directory '{suffix}' lstat + fs_is_dir exact ({rr_d.stdout.strip()})")

            # 4. File symlink -> kind=3, O_NOFOLLOW fs_stat_size == -1, fs_is_dir == false
            rr_sf = run_cmd([binp, s_file])
            p_sf = rr_sf.stdout.strip().split("|")
            check(rr_sf.returncode == 0 and p_sf[0] == "3" and (int(p_sf[4]) & 0xF000) == 0xA000
                  and p_sf[5] == "0" and p_sf[6] == "false" and p_sf[7] == "-1",
                  f"{label}: file symlink kind=3 & O_NOFOLLOW blocks fs_stat_size ({rr_sf.stdout.strip()})")

            # 5. Directory symlink (with AND without trailing '/') -> kind=3 & O_NOFOLLOW fs_is_dir == false!
            for suffix in ("", "/"):
                rr_sd = run_cmd([binp, s_dir + suffix])
                p_sd = rr_sd.stdout.strip().split("|")
                check(rr_sd.returncode == 0 and p_sd[0] == "3" and p_sd[5] == "0" and p_sd[6] == "false",
                      f"{label}: dir symlink '{suffix}' kind=3 & O_NOFOLLOW blocks fs_is_dir ({rr_sd.stdout.strip()})")

            # 6. Dangling symlink -> kind=3, errno=0
            rr_dg = run_cmd([binp, s_dang])
            p_dg = rr_dg.stdout.strip().split("|")
            check(rr_dg.returncode == 0 and p_dg[0] == "3" and p_dg[5] == "0",
                  f"{label}: dangling symlink kind=3 ({rr_dg.stdout.strip()})")

            # 7. chmod 000 file & dir -> fs_lstat still reads metadata!
            rr_f0 = run_cmd([binp, f_000])
            p_f0 = rr_f0.stdout.strip().split("|")
            check(rr_f0.returncode == 0 and p_f0[0] == "1" and p_f0[1] == "9" and p_f0[5] == "0",
                  f"{label}: chmod 000 file lstat succeeds ({rr_f0.stdout.strip()})")
            rr_d0 = run_cmd([binp, d_000])
            p_d0 = rr_d0.stdout.strip().split("|")
            check(rr_d0.returncode == 0 and p_d0[0] == "2" and p_d0[5] == "0",
                  f"{label}: chmod 000 dir lstat succeeds ({rr_d0.stdout.strip()})")

            # 8. Missing path -> kind=0, errno=2 (ENOENT)
            rr_m = run_cmd([binp, os.path.join(wdir, "missing_xyz")])
            p_m = rr_m.stdout.strip().split("|")
            check(rr_m.returncode == 0 and p_m[0] == "0" and p_m[5] == "2",
                  f"{label}: missing path returns kind=0, errno=2 ENOENT ({rr_m.stdout.strip()})")

            # 9. Empty path -> kind=0, errno=22 (EINVAL)
            rr_e = run_cmd([binp, ""])
            p_e = rr_e.stdout.strip().split("|")
            check(rr_e.returncode == 0 and p_e[0] == "0" and p_e[5] == "22",
                  f"{label}: empty path returns kind=0, errno=22 EINVAL ({rr_e.stdout.strip()})")

        # Capability checks: fs_lstat requires BOTH allow fs.read AND allow alloc
        sp_no_fs = write_src(td, "lstat_nofs.spar", 'allow stdout\nallow alloc\nrun {\n    st = fs_lstat("/")\n    print("{st[0]}")\n}\n')
        rnf = run_cmd([SPAR, "check", "--strict", sp_no_fs])
        check(rnf.returncode != 0 and "E0401" in (rnf.stdout + rnf.stderr), "fs_lstat without allow fs.read fails E0401")

        sp_no_al = write_src(td, "lstat_noal.spar", 'allow stdout\nallow fs.read\nrun {\n    st = fs_lstat("/")\n    print("{st[0]}")\n}\n')
        rna = run_cmd([SPAR, "check", "--strict", sp_no_al])
        check(rna.returncode != 0 and "E0401" in (rna.stdout + rna.stderr), "fs_lstat without allow alloc fails E0401")

        # 5-target cross-compile verification (inspect binary imports)
        for tgt, ext, expect_sym in (
            ("x86_64", "x64", None),
            ("macos-arm64", "mac", b"_lstat\x00"),
            ("windows-x86_64", "win64.exe", b"GetFileAttributesExW\x00"),
            ("windows-arm64", "wina64.exe", b"GetLastError\x00"),
        ):
            outp = os.path.join(td, f"lstat_{ext}")
            rx = run_cmd([SPAR, "build", "--sandbox", f"--target={tgt}", sp, "-o", outp])
            raw = open(outp, "rb").read() if os.path.exists(outp) else b""
            sym_ok = (expect_sym is None) or (expect_sym in raw)
            check(rx.returncode == 0 and len(raw) > 512 and sym_ok,
                  f"fs_lstat cross-compiles cleanly to {tgt} ({len(raw)} B)")
    finally:
        os.chmod(f_000, 0o644)
        os.chmod(d_000, 0o755)


def test_issue054_ed25519_verify_ws(td):
    print("\n--- Test 3: ISSUE-054 Part 2 Zero-Alloc Pure ed25519_verify_ws ---")
    sp = write_src(td, "test_ed25519_ws.spar", """allow stdout
allow alloc
use std/crypto allow alloc

pure fn verify_batch_worker(pub32: bytes, msg: bytes, sig64: bytes, ws: Ed25519Workspace) int {
    ok = 0
    for _i in 0..4 {
        if ed25519_verify_ws(pub32, msg, sig64, ws) { ok += 1 }
    }
    return ok
}

run {
    # RFC 8032 TV1 (empty message)
    seed1 = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub1 = hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1 = hex_to_bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    msg1 = bytes_new(1)

    ws1 = ed25519_workspace_new()
    ws2 = ed25519_workspace_new()
    v_tv1 = ed25519_verify_ws(pub1, msg1, sig1, ws1)
    v_leg1 = ed25519_verify(pub1, msg1, sig1)

    # Multi-block message (2048 B) sign + verify_ws + legacy verify
    big_msg = bytes_zeroed(2048)
    for i in 0..2048 { bytes_set(big_msg, i, (i * 37) & 255) }
    sig_big = ed25519_sign(seed1, big_msg)
    v_big_ws = ed25519_verify_ws(pub1, big_msg, sig_big, ws1)
    v_big_leg = ed25519_verify(pub1, big_msg, sig_big)

    # Tampered signature & tampered message MUST fail
    bad_sig = bytes_slice(sig_big, 0, 64)
    bytes_set(bad_sig, 0, bytes_get(bad_sig, 0) ^ 1)
    v_bad_sig = ed25519_verify_ws(pub1, big_msg, bad_sig, ws1)

    bad_msg = bytes_slice(big_msg, 0, 2048)
    bytes_set(bad_msg, 1024, bytes_get(bad_msg, 1024) ^ 1)
    v_bad_msg = ed25519_verify_ws(pub1, bad_msg, sig_big, ws1)

    # Small-order torsion pubkey MUST fail
    tor_pk = hex_to_bytes("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
    v_tor = ed25519_verify_ws(tor_pk, msg1, sig1, ws1)

    # Pure zero-alloc parallel {} verification across 2 independent workspaces
    parallel {
        c1 = verify_batch_worker(pub1, big_msg, sig_big, ws1)
        c2 = verify_batch_worker(pub1, msg1, sig1, ws2)
    }

    print("{v_tv1}:{v_leg1}:{v_big_ws}:{v_big_leg}:{v_bad_sig}:{v_bad_msg}:{v_tor}:{c1}:{c2}")
}
""")
    bp = os.path.join(td, "test_ed25519_ws")
    rb = run_cmd([SPAR, "build", "--sandbox", sp, "-o", bp])
    check(rb.returncode == 0, f"ed25519_verify_ws + parallel builds under --sandbox: {rb.stderr}")
    rr = run_cmd([bp])
    check(rr.returncode == 0 and rr.stdout.strip() == "true:true:true:true:false:false:false:4:4",
          f"ed25519_verify_ws exact RFC 8032 + tamper + parallel output: {rr.stdout.strip()}")


def test_dead_root_fn_string_dce(td):
    print("\n--- Test 4: #58 Part 2 Dead Root-File fn String-Pool DCE (All 5 Targets) ---")
    sentinel = "UNIQUE_DEAD_ROOT_SENTINEL_V063_NEVER_EMIT"
    live_str = "LIVE_MAIN_OUTPUT_V063"
    sp = write_src(td, "dead_root_str.spar", f"""allow stdout

pure fn uncalled_root_helper() str {{
    return "{sentinel}"
}}

run {{
    print("{live_str}")
}}
""")
    for tgt, ext in (
        ("aarch64", "a64"),
        ("x86_64", "x64"),
        ("macos-arm64", "mac"),
        ("windows-x86_64", "win64.exe"),
        ("windows-arm64", "wina64.exe"),
    ):
        outp = os.path.join(td, f"dead_{ext}")
        rb = run_cmd([SPAR, "build", "--sandbox", f"--target={tgt}", sp, "-o", outp])
        raw = open(outp, "rb").read() if os.path.exists(outp) else b""
        check(rb.returncode == 0 and live_str.encode() in raw and sentinel.encode() not in raw,
              f"{tgt}: dead root fn string stripped while live string retained ({len(raw)} B)")

    # Uncalled root-file fn MUST STILL be type-checked and capability-checked!
    sp_bad = write_src(td, "dead_root_bad.spar", """allow stdout

fn uncalled_bad() int {
    x: int = "still_caught"
    return x
}

run {
    print("ok")
}
""")
    rbad = run_cmd([SPAR, "build", sp_bad, "-o", os.path.join(td, "dead_bad")])
    check(rbad.returncode != 0 and "E0301" in (rbad.stdout + rbad.stderr),
          "uncalled root-file fn still type-checked (E0301 preserved)")


def test_redteam_regressions(td):
    print("\n--- Test 5: Independent Red-Team Audit Regressions (C1, H1-H4, M1-M3, L1) ---")
    # C1: `spar check --prove` on uncalled root-file fn using string literal MUST NOT SIGSEGV
    sp_c1 = write_src(td, "rt_c1_prove.spar", """allow stdout

pure fn check_str(x: int) int {
    given x >= 0
    given x <= 1000000000000
    ensure it >= 5
    return len("hello") + x
}

run {
    print("ok")
}
""")
    rc1 = run_cmd([SPAR, "check", "--prove", sp_c1])
    check(rc1.returncode == 0 and "PROVE" in (rc1.stdout + rc1.stderr).upper(),
          f"RT-C1: spar check --prove on uncalled root fn with string literal passes (rc={rc1.returncode} out={(rc1.stdout+rc1.stderr).strip()!r})")

    # H2, H3, H4, M1, M2, L1 compile-time rejections on both aarch64 and x86_64
    rt_bad = [
        ("H2_rebind_str_int", 'allow stdout\nrun {\n    x: str = "hi"\n    x: int = 42\n    print("{x}")\n}\n', "E0301"),
        ("H2_rebind_secret", 'allow stdout\nallow alloc\nrun {\n    raw = bytes_new(4)\n    sec = secret_from_bytes(raw)\n    x = 1\n    x: Secret = sec\n    print("{x}")\n}\n', "E0407"),
        ("H3_par_reassign_type", 'allow stdout\nrun {\n    x: str = "hi"\n    parallel {\n        x = 42\n        y = 2\n    }\n    print("{x} {y}")\n}\n', "E0301"),
        ("H3_par_reassign_sec", 'allow stdout\nallow alloc\nrun {\n    raw = bytes_new(4)\n    sec = secret_from_bytes(raw)\n    x = 1\n    parallel {\n        x = sec\n        y = 2\n    }\n    print("{x} {y}")\n}\n', "E0407"),
        ("H4_str_plus_int", 'allow stdout\nrun {\n    s = "hi"\n    s += 42\n    print("{s}")\n}\n', "E0301"),
        ("H4_str_minus_str", 'allow stdout\nrun {\n    s = "hi"\n    s -= "h"\n    print("{s}")\n}\n', "E0301"),
        ("H4_int_plus_str", 'allow stdout\nrun {\n    x = 1\n    x += "oops"\n    print("{x}")\n}\n', "E0301"),
        ("H4_int_plus_sec", 'allow stdout\nallow alloc\nrun {\n    raw = bytes_new(4)\n    sec = secret_from_bytes(raw)\n    x = 1\n    x += sec\n    print("{x}")\n}\n', "E0407"),
        ("M1_compound_erased_seq", 'allow stdout\nallow alloc\nrecord Item {\n    id: int\n}\nrun {\n    xs = ints_new(2)\n    a: Item = 1 + xs[0]\n    print("{a.id}")\n}\n', "E0301"),
        ("M1_erased_seq_to_fn", 'allow stdout\nallow alloc\nrun {\n    xs = ints_new(2)\n    f: fn(int) int = xs[0]\n    print("{f(1)}")\n}\n', "E0301"),
        ("M1_erased_seq_to_opt_str", 'allow stdout\nallow alloc\nrun {\n    xs = ints_new(2)\n    s: str? = xs[0]\n    print("{s or ""}")\n}\n', "E0301"),
        ("M2_read_wildcard_discard", 'allow stdout\nrun {\n    _ = "hi"\n    _ = 42\n    print("{_}")\n}\n', "E0303"),
        ("L1_rec_field_secret_e0407", 'allow stdout\nallow alloc\nrecord Box {\n    x: int\n}\nrun {\n    raw = bytes_new(4)\n    sec = secret_from_bytes(raw)\n    b = Box(x: 1)\n    b.x = sec\n    print("{b.x}")\n}\n', "E0407"),
    ]
    for name, code, err_code in rt_bad:
        sp = write_src(td, f"{name}.spar", code)
        for tgt in ("aarch64", "x86_64"):
            r = run_cmd([SPAR, "check", "--strict", f"--target={tgt}", sp])
            out = r.stdout + r.stderr
            check(r.returncode != 0 and err_code in out, f"RT-{name} rejected with {err_code} on {tgt}")

    # M2 runtime: `_ = 1; y = 999; _ = fallible_ok(1)` must NOT corrupt y!
    sp_m2 = write_src(td, "rt_m2_wild.spar", """allow stdout
fn ok_fall(v: int) int ! str {
    if v < 0 { fail "bad" }
    return v + 1
}
run {
    _ = 1
    y = 999
    _ = ok_fall(5) or 0
    _ = "discarded"
    print("{y}")
}
""")
    bm2 = os.path.join(td, "rt_m2_wild")
    rm2b = run_cmd([SPAR, "build", sp_m2, "-o", bm2])
    rm2r = run_cmd([bm2]) if rm2b.returncode == 0 else rm2b
    check(rm2b.returncode == 0 and rm2r.returncode == 0 and rm2r.stdout.strip() == "999",
          f"RT-M2: wildcard discard never corrupts adjacent local y ({rm2r.stdout.strip()})")

    # M3 runtime: malformed/undersized Ed25519Workspace returns false (no trap 103!)
    sp_m3 = write_src(td, "rt_m3_ws.spar", """allow stdout
allow alloc
use std/crypto allow alloc

run {
    z = ints_new(0)
    zb = bytes_new(0)
    bad_ws = Ed25519Workspace(
        base: z, d: z, d2: z, sqrt_m1: z, z0: z, l_order: z, sha_k: z, torsion: zb,
        sha_h: z, sha_w: z, sha_blk: zb, red_x: z, k_sc: zb, a_neg: z, p12: z, r: z,
        mul_t: z, px: z, py: z, pz: z, pt: z, qx: z, qy: z, qz: z, qt: z,
        a: z, b: z, c: z, dt: z, e: z, f: z, g: z, h: z, t: z,
        pack_t: z, pack_m: z, b0: zb, b1: zb
    )
    pk = bytes_zeroed(32)
    sig = bytes_zeroed(64)
    msg = bytes_zeroed(4)
    ok = ed25519_verify_ws(pk, msg, sig, bad_ws)
    print("{ok}")
}
""")
    bm3 = os.path.join(td, "rt_m3_ws")
    rm3b = run_cmd([SPAR, "build", "--sandbox", sp_m3, "-o", bm3])
    rm3r = run_cmd([bm3]) if rm3b.returncode == 0 else rm3b
    check(rm3b.returncode == 0 and rm3r.returncode == 0 and rm3r.stdout.strip() == "false",
          f"RT-M3: malformed Ed25519Workspace returns false safely ({rm3r.stdout.strip()})")

    # H1: Scoped Windows x86_64 fs_lstat builds cleanly with anti-junction GetFinalPathNameByHandleW
    sp_h1 = write_src(td, "rt_h1_win_sbx.spar", 'allow stdout\nallow alloc\nallow fs.read("C:\\\\sandbox")\nrun {\n    st = fs_lstat("C:\\\\sandbox\\\\a.txt")\n    print("{st[0]}")\n}\n')
    bh1 = os.path.join(td, "rt_h1_win.exe")
    rh1 = run_cmd([SPAR, "build", "--sandbox", "--target=windows-x86_64", sp_h1, "-o", bh1])
    raw_h1 = open(bh1, "rb").read() if os.path.exists(bh1) else b""
    check(rh1.returncode == 0 and b"GetFinalPathNameByHandleW\x00" in raw_h1,
          f"RT-H1: Windows x86_64 scoped fs_lstat --sandbox uses anti-junction GetFinalPathNameByHandleW ({len(raw_h1)} B)")


def main():
    td = tempfile.mkdtemp(prefix="spar_v063_")
    try:
        test_issue057_typed_binding_soundness(td)
        test_issue058_fs_lstat_and_nofollow(td)
        test_issue054_ed25519_verify_ws(td)
        test_dead_root_fn_string_dce(td)
        test_redteam_regressions(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n=== Suite #35 v0.6.3 Features: {PASSED} passed, {FAILED} failed ===")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
