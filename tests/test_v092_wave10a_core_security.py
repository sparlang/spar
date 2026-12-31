#!/usr/bin/env python3
"""Suite #88: v0.9.2 Wave 10A — Core Security Pillar 3.5.

Verifies all three Pillar 3.5 security hardening primitives:
  1. `Secret` Kernel Memory Hardening: Linux `MADV_DONTDUMP` (`dd`) + `MADV_WIPEONFORK` (`wf`)
     verified live via `/proc/self/smaps` under `--sandbox` (plus `secret_zero` cleanup).
  2. `@ct` Constant-Time Function Verifier (`E0416`):
     - Valid `@ct` primitives (both `Secret`-param and pure scalar modes) pass + `spar inspect --json`
       reports `"ct_functions"`.
     - 14 adversarial timing side-channel cases rejected with `E0416` (if/elif/for-range/for-cond/
       match/and/or/`/`/`%`/bracket-idx/`bytes_get`-idx/`secret_byte`-idx/non-`@ct`-call/
       loop-carried taint/non-CT builtin).
  3. Fine-Grained Network Capability Scoping (`allow net.listen(...)` / `allow net.connect(...)`):
     - Compile-time `E0410` on malformed rules and disallowed literal IP/port calls.
     - Live runtime fail-closed `-13` (`-EACCES`) enforcement on dynamic TCP & UDP endpoints
       under `--sandbox` (including CIDR matching, port-0 rejection, high-bit IPv4 rejection,
       and SSRF blocking).
     - `spar inspect --json` reports `"net_scoped_rules"`.
     - 5-target cross-builds (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`).
"""

import json
import os
import shutil
import socket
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
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def build_and_run(td, name, src, extra_flags=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build"] + (extra_flags or []) + [sp, "-o", bp]
    rb = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60)
    if rb.returncode != 0:
        return False, f"build rc={rb.returncode}: {(rb.stdout + rb.stderr).strip()}"
    rr = subprocess.run([bp], cwd=td, capture_output=True, text=True, timeout=60)
    if rr.returncode != 0:
        return False, f"run rc={rr.returncode}: out={rr.stdout.strip()!r} err={rr.stderr.strip()!r}"
    return True, rr.stdout.strip()


def expect_error(td, name, src, err_code):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    rb = subprocess.run([SPAR, "check", sp], cwd=ROOT, capture_output=True, text=True, timeout=30)
    out = (rb.stdout + rb.stderr).strip()
    return rb.returncode != 0 and err_code in out, out[:200]


def main():
    print("=== Suite #88: v0.9.2 Wave 10A (Secret madvise + @ct E0416 + Scoped Network Allow) ===")
    tmp = tempfile.mkdtemp(prefix="spar_suite88_")
    try:
        # ------------------------------------------------------------------
        # 1. Secret Kernel Hardening: MADV_DONTDUMP (dd) + MADV_WIPEONFORK (wf)
        # ------------------------------------------------------------------
        sec_src = """allow stdout
allow alloc 4MB
allow fs.read("/proc/self/smaps")

@ct
pure fn ct_b0_eq(s: Secret, exp: int) bool { return secret_byte(s, 0) == exp }

run {
    raw = bytes_new(32)
    for i in 0..32 { bytes_push(raw, 65 + (i & 15)) }
    sec = secret_from_bytes(raw)
    smaps = fs_read("/proc/self/smaps") or ""
    # Scan VmFlags lines for a VMA carrying both ` dd` (MADV_DONTDUMP) and ` wf` (MADV_WIPEONFORK)
    lines = str_split(smaps, "\\n")
    found_dd_wf = 0
    for li in 0..len(lines) {
        ln = lines[li]
        if str_starts_with(ln, "VmFlags:") {
            if str_contains(ln, " dd") and str_contains(ln, " wf") {
                found_dd_wf += 1
            }
        }
    }
    b0_ok = ct_b0_eq(sec, 65)
    secret_zero(sec)
    b0_s = "0"
    if b0_ok { b0_s = "1" }
    print("DD_WF:" + int_to_str(found_dd_wf) + " B0_OK:" + b0_s)
}
"""
        ok, out = build_and_run(tmp, "sec_madvise", sec_src, ["--sandbox"])
        check(
            "Secret page carries kernel MADV_DONTDUMP (dd) + MADV_WIPEONFORK (wf) in /proc/self/smaps (--sandbox)",
            ok and "B0_OK:1" in out and not out.startswith("DD_WF:0 "),
            out,
        )

        # ------------------------------------------------------------------
        # 2. @ct Constant-Time Verifier (Positive + inspect JSON + 14 E0416 Negatives)
        # ------------------------------------------------------------------
        ct_ok_src = """allow stdout
allow alloc 4MB

@ct
pure fn ct_select(cond: int, a: int, b: int) int {
    mask = 0 -% (cond & 1)
    return (a & mask) | (b & (~mask))
}

@ct
pure fn ct_xor_tag_eq(key: Secret, pub_buf: bytes, n: int, expected: int) bool {
    acc = 0
    for i in 0..n {
        kb = secret_byte(key, i)
        pb = bytes_get(pub_buf, i)
        acc = acc ^ ct_select(i & 1, kb ^ pb, kb +% pb)
    }
    return acc == expected
}

run {
    raw = bytes_new(16)
    pub_b = bytes_new(16)
    for i in 0..16 {
        bytes_push(raw, 10 + i)
        bytes_push(pub_b, 20 + i)
    }
    k = secret_from_bytes(raw)
    v_ok = ct_xor_tag_eq(k, pub_b, 16, 110)
    secret_zero(k)
    v_s = "0"
    if v_ok { v_s = "1" }
    print("CT_OK:" + v_s)
}
"""
        ok, out = build_and_run(tmp, "ct_ok", ct_ok_src, ["--sandbox", "--strict"])
        check("Valid @ct primitives (scalar ct_select + Secret/public ct_xor_tag) compile & run", ok and out.startswith("CT_OK:"), out)

        ins = subprocess.run(
            [SPAR, "inspect", "--trust", os.path.join(tmp, "ct_ok.spar")],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        ins_ok = False
        if ins.returncode == 0:
            try:
                j = json.loads(ins.stdout)
                ins_ok = j.get("static_proof", {}).get("ct_functions") == 2
            except Exception:
                ins_ok = False
        check("spar inspect --trust reports static_proof.ct_functions == 2", ins_ok, ins.stdout[:180] if not ins_ok else "ct_functions=2")

        ct_negatives = [
            ("ct_neg_if", "@ct\npure fn f(k: Secret) int {\n    if secret_byte(k, 0) == 0 { return 1 }\n    return 0\n}\nrun { x = 0 }\n"),
            ("ct_neg_loop_carried", "@ct\npure fn f(k: Secret) int {\n    x = 0\n    y = 0\n    for i in 0..4 {\n        x = y\n        y = secret_byte(k, i)\n    }\n    if x != 0 { return 1 }\n    return 0\n}\nrun { x = 0 }\n"),
            ("ct_neg_for_range", "@ct\npure fn f(k: Secret) int {\n    n = secret_byte(k, 0)\n    s = 0\n    for i in 0..n { s = s +% i }\n    return s\n}\nrun { x = 0 }\n"),
            ("ct_neg_for_cond", "@ct\npure fn f(k: Secret) int {\n    s = secret_byte(k, 0)\n    for s > 0 { s = s -% 1 }\n    return s\n}\nrun { x = 0 }\n"),
            ("ct_neg_match", "@ct\npure fn f(k: Secret) int {\n    s = secret_byte(k, 0)\n    match s {\n        0: return 1\n        else: return 2\n    }\n}\nrun { x = 0 }\n"),
            ("ct_neg_and", "@ct\npure fn f(k: Secret, n: int) bool {\n    s = secret_byte(k, 0)\n    return (s == 0) and (n > 0)\n}\nrun { x = 0 }\n"),
            ("ct_neg_or", "@ct\npure fn f(k: Secret, n: int) bool {\n    s = secret_byte(k, 0)\n    return (n > 0) or (s == 1)\n}\nrun { x = 0 }\n"),
            ("ct_neg_div", "@ct\npure fn f(k: Secret) int {\n    s = secret_byte(k, 0)\n    return s / 3\n}\nrun { x = 0 }\n"),
            ("ct_neg_mod", "@ct\npure fn f(k: Secret) int {\n    s = secret_byte(k, 0)\n    return s % 251\n}\nrun { x = 0 }\n"),
            ("ct_neg_arr_idx", "@ct\npure fn f(k: Secret, t: [int]) int {\n    s = secret_byte(k, 0)\n    return t[s]\n}\nrun { x = 0 }\n"),
            ("ct_neg_bytes_get_idx", "@ct\npure fn f(k: Secret, b: bytes) int {\n    s = secret_byte(k, 0)\n    return bytes_get(b, s)\n}\nrun { x = 0 }\n"),
            ("ct_neg_sec_byte_idx", "@ct\npure fn f(k: Secret) int {\n    s = secret_byte(k, 0)\n    return secret_byte(k, s)\n}\nrun { x = 0 }\n"),
            ("ct_neg_non_ct_call", "pure fn leak(x: int) int { if x == 0 { return 1 } return 2 }\n@ct\npure fn f(k: Secret) int {\n    s = secret_byte(k, 0)\n    return leak(s)\n}\nrun { x = 0 }\n"),
            ("ct_neg_non_ct_builtin", "@ct\npure fn f(k: Secret, b: bytes) int {\n    s = secret_byte(k, 0)\n    return bytes_find_byte(b, s)\n}\nrun { x = 0 }\n"),
            ("ct_neg_scalar_branch", "@ct\npure fn bad_sel(c: int, a: int, b: int) int {\n    if c != 0 { return a }\n    return b\n}\nrun { x = 0 }\n"),
            # Red-Team H1 regressions: parenthesized RHS & multi-factor LHS on `/` and `%`
            ("ct_neg_h1_paren_div", "@ct\npure fn f(k: Secret) int {\n    s = secret_byte(k, 0)\n    return 100 / (s + 1)\n}\nrun { x = 0 }\n"),
            ("ct_neg_h1_mult_lhs_div", "@ct\npure fn f(k: Secret) int {\n    s = secret_byte(k, 0)\n    return s * 2 / 3\n}\nrun { x = 0 }\n"),
            # Red-Team H2 regressions: indexed assignment, record field assignment, method call on tainted receiver
            ("ct_neg_h2_idx_assign", "@ct\npure fn f(k: Secret) int {\n    arr = [0, 0]\n    arr[0] = secret_byte(k, 0)\n    if arr[0] == 0 { return 1 }\n    return 0\n}\nrun { x = 0 }\n"),
            ("ct_neg_h2_field_assign", "record Box { v: int }\npure fn leak_box(b: Box) int { if b.v == 0 { return 1 } return 0 }\n@ct\npure fn f(k: Secret) int {\n    b = Box(v: 0)\n    b.v = secret_byte(k, 0)\n    return leak_box(b)\n}\nrun { x = 0 }\n"),
            ("ct_neg_h2_meth_recv", "record Box {\n    v: int\n    pure fn leak() int { if self.v == 0 { return 1 } return 0 }\n}\n@ct\npure fn f(k: Secret) int {\n    b = Box(v: secret_byte(k, 0))\n    return b.leak()\n}\nrun { x = 0 }\n"),
            # Red-Team H3 regression: bare-name collision with non-@ct method & fn-ptr shadowing
            ("ct_neg_h3_name_collision", "record Bad {\n    v: int\n    pure fn safe_op(x: int) int { if x == 0 { return 1 } return 0 }\n}\n@ct\npure fn safe_op(x: int) int { return x ^ 1 }\n@ct\npure fn f(k: Secret) int {\n    s = secret_byte(k, 0)\n    return safe_op(s)\n}\nrun { x = 0 }\n"),
            # Red-Team M1 regressions: given/ensure/check/secret_new(s)
            ("ct_neg_m1_given", "@ct\npure fn f(k: Secret) int\n    given secret_byte(k, 0) >= 0\n{\n    return secret_byte(k, 0)\n}\nrun { x = 0 }\n"),
            ("ct_neg_m1_secret_new", "allow alloc 1MB\n@ct\nfn f(k: Secret) int {\n    s = secret_byte(k, 0)\n    x = secret_new(s)\n    secret_zero(x)\n    return 0\n}\nrun { x = 0 }\n"),
        ]
        ct_rej = 0
        ct_fail_detail = ""
        for cname, csrc in ct_negatives:
            ok_e, det = expect_error(tmp, cname, csrc, "E0416")
            if ok_e:
                ct_rej += 1
            else:
                ct_fail_detail += f"{cname}: {det}; "
        check(
            f"@ct rejects all {len(ct_negatives)} secret timing-leak patterns with E0416",
            ct_rej == len(ct_negatives),
            f"{ct_rej}/{len(ct_negatives)}" + (f" failed: {ct_fail_detail[:180]}" if ct_fail_detail else ""),
        )

        # ------------------------------------------------------------------
        # 3. Scoped Network Capabilities (Compile-Time E0410 + Runtime -13 + 5 Targets)
        # ------------------------------------------------------------------
        net_negatives = [
            ("net_bad_fmt", 'allow net.connect("not_a_rule")\nrun { x = 0 }\n'),
            ("net_bad_port0", 'allow net.connect("127.0.0.1:0")\nrun { x = 0 }\n'),
            ("net_bad_port_hi", 'allow net.connect("127.0.0.1:70000")\nrun { x = 0 }\n'),
            ("net_bad_octet", 'allow net.connect("999.0.0.1:80")\nrun { x = 0 }\n'),
            ("net_bad_cidr", 'allow net.connect("10.0.0.0/33:443")\nrun { x = 0 }\n'),
            ("net_empty", 'allow net.connect()\nrun { x = 0 }\n'),
            ("net_lit_conn_port", 'allow net.connect("127.0.0.1:8080")\nrun { fd = tcp_connect(9999) }\n'),
            ("net_lit_conn_ip", 'allow net.connect("10.0.0.0/8:443")\nrun { fd = tcp_connect_ipv4(0x0101A8C0, 443) }\n'),
            ("net_lit_listen_port", 'allow net.listen("127.0.0.1:18080")\nrun { fd = tcp_listen(18081) }\n'),
            ("net_lit_udp_send", 'allow alloc 1MB\nallow net.listen("127.0.0.1:*")\nallow net.connect("127.0.0.1:19000")\nrun {\n    fd = udp_bind_ipv4(0x0100007F, 0)\n    n = udp_send_to(fd, 0x0100007F, 19001, bytes_new(4))\n}\n'),
            # Red-Team C1, M2, M3 regressions
            ("net_c1_udp_exchange_lit", 'allow alloc 1MB\nallow net.connect("127.0.0.1:19000")\nrun {\n    req = bytes_new(4); bytes_push_str(req, "hi")\n    resp = bytes_new(16)\n    n = udp_exchange_ipv4(0x0100007F, 19001, req, resp, 50)\n}\n'),
            ("net_m2_listen_local_lit", 'allow net.listen("127.0.0.1:18080")\nrun { fd = tcp_listen_local(18081) }\n'),
            ("net_m3_lead_zero_ip", 'allow net.connect("010.0.0.1:80")\nrun { x = 0 }\n'),
            ("net_m3_lead_zero_port", 'allow net.connect("127.0.0.1:080")\nrun { x = 0 }\n'),
            ("net_m3_lead_zero_cidr", 'allow net.connect("10.0.0.0/08:443")\nrun { x = 0 }\n'),
        ]
        net_rej = 0
        net_fail_detail = ""
        for nname, nsrc in net_negatives:
            ok_e, det = expect_error(tmp, nname, nsrc, "E0410")
            if ok_e:
                net_rej += 1
            else:
                net_fail_detail += f"{nname}: {det}; "
        check(
            f"Scoped allow net.* rejects all {len(net_negatives)} invalid rules & disallowed literals with E0410",
            net_rej == len(net_negatives),
            f"{net_rej}/{len(net_negatives)}" + (f" failed: {net_fail_detail[:180]}" if net_fail_detail else ""),
        )

        # Pick a free ephemeral loopback port on the host for live scoped TCP runtime test
        s_tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_tmp.bind(("127.0.0.1", 0))
        free_port = s_tmp.getsockname()[1]
        s_tmp.close()
        denied_port = free_port + 1 if free_port < 65534 else free_port - 1

        net_rt_src = f"""allow stdout
allow alloc 4MB
allow net.listen("127.0.0.1:{free_port}")
allow net.connect("localhost:{free_port}", "10.0.0.0/8:443")

fn dyn_val(x: int) int {{ return x }}
fn ok_fd(fd: int) int {{
    if fd >= 0 {{ return 1 }}
    return 0
}}

run {{
    p_ok = dyn_val({free_port})
    p_bad = dyn_val({denied_port})
    ip_lo = dyn_val(0x0100007F)
    ip_any = dyn_val(0)
    ip_ssrf = dyn_val(0x0101A8C0)
    ip_hi = dyn_val(0 - 1)

    l_bad_port = tcp_listen(p_bad)
    l_bad_iface = tcp_listen_ipv4(ip_any, p_ok)
    l_bad_ephem = tcp_listen_ipv4(ip_lo, dyn_val(0))
    srv = tcp_listen_ipv4(ip_lo, p_ok)

    c_bad_port = tcp_connect(p_bad)
    c_bad_ssrf = tcp_connect_ipv4(ip_ssrf, p_ok)
    c_bad_p0 = tcp_connect_ipv4(ip_lo, dyn_val(0))
    c_bad_hi = tcp_connect_ipv4(ip_hi, p_ok)
    cli = tcp_connect_ipv4(ip_lo, p_ok)

    if cli >= 0 {{ tcp_close(cli) }}
    if srv >= 0 {{ tcp_close(srv) }}

    print("LB:" + int_to_str(l_bad_port) + "," + int_to_str(l_bad_iface) + "," + int_to_str(l_bad_ephem) +
          " SRV:" + int_to_str(ok_fd(srv)) +
          " CB:" + int_to_str(c_bad_port) + "," + int_to_str(c_bad_ssrf) + "," + int_to_str(c_bad_p0) + "," + int_to_str(c_bad_hi) +
          " CLI:" + int_to_str(ok_fd(cli)))
}}
"""
        ok, out = build_and_run(tmp, "net_rt_scope", net_rt_src, ["--sandbox"])
        check(
            "Live scoped TCP listen/connect runtime enforcement (--sandbox, 7x -13 denials + live loopback connect)",
            ok and out == "LB:-13,-13,-13 SRV:1 CB:-13,-13,-13,-13 CLI:1",
            out,
        )

        # Verify spar inspect --trust reports net_scoped_rules == 3 (1 listen + 2 connect)
        ins_net = subprocess.run(
            [SPAR, "inspect", "--trust", os.path.join(tmp, "net_rt_scope.spar")],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        net_ins_ok = False
        if ins_net.returncode == 0:
            try:
                jn = json.loads(ins_net.stdout)
                net_ins_ok = jn.get("sandbox_policy", {}).get("net_scoped_rules") == 3
            except Exception:
                net_ins_ok = False
        check("spar inspect --trust reports sandbox_policy.net_scoped_rules == 3", net_ins_ok, ins_net.stdout[:180] if not net_ins_ok else "net_scoped_rules=3")

        # Live scoped UDP CIDR test (127.0.0.0/8:* allowed, 192.0.2.1 denied with -13)
        udp_rt_src = """allow stdout
allow alloc 4MB
allow net.listen("127.0.0.0/8:*")
allow net.connect("127.0.0.0/8:*")

fn dyn_v(x: int) int { return x }

run {
    ip_lo = dyn_v(0x0100007F)
    ip_ext = dyn_v(0x010200C0)
    ip_any = dyn_v(0)
    u_bad_bind = udp_bind_ipv4(ip_any, dyn_v(0))
    ufd = udp_bind_ipv4(ip_lo, dyn_v(0))
    uport = sock_local_port(ufd)
    msg = bytes_new(8)
    bytes_push_str(msg, "ping")
    u_bad_send = udp_send_to(ufd, ip_ext, dyn_v(uport), msg)
    u_ok_send = udp_send_to(ufd, ip_lo, dyn_v(uport), msg)
    # Red-Team C1: udp_exchange_ipv4 MUST also enforce scoped allow net.connect with -13!
    resp = bytes_new(16)
    u_bad_exch = udp_exchange_ipv4(ip_ext, dyn_v(uport), msg, resp, 50)
    tcp_close(ufd)
    print("UB:" + int_to_str(u_bad_bind) + " US_BAD:" + int_to_str(u_bad_send) + " US_OK:" + int_to_str(u_ok_send) + " UX_BAD:" + int_to_str(u_bad_exch))
}
"""
        ok, out = build_and_run(tmp, "udp_rt_scope", udp_rt_src, ["--sandbox"])
        check(
            "Live scoped UDP CIDR + udp_exchange_ipv4 enforcement (--sandbox, C1 fix: blocks 0.0.0.0 / 192.0.2.1 with -13)",
            ok and out == "UB:-13 US_BAD:-13 US_OK:4 UX_BAD:-13",
            out,
        )

        # ------------------------------------------------------------------
        # 4. 5-Target Cross-Build Verification (Secret + @ct + Scoped Net under --sandbox)
        # ------------------------------------------------------------------
        xbuild_src = """allow stdout
allow alloc 4MB
allow net.listen("127.0.0.1:*")
allow net.connect("127.0.0.1:8080", "10.0.0.0/8:443")

@ct
pure fn ct_mix_eq(k: Secret, x: int, exp: int) bool {
    return (secret_byte(k, 0) ^ (x & 255)) == exp
}

run {
    b = bytes_new(16)
    for i in 0..16 { bytes_push(b, i) }
    sec = secret_from_bytes(b)
    v_ok = ct_mix_eq(sec, 42, 42)
    secret_zero(sec)
    fd = tcp_listen_ipv4(0x0100007F, 0)
    if fd >= 0 { tcp_close(fd) }
    v_s = "0"
    if v_ok { v_s = "1" }
    print("XOK:" + v_s)
}
"""
        xsp = os.path.join(tmp, "xbuild_wave10a.spar")
        with open(xsp, "w", encoding="utf-8") as f:
            f.write(xbuild_src)
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            xbp = os.path.join(tmp, f"xbuild_{tgt}")
            rb = subprocess.run(
                [SPAR, "build", f"--target={tgt}", "--sandbox", xsp, "-o", xbp],
                cwd=ROOT, capture_output=True, text=True, timeout=60,
            )
            check(
                f"Wave 10A (Secret + @ct + scoped net) --target={tgt} --sandbox builds cleanly",
                rb.returncode == 0 and os.path.exists(xbp) and os.path.getsize(xbp) > 0,
                f"size={os.path.getsize(xbp) if os.path.exists(xbp) else 0}"
                if rb.returncode == 0
                else (rb.stdout + rb.stderr).strip()[:160],
            )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nSuite #88 Summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
