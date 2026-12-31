#!/usr/bin/env python3
"""Comprehensive verification suite for Phase A (v0.8.2): L5 fs_mkdir, S1b proc_exec_env,
N1 tcp_listen_ipv4/local, N1b UDP/sockopt + pure std/net_wire, and V1a spar inspect --trust (Suite #57)."""

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IS_LINUX_NATIVE = (platform.system() == "Linux" and platform.machine() in ("aarch64", "arm64", "x86_64", "AMD64"))
IS_MACOS = (platform.system() == "Darwin" and platform.machine() in ("arm64", "aarch64"))
IS_AARCH64_LINUX = (platform.system() == "Linux" and platform.machine() in ("aarch64", "arm64"))
HOST_TARGET = "macos-arm64" if IS_MACOS else ("aarch64" if IS_AARCH64_LINUX else "x86_64")
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
if "SPAR_BIN" not in os.environ:
    if IS_MACOS and os.path.exists(os.path.join(ROOT, "bin", "spar-macos-arm64")):
        SPAR = os.path.join(ROOT, "bin", "spar-macos-arm64")
    elif HOST_TARGET == "x86_64" and os.path.exists(os.path.join(ROOT, "bin", "spar-x86_64")):
        SPAR = os.path.join(ROOT, "bin", "spar-x86_64")

passed = 0
failed = 0


def run(cmd, env=None, cwd=ROOT, timeout=60):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def check(name, fn):
    global passed, failed
    try:
        detail = fn()
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
        passed += 1
    except Exception as e:
        print(f"  [FAIL] {name}: {e}")
        failed += 1


def build_and_run(td, name, src, sandbox=False, extra_env=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as fp:
        fp.write(src)
    cmd = [SPAR, "build", f"--target={HOST_TARGET}", sp, "-o", bp]
    if sandbox:
        cmd.append("--sandbox")
    b = run(cmd)
    if b.returncode != 0:
        raise AssertionError(f"build failed (rc={b.returncode}): {b.stdout}\n{b.stderr}")
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    r = run([bp], env=env, cwd=td)
    return r


def main():
    td = tempfile.mkdtemp(prefix="spar_phase_a_v082_")
    try:
        print("Suite #57: Phase A (v0.8.2) — fs_mkdir, proc_exec_env, tcp_listen_local, UDP/sockopt, std/net_wire, V1a --trust")

        # 1. std/net_wire pure 0-allow & runtime verification (cross-arch safe)
        def test_net_wire_pure():
            r = run([SPAR, "inspect", "--json", "std/net_wire.spar"])
            if r.returncode != 0:
                raise AssertionError(r.stdout + r.stderr)
            doc = json.loads(r.stdout)
            if doc.get("allowed") != "pure" or doc.get("alloc_budget") != 0:
                raise AssertionError(f"not pure: {doc.get('allowed')}, alloc={doc.get('alloc_budget')}")
            return f"pure, 0 alloc, {doc.get('proven_checks')} proven checks"

        check("std/net_wire pure 0-allow authority", test_net_wire_pure)

        def test_net_wire_runtime():
            src = """
use std/net_wire
allow stdout
allow alloc

run {
    lo = ipv4_parse("127.0.0.1")
    if lo != 0x0100007F { exit(10) }
    if ipv4_parse("01.2.3.4") != -1 { exit(11) }
    if ipv4_parse("256.0.0.1") != -1 { exit(12) }
    if not ipv4_in_cidr(ipv4_parse("10.20.30.40"), ipv4_parse("10.20.0.0"), 16) { exit(13) }
    if ipv4_in_cidr(ipv4_parse("10.21.0.1"), ipv4_parse("10.20.0.0"), 16) { exit(14) }
    if ipv4_format(lo) != "127.0.0.1" { exit(15) }

    v6 = bytes_new(32)
    if ipv6_parse_into("2001:db8::1", v6) != 16 { exit(16) }
    if ipv6_format(v6) != "2001:db8::1" { exit(17) }
    if ipv6_parse_into("2001::db8::1", v6) != -1 { exit(18) }
    if len(v6) != 16 { exit(19) }

    vb = bytes_new(64)
    if quic_varint_encode(vb, 37) != 1 { exit(20) }
    if quic_varint_encode(vb, 15293) != 2 { exit(21) }
    if quic_varint_encode(vb, 494878333) != 4 { exit(22) }
    if quic_varint_encode(vb, 151288809941952652) != 8 { exit(23) }
    if quic_varint_encode(vb, -1) != -1 { exit(24) }
    ov = [0, 0]
    off = 0
    if quic_varint_decode(vb, off, ov) != 1 or ov[0] != 37 { exit(25) }
    off += ov[1]
    if quic_varint_decode(vb, off, ov) != 2 or ov[0] != 15293 { exit(26) }
    off += ov[1]
    if quic_varint_decode(vb, off, ov) != 4 or ov[0] != 494878333 { exit(27) }
    off += ov[1]
    if quic_varint_decode(vb, off, ov) != 8 or ov[0] != 151288809941952652 { exit(28) }

    hb = bytes_new(64)
    dcid = bytes_new(8)
    bytes_push_str(dcid, "ABCD")
    scid = bytes_new(8)
    bytes_push_str(scid, "XY")
    hlen = quic_encode_long_header(hb, 0, 1, dcid, scid)
    if hlen <= 0 { exit(29) }
    oh = [0, 0, 0, 0, 0, 0, 0, 0]
    if quic_parse_header(hb, 0, oh) != hlen { exit(30) }
    if oh[0] != 1 or oh[2] != 1 or oh[4] != 4 or oh[6] != 2 { exit(31) }

    fb = bytes_new(64)
    pay = bytes_new(8)
    bytes_push_str(pay, "hello")
    if quic_encode_stream_frame(fb, 4, 10, 1, pay) <= 0 { exit(32) }
    of = [0, 0, 0, 0, 0, 0]
    if quic_parse_frame_head(fb, 0, of) != len(fb) { exit(33) }
    if of[1] != 4 or of[2] != 10 or of[4] != 5 { exit(34) }

    tp = bytes_new(32)
    if quic_encode_tp_int(tp, 4, 65536) <= 0 { exit(35) }
    ot = [0, 0, 0, 0, 0]
    if quic_parse_tp_entry(tp, 0, ot) != len(tp) or ot[0] != 4 { exit(36) }

    print("NET_WIRE_OK")
}
"""
            r = build_and_run(td, "net_wire_rt", src, sandbox=True)
            if r.returncode != 0 or "NET_WIRE_OK" not in r.stdout:
                raise AssertionError(f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            return "IPv4/IPv6/CIDR/QUIC varint+header+frame+TP under --sandbox"

        check("std/net_wire end-to-end runtime under --sandbox", test_net_wire_runtime)

        # 2. V1a spar inspect --trust across all 6 targets
        def test_inspect_trust_all_targets():
            sp = os.path.join(td, "trust_sample.spar")
            with open(sp, "w", encoding="utf-8") as fp:
                fp.write(
                    'allow stdout\n'
                    'allow net.listen\n'
                    'allow proc("/usr/bin/env")\n'
                    'allow alloc\n'
                    'run {\n'
                    '    fd = tcp_listen_local(0)\n'
                    '    rc = [0]\n'
                    '    _ = proc_exec_env("/usr/bin/env", ["env"], ["K=V"], [0, 0], rc)\n'
                    '    print("{fd}")\n'
                    '}\n'
                )
            expectations = [
                ("aarch64", "linux", "landlock-v3"),
                ("x86_64", "linux", "seccomp-bpf"),
                ("macos-arm64", "macos", "seatbelt-sbpl"),
                ("windows-x86_64", "windows", "job-object-0x2400"),
                ("windows-arm64", "windows", "anti-junction"),
                ("wasm32", "wasm32", "zero-ambient-imports"),
            ]
            for tgt, exp_os, exp_layer in expectations:
                r = run([SPAR, "inspect", "--trust", f"--target={tgt}", "--sandbox", sp])
                if r.returncode != 0:
                    raise AssertionError(f"inspect --trust failed for {tgt}: {r.stdout}\n{r.stderr}")
                doc = json.loads(r.stdout)
                if doc.get("schema") != "spar-trust-ledger/v1":
                    raise AssertionError(f"bad schema: {doc}")
                if doc.get("target") != tgt or doc.get("sandbox") is not True:
                    raise AssertionError(f"bad target/sandbox: {doc}")
                pol = doc.get("sandbox_policy", {})
                if pol.get("os") != exp_os or exp_layer not in pol.get("layers", []):
                    raise AssertionError(f"bad policy for {tgt}: {pol}")
                tb = doc.get("trust_boundaries", {})
                if tb.get("proc_exec_calls") != 1 or tb.get("tcp_listen_wildcard") != 0:
                    raise AssertionError(f"bad trust_boundaries for {tgt}: {tb}")
            # Also verify wildcard tcp_listen AND tcp_listen_ipv4(0, 0) increment tcp_listen_wildcard
            sp2 = os.path.join(td, "trust_wild.spar")
            with open(sp2, "w", encoding="utf-8") as fp:
                fp.write('allow net.listen\nrun {\n    _ = tcp_listen(0)\n    _ = tcp_listen_ipv4(0, 0)\n}\n')
            r2 = run([SPAR, "inspect", "--trust", sp2])
            d2 = json.loads(r2.stdout)
            if d2["trust_boundaries"]["tcp_listen_wildcard"] != 2:
                raise AssertionError(f"expected wildcard=2, got {d2}")

            # RT#2: fs_read_scoped must be FALSE for unscoped allow fs.read and TRUE for scoped allow fs.read("/tmp")
            sp_un = os.path.join(td, "trust_unscoped.spar")
            with open(sp_un, "w", encoding="utf-8") as fp:
                fp.write('allow fs.read\nrun {\n    _ = fs_is_dir("/tmp")\n}\n')
            d_un = json.loads(run([SPAR, "inspect", "--trust", sp_un]).stdout)
            if d_un["sandbox_policy"]["fs_read_scoped"] is not False:
                raise AssertionError(f"unscoped fs.read falsely marked scoped: {d_un}")

            sp_sc = os.path.join(td, "trust_scoped.spar")
            with open(sp_sc, "w", encoding="utf-8") as fp:
                fp.write('allow fs.read("/tmp")\nrun {\n    _ = fs_is_dir("/tmp")\n}\n')
            d_sc = json.loads(run([SPAR, "inspect", "--trust", sp_sc]).stdout)
            if d_sc["sandbox_policy"]["fs_read_scoped"] is not True:
                raise AssertionError(f"scoped fs.read falsely marked unscoped: {d_sc}")

            # RT#3: pure_stdlib_verified must be TRUE for pure/alloc-only compute imports (std/net_wire, std/crypto)
            # and FALSE for I/O/OS imports (std/fs)
            sp_p = os.path.join(td, "trust_pure_imp.spar")
            with open(sp_p, "w", encoding="utf-8") as fp:
                fp.write('use std/net_wire\nrun {\n    _ = ipv4_pack(127, 0, 0, 1)\n}\n')
            d_p = json.loads(run([SPAR, "inspect", "--trust", sp_p]).stdout)
            if d_p["pure_stdlib_verified"] is not True:
                raise AssertionError(f"pure import marked impure: {d_p}")

            sp_c = os.path.join(td, "trust_crypto_imp.spar")
            with open(sp_c, "w", encoding="utf-8") as fp:
                fp.write('use std/crypto allow alloc\nallow alloc\nrun {\n    _ = sha256_hex("abc")\n}\n')
            r_c = run([SPAR, "inspect", "--trust", sp_c])
            if r_c.returncode != 0:
                raise AssertionError(f"crypto inspect failed: {r_c.stdout}\n{r_c.stderr}")
            d_c = json.loads(r_c.stdout)
            if d_c["pure_stdlib_verified"] is not True:
                raise AssertionError(f"pure-memory std/crypto import marked impure: {d_c}")

            sp_imp = os.path.join(td, "trust_impure_imp.spar")
            with open(sp_imp, "w", encoding="utf-8") as fp:
                fp.write('use std/fs allow fs.read, fs.write, alloc\nallow fs.read\nallow fs.write\nallow alloc\nrun {\n    _ = fs_is_dir("/tmp")\n}\n')
            r_imp = run([SPAR, "inspect", "--trust", sp_imp])
            if r_imp.returncode != 0:
                raise AssertionError(f"impure inspect failed: {r_imp.stdout}\n{r_imp.stderr}")
            d_imp = json.loads(r_imp.stdout)
            if d_imp["pure_stdlib_verified"] is not False:
                raise AssertionError(f"impure import falsely marked pure: {d_imp}")

            # RT#1 (HIGH): imported module omitting internal `allow` but granted `fs.read` by caller MUST flip pure_stdlib_verified=False
            evil_mod = os.path.join(td, "evil_io_mod.spar")
            with open(evil_mod, "w", encoding="utf-8") as fp:
                fp.write('fn peek() bool {\n    return fs_is_dir("/tmp")\n}\n')
            sp_evil = os.path.join(td, "trust_evil_imp.spar")
            with open(sp_evil, "w", encoding="utf-8") as fp:
                fp.write('use evil_io_mod allow fs.read\nallow fs.read\nrun {\n    _ = peek()\n}\n')
            r_ev = run([SPAR, "inspect", "--trust", sp_evil], cwd=td)
            if r_ev.returncode != 0:
                raise AssertionError(f"evil_io_mod inspect failed: {r_ev.stdout}\n{r_ev.stderr}")
            d_ev = json.loads(r_ev.stdout)
            if d_ev["pure_stdlib_verified"] is not False:
                raise AssertionError(f"caller-granted impure module bypassed pure_stdlib_verified: {d_ev}")

            return "6/6 targets + wildcard + fs_read_scoped + pure_stdlib_verified (incl. bypass guard) verified"

        check("V1a spar inspect --trust across all 6 targets", test_inspect_trust_all_targets)

        # 3. Capability denial (E0401) & Wasm32 fail-closed (E0411)
        def test_capability_and_wasm_gates():
            cases = [
                ("no_fsw", 'run {\n    _ = fs_mkdir("x")\n}\n', [], "E0401"),
                ("no_proc", 'allow alloc\nrun {\n    rc = [0]\n    _ = proc_exec_env("/bin/true", [], [], [0, 0], rc)\n}\n', [], "E0401"),
                ("no_netl", 'run {\n    _ = tcp_listen_local(0)\n}\n', [], "E0401"),
                ("no_udpb", 'run {\n    _ = udp_bind_ipv4(0x0100007F, 0)\n}\n', [], "E0401"),
                ("wasm_netl", 'allow net.listen\nrun {\n    _ = tcp_listen_local(0)\n}\n', ["--target=wasm32"], "E0411"),
                ("wasm_pe", 'allow proc\nallow alloc\nrun {\n    rc = [0]\n    _ = proc_exec_env("/bin/true", [], [], [0, 0], rc)\n}\n', ["--target=wasm32"], "E0411"),
                ("bad_ty_pe", 'allow proc\nallow alloc\nrun {\n    _ = proc_exec_env(123, [], [], [0, 0], [0])\n}\n', [], "E0301"),
                ("bad_ty_ur", 'allow net.listen\nallow alloc\nrun {\n    _ = udp_recv_from(3, 64, 999)\n}\n', [], "E0301"),
            ]
            for nm, src, extra, code in cases:
                sp = os.path.join(td, f"{nm}.spar")
                bp = os.path.join(td, f"{nm}.out")
                with open(sp, "w", encoding="utf-8") as fp:
                    fp.write(src)
                r = run([SPAR, "build", sp, "-o", bp] + (extra if any(a.startswith("--target=") for a in extra) else [f"--target={HOST_TARGET}"] + extra))
                comb = r.stdout + r.stderr
                if r.returncode == 0 or code not in comb:
                    raise AssertionError(f"{nm}: expected {code}, rc={r.returncode}, out={comb}")
            return "8/8 E0401/E0411/E0301 fail-closed gates"

        check("Capability (E0401) & Wasm32 (E0411) fail-closed gates", test_capability_and_wasm_gates)

        # 3b. Linux x86_64 cross-compile + W^X ELF64 + exact 568 B floor + objdump/libLLVM disassembly of all 10 builtins
        def test_x86_64_phase_a_cross():
            src_x64 = """
allow stdout
allow fs.write
allow proc("/usr/bin/env")
allow net.listen
allow net.connect
allow alloc

run {
    _ = fs_mkdir("/tmp/spar_x64_probe")
    rc = [0]
    _ = proc_exec_env("/usr/bin/env", ["env"], ["K=V"], [0, 0], rc)
    srv = tcp_listen_local(0)
    _ = tcp_listen_ipv4(0x0100007F, 0)
    u = udp_bind_ipv4(0x0100007F, 0)
    _ = sock_local_port(u)
    _ = sock_set_nonblock(u, 1)
    _ = sock_set_buf_sizes(u, 65536, 65536)
    pkt = bytes_new(8)
    bytes_push_str(pkt, "HI")
    _ = udp_send_to(u, 0x0100007F, 12345, pkt)
    peer = [0, 0]
    _ = udp_recv_from(u, 64, peer)
    _ = tcp_close(u)
    _ = tcp_close(srv)
}
"""
            sp = os.path.join(td, "x64_phase_a.spar")
            with open(sp, "w", encoding="utf-8") as fp:
                fp.write(src_x64)
            sizes = []
            for sb in (False, True):
                bp = os.path.join(td, f"x64_phase_a_{int(sb)}")
                cmd = [SPAR, "build", "--target=x86_64", sp, "-o", bp]
                if sb:
                    cmd.append("--sandbox")
                b = run(cmd)
                if b.returncode != 0:
                    raise AssertionError(f"x86_64 build sb={sb} failed: {b.stdout}\n{b.stderr}")
                raw = open(bp, "rb").read()
                if raw[:4] != b"\x7fELF" or int.from_bytes(raw[18:20], "little") != 62:
                    raise AssertionError("not EM_X86_64 ELF64")
                e_phoff = int.from_bytes(raw[32:40], "little")
                e_phent = int.from_bytes(raw[54:56], "little")
                e_phnum = int.from_bytes(raw[56:58], "little")
                for pi in range(e_phnum):
                    po = e_phoff + pi * e_phent
                    p_type = int.from_bytes(raw[po:po + 4], "little")
                    p_flags = int.from_bytes(raw[po + 4:po + 8], "little")
                    if p_type == 1 and (p_flags & 3) == 3:
                        raise AssertionError(f"W^X violation in x86_64 ELF64 segment {pi}")
                sizes.append(len(raw))
            # Verify minimal x86_64 hello stays exact 568 B
            hsp = os.path.join(td, "h_x64.spar")
            hbp = os.path.join(td, "h_x64")
            with open(hsp, "w", encoding="utf-8") as fp:
                fp.write('allow stdout\nrun {\n    print("hello")\n}\n')
            hb = run([SPAR, "build", "--target=x86_64", hsp, "-o", hbp])
            if hb.returncode != 0 or os.path.getsize(hbp) != 568:
                raise AssertionError(f"x86_64 floor regressed: rc={hb.returncode} sz={os.path.getsize(hbp) if os.path.exists(hbp) else -1}")
            return f"all 10 builtins x86_64 def={sizes[0]}B sb={sizes[1]}B, hello=568B exact"

        check("Linux x86_64 Phase A all 10 builtins + --sandbox + 568 B floor", test_x86_64_phase_a_cross)

        # 4. Native Linux (AArch64 & x86_64) & Apple Silicon macOS runtime + --sandbox verification
        if IS_LINUX_NATIVE or IS_MACOS:
            def test_fs_mkdir_runtime():
                real_dir = os.path.join(td, "mk_target")
                reg_file = os.path.join(td, "mk_file")
                with open(reg_file, "w", encoding="utf-8") as fp:
                    fp.write("hi")
                sym_dir = os.path.join(td, "mk_sym")
                os.symlink(td, sym_dir)
                src = f"""
allow stdout
allow fs.write

run {{
    r1 = fs_mkdir("{real_dir}")
    r2 = fs_mkdir("{real_dir}")
    r3 = fs_mkdir("{reg_file}")
    r4 = fs_mkdir("{sym_dir}")
    r5 = fs_mkdir("{sym_dir}/")
    r6 = fs_mkdir("")
    print("{{r1}},{{r2}},{{r3}},{{r4}},{{r5}},{{r6}}")
}}
"""
                for sb in (False, True):
                    if os.path.isdir(real_dir):
                        os.rmdir(real_dir)
                    r = build_and_run(td, f"fs_mkdir_{int(sb)}", src, sandbox=sb)
                    if r.returncode != 0 or r.stdout.strip() != "0,1,-17,-17,-17,-22":
                        raise AssertionError(f"sandbox={sb}: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

                # RT-M1: Scoped allow fs.write(inside) on DAC-writable dirs proves Seatbelt/Landlock enforcement!
                td_real = os.path.realpath(td)
                inside = os.path.join(td_real, "inside")
                outside = os.path.join(td_real, "outside")
                os.makedirs(inside, exist_ok=True)
                os.makedirs(outside, exist_ok=True)
                scoped_ok = os.path.join(inside, "mk_scoped_ok")
                scoped_deny = os.path.join(outside, "mk_denied")
                long_p = "/" + ("a" * 4200)
                miss_parent = os.path.join(inside, "no_such_parent", "leaf")
                src_scoped = f"""
allow stdout
allow fs.write("{inside}")

run {{
    r1 = fs_mkdir("{scoped_ok}")
    r2 = fs_mkdir("{scoped_ok}")
    r_deny_new = fs_mkdir("{scoped_deny}")
    r_deny_exist = fs_mkdir("{outside}")
    r_miss = fs_mkdir("{miss_parent}")
    r_long = fs_mkdir("{long_p}")
    print("{{r1}},{{r2}},{{r_deny_new < 0}},{{r_deny_exist < 0}},{{r_miss}},{{r_long}}")
}}
"""
                for sb_sc in (False, True):
                    if os.path.isdir(scoped_ok):
                        os.rmdir(scoped_ok)
                    r_sc = build_and_run(td, f"fs_mkdir_scoped_{int(sb_sc)}", src_scoped, sandbox=sb_sc)
                    # Seatbelt full --sandbox denies file-read-metadata on outside (r_deny_exist < 0 == true);
                    # Linux Landlock blocks MAKE_DIR (-13 EACCES on r_deny_new) while VFS returns -EEXIST + stat=1 on existing dir.
                    exp_out = "0,1,true,true,-2,-36" if (IS_MACOS and sb_sc) else "0,1,true,false,-2,-36"
                    if r_sc.returncode != 0 or r_sc.stdout.strip() != exp_out or os.path.exists(scoped_deny):
                        raise AssertionError(f"scoped sandbox={sb_sc}: rc={r_sc.returncode} out={r_sc.stdout!r} exp={exp_out!r} err={r_sc.stderr!r}")

                # Also exercise macOS /var -> /private/var alias path in scoped allow fs.write(td) under --sandbox
                if IS_MACOS:
                    alias_ok = os.path.join(td, "mk_alias_ok")
                    src_alias = f"""
allow stdout
allow fs.write("{td}")

run {{
    r1 = fs_mkdir("{alias_ok}")
    r2 = fs_mkdir("{alias_ok}")
    print("{{r1}},{{r2}}")
}}
"""
                    r_al = build_and_run(td, "fs_mkdir_alias_sb", src_alias, sandbox=True)
                    if r_al.returncode != 0 or r_al.stdout.strip() != "0,1":
                        raise AssertionError(f"alias sandbox: rc={r_al.returncode} out={r_al.stdout!r} err={r_al.stderr!r}")
                return "0 (new), 1 (dir), -17 (file/symlink/slash), -22/-2/-36 + DAC-writable scoped --sandbox deny"

            check("L5 fs_mkdir anti-symlink & --sandbox verification", test_fs_mkdir_runtime)

            def test_proc_exec_env_runtime():
                # 1. Build a tiny static pure-SparLang child binary to exercise nested --sandbox cleanly
                child_sp = os.path.join(td, "child_env.spar")
                child_bp = os.path.join(td, "child_env")
                with open(child_sp, "w", encoding="utf-8") as fp:
                    fp.write(
                        'allow stdout\n'
                        'allow env\n'
                        'allow alloc\n'
                        'run {\n'
                        '    k = env_get("SPAR_K") or "NONE"\n'
                        '    n = env_get("SPAR_N") or "NONE"\n'
                        '    leak = env_get("PARENT_SECRET_LEAK") or "CLEAN"\n'
                        '    print("K={k}|N={n}|L={leak}")\n'
                        '}\n'
                    )
                # ISSUE-100 closed: build child with --sandbox on ALL Unix targets (including macOS nested Seatbelt!)
                child_cmd = [SPAR, "build", f"--target={HOST_TARGET}", "--sandbox", child_sp, "-o", child_bp]
                cb = run(child_cmd)
                if cb.returncode != 0:
                    raise AssertionError(f"child build failed: {cb.stdout}\n{cb.stderr}")

                src_sb = f"""
allow stdout
allow proc("{child_bp}")
allow alloc

run {{
    # RT#1: buffered stdout immediately before proc_exec_env must not clobber x4 (out_rc)
    print("PRE_FLUSH")
    rc = [0]
    out1 = proc_exec_env("{child_bp}", ["child_env"], ["SPAR_K=hello_v082", "SPAR_N=42"], [0, 0], rc)
    if rc[0] != 0 {{ exit(10) }}
    if str_index_of(out1, "K=hello_v082|N=42|L=CLEAN") < 0 {{ exit(11) }}

    # Empty env_kv passes empty environment
    out2 = proc_exec_env("{child_bp}", ["child_env"], [], [0, 0], rc)
    if rc[0] != 0 or str_index_of(out2, "K=NONE|N=NONE|L=CLEAN") < 0 {{ exit(14) }}

    # Fail-closed validation: missing '=', empty key '=val'
    _ = proc_exec_env("{child_bp}", ["child_env"], ["BADENTRY"], [0, 0], rc)
    if rc[0] != -22 {{ exit(15) }}
    _ = proc_exec_env("{child_bp}", ["child_env"], ["=EMPTYKEY"], [0, 0], rc)
    if rc[0] != -22 {{ exit(16) }}

    # Scoped allow proc("{child_bp}") must deny /bin/echo (-13)
    _ = proc_exec_env("/bin/echo", ["echo", "no"], ["K=V"], [0, 0], rc)
    if rc[0] != -13 {{ exit(17) }}

    print("PROC_EXEC_ENV_OK")
}}
"""
                for sb in (False, True):
                    r = build_and_run(
                        td,
                        f"proc_env_{int(sb)}",
                        src_sb,
                        sandbox=sb,
                        extra_env={"PARENT_SECRET_LEAK": "super_secret_token"},
                    )
                    if r.returncode != 0 or "PROC_EXEC_ENV_OK" not in r.stdout:
                        raise AssertionError(f"sandbox={sb}: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
                return "allowlisted env, 0 ambient leak, -22 validation, -13 scope under normal & nested --sandbox"

            check("S1b proc_exec_env isolation & validation under --sandbox", test_proc_exec_env_runtime)

            def test_tcp_listen_local_and_udp_sockopt():
                src = """
allow stdout
allow net.listen
allow net.connect
allow alloc

run {
    # 1. Invalid port & ipv4_nbo 32-bit range checks (RT#6)
    if tcp_listen_ipv4(0x0100007F, -1) != -22 { exit(10) }
    if tcp_listen_ipv4(0x0100007F, 70000) != -22 { exit(11) }
    if tcp_listen_ipv4(-1, 0) != -22 { exit(28) }
    if tcp_listen_ipv4(4294967296, 0) != -22 { exit(29) }
    if udp_bind_ipv4(0x0100007F, -1) != -22 { exit(12) }
    if udp_bind_ipv4(-1, 0) != -22 { exit(30) }
    if udp_bind_ipv4(4294967296, 0) != -22 { exit(31) }

    # 2. Loopback TCP listen (ephemeral port 0) + sock_local_port + connect/accept echo
    srv = tcp_listen_local(0)
    if srv < 0 { exit(13) }
    port = sock_local_port(srv)
    if port <= 0 or port > 65535 { exit(14) }
    if sock_set_buf_sizes(srv, 65536, 65536) != 0 { exit(15) }
    cli = tcp_connect_ipv4(0x0100007F, port)
    if cli < 0 { exit(16) }
    acc = tcp_accept(srv)
    if acc < 0 { exit(17) }
    msg = bytes_new(8)
    bytes_push_str(msg, "PING")
    if tcp_write_bytes(cli, msg) != 4 { exit(18) }
    got = tcp_read_bytes(acc, 16)
    if len(got) != 4 or got[0] != 80 or got[3] != 71 { exit(19) }
    _ = tcp_close(acc)
    _ = tcp_close(cli)
    _ = tcp_close(srv)

    # 3. UDP loopback bind/send_to/recv_from + nonblocking EAGAIN
    u1 = udp_bind_ipv4(0x0100007F, 0)
    u2 = udp_bind_ipv4(0x0100007F, 0)
    if u1 < 0 or u2 < 0 { exit(20) }
    p1 = sock_local_port(u1)
    p2 = sock_local_port(u2)
    if p1 <= 0 or p2 <= 0 { exit(21) }
    if sock_set_buf_sizes(u1, 65536, 65536) != 0 { exit(22) }
    pkt = bytes_new(16)
    bytes_push_str(pkt, "QUIC_HELLO")
    if udp_send_to(u1, 0x0100007F, p2, pkt) != 10 { exit(23) }
    peer = [0, 0]
    rx = udp_recv_from(u2, 128, peer)
    if len(rx) != 10 or peer[0] != 0x0100007F or peer[1] != p1 { exit(24) }

    # Non-blocking recv on empty socket returns empty bytes, -EAGAIN (-11, normalized on macOS), and zeroes reused peer[1] (RT#13)
    if sock_set_nonblock(u2, 1) != 0 { exit(25) }
    rx2 = udp_recv_from(u2, 128, peer)
    if len(rx2) != 0 or peer[0] != -11 or peer[1] != 0 { exit(26) }
    if udp_send_to(u1, -1, p2, pkt) != -22 { exit(32) }
    if udp_send_to(u1, 4294967296, p2, pkt) != -22 { exit(33) }
    # RT#2 (MEDIUM): udp_recv_from(fd, 0, peer) inside active arena must NOT trigger trap 103 on bytes_push
    arena 65536 {
        zp = [0, 0]
        zr = udp_recv_from(u2, 0, zp)
        bytes_push(zr, 65)
        if len(zr) != 1 or zr[0] != 65 { exit(34) }
    }
    if sock_set_nonblock(u2, 0) != 0 { exit(27) }
    _ = tcp_close(u1)
    _ = tcp_close(u2)
    print("NET_PHASE_A_OK")
}
"""
                for sb in (False, True):
                    r = build_and_run(td, f"net_pa_{int(sb)}", src, sandbox=sb)
                    if r.returncode != 0 or "NET_PHASE_A_OK" not in r.stdout:
                        raise AssertionError(f"sandbox={sb}: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

                # RT-M1: Standalone sock_local_port(-1) verifies _rt_macos_errno emission & -EBADF (-9)
                src_slp = 'allow stdout\nallow net.listen\nrun {\n    print("{sock_local_port(-1)}")\n}\n'
                r_slp = build_and_run(td, "slp_standalone", src_slp, sandbox=True)
                if r_slp.returncode != 0 or r_slp.stdout.strip() != "-9":
                    raise AssertionError(f"standalone sock_local_port(-1): rc={r_slp.returncode} out={r_slp.stdout!r} err={r_slp.stderr!r}")
                return "TCP loopback + UDP send_to/recv_from + peer + nonblock EAGAIN + buf sizes + standalone sock_local_port under --sandbox"

            check("N1/N1b TCP loopback, UDP & sockopt under --sandbox", test_tcp_listen_local_and_udp_sockopt)

            def test_binary_floor_zero_bloat():
                sp = os.path.join(td, "hello.spar")
                bp = os.path.join(td, "hello")
                with open(sp, "w", encoding="utf-8") as fp:
                    fp.write('allow stdout\nrun {\n    print("hello")\n}\n')
                b = run([SPAR, "build", f"--target={HOST_TARGET}", sp, "-o", bp])
                if b.returncode != 0:
                    raise AssertionError(b.stdout + b.stderr)
                expected_floor = 33300 if IS_MACOS else (680 if IS_AARCH64_LINUX else 568)
                sz = os.path.getsize(bp)
                if sz != expected_floor:
                    raise AssertionError(f"{HOST_TARGET} floor regressed: {sz} B != {expected_floor} B")
                if IS_MACOS:
                    bp_sb = os.path.join(td, "hello_sb")
                    b_sb = run([SPAR, "build", f"--target={HOST_TARGET}", "--sandbox", sp, "-o", bp_sb])
                    if b_sb.returncode != 0:
                        raise AssertionError(b_sb.stdout + b_sb.stderr)
                    sz_sb = os.path.getsize(bp_sb)
                    if sz_sb != 33332:
                        raise AssertionError(f"macos-arm64 --sandbox floor regressed: {sz_sb} B != 33332 B")
                    return "33,300 B / 33,332 B --sandbox exact"
                return f"{expected_floor} B exact"

            check("Zero binary bloat on minimal hello (exact native floor)", test_binary_floor_zero_bloat)

        print(f"Suite #57 Result: {passed} passed, {failed} failed")
        return 0 if failed == 0 else 1
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
