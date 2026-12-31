#!/usr/bin/env python3
"""
SparLang v0.9.1 Track 2 P2 — `std/mesh` Mutually Authenticated PQC Peer Tunnels
(`X25519 + ML-KEM-768 + ML-DSA-65`) & Framed RPC atop `std/quic`

Verifies:
  1. `L1` `priv` encapsulation (`E0504`) on `MeshPqcTunnel`, `QuicConn.exporter_secret`,
     and internal `_mp_*` helpers.
  2. Full end-to-end Hybrid PQC QUIC + RFC 8446 §7.5 channel-bound mutual FIPS 204
     `ML-DSA-65` handshake, pre-auth RPC fail-closed gating, pipelined & sequential
     framed RPCs (`REQ`, `RESP`, `ERR`), 1-RTT key rotation, flow credit, & close zeroization.
  3. Live OS loopback UDP (`127.0.0.1`) mutual-PQC tunnel + RPC under Linux `--sandbox`.
  4. Cryptographic attack resistance: wrong pinned peer pk (poisoning tunnel on failure),
     degenerate `t1 == 0` pk, fake `sk` PCT rejection, anti-aliasing, and cross-session
     MITM channel-binding proof!
  5. Cross-target compilation across all 5 native targets (`aarch64`, `x86_64`,
     `macos-arm64`, `windows-x86_64`, `windows-arm64`).
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def run(cmd, cwd=ROOT, timeout=180):
    env = dict(os.environ)
    env["SPAR_HOME"] = ROOT
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def build_and_run(td, name, src, sandbox=False):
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
    r = run([bp], cwd=td)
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
    print("SparLang v0.9.1 Track 2 P2: std/mesh Mutually Authenticated PQC Tunnels")
    print("=" * 72)

    with tempfile.TemporaryDirectory(prefix="spar_v091_mesh_pqc_") as td:
        # 1. L1 `priv` Encapsulation (`E0504`)
        def test_l1_priv_e0504():
            hdr = (
                "allow alloc\nallow clock\nallow net.listen\nallow net.connect\n"
                "use std/mesh allow net.listen, net.connect, alloc, clock\n"
                "use std/crypto allow alloc\n"
            )
            setup = (
                "run {\n"
                "    s1 = bytes_new(32); s2 = bytes_new(32); id = bytes_new(8)\n"
                "    for i in 0..32 { bytes_push(s1, (i + 1) & 255); bytes_push(s2, (i + 9) & 255) }\n"
                "    for i in 0..8 { bytes_push(id, 65 + i) }\n"
                "    pk1 = bytes_new(1968); sk1 = bytes_new(4048); pk2 = bytes_new(1968); sk2 = bytes_new(4048)\n"
                "    _ = ml_dsa_65_keygen(s1, pk1, sk1); _ = ml_dsa_65_keygen(s2, pk2, sk2)\n"
                "    t = mesh_pqc_client_new(\"c\", pk1, sk1, pk2, id, id) catch _e { return }\n"
            )
            cases = [
                ("read_local_sk", hdr + setup + "    _x = len(t.local_sk)\n}\n"),
                ("read_local_pk", hdr + setup + "    _x = len(t.local_pk)\n}\n"),
                ("read_pinned_pk", hdr + setup + "    _x = len(t.pinned_peer_pk)\n}\n"),
                ("read_qc", hdr + setup + "    _x = quic_state(t.qc)\n}\n"),
                ("read_st", hdr + setup + "    _x = t.st[1]\n}\n"),
                ("read_rpc_rx_c", hdr + setup + "    _x = len(t.rpc_rx_c)\n}\n"),
                ("write_local_id", hdr + setup + "    t.local_id = \"forged\"\n}\n"),
                ("with_copy", hdr + setup + "    _t2 = t with { local_id: \"forged\" }\n}\n"),
                ("direct_ctor", hdr + "use std/quic allow alloc\nrun {\n    d = bytes_new(8); for i in 0..8 { bytes_push(d, i + 1) }\n    q = quic_client_new(d, d, 65536, 32768) catch _e { return }\n    _t = MeshPqcTunnel(qc: q, st: ints_new(9), local_id: \"x\", remote_id_buf: bytes_new(1), local_pk: bytes_new(1), local_sk: bytes_new(1), pinned_peer_pk: bytes_new(1), mauth_rx: bytes_new(1), rpc_rx_c: bytes_new(1), rpc_rx_s: bytes_new(1))\n}\n"),
                ("priv_fn", hdr + "run {\n    _z = _mp_zero32()\n}\n"),
                ("quic_exporter_secret", "allow alloc\nuse std/quic allow alloc\nrun {\n    d = bytes_new(8); for i in 0..8 { bytes_push(d, i + 1) }\n    c = quic_client_new(d, d, 65536, 32768) catch _e { return }\n    _x = len(c.exporter_secret)\n}\n"),
            ]
            for tag, src in cases:
                sp = os.path.join(td, f"priv_{tag}.spar")
                with open(sp, "w", encoding="utf-8") as fp:
                    fp.write(src)
                rc = run([SPAR, "check", sp], cwd=td)
                if rc.returncode == 0 or "E0504" not in (rc.stdout + rc.stderr):
                    raise AssertionError(f"{tag} did not emit E0504: rc={rc.returncode} out={rc.stdout} err={rc.stderr}")
            return f"{len(cases)}/{len(cases)} E0504 encapsulation rejections"

        check("1. L1 priv encapsulation (MeshPqcTunnel + QuicConn.exporter_secret -> E0504)", test_l1_priv_e0504)

        # 2. Full Mutual PQC Tunnel + Framed RPC + Key Update + Flow Credit + Close Zeroization
        def test_full_pqc_tunnel_and_rpc():
            src = '''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect
use std/mesh allow net.listen, net.connect, alloc, clock
use std/crypto allow alloc

run {
    sc = bytes_new(32); ss = bytes_new(32); z32 = bytes_new(32)
    for i in 0..32 {
        bytes_push(sc, (i * 3 + 5) & 255)
        bytes_push(ss, (i * 7 + 11) & 255)
        bytes_push(z32, 0)
    }
    cpk = bytes_new(1968); csk = bytes_new(4048)
    spk = bytes_new(1968); ssk = bytes_new(4048)
    _ = ml_dsa_65_keygen(sc, cpk, csk)
    _ = ml_dsa_65_keygen(ss, spk, ssk)

    dcid = bytes_new(8); scid_c = bytes_new(8); scid_s = bytes_new(8)
    for i in 0..8 {
        bytes_push(dcid, (0x10 + i) & 255)
        bytes_push(scid_c, (0x20 + i) & 255)
        bytes_push(scid_s, (0x30 + i) & 255)
    }

    cli = mesh_pqc_client_new("node:alpha", cpk, csk, spk, dcid, scid_c) catch _e { return }
    srv = mesh_pqc_server_new("node:beta", spk, ssk, cpk, scid_s) catch _e { return }
    cli_copy = cli

    # Mutate caller's key buffers post-init -> anti-aliasing must keep tunnel unaffected!
    bytes_set(csk, 0, bytes_get(csk, 0) ^ 255)
    bytes_set(spk, 0, bytes_get(spk, 0) ^ 255)

    # Pre-auth RPC must fail closed!
    pre_rpc_blocked = false
    _pr = mesh_pqc_rpc_call(cli, "ping", bytes_new(0)) catch _e {
        pre_rpc_blocked = true
        bytes_new(0)
    }

    # Step 1: QUIC Hybrid PQC (X25519 + ML-KEM-768) handshake
    p1 = mesh_pqc_start_handshake(cli) catch _e { return }
    p2 = mesh_pqc_process_packet(srv, p1) catch _e { return }
    p3 = mesh_pqc_process_packet(cli, p2) catch _e { return }
    _p4 = mesh_pqc_process_packet(srv, p3) catch _e { return }

    # RFC 8446 §7.5 Channel Binding matches identically on both peers
    cb_c = mesh_pqc_channel_binding(cli) catch _e { return }
    cb_s = mesh_pqc_channel_binding(srv) catch _e { return }
    cb_ok = (len(cb_c) == 32) and (ct_eq_bytes(cb_c, cb_s) and (not bytes_is_all_zero(cb_c)))

    # Still NOT authenticated before ML-DSA-65 mutual auth!
    pre_mauth_blocked = (not mesh_pqc_is_authenticated(cli)) and (not mesh_pqc_is_authenticated(srv))

    # Step 2: Channel-bound Mutual FIPS 204 ML-DSA-65 Auth on Stream 0
    ac = mesh_pqc_send_auth(cli, z32) catch _e { return }
    _ = mesh_pqc_process_packet(srv, ac) catch _e { return }
    srv_verified_cli = mesh_pqc_poll_auth(srv) catch _e { false }
    as_pkt = mesh_pqc_send_auth(srv, z32) catch _e { return }
    _ = mesh_pqc_process_packet(cli, as_pkt) catch _e { return }
    cli_verified_srv = mesh_pqc_poll_auth(cli) catch _e { false }

    auth_ok = srv_verified_cli and (cli_verified_srv and (mesh_pqc_is_authenticated(cli) and mesh_pqc_is_authenticated(srv)))
    ids_ok = (mesh_pqc_remote_id(cli) == "node:beta") and (mesh_pqc_remote_id(srv) == "node:alpha")

    # Duplicate send_auth rejected
    dup_auth_rej = false
    _da = mesh_pqc_send_auth(cli, z32) catch _e {
        dup_auth_rej = true
        bytes_new(0)
    }

    # Step 3: Pipelined Framed RPCs (REQ 1 + REQ 2, then RESP 1 + ERR 2)
    pay1 = bytes_new(8)
    bytes_push(pay1, 72); bytes_push(pay1, 105)
    req1_pkt = mesh_pqc_rpc_call(cli, "infer.step", pay1) catch _e { return }
    id1 = mesh_pqc_rpc_last_req_id(cli)
    req2_pkt = mesh_pqc_rpc_call(cli, "health.check", bytes_new(0)) catch _e { return }
    id2 = mesh_pqc_rpc_last_req_id(cli)

    _ = mesh_pqc_process_packet(srv, req1_pkt) catch _e { return }
    _ = mesh_pqc_process_packet(srv, req2_pkt) catch _e { return }

    has1 = mesh_pqc_rpc_has_frame(srv)
    f1 = mesh_pqc_rpc_recv(srv) catch _e { return }
    has2 = mesh_pqc_rpc_has_frame(srv)
    f2 = mesh_pqc_rpc_recv(srv) catch _e { return }
    has3 = not mesh_pqc_rpc_has_frame(srv)
    req_ok = has1 and (has2 and (has3 and ((f1.kind == MESH_RPC_REQ) and ((f1.req_id == id1) and ((f1.method == "infer.step") and ((len(f1.payload) == 2) and ((f2.kind == MESH_RPC_REQ) and ((f2.req_id == id2) and ((f2.method == "health.check") and (len(f2.payload) == 0))))))))))

    # Key update + flow credit mid-session!
    _ku = mesh_pqc_key_update(srv) catch _e { return }
    cr_pkt = mesh_pqc_send_credit(srv, 65536) catch _e { return }
    _ = mesh_pqc_process_packet(cli, cr_pkt) catch _e { return }

    # Server sends RESP for req 1 and ERR for req 2 under rotated 1-RTT key!
    rp1 = bytes_new(8)
    bytes_push(rp1, 79); bytes_push(rp1, 75)
    resp1_pkt = mesh_pqc_rpc_reply(srv, f1.req_id, rp1) catch _e { return }
    err2_pkt = mesh_pqc_rpc_error(srv, f2.req_id, "quota_exceeded") catch _e { return }
    _ = mesh_pqc_process_packet(cli, resp1_pkt) catch _e { return }
    _ = mesh_pqc_process_packet(cli, err2_pkt) catch _e { return }

    rf1 = mesh_pqc_rpc_recv(cli) catch _e { return }
    rf2 = mesh_pqc_rpc_recv(cli) catch _e { return }
    resp_ok = (rf1.kind == MESH_RPC_RESP) and ((rf1.req_id == id1) and ((str_slice(rf1.payload, 0, len(rf1.payload)) == "OK") and ((rf2.kind == MESH_RPC_ERR) and ((rf2.req_id == id2) and (str_slice(rf2.payload, 0, len(rf2.payload)) == "quota_exceeded")))))

    # Terminal close zeroizes secret keys and invalidates all copies
    mesh_pqc_close(cli)
    close_ok = (not mesh_pqc_is_authenticated(cli)) and ((not mesh_pqc_is_authenticated(cli_copy)) and (mesh_pqc_phase(cli_copy) == MESH_PQC_PHASE_CLOSED))
    post_close_rej = false
    _pc = mesh_pqc_rpc_call(cli_copy, "after.close", bytes_new(0)) catch _e {
        post_close_rej = true
        bytes_new(0)
    }
    mesh_pqc_close(srv)

    print("PQC_MESH_OK:", pre_rpc_blocked, cb_ok, pre_mauth_blocked, auth_ok, ids_ok, dup_auth_rej, req_ok, resp_ok, close_ok, post_close_rej)
}
'''
            out = build_and_run(td, "mesh_pqc_full", src)
            assert out.strip() == "PQC_MESH_OK: true true true true true true true true true true", out
            return "X25519+ML-KEM-768+ML-DSA-65 mutual auth, RFC8446 EKM, pipelined REQ/RESP/ERR, key-update, credit, close zeroize"

        check("2. Full mutual PQC tunnel + pipelined RPC + key rotation + close", test_full_pqc_tunnel_and_rpc)

        # 3. Live Loopback UDP Mutual PQC Tunnel + RPC under Linux --sandbox
        def test_live_udp_sandbox():
            src = '''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect
use std/mesh allow net.listen, net.connect, alloc, clock
use std/crypto allow alloc

run {
    sc = bytes_new(32); ss = bytes_new(32); z32 = bytes_new(32)
    for i in 0..32 {
        bytes_push(sc, (i * 5 + 2) & 255)
        bytes_push(ss, (i * 9 + 4) & 255)
        bytes_push(z32, 0)
    }
    cpk = bytes_new(1968); csk = bytes_new(4048)
    spk = bytes_new(1968); ssk = bytes_new(4048)
    _ = ml_dsa_65_keygen(sc, cpk, csk)
    _ = ml_dsa_65_keygen(ss, spk, ssk)
    dcid = bytes_new(8); scid_c = bytes_new(8); scid_s = bytes_new(8)
    for i in 0..8 {
        bytes_push(dcid, (1 + i) & 255)
        bytes_push(scid_c, (21 + i) & 255)
        bytes_push(scid_s, (41 + i) & 255)
    }

    sfd = udp_bind_ipv4(0x0100007F, 0)
    cfd = udp_bind_ipv4(0x0100007F, 0)
    sport = sock_local_port(sfd)
    cport = sock_local_port(cfd)
    peer = [0, 0]

    cli = mesh_pqc_client_new("udp:cli", cpk, csk, spk, dcid, scid_c) catch _e { return }
    srv = mesh_pqc_server_new("udp:srv", spk, ssk, cpk, scid_s) catch _e { return }

    # QUIC handshake over real OS UDP loopback
    p1 = mesh_pqc_start_handshake(cli) catch _e { return }
    _ = udp_send_to(cfd, 0x0100007F, sport, p1)
    r1 = udp_recv_from(sfd, 16384, peer)
    p2 = mesh_pqc_process_packet(srv, r1) catch _e { return }
    _ = udp_send_to(sfd, 0x0100007F, cport, p2)
    r2 = udp_recv_from(cfd, 16384, peer)
    p3 = mesh_pqc_process_packet(cli, r2) catch _e { return }
    _ = udp_send_to(cfd, 0x0100007F, sport, p3)
    r3 = udp_recv_from(sfd, 16384, peer)
    _ = mesh_pqc_process_packet(srv, r3) catch _e { return }

    # Mutual ML-DSA-65 Auth over live UDP
    ac = mesh_pqc_send_auth(cli, z32) catch _e { return }
    _ = udp_send_to(cfd, 0x0100007F, sport, ac)
    rac = udp_recv_from(sfd, 16384, peer)
    _ = mesh_pqc_process_packet(srv, rac) catch _e { return }
    ok_s = mesh_pqc_poll_auth(srv) catch _e { false }
    as_pkt = mesh_pqc_send_auth(srv, z32) catch _e { return }
    _ = udp_send_to(sfd, 0x0100007F, cport, as_pkt)
    ras = udp_recv_from(cfd, 16384, peer)
    _ = mesh_pqc_process_packet(cli, ras) catch _e { return }
    ok_c = mesh_pqc_poll_auth(cli) catch _e { false }

    # Live RPC call & reply over encrypted UDP PQC tunnel
    req_pay = bytes_new(8)
    bytes_push(req_pay, 65); bytes_push(req_pay, 66); bytes_push(req_pay, 67)
    rpkt = mesh_pqc_rpc_call(cli, "kv.put", req_pay) catch _e { return }
    _ = udp_send_to(cfd, 0x0100007F, sport, rpkt)
    rr = udp_recv_from(sfd, 16384, peer)
    _ = mesh_pqc_process_packet(srv, rr) catch _e { return }
    rf = mesh_pqc_rpc_recv(srv) catch _e { return }
    ans = bytes_new(8); bytes_push(ans, 49)
    apkt = mesh_pqc_rpc_reply(srv, rf.req_id, ans) catch _e { return }
    _ = udp_send_to(sfd, 0x0100007F, cport, apkt)
    ra = udp_recv_from(cfd, 16384, peer)
    _ = mesh_pqc_process_packet(cli, ra) catch _e { return }
    af = mesh_pqc_rpc_recv(cli) catch _e { return }

    mesh_pqc_close(cli)
    mesh_pqc_close(srv)
    tcp_close(cfd)
    tcp_close(sfd)

    ok = ok_s and (ok_c and ((rf.method == "kv.put") and ((len(rf.payload) == 3) and ((af.kind == MESH_RPC_RESP) and (af.req_id == rf.req_id)))))
    print("UDP_PQC_OK:", ok)
}
'''
            out = build_and_run(td, "mesh_pqc_udp", src, sandbox=True)
            assert out.strip() == "UDP_PQC_OK: true", out
            return "live 127.0.0.1 UDP QUIC + ML-DSA-65 mutual auth + RPC under --sandbox"

        check("3. Live loopback UDP mutual PQC tunnel + RPC under --sandbox", test_live_udp_sandbox)

        # 4. Adversarial Cryptographic Attacks (Wrong Peer, Degenerate PK, Fake SK PCT, MITM Channel Binding)
        def test_adversarial_attacks():
            src = '''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect
use std/mesh allow net.listen, net.connect, alloc, clock
use std/crypto allow alloc

run {
    sc = bytes_new(32); ss = bytes_new(32); sr = bytes_new(32); z32 = bytes_new(32)
    for i in 0..32 {
        bytes_push(sc, (i * 3 + 1) & 255)
        bytes_push(ss, (i * 5 + 2) & 255)
        bytes_push(sr, (i * 11 + 3) & 255)
        bytes_push(z32, 0)
    }
    cpk = bytes_new(1968); csk = bytes_new(4048)
    spk = bytes_new(1968); ssk = bytes_new(4048)
    rpk = bytes_new(1968); rsk = bytes_new(4048)
    _ = ml_dsa_65_keygen(sc, cpk, csk)
    _ = ml_dsa_65_keygen(ss, spk, ssk)
    _ = ml_dsa_65_keygen(sr, rpk, rsk)

    dcid = bytes_new(8); scid_c = bytes_new(8); scid_s = bytes_new(8)
    for i in 0..8 {
        bytes_push(dcid, (0x40 + i) & 255)
        bytes_push(scid_c, (0x50 + i) & 255)
        bytes_push(scid_s, (0x60 + i) & 255)
    }

    # 4a. Degenerate t1 == 0 pinned_peer_pk rejected
    pk_degen = bytes_new(1952)
    for i in 0..1952 {
        if i < 32 { bytes_push(pk_degen, (i + 1) & 255) } else { bytes_push(pk_degen, 0) }
    }
    degen_rej = false
    _d1 = mesh_pqc_client_new("c", cpk, csk, pk_degen, dcid, scid_c) catch _e {
        degen_rej = true
        mesh_pqc_server_new("s", spk, ssk, cpk, scid_s) catch _e2 { return }
    }

    # 4b. Fake sk with matching rho+tr but s1=s2=t0=0 rejected by FIPS 204 PCT
    ctr = shake256_bytes(cpk, 64)
    fake_sk = bytes_new(4048)
    for i in 0..32 { bytes_push(fake_sk, bytes_get(cpk, i)) }
    for i in 0..32 { bytes_push(fake_sk, 0) }
    for i in 0..64 { bytes_push(fake_sk, bytes_get(ctr, i)) }
    for i in 0..1408 { bytes_push(fake_sk, 0x44) }
    for i in 0..2496 { bytes_push(fake_sk, 0) }
    pct_rej = false
    _d2 = mesh_pqc_client_new("c", cpk, fake_sk, spk, dcid, scid_c) catch _e {
        pct_rej = true
        mesh_pqc_server_new("s", spk, ssk, cpk, scid_s) catch _e2 { return }
    }

    # 4c. Rogue client (presenting rpk when server pins cpk) fails closed AND poisons tunnel!
    rogue_cli = mesh_pqc_client_new("node:rogue", rpk, rsk, spk, dcid, scid_c) catch _e { return }
    srv = mesh_pqc_server_new("node:srv", spk, ssk, cpk, scid_s) catch _e { return }
    p1 = mesh_pqc_start_handshake(rogue_cli) catch _e { return }
    p2 = mesh_pqc_process_packet(srv, p1) catch _e { return }
    p3 = mesh_pqc_process_packet(rogue_cli, p2) catch _e { return }
    _ = mesh_pqc_process_packet(srv, p3) catch _e { return }
    ac_rogue = mesh_pqc_send_auth(rogue_cli, z32) catch _e { return }
    _ = mesh_pqc_process_packet(srv, ac_rogue) catch _e { return }
    rogue_rej = false
    _rp = mesh_pqc_poll_auth(srv) catch _e {
        rogue_rej = true
        false
    }
    srv_poisoned = (mesh_pqc_phase(srv) == MESH_PQC_PHASE_CLOSED) and (not mesh_pqc_is_authenticated(srv))
    mesh_pqc_close(rogue_cli)

    # 4d. Channel-binding uniqueness across two distinct sessions (defeats cross-session MITM relay!)
    dcid2 = bytes_new(8)
    for i in 0..8 { bytes_push(dcid2, (0x70 + i) & 255) }
    cA = mesh_pqc_client_new("c", cpk, csk, spk, dcid, scid_c) catch _e { return }
    sA = mesh_pqc_server_new("s", spk, ssk, cpk, scid_s) catch _e { return }
    pa1 = mesh_pqc_start_handshake(cA) catch _e { return }
    pa2 = mesh_pqc_process_packet(sA, pa1) catch _e { return }
    pa3 = mesh_pqc_process_packet(cA, pa2) catch _e { return }
    _ = mesh_pqc_process_packet(sA, pa3) catch _e { return }

    cB = mesh_pqc_client_new("c", cpk, csk, spk, dcid2, scid_c) catch _e { return }
    sB = mesh_pqc_server_new("s", spk, ssk, cpk, scid_s) catch _e { return }
    pb1 = mesh_pqc_start_handshake(cB) catch _e { return }
    pb2 = mesh_pqc_process_packet(sB, pb1) catch _e { return }
    pb3 = mesh_pqc_process_packet(cB, pb2) catch _e { return }
    _ = mesh_pqc_process_packet(sB, pb3) catch _e { return }

    ekmA = mesh_pqc_channel_binding(cA) catch _e { return }
    ekmB = mesh_pqc_channel_binding(cB) catch _e { return }
    ekm_unique = not ct_eq_bytes(ekmA, ekmB)
    mesh_pqc_close(cA); mesh_pqc_close(sA); mesh_pqc_close(cB); mesh_pqc_close(sB)

    print("ATK_OK:", degen_rej, pct_rej, rogue_rej, srv_poisoned, ekm_unique)
}
'''
            out = build_and_run(td, "mesh_pqc_atk", src)
            assert out.strip() == "ATK_OK: true true true true true", out
            return "degenerate t1==0 pk, fake sk PCT, rogue peer poison, & session-unique RFC8446 EKM verified"

        check("4. Adversarial cryptographic attack matrix", test_adversarial_attacks)

        # 5. Red-Team Permanent Regressions (H1, H2, H3, H4, M1, M2, M3, L1, L2)
        def test_red_team_regressions():
            src = '''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect
use std/mesh allow net.listen, net.connect, alloc, clock
use std/quic allow alloc
use std/crypto allow alloc

run {
    # RT-EKM (M1/M3/L2): Direct RFC 8446 §7.5 quic_export_keying_material bounds & lifecycle
    dc = bytes_new(8); sc1 = bytes_new(8); sc2 = bytes_new(8)
    for i in 0..8 {
        bytes_push(dc, (0x80 + i) & 255)
        bytes_push(sc1, (0x90 + i) & 255)
        bytes_push(sc2, (0xA0 + i) & 255)
    }
    qc = quic_client_new(dc, sc1, 131072, 65536) catch _e { return }
    qs = quic_server_new(sc2, 131072, 65536) catch _e { return }
    _ = quic_allow_external_auth_insecure(qc) catch _e { return }
    _ = quic_allow_external_auth_insecure(qs) catch _e { return }
    # Rejected before ESTABLISHED (INIT)
    ekm_init_rej = false
    _ei = quic_export_keying_material(qc, "test-label", bytes_new(0), 32) catch _e { ekm_init_rej = true; bytes_new(0) }
    q1 = quic_client_start_handshake(qc) catch _e { return }
    q2 = quic_process_packet(qs, q1) catch _e { return }
    q3 = quic_process_packet(qc, q2) catch _e { return }
    _ = quic_process_packet(qs, q3) catch _e { return }
    # out_len = 1, 32, 64 (multi-block HKDF!) match between client and server
    e1c = quic_export_keying_material(qc, "EXPORTER-t", bytes_new(0), 1) catch _e { return }
    e1s = quic_export_keying_material(qs, "EXPORTER-t", bytes_new(0), 1) catch _e { return }
    e64c = quic_export_keying_material(qc, "EXPORTER-t", bytes_new(0), 64) catch _e { return }
    e64s = quic_export_keying_material(qs, "EXPORTER-t", bytes_new(0), 64) catch _e { return }
    ctx_a = bytes_new(4); bytes_push(ctx_a, 1)
    ctx_b = bytes_new(4); bytes_push(ctx_b, 2)
    ea = quic_export_keying_material(qc, "EXPORTER-a", ctx_a, 32) catch _e { return }
    eb = quic_export_keying_material(qc, "EXPORTER-a", ctx_b, 32) catch _e { return }
    ec = quic_export_keying_material(qc, "EXPORTER-b", ctx_a, 32) catch _e { return }
    ekm_vals_ok = (len(e1c) == 1) and (ct_eq_bytes(e1c, e1s) and ((len(e64c) == 64) and (ct_eq_bytes(e64c, e64s) and ((not ct_eq_bytes(ea, eb)) and (not ct_eq_bytes(ea, ec))))))
    # out_len 0 / 65 / NUL-or-non-ASCII label rejected
    ekm_0_rej = false
    _e0 = quic_export_keying_material(qc, "EXPORTER-a", ctx_a, 0) catch _e { ekm_0_rej = true; bytes_new(0) }
    ekm_65_rej = false
    _e65 = quic_export_keying_material(qc, "EXPORTER-a", ctx_a, 65) catch _e { ekm_65_rej = true; bytes_new(0) }
    bad_lbl_b = bytes_new(8); bytes_push(bad_lbl_b, 65); bytes_push(bad_lbl_b, 0); bytes_push(bad_lbl_b, 66)
    bad_lbl = str_slice(bad_lbl_b, 0, 3)
    ekm_nul_rej = false
    _en = quic_export_keying_material(qc, bad_lbl, ctx_a, 32) catch _e { ekm_nul_rej = true; bytes_new(0) }
    # DRAINING zeroizes exporter_secret & rejects EKM
    _cl = quic_build_close(qc, 0, "bye") catch _e { return }
    ekm_drain_rej = false
    _ed = quic_export_keying_material(qc, "EXPORTER-a", ctx_a, 32) catch _e { ekm_drain_rej = true; bytes_new(0) }
    quic_close(qc); quic_close(qs)

    # Setup ML-DSA-65 keys for tunnel RT tests
    sc = bytes_new(32); ss = bytes_new(32); z32 = bytes_new(32)
    for i in 0..32 {
        bytes_push(sc, (i * 13 + 7) & 255)
        bytes_push(ss, (i * 19 + 3) & 255)
        bytes_push(z32, 0)
    }
    cpk = bytes_new(1968); csk = bytes_new(4048)
    spk = bytes_new(1968); ssk = bytes_new(4048)
    _ = ml_dsa_65_keygen(sc, cpk, csk)
    _ = ml_dsa_65_keygen(ss, spk, ssk)

    # RT-H4: Server-first send_auth rejected cleanly, pre-first-RPC send_credit works,
    #        AND full-duplex server-initiated RPC (stream 1, even req_id) + client-initiated RPC (stream 4, odd req_id)!
    cli = mesh_pqc_client_new("rt:cli", cpk, csk, spk, dc, sc1) catch _e { return }
    srv = mesh_pqc_server_new("rt:srv", spk, ssk, cpk, sc2) catch _e { return }
    p1 = mesh_pqc_start_handshake(cli) catch _e { return }
    p2 = mesh_pqc_process_packet(srv, p1) catch _e { return }
    p3 = mesh_pqc_process_packet(cli, p2) catch _e { return }
    _ = mesh_pqc_process_packet(srv, p3) catch _e { return }

    # Server sending auth before receiving client stream 0 must fail cleanly!
    srv_first_rej = false
    _sf = mesh_pqc_send_auth(srv, z32) catch _e { srv_first_rej = true; bytes_new(0) }

    # Complete mutual auth
    ac = mesh_pqc_send_auth(cli, z32) catch _e { return }
    _ = mesh_pqc_process_packet(srv, ac) catch _e { return }
    _ = mesh_pqc_poll_auth(srv) catch _e { false }
    as_p = mesh_pqc_send_auth(srv, z32) catch _e { return }
    _ = mesh_pqc_process_packet(cli, as_p) catch _e { return }
    _ = mesh_pqc_poll_auth(cli) catch _e { false }

    # Pre-first-RPC mesh_pqc_send_credit succeeds (conn credit without crashing on IDLE stream 4!)
    pre_cr = mesh_pqc_send_credit(cli, 32768) catch _e { bytes_new(0) }
    pre_cr_ok = len(pre_cr) > 0
    _ = mesh_pqc_process_packet(srv, pre_cr) catch _e { return }

    # Server-initiated RPC call -> Client receives & replies -> Server receives!
    spay = bytes_new(4); bytes_push(spay, 83); bytes_push(spay, 82)
    sreq_pkt = mesh_pqc_rpc_call(srv, "node.push", spay) catch _e { return }
    sreq_id = mesh_pqc_rpc_last_req_id(srv)
    _ = mesh_pqc_process_packet(cli, sreq_pkt) catch _e { return }
    cf = mesh_pqc_rpc_recv(cli) catch _e { return }
    crep_pay = bytes_new(4); bytes_push(crep_pay, 65)
    crep_pkt = mesh_pqc_rpc_reply(cli, cf.req_id, crep_pay) catch _e { return }
    _ = mesh_pqc_process_packet(srv, crep_pkt) catch _e { return }
    sf = mesh_pqc_rpc_recv(srv) catch _e { return }
    srv_rpc_ok = ((sreq_id & 1) == 0) and ((cf.kind == MESH_RPC_REQ) and ((cf.method == "node.push") and ((sf.kind == MESH_RPC_RESP) and (sf.req_id == sreq_id))))

    # Also test mesh_pqc_send_ack & mesh_pqc_build_close (RT-H2):
    # Sending encrypted CONNECTION_CLOSE immediately moves receiver to MESH_PQC_PHASE_CLOSED!
    ack_pkt = mesh_pqc_send_ack(cli) catch _e { bytes_new(0) }
    ack_ok = len(ack_pkt) > 0
    _ = mesh_pqc_process_packet(srv, ack_pkt) catch _e { return }
    # RT-M2: req_id == 0 rejected on reply
    zero_req_rej = false
    _zr = mesh_pqc_rpc_reply(srv, 0, bytes_new(0)) catch _e { zero_req_rej = true; bytes_new(0) }

    close_pkt = mesh_pqc_build_close(cli, 0, "shutdown") catch _e { return }
    _ = mesh_pqc_process_packet(srv, close_pkt) catch _e { return }
    rt_h2_sync = (mesh_pqc_phase(srv) == MESH_PQC_PHASE_CLOSED) and ((not mesh_pqc_is_authenticated(srv)) and (mesh_pqc_remote_id(cli) == ""))
    rt_h2_poll_fail = false
    _hp = mesh_pqc_poll_auth(srv) catch _e { rt_h2_poll_fail = true; false }

    # RT-H1: Premature FIN on stream 0 (truncated SPMA) must fail closed immediately (no hang!)
    raw_c = quic_client_new(dc, sc1, 131072, 65536) catch _e { return }
    _ = quic_allow_external_auth_insecure(raw_c) catch _e { return }
    srv_h1 = mesh_pqc_server_new("rt:h1", spk, ssk, cpk, sc2) catch _e { return }
    h1p1 = quic_client_start_handshake(raw_c) catch _e { return }
    h1p2 = mesh_pqc_process_packet(srv_h1, h1p1) catch _e { return }
    h1p3 = quic_process_packet(raw_c, h1p2) catch _e { return }
    _ = mesh_pqc_process_packet(srv_h1, h1p3) catch _e { return }
    s0 = quic_open_stream(raw_c) catch _e { return }
    trunc = bytes_new(8); bytes_push(trunc, 83); bytes_push(trunc, 80); bytes_push(trunc, 77); bytes_push(trunc, 65)
    h1_fin = quic_send_stream(raw_c, s0, trunc, true) catch _e { return }
    _ = mesh_pqc_process_packet(srv_h1, h1_fin) catch _e { return }
    rt_h1_premature_fin = false
    _pf = mesh_pqc_poll_auth(srv_h1) catch _e { rt_h1_premature_fin = true; false }
    rt_h1_closed = (mesh_pqc_phase(srv_h1) == MESH_PQC_PHASE_CLOSED)
    quic_close(raw_c)

    # RT-H1b: Exact-length SPMA WITHOUT FIN waits (returns false), then trailing byte fails closed!
    raw_c2 = quic_client_new(dc, sc1, 131072, 65536) catch _e { return }
    _ = quic_allow_external_auth_insecure(raw_c2) catch _e { return }
    srv_h1b = mesh_pqc_server_new("rt:h1b", spk, ssk, cpk, sc2) catch _e { return }
    b1 = quic_client_start_handshake(raw_c2) catch _e { return }
    b2 = mesh_pqc_process_packet(srv_h1b, b1) catch _e { return }
    b3 = quic_process_packet(raw_c2, b2) catch _e { return }
    _ = mesh_pqc_process_packet(srv_h1b, b3) catch _e { return }
    s0b = quic_open_stream(raw_c2) catch _e { return }
    # Build valid-length SPMA header with id="a" (len=1 => need_len=5282), send WITHOUT FIN
    spma_nofin = bytes_new(5300)
    bytes_push(spma_nofin, 83); bytes_push(spma_nofin, 80); bytes_push(spma_nofin, 77); bytes_push(spma_nofin, 65)
    bytes_push(spma_nofin, 1); bytes_push(spma_nofin, 0); bytes_push(spma_nofin, 0); bytes_push(spma_nofin, 0)
    bytes_push(spma_nofin, 0); bytes_push(spma_nofin, 0); bytes_push(spma_nofin, 0); bytes_push(spma_nofin, 1)
    bytes_push(spma_nofin, 97)
    for _ in 0..5269 { bytes_push(spma_nofin, 0) }
    p_nf = quic_send_stream(raw_c2, s0b, spma_nofin, false) catch _e { return }
    _ = mesh_pqc_process_packet(srv_h1b, p_nf) catch _e { return }
    # Without FIN, poll_auth MUST return false (not accept!)
    wait_nofin = not (mesh_pqc_poll_auth(srv_h1b) catch _e { true })
    # Now send 1 trailing garbage byte with FIN -> MUST fail closed!
    trail1 = bytes_new(2); bytes_push(trail1, 42)
    p_tr = quic_send_stream(raw_c2, s0b, trail1, true) catch _e { return }
    _ = mesh_pqc_process_packet(srv_h1b, p_tr) catch _e { return }
    trail_rej = false
    _trp = mesh_pqc_poll_auth(srv_h1b) catch _e { trail_rej = true; false }
    quic_close(raw_c2)

    # RT-H3 & RT-M2: Corrupt SMRP header (bad magic / oversized plen / RESP with method) causes
    # mesh_pqc_rpc_has_frame to return true (NO STALL!) and mesh_pqc_rpc_recv to fail closed!
    # Build an authenticated raw-client -> MeshPqcTunnel server session to inject raw stream-4 SMRP bytes
    raw_c3 = quic_client_new(dc, sc1, 131072, 65536) catch _e { return }
    _ = quic_allow_external_auth_insecure(raw_c3) catch _e { return }
    srv_h3 = mesh_pqc_server_new("rt:h3", spk, ssk, cpk, sc2) catch _e { return }
    c3p1 = quic_client_start_handshake(raw_c3) catch _e { return }
    c3p2 = mesh_pqc_process_packet(srv_h3, c3p1) catch _e { return }
    c3p3 = quic_process_packet(raw_c3, c3p2) catch _e { return }
    _ = mesh_pqc_process_packet(srv_h3, c3p3) catch _e { return }
    ekm3 = quic_export_keying_material(raw_c3, "EXPORTER-spar-mesh-pqc-mauth-v1", bytes_new(0), 32) catch _e { return }
    # Build genuine client SPMA proof signed by csk
    pre3 = bytes_new(4096)
    s_tag = "SPAR.MESH.MAUTH.V1"
    for i in 0..len(s_tag) { bytes_push(pre3, str_byte(s_tag, i)) }
    bytes_push(pre3, 0)
    bytes_copy_slice(pre3, ekm3, 0, 32)
    bytes_push(pre3, 0); bytes_push(pre3, 0); bytes_push(pre3, 0); bytes_push(pre3, 1); bytes_push(pre3, 99)
    bytes_push(pre3, 0); bytes_push(pre3, 0); bytes_push(pre3, 7); bytes_push(pre3, 160)
    bytes_copy_slice(pre3, cpk, 0, 1952)
    bytes_push(pre3, 0); bytes_push(pre3, 0); bytes_push(pre3, 7); bytes_push(pre3, 160)
    bytes_copy_slice(pre3, spk, 0, 1952)
    dig3 = blake3_bytes(pre3)
    ctx3 = bytes_new(24)
    for i in 0..len(s_tag) { bytes_push(ctx3, str_byte(s_tag, i)) }
    sig3 = ml_dsa_65_sign(csk, dig3, ctx3, z32) catch _e { return }
    spma3 = bytes_new(5300)
    bytes_push(spma3, 83); bytes_push(spma3, 80); bytes_push(spma3, 77); bytes_push(spma3, 65)
    bytes_push(spma3, 1); bytes_push(spma3, 0); bytes_push(spma3, 0); bytes_push(spma3, 0)
    bytes_push(spma3, 0); bytes_push(spma3, 0); bytes_push(spma3, 0); bytes_push(spma3, 1); bytes_push(spma3, 99)
    bytes_push(spma3, 0); bytes_push(spma3, 0); bytes_push(spma3, 7); bytes_push(spma3, 160)
    bytes_copy_slice(spma3, cpk, 0, 1952)
    bytes_push(spma3, 0); bytes_push(spma3, 0); bytes_push(spma3, 12); bytes_push(spma3, 237)
    bytes_copy_slice(spma3, sig3, 0, 3309)
    # Chunk SPMA across TWO packets (tests chunked SPMA reassembly + FIN!)
    s0c3 = quic_open_stream(raw_c3) catch _e { return }
    ch_a = bytes_new(2048); bytes_copy_slice(ch_a, spma3, 0, 2000)
    ch_b = bytes_new(4096); bytes_copy_slice(ch_b, spma3, 2000, len(spma3))
    pa = quic_send_stream(raw_c3, s0c3, ch_a, false) catch _e { return }
    pb = quic_send_stream(raw_c3, s0c3, ch_b, true) catch _e { return }
    _ = mesh_pqc_process_packet(srv_h3, pa) catch _e { return }
    chunk_mid_wait = not (mesh_pqc_poll_auth(srv_h3) catch _e { true })
    _ = mesh_pqc_process_packet(srv_h3, pb) catch _e { return }
    chunk_ok = mesh_pqc_poll_auth(srv_h3) catch _e { false }
    _ = mesh_pqc_send_auth(srv_h3, z32) catch _e { return }
    # Now inject a corrupt 24-byte SMRP header on stream 4 with plen = 0x01000000 (oversized!)
    s4c3 = quic_open_stream(raw_c3) catch _e { return }
    bad_smrp = bytes_new(32)
    bytes_push(bad_smrp, 83); bytes_push(bad_smrp, 77); bytes_push(bad_smrp, 82); bytes_push(bad_smrp, 80)
    bytes_push(bad_smrp, 1); bytes_push(bad_smrp, 1); bytes_push(bad_smrp, 0); bytes_push(bad_smrp, 0)
    for _ in 0..7 { bytes_push(bad_smrp, 0) }
    bytes_push(bad_smrp, 1)
    bytes_push(bad_smrp, 0); bytes_push(bad_smrp, 0); bytes_push(bad_smrp, 0); bytes_push(bad_smrp, 1)
    bytes_push(bad_smrp, 1); bytes_push(bad_smrp, 0); bytes_push(bad_smrp, 0); bytes_push(bad_smrp, 0)
    p_bad = quic_send_stream(raw_c3, s4c3, bad_smrp, false) catch _e { return }
    _ = mesh_pqc_process_packet(srv_h3, p_bad) catch _e { return }
    # has_frame MUST return true (not stall!) and rpc_recv MUST fail closed & poison tunnel!
    h3_no_stall = mesh_pqc_rpc_has_frame(srv_h3)
    h3_rej = false
    _rf = mesh_pqc_rpc_recv(srv_h3) catch _e {
        h3_rej = true
        MeshRpcFrame(kind: 0, req_id: 0, method: "", payload: bytes_new(0))
    }
    h3_poisoned = (mesh_pqc_phase(srv_h3) == MESH_PQC_PHASE_CLOSED)
    quic_close(raw_c3)

    # Active cross-session SPMA replay attack: replay spma3 (from Session 3) into fresh Session 4 -> FAIL CLOSED!
    dc4 = bytes_new(8); for i in 0..8 { bytes_push(dc4, (0xB0 + i) & 255) }
    raw_c4 = quic_client_new(dc4, sc1, 131072, 65536) catch _e { return }
    _ = quic_allow_external_auth_insecure(raw_c4) catch _e { return }
    srv_replay = mesh_pqc_server_new("rt:rep", spk, ssk, cpk, sc2) catch _e { return }
    r4p1 = quic_client_start_handshake(raw_c4) catch _e { return }
    r4p2 = mesh_pqc_process_packet(srv_replay, r4p1) catch _e { return }
    r4p3 = quic_process_packet(raw_c4, r4p2) catch _e { return }
    _ = mesh_pqc_process_packet(srv_replay, r4p3) catch _e { return }
    s0c4 = quic_open_stream(raw_c4) catch _e { return }
    p_rep = quic_send_stream(raw_c4, s0c4, spma3, true) catch _e { return }
    _ = mesh_pqc_process_packet(srv_replay, p_rep) catch _e { return }
    replay_rej = false
    _rr = mesh_pqc_poll_auth(srv_replay) catch _e { replay_rej = true; false }
    replay_poisoned = (mesh_pqc_phase(srv_replay) == MESH_PQC_PHASE_CLOSED)
    quic_close(raw_c4)

    print("RT_MESH_OK:", ekm_init_rej, ekm_vals_ok, ekm_0_rej, ekm_65_rej, ekm_nul_rej, ekm_drain_rej, srv_first_rej, pre_cr_ok, srv_rpc_ok, ack_ok, zero_req_rej, rt_h2_sync, rt_h2_poll_fail, rt_h1_premature_fin, rt_h1_closed, wait_nofin, trail_rej, chunk_mid_wait, chunk_ok, h3_no_stall, h3_rej, h3_poisoned, replay_rej, replay_poisoned)
}
'''
            out = build_and_run(td, "mesh_pqc_rt", src)
            expected = "RT_MESH_OK: " + " ".join(["true"] * 24)
            assert out.strip() == expected, f"got:\n{out}\nexpected:\n{expected}"
            return "24/24 Red-Team regressions PASS (EKM bounds/DRAINING, H1 FIN/chunked/trailing, H2 close sync, H3 no-stall SMRP, H4 duplex server RPC + pre-credit, M2 req_id=0, cross-session SPMA replay)"

        check("5. Red-Team permanent regressions (H1..H4, M1..M3, L1..L2)", test_red_team_regressions)

        # 6. Cross-Target Compilation (ALL 5 native targets)
        def test_cross_targets():
            sp = os.path.join(td, "xt_mesh.spar")
            with open(sp, "w", encoding="utf-8") as fp:
                fp.write('''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect
use std/mesh allow net.listen, net.connect, alloc, clock
use std/crypto allow alloc

run {
    s = bytes_new(32); d = bytes_new(8); z = bytes_new(32)
    for i in 0..32 { bytes_push(s, (i + 1) & 255); bytes_push(z, 0) }
    for i in 0..8 { bytes_push(d, (i + 1) & 255) }
    pk = bytes_new(1968); sk = bytes_new(4048)
    _ = ml_dsa_65_keygen(s, pk, sk)
    cli = mesh_pqc_client_new("c", pk, sk, pk, d, d) catch _e { return }
    p = mesh_pqc_start_handshake(cli) catch _e { return }
    print("XT:", len(p), mesh_pqc_phase(cli))
    mesh_pqc_close(cli)
}
''')
            targets = [
                ("aarch64", "xm_a64"),
                ("x86_64", "xm_x64"),
                ("macos-arm64", "xm_mac"),
                ("windows-x86_64", "xm_win.exe"),
                ("windows-arm64", "xm_wina64.exe"),
            ]
            sizes = []
            for tgt, fn in targets:
                out_p = os.path.join(td, fn)
                b = run([SPAR, "build", f"--target={tgt}", sp, "-o", out_p], cwd=td)
                if b.returncode != 0:
                    raise AssertionError(f"--target={tgt} failed:\n{b.stdout}\n{b.stderr}")
                sizes.append(f"{tgt}={os.path.getsize(out_p)}B")
            return ", ".join(sizes)

        check("6. Cross-target compilation (all 5 native targets)", test_cross_targets)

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
