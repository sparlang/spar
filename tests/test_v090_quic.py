#!/usr/bin/env python3
"""Suite #63 (v0.9.0 N2b): Pure-SparLang Post-Quantum QUIC v0.1 Transport Core."""

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

passed = 0
failed = 0


def run_case(td: str, name: str, src: str, sandbox: bool = True, expect_sub: str = "OK"):
    global passed, failed
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}_bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build"]
    if sandbox:
        cmd.append("--sandbox")
    cmd += [sp, "-o", bp]
    b = subprocess.run(cmd, capture_output=True, text=True)
    if b.returncode != 0:
        print(f"  [FAIL] {name}: build failed rc={b.returncode}\n{b.stdout}{b.stderr}")
        failed += 1
        return
    r = subprocess.run([bp], capture_output=True, text=True, timeout=20)
    if r.returncode == 0 and expect_sub in r.stdout:
        print(f"  [PASS] {name}")
        passed += 1
    else:
        print(f"  [FAIL] {name}: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        failed += 1


def main():
    global passed, failed
    print("Suite #63 (v0.9.0 N2b): Pure-SparLang Post-Quantum QUIC v0.1 (`std/quic`)")
    with tempfile.TemporaryDirectory(prefix="spar_v090_quic_") as td:
        # 1. Full in-memory Hybrid PQC handshake, bidi streams, FIN, flow-control, key update, PTO loss, TLA+ invariants
        run_case(td, "01_quic_full_protocol_and_tla_invariants", """allow stdout
allow alloc

use std/quic allow alloc
use std/crypto allow alloc

fn assert_tla_invariants(c: QuicConn) {
    if (quic_acked(c) + quic_lost(c) + quic_unacked(c)) != quic_next_pn(c) { exit(41) }
    if quic_unacked(c) > quic_cwnd(c) { exit(42) }
    if (quic_conn_sent(c) + quic_conn_credit(c)) != quic_conn_max_data(c) { exit(43) }
}

fn run_protocol() int ! str {
    dcid = bytes_new(8); scid = bytes_new(8); srv_scid = bytes_new(8)
    for i in 0..8 { bytes_push(dcid, 0xA0 + i); bytes_push(scid, 0xB0 + i); bytes_push(srv_scid, 0xC0 + i) }

    # Ed25519 server identity keypair + client pinning
    srv_seed = bytes_new(32)
    for i in 0..32 { bytes_push(srv_seed, (i * 13 + 7) & 255) }
    srv_pk = ed25519_public_key(srv_seed)

    cli = try quic_client_new(dcid, scid, 64, 32)
    srv = try quic_server_new(srv_scid, 64, 32)
    _ = try quic_server_set_auth_seed(srv, srv_seed)
    _ = try quic_client_pin_server_pk(cli, srv_pk)

    # TLA+ EnforceHandshakeGate: cannot open stream before ESTABLISHED!
    early_open_err = 0
    _ = quic_open_stream(cli) catch _ { early_open_err = 1 }
    if early_open_err != 1 { exit(10) }

    # 1-RTT Hybrid PQC (X25519 + ML-KEM-768 + Ed25519 + ChaCha20-Poly1305) Handshake
    f1 = try quic_client_start_handshake(cli)
    if quic_state(cli) != QUIC_STATE_INITIAL_SENT { exit(11) }
    assert_tla_invariants(cli)

    f2 = try quic_process_packet(srv, f1)
    if quic_state(srv) != QUIC_STATE_HANDSHAKE or quic_epoch(srv) != QUIC_EPOCH_HANDSHAKE { exit(12) }
    assert_tla_invariants(srv)

    f3 = try quic_process_packet(cli, f2)
    if quic_state(cli) != QUIC_STATE_ESTABLISHED or quic_epoch(cli) != QUIC_EPOCH_APP_1RTT { exit(13) }
    assert_tla_invariants(cli)

    _ = try quic_process_packet(srv, f3)
    if quic_state(srv) != QUIC_STATE_ESTABLISHED or quic_epoch(srv) != QUIC_EPOCH_APP_1RTT { exit(14) }
    assert_tla_invariants(srv)

    # Bidirectional Stream 0 + Flow-Control Exhaustion & MAX_DATA/MAX_STREAM_DATA Recovery
    sid = try quic_open_stream(cli)
    if sid != 0 or quic_stream_state(cli, sid) != QUIC_STREAM_OPEN { exit(15) }

    msg1 = bytes_new(32); bytes_push_str(msg1, "0123456789ABCDEF0123456789ABCDEF")
    p_s1 = try quic_send_stream(cli, sid, msg1, false)
    if quic_stream_credit(cli, sid) != 0 or quic_conn_credit(cli) != 32 { exit(16) }
    assert_tla_invariants(cli)

    # Exceeding stream credit must fail cleanly
    over_err = 0
    one_b = bytes_new(4); bytes_push(one_b, 88)
    _ = quic_send_stream(cli, sid, one_b, false) catch _ { over_err = 1 }
    if over_err != 1 { exit(17) }

    # Deliver p_s1 to server + verify payload
    _ = try quic_process_packet(srv, p_s1)
    got1 = quic_recv_stream(srv, sid)
    if len(got1) != 32 or bytes_get(got1, 0) != 48 or bytes_get(got1, 31) != 70 { exit(18) }

    # Server sends MAX_DATA + MAX_STREAM_DATA credit update + piggybacked ACK
    p_fc = try quic_send_flow_credit(srv, sid, 64, 64)
    _ = try quic_process_packet(cli, p_fc)
    if quic_stream_credit(cli, sid) != 64 or quic_conn_credit(cli) != 96 { exit(19) }
    assert_tla_invariants(cli)

    # RFC 9001 §6 Key Update (0 -> 1) + RFC 9001 §6.3 Anti-DoS Forged Key-Phase Flip!
    kp1 = try quic_initiate_key_update(cli)
    if kp1 != 1 or quic_epoch(cli) != QUIC_EPOCH_KEY_UPDATE or quic_key_updates(cli) != 1 { exit(20) }

    msg2 = bytes_new(16); bytes_push_str(msg2, "POST_KEY_UPDATE")
    p_ku = try quic_send_stream(cli, sid, msg2, false)

    # Forge a corrupted copy of p_ku (1-bit tamper in tag) -> server MUST reject & NOT corrupt keys!
    bad_ku = bytes_new(len(p_ku))
    bytes_copy_slice(bad_ku, p_ku, 0, len(p_ku))
    bytes_set(bad_ku, len(bad_ku) - 1, bytes_get(bad_ku, len(bad_ku) - 1) ^ 0x01)
    forged_err = 0
    _ = quic_process_packet(srv, bad_ku) catch _ { forged_err = 1 }
    if forged_err != 1 or quic_key_phase(srv) != 0 { exit(21) }

    # Now deliver authentic p_ku -> server ratchets keys cleanly and receives payload!
    _ = try quic_process_packet(srv, p_ku)
    if quic_key_phase(srv) != 1 or quic_epoch(srv) != QUIC_EPOCH_KEY_UPDATE { exit(22) }
    got2 = quic_recv_stream(srv, sid)
    if len(got2) != 15 or bytes_get(got2, 0) != 80 { exit(23) }

    # Anti-replay: re-delivering p_ku MUST be rejected fail-closed!
    replay_err = 0
    _ = quic_process_packet(srv, p_ku) catch _ { replay_err = 1 }
    if replay_err != 1 { exit(24) }

    # Server replies on same bidi stream with FIN -> HALF_CLOSED_LOCAL on srv
    srv_rep = bytes_new(16); bytes_push_str(srv_rep, "PQC_QUIC_ACK")
    p_srv_lost = try quic_send_stream(srv, sid, srv_rep, true)
    if quic_stream_state(srv, sid) != QUIC_STREAM_HALF_CLOSED_LOCAL { exit(25) }

    # Simulate loss of p_srv_lost -> PTO retires any obsolete-epoch unacked pkts & retransmits 1-RTT stream pkt!
    _ = len(p_srv_lost)
    p_last_retx = bytes_new(1)
    for _ in 0..8 {
        if quic_stream_state(cli, sid) == QUIC_STREAM_HALF_CLOSED_REMOTE { break }
        p_r = try quic_on_pto_loss(srv)
        if len(p_r) > 0 {
            _ = try quic_process_packet(cli, p_r)
            p_last_retx = p_r
        }
    }
    if quic_lost(srv) < 1 { exit(26) }
    assert_tla_invariants(srv)
    got_srv = quic_recv_stream(cli, sid)
    if len(got_srv) != 12 or bytes_get(got_srv, 0) != 80 { exit(27) }
    if quic_stream_state(cli, sid) != QUIC_STREAM_HALF_CLOSED_REMOTE { exit(28) }

    # Client sends FIN -> stream transitions to CLOSED on both peers!
    empty_b = bytes_new(1)
    p_fin = try quic_send_stream(cli, sid, empty_b, true)
    if quic_stream_state(cli, sid) != QUIC_STREAM_CLOSED { exit(29) }
    _ = try quic_process_packet(srv, p_fin)
    if quic_stream_state(srv, sid) != QUIC_STREAM_CLOSED { exit(30) }

    # Graceful CONNECTION_CLOSE (DRAINING) -> Terminal quic_close (CLOSED, 0 unacked, keys zeroized)
    p_close = try quic_build_close(cli, 0, "done")
    if quic_state(cli) != QUIC_STATE_DRAINING { exit(31) }
    _ = try quic_process_packet(srv, p_close)
    if quic_state(srv) != QUIC_STATE_DRAINING or quic_last_close_err(srv) != 0 { exit(32) }
    quic_close(cli)
    quic_close(srv)
    if quic_state(cli) != QUIC_STATE_CLOSED or quic_unacked(cli) != 0 { exit(33) }
    if quic_state(srv) != QUIC_STATE_CLOSED or quic_unacked(srv) != 0 { exit(34) }
    assert_tla_invariants(cli)
    assert_tla_invariants(srv)

    closed_err = 0
    _ = quic_process_packet(cli, p_last_retx) catch _ { closed_err = 1 }
    if closed_err != 1 { exit(35) }
    return 0
}

run {
    _ = run_protocol() catch e {
        print("QUIC_ERR: {e}")
        exit(1)
    }
    print("QUIC_PROTOCOL_OK")
}
""", sandbox=True, expect_sub="QUIC_PROTOCOL_OK")

        # 2. Live UDP loopback Hybrid PQC QUIC handshake + concurrent encrypted streams + key update under --sandbox!
        run_case(td, "02_quic_live_udp_loopback_sandbox", """allow stdout
allow net.listen
allow alloc

use std/quic allow alloc
use std/crypto allow alloc

fn run_udp() int ! str {
    srv_fd = udp_bind_ipv4(0x0100007F, 0)
    cli_fd = udp_bind_ipv4(0x0100007F, 0)
    if srv_fd < 0 or cli_fd < 0 { fail "udp bind failed" }
    srv_port = sock_local_port(srv_fd)
    cli_port = sock_local_port(cli_fd)

    dcid = bytes_new(8); scid = bytes_new(8); sscid = bytes_new(8)
    for i in 0..8 { bytes_push(dcid, 1 + i); bytes_push(scid, 17 + i); bytes_push(sscid, 33 + i) }
    srv_seed = bytes_new(32)
    for i in 0..32 { bytes_push(srv_seed, (i * 11 + 5) & 255) }
    cli = try quic_client_new(dcid, scid, 65536, 16384)
    srv = try quic_server_new(sscid, 65536, 16384)
    _ = try quic_server_set_auth_seed(srv, srv_seed)
    _ = try quic_client_pin_server_pk(cli, ed25519_public_key(srv_seed))

    peer = [0, 0]
    # Flight 1: Client Initial -> Server
    f1 = try quic_client_start_handshake(cli)
    if udp_send_to(cli_fd, 0x0100007F, srv_port, f1) != len(f1) { fail "send f1 failed" }
    rx1 = udp_recv_from(srv_fd, 4096, peer)
    if len(rx1) == 0 or peer[1] != cli_port { fail "recv f1 failed" }

    # Flight 2: Server Initial || Handshake -> Client
    f2 = try quic_process_packet(srv, rx1)
    if udp_send_to(srv_fd, 0x0100007F, cli_port, f2) != len(f2) { fail "send f2 failed" }
    rx2 = udp_recv_from(cli_fd, 4096, peer)
    if len(rx2) == 0 or peer[1] != srv_port { fail "recv f2 failed" }

    # Flight 3: Client Handshake Finished -> Server
    f3 = try quic_process_packet(cli, rx2)
    if udp_send_to(cli_fd, 0x0100007F, srv_port, f3) != len(f3) { fail "send f3 failed" }
    rx3 = udp_recv_from(srv_fd, 4096, peer)
    if len(rx3) == 0 or peer[1] != cli_port { fail "recv f3 failed" }
    _ = try quic_process_packet(srv, rx3)

    if quic_state(cli) != QUIC_STATE_ESTABLISHED or quic_state(srv) != QUIC_STATE_ESTABLISHED {
        fail "not established"
    }

    # Open 2 concurrent bidi streams over live UDP loopback!
    s0 = try quic_open_stream(cli)
    s4 = try quic_open_stream(cli)
    if s0 != 0 or s4 != 4 { fail "bad stream ids" }

    req0 = bytes_new(32); bytes_push_str(req0, "GET /health HTTP/3")
    req4 = bytes_new(32); bytes_push_str(req4, "POST /pqc-mesh")
    p0 = try quic_send_stream(cli, s0, req0, true)
    p4 = try quic_send_stream(cli, s4, req4, true)
    if udp_send_to(cli_fd, 0x0100007F, srv_port, p0) != len(p0) { fail "send p0 failed" }
    if udp_send_to(cli_fd, 0x0100007F, srv_port, p4) != len(p4) { fail "send p4 failed" }

    r0 = udp_recv_from(srv_fd, 4096, peer)
    r4 = udp_recv_from(srv_fd, 4096, peer)
    _ = try quic_process_packet(srv, r0)
    _ = try quic_process_packet(srv, r4)

    g0 = quic_recv_stream(srv, s0)
    g4 = quic_recv_stream(srv, s4)
    if len(g0) != 18 or len(g4) != 14 { fail "bad stream lengths" }

    # Server initiates key update and responds on stream 0!
    _ = try quic_initiate_key_update(srv)
    resp0 = bytes_new(32); bytes_push_str(resp0, "200 OK PQC-QUIC")
    ps0 = try quic_send_stream(srv, s0, resp0, true)
    if udp_send_to(srv_fd, 0x0100007F, cli_port, ps0) != len(ps0) { fail "send ps0 failed" }
    rc0 = udp_recv_from(cli_fd, 4096, peer)
    _ = try quic_process_packet(cli, rc0)
    got_resp = quic_recv_stream(cli, s0)
    if len(got_resp) != 15 or quic_key_phase(cli) != 1 { fail "bad response or key phase" }

    quic_close(cli)
    quic_close(srv)
    _ = tcp_close(cli_fd)
    _ = tcp_close(srv_fd)
    return 0
}

run {
    _ = run_udp() catch e {
        print("UDP_ERR: {e}")
        exit(1)
    }
    print("QUIC_UDP_LOOPBACK_OK")
}
""", sandbox=True, expect_sub="QUIC_UDP_LOOPBACK_OK")

        # 3. Wrong pinned Ed25519 server pubkey MUST fail closed before ESTABLISHED!
        run_case(td, "03_quic_bad_server_auth_fail_closed", """allow stdout
allow alloc

use std/quic allow alloc
use std/crypto allow alloc

fn run_auth() int ! str {
    dcid = bytes_new(8); scid = bytes_new(8); sscid = bytes_new(8)
    for i in 0..8 { bytes_push(dcid, 5 + i); bytes_push(scid, 25 + i); bytes_push(sscid, 45 + i) }
    real_seed = bytes_new(32); wrong_seed = bytes_new(32)
    for i in 0..32 { bytes_push(real_seed, i + 1); bytes_push(wrong_seed, i + 99) }
    wrong_pk = ed25519_public_key(wrong_seed)

    cli = try quic_client_new(dcid, scid, 4096, 1024)
    srv = try quic_server_new(sscid, 4096, 1024)
    _ = try quic_server_set_auth_seed(srv, real_seed)
    _ = try quic_client_pin_server_pk(cli, wrong_pk)

    f1 = try quic_client_start_handshake(cli)
    f2 = try quic_process_packet(srv, f1)
    auth_rejected = 0
    _ = quic_process_packet(cli, f2) catch _ { auth_rejected = 1 }
    if auth_rejected != 1 or quic_state(cli) == QUIC_STATE_ESTABLISHED { fail "bad auth accepted!" }
    return 0
}

run {
    _ = run_auth() catch e {
        print("AUTH_ERR: {e}")
        exit(1)
    }
    print("AUTH_REJECTED_OK")
}
""", sandbox=True, expect_sub="AUTH_REJECTED_OK")

        # 4. L1 `priv` Encapsulation Check (E0504): external caller cannot access private keys or state!
        priv_sp = os.path.join(td, "04_priv_encap.spar")
        with open(priv_sp, "w", encoding="utf-8") as f:
            f.write("""allow alloc
use std/quic allow alloc
fn leak() int ! str {
    dcid = bytes_new(8); scid = bytes_new(8)
    for i in 0..8 { bytes_push(dcid, i); bytes_push(scid, i) }
    cli = try quic_client_new(dcid, scid, 4096, 1024)
    return len(cli.c_app_key)
}
run {
    _ = leak() catch _ { exit(1) }
}
""")
        p_res = subprocess.run([SPAR, "check", priv_sp], capture_output=True, text=True)
        if p_res.returncode != 0 and "E0504" in (p_res.stdout + p_res.stderr):
            print("  [PASS] 04_quic_priv_key_encapsulation_e0504")
            passed += 1
        else:
            print(f"  [FAIL] 04_quic_priv_key_encapsulation_e0504: rc={p_res.returncode}\n{p_res.stdout}{p_res.stderr}")
            failed += 1

        # 5. Trust Ledger Check: std/quic sans-I/O import MUST be pure_stdlib_verified=true (0 ambient network authority!)
        tr_res = subprocess.run([SPAR, "inspect", "--trust", os.path.join(td, "01_quic_full_protocol_and_tla_invariants.spar")], capture_output=True, text=True)
        if tr_res.returncode == 0 and json.loads(tr_res.stdout).get("pure_stdlib_verified") is True:
            print("  [PASS] 05_quic_sans_io_pure_stdlib_verified_trust_ledger")
            passed += 1
        else:
            print(f"  [FAIL] 05_quic_sans_io_pure_stdlib_verified_trust_ledger: rc={tr_res.returncode}\n{tr_res.stdout}{tr_res.stderr}")
            failed += 1

        # 6. Cross-platform 5-target --sandbox build verification (Linux ARM64/x64, macOS ARM64, Windows x64/ARM64)
        x_sp = os.path.join(td, "02_quic_live_udp_loopback_sandbox.spar")
        targets = ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]
        all_ok = True
        sizes = []
        for tgt in targets:
            out_b = os.path.join(td, f"quic_{tgt}")
            r = subprocess.run([SPAR, "build", f"--target={tgt}", "--sandbox", x_sp, "-o", out_b], capture_output=True, text=True)
            if r.returncode != 0 or not os.path.exists(out_b):
                print(f"  [FAIL] 06_quic_cross_target_{tgt}: rc={r.returncode}\n{r.stdout}{r.stderr}")
                all_ok = False
                failed += 1
            else:
                sizes.append(f"{tgt}={os.path.getsize(out_b)}B")
        if all_ok:
            print(f"  [PASS] 06_quic_5_target_sandbox_builds ({', '.join(sizes)})")
            passed += 1

        # 7. Red-Team Adversarial Regressions (C1, C2, C3, C4, C5, H1, H2, H6, L1)
        run_case(td, "07_quic_redteam_adversarial_regressions", """allow stdout
allow alloc

use std/quic allow alloc
use std/crypto allow alloc

fn assert_tla(c: QuicConn) {
    if (quic_acked(c) + quic_lost(c) + quic_unacked(c)) != quic_next_pn(c) { exit(91) }
    if (quic_conn_sent(c) + quic_conn_credit(c)) != quic_conn_max_data(c) { exit(92) }
}

fn run_rt() int ! str {
    dcid = bytes_new(8); scid = bytes_new(8); sscid = bytes_new(8)
    for i in 0..8 { bytes_push(dcid, 0x11 + i); bytes_push(scid, 0x22 + i); bytes_push(sscid, 0x33 + i) }

    # C1: DRAINING server MUST reject Client Initial and NEVER escape back to HANDSHAKE!
    srv_dr = try quic_server_new(sscid, 4096, 1024)
    _ = try quic_build_close(srv_dr, 7, "abort")
    if quic_state(srv_dr) != QUIC_STATE_DRAINING { fail "C1 not draining" }
    cli_c1 = try quic_client_new(dcid, scid, 4096, 1024)
    _ = try quic_allow_external_auth_insecure(cli_c1)
    f1_c1 = try quic_client_start_handshake(cli_c1)
    c1_rej = 0
    _ = quic_process_packet(srv_dr, f1_c1) catch _ { c1_rej = 1 }
    if c1_rej != 1 or quic_state(srv_dr) != QUIC_STATE_DRAINING { fail "C1 escaped DRAINING!" }

    # C5: Spoofed Server Initial + Forged Handshake MUST roll back client cleanly so real server still succeeds!
    cli_c5 = try quic_client_new(dcid, scid, 4096, 1024)
    srv_real = try quic_server_new(sscid, 4096, 1024)
    srv_fake = try quic_server_new(sscid, 4096, 1024)
    real_seed = bytes_new(32); fake_seed = bytes_new(32)
    for i in 0..32 { bytes_push(real_seed, i + 3); bytes_push(fake_seed, i + 77) }
    _ = try quic_server_set_auth_seed(srv_real, real_seed)
    _ = try quic_server_set_auth_seed(srv_fake, fake_seed)
    _ = try quic_client_pin_server_pk(cli_c5, ed25519_public_key(real_seed))

    f1_c5 = try quic_client_start_handshake(cli_c5)
    # RFC 9000 §14.1 trailing 0x00 UDP padding on Client Initial accepted cleanly!
    f1_padded = bytes_new(len(f1_c5) + 16)
    bytes_copy_slice(f1_padded, f1_c5, 0, len(f1_c5))
    for _ in 0..16 { bytes_push(f1_padded, 0) }

    f2_fake = try quic_process_packet(srv_fake, f1_padded)
    spoof_rej = 0
    _ = quic_process_packet(cli_c5, f2_fake) catch _ { spoof_rej = 1 }
    if spoof_rej != 1 or quic_state(cli_c5) != QUIC_STATE_INITIAL_SENT { fail "C5 spoof did not rollback!" }

    # Real server now completes handshake with the SAME uncorrupted client!
    f2_real = try quic_process_packet(srv_real, f1_padded)
    f3_lost = try quic_process_packet(cli_c5, f2_real)
    _ = len(f3_lost)
    # C3: Simulate UDP loss of ClientFinished -> PTO retransmits ClientFinished as valid Handshake packet!
    f3_retx = try quic_on_pto_loss(cli_c5)
    if len(f3_retx) == 0 { fail "C3 ClientFinished PTO retx empty!" }
    _ = try quic_process_packet(srv_real, f3_retx)
    if quic_state(srv_real) != QUIC_STATE_ESTABLISHED { fail "C3 server did not establish after retx!" }
    assert_tla(cli_c5); assert_tla(srv_real)

    # C2: In-flight previous-generation packet decrypts after local key update + RFC 9001 §6.2 double-KU ACK gate!
    sid = try quic_open_stream(cli_c5)
    p_a = bytes_new(8); bytes_push_str(p_a, "HELLO")
    pkt_a = try quic_send_stream(cli_c5, sid, p_a, false)
    _ = try quic_process_packet(srv_real, pkt_a)
    _ = quic_recv_stream(srv_real, sid)

    # Server sends pkt_old under generation 0 (in flight!), BEFORE seeing client's key update
    p_old = bytes_new(8); bytes_push_str(p_old, "INFLT")
    pkt_inflight = try quic_send_stream(srv_real, sid, p_old, false)

    # Client initiates key update (0 -> 1) BEFORE pkt_inflight arrives!
    kp1 = try quic_initiate_key_update(cli_c5)
    if kp1 != 1 { fail "C2 kp1 != 1" }

    # Double local key update BEFORE ACK MUST be rejected (RFC 9001 §6.2)!
    dbl_ku_err = 0
    _ = quic_initiate_key_update(cli_c5) catch _ { dbl_ku_err = 1 }
    if dbl_ku_err != 1 { fail "C2 double KU allowed without ACK!" }

    # Now pkt_inflight (gen 0!) arrives at client (gen 1!) -> MUST decrypt cleanly via prev_rx_key!
    _ = try quic_process_packet(cli_c5, pkt_inflight)
    got_inf = quic_recv_stream(cli_c5, sid)
    if len(got_inf) != 5 or bytes_get(got_inf, 0) != 73 { fail "C2 in-flight gen-0 packet dropped!" }

    # Client sends gen-1 packet -> server rotates -> server ACKs -> client can now initiate 2nd key update (1 -> 0)!
    p_b = bytes_new(8); bytes_push_str(p_b, "GEN1!")
    pkt_b = try quic_send_stream(cli_c5, sid, p_b, false)
    _ = try quic_process_packet(srv_real, pkt_b)
    _ = quic_recv_stream(srv_real, sid)
    ack_b = try quic_send_ack(srv_real)
    _ = try quic_process_packet(cli_c5, ack_b)
    kp2 = try quic_initiate_key_update(cli_c5)
    if kp2 != 0 or quic_key_updates(cli_c5) != 2 { fail "C2 second KU after ACK failed!" }

    # H2: quic_send_flow_credit with unknown sid & varint overflow fail cleanly without partial mutation
    bad_fc = 0
    _ = quic_send_flow_credit(cli_c5, 999, 100, 100) catch _ { bad_fc = 1 }
    if bad_fc != 1 { fail "H2 unknown sid accepted" }
    bad_ovf = 0
    _ = quic_send_flow_credit(cli_c5, sid, QUIC_MAX_VARINT, 0) catch _ { bad_ovf = 1 }
    if bad_ovf != 1 { fail "H2 varint overflow accepted" }

    # H6: 0-byte Server SCID completes full handshake + 1-RTT stream exchange cleanly!
    empty_scid = bytes_new(1)
    cli_z = try quic_client_new(dcid, scid, 4096, 1024)
    srv_z = try quic_server_new(empty_scid, 4096, 1024)
    _ = try quic_server_set_auth_seed(srv_z, real_seed)
    _ = try quic_client_pin_server_pk(cli_z, ed25519_public_key(real_seed))
    zf1 = try quic_client_start_handshake(cli_z)
    zf2 = try quic_process_packet(srv_z, zf1)
    zf3 = try quic_process_packet(cli_z, zf2)
    _ = try quic_process_packet(srv_z, zf3)
    zs = try quic_open_stream(cli_z)
    zm = bytes_new(8); bytes_push_str(zm, "ZERO_ID")
    zp = try quic_send_stream(cli_z, zs, zm, false)
    _ = try quic_process_packet(srv_z, zp)
    # L1: Buffer data in srv_z, close srv_z, verify quic_recv_stream returns empty after close!
    quic_close(srv_z)
    after_close = quic_recv_stream(srv_z, zs)
    if len(after_close) != 0 { fail "L1 stream_rx retained after quic_close!" }
    quic_close(cli_z)
    quic_close(cli_c5)
    quic_close(srv_real)
    return 0
}

run {
    _ = run_rt() catch e {
        print("RT_ERR: {e}")
        exit(1)
    }
    print("QUIC_REDTEAM_OK")
}
""", sandbox=True, expect_sub="QUIC_REDTEAM_OK")

    print(f"Summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
