#!/usr/bin/env python3
"""End-to-end interlinked Mega-Pipeline integration test suite for Spar.

Connects ALL major Spar subsystems into realistic cross-linked end-to-end
pipelines running under Linux kernel `--sandbox` (Seccomp + Landlock) and
deterministic `spar sim`:

  1. Mega-Pipeline B: PQC-Audited Sandboxed Agent + Live TLS 1.3 HTTPS/LLM +
     Subprocess + Mesh
     (std/crypto BLAKE3/XChaCha20-Poly1305/ML-KEM-768/Hybrid KEM/Secret +
      std/tls + std/http + std/llm @schema/tool fn + std/proc + std/mesh
      Tensor SPMS wire + live TCP + MeshSimPipe under spar sim --seed=77 +
      spar inspect --cbom + spar check --strict-pqc)

  2. Mega-Pipeline C: Generics/Traits + Errors/Defer + Async/Sim + Core Stack
     (monomorphized <T>/<T: Trait> + choice/match + T!Err + try...with +
      err_root/err_json + LIFO defer + std/async epoll_select2/scope timeout/
      SimNet + std/json + std/path + std/fs + std/log + std/cli + std/test +
      spar sim --seed=123)

Usage:
    python3 tests/test_interlinked_pipelines.py [--json-out=<path>]
"""

import hashlib
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def run_cmd(args, timeout=30, env=None, cwd=None):
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        cwd=cwd,
    )


def parse_cli_args(argv):
    json_out = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg.startswith("--json-out="):
            json_out = arg.split("=", 1)[1]
        elif arg == "--json-out" and i + 1 < len(argv):
            json_out = argv[i + 1]
            i += 1
        i += 1
    return json_out


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


# =============================================================================
# Mega-Pipeline B: PQC-Audited Sandboxed Agent + Live TLS 1.3 HTTPS/LLM +
#                  Subprocess + Mesh
# =============================================================================
PIPELINE_B_PACKAGES = [
    "std/crypto",
    "std/tls",
    "std/http",
    "std/llm",
    "@schema",
    "tool fn",
    "std/proc",
    "std/mesh",
    "Tensor",
    "spar sim",
    "spar inspect --cbom",
    "spar check --strict-pqc",
]


def _spms_encode_frame(kind, seq, payload, flags=0):
    hdr16 = struct.pack(">4sBBHII", b"SPMS", kind & 0xFF, flags & 0xFF, 0, seq, len(payload))
    tag = hashlib.sha256(hdr16 + payload).digest()
    return hdr16 + tag + payload


def _recv_exact_sock(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"short read: got {len(buf)}/{n}")
        buf.extend(chunk)
    return bytes(buf)


def run_mega_pipeline_b():
    td = tempfile.mkdtemp(prefix="spar_mega_b_")
    cert_pem = os.path.join(td, "cert.pem")
    key_pem = os.path.join(td, "key.pem")
    allowed_txt = os.path.join(td, "allowed.txt")
    child_src = os.path.join(td, "echo_child.spar")
    child_bin = os.path.join(td, "echo_child")
    src_path = os.path.join(td, "mega_b.spar")
    pqc_src = os.path.join(td, "mega_b_pure_pqc.spar")
    bin_path = os.path.join(td, "mega_b_sbx")
    sys_echo_src = os.path.join(td, "mega_b_sysecho.spar")

    tls_srv = None
    mesh_srv = None
    try:
        with open(allowed_txt, "w", encoding="utf-8") as f:
            f.write("landlock-ok-payload")

        # 1. Build a static zero-libc Spar child helper that echoes argv + tests inherited Landlock
        #    (Unlike dynamically-linked /bin/echo which calls glibc loader syscalls blocked by
        #     Spar's strict zero-libc Seccomp-BPF filter, this static helper inherits both
        #     Seccomp + Landlock cleanly; we also verify /bin/echo under capability allowlist below.)
        with open(child_src, "w", encoding="utf-8") as f:
            f.write(
                r'''allow stdout
allow alloc
allow env
allow fs.read

run {
    ok_d = fs_read("__ALLOWED__")
    bad_d = fs_read("/etc/hostname")
    a1 = arg_at(1)
    env_leak = env_get("SPAR_MEGA_B_SECRET") or "clean"
    print("ECHO_CHILD:", a1, len(ok_d), len(bad_d), env_leak)
}
'''.replace("__ALLOWED__", allowed_txt)
            )
        rc_child = run_cmd([SPAR_BIN, "build", child_src, "-o", child_bin])
        assert rc_child.returncode == 0, f"child build failed:\n{rc_child.stdout}\n{rc_child.stderr}"

        # 2. Generate ephemeral EC P-256 X.509 cert + SHA-256 leaf pin for local OpenSSL 3 TLS 1.3 server
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-pkeyopt",
                "ec_param_enc:named_curve",
                "-keyout",
                key_pem,
                "-out",
                cert_pem,
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=localhost",
            ],
            check=True,
            capture_output=True,
        )
        der = subprocess.check_output(["openssl", "x509", "-in", cert_pem, "-outform", "DER"])
        pin_hex = hashlib.sha256(der).hexdigest()

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)

        tls_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tls_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tls_srv.bind(("127.0.0.1", 0))
        tls_port = tls_srv.getsockname()[1]
        tls_srv.listen(8)

        tls_state = {"schema_ok": False, "reqs": 0}

        def serve_tls():
            for _ in range(3):
                try:
                    conn, _ = tls_srv.accept()
                except OSError:
                    break
                try:
                    with ctx.wrap_socket(conn, server_side=True) as tls_c:
                        raw = tls_c.recv(16384).decode("utf-8", "replace")
                        tls_state["reqs"] += 1
                        if "/v1/chat/completions" in raw:
                            if '"response_format"' in raw and '"AgentPlan"' in raw:
                                tls_state["schema_ok"] = True
                            inner = json.dumps(
                                {"tool": "echo_audit", "tag": "pqc-verified", "approved": True}
                            )
                            body = json.dumps(
                                {"choices": [{"message": {"role": "assistant", "content": inner}}]}
                            )
                        else:
                            body = json.dumps(
                                {"cipher": tls_c.cipher()[0], "tls": "1.3", "status": "ok"}
                            )
                        resp = (
                            f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}"
                        )
                        tls_c.sendall(resp.encode("utf-8"))
                except Exception:
                    pass

        tls_th = threading.Thread(target=serve_tls, daemon=True)
        tls_th.start()

        # 3. Spin up local Python TCP peer for live `std/mesh` SPMS Tensor + chunked artifact exchange
        mesh_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        mesh_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        mesh_srv.bind(("127.0.0.1", 0))
        mesh_port = mesh_srv.getsockname()[1]
        mesh_srv.listen(4)

        mesh_state = {"tensor_sha_ok": False, "chunk_count": 0, "artifact_len": 0}

        def serve_mesh():
            try:
                conn, _ = mesh_srv.accept()
            except OSError:
                return
            with conn:
                # 3a. Receive SPMS TENSOR_F64 frame (kind=2), verify magic + SHA-256, echo back with seq=12
                hdr48 = _recv_exact_sock(conn, 48)
                magic, kind, flags, _res, seq, plen = struct.unpack(">4sBBHII", hdr48[:16])
                got_tag = hdr48[16:48]
                payload = _recv_exact_sock(conn, plen)
                exp_tag = hashlib.sha256(hdr48[:16] + payload).digest()
                if magic == b"SPMS" and kind == 2 and seq == 11 and got_tag == exp_tag:
                    mesh_state["tensor_sha_ok"] = True
                    reply = _spms_encode_frame(2, 12, payload)
                    conn.sendall(reply)

                # 3b. Receive 2 bounded-window SPAROW_CHUNK frames (total 1024B <= 3500B), send ACK
                assembled = bytearray()
                for expected_seq in range(2):
                    ch_hdr = _recv_exact_sock(conn, 48)
                    cmagic, ckind, _cf, _cr, cseq, cplen = struct.unpack(">4sBBHII", ch_hdr[:16])
                    ctag = ch_hdr[16:48]
                    cpay = _recv_exact_sock(conn, cplen)
                    cexp = hashlib.sha256(ch_hdr[:16] + cpay).digest()
                    assert cmagic == b"SPMS" and ckind == 3 and cseq == expected_seq and ctag == cexp
                    assembled.extend(cpay)
                    mesh_state["chunk_count"] += 1
                mesh_state["artifact_len"] = len(assembled)
                conn.sendall(_spms_encode_frame(4, 1, b""))

        mesh_th = threading.Thread(target=serve_mesh, daemon=True)
        mesh_th.start()

        # 4. Write the interlinked Mega-Pipeline B Spar program
        spar_code = (
            r'''allow stdout
allow alloc
allow clock
allow net.connect
allow net.listen
allow fs.read("__TD__")
allow proc("/bin/echo")
allow proc("__CHILD_BIN__")

use std/crypto allow alloc
use std/tls allow net.connect, alloc
use std/http allow net.connect, alloc
use std/llm allow net.connect, alloc
use std/proc allow proc, alloc
use std/mesh allow net.listen, net.connect, alloc, clock

@schema
record AgentPlan {
    tool: str
    tag: str
    approved: bool
}

@ct
pure fn ct_sb0_ok(s: Secret) bool { return secret_byte(s, 0) >= 0 }

tool fn run_audit_echo(msg: str) str {
    out = proc_run("__CHILD_BIN__", ["__CHILD_BIN__", msg], 128, 5) catch e { "ERR:" + e }
    return str_trim(out)
}

run {
    # 1. PQC Hybrid X25519+ML-KEM-768 + ML-KEM-768 + BLAKE3 + XChaCha20-Poly1305 + Secret
    d = bytes_new(32)
    z = bytes_new(32)
    m = bytes_new(32)
    xp1 = bytes_new(32)
    xe1 = bytes_new(32)
    for i in 0..32 {
        bytes_push(d, (i * 3) & 255)
        bytes_push(z, (40 + i) & 255)
        bytes_push(m, (80 + i) & 255)
        bytes_push(xp1, (120 + i) & 255)
        bytes_push(xe1, (160 + i) & 255)
    }

    ek = bytes_new(1200)
    dk = bytes_new(2416)
    ct = bytes_new(1104)
    _kg = ml_kem_768_keygen(d, z, ek, dk)
    mk1 = ml_kem_768_encaps(ek, m, ct) catch e { bytes_new(1) }
    mk2 = ml_kem_768_decaps(dk, ct) catch e { bytes_new(1) }

    hpk = bytes_new(1232)
    hsk = bytes_new(2448)
    hct = bytes_new(1136)
    _hkg = hybrid_kem_keygen(d, z, xp1, hpk, hsk)
    hss1 = hybrid_kem_encaps(hpk, m, xe1, hct) catch e { bytes_new(1) }
    hss2 = hybrid_kem_decaps(hsk, hct) catch e { bytes_new(1) }

    # Wrap Hybrid shared secret in Secret and derive AEAD audit key material
    sec = secret_from_bytes(hss1)
    sec_len_before = len(sec)
    sec_b0_ok = ct_sb0_ok(sec)
    ch = tls_build_hybrid_pqc_client_hello("localhost", d, hpk, x25519_public_key(xp1))

    # Seal audit payload with XChaCha20-Poly1305 keyed by hybrid shared secret + BLAKE3 digest
    b3_audit = blake3_hex("spar-mega-b-pqc-audit")
    xnonce = hex_to_bytes("404142434445464748494a4b4c4d4e4f5051525354555657")
    xaad = str_to_bytes("mega-b-aad")
    xpt = str_to_bytes("audit=" + b3_audit)
    xct = aead_xchacha20_poly1305_seal(hss2, xnonce, xaad, xpt)
    xopen = aead_xchacha20_poly1305_open(hss2, xnonce, xaad, xct) catch e { bytes_new(1) }

    pqc_ok = ((ct_eq_bytes(mk1, mk2) and ct_eq_bytes(hss1, hss2)) and ((sec_len_before == 32) and sec_b0_ok)) and ((ct_eq_bytes(xopen, xpt) and (len(b3_audit) == 64)) and (len(ch) > 1300))

    # Introspect @schema + tool fn metadata
    plan_sch = schema_json(AgentPlan)
    tool_sch = tool_schema_json(run_audit_echo)
    sch_ok = str_contains(plan_sch, "\"AgentPlan\"") and str_contains(tool_sch, "\"run_audit_echo\"")

    if sim_is_active() {
        # Deterministic MeshSimPipe chaos replay under `spar sim --seed=77`
        pipe = MeshSimPipe()
        pipe.init(3, 25, 35)
        pipe.set_partition_window(1, 70, 260)
        deliv = pipe.run(16)

        _sz = secret_zero(sec)
        sec_wiped = len(sec) == 0
        print("MEGA_B_SIM:", pqc_ok and sch_ok, sec_wiped, sim_seed(), deliv, pipe.delivered, pipe.retries, pipe.trace_hash)
    } else {
        # 2. Live TLS 1.3 HTTPS GET with leaf cert_pin_sha256 + wrong-pin rejection
        g_ok = https_get("127.0.0.1", __TLS_PORT__, "localhost", "__PIN_HEX__", "/audit-health", "") catch e { "ERR:" + e }
        g_bad = https_get("127.0.0.1", __TLS_PORT__, "localhost", "0000000000000000000000000000000000000000000000000000000000000000", "/audit-health", "") catch e { "PIN_REJECTED" }
        tls_ok = str_contains(g_ok, "TLS_CHACHA20_POLY1305_SHA256") and (g_bad == "PIN_REJECTED")

        # 3. Live TLS 1.3 llm_infer_https with @schema AgentPlan
        ep = LlmEndpoint(port: __TLS_PORT__, path: "/v1/chat/completions", model: "spar-pqc-agent", api_key: "tok-b", max_resp_bytes: 16384, cert_pin: "__PIN_HEX__")
        llm_resp = llm_infer_https(ep, "127.0.0.1", "localhost", "pqc-audit-sys", "verify", plan_sch) catch e { "ERR:" + e }
        llm_ok = str_contains(llm_resp, "pqc-verified") and str_contains(llm_resp, "echo_audit")

        # 4. Sandboxed subprocess via `tool fn` + `std/proc` under inherited Landlock + deny /bin/uname
        child_out = run_audit_echo("pqc-verified")
        denied_out = proc_run("/bin/uname", ["uname"], 0, 5) catch e { "DENIED" }
        proc_ok = ((str_contains(child_out, "ECHO_CHILD: pqc-verified 19 -1 clean")) and (denied_out == "DENIED"))

        # 5. Live TCP std/mesh SPMS IEEE-754 Tensor round-trip + bounded-window chunked transfer (1024B <= 3500B)
        t_in = tensor_zeros(2, 2)
        tensor_set(t_in, 0, 0, 1.25)
        tensor_set(t_in, 0, 1, -7.5)
        tensor_set(t_in, 1, 0, 0.0)
        tensor_set(t_in, 1, 1, 128.0625)

        mfd = tcp_connect(__MESH_PORT__)
        mesh_ok = false
        if mfd >= 0 {
            defer { tcp_close(mfd) }
            packed = mesh_pack_tensor(t_in)
            frame = mesh_encode_frame(2, 11, packed)
            _nw = mesh_send_frame(mfd, frame) catch e { -1 }
            rmeta = ints_new(4)
            rpay = mesh_recv_frame(mfd, rmeta) catch e { bytes_new(1) }
            t_out = mesh_unpack_tensor(rpay) catch e { tensor_zeros(1, 1) }
            exact_f64 = ((tensor_get(t_out, 0, 0) == 1.25) and (tensor_get(t_out, 0, 1) == -7.5)) and ((tensor_get(t_out, 1, 0) == 0.0) and (tensor_get(t_out, 1, 1) == 128.0625))

            # Stream a 1024-byte artifact in 2 x 512-byte chunks with bounded window=2
            art = bytes_new(1024)
            for i in 0..1024 { bytes_push(art, (i * 7) & 255) }
            nchunks = mesh_send_sparow_chunked(mfd, art, 512, 2) catch e { -1 }

            mesh_ok = (((rmeta[0] == 2) and (rmeta[1] == 12)) and exact_f64) and (nchunks == 2)
            tensor_free(t_out)
        }
        tensor_free(t_in)

        # 6. Zeroize Secret memory before exit
        _sz = secret_zero(sec)
        sec_wiped = len(sec) == 0

        print("MEGA_B_LIVE:", pqc_ok, sch_ok, tls_ok, llm_ok, proc_ok, mesh_ok, sec_wiped)
    }
}
'''
            .replace("__TD__", td)
            .replace("__CHILD_BIN__", child_bin)
            .replace("__TLS_PORT__", str(tls_port))
            .replace("__PIN_HEX__", pin_hex)
            .replace("__MESH_PORT__", str(mesh_port))
        )
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(spar_code)

        # 5. Verify `spar inspect --cbom` and hardened `spar check --strict-pqc` on the full binary
        #    (which includes classical Ed25519 leaf-cert verification via `std/tls.spar`)
        rc_cbom = run_cmd([SPAR_BIN, "inspect", "--cbom", src_path])
        assert rc_cbom.returncode == 0, f"--cbom failed:\n{rc_cbom.stdout}\n{rc_cbom.stderr}"
        cbom = json.loads(rc_cbom.stdout)
        comp_names = [c["name"] for c in cbom["components"]]
        assert cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.6", cbom
        assert cbom["pqcReady"] is False, f"expected pqcReady=false due to classical Ed25519 cert verify: {cbom}"
        for req_alg in ("ML-KEM-768", "X25519MLKEM768", "BLAKE3", "XChaCha20-Poly1305", "TLS-1.3", "Ed25519"):
            assert req_alg in comp_names, f"missing {req_alg} in CBOM: {comp_names}"

        rc_pqc = run_cmd([SPAR_BIN, "check", "--strict-pqc", src_path])
        pqc_diag = rc_pqc.stdout + rc_pqc.stderr
        assert rc_pqc.returncode != 0 and "E0408" in pqc_diag, (
            f"expected --strict-pqc to reject classical Ed25519 cert verify with E0408, got rc={rc_pqc.returncode}:\n{pqc_diag}"
        )

        # 5b. Verify companion pure-PQC module (ML-KEM-768 + Hybrid X25519+ML-KEM-768 +
        #     XChaCha20-Poly1305 + BLAKE3 + Secret, no classical Ed25519) passes `--strict-pqc`
        #     and emits CycloneDX 1.6 CBOM with `pqcReady: true` and `cryptoProfile: "hybrid-pqc"`.
        pure_pqc_code = r'''allow stdout
allow alloc

use std/crypto allow alloc

run {
    d = bytes_new(32)
    z = bytes_new(32)
    m = bytes_new(32)
    xp1 = bytes_new(32)
    xe1 = bytes_new(32)
    for i in 0..32 {
        bytes_push(d, (i * 3) & 255)
        bytes_push(z, (40 + i) & 255)
        bytes_push(m, (80 + i) & 255)
        bytes_push(xp1, (120 + i) & 255)
        bytes_push(xe1, (160 + i) & 255)
    }

    ek = bytes_new(1200)
    dk = bytes_new(2416)
    ct = bytes_new(1104)
    _kg = ml_kem_768_keygen(d, z, ek, dk)
    mk1 = ml_kem_768_encaps(ek, m, ct) catch e { bytes_new(1) }
    mk2 = ml_kem_768_decaps(dk, ct) catch e { bytes_new(1) }

    hpk = bytes_new(1232)
    hsk = bytes_new(2448)
    hct = bytes_new(1136)
    _hkg = hybrid_kem_keygen(d, z, xp1, hpk, hsk)
    hss1 = hybrid_kem_encaps(hpk, m, xe1, hct) catch e { bytes_new(1) }
    hss2 = hybrid_kem_decaps(hsk, hct) catch e { bytes_new(1) }

    sec = secret_from_bytes(hss1)
    sec_len = len(sec)
    b3 = blake3_hex("spar-mega-b-pure-pqc")
    nonce = hex_to_bytes("404142434445464748494a4b4c4d4e4f5051525354555657")
    aad = str_to_bytes("pure-pqc-aad")
    pt = str_to_bytes("digest=" + b3)
    sealed = aead_xchacha20_poly1305_seal(hss2, nonce, aad, pt)
    opened = aead_xchacha20_poly1305_open(hss2, nonce, aad, sealed) catch e { bytes_new(1) }
    _sz = secret_zero(sec)

    ok = ((ct_eq_bytes(mk1, mk2) and ct_eq_bytes(hss1, hss2)) and ((sec_len == 32) and (len(sec) == 0))) and (ct_eq_bytes(opened, pt) and (len(b3) == 64))
    print("PURE_PQC:", ok)
}
'''
        with open(pqc_src, "w", encoding="utf-8") as f:
            f.write(pure_pqc_code)

        rc_pure_pqc = run_cmd([SPAR_BIN, "check", "--strict-pqc", pqc_src])
        assert rc_pure_pqc.returncode == 0, (
            f"pure-PQC --strict-pqc failed:\n{rc_pure_pqc.stdout}\n{rc_pure_pqc.stderr}"
        )

        rc_pure_cbom = run_cmd([SPAR_BIN, "inspect", "--cbom", pqc_src])
        assert rc_pure_cbom.returncode == 0, (
            f"pure-PQC --cbom failed:\n{rc_pure_cbom.stdout}\n{rc_pure_cbom.stderr}"
        )
        pure_cbom = json.loads(rc_pure_cbom.stdout)
        pure_names = [c["name"] for c in pure_cbom["components"]]
        assert pure_cbom["bomFormat"] == "CycloneDX" and pure_cbom["specVersion"] == "1.6", pure_cbom
        assert pure_cbom["pqcReady"] is True and pure_cbom["cryptoProfile"] == "hybrid-pqc", pure_cbom
        for req_alg in ("ML-KEM-768", "X25519MLKEM768", "BLAKE3", "XChaCha20-Poly1305"):
            assert req_alg in pure_names, f"missing {req_alg} in pure-PQC CBOM: {pure_names}"
        assert "Ed25519" not in pure_names, f"unexpected Ed25519 in pure-PQC CBOM: {pure_names}"

        r_pure = run_cmd([SPAR_BIN, "run", pqc_src])
        assert r_pure.returncode == 0 and r_pure.stdout.strip() == "PURE_PQC: true", (
            f"pure-PQC run failed:\n{r_pure.stdout}\n{r_pure.stderr}"
        )

        # 6. Build and run live under `--sandbox` (Seccomp + Landlock)
        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src_path, "-o", bin_path])
        assert rb.returncode == 0, f"mega_b build failed:\n{rb.stdout}\n{rb.stderr}"
        env_b = dict(os.environ)
        env_b["SPAR_MEGA_B_SECRET"] = "must_not_leak"
        rl = run_cmd([bin_path], env=env_b)
        assert rl.returncode == 0, f"mega_b live sandbox run failed:\n{rl.stdout}\n{rl.stderr}"
        assert rl.stdout.strip() == "MEGA_B_LIVE: true true true true true true true", rl.stdout

        tls_th.join(timeout=5)
        mesh_th.join(timeout=5)
        assert tls_state["schema_ok"] is True and tls_state["reqs"] >= 2, tls_state
        assert mesh_state["tensor_sha_ok"] is True and mesh_state["chunk_count"] == 2 and mesh_state["artifact_len"] == 1024, mesh_state

        # 7. Also verify capability-attenuated `/bin/echo` via `std/proc` (argv-only, empty envp, /bin/uname denied)
        with open(sys_echo_src, "w", encoding="utf-8") as f:
            f.write(
                r'''allow stdout
allow alloc
allow proc("/bin/echo")
use std/proc allow proc, alloc
run {
    o1 = proc_run("/bin/echo", ["echo", "pqc-agent-ok", "; id"], 0, 5) catch e { "ERR:" + e }
    o2 = proc_run("/bin/uname", ["uname"], 0, 5) catch e { "DENIED" }
    print("SYS_ECHO:", str_trim(o1), "|", o2)
}
'''
            )
        recho = run_cmd([SPAR_BIN, "run", sys_echo_src])
        assert recho.returncode == 0, recho.stdout + recho.stderr
        assert recho.stdout.strip() == "SYS_ECHO: pqc-agent-ok ; id | DENIED", recho.stdout
        rc_ins_echo = run_cmd([SPAR_BIN, "inspect", "--json", sys_echo_src])
        assert rc_ins_echo.returncode == 0, rc_ins_echo.stdout + rc_ins_echo.stderr
        ins_echo = json.loads(rc_ins_echo.stdout)
        assert "/bin/echo" in ins_echo["proc_bins"], ins_echo["proc_bins"]

        # 8. Deterministic `spar sim --seed=77 --sandbox` MeshSimPipe chaos replay
        rs1 = run_cmd([SPAR_BIN, "sim", "--seed=77", "--sandbox", src_path])
        assert rs1.returncode == 0, f"sim #1 failed:\n{rs1.stdout}\n{rs1.stderr}"
        rs2 = run_cmd([SPAR_BIN, "sim", "--seed=77", "--sandbox", src_path])
        assert rs2.returncode == 0, f"sim #2 failed:\n{rs2.stdout}\n{rs2.stderr}"
        rs_other = run_cmd([SPAR_BIN, "sim", "--seed=78", "--sandbox", src_path])
        assert rs_other.returncode == 0, rs_other.stdout + rs_other.stderr

        assert rs1.stdout == rs2.stdout, f"sim --seed=77 not deterministic: {rs1.stdout!r} vs {rs2.stdout!r}"
        assert rs1.stdout != rs_other.stdout, "sim --seed=77 and --seed=78 unexpectedly identical"
        sp = rs1.stdout.strip().split()
        assert sp[0] == "MEGA_B_SIM:" and sp[1] == "true" and sp[2] == "true", sp
        assert sp[3] == "77" and sp[4] == "16" and sp[5] == "16", sp

        return (
            f"full-cbom(pqcReady=false,Ed25519+TLS-1.3,strict-pqc=E0408); "
            f"pure-pqc(pqcReady=true,hybrid-pqc,strict-pqc=pass); "
            f"live TLS1.3+LLM(@schema)+Landlock proc+live TCP SPMS Tensor+1024B chunks+Secret wipe ok; "
            f"/bin/echo allowlist ok; sim(seed=77,deliv=16/16,retries={sp[6]},hash={sp[7]}) deterministic"
        )
    finally:
        if tls_srv is not None:
            try:
                tls_srv.close()
            except OSError:
                pass
        if mesh_srv is not None:
            try:
                mesh_srv.close()
            except OSError:
                pass
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# Mega-Pipeline C: Generics/Traits + Errors/Defer + Async/Sim + Core Utility Stack
# =============================================================================
PIPELINE_C_PACKAGES = [
    "generics<T>",
    "traits<T: Trait>",
    "choice/match",
    "T!Err/try...with",
    "err_root/err_json",
    "defer(LIFO)",
    "std/async",
    "std/json",
    "std/path",
    "std/fs",
    "std/log",
    "std/cli",
    "std/test",
    "spar sim",
]


def run_mega_pipeline_c():
    td = tempfile.mkdtemp(prefix="spar_mega_c_")
    src_path = os.path.join(td, "mega_c.spar")
    bin_path = os.path.join(td, "mega_c_sbx")
    cfg_out = os.path.join(td, "pipeline.json")

    try:
        spar_code = (
            r'''allow stdout
allow alloc
allow clock
allow env
allow fs.read("__TD__")
allow fs.write("__TD__")

use std/path
use std/json
use std/test
use std/fs allow fs.read, fs.write, alloc
use std/cli allow env, alloc
use std/log allow stdout
use std/async allow alloc, clock

trait Evaluable {
    pure fn eval_score() int
}

record TaskItem {
    weight: int
    bonus: int
}

impl Evaluable for TaskItem {
    pure fn eval_score() int {
        return (weight * 10) + bonus
    }
}

record Envelope<K, V> {
    key: K
    val: V
    pure fn get_val() V { return val }
}

pure fn clamp_generic<T>(x: T, lo: T, hi: T) T {
    if x < lo { return lo }
    if x > hi { return hi }
    return x
}

pure fn combine_eval<T: Evaluable>(a: T, b: T) int {
    return a.eval_score() + b.eval_score()
}

choice Outcome {
    Accepted(int)
    Rejected(int)
    Deferred
}

pure fn classify_outcome(score: int, strict: bool) Outcome {
    if score >= 80 { return Accepted(score) }
    if strict { return Rejected(score) }
    return Outcome.Deferred
}

fn validate_with_defer(score: int, min_req: int) int ! str {
    defer { print("DEFER_ORDER:1") }
    defer { print("DEFER_ORDER:2") }
    if score < min_req {
        fail "score below threshold"
    }
    return score
}

fn run_eval_chain(a: TaskItem, b: TaskItem, min_req: int) int ! str {
    tot = combine_eval<TaskItem>(a, b)
    clamped = clamp_generic<int>(tot, 0, 100)
    ok_v = try validate_with_defer(clamped, min_req) with "validating generic task batch"
    return ok_v
}

fn run_pipeline_gate(a: TaskItem, b: TaskItem, min_req: int) int ! str {
    return try run_eval_chain(a, b, min_req) with "executing mega-pipeline-c gate"
}

run {
    # 1. std/cli + std/path + std/json + std/fs inside Landlock directory
    strict = cli_has_flag("--strict")
    profile = cli_get_opt("--profile") or "sim-default"
    rel_cfg = cli_pos_arg(0) or "cfg/pipeline.json"
    env_tag = cli_env_get("SPAR_MEGA_C_ENV") or "missing"

    safe_rel = path_is_safe_rel(rel_cfg)
    unsafe_rel = not path_is_safe_rel("../etc/passwd")
    bname = path_basename(rel_cfg)
    dname = path_dirname(rel_cfg)
    ext = path_ext(rel_cfg)
    disk_path = path_join("__TD__", bname)

    cfg_doc = "\{" + json_kv_str("profile", profile) + "," + json_kv_int("threshold", 80) + "," + json_kv_bool("strict", strict) + "," + json_kv_str("env", env_tag) + "\}"
    wbytes = fs_write_str(disk_path, cfg_doc) or -1
    exists_ok = fs_exists(disk_path)
    loaded = fs_read_str(disk_path) or ""

    j_valid = json_validate_obj(loaded) or false
    j_prof = json_get_str(loaded, "profile") or "ERR"
    j_thresh = json_get_int(loaded, "threshold") or -1
    j_strict = json_get_bool(loaded, "strict") or false
    j_env = json_get_str(loaded, "env") or "ERR"

    log_info("cfg_loaded profile={j_prof} env={j_env} dir={dname} ext={ext}")

    # 2. Monomorphized generics, traits, choice/match, T!Err, try...with, err_root/err_json, LIFO defer, std/log
    t1 = TaskItem(weight: 5, bonus: 4)
    t2 = TaskItem(weight: 3, bonus: 8)
    env_box = Envelope<str, int>(key: j_prof, val: combine_eval<TaskItem>(t1, t2))
    cf = clamp_generic<float>(1.75, 0.0, 1.5)

    pass_score = run_pipeline_gate(t1, t2, j_thresh) or -1
    out_c = classify_outcome(pass_score, j_strict)
    out_lbl = match out_c {
        Accepted(v) { "ACC:" + int_to_str(v) }
        Rejected(v) { "REJ:" + int_to_str(v) }
        Deferred { "DEF" }
    }

    # Trigger failure path to verify try...with causal trace, err_root, err_json, LIFO defer & log_err
    fail_root = ""
    fail_json = ""
    _bad_res = run_pipeline_gate(TaskItem(weight: 2, bonus: 1), TaskItem(weight: 1, bonus: 2), 95) catch err {
        fail_root = err_root(err)
        fail_json = err_json(err)
        log_err(err)
        -1
    }

    # 3. std/async: epoll_select2 on live pipes inside scope timeout(200) + LIFO defer fd cleanup
    p1 = ints_new(2)
    p2 = ints_new(2)
    _o1 = pipe_open(p1)
    _o2 = pipe_open(p2)
    defer {
        _c1 = fd_close(p1[0])
        _c2 = fd_close(p1[1])
        _c3 = fd_close(p2[0])
        _c4 = fd_close(p2[1])
    }
    _wb = fd_write_byte(p2[1], 77)
    sel = epoll_select2(p1[0], p2[0], 500)
    _dr = fd_drain(p2[0])

    exp0 = true
    exp1 = true
    scope timeout(200) {
        exp0 = scope_expired()
        async_sleep_ms(10)
        exp1 = scope_expired()
    }

    # 4. std/test assertions + fuzz_sample_int + format_test_summary
    passed = 0
    failed = 0
    if assert_true(safe_rel and unsafe_rel, "path_safety") or false { passed += 1 } else { failed += 1 }
    if assert_eq_str(bname, "pipeline.json", "basename") or false { passed += 1 } else { failed += 1 }
    if assert_true((wbytes > 0) and (exists_ok and j_valid), "fs_json") or false { passed += 1 } else { failed += 1 }
    if assert_eq_str(j_prof, profile, "json_profile") or false { passed += 1 } else { failed += 1 }
    if assert_eq_int(j_thresh, 80, "json_thresh") or false { passed += 1 } else { failed += 1 }
    if assert_eq_int(env_box.get_val(), 92, "trait_envelope") or false { passed += 1 } else { failed += 1 }
    if assert_true(cf == 1.5, "clamp_float") or false { passed += 1 } else { failed += 1 }
    if assert_eq_str(out_lbl, "ACC:92", "choice_match") or false { passed += 1 } else { failed += 1 }
    if assert_eq_str(fail_root, "score below threshold", "err_root") or false { passed += 1 } else { failed += 1 }
    if assert_true(str_contains(fail_json, "validating generic task batch") and str_contains(fail_json, "executing mega-pipeline-c gate"), "err_json") or false { passed += 1 } else { failed += 1 }
    if assert_true((sel == 1) and ((not exp0) and (not exp1)), "epoll_scope") or false { passed += 1 } else { failed += 1 }

    fuzz_ok = true
    for fi in 0..16 {
        fv = fuzz_sample_int(10, 90, fi, 123)
        if (fv < 10) or (fv > 90) { fuzz_ok = false }
    }
    ce = fuzz_find_counterexample(0, 100, 64, 123, 0, 50) or -1
    if assert_true(fuzz_ok and (ce > 50), "fuzz_props") or false { passed += 1 } else { failed += 1 }

    summary = format_test_summary("mega_pipeline_c", passed, failed)
    print("TEST_SUMMARY:", summary)

    # 5. Deterministic SimNet under `spar sim --seed=123`
    if sim_is_active() {
        net = SimNet(drop_pct: 0, max_jitter_ms: 0, part_node: -1, sent: 0, dropped: 0, delivered: 0, q_deliver: ints_new(1), q_src: ints_new(1), q_dst: ints_new(1), q_val: ints_new(1), q_active: ints_new(1))
        net.init(20, 45)
        for i in 0..24 {
            _s = net.send(i % 3, (i + 1) % 3, 200 + i, 12)
        }
        msg = ints_new(3)
        h = 0
        for net.advance_to_next_event() >= 0 {
            for net.poll_next(msg) {
                h = (((h * 31) + (msg[0] * 1000)) + ((msg[1] * 100) + msg[2] + sim_now_ms())) % 1000000007
            }
        }
        print("MEGA_C_SIM:", sim_seed(), net.delivered, net.dropped, sim_now_ms(), clock_ns(), h)
    }
}
'''.replace("__TD__", td)
        )
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(spar_code)

        # 1. Build under `--sandbox` and execute with CLI flags + opts + positional arg + env
        rb = run_cmd([SPAR_BIN, "build", "--sandbox", src_path, "-o", bin_path])
        assert rb.returncode == 0, f"mega_c build failed:\n{rb.stdout}\n{rb.stderr}"

        env = dict(os.environ)
        env["SPAR_MEGA_C_ENV"] = "sandbox_active"
        rl = run_cmd(
            [bin_path, "--strict", "--profile=prod", "cfg/pipeline.json"],
            env=env,
        )
        assert rl.returncode == 0, f"mega_c live run failed:\n{rl.stdout}\n{rl.stderr}"

        # Verify persisted JSON config on disk
        assert os.path.exists(cfg_out), f"expected {cfg_out} on disk"
        disk_cfg = json.loads(open(cfg_out, "r", encoding="utf-8").read())
        assert disk_cfg == {
            "profile": "prod",
            "threshold": 80,
            "strict": True,
            "env": "sandbox_active",
        }, disk_cfg

        # Verify LIFO defer order, JSON logs (info + error with causal trace), and test summary JSON
        lines = rl.stdout.strip().splitlines()
        info_logs = [json.loads(ln) for ln in lines if ln.startswith('{"level":"info"')]
        err_logs = [json.loads(ln) for ln in lines if ln.startswith('{"level":"error"')]
        defer_lines = [ln for ln in lines if ln.startswith("DEFER_ORDER:")]
        sum_lines = [ln for ln in lines if ln.startswith("TEST_SUMMARY:")]

        assert len(info_logs) == 1 and "profile=prod" in info_logs[0]["msg"] and "env=sandbox_active" in info_logs[0]["msg"], info_logs
        assert len(err_logs) == 1, err_logs
        assert err_logs[0]["detail"]["error"] == "score below threshold", err_logs[0]
        assert "validating generic task batch" in err_logs[0]["detail"]["trace"], err_logs[0]
        assert "executing mega-pipeline-c gate" in err_logs[0]["detail"]["trace"], err_logs[0]
        # Two calls to validate_with_defer (pass path + fail path), each emitting LIFO 2 then 1
        assert defer_lines == ["DEFER_ORDER:2", "DEFER_ORDER:1", "DEFER_ORDER:2", "DEFER_ORDER:1"], defer_lines
        assert len(sum_lines) == 1, sum_lines
        tsum = json.loads(sum_lines[0].split("TEST_SUMMARY: ", 1)[1])
        assert tsum["suite"] == "mega_pipeline_c" and tsum["passed"] == 12 and tsum["failed"] == 0 and tsum["ok"] is True, tsum

        # 2. Deterministic `spar sim --seed=123 --sandbox` (two identical runs + divergent seed=456)
        rs1 = run_cmd([SPAR_BIN, "sim", "--seed=123", "--sandbox", src_path], env=env)
        assert rs1.returncode == 0, f"sim #1 failed:\n{rs1.stdout}\n{rs1.stderr}"
        rs2 = run_cmd([SPAR_BIN, "sim", "--seed=123", "--sandbox", src_path], env=env)
        assert rs2.returncode == 0, f"sim #2 failed:\n{rs2.stdout}\n{rs2.stderr}"
        rs3 = run_cmd([SPAR_BIN, "sim", "--seed=456", "--sandbox", src_path], env=env)
        assert rs3.returncode == 0, rs3.stdout + rs3.stderr

        assert rs1.stdout == rs2.stdout, "spar sim --seed=123 was not bit-for-bit deterministic"
        assert rs1.stdout != rs3.stdout, "spar sim --seed=123 and --seed=456 produced identical output"

        sim_line = [ln for ln in rs1.stdout.strip().splitlines() if ln.startswith("MEGA_C_SIM:")][0]
        sp = sim_line.split()
        assert sp[1] == "123", sp
        assert int(sp[2]) + int(sp[3]) == 24, sp
        assert int(sp[5]) == int(sp[4]) * 1000000, sp  # deterministic virtual clock_ns == sim_now_ms * 1e6

        return (
            f"live(--sandbox,cli/path/fs/json/log/generics/traits/choice/defer/epoll/test 12/12) ok; "
            f"sim(seed=123,deliv={sp[2]},drop={sp[3]},now_ms={sp[4]},hash={sp[6]}) deterministic"
        )
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# Runner
# =============================================================================
def main():
    json_out = parse_cli_args(sys.argv[1:])

    pipelines = [
        (
            "Mega-Pipeline B: PQC-Audited Sandboxed Agent + Live TLS 1.3 HTTPS/LLM + Subprocess + Mesh",
            PIPELINE_B_PACKAGES,
            run_mega_pipeline_b,
        ),
        (
            "Mega-Pipeline C: Generics/Traits + Errors/Defer + Async/Sim + Core Utility Stack",
            PIPELINE_C_PACKAGES,
            run_mega_pipeline_c,
        ),
    ]

    passed = 0
    failed = 0
    audit_holes = 0
    cases = []

    print("=== Spar Interlinked End-to-End Mega-Pipelines ===")
    for name, pkgs, fn in pipelines:
        t0 = time.monotonic()
        try:
            detail = fn()
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            passed += 1
            cases.append(
                {
                    "name": name,
                    "packages_linked": pkgs,
                    "status": "pass",
                    "ms": elapsed_ms,
                    "detail": detail,
                }
            )
            print(f"  [PASS] {name} ({elapsed_ms} ms)")
            print(f"         {detail}")
        except AssertionError as e:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            failed += 1
            cases.append(
                {
                    "name": name,
                    "packages_linked": pkgs,
                    "status": "fail",
                    "ms": elapsed_ms,
                    "detail": f"AssertionError: {e}",
                }
            )
            print(f"  [FAIL] {name} ({elapsed_ms} ms): {e}")
        except Exception as e:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            failed += 1
            cases.append(
                {
                    "name": name,
                    "packages_linked": pkgs,
                    "status": "fail",
                    "ms": elapsed_ms,
                    "detail": f"{type(e).__name__}: {e}",
                }
            )
            print(f"  [ERR ] {name} ({elapsed_ms} ms): {type(e).__name__}: {e}")

    report = {
        "suite": "interlinked_pipelines",
        "passed": passed,
        "failed": failed,
        "audit_holes": audit_holes,
        "cases": cases,
    }

    if json_out:
        out_dir = os.path.dirname(os.path.abspath(json_out))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

    print("==================================================")
    print(f"Interlinked Pipelines Summary: {passed} passed, {failed} failed, {audit_holes} audit_holes")
    print("==================================================")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
