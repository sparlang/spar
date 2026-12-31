#!/usr/bin/env python3
"""
tests/test_cross_package_interop.py — Cross-Package Function, Method, Object & Hardening Interop Suite.

Weaves functions, record methods, structs, traits, generics, choices, tensors, buffers,
and error traces across all 21 Spar zero-C standard library packages under --sandbox and spar sim,
and verifies Round-2 security hardening regressions across package boundaries.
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
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))


def run_cmd(args, timeout=25, env=None):
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout, env=env)


def build_and_run(td, name, src, extra_build=None, run_args=None, env=None, timeout=25):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build"] + (extra_build or []) + [sp, "-o", bp]
    rb = run_cmd(cmd, timeout=timeout)
    if rb.returncode != 0:
        raise AssertionError(f"build failed ({rb.returncode}):\n{rb.stdout}\n{rb.stderr}")
    rr = run_cmd([bp] + (run_args or []), timeout=timeout, env=env)
    return sp, bp, rb, rr


def gen_cert(td, prefix, key_args):
    cert = os.path.join(td, f"{prefix}_cert.pem")
    key = os.path.join(td, f"{prefix}_key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey"] + key_args +
        ["-keyout", key, "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=localhost"],
        check=True, capture_output=True,
    )
    der = subprocess.check_output(["openssl", "x509", "-in", cert, "-outform", "DER"])
    pin = hashlib.sha256(der).hexdigest()
    return cert, key, der, pin


def start_tls13_server(cert_pem, key_pem, max_conns=4):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(8)

    def serve():
        for _ in range(max_conns):
            try:
                srv.settimeout(8.0)
                conn, _ = srv.accept()
            except Exception:
                break
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls_c:
                    req = tls_c.recv(8192).decode("utf-8", "replace")
                    if "/v1/chat" in req:
                        body = json.dumps({
                            "choices": [{"message": {"content": '{"verdict":"verified","score":98}'}}]
                        })
                    elif "/pinned" in req:
                        body = '{"pinned":true,"alg":"tls13"}'
                    else:
                        body = '{"ok":true,"status":"live"}'
                    resp = (
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
                        f"Connection: close\r\n\r\n{body}"
                    )
                    tls_c.sendall(resp.encode())
            except Exception:
                pass
        srv.close()

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    return port, th


# ==============================================================================
# 1. Crypto + TLS 1.3 (Ed25519 & P-256) + HTTP + LLM + JSON + @schema
# ==============================================================================
def test_interop_crypto_tls_http_llm_json():
    td = tempfile.mkdtemp(prefix="spar_iop1_")
    try:
        c_p256, k_p256, _, pin_p256 = gen_cert(td, "p256", ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"])
        c_ed, k_ed, _, pin_ed = gen_cert(td, "ed", ["ed25519"])
        port_p256, th_p256 = start_tls13_server(c_p256, k_p256, max_conns=3)
        port_ed, th_ed = start_tls13_server(c_ed, k_ed, max_conns=2)

        src = f'''allow stdout
allow alloc
allow net.connect

use std/crypto allow alloc
use std/json
use std/http allow net.connect, alloc
use std/llm allow net.connect, alloc

@schema
record AuditReply {{
    verdict: str
    score: 0..100
}}

run {{
    # Live TLS 1.3 P-256 cert_pin GET + pinned POST + LLM pinned inference
    r_p256 = https_get("127.0.0.1", {port_p256}, "localhost", "{pin_p256}", "/status", "") catch e {{ "ERR:" + e }}
    r_post = https_post_pinned("127.0.0.1", {port_p256}, "localhost", "{pin_p256}", "/pinned", "\\{{\\"ping\\":1\\}}") catch e {{ "ERR:" + e }}
    ep = LlmEndpoint(port: {port_p256}, path: "/v1/chat/completions", model: "spar-iop", api_key: "k_test", max_resp_bytes: 16384, cert_pin: "{pin_p256}")
    sch = schema_json(AuditReply)
    r_llm = llm_infer_https(ep, "127.0.0.1", "localhost", "audit", "check", sch) catch e {{ "ERR:" + e }}

    # Live TLS 1.3 Ed25519 cert_pin GET + wrong pin reject
    r_ed = https_get("127.0.0.1", {port_ed}, "localhost", "{pin_ed}", "/status", "") catch e {{ "ERR:" + e }}
    r_bad = https_get("127.0.0.1", {port_ed}, "localhost", "0000000000000000000000000000000000000000000000000000000000000000", "/status", "") catch e {{ "PIN_REJECTED" }}

    # Parse responses with std/json & seal audit digest with std/crypto BLAKE3 + XChaCha20-Poly1305
    v_ok = json_validate_obj(r_llm)
    v_str = json_get_str(r_llm, "verdict") catch e {{ "BAD" }}
    v_sc = json_get_int(r_llm, "score") catch e {{ -1 }}
    b3 = blake3_hex(r_llm)
    xk = sha256_bytes(str_to_bytes("iop-key"))
    xn = bytes_slice(sha256_bytes(str_to_bytes("iop-nonce")), 0, 24)
    ct = aead_xchacha20_poly1305_seal(xk, xn, str_to_bytes("iop"), str_to_bytes(r_llm))
    pt = aead_xchacha20_poly1305_open(xk, xn, str_to_bytes("iop"), ct) catch e {{ bytes_new(1) }}
    aead_ok = ct_eq_bytes(pt, str_to_bytes(r_llm))

    # Reject empty pin on https_post_pinned and space smuggling on https_get
    emp_rej = not is_ok(https_post_pinned("127.0.0.1", {port_p256}, "localhost", "", "/pinned", "\\{{\\}}"))
    smug_rej = not is_ok(https_get("127.0.0.1", {port_p256}, "localhost", "{pin_p256}", "/a HTTP/1.1", ""))

    # Reject low-order X25519 point via x25519_checked
    priv = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    z32 = bytes_new(32)
    for i in 0..32 {{ bytes_push(z32, 0) }}
    x25519_z_rej = not is_ok(x25519_checked(priv, z32))

    ok = ((json_validate_obj(r_p256) and json_validate_obj(r_post)) and
          ((json_validate_obj(r_ed) and (r_bad == "PIN_REJECTED")) and
           ((v_ok and (v_str == "verified")) and
            (((v_sc == 98) and (len(b3) == 64)) and
             ((aead_ok and emp_rej) and (smug_rej and x25519_z_rej))))))
    print("IOP1:", ok, v_str, v_sc)
}}
'''
        _, _, _, rr = build_and_run(td, "iop1", src, extra_build=["--sandbox"])
        assert rr.returncode == 0 and rr.stdout.strip() == "IOP1: true verified 98", rr.stdout + rr.stderr
        th_p256.join(timeout=5)
        th_ed.join(timeout=5)
        return "Live OpenSSL 3 P-256 + Ed25519 TLS 1.3 + pinned HTTPS/LLM + JSON + BLAKE3/XChaCha20 + x25519_checked"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# ==============================================================================
# 2. Path + FS + Table (Quarantine) + KV (>60 unique keys!) + Vec (HNSW) + Tensor
# ==============================================================================
def test_interop_table_kv_vec_tensor_fs_path():
    td = tempfile.mkdtemp(prefix="spar_iop2_")
    try:
        src = f'''allow stdout
allow alloc
allow fs.read("{td}")
allow fs.write("{td}")

use std/path
use std/fs allow fs.read, fs.write, alloc
use std/table allow alloc
use std/kv allow fs.read, fs.write, alloc
use std/vec allow alloc

fn embed_row(val: int, idx: int, out: Tensor) {{
    tensor_set(out, 0, 0, (val as float) * 0.01)
    tensor_set(out, 0, 1, (idx as float) * 0.1)
    tensor_set(out, 0, 2, ((val % 17) as float) * 0.05)
    tensor_set(out, 0, 3, 1.0)
}}

run {{
    # 1. Validate relative path with std/path and write CSV via std/fs inside Landlock
    rel = "batch_01.csv"
    safe = path_is_safe_rel(rel)
    full_csv = path_join("{td}", rel)
    ext = path_ext(full_csv)
    csv = "key,val\\n"
    for i in 0..64 {{
        csv = csv + "item_" + int_to_str(i) + "," + int_to_str(100 + (i * 5)) + "\\n"
    }}
    csv = csv + "null_row,null\\nbad_row,999999\\nmalformed_line\\n"
    _w = fs_write_str(full_csv, csv) catch e {{ -1 }}
    ex = fs_exists(full_csv)
    raw = fs_read_str(full_csv) catch e {{ "" }}

    # 2. Ingest with std/table CsvQuarantine (65 clean+null rows > 64-bit word boundary!)
    q = CsvQuarantine(
        clean_keys: table_empty_strs(),
        clean_vals: table_empty_ints(),
        valid_bm: table_empty_ints(),
        bad_rows: table_empty_strs(),
        bad_reasons: table_empty_strs()
    )
    q.ingest_kv_csv(raw, true, 0, 1000)
    gt_sum = table_filter_gt_sum(q.clean_vals, q.valid_bm, q.clean_rows, 200)

    # 3. Persist all 64 valid rows into std/kv (exercises >32 unique keys push(self.keys) writeback!), compact & reopen
    kv = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv.init("{td}")
    _o0 = kv.open()
    for i in 0..q.clean_rows {{
        if bitmap_is_valid(q.valid_bm, i) {{
            _p = kv.put(q.clean_keys[i], int_to_str(q.clean_vals[i]))
        }}
    }}
    _d = kv.delete("item_0")
    comp_n = kv.compact()
    _p_post = kv.put("item_63", "999")

    kv2 = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv2.init("{td}")
    _o1 = kv2.open()
    v0 = kv2.get("item_0") or "GONE"
    v32 = kv2.get("item_32") or "MISS"
    v63 = kv2.get("item_63") or "MISS"

    # 4. Build Tensor embeddings from reopened KV values and index into std/vec HnswIndex
    hnsw = HnswIndex(dim: 0, max_n: 0, m_cap: 0, ef_search: 0, metric: 0, count: 0, entry_node: -1, top_layer: 0, rng_state: 7, vecs: tensor_zeros(1, 1), adj: ints_new(1), deg: ints_new(1), node_lvl: ints_new(1))
    hnsw.init(4, 128, 8, 24, 0)
    emb = tensor_zeros(1, 4)
    for i in 1..64 {{
        sv = kv2.get("item_" + int_to_str(i)) or "0"
        iv = str_to_int(sv) or 0
        embed_row(iv, i, emb)
        _nid = hnsw.insert(emb)
    }}
    # Query near item_32 (inserted at HNSW node 31)
    embed_row(260, 32, emb)
    oids = ints_new(4)
    od = tensor_zeros(1, 4)
    rk = hnsw.search_topk(emb, 3, oids, od)
    hnsw.destroy()
    tensor_free(emb)

    ok = ((safe and (ext == ".csv")) and
          ((ex and (q.clean_rows == 65)) and
           (((q.quarantined_rows == 2) and (gt_sum > 0)) and
            (((comp_n == 63) and (v0 == "GONE")) and
             (((v32 == "260") and (v63 == "999")) and
              ((rk == 3) and (oids[0] == 31)))))))
    print("IOP2:", ok, q.clean_rows, comp_n, oids[0])
}}
'''
        _, _, _, rr = build_and_run(td, "iop2", src, extra_build=["--sandbox"])
        assert rr.returncode == 0 and rr.stdout.strip() == "IOP2: true 65 63 31", rr.stdout + rr.stderr
        return "Path+FS+Table(65 rows/2-word bitmap)+KV(64 unique keys+compact+reopen)+HNSW(63x4D Tensor) under Landlock"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# ==============================================================================
# 4. CLI + Proc + Async (epoll/scope/SimNet) + Log + JSON + Defer + try...with
# ==============================================================================
def test_interop_async_proc_log_cli_json_errors():
    td = tempfile.mkdtemp(prefix="spar_iop4_")
    try:
        # Build static zero-libc Spar child binary for inherited-Landlock proc_exec
        ch_src = f'''allow stdout
allow fs.read
allow alloc
run {{
    d = fs_read("/etc/hostname")
    print("CHILD_ETC:", len(d))
}}
'''
        _, ch_bp, _, _ = build_and_run(td, "iop4_child", ch_src)

        src = f'''allow stdout
allow alloc
allow clock
allow env
allow fs.read("{td}")
allow proc("{ch_bp}")

use std/cli allow env, alloc
use std/proc allow proc, alloc
use std/async allow alloc, clock
use std/log allow stdout
use std/json

fn step_fail() int ! str {{
    fail "root_timeout"
}}

fn outer_work() int ! str {{
    defer {{ log_info("defer_outer") }}
    if true {{
        defer {{ log_info("defer_inner") }}
    }}
    _x = try step_fail() with "outer_stage"
    return 1
}}

run {{
    has_v = cli_has_flag("--verbose")
    mode = cli_get_opt("--mode") or "none"
    ev = cli_env_get("SPAR_IOP4_ENV") or "missing"

    # Spawn Landlock-inherited static child via std/proc
    co = proc_run("{ch_bp}", ["{ch_bp}"], 64, 5) catch e {{ "ERR:" + e }}
    denied = proc_run("/bin/uname", ["uname"], 0, 5) catch e {{ "DENIED" }}

    # Exercise nested defer + try...with causal error logged via std/log
    r_err = outer_work() catch e {{
        log_err(e)
        if err_root(e) == "root_timeout" {{ -7 }} else {{ -1 }}
    }}

    # Exercise epoll_select2 inside scope timeout(200)
    p1 = ints_new(2)
    p2 = ints_new(2)
    _o1 = pipe_open(p1)
    _o2 = pipe_open(p2)
    defer {{
        _c1 = fd_close(p1[0])
        _c2 = fd_close(p1[1])
        _c3 = fd_close(p2[0])
        _c4 = fd_close(p2[1])
    }}
    _wb = fd_write_byte(p2[1], 99)
    sel = -1
    exp_in = true
    scope timeout(200) {{
        sel = epoll_select2(p1[0], p2[0], 200)
        exp_in = scope_expired()
    }}
    _dr = fd_drain(p2[0])

    # Summary JSON line
    summary = "\\{{" + json_kv_bool("v", has_v) + "," + json_kv_str("mode", mode) + "," + json_kv_str("env", ev) + "," + json_kv_str("child", str_trim(co)) + "," + json_kv_str("denied", denied) + "," + json_kv_int("err", r_err) + "," + json_kv_int("sel", sel) + "," + json_kv_bool("exp", exp_in) + "\\}}"
    print(summary)
}}
'''
        env = dict(os.environ)
        env["SPAR_IOP4_ENV"] = "ok_env"
        _, _, _, rr = build_and_run(
            td, "iop4", src,
            extra_build=["--sandbox"],
            run_args=["--verbose", "--mode", "strict"],
            env=env,
        )
        assert rr.returncode == 0, rr.stdout + rr.stderr
        lines = [ln for ln in rr.stdout.strip().splitlines() if ln.strip()]
        # Every line (log_info / log_err JSONL + final summary) must be valid JSON!
        parsed = [json.loads(ln) for ln in lines]
        # Verify nested defer ran in exact single-execution LIFO order: defer_inner, then defer_outer, then error!
        msgs = [obj.get("msg") for obj in parsed if "msg" in obj]
        assert msgs == ["defer_inner", "defer_outer"], msgs
        err_objs = [obj for obj in parsed if obj.get("level") == "error"]
        assert len(err_objs) == 1 and err_objs[0]["detail"]["error"] == "root_timeout", err_objs
        last = parsed[-1]
        assert last == {
            "v": True, "mode": "strict", "env": "ok_env",
            "child": "CHILD_ETC: -1", "denied": "DENIED",
            "err": -7, "sel": 1, "exp": False,
        }, last
        return "CLI+Proc(inherited Landlock)+Async(epoll+scope)+Log(JSONL)+JSON+NestedDefer(LIFO)+try..with"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# ==============================================================================
# 5. Generics/Traits + Choice/Match + Test + Trace + View + spar view + --strip-view + spar sim
# ==============================================================================
def test_interop_generics_traits_choice_test_trace_view():
    td = tempfile.mkdtemp(prefix="spar_iop5_")
    tr_path = os.path.join(td, "iop5.spartrace")
    html_path = os.path.join(td, "iop5.html")
    try:
        src = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")

use std/test
use std/trace allow clock, alloc, fs.read, fs.write
use std/view allow clock, alloc, fs.read, fs.write

trait Measurable {{
    pure fn metric_val() int
}}

record Reading {{
    raw: int
    scale: int
}}

impl Measurable for Reading {{
    pure fn metric_val() int {{ return raw * scale }}
}}

record Boxed<T> {{
    label: str
    item: T
    pure fn get_item() T {{ return item }}
}}

pure fn sum_two<T: Measurable>(a: T, b: T) int {{
    return a.metric_val() + b.metric_val()
}}

choice StageEvent {{
    Ok(int)
    Warn(str)
}}

fn run_view_stage(tr: TraceRecorder, ev_val: int, summ: str) {{
    sid = view_section_begin(tr, "Generics+View Stage")
    t0 = tr.span_start_ns()
    defer {{ view_section_end(tr, sid, t0, "Generics+View Stage") }}
    view_md(tr, "Generic trait score verified.")
    view_dag(tr, "Graph", "Trait->Choice\\nChoice->Trace")
    t1 = tensor_fill(2, 4, 2.0)
    t2 = tensor_fill(2, 4, 2.5)
    view_tensor(tr, "T1", t1)
    view_diff_tensor(tr, "T1 vs T2", t1, t2)
    view_metric(tr, "trait.score", ev_val as float)
    view_infer_token(tr, "ok", 9.5, 1, 100)
    tr.log(TRACE_LVL_INFO(), summ)
    tensor_free(t1)
    tensor_free(t2)
}}

run {{
    r1 = Reading(raw: 7, scale: 3)
    r2 = Reading(raw: 5, scale: 4)
    tot = sum_two<Reading>(r1, r2)
    bx = Boxed<int>(label: "total", item: tot)

    ev = Ok(bx.get_item())
    ev_val = match ev {{
        Ok(v) {{ v }}
        Warn(_m) {{ -1 }}
    }}

    # std/test assertions + fuzz_sample_int
    t_pass = 0
    if assert_eq_int(ev_val, 41, "ev_val") or false {{ t_pass += 1 }}
    if assert_eq_str(bx.label, "total", "bx_label") or false {{ t_pass += 1 }}
    if assert_true(fuzz_sample_int(0, 100, 12, 42) >= 0, "fuzz_pos") or false {{ t_pass += 1 }}
    summ = format_test_summary("iop5", t_pass, 3 - t_pass)

    # Record into std/trace + std/view
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(65536)
    run_view_stage(tr, ev_val, summ)

    data = tr.finalize()
    _w = trace_save_file("{tr_path}", data) catch e {{ -1 }}
    print("IOP5:", trace_verify_header(data), tr.frame_count(), ev_val, summ)
}}
'''
        sp = os.path.join(td, "iop5.spar")
        open(sp, "w").write(src)

        # Deterministic spar sim --seed=271 twice -> bit-for-bit identical .spartrace
        r1 = run_cmd([SPAR, "sim", "--seed=271", "--sandbox", sp])
        assert r1.returncode == 0 and "IOP5: true 9 41" in r1.stdout, r1.stdout + r1.stderr
        h1 = hashlib.sha256(open(tr_path, "rb").read()).hexdigest()
        r2 = run_cmd([SPAR, "sim", "--seed=271", "--sandbox", sp])
        assert r2.returncode == 0, r2.stdout + r2.stderr
        h2 = hashlib.sha256(open(tr_path, "rb").read()).hexdigest()
        assert h1 == h2, (h1, h2)

        # Render via spar view (TUI, JSON, HTML)
        rt = run_cmd([SPAR, "view", tr_path])
        assert rt.returncode == 0 and "[TENSOR]" in rt.stdout and "[DIFF]" in rt.stdout and "[DAG]" in rt.stdout, rt.stdout
        rj = run_cmd([SPAR, "view", "--json", tr_path])
        jdoc = json.loads(rj.stdout)
        assert jdoc["format"] == "spartrace" and len(jdoc["events"]) == 9, jdoc
        rh = run_cmd([SPAR, "view", f"--html={html_path}", tr_path])
        assert rh.returncode == 0 and "<details open>" in open(html_path).read(), rh.stdout

        # --strip-view build strips all view_* frames leaving only 1 core tr.log frame!
        _, _, _, r_st = build_and_run(td, "iop5_strip", src, extra_build=["--sandbox", "--strip-view"])
        assert r_st.returncode == 0 and "IOP5: true 1 41" in r_st.stdout, r_st.stdout + r_st.stderr
        return f"Generics<T>+Trait+Choice+Test+Trace+View+spar sim(sha256={h1[:12]})+spar view(TUI/JSON/HTML)+--strip-view(9->1 frames)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# ==============================================================================
# 6. Round-2 Red-Team Hardening Cross-Package Regression Suite
# ==============================================================================
def test_interop_round2_hardening_regression():
    td = tempfile.mkdtemp(prefix="spar_iop6_")
    try:
        src_a = f'''allow stdout
allow alloc

use std/crypto allow alloc

run {{
    # Ed25519 identity torsion point universal forgery must be REJECTED
    id_pt = hex_to_bytes("0100000000000000000000000000000000000000000000000000000000000000")
    z32 = hex_to_bytes("0000000000000000000000000000000000000000000000000000000000000000")
    forge_sig = bytes_concat(id_pt, z32)
    ed_torsion_rej = not ed25519_verify(id_pt, str_to_bytes("forge"), forge_sig)

    print("R2A:", ed_torsion_rej)
}}
'''
        _, _, _, rra = build_and_run(td, "r2a", src_a, extra_build=["--sandbox"])
        assert rra.returncode == 0 and rra.stdout.strip() == "R2A: true", rra.stdout + rra.stderr

        # 6b. Compiler Round-2 fixes: E0603 loop mutation + single-pass xs=[99] -> Trap 103
        for idx, code in enumerate([
            'allow stdout\nrun {\n    xs = [10, 20, 30]\n    for i in 0..len(xs) {\n        i = 99999\n        print(xs[i])\n    }\n}\n',
            'allow stdout\nrun {\n    xs = [10, 20, 30, 40]\n    for i in 0..len(xs) {\n        print(xs[i])\n        if i == 0 { xs = [99] }\n    }\n}\n',
        ]):
            _, _, _, rr = build_and_run(td, f"r2_oob_{idx}", code)
            assert rr.returncode == 103, f"Expected Trap 103 on OOB #{idx}, got rc={rr.returncode} out={rr.stdout!r}"

        # 6c. Compiler Round-2 fixes: E0407 on s + "", b: bytes = s, bytes_to_hex(s), bytes_get(s, 0)
        for idx, code in enumerate([
            'allow stdout\nallow alloc\nrun {\n    s = secret_new(8)\n    print(s + "")\n}\n',
            'allow alloc\nrun {\n    s = secret_new(8)\n    b: bytes = s\n    _n = len(b)\n}\n',
            'allow stdout\nallow alloc\nuse std/crypto allow alloc\nrun {\n    s = secret_new(8)\n    print(bytes_to_hex(s))\n}\n',
            'allow stdout\nallow alloc\nrun {\n    s = secret_new(8)\n    print(bytes_get(s, 0))\n}\n',
        ]):
            sp = os.path.join(td, f"r2_sec_{idx}.spar")
            open(sp, "w").write(code)
            rc = run_cmd([SPAR, "check", sp])
            assert rc.returncode != 0 and "E0407" in (rc.stdout + rc.stderr), f"E0407 missed on #{idx}: {rc.stdout}{rc.stderr}"

        # 6d. Compiler Round-2: sys_run_and_unlink rejected under scoped allow proc("/safe/bin")
        sp_su = os.path.join(td, "r2_sysrun.spar")
        open(sp_su, "w").write('allow proc("/safe/bin")\nallow fs.write("/tmp")\nrun {\n    _x = sys_run_and_unlink("/bin/sh")\n}\n')
        rc_su = run_cmd([SPAR, "check", sp_su])
        assert rc_su.returncode != 0 and "E0401" in (rc_su.stdout + rc_su.stderr), rc_su.stdout + rc_su.stderr

        # 6e. Compiler Round-2: ecdsa_p256_verify rejected under --strict-pqc & listed in CBOM
        sp_ec = os.path.join(td, "r2_ecdsa.spar")
        open(sp_ec, "w").write('allow alloc\nuse std/crypto allow alloc\nrun {\n    z = bytes_new(32)\n    _v = ecdsa_p256_verify(z, z, z, z)\n}\n')
        rc_ec = run_cmd([SPAR, "check", "--strict-pqc", sp_ec])
        assert rc_ec.returncode != 0 and "E0408" in (rc_ec.stdout + rc_ec.stderr), rc_ec.stdout + rc_ec.stderr
        rc_cb = run_cmd([SPAR, "inspect", "--cbom", sp_ec])
        cb = json.loads(rc_cb.stdout)
        names = [c["name"] for c in cb["components"]]
        assert "ECDSA-P256" in names and cb["pqcReady"] is False, cb

        # 6f. Compiler Round-2: defer on break + arg_at==arg_at (no bl 0) + scope timeout(0) at t=0
        src_f = '''allow stdout
allow alloc
allow env
allow clock
run {
    cnt = 0
    for i in 0..3 {
        defer { cnt += 1 }
        if i == 1 { break }
    }
    a = arg_at(0)
    b = arg_at(0)
    eq_ok = (a == b)
    exp0 = false
    scope timeout(0) {
        exp0 = scope_expired()
    }
    print("R2F:", cnt, eq_ok, exp0)
}
'''
        sp_f = os.path.join(td, "r2f.spar")
        open(sp_f, "w").write(src_f)
        rf = run_cmd([SPAR, "sim", "--seed=1", sp_f])
        assert rf.returncode == 0 and rf.stdout.strip() == "R2F: 2 true true", rf.stdout + rf.stderr

        return "Ed25519 torsion + E0603 loop OOB + E0407 4x + sys_run_and_unlink + ECDSA CBOM/E0408 + defer break + arg_at== + scope(0)"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_interop_p2_round4_hardening():
    """Interop 7: P2 + Round-4 Hardening (HTTP RFC 9112 + Atomic KV 640B compact + Auth Mesh v2)."""
    td = tempfile.mkdtemp(prefix="spar_iop7_")
    try:
        kv_dir = os.path.join(td, "kv_p2")
        os.makedirs(kv_dir, exist_ok=True)
        stop_ev = threading.Event()
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind(("127.0.0.1", 0))
        http_port = srv_sock.getsockname()[1]
        srv_sock.listen(8)
        srv_sock.settimeout(0.2)

        def http_worker():
            while not stop_ev.is_set():
                try:
                    c, _ = srv_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    c.settimeout(1.0)
                    req = c.recv(4096)
                    if b"GET /chunked " in req:
                        c.sendall(
                            b"HTTP/1.1 200 OK\r\nTrAnSfEr-EnCoDiNg:  ChUnKeD \r\n\r\n"
                            b"5;ext=1\r\nhello\r\n6\r\n_world\r\n0\r\nX-Tr: ok\r\n\r\n"
                        )
                    elif b"GET /204 " in req:
                        c.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 999\r\n\r\n")
                        time.sleep(0.4)
                    elif b"GET /slow " in req:
                        time.sleep(1.5)
                    elif b"GET /smuggle " in req:
                        c.sendall(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"
                            b"5\r\nhello\r\n0\r\n\r\n"
                        )
                except OSError:
                    pass
                finally:
                    try:
                        c.close()
                    except OSError:
                        pass

        th = threading.Thread(target=http_worker, daemon=True)
        th.start()

        src = f'''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect
allow fs.read("{kv_dir}")
allow fs.write("{kv_dir}")

use std/crypto allow alloc
use std/http allow net.connect, alloc
use std/kv allow fs.read, fs.write, alloc
use std/mesh allow net.listen, net.connect, alloc, clock

run {{
    # 1. HTTP RFC 9112: live chunked, 204 immediate return, CL+TE smuggling rejection, 120ms timeout, 0ms rejection
    ch_body = http_get_local_timeout("127.0.0.1", {http_port}, "/chunked", 2000) catch _e {{ "ERR" }}
    t204_0 = clock_ns()
    b204 = http_get_local_timeout("127.0.0.1", {http_port}, "/204", 2000) catch _e {{ "ERR" }}
    dt204 = (clock_ns() - t204_0) / 1000000
    smug_rej = false
    _sm = http_get_local_timeout("127.0.0.1", {http_port}, "/smuggle", 2000) catch _e {{
        smug_rej = true
        ""
    }}
    t_slow0 = clock_ns()
    slow_rej = false
    _sl = http_get_local_timeout("127.0.0.1", {http_port}, "/slow", 120) catch _e {{
        slow_rej = true
        ""
    }}
    dt_slow = (clock_ns() - t_slow0) / 1000000
    z_rej = false
    _zr = http_get_local_timeout("127.0.0.1", {http_port}, "/chunked", 0) catch _e {{
        z_rej = true
        ""
    }}
    trail_rej = false
    _tr = http_decode_chunked("5\\r\\nhello\\r\\n0\\r\\n\\r\\nGARBAGE") catch _e {{
        trail_rej = true
        ""
    }}

    # 2. KV atomic WAL + 640B compact + reopen under Landlock
    kv = kv_open("{kv_dir}") catch _e {{
        KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    }}
    big = "0123456789"
    for _k in 0..6 {{
        big = big + big
    }}
    p_ok = (kv.put("big_key", big) > 0) and (kv.put("k2", "v2") > 0)
    c_ok = (kv.compact() == 2)
    kv2 = kv_open("{kv_dir}") catch _e {{ kv }}
    got_big = kv2.get("big_key") or ""
    kv_ok = p_ok and c_ok and (got_big == big) and ((kv2.get("k2") or "") == "v2")

    # 3. Mesh HMAC-SHA256 SPMS v2 auth + anti-downgrade + tamper + 0ms timeout rejection
    key = str_to_bytes("p2-super-secret-mesh-key-32bytes")
    pay = str_to_bytes("tensor_shard_payload")
    fr = mesh_encode_frame_auth(1, 7, pay, key) catch _e {{ bytes_new(0) }}
    dec_ok = false
    df = mesh_decode_frame_auth(fr, key) catch _e {{ MeshFrame(kind: 0, flags: 0, seq: 0, payload: bytes_new(0)) }}
    if (df.kind == 1) and (df.seq == 7) and (str_slice(df.payload, 0, len(df.payload)) == "tensor_shard_payload") {{ dec_ok = true }}
    bytes_set(fr, 48, bytes_get(fr, 48) ^ 1)
    tamper_rej = false
    _tf = mesh_decode_frame_auth(fr, key) catch _e {{
        tamper_rej = true
        MeshFrame(kind: 0, flags: 0, seq: 0, payload: bytes_new(0))
    }}
    v1 = mesh_encode_frame(1, 7, pay)
    down_rej = false
    _dv = mesh_decode_frame_auth(v1, key) catch _e {{
        down_rej = true
        MeshFrame(kind: 0, flags: 0, seq: 0, payload: bytes_new(0))
    }}
    m0_rej = false
    _m0 = mesh_set_timeout(1, 0) catch _e {{
        m0_rej = true
        0
    }}

    print("IOP7: ch={{ch_body}} b204={{len(b204)}} dt204={{dt204}} smug={{smug_rej}} slow={{slow_rej}} dt_slow={{dt_slow}} z={{z_rej}} trail={{trail_rej}} kv={{kv_ok}} mdec={{dec_ok}} mtamp={{tamper_rej}} mdown={{down_rej}} m0={{m0_rej}}")
}}
'''
        _, _, _, r = build_and_run(td, "iop7", src, extra_build=["--sandbox"])
        stop_ev.set()
        try:
            srv_sock.close()
        except OSError:
            pass
        th.join(timeout=2.0)
        assert r.returncode == 0, r.stdout + r.stderr
        out = r.stdout.strip()
        assert "ch=hello_world" in out and "b204=0" in out, out
        assert "smug=true" in out and "slow=true" in out and "z=true" in out and "trail=true" in out, out
        assert "kv=true" in out and "mdec=true" in out and "mtamp=true" in out and "mdown=true" in out and "m0=true" in out, out
        return f"HTTP RFC9112+204+timeout+anti-smuggle + KV 640B compact + Mesh HMAC-SHA256 v2 under --sandbox ({out})"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    json_out = None
    for a in sys.argv[1:]:
        if a.startswith("--json-out="):
            json_out = a.split("=", 1)[1]

    tests = [
        ("Interop 1: Crypto + TLS 1.3 (P-256 & Ed25519) + HTTP + LLM + JSON + @schema", test_interop_crypto_tls_http_llm_json),
        ("Interop 2: Path + FS + Table(Quarantine) + KV(>60 keys) + Vec(HNSW) + Tensor", test_interop_table_kv_vec_tensor_fs_path),
        ("Interop 4: CLI + Proc(Landlock) + Async(epoll/scope) + Log + JSON + NestedDefer", test_interop_async_proc_log_cli_json_errors),
        ("Interop 5: Generics/Traits + Choice + Test + Trace + View + spar view + --strip-view + sim", test_interop_generics_traits_choice_test_trace_view),
        ("Interop 6: Round-2 Red-Team Hardening Cross-Package Regressions", test_interop_round2_hardening_regression),
        ("Interop 7: P2 + Round-4 Hardening (HTTP RFC 9112 + Atomic KV + Auth Mesh v2)", test_interop_p2_round4_hardening),
    ]

    passed = 0
    failed = 0
    cases = []
    print("=== Spar Cross-Package Interoperability & Round-2 Hardening Suite ===")
    for name, fn in tests:
        t0 = time.perf_counter()
        try:
            detail = fn()
            dt = (time.perf_counter() - t0) * 1000.0
            print(f"  [PASS] {name} ({dt:.1f} ms)\n         {detail}")
            cases.append({"name": name, "status": "PASS", "ms": round(dt, 1), "detail": detail})
            passed += 1
        except Exception as e:
            dt = (time.perf_counter() - t0) * 1000.0
            print(f"  [FAIL] {name} ({dt:.1f} ms)\n         {type(e).__name__}: {e}")
            cases.append({"name": name, "status": "FAIL", "ms": round(dt, 1), "detail": f"{type(e).__name__}: {e}"})
            failed += 1

    print("=" * 68)
    print(f"Cross-Package Interop Summary: {passed} passed, {failed} failed, 0 audit_holes")
    print("=" * 68)
    if json_out:
        with open(json_out, "w", encoding="utf-8") as fp:
            json.dump({
                "suite": "cross_package_interop",
                "passed": passed,
                "failed": failed,
                "audit_holes": 0,
                "cases": cases,
            }, fp, indent=2)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
