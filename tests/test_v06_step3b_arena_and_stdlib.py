#!/usr/bin/env python3
"""Permanent regression & RSS test suite for SparLang v0.6.0 Step 3B:
  - ISSUE-010: Auto-promote arena str/str?/bytes/bytes? escaping into outer locals, records, [str], {str:*}
  - ISSUE-011: Outer seq growth (_rt_seq_push_grow) & map rehash safe inside scoped arena
  - ISSUE-015/016: Arena-aware fs_read, mmap_readonly descriptor, tcp_read/tcp_read_bytes (0 page leak)
  - ISSUE-022: Thread-safe 1 MiB bump-slab on Linux ARM64 & macOS (st[515]) for promoted arena returns
  - ISSUE-030: Arena-aware Secret + madvise(MADV_DONTNEED) on secret_zero (Seccomp-BPF safe!)
  - ISSUE-005/018: std/regex proportional NFA compile + 4096/256 retry + internal arena in is_match/find_from
  - ISSUE-024/031: std/vec HnswIndex dynamic ef (no 128 cap) + internal arena scratch
  - ISSUE-025: std/http RFC 9110 §9.3.2 HEAD bodyless response framing
  - ISSUE-029: std/crypto Ed25519 scoped arena RSS drop (90+ MB -> < 16 MB)

Multi-arch safe (Linux ARM64, Linux x86_64, Apple Silicon macOS).
"""

import http.server
import os
import platform
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))

SYS_OS = platform.system().lower()
SYS_ARCH = platform.machine().lower()
IS_MACOS = SYS_OS == "darwin"
IS_ARM64 = SYS_ARCH in ("arm64", "aarch64")
HOST_TARGET = "macos-arm64" if IS_MACOS else ("aarch64" if IS_ARM64 else "x86_64")
ALL_TARGETS = ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]

passed = 0
failed = 0


def ok(name):
    global passed
    passed += 1
    print(f"  PASS: {name}")


def fail(name, detail):
    global failed
    failed += 1
    print(f"  FAIL: {name}: {detail}")


def run_cmd(args, cwd=ROOT, timeout=60):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def run_with_rss(args, cwd=ROOT, timeout=60):
    """Run a single child binary and return (returncode, stdout, stderr, peak_rss_mib)."""
    time_bin = "/usr/bin/time"
    if os.path.exists(time_bin):
        if IS_MACOS:
            r = subprocess.run([time_bin, "-l"] + args, cwd=cwd, capture_output=True, text=True, timeout=timeout)
            m = re.search(r"(\d+)\s+maximum resident set size", r.stderr)
            rss_mib = (int(m.group(1)) / (1024.0 * 1024.0)) if m else 0.0
            return r.returncode, r.stdout, r.stderr, rss_mib
        else:
            tf = tempfile.NamedTemporaryFile(delete=False)
            tf.close()
            try:
                r = subprocess.run(
                    [time_bin, "-f", "%M", "-o", tf.name] + args,
                    cwd=cwd, capture_output=True, text=True, timeout=timeout,
                )
                txt = open(tf.name, "r", encoding="utf-8").read().strip()
                kib = int(txt.splitlines()[-1]) if txt else 0
                return r.returncode, r.stdout, r.stderr, kib / 1024.0
            finally:
                if os.path.exists(tf.name):
                    os.unlink(tf.name)
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout, r.stderr, 0.0


def build_bin(td, name, src, target=None, sandbox=False):
    tgt = target or HOST_TARGET
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, f"{name}_{tgt}.bin")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build", f"--target={tgt}"]
    if sandbox:
        cmd.append("--sandbox")
    cmd.extend([sp, "-o", bp])
    rb = run_cmd(cmd)
    return rb, bp


def test_issue_010_outer_escape_promotion(td):
    src = """
allow stdout
allow alloc

record Holder {
    name: str
    raw: bytes
}

fn mk_bytes(s: str) bytes {
    b = bytes_new(len(s) + 8)
    for i in 0..len(s) {
        bytes_push(b, str_byte(s, i))
    }
    return b
}

fn overwrite_arena() {
    arena 4096 {
        s = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
        t = s + s + s + s
        if len(t) == 0 { print("never") }
    }
}

run {
    outer_s = "init"
    outer_concat = "pre:"
    outer_b = bytes_new(8)
    outer_opt: str? = none
    outer_opt_none: str? = "temp"
    outer_keys: [str] = []
    outer_arr: [str] = ["slot0"]
    outer_m: {str: int} = {}
    outer_ms: {str: str} = {}
    h = Holder(name: "orig", raw: bytes_new(4))

    for i in 0..25 {
        arena 4096 {
            tag = "item-" + int_to_str(i)
            val = "val-" + int_to_str(i * 10)
            outer_s = tag
            if i < 3 { outer_concat += tag + "," }
            b = mk_bytes("BY-" + int_to_str(i))
            outer_b = b
            outer_opt = tag
            outer_opt_none = none
            push(outer_keys, tag)
            outer_arr[0] = tag
            outer_m[tag] = i + 100
            outer_ms[tag] = val
            h.name = tag
            h.raw = b
        }
        overwrite_arena()
    }

    # Verify nested arena escape (depth 2 -> depth 0)
    nested_out = ""
    arena 8192 {
        arena 4096 {
            nested_out = "nested-" + int_to_str(77)
        }
    }
    overwrite_arena()

    # Verify static literal assignment inside arena is zero-alloc safe
    lit_out = ""
    arena 4096 {
        lit_out = "static-literal-ok"
    }
    overwrite_arena()

    print(outer_s)
    print(outer_concat)
    print(str_slice(outer_b, 0, len(outer_b)))
    print(outer_opt or "BAD")
    print(outer_opt_none or "IS_NONE")
    print(outer_keys[0] + "|" + outer_keys[24])
    print(outer_arr[0])
    print(outer_m["item-0"])
    print(outer_m["item-24"])
    print(outer_ms["item-12"] or "MISS")
    print(h.name + "|" + str_slice(h.raw, 0, len(h.raw)))
    print(nested_out)
    print(lit_out)
}
"""
    rb, bp = build_bin(td, "issue010", src)
    if rb.returncode != 0:
        fail("ISSUE-010 outer escape promotion build", rb.stderr + rb.stdout)
        return
    rc, out, err, _ = run_with_rss([bp])
    expected = "\n".join([
        "item-24",
        "pre:item-0,item-1,item-2,",
        "BY-24",
        "item-24",
        "IS_NONE",
        "item-0|item-24",
        "item-24",
        "100",
        "124",
        "val-120",
        "item-24|BY-24",
        "nested-77",
        "static-literal-ok",
    ])
    if rc == 0 and out.strip() == expected:
        ok("ISSUE-010 outer local/record/seq/map/nested escape promotion (0 UAF)")
    else:
        fail("ISSUE-010 outer escape promotion run", f"rc={rc} out={out!r} err={err!r}")


def test_issue_011_outer_seq_and_map_growth(td):
    src = """
allow stdout
allow alloc

run {
    xs: [int] = []
    ms: {str: int} = {}
    for round in 0..30 {
        arena 4096 {
            for j in 0..20 {
                idx = (round * 20) + j
                push(xs, idx)
                k = "k" + int_to_str(idx)
                ms[k] = idx * 3
            }
        }
        arena 4096 {
            junk = ints_new(200)
            for z in 0..200 { ints_set(junk, z, 0x55555555) }
        }
    }
    sum = 0
    for i in 0..len(xs) { sum += xs[i] }
    print(len(xs))
    print(sum)
    print(ms["k0"])
    print(ms["k599"])
}
"""
    rb, bp = build_bin(td, "issue011", src)
    if rb.returncode != 0:
        fail("ISSUE-011 outer seq/map growth build", rb.stderr + rb.stdout)
        return
    rc, out, err, _ = run_with_rss([bp])
    expected = f"600\n{599 * 600 // 2}\n0\n{599 * 3}"
    if rc == 0 and out.strip() == expected:
        ok("ISSUE-011 outer seq push grow & map rehash inside arena (0 SIGSEGV)")
    else:
        fail("ISSUE-011 outer seq/map growth run", f"rc={rc} out={out!r} err={err!r}")


def test_issue_022_promoted_return_bump_slab_rss(td):
    src = """
allow stdout
allow alloc

fn make_key(i: int) str {
    arena 4096 {
        s = "user-session-key-" + int_to_str(i)
        return str_slice(s, 0, len(s))
    }
}

run {
    last = ""
    for i in 0..50000 {
        last = make_key(i)
    }
    print(last)
}
"""
    rb, bp = build_bin(td, "issue022", src)
    if rb.returncode != 0:
        fail("ISSUE-022 bump-slab build", rb.stderr + rb.stdout)
        return
    rc, out, err, rss = run_with_rss([bp])
    if rc == 0 and out.strip() == "user-session-key-49999" and rss < 12.0:
        ok(f"ISSUE-022 50k promoted arena returns via 1 MiB bump-slab (RSS={rss:.2f} MiB < 12 MiB)")
    else:
        fail("ISSUE-022 bump-slab RSS", f"rc={rc} rss={rss:.2f}MiB out={out!r} err={err!r}")


def test_issue_016_fs_mmap_tcp_arena_rss(td):
    probe_file = os.path.join(td, "probe.txt")
    with open(probe_file, "w", encoding="utf-8") as f:
        f.write("sparlang-v06-zero-page-leak-payload")

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_port = srv_sock.getsockname()[1]
    srv_sock.listen(16)

    stop_evt = threading.Event()

    def serve():
        srv_sock.settimeout(0.2)
        while not stop_evt.is_set():
            try:
                conn, _ = srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.sendall(b"PONG-ARENA-OK")
            finally:
                conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()

    src = f"""
allow stdout
allow alloc
allow fs.read
allow net.connect

run {{
    p = "{probe_file}"
    ok_fs = 0
    ok_mm = 0
    for i in 0..1500 {{
        arena 65536 {{
            b = fs_read(p)
            if len(b) == 35 {{ ok_fs += 1 }}
            mb = mmap_readonly(p)
            if len(mb) == 35 {{ ok_mm += 1 }}
            munmap_bytes(mb)
        }}
    }}
    ok_tcp = 0
    for i in 0..20 {{
        arena 65536 {{
            fd = tcp_connect({srv_port})
            if fd >= 0 {{
                s = tcp_read(fd, 64)
                if s == "PONG-ARENA-OK" {{ ok_tcp += 1 }}
                tcp_close(fd)
            }}
        }}
    }}
    print(ok_fs)
    print(ok_mm)
    print(ok_tcp)
}}
"""
    try:
        rb, bp = build_bin(td, "issue016", src)
        if rb.returncode != 0:
            fail("ISSUE-016 fs/mmap/tcp arena build", rb.stderr + rb.stdout)
            return
        rc, out, err, rss = run_with_rss([bp])
    finally:
        stop_evt.set()
        srv_sock.close()
        t.join(timeout=2)

    if rc == 0 and out.strip() == "1500\n1500\n20" and rss < 6.0:
        ok(f"ISSUE-016 1500 fs_read + 1500 mmap_readonly + 20 tcp_read in arena (RSS={rss:.2f} MiB < 6 MiB)")
    else:
        fail("ISSUE-016 fs/mmap/tcp arena RSS", f"rc={rc} rss={rss:.2f}MiB out={out!r} err={err!r}")


def test_issue_030_secret_rss_and_sandbox(td):
    mk_b = """
fn mk_bytes(s: str) bytes {
    b = bytes_new(len(s) + 8)
    for i in 0..len(s) {
        bytes_push(b, str_byte(s, i))
    }
    return b
}
"""
    src_arena = f"""
allow stdout
allow alloc
{mk_b}
run {{
    raw = mk_bytes("super-secret-32-byte-key-0123456")
    z = 0
    for i in 0..3000 {{
        arena 4096 {{
            sec = secret_from_bytes(raw)
            secret_zero(sec)
            if len(sec) == 0 {{ z += 1 }}
        }}
    }}
    print(z)
}}
"""
    rb, bp = build_bin(td, "issue030_ar", src_arena)
    if rb.returncode != 0:
        fail("ISSUE-030 secret-in-arena build", rb.stderr + rb.stdout)
    else:
        rc, out, err, rss = run_with_rss([bp])
        if rc == 0 and out.strip() == "3000" and rss < 6.0:
            ok(f"ISSUE-030 3k Secret alloc+zero inside arena (RSS={rss:.2f} MiB < 6 MiB)")
        else:
            fail("ISSUE-030 secret-in-arena RSS", f"rc={rc} rss={rss:.2f}MiB out={out!r} err={err!r}")

    src_outside = f"""
allow stdout
allow alloc
{mk_b}
run {{
    raw = mk_bytes("super-secret-32-byte-key-0123456")
    z = 0
    for i in 0..3000 {{
        sec = secret_from_bytes(raw)
        secret_zero(sec)
        if len(sec) == 0 {{ z += 1 }}
    }}
    print(z)
}}
"""
    use_sb = True
    rb2, bp2 = build_bin(td, "issue030_out", src_outside, sandbox=use_sb)
    if rb2.returncode != 0:
        fail("ISSUE-030 secret-outside-arena build", rb2.stderr + rb2.stdout)
    else:
        rc, out, err, rss = run_with_rss([bp2])
        rss_lim = 6.0
        if rc == 0 and out.strip() == "3000" and rss < rss_lim:
            ok(f"ISSUE-030 3k Secret alloc+zero outside arena sandbox={use_sb} (RSS={rss:.2f} MiB < {rss_lim:.0f} MiB)")
        else:
            fail("ISSUE-030 secret-outside-arena RSS", f"rc={rc} rss={rss:.2f}MiB out={out!r} err={err!r}")

    # Red-Team M2: secret_new(0) + double secret_zero + secret_zero(bytes_new(0)) inside arena does not corrupt neighbors
    src_m2 = """
allow stdout
allow alloc
run {
    s0 = secret_new(0)
    secret_zero(s0)
    secret_zero(s0)
    arena 4096 {
        b0 = bytes_new(0)
        neighbor = bytes_new(16)
        bytes_push(neighbor, 77)
        secret_zero(b0)
        print(bytes_get(neighbor, 0))
    }
    print(len(s0))
}
"""
    rb3, bp3 = build_bin(td, "issue030_rt_m2", src_m2)
    if rb3.returncode != 0:
        fail("ISSUE-030 RT-M2 build", rb3.stderr + rb3.stdout)
    else:
        rc3, out3, err3, _ = run_with_rss([bp3])
        if rc3 == 0 and out3.strip() == "77\n0":
            ok("ISSUE-030 RT-M2 secret_new(0), double secret_zero & arena non-Secret neighbor safety")
        else:
            fail("ISSUE-030 RT-M2 run", f"rc={rc3} out={out3!r} err={err3!r}")

    # Post-zero secret_byte MUST trap 103 (bounds check on len==0, never dereferencing unmapped payload)
    src_oob = f"""
allow alloc
{mk_b}
@ct
pure fn ct_b0_ok(s: Secret) bool {{ return secret_byte(s, 0) >= 0 }}
run {{
    raw = mk_bytes("abcd")
    sec = secret_from_bytes(raw)
    secret_zero(sec)
    _x = ct_b0_ok(sec)
}}
"""
    rb4, bp4 = build_bin(td, "issue030_rt_oob", src_oob)
    if rb4.returncode != 0:
        fail("ISSUE-030 RT post-zero trap build", rb4.stderr + rb4.stdout)
    else:
        rc4, out4, err4, _ = run_with_rss([bp4])
        if rc4 == 103:
            ok("ISSUE-030 RT post-zero secret_byte traps 103 cleanly")
        else:
            fail("ISSUE-030 RT post-zero trap", f"expected rc=103, got rc={rc4} err={err4!r}")


def test_issue_005_018_regex_arena_and_rss(td):
    src = """
allow stdout
allow alloc
use std/regex allow alloc

fn make_rep_pat() str {
    b = bytes_new(16)
    bytes_push(b, 97)
    bytes_push(b, 123)
    bytes_push(b, 54)
    bytes_push(b, 48)
    bytes_push(b, 125)
    bytes_push(b, 98)
    return str_slice(b, 0, len(b))
}

fn run_test() int ! str {
    # ISSUE-018: regex_compile inside tight arena 16384 must succeed (proportional initial tables)
    arena 16384 {
        re_small = try regex_compile("(a+)+b")
        if not regex_is_match(re_small, "aaaaaab") { return 1 }
        if regex_is_match(re_small, "aaaaaa") { return 2 }
    }
    # Fallback retry to 4096/256 when bounded repetition a{60}b expands > proportional initial cap (68 states)
    re_big = try regex_compile(make_rep_pat())
    if re_big.nstates < 120 { return 30 }
    if not regex_is_match(re_big, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab") { return 3 }
    if regex_is_match(re_big, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab") { return 4 }

    # ISSUE-005: 10,000 regex_is_match + regex_find_from calls without outer arena stay flat RSS
    re_scan = try regex_compile("[a-z]+-[0-9]+")
    hits = 0
    for i in 0..5000 {
        if regex_is_match(re_scan, "prefix-foo-42-suffix") { hits += 1 }
        m = regex_find_from(re_scan, "prefix-bar-99-suffix", 0)
        if m.matched and m.text == "bar-99" { hits += 1 }
    }
    print(hits)
    return 0
}

run {
    rc = run_test() or -1
    print(rc)
}
"""
    rb, bp = build_bin(td, "issue005_018", src)
    if rb.returncode != 0:
        fail("ISSUE-005/018 regex build", rb.stderr + rb.stdout)
        return
    rc, out, err, rss = run_with_rss([bp])
    if rc == 0 and out.strip() == "10000\n0" and rss < 6.0:
        ok(f"ISSUE-005/018 std/regex tight arena compile + 4096 retry + 10k match (RSS={rss:.2f} MiB < 6 MiB)")
    else:
        fail("ISSUE-005/018 regex run", f"rc={rc} rss={rss:.2f}MiB out={out!r} err={err!r}")


def test_issue_024_031_hnsw_ef_and_rss(td):
    src = """
allow stdout
allow alloc
use std/vec allow alloc

run {
    idx = HnswIndex(
        dim: 0, max_n: 0, m_cap: 0, ef_search: 0, metric: 0,
        count: 0, entry_node: -1, top_layer: 0, rng_state: 1,
        vecs: tensor_zeros(1, 1), adj: ints_new(1), deg: ints_new(1), node_lvl: ints_new(1)
    )
    idx.init(4, 256, 16, 200, 0)
    q = tensor_zeros(1, 4)
    fi = 0.0
    for i in 0..200 {
        tensor_set(q, 0, 0, fi)
        tensor_set(q, 0, 1, fi * 0.5)
        tensor_set(q, 0, 2, 1.0)
        tensor_set(q, 0, 3, 0.0)
        _ = idx.insert(q)
        fi += 1.0
    }
    # Query for k=150 (> old 128 hard cap!)
    tensor_set(q, 0, 0, 42.0)
    tensor_set(q, 0, 1, 21.0)
    tensor_set(q, 0, 2, 1.0)
    tensor_set(q, 0, 3, 0.0)
    out_ids = ints_new(160)
    out_dists = tensor_zeros(1, 160)
    got = idx.search_topk(q, 150, out_ids, out_dists)
    best0 = out_ids[0]
    # Repeated queries without outer arena must stay flat RSS
    tot = 0
    for r in 0..300 {
        tot += idx.search_topk(q, 32, out_ids, out_dists)
    }
    tensor_free(q)
    tensor_free(out_dists)
    idx.destroy()
    print(got)
    print(best0)
    print(tot)
}
"""
    rb, bp = build_bin(td, "issue024_031", src)
    if rb.returncode != 0:
        fail("ISSUE-024/031 HNSW build", rb.stderr + rb.stdout)
        return
    rc, out, err, rss = run_with_rss([bp])
    if rc == 0 and out.strip() == "150\n42\n9600" and rss < 6.0:
        ok(f"ISSUE-024/031 HNSW k=150 (>128 cap lifted) + 300 queries (RSS={rss:.2f} MiB < 6 MiB)")
    else:
        fail("ISSUE-024/031 HNSW run", f"rc={rc} rss={rss:.2f}MiB out={out!r} err={err!r}")


def test_issue_025_http_head_bodyless(td):
    class HeadHandler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "42")
            self.send_header("Connection", "close")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    httpd = socketserver.TCPServer(("127.0.0.1", 0), HeadHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    src = f"""
allow stdout
allow alloc
allow net.connect
use std/http allow alloc, net.connect

fn do_probe() int ! str {{
    resp = try http_request_local({port}, "127.0.0.1", "HEAD", "/probe", "", "")
    st_code = try http_parse_status(resp)
    return st_code
}}

run {{
    code = do_probe() or -1
    print(code)
}}
"""
    try:
        rb, bp = build_bin(td, "issue025", src)
        if rb.returncode != 0:
            fail("ISSUE-025 HTTP HEAD build", rb.stderr + rb.stdout)
            return
        rc, out, err, _ = run_with_rss([bp])
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=2)

    if rc == 0 and out.strip() == "200":
        ok("ISSUE-025 std/http HEAD with Content-Length: 42 & 0-byte body (RFC 9110 §9.3.2)")
    else:
        fail("ISSUE-025 HTTP HEAD run", f"rc={rc} out={out!r} err={err!r}")


def test_issue_029_ed25519_rss_and_rfc8032(td):
    src = """
allow stdout
allow alloc
use std/crypto allow alloc

run {
    # RFC 8032 Section 7.1 Test Vector 1 (empty message)
    seed = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    exp_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    exp_sig = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    msg = bytes_new(0)
    ok_cnt = 0
    for i in 0..10 {
        pub = ed25519_public_key(seed)
        sig = ed25519_sign(seed, msg)
        if bytes_to_hex(pub) == exp_pub {
            if bytes_to_hex(sig) == exp_sig {
                if ed25519_verify(pub, msg, sig) {
                    ok_cnt += 1
                }
            }
        }
    }
    print(ok_cnt)
}
"""
    rb, bp = build_bin(td, "issue029", src)
    if rb.returncode != 0:
        fail("ISSUE-029 Ed25519 build", rb.stderr + rb.stdout)
        return
    rc, out, err, rss = run_with_rss([bp])
    if rc == 0 and out.strip() == "10" and rss < 6.0:
        ok(f"ISSUE-029 10x RFC 8032 Ed25519 keygen+sign+verify (RSS={rss:.2f} MiB < 6 MiB, down from 450+ MiB!)")
    else:
        fail("ISSUE-029 Ed25519 RSS/correctness", f"rc={rc} rss={rss:.2f}MiB out={out!r} err={err!r}")


def test_five_target_cross_build_and_hello_floors(td):
    hello_src = 'allow stdout\nrun {\n    print("hello")\n}\n'
    floors = {
        "aarch64": (680, 680),
        "x86_64": (568, 568),
        "macos-arm64": (33300, 33300),
        "windows-x86_64": (2048, 4096),
        "windows-arm64": (2560, 4096),
    }
    for tgt, (lo, hi) in floors.items():
        rb, bp = build_bin(td, f"hello_{tgt}", hello_src, target=tgt)
        if rb.returncode != 0 or not os.path.exists(bp):
            fail(f"Zero-bloat hello floor ({tgt})", rb.stderr + rb.stdout)
            continue
        sz = os.path.getsize(bp)
        if lo <= sz <= hi:
            ok(f"Zero-bloat hello floor ({tgt}): {sz} B")
        else:
            fail(f"Zero-bloat hello floor ({tgt})", f"got {sz} B, expected [{lo}, {hi}]")

    combo_src = """
allow stdout
allow alloc
use std/regex allow alloc

fn check_combo() int ! str {
    out = ""
    xs: [str] = []
    m: {str: str} = {}
    arena 8192 {
        s = "x-" + int_to_str(42)
        out = s
        push(xs, s)
        m[s] = "ok"
        b = bytes_new(8)
        bytes_push(b, 65)
        sec = secret_from_bytes(b)
        secret_zero(sec)
    }
    re = try regex_compile("x-[0-9]+")
    if regex_is_match(re, out) {
        print(m[xs[0]] or "MISS")
        return 0
    }
    return 1
}

run {
    _ = check_combo() or -1
}
"""
    for tgt in ALL_TARGETS:
        rb, bp = build_bin(td, f"combo_{tgt}", combo_src, target=tgt)
        if rb.returncode == 0 and os.path.exists(bp) and os.path.getsize(bp) > 0:
            ok(f"5-target Step 3B cross-build ({tgt}): {os.path.getsize(bp)} B")
        else:
            fail(f"5-target Step 3B cross-build ({tgt})", rb.stderr + rb.stdout)


def test_redteam_regressions(td):
    # RT-1/RT-2/RT-3/RT-5: str_split, nested-arena secret_zero (no outer page wipe!),
    # Secret returning/escaping from arena (no UAF!), idempotent double secret_zero,
    # and fs_read on 0-byte empty file + missing file inside arena 65536.
    empty_file = os.path.join(td, "empty.txt")
    with open(empty_file, "w", encoding="utf-8") as f:
        pass
    missing_file = os.path.join(td, "does_not_exist_step3b.txt")

    src = f"""
allow stdout
allow alloc
allow fs.read

fn make_escaped_secret() Secret {{
    arena 4096 {{
        b = bytes_new(16)
        bytes_push(b, 83)
        bytes_push(b, 69)
        bytes_push(b, 67)
        return secret_from_bytes(b)
    }}
}}

run {{
    # RT-1: single-byte str_split
    parts = str_split("a,b,c,d", ",")
    print(len(parts))
    print(parts[0] + parts[3])

    # RT-2: nested-arena secret_zero must NOT wipe live outer-arena page + idempotent repeat zero
    raw = bytes_new(16)
    bytes_push(raw, 42)
    bytes_push(raw, 99)
    arena 8192 {{
        sec = secret_from_bytes(raw)
        keep = "live-outer-" + int_to_str(12345)
        arena 4096 {{
            secret_zero(sec)
            secret_zero(sec)
        }}
        print(keep)
        print(len(sec))
    }}

    # RT-3: escaping Secret returned from arena stays live & zeroable after arena exit
    esc = make_escaped_secret()
    arena 4096 {{
        junk = "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
        if len(junk) == 0 {{ print("never") }}
    }}
    print(len(esc))
    secret_zero(esc)
    print(len(esc))

    # RT-5: 0-byte empty file + missing file inside arena 65536 (no trap 104, flat RSS)
    e_ok = 0
    m_ok = 0
    for i in 0..200 {{
        arena 65536 {{
            eb = fs_read("{empty_file}")
            if len(eb) == 0 {{ e_ok += 1 }}
            mb = fs_read("{missing_file}")
            if len(mb) < 0 {{ m_ok += 1 }}
        }}
    }}
    print(e_ok)
    print(m_ok)
}}
"""
    rb, bp = build_bin(td, "rt_step3b", src)
    if rb.returncode != 0:
        fail("RT-1/2/3/5 Red-Team build", rb.stderr + rb.stdout)
    else:
        rc, out, err, rss = run_with_rss([bp])
        expected = "4\nad\nlive-outer-12345\n0\n3\n0\n200\n200"
        if rc == 0 and out.strip() == expected and rss < 6.0:
            ok(f"RT-1/2/3/5 str_split + nested secret_zero + Secret escape + 0B/missing fs_read (RSS={rss:.2f} MiB)")
        else:
            fail("RT-1/2/3/5 Red-Team run", f"rc={rc} rss={rss:.2f}MiB out={out!r} err={err!r}")

    # RT-4: tcp_read with huge max_bytes (INT64_MAX - 10) must trap 104 (not wrap/SIGSEGV)
    src_cap = """
allow stdout
allow alloc
allow net.connect

run {
    s = tcp_read(0, 9223372036854775797)
    print(len(s))
}
"""
    rb_c, bp_c = build_bin(td, "rt4_tcp_cap", src_cap)
    if rb_c.returncode != 0:
        fail("RT-4 tcp_read cap build", rb_c.stderr + rb_c.stdout)
    else:
        rc, out, err, _ = run_with_rss([bp_c])
        if rc == 104:
            ok("RT-4 tcp_read(INT64_MAX-10) traps 104 cleanly (no wrap/SIGSEGV)")
        else:
            fail("RT-4 tcp_read cap run", f"expected rc=104, got rc={rc} out={out!r} err={err!r}")

    # RT-6: HEAD response with smuggled trailing body bytes after CRLFCRLF must fail closed
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    smug_port = srv.getsockname()[1]
    srv.listen(4)
    stop_sm = threading.Event()

    def serve_smug():
        srv.settimeout(0.2)
        while not stop_sm.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.recv(1024)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nSMUGG")
            finally:
                conn.close()

    t_sm = threading.Thread(target=serve_smug, daemon=True)
    t_sm.start()
    src_sm = f"""
allow stdout
allow alloc
allow net.connect
use std/http allow alloc, net.connect

fn probe() str ! str {{
    return try http_request_local({smug_port}, "127.0.0.1", "HEAD", "/smug", "", "")
}}

run {{
    res = probe() or "REJECTED"
    print(res)
}}
"""
    try:
        rb_sm, bp_sm = build_bin(td, "rt6_head_smug", src_sm)
        if rb_sm.returncode != 0:
            fail("RT-6 HEAD smuggling build", rb_sm.stderr + rb_sm.stdout)
        else:
            rc, out, err, _ = run_with_rss([bp_sm])
            if rc == 0 and out.strip() == "REJECTED":
                ok("RT-6 std/http HEAD rejects smuggled body bytes fail-closed")
            else:
                fail("RT-6 HEAD smuggling run", f"rc={rc} out={out!r} err={err!r}")
    finally:
        stop_sm.set()
        srv.close()
        t_sm.join(timeout=2)


def main():
    print("=== SparLang v0.6.0 Step 3B: Arena Safety, Bump-Slab & Stdlib RSS Suite ===")
    td = tempfile.mkdtemp(prefix="spar_step3b_")
    try:
        test_issue_010_outer_escape_promotion(td)
        test_issue_011_outer_seq_and_map_growth(td)
        test_issue_022_promoted_return_bump_slab_rss(td)
        test_issue_016_fs_mmap_tcp_arena_rss(td)
        test_issue_030_secret_rss_and_sandbox(td)
        test_issue_005_018_regex_arena_and_rss(td)
        test_issue_024_031_hnsw_ef_and_rss(td)
        test_issue_025_http_head_bodyless(td)
        test_issue_029_ed25519_rss_and_rfc8032(td)
        test_five_target_cross_build_and_hello_floors(td)
        test_redteam_regressions(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nStep 3B Suite: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
