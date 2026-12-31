#!/usr/bin/env python3
"""
Suite #50 — SparLang v0.7.0 Wave 2 Networking & Reactor Scalability Verification.

Verifies:
  1. `tcp_listen_reuseport(port)` + `parallel {}` with `allow net.listen` & `allow net.connect`
  2. `tcp_set_nodelay(fd, 1/0)` + error handling on invalid fd
  3. `tcp_write_slice(fd, buf, off, n)` + bounds checks (-22) + Secret E0407 rejection
  4. `bytes_starts_with(buf, prefix)` (pure 0 allow)
  5. 5-target cross-compilation (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`)
     with Mach-O / libLLVM x86_64 disassembly (0 invalid instructions)
"""

import os
import shutil
import socket
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import test_cross_platform_matrix as cpm  # noqa: E402

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name} — {detail}")


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def build_and_run(td, name, src, extra_build=None):
    sp = os.path.join(td, f"{name}.spar")
    exe = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build"] + (extra_build or []) + [sp, "-o", exe]
    rb = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if rb.returncode != 0:
        return rb.returncode, rb.stdout, rb.stderr, -1
    rr = subprocess.run([exe], cwd=td, capture_output=True, text=True, timeout=15)
    return 0, rr.stdout, rr.stderr, rr.returncode


def main():
    print("=== Suite #50: SparLang v0.7.0 Wave 2 Networking & Scalability ===")
    td = tempfile.mkdtemp(prefix="spar_v070_net_")
    try:
        # 1. Pure bytes_starts_with (0 allow!)
        src_bsw = """
allow stdout
allow alloc

pure fn check_prefixes(b: bytes) int {
    r = 0
    if bytes_starts_with(b, "GET /json") { r = r + 1 }
    if bytes_starts_with(b, "") { r = r + 2 }
    if not bytes_starts_with(b, "POST ") { r = r + 4 }
    if not bytes_starts_with(b, "GET /json HTTP/1.1 EXTRA LONG PREFIX") { r = r + 8 }
    return r
}

run {
    b = bytes_new(32)
    bytes_push_str(b, "GET /json HTTP/1.1")
    print(check_prefixes(b))
}
"""
        brc, out, err, rrc = build_and_run(td, "bsw", src_bsw, ["--sandbox"])
        check(
            "bytes_starts_with pure 0-allow prefix matching (match, empty, mismatch, longer)",
            brc == 0 and rrc == 0 and out.strip() == "15",
            f"brc={brc} rrc={rrc} out={out!r} err={err}",
        )

        # 2. Live tcp_listen_reuseport + parallel net.listen/net.connect + tcp_set_nodelay + tcp_write_slice
        port = free_port()
        src_live = f"""
allow stdout
allow alloc
allow net.listen
allow net.connect

fn srv_once(s1: int, s2: int) int {{
    ep = epoll_new()
    _ = epoll_add(ep, s1, 1)
    _ = epoll_add(ep, s2, 1)
    evs = ints_new(8)
    n = epoll_wait(ep, evs, 5000)
    if n <= 0 {{ return -1 }}
    cfd = tcp_accept(evs[0])
    if cfd < 0 {{ return -1 }}
    nd1 = tcp_set_nodelay(cfd, 1)
    buf = bytes_new(128)
    nr = tcp_read_into(cfd, buf, 128)
    ok = 0
    if nr > 0 and bytes_starts_with(buf, "PING:") {{
        # Write middle slice "PONG" from "xxPONGyy" (off=2, n=4)
        outb = bytes_new(16)
        bytes_push_str(outb, "xxPONGyy")
        w1 = tcp_write_slice(cfd, outb, 2, 4)
        # Bounds guards: neg off, neg n, oob off+n -> all return -22
        e1 = tcp_write_slice(cfd, outb, -1, 2)
        e2 = tcp_write_slice(cfd, outb, 0, -1)
        e3 = tcp_write_slice(cfd, outb, 6, 4)
        e4 = tcp_write_slice(cfd, outb, 8, 0)
        if nd1 == 0 and w1 == 4 and e1 == -22 and e2 == -22 and e3 == -22 and e4 == 0 {{
            ok = 1
        }}
    }}
    _ = tcp_close(cfd)
    return ok
}}

fn cli_once(port: int) int {{
    fd = tcp_connect(port)
    if fd < 0 {{ return -1 }}
    msg = bytes_new(16)
    bytes_push_str(msg, "aaPING:1bb")
    w = tcp_write_slice(fd, msg, 2, 6)
    rb = bytes_new(16)
    nr = tcp_read_into(fd, rb, 16)
    ok = 0
    if w == 6 and nr == 4 and bytes_starts_with(rb, "PONG") {{ ok = 1 }}
    _ = tcp_close(fd)
    return ok
}}

run {{
    # Two SO_REUSEPORT listeners on the exact same port!
    s1 = tcp_listen_reuseport({port})
    s2 = tcp_listen_reuseport({port})
    if s1 < 0 or s2 < 0 {{
        print("listen_fail")
        exit(1)
    }}
    bad_nd = tcp_set_nodelay(-1, 1)
    r_s = 0
    r_c = 0
    parallel {{
        r_s = srv_once(s1, s2)
        r_c = cli_once({port})
    }}
    _ = tcp_close(s1)
    _ = tcp_close(s2)
    print(r_s)
    print(r_c)
    print(bad_nd < 0)
}}
"""
        for label, flags in [("default", []), ("--sandbox", ["--sandbox"])]:
            # Re-roll port per run
            p2 = free_port()
            brc, out, err, rrc = build_and_run(td, f"net_live_{label.replace('-', '')}", src_live.replace(str(port), str(p2)), flags)
            lines = [l.strip() for l in out.splitlines() if l.strip()]
            check(
                f"Live SO_REUSEPORT + parallel net + tcp_set_nodelay + tcp_write_slice ({label})",
                brc == 0 and rrc == 0 and lines == ["1", "1", "true"],
                f"brc={brc} rrc={rrc} lines={lines} err={err}",
            )

        # 3. Secret taint guard E0407 on tcp_write_slice
        src_sec = """
allow alloc
allow net.connect
run {
    s = secret_new("topsecret")
    _ = tcp_write_slice(3, s, 0, 4)
}
"""
        sp_sec = os.path.join(td, "sec_ws.spar")
        open(sp_sec, "w").write(src_sec)
        for tgt in ("aarch64", "x86_64"):
            rc = subprocess.run([SPAR, "check", f"--target={tgt}", sp_sec], cwd=ROOT, capture_output=True, text=True)
            comb = rc.stdout + rc.stderr
            check(
                f"Secret taint guard E0407 rejects Secret in tcp_write_slice ({tgt})",
                rc.returncode != 0 and "E0407" in comb,
                f"rc={rc.returncode} out={comb.strip()}",
            )

        # 4. 5-target cross-build + disassembly verification
        sp_x = os.path.join(td, "net_v070_x.spar")
        open(sp_x, "w").write(src_live)
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            out_t = os.path.join(td, f"net_{tgt}")
            rb = subprocess.run([SPAR, "build", f"--target={tgt}", sp_x, "-o", out_t], cwd=ROOT, capture_output=True, text=True)
            ok_t = rb.returncode == 0 and os.path.isfile(out_t)
            det = rb.stderr
            if ok_t and tgt == "macos-arm64":
                objd = cpm.find_aarch64_objdump()
                info = cpm.parse_and_verify_macho64(out_t, "net_mac", do_disasm=(objd is not None), objdump_exe=objd, td=td)
                ok_t = info["text_insns"] > 200
            if ok_t and tgt == "x86_64":
                lib, _ = cpm.load_libllvm_x86_disasm()
                if lib is not None:
                    ok_t = cpm.disassemble_x86_64_elf(lib, out_t, "net_x64") > 200
            check(f"Wave 2 net primitives 5-target cross-build ({tgt})", ok_t, det)

        # 5. v0.7.1 R1: Multi-core SO_REUSEPORT --sandbox HTTP keep-alive scaling proof (2 parallel workers)
        port_mc = free_port()
        src_mc = f"""
allow stdout
allow alloc
allow net.listen
allow net.connect

fn http_worker(lfd: int) int {{
    ep = epoll_new()
    _ = epoll_add(ep, lfd, 1)
    evs = ints_new(8)
    resp = bytes_new(128)
    bytes_push_str(resp, "HTTP/1.1 200 OK\\r\\nContent-Length: 11\\r\\nConnection: keep-alive\\r\\n\\r\\nstatus=true")
    rlen = len(resp)
    buf = bytes_new(512)
    served = 0
    for _loop in 0..32 {{
        n = epoll_wait(ep, evs, 150)
        if n <= 0 {{ break }}
        cfd = tcp_accept(lfd)
        if cfd >= 0 {{
            _ = tcp_set_nodelay(cfd, 1)
            for _r in 0..500 {{
                bytes_clear(buf)
                nr = tcp_read_into(cfd, buf, 512)
                if nr <= 0 {{ break }}
                if bytes_starts_with(buf, "GET /json") {{
                    _ = tcp_write_slice(cfd, resp, 0, rlen)
                    served += 1
                }} else {{
                    break
                }}
            }}
            _ = tcp_close(cfd)
        }}
    }}
    return served
}}

fn http_client(port: int, n_conns: int, reqs_per_conn: int) int {{
    req = bytes_new(64)
    bytes_push_str(req, "GET /json HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n")
    qlen = len(req)
    rbuf = bytes_new(256)
    ok = 0
    for _c in 0..n_conns {{
        fd = tcp_connect(port)
        if fd < 0 {{ continue }}
        _ = tcp_set_nodelay(fd, 1)
        for _i in 0..reqs_per_conn {{
            w = tcp_write_slice(fd, req, 0, qlen)
            if w != qlen {{ break }}
            bytes_clear(rbuf)
            nr = tcp_read_into(fd, rbuf, 256)
            if nr > 0 and bytes_starts_with(rbuf, "HTTP/1.1 200 OK") {{
                ok += 1
            }} else {{
                break
            }}
        }}
        _ = tcp_close(fd)
    }}
    return ok
}}

run {{
    l1 = tcp_listen_reuseport({port_mc})
    l2 = tcp_listen_reuseport({port_mc})
    w1 = 0
    w2 = 0
    c1 = 0
    c2 = 0
    # 2 parallel SO_REUSEPORT workers + 2 parallel keep-alive clients (4 conns x 50 reqs x 2 = 400 total) under --sandbox
    parallel {{
        w1 = http_worker(l1)
        w2 = http_worker(l2)
        c1 = http_client({port_mc}, 4, 50)
        c2 = http_client({port_mc}, 4, 50)
    }}
    _ = tcp_close(l1)
    _ = tcp_close(l2)
    print(c1 + c2)
}}
"""
        brc, out, err, rrc = build_and_run(td, "mc_reuseport_http", src_mc, ["--sandbox"])
        check(
            "v0.7.1 R1: multi-core SO_REUSEPORT --sandbox HTTP keep-alive (2 workers x 200 reqs = 400 OK)",
            brc == 0 and rrc == 0 and out.strip() == "400",
            f"brc={brc} rrc={rrc} out={out.strip()!r} err={err}",
        )
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSuite #50 summary: {passed} PASS, {failed} FAIL")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
