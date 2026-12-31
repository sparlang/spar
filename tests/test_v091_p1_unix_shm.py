#!/usr/bin/env python3
"""v0.9.1 P1.1 Linux AF_UNIX + SCM_RIGHTS + memfd/MAP_SHARED + ISSUE-103 wasm32 Suite.

Tests BOTH Spar-to-Spar AND independent Python-oracle interoperability (avoiding
self-consistent encoder/decoder blind spots), kernel-enforced --sandbox AF_UNIX
Seccomp-BPF isolation, exact #7930830290 RFC signatures (zero-alloc reusable
buffers/FD arrays + atomic shm_unmap(buf, fd)), all Red-Team regressions
([C-1], [C-2], [H-1], [H-2], [H-3], [H-4], [M-2], [L-1]), 5-target cross-build,
binary floors, and [ISSUE-103] wasm32 >= 8 params (single + multiline calls).
"""
import array
import json
import mmap
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
HOST_ARCH = platform.machine().lower()
IS_X64 = HOST_ARCH in ("x86_64", "amd64")

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS: {name}")
    else:
        failed += 1
        print(f"  FAIL: {name}" + (f" ({detail})" if detail else ""))


def build_spar(src, out_bin, extra_args=None, td=None):
    src_path = os.path.join(td, os.path.basename(out_bin) + ".spar")
    with open(src_path, "w", encoding="utf-8") as fp:
        fp.write(src)
    cmd = [SPAR, "build", src_path, "-o", out_bin]
    if extra_args:
        cmd.extend(extra_args)
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=30)
    return r, src_path


def run_bin(path, args=None, timeout=15):
    cmd = [path] + (args or [])
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def check_elf_wx(path):
    with open(path, "rb") as fp:
        data = fp.read()
    if data[:4] != b"\x7fELF":
        return False, "not ELF"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    for i in range(e_phnum):
        p_type, p_flags = struct.unpack_from("<II", data, e_phoff + i * e_phentsize)
        if p_type == 1 and (p_flags & 3) == 3:
            return False, f"RWE PT_LOAD {i}"
    return True, f"W^X clean ({len(data)} B)"


def main():
    td = tempfile.mkdtemp(prefix="spar_p1_unix_shm_")
    try:
        # 1. Pure Spar Server <-> Sandboxed Pure Spar Client (AF_UNIX + SCM_RIGHTS + MAP_SHARED)
        # Exercises zero-alloc reusable fds array (len=8, nfds=1 / nfds=0) and slen < len(buf)!
        sock1 = os.path.join(td, "spar_e2e.sock")
        ready1 = os.path.join(td, "spar_e2e.ready")
        srv_src = f'''allow unix
allow alloc
allow stdout
allow fs.write

run {{
    srv = unix_listen("{sock1}")
    if srv < 0 {{
        print("SRV_LISTEN_ERR")
        exit(1)
    }}
    _ = fs_write_file("{ready1}", "ok")
    cli = unix_accept(srv)
    if cli < 0 {{
        print("SRV_ACCEPT_ERR")
        _ = fd_close(srv)
        exit(2)
    }}
    buf = bytes_new(256)
    fds = ints_new(8)
    n = unix_recv_fds(cli, buf, 256, fds, 8)
    if n != 11 or len(fds) != 1 {{
        print("SRV_RECV_BAD")
        _ = fd_close(cli)
        _ = fd_close(srv)
        exit(3)
    }}
    if bytes_take_str(buf) != "WL_SHM_PING" {{
        print("SRV_MSG_BAD")
        exit(4)
    }}
    mfd = fds[0]
    shm = mmap_shared_rw(mfd, 4096)
    if len(shm) != 4096 {{
        print("SRV_MMAP_BAD")
        exit(5)
    }}
    b0 = bytes_get(shm, 0)
    b1 = bytes_get(shm, 1)
    b2 = bytes_get(shm, 2)
    b3 = bytes_get(shm, 3)
    b_end = bytes_get(shm, 4095)
    if b0 != 83 or b1 != 80 or b2 != 65 or b3 != 82 or b_end != 126 {{
        print("SRV_SHM_CONTENT_BAD")
        exit(6)
    }}
    bytes_set(shm, 100, 171)
    # shm_unmap(shm, mfd) atomically unmaps AND closes mfd; double unmap returns -1
    u1 = shm_unmap(shm, mfd)
    u2 = shm_unmap(shm, -1)
    ack = bytes_new(16)
    bytes_push_str(ack, "ACK_EXTRA")
    # Pass slen=3 (< len=9) and reusable fds with nfds=0!
    sn = unix_send_fds(cli, ack, 3, fds, 0)
    c2 = fd_close(cli)
    c3 = fd_close(srv)
    if u1 == 0 and u2 == -1 and sn == 3 and c2 == 0 and c3 == 0 {{
        print("SRV_OK")
        exit(0)
    }}
    print("SRV_CLEANUP_BAD")
    exit(7)
}}
'''
        cli_src = f'''allow unix
allow alloc
allow stdout

run {{
    mfd = memfd_create_rw("spar_wl_pool", 4096)
    if mfd < 0 {{
        print("CLI_MEMFD_ERR")
        exit(1)
    }}
    shm = mmap_shared_rw(mfd, 4096)
    if len(shm) != 4096 {{
        print("CLI_MMAP_ERR")
        exit(2)
    }}
    bytes_set(shm, 0, 83)
    bytes_set(shm, 1, 80)
    bytes_set(shm, 2, 65)
    bytes_set(shm, 3, 82)
    bytes_set(shm, 4095, 126)
    fd = unix_connect("{sock1}")
    if fd < 0 {{
        print("CLI_CONN_ERR")
        exit(3)
    }}
    msg = bytes_new(32)
    bytes_push_str(msg, "WL_SHM_PING_TAIL")
    fds = ints_new(8)
    ints_set(fds, 0, mfd)
    sn = unix_send_fds(fd, msg, 11, fds, 1)
    if sn != 11 {{
        print("CLI_SEND_ERR")
        exit(4)
    }}
    rbuf = bytes_new(64)
    rn = unix_recv_fds(fd, rbuf, 64, fds, 4)
    if rn != 3 or len(fds) != 0 {{
        print("CLI_RECV_ERR")
        exit(5)
    }}
    if bytes_take_str(rbuf) != "ACK" {{
        print("CLI_ACK_BAD")
        exit(6)
    }}
    mutated = bytes_get(shm, 100)
    u1 = shm_unmap(shm, -1)
    c1 = fd_close(mfd)
    c2 = fd_close(fd)
    if mutated == 171 and u1 == 0 and c1 == 0 and c2 == 0 {{
        print("CLI_OK")
        exit(0)
    }}
    print("CLI_SHM_MUT_BAD")
    exit(7)
}}
'''
        srv_bin = os.path.join(td, "p1_srv")
        cli_bin = os.path.join(td, "p1_cli")
        r_sb, _ = build_spar(srv_src, srv_bin, td=td)
        r_cb, _ = build_spar(cli_src, cli_bin, extra_args=["--sandbox"], td=td)
        check("Build Spar AF_UNIX server", r_sb.returncode == 0, r_sb.stderr + r_sb.stdout)
        check("Build --sandbox Spar AF_UNIX+memfd client", r_cb.returncode == 0, r_cb.stderr + r_cb.stdout)

        if r_sb.returncode == 0 and r_cb.returncode == 0:
            p_srv = subprocess.Popen([srv_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            t0 = time.time()
            while not os.path.exists(ready1) and (time.time() - t0) < 5.0:
                time.sleep(0.01)
            r_cli = run_bin(cli_bin)
            srv_out, srv_err = p_srv.communicate(timeout=10)
            check(
                "E2E Spar server <-> --sandbox Spar client SCM_RIGHTS + MAP_SHARED zero-copy",
                p_srv.returncode == 0 and r_cli.returncode == 0 and "SRV_OK" in srv_out and "CLI_OK" in r_cli.stdout,
                f"srv=({p_srv.returncode}, {srv_out!r}, {srv_err!r}) cli=({r_cli.returncode}, {r_cli.stdout!r}, {r_cli.stderr!r})",
            )

        # 2. Independent Oracle Interop: Python AF_UNIX server <-> Sandboxed Spar client
        # Also tests [H-1] returning mmap_shared_rw out of an arena block without losing live shared mapping!
        sock2 = os.path.join(td, "py_oracle.sock")
        oracle_result = {}

        def py_oracle_server():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(sock2)
            s.listen(4)
            s.settimeout(10.0)
            try:
                conn, _ = s.accept()
                conn.settimeout(10.0)
                fds_in = array.array("i")
                msg, ancdata, _flags, _addr = conn.recvmsg(256, socket.CMSG_SPACE(4 * 4))
                for cmsg_level, cmsg_type, cmsg_data in ancdata:
                    if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                        fds_in.frombytes(cmsg_data[: len(cmsg_data) - (len(cmsg_data) % fds_in.itemsize)])
                oracle_result["msg"] = msg
                oracle_result["n_fds"] = len(fds_in)
                if len(fds_in) == 1:
                    mm = mmap.mmap(fds_in[0], 4096, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
                    oracle_result["shm_head"] = mm[:6]
                    mm[200:204] = b"PYOK"
                    mm.close()
                    os.close(fds_in[0])
                py_mfd = os.memfd_create("py_to_spar", os.MFD_CLOEXEC)
                os.ftruncate(py_mfd, 4096)
                mm2 = mmap.mmap(py_mfd, 4096, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
                mm2[0:8] = b"FROMPY42"
                mm2.close()
                conn.sendmsg([b"PONG"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [py_mfd]))])
                os.close(py_mfd)
                conn.close()
            except Exception as exc:
                oracle_result["exc"] = str(exc)
            finally:
                s.close()

        t_srv = threading.Thread(target=py_oracle_server, daemon=True)
        t_srv.start()
        t0 = time.time()
        while not os.path.exists(sock2) and (time.time() - t0) < 5.0:
            time.sleep(0.01)

        py_cli_src = f'''allow unix
allow alloc
allow stdout

fn map_via_arena(fd: int) bytes {{
    arena 65536 {{
        b = mmap_shared_rw(fd, 4096)
        return b
    }}
}}

run {{
    mfd = memfd_create_rw("spar_to_py", 4096)
    shm = map_via_arena(mfd)
    bytes_set(shm, 0, 72)
    bytes_set(shm, 1, 73)
    bytes_set(shm, 2, 83)
    bytes_set(shm, 3, 80)
    bytes_set(shm, 4, 65)
    bytes_set(shm, 5, 82)
    fd = unix_connect("{sock2}")
    if fd < 0 {{ exit(10) }}
    fds = ints_new(4)
    ints_set(fds, 0, mfd)
    msg = bytes_new(16)
    bytes_push_str(msg, "HELLO_PY")
    if unix_send_fds(fd, msg, 8, fds, 1) != 8 {{ exit(11) }}
    rbuf = bytes_new(64)
    rn = unix_recv_fds(fd, rbuf, 64, fds, 4)
    if rn != 4 or len(fds) != 1 {{ exit(12) }}
    if bytes_take_str(rbuf) != "PONG" {{ exit(13) }}
    # [H-1] Proves shm returned from arena stayed live MAP_SHARED (sees Python's "PYOK" write!)
    if bytes_get(shm, 200) != 80 or bytes_get(shm, 203) != 75 {{ exit(14) }}
    shm2 = mmap_shared_rw(fds[0], 4096)
    if len(shm2) != 4096 {{ exit(15) }}
    if bytes_get(shm2, 0) != 70 or bytes_get(shm2, 6) != 52 or bytes_get(shm2, 7) != 50 {{ exit(16) }}
    _ = shm_unmap(shm2, fds[0])
    _ = shm_unmap(shm, mfd)
    _ = fd_close(fd)
    print("ORACLE_OK")
}}
'''
        py_cli_bin = os.path.join(td, "p1_py_cli")
        r_pcb, _ = build_spar(py_cli_src, py_cli_bin, extra_args=["--sandbox"], td=td)
        r_pcli = run_bin(py_cli_bin) if r_pcb.returncode == 0 else r_pcb
        t_srv.join(timeout=5.0)
        check(
            "Independent Python oracle <-> --sandbox Spar + [H-1] arena-returned MAP_SHARED",
            r_pcb.returncode == 0
            and r_pcli.returncode == 0
            and "ORACLE_OK" in r_pcli.stdout
            and oracle_result.get("msg") == b"HELLO_PY"
            and oracle_result.get("n_fds") == 1
            and oracle_result.get("shm_head") == b"HISPAR",
            f"rc={r_pcli.returncode} out={r_pcli.stdout!r} err={r_pcli.stderr!r} oracle={oracle_result}",
        )

        # 3. Overflow FD-leak closure test (Python sends 4 FDs; Spar passes out_fds=ints_new(8), max_fds=2)
        sock3 = os.path.join(td, "ovf.sock")

        def py_ovf_server():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(sock3)
            s.listen(2)
            s.settimeout(10.0)
            try:
                conn, _ = s.accept()
                mfds = [os.memfd_create(f"ovf_{i}", os.MFD_CLOEXEC) for i in range(4)]
                conn.sendmsg([b"FOUR"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", mfds))])
                for f in mfds:
                    os.close(f)
                conn.recv(16)
                conn.close()
            finally:
                s.close()

        t_ovf = threading.Thread(target=py_ovf_server, daemon=True)
        t_ovf.start()
        t0 = time.time()
        while not os.path.exists(sock3) and (time.time() - t0) < 5.0:
            time.sleep(0.01)

        ovf_src = f'''allow unix
allow alloc
allow stdout
allow fs.read

run {{
    d0 = fs_list_dir("/proc/self/fd")
    c0 = len(d0)
    fd = unix_connect("{sock3}")
    if fd < 0 {{ exit(1) }}
    buf = bytes_new(32)
    out = ints_new(8)
    n = unix_recv_fds(fd, buf, 32, out, 2)
    if n != 4 or len(out) != 2 {{ exit(2) }}
    _ = fd_close(out[0])
    _ = fd_close(out[1])
    _ = fd_close(fd)
    d1 = fs_list_dir("/proc/self/fd")
    c1 = len(d1)
    if c1 == c0 {{
        print("OVF_NO_LEAK")
        exit(0)
    }}
    print("LEAKED")
    exit(3)
}}
'''
        ovf_bin = os.path.join(td, "p1_ovf")
        r_ob, _ = build_spar(ovf_src, ovf_bin, td=td)
        r_or = run_bin(ovf_bin) if r_ob.returncode == 0 else r_ob
        t_ovf.join(timeout=5.0)
        check(
            "out_fds max_fds cap closes excess received FDs (0 FD leaks in /proc/self/fd)",
            r_ob.returncode == 0 and r_or.returncode == 0 and "OVF_NO_LEAK" in r_or.stdout,
            f"rc={r_or.returncode} out={r_or.stdout!r} err={r_or.stderr!r}",
        )

        # 4. Adversarial edge cases + [C-1] arena bytes_new(0)/bytes_view OOB + [L-1] 64->32 truncation
        edge_src = '''allow unix
allow alloc
allow stdout

run {
    if unix_connect("") != -22 { exit(1) }
    ab = bytes_new(16)
    bytes_push(ab, 0)
    bytes_push(ab, 97)
    bytes_push(ab, 98)
    if unix_connect(bytes_take_str(ab)) != -22 { exit(2) }
    longb = bytes_new(128)
    for i in 0..108 { bytes_push(longb, 97) }
    if unix_connect(bytes_take_str(longb)) != -22 { exit(3) }
    if unix_accept(-1) != -9 { exit(5) }
    # [L-1] Reject fd > 0x7FFFFFFF (no 64->32 truncation to fd 0!)
    big_fd = 1 << 32
    if unix_accept(big_fd) != -9 { exit(20) }
    empty_b = bytes_new(8)
    one_b = bytes_new(4)
    bytes_push_str(one_b, "x")
    empty_f = ints_new(2)
    if unix_send_fds(-1, one_b, 1, empty_f, 0) != -9 { exit(6) }
    if unix_send_fds(big_fd, one_b, 1, empty_f, 0) != -9 { exit(21) }
    if unix_send_fds(0, empty_b, 0, empty_f, 0) != -22 { exit(7) }
    if unix_send_fds(0, one_b, 2, empty_f, 0) != -22 { exit(22) }
    if unix_send_fds(0, one_b, 1, empty_f, 3) != -22 { exit(23) }
    if unix_recv_fds(-1, bytes_new(8), 8, empty_f, 2) != -9 { exit(8) }
    if unix_recv_fds(big_fd, bytes_new(8), 8, empty_f, 2) != -9 { exit(24) }
    if unix_recv_fds(0, bytes_new(8), 8, empty_f, 33) != -22 { exit(25) }
    if memfd_create_rw("", 4096) != -22 { exit(9) }
    if memfd_create_rw("bad_sz", 0) != -22 { exit(10) }
    if len(mmap_shared_rw(-1, 4096)) != -1 { exit(11) }
    if len(mmap_shared_rw(big_fd, 4096)) != -1 { exit(26) }
    # [C-1] Inline bytes containing "SHMRWMAP" magic + arena bytes_new(0) multi-grow + bytes_view COW
    nb = bytes_new(32)
    bytes_push_str(nb, "01234567PAMWRMHS")
    if shm_unmap(nb, -1) != -1 { exit(12) }
    for k in 0..64 { bytes_push(nb, 65) }
    if len(nb) != 80 { exit(13) }
    if shm_unmap(nb, -1) != -1 { exit(14) }
    arena 65536 {
        ab0 = bytes_new(0)
        for k in 0..100 { bytes_push(ab0, 66) }
        if shm_unmap(ab0, -1) != -1 { exit(15) }
        v = bytes_view(ab0, 0, 10)
        bytes_push(v, 67)
        if len(v) != 11 { exit(16) }
        if shm_unmap(v, -1) != -1 { exit(17) }
    }
    print("EDGES_OK")
}
'''
        edge_bin = os.path.join(td, "p1_edges")
        r_eb, _ = build_spar(edge_src, edge_bin, extra_args=["--sandbox"], td=td)
        r_er = run_bin(edge_bin) if r_eb.returncode == 0 else r_eb
        check(
            "Adversarial edge cases + [C-1] arena bytes_new(0)/bytes_view + [L-1] fd>0x7FFFFFFF",
            r_eb.returncode == 0 and r_er.returncode == 0 and "EDGES_OK" in r_er.stdout,
            f"rc={r_er.returncode} out={r_er.stdout!r} err={r_er.stderr!r}",
        )

        # 5. MAP_SHARED grow attempt MUST trap 103
        trap_src = '''allow alloc

run {
    mfd = memfd_create_rw("trap_grow", 4096)
    shm = mmap_shared_rw(mfd, 4096)
    bytes_push(shm, 1)
}
'''
        trap_bin = os.path.join(td, "p1_trap103")
        r_tb, _ = build_spar(trap_src, trap_bin, td=td)
        r_tr = run_bin(trap_bin) if r_tb.returncode == 0 else r_tb
        check(
            "bytes_push on full MAP_SHARED buffer fails closed with trap 103",
            r_tb.returncode == 0 and r_tr.returncode == 103,
            f"build={r_tb.returncode} run={r_tr.returncode} out={r_tb.stdout!r} err={r_tb.stderr!r}",
        )

        # 5b. [C-2] bytes_take_str on cleared MAP_SHARED buffer (len < cap) MUST trap 103
        trap_ts_src = '''allow alloc

run {
    mfd = memfd_create_rw("trap_take", 4096)
    shm = mmap_shared_rw(mfd, 4096)
    bytes_clear(shm)
    bytes_push(shm, 65)
    _ = bytes_take_str(shm)
}
'''
        trap_ts_bin = os.path.join(td, "p1_trap_ts")
        r_tsb, _ = build_spar(trap_ts_src, trap_ts_bin, td=td)
        r_tsr = run_bin(trap_ts_bin) if r_tsb.returncode == 0 else r_tsb
        check(
            "[C-2] bytes_take_str on MAP_SHARED buffer (len < cap) fails closed with trap 103",
            r_tsb.returncode == 0 and r_tsr.returncode == 103,
            f"build={r_tsb.returncode} run={r_tsr.returncode}",
        )

        # 6. Capability & safety enforcement (E0401, [H-2] E0503 par_for, [H-3] E0411 wasm32, inspect --json)
        nocap_unix = '''allow alloc
run { _ = unix_connect("/tmp/nope.sock") }
'''
        r_nc1, _ = build_spar(nocap_unix, os.path.join(td, "nc1"), td=td)
        check("Missing allow unix fails with E0401", r_nc1.returncode != 0 and "E0401" in (r_nc1.stdout + r_nc1.stderr))

        nocap_net = '''allow unix
allow alloc
run { _ = tcp_connect("127.0.0.1", 80) }
'''
        r_nc2, _ = build_spar(nocap_net, os.path.join(td, "nc2"), td=td)
        check("allow unix does NOT grant allow net.connect (E0401)", r_nc2.returncode != 0 and "E0401" in (r_nc2.stdout + r_nc2.stderr))

        nocap_shm = '''allow unix
run { _ = memfd_create_rw("x", 4096) }
'''
        r_nc3, _ = build_spar(nocap_shm, os.path.join(td, "nc3"), td=td)
        check("memfd_create_rw without allow alloc fails with E0401", r_nc3.returncode != 0 and "E0401" in (r_nc3.stdout + r_nc3.stderr))

        par_race_src = '''allow unix
allow alloc
run {
    obuf = bytes_new(32)
    ofds = ints_new(4)
    par for i in 0..4 {
        _ = unix_recv_fds(i, obuf, 8, ofds, 2)
    }
}
'''
        r_pr, _ = build_spar(par_race_src, os.path.join(td, "p1_par_race"), td=td)
        check("[H-2] par for mutating outer buf/out_fds via unix_recv_fds rejected with E0503", r_pr.returncode != 0 and "E0503" in (r_pr.stdout + r_pr.stderr), r_pr.stdout + r_pr.stderr)

        wasm_shm_src = '''allow alloc
fn main() int {
    return memfd_create_rw("bad", 4096)
}
'''
        r_ws, _ = build_spar(wasm_shm_src, os.path.join(td, "p1_wasm_shm.wasm"), extra_args=["--target=wasm32"], td=td)
        check("[H-3] memfd_create_rw under --target=wasm32 rejected fail-closed with E0411", r_ws.returncode != 0 and "E0411" in (r_ws.stdout + r_ws.stderr), r_ws.stdout + r_ws.stderr)

        insp_path = os.path.join(td, "p1_cli.spar")
        r_insp = subprocess.run([SPAR, "inspect", "--json", insp_path], cwd=ROOT, capture_output=True, text=True, timeout=15)
        try:
            j = json.loads(r_insp.stdout)
            caps = [c.strip() for c in str(j.get("allowed", "")).split(",") if c.strip()]
        except Exception:
            caps = []
        check(
            "spar inspect --json reports 'unix' without 'net.connect'/'net.listen'",
            r_insp.returncode == 0 and "unix" in caps and "net.connect" not in caps and "net.listen" not in caps,
            f"caps={caps} raw={r_insp.stdout[:200]!r}",
        )

        # 7. Seccomp-BPF AF_UNIX-only filter audit + [H-4] non-call identifier must NOT open memfd_create!
        cli_bytes = open(cli_bin, "rb").read() if os.path.exists(cli_bin) else b""
        nr_sock = 41 if IS_X64 else 198
        nr_memfd = 319 if IS_X64 else 279
        af_unix_bpf = (
            struct.pack("<HBBI", 0x20, 0, 0, 0)
            + struct.pack("<HBBI", 0x15, 0, 5, nr_sock)
            + struct.pack("<HBBI", 0x20, 0, 0, 16)
            + struct.pack("<HBBI", 0x15, 0, 3, 1)
            + struct.pack("<HBBI", 0x20, 0, 0, 20)
            + struct.pack("<HBBI", 0x15, 0, 1, 0)
            + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        )
        uncond_sock_allow = struct.pack("<HBBI", 0x15, 0, 1, nr_sock) + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        check(
            "Seccomp-BPF contains strict 7-insn AF_UNIX-only socket filter and NO unconditional socket allow",
            (af_unix_bpf in cli_bytes) and (uncond_sock_allow not in cli_bytes),
            f"af_unix={af_unix_bpf in cli_bytes} uncond={uncond_sock_allow in cli_bytes}",
        )

        noncall_src = '''run {
    shm_unmap = 42
    if shm_unmap != 42 { exit(1) }
}
'''
        nc_bin = os.path.join(td, "p1_noncall_sb")
        r_ncb, _ = build_spar(noncall_src, nc_bin, extra_args=["--sandbox"], td=td)
        nc_bytes = open(nc_bin, "rb").read() if r_ncb.returncode == 0 else b""
        memfd_bpf = struct.pack("<HBBI", 0x15, 0, 1, nr_memfd) + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
        check(
            "[H-4] 0-allow --sandbox local named 'shm_unmap' does NOT open SYS_memfd_create in Seccomp-BPF",
            r_ncb.returncode == 0 and (memfd_bpf not in nc_bytes),
        )

        # 8. [ISSUE-103] + [M-2] --target=wasm32 >= 8 params (8, 12, and 21 params + multiline calls!) + Node.js execution
        wasm_src = '''pure fn sum8(a: int, b: int, c: int, d: int, e: int, f: int, g: int, h: int) int {
    return a + b + c + d + e + f + g + h
}

pure fn sum12(
    p0: int, p1: int, p2: int, p3: int,
    p4: int, p5: int, p6: int, p7: int,
    p8: int, p9: int, p10: int, p11: int
) int {
    return (p0 + p1 + p2 + p3) + (p4 + p5 + p6 + p7) + (p8 + p9 + p10 + p11)
}

pure fn sum21(
    a0: int, a1: int, a2: int, a3: int, a4: int, a5: int, a6: int,
    a7: int, a8: int, a9: int, a10: int, a11: int, a12: int, a13: int,
    a14: int, a15: int, a16: int, a17: int, a18: int, a19: int, a20: int
) int {
    s1 = a0 + a1 + a2 + a3 + a4 + a5 + a6
    s2 = a7 + a8 + a9 + a10 + a11 + a12 + a13
    s3 = a14 + a15 + a16 + a17 + a18 + a19 + a20
    return s1 + s2 + s3
}

pure fn main() int {
    r1 = sum8(1, 2, 3, 4, 5, 6, 7, 8)
    r2 = sum12(
        1, 2, 3, 4,
        5, 6, 7, 8,
        9, 10, 11, 12
    )
    r3 = sum21(
        1, 2, 3, 4, 5, 6, 7,
        8, 9, 10, 11, 12, 13, 14,
        15, 16, 17, 18, 19, 20, 21
    )
    return r1 + r2 + r3
}
'''
        wasm_out = os.path.join(td, "issue103.wasm")
        r_wb, _ = build_spar(wasm_src, wasm_out, extra_args=["--target=wasm32"], td=td)
        check("[ISSUE-103]+[M-2] Compile 8/12/21-param fns + multiline calls to --target=wasm32", r_wb.returncode == 0, r_wb.stderr + r_wb.stdout)
        node_bin = shutil.which("node")
        if r_wb.returncode == 0 and node_bin:
            js = (
                "const fs=require('fs');const b=fs.readFileSync(process.argv[1]);"
                "const m=new WebAssembly.Module(b);"
                "const imps=WebAssembly.Module.imports(m);"
                "const inst=new WebAssembly.Instance(m,{});"
                "const r=inst.exports.main();"
                "console.log(JSON.stringify({imports:imps.length,main:Number(r)}));"
            )
            r_node = subprocess.run([node_bin, "-e", js, wasm_out], capture_output=True, text=True, timeout=15)
            ok_node = False
            if r_node.returncode == 0:
                res = json.loads(r_node.stdout.strip())
                ok_node = res["imports"] == 0 and res["main"] == (36 + 78 + 231)
            check("[ISSUE-103]+[M-2] Node.js 0-import wasm32 executes multiline 8/12/21-param calls", ok_node, r_node.stdout + r_node.stderr)

        # 9. Cross-target compilation (x86_64, x86_64 --sandbox, macos-arm64, windows-x86_64, windows-arm64)
        x64_bin = os.path.join(td, "p1_cli_x64")
        x64_sb_bin = os.path.join(td, "p1_cli_x64_sb")
        r_x64, _ = build_spar(cli_src, x64_bin, extra_args=["--target=x86_64"], td=td)
        r_x64_sb, _ = build_spar(cli_src, x64_sb_bin, extra_args=["--target=x86_64", "--sandbox"], td=td)
        wx_ok, wx_msg = check_elf_wx(x64_sb_bin) if r_x64_sb.returncode == 0 else (False, "build failed")
        check("Cross-compile P1.1 client to --target=x86_64 + --sandbox (W^X)", r_x64.returncode == 0 and r_x64_sb.returncode == 0 and wx_ok, wx_msg + " " + r_x64_sb.stderr + r_x64_sb.stdout)

        if r_x64_sb.returncode == 0:
            x64_sb_bytes = open(x64_sb_bin, "rb").read()
            af_unix_x64 = (
                struct.pack("<HBBI", 0x20, 0, 0, 0)
                + struct.pack("<HBBI", 0x15, 0, 5, 41)
                + struct.pack("<HBBI", 0x20, 0, 0, 16)
                + struct.pack("<HBBI", 0x15, 0, 3, 1)
                + struct.pack("<HBBI", 0x20, 0, 0, 20)
                + struct.pack("<HBBI", 0x15, 0, 1, 0)
                + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
            )
            uncond_x64 = struct.pack("<HBBI", 0x15, 0, 1, 41) + struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000)
            check(
                "x86_64 --sandbox binary has exact 7-insn AF_UNIX-only Seccomp-BPF (nr=41)",
                (af_unix_x64 in x64_sb_bytes) and (uncond_x64 not in x64_sb_bytes),
            )

        for tgt, ext in [("macos-arm64", ".macho"), ("windows-x86_64", ".exe"), ("windows-arm64", "_a64.exe")]:
            r_t, _ = build_spar(cli_src, os.path.join(td, f"p1_{tgt}{ext}"), extra_args=[f"--target={tgt}"], td=td)
            check(f"Cross-compile P1.1 client to --target={tgt} (-38 ENOSYS stubs)", r_t.returncode == 0, r_t.stderr + r_t.stdout)

        # 10. Verify minimal hello floors untouched (0 B delta!)
        hello_src = 'allow stdout\nrun {\n    print("hello")\n}\n'
        h_a64 = os.path.join(td, "hello_a64")
        h_a64_sb = os.path.join(td, "hello_a64_sb")
        h_x64 = os.path.join(td, "hello_x64")
        r_ha, _ = build_spar(hello_src, h_a64, extra_args=["--target=aarch64"], td=td)
        r_has, _ = build_spar(hello_src, h_a64_sb, extra_args=["--target=aarch64", "--sandbox"], td=td)
        r_hx, _ = build_spar(hello_src, h_x64, extra_args=["--target=x86_64"], td=td)
        sz_a64 = os.path.getsize(h_a64) if r_ha.returncode == 0 else -1
        sz_a64_sb = os.path.getsize(h_a64_sb) if r_has.returncode == 0 else -1
        sz_x64 = os.path.getsize(h_x64) if r_hx.returncode == 0 else -1
        check(
            "Exact binary floors preserved (680 B aarch64, 928 B --sandbox, 568 B x86_64)",
            sz_a64 == 680 and sz_a64_sb == 928 and sz_x64 == 568,
            f"a64={sz_a64}, a64_sb={sz_a64_sb}, x64={sz_x64}",
        )

        # 11. v0.9.2 unix_connect_nonblock(path): live --sandbox nonblock IO + full-backlog -EAGAIN + caps/taint/5-target
        nb_sock = os.path.join(td, "nb.sock")
        nb_sock2 = os.path.join(td, "nb2.sock")
        srv_nb = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv_nb.bind(nb_sock)
        srv_nb.listen(1)
        srv_nb2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv_nb2.bind(nb_sock2)
        srv_nb2.listen(4)
        nb_src = f'''allow unix
allow alloc
allow stdout

run {{
    # 1) Invalid paths -> -22 (-EINVAL), missing -> -2 (-ENOENT)
    if unix_connect_nonblock("") != -22 {{ exit(10) }}
    ab = bytes_new(8)
    bytes_push(ab, 0)
    bytes_push(ab, 97)
    if unix_connect_nonblock(bytes_take_str(ab)) != -22 {{ exit(11) }}
    longb = bytes_new(112)
    for _i in 0..108 {{ bytes_push(longb, 97) }}
    if unix_connect_nonblock(bytes_take_str(longb)) != -22 {{ exit(12) }}
    # Exact len == 107 boundary must pass sockaddr_un validation (ENOENT=-2, not EINVAL=-22)
    ok107 = bytes_new(112)
    bytes_push(ok107, 47)
    for _j in 0..106 {{ bytes_push(ok107, 97) }}
    if unix_connect_nonblock(bytes_take_str(ok107)) != -2 {{ exit(19) }}
    if unix_connect_nonblock("{td}/does_not_exist_nb.sock") != -2 {{ exit(13) }}

    # 2) Live connect returns fd >= 0 with O_NONBLOCK ALREADY set (idle fd_read == -11 EAGAIN!)
    fd0 = unix_connect_nonblock("{nb_sock}")
    if fd0 < 0 {{ exit(14) }}
    rb = bytes_new(16)
    n0 = fd_read(fd0, rb, 16)
    if n0 != -11 {{ exit(15) }}

    # 3) Saturate peer listen(1) backlog without server accept -> must return -11 (-EAGAIN) immediately, 0 hang!
    got_eagain = 0
    fds = ints_new(32)
    cnt = 0
    for _k in 0..32 {{
        c = unix_connect_nonblock("{nb_sock}")
        if c == -11 {{
            got_eagain = 1
            break
        }}
        if c < 0 {{ exit(16) }}
        ints_set(fds, cnt, c)
        cnt += 1
    }}
    if got_eagain != 1 {{ exit(17) }}
    # Repeated -11 / -2 failures must NOT leak FDs (next opened FD reuses low slot <= fd0 + cnt + 2)
    for _r in 0..8 {{
        if unix_connect_nonblock("{nb_sock}") != -11 {{ exit(20) }}
        if unix_connect_nonblock("{td}/does_not_exist_nb.sock") != -2 {{ exit(21) }}
    }}

    # Clean up extra sockets and verify fd0 still transfers data & FD slot was not leaked
    for ci in 0..cnt {{ _ = fd_close(fds[ci]) }}
    fd_chk = unix_connect_nonblock("{nb_sock2}")
    if fd_chk < 0 or fd_chk > (fd0 + 2) {{ exit(22) }}
    _ = fd_close(fd_chk)
    msg = bytes_new(16)
    bytes_push_str(msg, "PING_NB")
    if fd_write(fd0, msg, len(msg)) != 7 {{ exit(18) }}
    _ = fd_close(fd0)
    print("UNIX_NB_OK")
}}
'''
        nb_bin = os.path.join(td, "p1_unix_nb_sb")
        r_nbb, _ = build_spar(nb_src, nb_bin, extra_args=["--sandbox", "--strict"], td=td)
        got_payload = b""
        try:
            r_nbr = run_bin(nb_bin, timeout=10) if r_nbb.returncode == 0 else r_nbb
            if r_nbb.returncode == 0 and r_nbr.returncode == 0:
                srv_nb.settimeout(2.0)
                conn_acc, _ = srv_nb.accept()
                conn_acc.settimeout(2.0)
                got_payload = conn_acc.recv(64)
                conn_acc.close()
        finally:
            srv_nb.close()
            srv_nb2.close()
        check(
            "unix_connect_nonblock(--sandbox): O_NONBLOCK immediate -11 read, full-backlog -11 EAGAIN, 0 hang, data OK",
            r_nbb.returncode == 0 and r_nbr.returncode == 0 and "UNIX_NB_OK" in r_nbr.stdout and got_payload == b"PING_NB",
            f"build={r_nbb.returncode} run={r_nbr.returncode} out={r_nbr.stdout!r} payload={got_payload!r} err={(r_nbb.stdout+r_nbb.stderr)[:180]!r}",
        )

        # Security / capability / type / arity / wasm32 negative checks (host + x86_64)
        for label_nb, nm_nb, src_nb, exp_err in [
            ("unix_connect_nonblock: missing allow unix -> E0401", "nb_e401", 'run { _ = unix_connect_nonblock("/tmp/x.sock") }\n', "E0401"),
            ("unix_connect_nonblock: inside pure fn -> E0402", "nb_e402", 'allow unix\npure fn f() int { return unix_connect_nonblock("/tmp/x.sock") }\nrun { _ = f() }\n', "E0402"),
            ("unix_connect_nonblock: Secret path -> E0407", "nb_e407", 'allow unix\nallow alloc\nrun { _ = unix_connect_nonblock(secret_new(8)) }\n', "E0407"),
            ("unix_connect_nonblock: Tainted<str> path -> E0413", "nb_e413", 'allow unix\nrun { _ = unix_connect_nonblock(taint("/tmp/x.sock")) }\n', "E0413"),
            ("unix_connect_nonblock: int arg -> E0301", "nb_e301", 'allow unix\nrun { _ = unix_connect_nonblock(123) }\n', "E0301"),
            ("unix_connect_nonblock: 0 args -> E0302", "nb_e302_0", 'allow unix\nrun { _ = unix_connect_nonblock() }\n', "E0302"),
            ("unix_connect_nonblock: 2 args -> E0302", "nb_e302_2", 'allow unix\nrun { _ = unix_connect_nonblock("/tmp/a", "/tmp/b") }\n', "E0302"),
            ("unix_connect_nonblock: scope allow(stdout) attenuation -> E0412", "nb_e412", 'allow unix\nallow stdout\nrun { scope allow(stdout) { _ = unix_connect_nonblock("/tmp/x.sock") } }\n', "E0412"),
            ("unix_connect_nonblock: inside par for -> E0503", "nb_e503", 'allow unix\nrun { par for i in 0..2 { _ = unix_connect_nonblock("/tmp/x.sock") } }\n', "E0503"),
        ]:
            ra, _ = build_spar(src_nb, os.path.join(td, nm_nb + "_a64"), extra_args=["--target=aarch64"], td=td)
            rx, _ = build_spar(src_nb, os.path.join(td, nm_nb + "_x64"), extra_args=["--target=x86_64"], td=td)
            oa = ra.stdout + ra.stderr
            ox = rx.stdout + rx.stderr
            check(label_nb, ra.returncode != 0 and rx.returncode != 0 and exp_err in oa and exp_err in ox, f"a64={oa[:100]!r} x64={ox[:100]!r}")

        # Positive scope allow(unix) + spar inspect --json attribution for unix_connect_nonblock alone
        nb_only_p = os.path.join(td, "nb_only_insp.spar")
        open(nb_only_p, "w").write('allow unix\nrun { scope allow(unix) { _ = unix_connect_nonblock("/tmp/x.sock") } }\n')
        r_nb_sc_a = subprocess.run([SPAR, "check", "--target=aarch64", nb_only_p], cwd=ROOT, capture_output=True, text=True)
        r_nb_sc_x = subprocess.run([SPAR, "check", "--target=x86_64", nb_only_p], cwd=ROOT, capture_output=True, text=True)
        r_nb_in = subprocess.run([SPAR, "inspect", "--json", nb_only_p], cwd=ROOT, capture_output=True, text=True)
        try:
            nb_caps = [c.strip() for c in str(json.loads(r_nb_in.stdout).get("allowed", "")).split(",") if c.strip()]
        except Exception:
            nb_caps = []
        check(
            "unix_connect_nonblock: scope allow(unix) passes & spar inspect --json attributes 'unix'",
            r_nb_sc_a.returncode == 0 and r_nb_sc_x.returncode == 0 and r_nb_in.returncode == 0 and "unix" in nb_caps and "net.connect" not in nb_caps,
            f"a={r_nb_sc_a.returncode} x={r_nb_sc_x.returncode} caps={nb_caps}",
        )

        r_nb_w, _ = build_spar('allow unix\nfn main() int { return unix_connect_nonblock("/tmp/x.sock") }\n', os.path.join(td, "nb_w.wasm"), extra_args=["--target=wasm32"], td=td)
        check("unix_connect_nonblock: --target=wasm32 fail-closed E0411", r_nb_w.returncode != 0 and "E0411" in (r_nb_w.stdout + r_nb_w.stderr))

        nb_x_ok = True
        nb_x_det = []
        for tgt, ext, extra in [
            ("x86_64", "_x64_sb", ["--target=x86_64", "--sandbox"]),
            ("macos-arm64", ".macho", ["--target=macos-arm64"]),
            ("windows-x86_64", ".exe", ["--target=windows-x86_64"]),
            ("windows-arm64", "_a64.exe", ["--target=windows-arm64"]),
        ]:
            out_t = os.path.join(td, f"nb_t_{tgt}{ext}")
            rt, _ = build_spar('allow unix\nrun { _ = unix_connect_nonblock("/tmp/x.sock") }\n', out_t, extra_args=extra, td=td)
            if rt.returncode != 0:
                nb_x_ok = False
                nb_x_det.append(f"{tgt}:{rt.returncode}")
            elif tgt == "x86_64":
                wx_nb, wx_m = check_elf_wx(out_t)
                if not wx_nb:
                    nb_x_ok = False
                    nb_x_det.append(wx_m)
        check("unix_connect_nonblock: cross-builds cleanly on x86_64(--sandbox W^X)/macos-arm64/win-x64/win-arm64", nb_x_ok, ",".join(nb_x_det))

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\n=== v0.9.1 P1.1 unix/shm + ISSUE-103: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
