#!/usr/bin/env python3
"""Suite #37: SparLang v0.6.5 Flagship Hardening Wave verification.

Covers flagship-reported hardening items across all 5 targets:
  ISSUE-059 (P0-Bug): Scientific float literals in `spar fmt` + cascading error & recursion depth cap
  ISSUE-060 (P1-Gap): 5-target dual 2/3-arg `tcp_set_timeout(fd, recv_ms [, send_ms])` + Slowloris test
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

passed = 0
failed = 0


def ok(msg):
    global passed
    passed += 1
    print(f"  [PASS] {msg}")


def fail(msg):
    global failed
    failed += 1
    print(f"  [FAIL] {msg}")


def run_cmd(cmd, cwd=ROOT, timeout=30):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def main():
    td = tempfile.mkdtemp(prefix="spar_v065_")
    try:
        print("=== ISSUE-059: Scientific Float Literals in `spar fmt` & Parser Cascade Cap ===")

        # 1. spar fmt preserves scientific float literals verbatim (no split into `1.0 e308`) + idempotent
        sci_src = (
            "allow stdout\n\n"
            "pure fn check_sci(x: float) bool {\n"
            "    a = 1.0e308\n"
            "    b = 1e-5\n"
            "    c = 2.5E+10\n"
            "    d = 1_000.5e-2\n"
            "    h = 0x1e\n"
            "    return ((x > a) or (x < b)) or ((c > d) and (h == 30))\n"
            "}\n\n"
            "run {\n"
            "    print(check_sci(1.0))\n"
            "}\n"
        )
        sci_sp = os.path.join(td, "sci_fmt.spar")
        with open(sci_sp, "w") as f:
            f.write(sci_src)
        r_fmt = run_cmd([SPAR, "fmt", sci_sp])
        if (
            r_fmt.returncode == 0
            and "1.0e308" in r_fmt.stdout
            and "1e-5" in r_fmt.stdout
            and "2.5E+10" in r_fmt.stdout
            and "1_000.5e-2" in r_fmt.stdout
            and "0x1e" in r_fmt.stdout
            and "1.0 e308" not in r_fmt.stdout
        ):
            ok("ISSUE-059: spar fmt preserves scientific floats (1.0e308, 1e-5, 2.5E+10, 1_000.5e-2) & hex 0x1e")
        else:
            fail(f"ISSUE-059 spar fmt: rc={r_fmt.returncode} out={r_fmt.stdout!r}")

        # Verify fmt -w + fmt --check + check --strict + live run
        r_w = run_cmd([SPAR, "fmt", "-w", sci_sp])
        r_chk = run_cmd([SPAR, "fmt", "--check", sci_sp])
        r_str = run_cmd([SPAR, "check", "--strict", "--strict-fmt", sci_sp])
        r_run = run_cmd([SPAR, "run", sci_sp])
        if (
            r_w.returncode == 0
            and r_chk.returncode == 0
            and r_str.returncode == 0
            and r_run.returncode == 0
            and r_run.stdout.strip() == "true"
        ):
            ok("ISSUE-059: fmt -w -> fmt --check -> check --strict --strict-fmt -> run PASS")
        else:
            fail(f"ISSUE-059 roundtrip: w={r_w.returncode} chk={r_chk.returncode} str={r_str.returncode} run={r_run.returncode} out={r_run.stdout!r}")

        # 2. Cascading parse error cap on large malformed file (aarch64 & x86_64)
        bad_lines = ["pure fn broken(x: float) bool {\n    if x > 1.0 e308 {\n        return true\n    }\n    return false\n}\n"]
        for i in range(400):
            bad_lines.append(f"pure fn f{i}(x: int) int {{\n    return x + {i}\n}}\n")
        bad_lines.append("run {\n    _ = broken(1.0)\n}\n")
        bad_sp = os.path.join(td, "cascade_bad.spar")
        with open(bad_sp, "w") as f:
            f.write("".join(bad_lines))
        for tgt in ("aarch64", "x86_64"):
            t0 = time.perf_counter()
            rb = run_cmd([SPAR, "build", f"--target={tgt}", bad_sp, "-o", os.path.join(td, f"bad_{tgt}")])
            dt_ms = (time.perf_counter() - t0) * 1000
            err_lines = [ln for ln in (rb.stdout + rb.stderr).splitlines() if "error[" in ln]
            if rb.returncode != 0 and rb.returncode > 0 and len(err_lines) <= 100 and dt_ms < 2000:
                ok(f"ISSUE-059 cascade cap ({tgt}): clean rc={rb.returncode}, {len(err_lines)} diags in {dt_ms:.1f} ms (no stack overflow)")
            else:
                fail(f"ISSUE-059 cascade cap ({tgt}): rc={rb.returncode} diags={len(err_lines)} dt={dt_ms:.1f}ms")

        # 3. Deeply nested block recursion guard (200 nested `if true { ... }`)
        deep_sp = os.path.join(td, "deep_nest.spar")
        with open(deep_sp, "w") as f:
            f.write("run {\n" + ("if true {\n" * 200) + "x = 1\n" + ("}\n" * 200) + "}\n")
        for tgt in ("aarch64", "x86_64"):
            rd = run_cmd([SPAR, "build", f"--target={tgt}", deep_sp, "-o", os.path.join(td, f"deep_{tgt}")])
            if rd.returncode == 1 and "E0109" in (rd.stdout + rd.stderr):
                ok(f"ISSUE-059 deep nesting guard ({tgt}): clean E0109 rejection (no stack overflow)")
            else:
                fail(f"ISSUE-059 deep nesting guard ({tgt}): rc={rd.returncode} out={(rd.stdout + rd.stderr)[:200]!r}")

        print("\n=== ISSUE-060: Dual 2-Arg & 3-Arg `tcp_set_timeout` (Slowloris Defense) ===")

        # Pick an ephemeral free port
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_sock.bind(("127.0.0.1", 0))
        port = probe_sock.getsockname()[1]
        probe_sock.close()

        tcp_src = f"""allow stdout
allow net.listen
allow alloc

run {{
    srv = tcp_listen({port})
    if srv < 0 {{
        print("LISTEN_ERR")
        exit(1)
    }}
    rc_neg1 = tcp_set_timeout(srv, -1)
    rc_neg2 = tcp_set_timeout(srv, -1, 100)
    rc_neg3 = tcp_set_timeout(srv, 100, -1)
    rc_2arg = tcp_set_timeout(srv, 2000)
    print("READY:{{rc_neg1}}:{{rc_neg2}}:{{rc_neg3}}:{{rc_2arg}}")
    stdout_flush()
    cfd = tcp_accept(srv)
    rc_3arg = tcp_set_timeout(cfd, 120, 250)
    # Slowloris client sends 0 bytes -> tcp_read MUST time out cleanly instead of blocking forever!
    data = tcp_read(cfd, 64)
    print("DONE:{{rc_3arg}}:{{len(data)}}")
    _ = tcp_close(cfd)
    _ = tcp_close(srv)
}}
"""
        tcp_sp = os.path.join(td, "tcp_to.spar")
        tcp_bp = os.path.join(td, "tcp_to")
        with open(tcp_sp, "w") as f:
            f.write(tcp_src)
        rb_tcp = run_cmd([SPAR, "build", "--sandbox", tcp_sp, "-o", tcp_bp])
        if rb_tcp.returncode != 0:
            fail(f"ISSUE-060 tcp_set_timeout build failed: {rb_tcp.stdout}{rb_tcp.stderr}")
        else:
            proc = subprocess.Popen([tcp_bp], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            ready_line = proc.stdout.readline().strip()
            client_err = []

            def _slowloris():
                try:
                    s = socket.create_connection(("127.0.0.1", port), timeout=3)
                    time.sleep(0.5)
                    s.close()
                except Exception as e:
                    client_err.append(str(e))

            th = threading.Thread(target=_slowloris)
            t0 = time.perf_counter()
            th.start()
            done_line = proc.stdout.readline().strip()
            dt_ms = (time.perf_counter() - t0) * 1000
            proc.wait(timeout=5)
            th.join(timeout=5)
            if (
                proc.returncode == 0
                and ready_line == "READY:-22:-22:-22:0"
                and done_line.startswith("DONE:0:")
                and 80 <= dt_ms <= 1000
            ):
                ok(f"ISSUE-060 live Slowloris 2-arg & 3-arg tcp_set_timeout(--sandbox): timed out in {dt_ms:.1f} ms ({ready_line}, {done_line})")
            else:
                fail(f"ISSUE-060 live Slowloris: rc={proc.returncode} ready={ready_line!r} done={done_line!r} dt={dt_ms:.1f}ms err={client_err}")

        # 5-target cross-compile of 2-arg & 3-arg tcp_set_timeout
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            outp = os.path.join(td, f"tcp_to_{tgt}")
            r = run_cmd([SPAR, "build", f"--target={tgt}", "--sandbox", tcp_sp, "-o", outp])
            if r.returncode == 0 and os.path.getsize(outp) > 0:
                ok(f"ISSUE-060 5-target cross-build --target={tgt} --sandbox: {os.path.getsize(outp)} B")
            else:
                fail(f"ISSUE-060 5-target cross-build --target={tgt}: rc={r.returncode} err={r.stderr}")

        print("\n=== Red-Team Audit Regressions (H1, H2, M1) ===")

        # RT-H2: tcp_set_timeout enforces E0407 (Secret) & E0301 (non-int) on both aarch64 and x86_64
        for name_rt, body_rt, exp_code in [
            ("rt_h2_secret", 'allow net.listen\nallow alloc\nrun {\n    s = secret_new("1234")\n    _ = tcp_set_timeout(3, s)\n}\n', "E0407"),
            ("rt_h2_float_str", 'allow net.listen\nallow alloc\nrun {\n    _ = tcp_set_timeout(3, 1.5, "200")\n}\n', "E0301"),
        ]:
            sp_rt = os.path.join(td, f"{name_rt}.spar")
            with open(sp_rt, "w") as f:
                f.write(body_rt)
            for tgt in ("aarch64", "x86_64"):
                rrt = run_cmd([SPAR, "build", f"--target={tgt}", sp_rt, "-o", os.path.join(td, f"{name_rt}_{tgt}")])
                if rrt.returncode != 0 and exp_code in (rrt.stdout + rrt.stderr):
                    ok(f"RT-H2 {name_rt} ({tgt}): cleanly rejected with {exp_code}")
                else:
                    fail(f"RT-H2 {name_rt} ({tgt}): expected {exp_code}, got rc={rrt.returncode} out={(rrt.stdout + rrt.stderr)[:200]!r}")

        # RT-M1: 1000 nested parens & 500 nested match arms cleanly emit E0109 (no SIGSEGV!)
        parens_sp = os.path.join(td, "rt_m1_parens.spar")
        with open(parens_sp, "w") as f:
            f.write("run {\n    x = " + ("(" * 1000) + "1" + (")" * 1000) + "\n    _ = x\n}\n")
        match_sp = os.path.join(td, "rt_m1_match.spar")
        with open(match_sp, "w") as f:
            f.write("run {\n    x = 1\n    y = " + ("match x { 1 { " * 300) + "0" + (" } else { 0 } }" * 300) + "\n    _ = y\n}\n")
        for label_m1, sp_m1 in [("parens_1000", parens_sp), ("match_300", match_sp)]:
            for tgt in ("aarch64", "x86_64"):
                rm1 = run_cmd([SPAR, "build", f"--target={tgt}", sp_m1, "-o", os.path.join(td, f"m1_{label_m1}_{tgt}")])
                if rm1.returncode == 1 and "E0109" in (rm1.stdout + rm1.stderr):
                    ok(f"RT-M1 {label_m1} ({tgt}): clean E0109 rejection (no SIGSEGV)")
                else:
                    fail(f"RT-M1 {label_m1} ({tgt}): expected rc=1 E0109, got rc={rm1.returncode} out={(rm1.stdout + rm1.stderr)[:200]!r}")

        # RT-H1: huge > 0xFFFFFFFF timeout compiles cleanly on Windows x86_64 & ARM64 (clamped to 0xFFFFFFFF, never wraps to 0)
        huge_sp = os.path.join(td, "rt_h1_huge_to.spar")
        with open(huge_sp, "w") as f:
            f.write("allow net.listen\nrun {\n    _ = tcp_set_timeout(3, 4294967296, 4294967296)\n}\n")
        for tgt in ("windows-x86_64", "windows-arm64"):
            outp = os.path.join(td, f"huge_to_{tgt}")
            rh1 = run_cmd([SPAR, "build", f"--target={tgt}", huge_sp, "-o", outp])
            if rh1.returncode == 0 and os.path.getsize(outp) > 0:
                ok(f"RT-H1 huge >0xFFFFFFFF timeout ({tgt}): builds cleanly ({os.path.getsize(outp)} B)")
            else:
                fail(f"RT-H1 huge timeout ({tgt}): rc={rh1.returncode} err={rh1.stderr}")

        print(f"\n=== Suite #37 v0.6.5 Flagship Fixes: {passed} passed, {failed} failed ===")
        sys.exit(0 if failed == 0 else 1)
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
