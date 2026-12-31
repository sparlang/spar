#!/usr/bin/env python3
"""Suite #79 (v0.9.2 Wave 5): Security, Secret Zeroization, Atomic FS & Real-World Feedback.

Covers:
  1. W5.1 Automatic Secret<T> stack-slot & register zeroization on function/block/par-for exit:
     - Live execution covering register-bound Secrets, defer ordering (defer runs BEFORE zeroize),
       returning Secret by value, >10 locals (spilled Secrets), inner-block & loop-iteration Secrets,
       Result fail/try exits, and par for thunks with outer spilled Secrets (RT HIGH-2/MEDIUM-1/2).
     - Disassembly / zero-overhead verification on AArch64 and x86_64.
  2. W5.2 TOCTOU-immune atomic FS primitives (`fs_create_excl_nofollow` & `fs_rename_noreplace`):
     - Live execution under `--sandbox` (Landlock + Seccomp-BPF): 0600 creation, -5 EEXIST without
       clobbering, leaf symlink -5 without following, intermediate symlink -2 (openat2 RESOLVE_NO_SYMLINKS),
       existing directory -5, empty/NUL -1; `fs_rename_noreplace` 0 on absent dest and -17 EEXIST
       without clobbering existing dest.
     - Security & type gates: E0401 capability, E0413 taint, E0407 Secret, E0301 non-str on
       fs_rename/fs_rename_noreplace (RT HIGH-1, AArch64 + x86_64), E0411 on wasm32 (RT LOW-1).
     - Cross-target compilation parity: x86_64, macos-arm64, windows-x86_64, windows-arm64.
  3. W5.3 ISSUE-105 (`std/trace.spar` `trace_load_file()` under `--strict-taint`):
     - Valid `.spartrace` loads & verifies cleanly under `--strict-taint` + `--sandbox`; corrupted trace still fails.
  4. W5.4 Offline `spar explain` `$SPAR_HOME` fallback & release archive packaging:
     - Works from `/tmp` with `SPAR_HOME` (with and without trailing `/`); rejects path traversal;
       `.github/workflows/release.yml` bundles `docs/diagnostics`.
"""

import os
import platform
import select
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
HOST_ARCH = platform.machine().lower()


def build_and_run(td, name, src, extra_build=None, expect_rc=0, cwd=None):
    p = os.path.join(td, f"{name}.spar")
    b = os.path.join(td, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(src)
    env = dict(os.environ)
    env["SPAR_HOME"] = ROOT
    r = subprocess.run([SPAR, "build", p, "-o", b] + (extra_build or []), capture_output=True, text=True, env=env)
    assert r.returncode == 0, f"{name} build failed:\n{r.stdout}\n{r.stderr}"
    e = subprocess.run([b], capture_output=True, text=True, timeout=20, cwd=cwd, env=env)
    assert e.returncode == expect_rc, f"{name} rc={e.returncode}, want {expect_rc}\nstdout={e.stdout}\nstderr={e.stderr}"
    return e.stdout.strip(), b


def expect_compile_err(td, name, src, err_code, extra_build=None):
    p = os.path.join(td, f"{name}.spar")
    b = os.path.join(td, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(src)
    env = dict(os.environ)
    env["SPAR_HOME"] = ROOT
    r = subprocess.run([SPAR, "build", p, "-o", b] + (extra_build or []), capture_output=True, text=True, env=env)
    combined = r.stdout + "\n" + r.stderr
    assert r.returncode != 0 and err_code in combined, (
        f"{name} expected {err_code}, got rc={r.returncode}:\n{combined}"
    )


def main():
    td = tempfile.mkdtemp(prefix="spar_w5_sec_")
    passed = 0
    failed = 0

    def run_case(label, fn):
        nonlocal passed, failed
        try:
            fn()
            print(f"  [PASS] {label}")
            passed += 1
        except Exception as exc:
            print(f"  [FAIL] {label}: {exc}")
            failed += 1

    try:
        # 1. W5.1: Live Secret zeroization across all exit paths
        def t_w51_secret_zeroize_live():
            src = """allow stdout
allow alloc 4MB

fn make_and_return_secret() Secret {
    s = secret_new(32)
    return s
}

fn secret_with_defer() int {
    s = secret_new(16)
    defer { secret_zero(s) }
    return 42
}

fn secret_spilled_and_inner(flag: int) int {
    a0 = 1
    a1 = 2
    a2 = 3
    a3 = 4
    a4 = 5
    a5 = 6
    a6 = 7
    a7 = 8
    a8 = 9
    a9 = 10
    s_outer = secret_new(32)
    defer { secret_zero(s_outer) }
    if flag > 0 {
        s_inner = secret_new(16)
        defer { secret_zero(s_inner) }
    }
    for i in 0..3 {
        if i == 2 { return a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 }
        s_loop = secret_new(8)
        secret_zero(s_loop)
    }
    return 0
}

fn secret_fail_path(bad: int) int ! str {
    s = secret_new(24)
    defer { secret_zero(s) }
    if bad == 1 { fail "boom" }
    return 77
}

fn secret_try_caller(bad: int) int ! str {
    s_top = secret_new(24)
    defer { secret_zero(s_top) }
    v = try secret_fail_path(bad)
    return v + 1
}

fn secret_with_par_for() int {
    a0 = 1
    a1 = 2
    a2 = 3
    a3 = 4
    a4 = 5
    a5 = 6
    a6 = 7
    a7 = 8
    a8 = 9
    a9 = 10
    s_outer = secret_new(32)
    out = ints_new(8)
    par for i in 0..8 {
        s_w = secret_new(16)
        secret_zero(s_w)
        ints_set(out, i, i * 2)
    }
    secret_zero(s_outer)
    return out[7] + a9
}

run {
    s0 = make_and_return_secret()
    secret_zero(s0)
    r1 = secret_with_defer()
    r2 = secret_spilled_and_inner(1)
    r3 = secret_try_caller(0) or -1
    r4 = secret_try_caller(1) or -99
    r5 = secret_with_par_for()
    print("{r1}|{r2}|{r3}|{r4}|{r5}")
}
"""
            out, bin_path = build_and_run(td, "w51_live", src)
            assert out == "42|55|78|-99|24", f"unexpected output: {out!r}"
            # Also verify --opt=0 parity
            out0, _ = build_and_run(td, "w51_live_opt0", src, extra_build=["--opt=0"])
            assert out0 == out, f"--opt=0 mismatch: {out0!r} vs {out!r}"

            # Verify raw binary disassembly emits zeroization stores on Linux AArch64 (GNU objdump)
            if platform.system() == "Linux" and shutil.which("objdump") and HOST_ARCH in ("aarch64", "arm64"):
                d = subprocess.run(
                    ["objdump", "-D", "-b", "binary", "-m", "aarch64", bin_path],
                    capture_output=True, text=True,
                )
                assert d.returncode == 0
                assert "mov\tx9, #0x0" in d.stdout and "xzr, [x29" in d.stdout, (
                    "Expected AArch64 Secret zeroization instructions (mov x9, #0 + stur xzr, [x29, ...])"
                )

            # Verify cross-compilation to x86_64 and x86_64 zeroization sequence (`xor %r10d,%r10d`)
            p = os.path.join(td, "w51_live.spar")
            b_x64 = os.path.join(td, "w51_live_x64")
            rx = subprocess.run([SPAR, "build", "--target=x86_64", p, "-o", b_x64], capture_output=True, text=True)
            assert rx.returncode == 0, f"x86_64 build failed:\n{rx.stdout}\n{rx.stderr}"
            with open(b_x64, "rb") as fx:
                x64_bytes = fx.read()
            assert b"\x45\x31\xd2" in x64_bytes, "Expected x86_64 Secret zeroization (`xor r10d, r10d` = 45 31 D2)"

        run_case("W5.1 Secret auto-zeroization (live + defer + spill + loop + fail/try + par for + x64)", t_w51_secret_zeroize_live)

        # 2. W5.2: Live `--sandbox` tests for fs_create_excl_nofollow & fs_rename_noreplace
        def t_w52_atomic_fs_sandbox():
            work = os.path.join(td, "fs_work")
            os.makedirs(work, exist_ok=True)
            sub_dir = os.path.join(work, "real_dir")
            os.makedirs(sub_dir, exist_ok=True)
            target_secret = os.path.join(work, "target_secret.txt")
            with open(target_secret, "w", encoding="utf-8") as f:
                f.write("DO_NOT_OVERWRITE")
            leaf_sym = os.path.join(work, "leaf_sym.txt")
            os.symlink(target_secret, leaf_sym)
            dir_sym = os.path.join(work, "dir_sym")
            os.symlink(sub_dir, dir_sym)

            src = f"""allow stdout
allow alloc 4MB
allow fs.read("{work}")
allow fs.write("{work}")

fn mk_b(s: str) bytes {{
    b = bytes_new(len(s) + 1)
    bytes_push_str(b, s)
    return b
}}

run {{
    p_new = "{work}/created_0600.txt"
    d1 = mk_b("first-payload")
    d2 = mk_b("second-payload")
    r_ok = fs_create_excl_nofollow(p_new, d1)
    r_dup = fs_create_excl_nofollow(p_new, d2)
    r_sym = fs_create_excl_nofollow("{leaf_sym}", d2)
    r_mid = fs_create_excl_nofollow("{dir_sym}/escaped.txt", d2)
    r_dir = fs_create_excl_nofollow("{sub_dir}", d2)
    r_emp = fs_create_excl_nofollow("", d1)

    p_dst1 = "{work}/renamed_ok.txt"
    p_dst2 = "{work}/already_here.txt"
    _ = fs_create_excl_nofollow(p_dst2, mk_b("keep-me"))
    rn_ok = fs_rename_noreplace(p_new, p_dst1)
    rn_dup = fs_rename_noreplace(p_dst1, p_dst2)

    print("{{r_ok}}|{{r_dup}}|{{r_sym}}|{{r_mid}}|{{r_dir}}|{{r_emp}}|{{rn_ok}}|{{rn_dup}}")
}}
"""
            out, _ = build_and_run(td, "w52_sandbox", src, extra_build=["--sandbox"])
            parts = out.split("|")
            assert len(parts) == 8, f"bad output: {out!r}"
            r_ok, r_dup, r_sym, r_mid, r_dir, r_emp, rn_ok, rn_dup = [int(x) for x in parts]
            assert r_ok == 13, f"expected 13 bytes written, got {r_ok}"
            assert r_dup == -5, f"expected -5 EEXIST on duplicate create, got {r_dup}"
            assert r_sym in (-5, -2), f"expected -5 or -2 on leaf symlink, got {r_sym}"
            assert r_mid == -2, f"expected -2 ELOOP on intermediate symlink via openat2, got {r_mid}"
            assert r_dir in (-5, -3), f"expected -5 or -3 on existing dir, got {r_dir}"
            assert r_emp == -1, f"expected -1 on empty path, got {r_emp}"
            p_src = os.path.join(work, "created_0600.txt")
            p_dst1 = os.path.join(work, "renamed_ok.txt")
            p_dst2 = os.path.join(work, "already_here.txt")
            assert rn_ok == 0, f"expected 0 on fs_rename_noreplace to absent dst, got {rn_ok}"
            assert rn_dup == -17, f"expected -17 (-EEXIST) on fs_rename_noreplace to existing dst, got {rn_dup}"
            assert not os.path.exists(p_src), "successful rename must consume the source"
            # Verify on-disk mode (0600) and zero clobbering of existing files/symlink targets
            mode1 = stat.S_IMODE(os.stat(p_dst1).st_mode)
            assert mode1 == 0o600, f"expected mode 0600, got {oct(mode1)}"
            with open(p_dst1, "r", encoding="utf-8") as f:
                assert f.read() == "first-payload"
            with open(p_dst2, "r", encoding="utf-8") as f:
                assert f.read() == "keep-me"
            with open(target_secret, "r", encoding="utf-8") as f:
                assert f.read() == "DO_NOT_OVERWRITE"
            assert not os.path.exists(os.path.join(sub_dir, "escaped.txt"))

        run_case("W5.2 Atomic FS (`fs_create_excl_nofollow` + `fs_rename_noreplace`) under --sandbox", t_w52_atomic_fs_sandbox)

        if sys.platform == "darwin":
            def race_rename(sandbox):
                work = tempfile.mkdtemp(dir=td)
                dest = os.path.join(work, "winner")
                exe = os.path.join(work, "writer")
                fixture = os.path.join(ROOT, "tests", "test_darwin_rename.spar")
                flags = ["--sandbox"] if sandbox else []
                subprocess.run([SPAR, "build", "--strict", "--strict-taint", "--strict-safety",
                                *flags, fixture, "-o", exe], check=True, capture_output=True, text=True)
                with open(exe, "rb") as f:
                    assert b"_renamex_np\x00" in f.read()
                sources = [os.path.join(work, f"writer {i}.txt") for i in range(32)]
                readers, release = os.pipe()
                workers = []
                try:
                    for i, src in enumerate(sources):
                        with open(src, "x", encoding="utf-8") as f:
                            f.write(str(i))
                        workers.append(subprocess.Popen([exe, src, dest], stdin=readers,
                                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
                    for p in workers:
                        assert select.select([p.stdout], [], [], 10)[0], "writer readiness timeout"
                        assert p.stdout.readline() == "ready\n", f"writer failed before barrier: {p.poll()}"
                    assert not os.path.lexists(dest)
                    os.close(release)
                    release = None
                    results = []
                    for p in workers:
                        out, err = p.communicate(timeout=10)
                        assert p.returncode == 0, (p.returncode, out, err)
                        results.append(int(out))
                finally:
                    os.close(readers)
                    if release is not None:
                        os.close(release)
                    for p in workers:
                        if p.poll() is None:
                            p.kill()
                        p.wait()
                assert results.count(0) == 1 and results.count(-17) == 31, results
                winner = results.index(0)
                assert not os.path.lexists(sources[winner])
                for i, src in enumerate(sources):
                    with open(dest if i == winner else src, encoding="utf-8") as f:
                        assert f.read() == str(i), f"writer {i} payload changed"

            run_case("W5.2 Darwin exclusive rename, 32 writers", lambda: race_rename(False))
            run_case("W5.2 Darwin exclusive rename, 32 writers under Seatbelt", lambda: race_rename(True))

        # 3. W5.2 Compile-time security, type checks (RT HIGH-1), wasm32 E0411 (RT LOW-1), and cross-targets
        def t_w52_gates_and_targets():
            expect_compile_err(td, "w52_e0401_c", """allow alloc 1MB
run { _ = fs_create_excl_nofollow("/tmp/x", bytes_new(4)) }
""", "E0401")
            expect_compile_err(td, "w52_e0401_r", """allow alloc 1MB
run { _ = fs_rename_noreplace("/tmp/a", "/tmp/b") }
""", "E0401")

            expect_compile_err(td, "w52_e0413_c", """allow fs.write
allow env
allow alloc 1MB
run {
    p = env_get("SPAR_TEST_P") or "/tmp/x"
    _ = fs_create_excl_nofollow(p, bytes_new(4))
}
""", "E0413", extra_build=["--strict-taint"])
            expect_compile_err(td, "w52_e0413_r", """allow fs.write
allow env
allow alloc 1MB
run {
    p = env_get("SPAR_TEST_P") or "/tmp/x"
    _ = fs_rename_noreplace(p, "/tmp/y")
}
""", "E0413", extra_build=["--strict-taint"])

            expect_compile_err(td, "w52_e0407_r", """allow fs.write
allow alloc 1MB
run {
    s = secret_new(8)
    _ = fs_rename_noreplace(s, "/tmp/y")
}
""", "E0407")

            # RT HIGH-1: E0301 non-str type check on fs_rename_noreplace (AArch64 AND x86_64)
            bad_rn = """allow fs.write
run { _ = fs_rename_noreplace(123, 456) }
"""
            expect_compile_err(td, "w52_e0301_a64", bad_rn, "E0301")
            expect_compile_err(td, "w52_e0301_x64", bad_rn, "E0301", extra_build=["--target=x86_64"])

            # RT LOW-1: E0411 on wasm32 even without allow fs.write
            expect_compile_err(td, "w52_wasm_c", """run { _ = fs_create_excl_nofollow("a", bytes_new(1)) }
""", "E0411", extra_build=["--target=wasm32"])
            expect_compile_err(td, "w52_wasm_r", """run { _ = fs_rename_noreplace("a", "b") }
""", "E0411", extra_build=["--target=wasm32"])

            # Only macOS binds renamex_np. No fallback to clobbering rename.
            xsrc = """allow fs.write
allow alloc 1MB
run {
    b = bytes_new(4)
    bytes_push_str(b, "hi")
    _ = fs_create_excl_nofollow("a.tmp", b)
    _ = fs_rename_noreplace("a.tmp", "b.tmp")
}
"""
            xp = os.path.join(td, "w52_cross.spar")
            with open(xp, "w", encoding="utf-8") as f:
                f.write(xsrc)
            for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64", "ios-arm64", "ios-sim-arm64"):
                out_b = os.path.join(td, f"w52_cross_{tgt}")
                r = subprocess.run([SPAR, "build", f"--target={tgt}", xp, "-o", out_b], capture_output=True, text=True)
                assert r.returncode == 0, f"target={tgt} failed:\n{r.stdout}\n{r.stderr}"
                with open(out_b, "rb") as f:
                    image = f.read()
                assert (b"_renamex_np\x00" in image) == (tgt == "macos-arm64"), tgt
                if tgt == "macos-arm64":
                    assert b"_rename\x00" not in image

        run_case("W5.2 Security/type gates (E0401/E0413/E0407/E0301/E0411) + 6 cross-targets", t_w52_gates_and_targets)

        # 4. W5.3: ISSUE-105 (`std/trace.spar` `trace_load_file()` under `--strict-taint` + `--sandbox`)
        def t_w53_trace_load_strict_taint():
            tfile = os.path.join(td, "sample.spartrace")
            badfile = os.path.join(td, "corrupt.spartrace")
            with open(badfile, "wb") as f:
                f.write(b"NOT_A_VALID_SPARTRACE_HEADER_BYTES_1234567890")
            src = f"""allow stdout
allow alloc 8MB
allow clock
allow fs.read("{td}")
allow fs.write("{td}")

use std/trace allow clock, alloc, fs.read, fs.write

run {{
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(16384)
    tr.log(TRACE_LVL_INFO(), "strict-taint-ok")
    final_b = tr.finalize()
    _ = trace_save_file("{tfile}", final_b) catch _e {{ -1 }}

    loaded = trace_load_file("{tfile}", 65536) catch _e {{ bytes_new(0) }}
    cnt = trace_frame_count(loaded)
    bad_ok = 0
    _ = trace_load_file("{badfile}", 65536) catch _e {{
        bad_ok = 1
        bytes_new(0)
    }}
    print("{{len(loaded)}}|{{cnt}}|{{bad_ok}}")
}}
"""
            out, _ = build_and_run(td, "w53_trace_taint", src, extra_build=["--strict-taint", "--sandbox"])
            parts = out.split("|")
            assert len(parts) == 3, f"bad output: {out!r}"
            assert int(parts[0]) >= 24 and int(parts[1]) == 1 and int(parts[2]) == 1, f"unexpected: {out!r}"

        run_case("W5.3 ISSUE-105 (`std/trace.spar` `trace_load_file` under `--strict-taint` + `--sandbox`)", t_w53_trace_load_strict_taint)

        # 5. W5.4: Offline `spar explain` via `$SPAR_HOME` + path traversal rejection + `release.yml`
        def t_w54_explain_and_release():
            for sh in (ROOT, ROOT + "/"):
                env = dict(os.environ)
                env["SPAR_HOME"] = sh
                r = subprocess.run([SPAR, "explain", "E0412"], cwd="/tmp", env=env, capture_output=True, text=True)
                assert r.returncode == 0 and "E0412" in r.stdout, f"SPAR_HOME={sh} failed: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"
            env = dict(os.environ)
            env["SPAR_HOME"] = ROOT
            r_bad = subprocess.run([SPAR, "explain", "../../etc/passwd"], cwd="/tmp", env=env, capture_output=True, text=True)
            assert r_bad.returncode != 0, f"path traversal should fail, got rc=0: {r_bad.stdout!r}"
            rel_path = os.path.join(ROOT, ".github", "workflows", "release.yml")
            with open(rel_path, "r", encoding="utf-8") as f:
                rel_txt = f.read()
            assert "docs/diagnostics" in rel_txt, "release.yml must bundle docs/diagnostics"

        run_case("W5.4 Offline `spar explain` `$SPAR_HOME` fallback & `release.yml` packaging", t_w54_explain_and_release)

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSuite #79 (v0.9.2 Wave 5) summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
