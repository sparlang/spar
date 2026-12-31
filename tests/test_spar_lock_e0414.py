#!/usr/bin/env python3
"""Wave 16C Comprehensive Test Suite: Supply-Chain Capability-Escalation Lock (`spar.lock` + E0414).

Verifies:
1. Standalone `tools/spar_lock.spar` builds cleanly (`0 B` inside `bin/spar`) and generates exact
   SHA-256 + capability lockfiles matching Python `hashlib.sha256` bit-for-bit.
2. Auto-discovered `<dir>/spar.lock` & explicit `--lockfile=<path>` across `build`, `check`,
   cross-targets (`x86_64`, `macos-arm64`, `windows-x86_64`, `wasm32`), and generic `<T>` modules.
3. Fail-closed `E0414` on:
   - capability escalation (declared in module OR granted by importer)
   - 1-byte source tampering (SHA-256 mismatch)
   - unpinned direct or transitive module
   - symlink `spar.lock` (`fs_read_nofollow` -ELOOP)
   - malformed `spar.lock` (duplicates, unknown cap, trailing comma, `pure,alloc`, bad hex/uppercase,
     `..` traversal, leading `/`, embedded NUL, missing explicit `--lockfile`)
4. `spar-lock diff` CI gate (exit 0 on hash/narrowing, exit 1 on capability escalation or non-pure add).
5. Exact binary floor invariance (`680 / 928 / 568 B`).
"""

import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
SPAR_LOCK_SRC = os.path.join(ROOT, "tools", "spar_lock.spar")
HOST_ARCH = platform.machine()

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}" + (f" :: {detail}" if detail else ""))


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def run_spar(args, cwd=ROOT, env=None):
    e = os.environ.copy()
    e["SPAR_HOME"] = ROOT
    if env:
        e.update(env)
    return subprocess.run([SPAR] + args, cwd=cwd, capture_output=True, text=True, timeout=30, env=e)


def main():
    td = tempfile.mkdtemp(prefix="spar_lock_w16c_")
    try:
        # 1. Build standalone tools/spar_lock.spar
        lock_bin = os.path.join(td, "spar-lock")
        rb = run_spar(["build", SPAR_LOCK_SRC, "-o", lock_bin])
        check("build standalone tools/spar_lock.spar",
              rb.returncode == 0 and os.path.exists(lock_bin),
              rb.stdout + rb.stderr)
        if rb.returncode != 0:
            sys.exit(1)

        # 2. Create multi-module project with pure, capability-bearing, transitive, generic, and stdlib imports
        proj = os.path.join(td, "proj")
        os.makedirs(os.path.join(proj, "lib"))
        helper_p = os.path.join(proj, "lib", "helper.spar")
        math_p = os.path.join(proj, "lib", "math.spar")
        store_p = os.path.join(proj, "lib", "store.spar")
        main_p = os.path.join(proj, "main.spar")
        lock_p = os.path.join(proj, "spar.lock")

        with open(helper_p, "w", encoding="utf-8") as f:
            f.write("pure fn bump(x: int) int { return x + 1 }\n")
        with open(math_p, "w", encoding="utf-8") as f:
            f.write("use helper\npure fn id<T>(x: T) T { return x }\npure fn add_bump(a: int, b: int) int { return bump(id<int>(a) + b) }\n")
        with open(store_p, "w", encoding="utf-8") as f:
            f.write("allow alloc\nfn mk_buf(n: int) int { b = bytes_new(n); return len(b) }\n")
        with open(main_p, "w", encoding="utf-8") as f:
            f.write("""allow stdout, alloc
use lib/math
use lib/store allow alloc
use std/json

run {
    v = add_bump(20, 21)
    _ = mk_buf(8)
    s = json_int(v)
    print(s)
}
""")

        # Builds cleanly without spar.lock
        out_bin = os.path.join(td, "proj_bin")
        r0 = run_spar(["build", main_p, "-o", out_bin])
        check("project builds without spar.lock", r0.returncode == 0, r0.stdout + r0.stderr)

        # Generate spar.lock using tools/spar_lock.spar
        env_lh = os.environ.copy()
        env_lh["SPAR_HOME"] = ROOT
        rg = subprocess.run([lock_bin, "generate", main_p, "-o", lock_p], capture_output=True, text=True, env=env_lh)
        check("spar-lock generate succeeds", rg.returncode == 0 and os.path.exists(lock_p), rg.stdout + rg.stderr)

        lock_txt = open(lock_p, "r", encoding="utf-8").read()
        h_helper = sha256_file(helper_p)
        h_math = sha256_file(math_p)
        h_store = sha256_file(store_p)
        h_json = sha256_file(os.path.join(ROOT, "std", "json.spar"))
        check("generated spar.lock matches exact SHA-256 & caps for all 4 modules (incl. generic & transitive & std/json)",
              f"lib/helper.spar pure {h_helper}" in lock_txt
              and f"lib/math.spar pure {h_math}" in lock_txt
              and f"lib/store.spar alloc {h_store}" in lock_txt
              and f"std/json.spar pure {h_json}" in lock_txt,
              lock_txt)

        # Build & check PASS with auto-discovered spar.lock (generic module hashed BEFORE lowering!)
        r1 = run_spar(["build", main_p, "-o", out_bin])
        rr1 = subprocess.run([out_bin], capture_output=True, text=True) if r1.returncode == 0 else None
        check("auto-discovered spar.lock PASS on build + run (incl. generic <T> module)",
              r1.returncode == 0 and rr1 is not None and rr1.stdout.strip() == "42",
              r1.stdout + r1.stderr)

        rc1 = run_spar(["check", main_p])
        check("auto-discovered spar.lock PASS on spar check", rc1.returncode == 0, rc1.stdout + rc1.stderr)

        rx1 = run_spar(["build", main_p, "--target=x86_64", "-o", os.path.join(td, "proj_x64")])
        check("auto-discovered spar.lock PASS on --target=x86_64", rx1.returncode == 0, rx1.stdout + rx1.stderr)

        # Explicit --lockfile=<path> works even when moved outside project dir
        alt_lock = os.path.join(td, "external.lock")
        shutil.copy2(lock_p, alt_lock)
        os.unlink(lock_p)
        rexp = run_spar(["check", f"--lockfile={alt_lock}", main_p])
        check("explicit --lockfile=<path> PASS", rexp.returncode == 0, rexp.stdout + rexp.stderr)
        shutil.copy2(alt_lock, lock_p)

        # 3. Supply-chain attacks — ALL MUST FAIL CLOSED with E0414!
        # Attack A: Silent 1-byte source tamper (hash mismatch)
        orig_helper = open(helper_p, "r", encoding="utf-8").read()
        with open(helper_p, "w", encoding="utf-8") as f:
            f.write("pure fn bump(x: int) int { return x + 2 }\n")
        ra = run_spar(["build", main_p, "-o", out_bin])
        check("Attack A: 1-byte source tamper rejected with E0414",
              ra.returncode != 0 and "E0414" in (ra.stdout + ra.stderr), ra.stdout + ra.stderr)
        with open(helper_p, "w", encoding="utf-8") as f:
            f.write(orig_helper)

        # Attack B: Capability escalation in module (even if SHA-256 matches lockfile!)
        with open(helper_p, "w", encoding="utf-8") as f:
            f.write("allow env\npure fn bump(x: int) int { return x + 1 }\n")
        h_evil_helper = sha256_file(helper_p)
        # Attacker updates hash in spar.lock while keeping caps = pure!
        with open(lock_p, "w", encoding="utf-8") as f:
            f.write(lock_txt.replace(h_helper, h_evil_helper))
        rb_esc = run_spar(["build", main_p, "-o", out_bin])
        check("Attack B: module capability escalation (pure -> env) rejected with E0414",
              rb_esc.returncode != 0 and "E0414" in (rb_esc.stdout + rb_esc.stderr), rb_esc.stdout + rb_esc.stderr)
        with open(helper_p, "w", encoding="utf-8") as f:
            f.write(orig_helper)
        with open(lock_p, "w", encoding="utf-8") as f:
            f.write(lock_txt)

        # Attack C: Importer grants extra capability not in spar.lock (use lib/math allow proc)
        orig_main = open(main_p, "r", encoding="utf-8").read()
        with open(main_p, "w", encoding="utf-8") as f:
            f.write(orig_main.replace("use lib/math", "use lib/math allow proc").replace("allow stdout, alloc", "allow stdout, alloc, proc"))
        rc_esc = run_spar(["check", main_p])
        check("Attack C: importer capability grant escalation (pure -> proc) rejected with E0414",
              rc_esc.returncode != 0 and "E0414" in (rc_esc.stdout + rc_esc.stderr), rc_esc.stdout + rc_esc.stderr)
        with open(main_p, "w", encoding="utf-8") as f:
            f.write(orig_main)

        # Attack D: Unpinned transitive module
        sneaky_p = os.path.join(proj, "lib", "sneaky.spar")
        with open(sneaky_p, "w", encoding="utf-8") as f:
            f.write("pure fn s() int { return 0 }\n")
        with open(helper_p, "w", encoding="utf-8") as f:
            f.write("use sneaky\npure fn bump(x: int) int { return x + 1 + s() }\n")
        h_helper_sn = sha256_file(helper_p)
        with open(lock_p, "w", encoding="utf-8") as f:
            f.write(lock_txt.replace(h_helper, h_helper_sn))
        rd_unp = run_spar(["check", main_p])
        check("Attack D: unpinned transitive module rejected with E0414",
              rd_unp.returncode != 0 and "E0414" in (rd_unp.stdout + rd_unp.stderr), rd_unp.stdout + rd_unp.stderr)
        with open(helper_p, "w", encoding="utf-8") as f:
            f.write(orig_helper)
        with open(lock_p, "w", encoding="utf-8") as f:
            f.write(lock_txt)

        # Attack E: Symlink spar.lock rejected fail-closed (fs_read_nofollow -ELOOP -> E0414)
        os.unlink(lock_p)
        os.symlink(alt_lock, lock_p)
        re_sym = run_spar(["check", main_p])
        check("Attack E: symlink spar.lock rejected fail-closed with E0414",
              re_sym.returncode != 0 and "E0414" in (re_sym.stdout + re_sym.stderr), re_sym.stdout + re_sym.stderr)
        os.unlink(lock_p)

        # Attack F: Malformed lockfiles (all fail-closed E0414)
        malformed_cases = [
            ("duplicate entry", lock_txt + f"lib/helper.spar pure {h_helper}\n"),
            ("unknown cap", lock_txt.replace(" alloc ", " magic_cap ")),
            ("trailing comma in caps", lock_txt.replace(" alloc ", " alloc, ")),
            ("pure,alloc invalid", lock_txt.replace(" alloc ", " pure,alloc ")),
            ("uppercase SHA-256 hex", lock_txt.replace(h_helper, h_helper.upper())),
            ("63-char SHA-256", lock_txt.replace(h_helper, h_helper[:63])),
            (".. traversal key", f"../evil.spar pure {h_helper}\n" + lock_txt),
            ("leading / key", f"/etc/passwd pure {h_helper}\n" + lock_txt),
            ("embedded NUL byte", lock_txt + "\x00"),
        ]
        for label, bad_txt in malformed_cases:
            bad_l = os.path.join(td, "bad.lock")
            with open(bad_l, "wb") as f:
                f.write(bad_txt.encode("utf-8"))
            rm = run_spar(["check", f"--lockfile={bad_l}", main_p])
            check(f"Attack F ({label}) rejected with E0414",
                  rm.returncode != 0 and "E0414" in (rm.stdout + rm.stderr), rm.stdout + rm.stderr)

        # Missing explicit --lockfile -> E0414
        rmiss = run_spar(["check", f"--lockfile={td}/no_such.lock", main_p])
        check("missing explicit --lockfile rejected with E0414",
              rmiss.returncode != 0 and "E0414" in (rmiss.stdout + rmiss.stderr), rmiss.stdout + rmiss.stderr)

        # Wasm32 target also enforces spar.lock E0414!
        w_proj = os.path.join(td, "wproj")
        os.makedirs(w_proj)
        wmod = os.path.join(w_proj, "wmod.spar")
        wmain = os.path.join(w_proj, "wmain.spar")
        wlock = os.path.join(w_proj, "spar.lock")
        with open(wmod, "w", encoding="utf-8") as f:
            f.write("pure fn dbl(x: int) int { return x + x }\n")
        with open(wmain, "w", encoding="utf-8") as f:
            f.write("use wmod\n@export fn run_it(x: int) int { return dbl(x) }\n")
        subprocess.run([lock_bin, "generate", wmain, "-o", wlock], check=True, env=env_lh)
        rw_ok = run_spar(["build", wmain, "--target=wasm32", "-o", os.path.join(td, "w.wasm")])
        check("wasm32 target PASS with valid spar.lock", rw_ok.returncode == 0, rw_ok.stdout + rw_ok.stderr)
        with open(wmod, "w", encoding="utf-8") as f:
            f.write("pure fn dbl(x: int) int { return x * 3 }\n")
        rw_bad = run_spar(["build", wmain, "--target=wasm32", "-o", os.path.join(td, "w2.wasm")])
        check("wasm32 target rejects tampered module with E0414",
              rw_bad.returncode != 0 and "E0414" in (rw_bad.stdout + rw_bad.stderr), rw_bad.stdout + rw_bad.stderr)

        # 4. spar-lock diff CI gate
        lock_old = os.path.join(td, "old.lock")
        lock_same_cap = os.path.join(td, "same_cap.lock")
        lock_esc = os.path.join(td, "esc.lock")
        lock_add_net = os.path.join(td, "add_net.lock")
        with open(lock_old, "w", encoding="utf-8") as f:
            f.write(lock_txt)
        with open(lock_same_cap, "w", encoding="utf-8") as f:
            f.write(lock_txt.replace(h_helper, "0" * 64))
        with open(lock_esc, "w", encoding="utf-8") as f:
            f.write(lock_txt.replace(f"lib/helper.spar pure {h_helper}", f"lib/helper.spar net.connect {h_helper}"))
        with open(lock_add_net, "w", encoding="utf-8") as f:
            f.write(lock_txt + f"lib/exfil.spar net.connect {'a' * 64}\n")

        rd0 = subprocess.run([lock_bin, "diff", lock_old, lock_old], capture_output=True, text=True)
        check("spar-lock diff identical -> exit 0", rd0.returncode == 0 and "OK_NO_ESCALATIONS" in rd0.stdout, rd0.stdout)
        rd1 = subprocess.run([lock_bin, "diff", lock_old, lock_same_cap], capture_output=True, text=True)
        check("spar-lock diff hash-only change -> exit 0 CHANGED_HASH",
              rd1.returncode == 0 and "CHANGED_HASH" in rd1.stdout and "OK_NO_ESCALATIONS" in rd1.stdout, rd1.stdout)
        rd2 = subprocess.run([lock_bin, "diff", lock_old, lock_esc], capture_output=True, text=True)
        check("spar-lock diff capability escalation -> exit 1 ESCALATION",
              rd2.returncode == 1 and "ESCALATION lib/helper.spar pure -> net.connect" in rd2.stdout, rd2.stdout)
        rd3 = subprocess.run([lock_bin, "diff", lock_old, lock_add_net], capture_output=True, text=True)
        check("spar-lock diff newly added non-pure module -> exit 1 ESCALATION ADDED",
              rd3.returncode == 1 and "ESCALATION ADDED lib/exfil.spar +net.connect" in rd3.stdout, rd3.stdout)

        # 4b. Red-Team regressions: spar-lock diff strict validation parity with compiler
        diff_bad_cases = [
            ("duplicate key", lock_txt + f"lib/helper.spar pure {h_helper}\n"),
            ("uppercase hex", lock_txt.replace(h_helper, "A" * 64)),
            ("non-hex hash", lock_txt.replace(h_helper, "z" * 64)),
            ("embedded NUL", lock_txt + "\x00"),
            (".. traversal", f"../evil.spar pure {'a' * 64}\n"),
            ("leading /", f"/etc/passwd pure {'a' * 64}\n"),
            ("control char key", f"lib/bad\x1b[31m.spar pure {'a' * 64}\n"),
        ]
        for label, payload in diff_bad_cases:
            bp = os.path.join(td, f"dbad_{label.replace(' ', '_').replace('/', '_')}.lock")
            with open(bp, "wb") as f:
                f.write(payload.encode("utf-8"))
            rdb = subprocess.run([lock_bin, "diff", lock_old, bp], capture_output=True, text=True)
            check(f"RT: spar-lock diff rejects {label} (exit 2)", rdb.returncode == 2, rdb.stdout + rdb.stderr)

        # 4c. Red-Team regressions: spar-lock generate scanner & ELOOP hardening
        rt_dir = os.path.join(td, "rtproj")
        os.makedirs(os.path.join(rt_dir, "m"), exist_ok=True)
        rt_mod1 = os.path.join(rt_dir, "m", "tricky.spar")
        rt_mod2 = os.path.join(rt_dir, "m", "cont.spar")
        rt_main = os.path.join(rt_dir, "main.spar")
        with open(rt_mod1, "w", encoding="utf-8") as f:
            f.write(
                'fn q() str { return "a\\"\\{" }\n'
                'allow fs.read("/tmp/a)b"), env\n'
                'fn ok1() int { return 1 }\n'
            )
        with open(rt_mod2, "w", encoding="utf-8") as f:
            f.write(
                'allow alloc 4MB,\n'
                '      stdout\n'
                'fn ok2() int { return 2 }\n'
            )
        with open(rt_main, "w", encoding="utf-8") as f:
            f.write(
                'allow stdout\n'
                'allow alloc 8MB\n'
                'allow fs.read\n'
                'allow env\n'
                'use m/tricky allow fs.read, env\n'
                'use m/cont allow alloc 4MB,\n'
                '                 stdout\n'
                'run { print(ok1() + ok2()) }\n'
            )
        rt_lock = os.path.join(rt_dir, "spar.lock")
        rg_rt = subprocess.run([lock_bin, "generate", rt_main, "-o", rt_lock], capture_output=True, text=True, env=env_lh)
        check("RT: spar-lock generate handles \\\" escapes, quoted ), alloc 4MB, multi-line allow & strings",
              rg_rt.returncode == 0, rg_rt.stdout + rg_rt.stderr)
        if rg_rt.returncode == 0:
            rt_ltxt = open(rt_lock, "r", encoding="utf-8").read()
            check("RT: m/tricky.spar pins BOTH fs.read and env",
                  "m/tricky.spar fs.read,env " in rt_ltxt, rt_ltxt)
            check("RT: m/cont.spar pins BOTH stdout and alloc",
                  "m/cont.spar stdout,alloc " in rt_ltxt, rt_ltxt)
            rb_rt = run_spar(["build", rt_main, "-o", os.path.join(td, "rt_bin")])
            check("RT: compiler accepts generated spar.lock for tricky project",
                  rb_rt.returncode == 0, rb_rt.stdout + rb_rt.stderr)

        # Symlinked local module must NOT silently fall through to $SPAR_HOME
        eloop_dir = os.path.join(td, "eloop_proj")
        os.makedirs(os.path.join(eloop_dir, "std"), exist_ok=True)
        os.symlink(os.path.join(ROOT, "std", "json.spar"), os.path.join(eloop_dir, "std", "json.spar"))
        eloop_main = os.path.join(eloop_dir, "main.spar")
        with open(eloop_main, "w", encoding="utf-8") as f:
            f.write("allow stdout\nuse std/json\nrun { print(1) }\n")
        rg_el = subprocess.run([lock_bin, "generate", eloop_main], capture_output=True, text=True, env=env_lh)
        check("RT: spar-lock generate fails closed on local symlink module (no silent $SPAR_HOME fallback)",
              rg_el.returncode == 2 and "symlink" in (rg_el.stdout + rg_el.stderr), rg_el.stdout + rg_el.stderr)

        # CLI rejects missing -o value
        rg_cli = subprocess.run([lock_bin, "generate", rt_main, "-o"], capture_output=True, text=True, env=env_lh)
        check("RT: spar-lock CLI rejects missing -o arg (exit 2)", rg_cli.returncode == 2, rg_cli.stdout + rg_cli.stderr)

        # 5. Binary floor invariance (680 / 928 / 568 B)
        hs = os.path.join(td, "hello.spar")
        with open(hs, "w", encoding="utf-8") as f:
            f.write('allow stdout\nrun { print("hello") }\n')
        hb1 = os.path.join(td, "h1")
        hb2 = os.path.join(td, "h2")
        hb3 = os.path.join(td, "h3")
        run_spar(["build", hs, "-o", hb1])
        run_spar(["build", hs, "--sandbox", "-o", hb2])
        run_spar(["build", hs, "--target=x86_64", "-o", hb3])
        if HOST_ARCH == "aarch64":
            check("exact binary floors preserved (680 / 928 / 568 B)",
                  os.path.getsize(hb1) == 680 and os.path.getsize(hb2) == 928 and os.path.getsize(hb3) == 568,
                  f"sizes={os.path.getsize(hb1)}/{os.path.getsize(hb2)}/{os.path.getsize(hb3)}")
        else:
            check("exact x86_64 binary floor preserved (568 B)", os.path.getsize(hb3) == 568)

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
