#!/usr/bin/env python3
"""
Adversarial & End-to-End Test Suite for SparLang Zero-Authority Package Manager
(`tools/spar_pkg.spar`).

Verifies:
  1. `spar fmt --check` and `spar check --strict` (0 errors, 0 warnings)
  2. `--sandbox` compilation to a static zero-libc strict W^X ELF64 binary
  3. All 6 CLI subcommands: init, pack, audit, lock, verify, tree (text & --json)
  4. Zero-authority static + transitive capability enforcement (`E_CAP_CEILING`, `E_CAP_ESCALATION`)
  5. Post-quantum FIPS 204 ML-DSA-65 provenance signing & verification
  6. Deterministic content-addressed `spar.lock.json` (`lock_blake3`)
  7. Adversarial attacks: capability escalation, transitive import escalation,
     ceiling breach, 1-byte source tamper, silent capability creep, signature tamper,
     key confusion, signature downgrade, lockfile tamper, path traversal, duplicate
     dep names, unknown capabilities, duplicate/unknown JSON keys.
"""

import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
PKG_SRC = os.path.join(ROOT, "tools", "spar_pkg.spar")
IS_DARWIN = platform.system() == "Darwin"

PASSED = 0
FAILED = 0


def run_cmd(cmd, env=None, cwd=ROOT, timeout=30):
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def parse_elf64_static_wx(path):
    """Verify binary is a static zero-libc ELF64 executable with strict W^X (0 RWE segments)."""
    data = open(path, "rb").read()
    assert len(data) >= 64, f"binary too small: {len(data)}"
    assert data[:4] == b"\x7fELF", "not an ELF binary"
    assert data[4] == 2, "not ELF64"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    assert e_phnum >= 1, "missing program headers"

    pt_load = 0
    pt_dynamic = 0
    pt_interp = 0
    rwe_segs = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        if p_type == 1:  # PT_LOAD
            pt_load += 1
            if (p_flags & 7) == 7:
                rwe_segs += 1
        elif p_type == 2:  # PT_DYNAMIC
            pt_dynamic += 1
        elif p_type == 3:  # PT_INTERP
            pt_interp += 1

    assert pt_load >= 1, "no PT_LOAD segments"
    assert pt_dynamic == 0, f"unexpected PT_DYNAMIC ({pt_dynamic}) — binary is not static zero-libc"
    assert pt_interp == 0, f"unexpected PT_INTERP ({pt_interp}) — binary links a dynamic loader"
    assert rwe_segs == 0, f"W^X violation: {rwe_segs} RWE segment(s)"
    return {"size": len(data), "pt_load": pt_load}


def run_test(name, fn):
    global PASSED, FAILED
    try:
        fn()
        PASSED += 1
        print(f"  [PASS] {name}")
    except Exception as exc:
        FAILED += 1
        print(f"  [FAIL] {name}: {exc}")


def write_file(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def verify_macho64_sandbox(path):
    """Verify binary is an ad-hoc signed, W^X Mach-O 64 with ONLY libSystem, 0 raw svc #0 and Seatbelt _sandbox_init."""
    data = open(path, "rb").read()
    assert len(data) >= 32, f"binary too small: {len(data)}"
    magic, cputype, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<IIIIIIII", data, 0)
    assert magic == 0xFEEDFACF and cputype == 0x0100000C, "not ARM64 Mach-O 64"
    end_cmds = 32 + sizeofcmds
    assert end_cmds <= len(data), "Mach-O load commands exceed EOF"
    off = 32
    found_cs = False
    found_text = False
    seg_cnt = 0
    dylibs = []
    for _ in range(ncmds):
        assert off + 8 <= end_cmds, "truncated load command"
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        assert cmdsize >= 8 and off + cmdsize <= end_cmds, f"bad cmdsize {cmdsize}"
        if cmd == 0x1D:
            found_cs = True
        elif cmd == 0x0C:
            name_off = struct.unpack_from("<I", data, off + 8)[0]
            assert name_off < cmdsize, f"invalid LC_LOAD_DYLIB name_off {name_off}"
            dylibs.append(data[off + name_off : off + cmdsize].split(b"\x00", 1)[0].decode("ascii"))
        elif cmd == 0x19:
            seg_cnt += 1
            seg = data[off + 8 : off + 24].split(b"\x00", 1)[0]
            maxp, initp, nsects = struct.unpack_from("<III", data, off + 56)
            assert (initp & 6) != 6 and (maxp & 6) != 6, f"W^X violation in {seg}"
            if seg == b"__TEXT":
                soff = off + 72
                for _s in range(nsects):
                    sname = data[soff : soff + 16].split(b"\x00", 1)[0]
                    _, ssize, sfoff = struct.unpack_from("<QQI", data, soff + 32)
                    if sname in (b"__text", b"__stubs"):
                        if sname == b"__text":
                            found_text = True
                        for p in range(sfoff, sfoff + ssize, 4):
                            assert struct.unpack_from("<I", data, p)[0] != 0xD4000001, f"raw svc #0 at {p:#x}"
                    soff += 80
        off += cmdsize
    assert found_text, "missing __TEXT,__text section"
    assert found_cs, "missing LC_CODE_SIGNATURE"
    assert dylibs == ["/usr/lib/libSystem.B.dylib"], f"unexpected dylibs: {dylibs}"
    assert b"_sandbox_init" in data, "missing Seatbelt _sandbox_init import"
    assert b"(version 1)(deny default)" in data, "missing deny-default Seatbelt SBPL profile"
    cs = subprocess.run(["codesign", "--verify", "--verbose", path], capture_output=True, text=True)
    assert cs.returncode == 0, f"codesign verification failed: {cs.stderr}"
    return {"size": len(data), "pt_load": seg_cnt}


def stage_darwin_pkg_src(td):
    """Stage a canonical-absolute-path copy of tools/spar_pkg.spar for macOS Seatbelt E0410."""
    abs_spar = os.path.realpath(SPAR_BIN)
    src = open(PKG_SRC, "r", encoding="utf-8").read()
    p1 = src.replace('allow proc("bin/spar")', f'allow proc("{abs_spar}")')
    assert p1 != src, 'stage_darwin_pkg_src: missing allow proc("bin/spar")'
    patched = p1.replace('    return "bin/spar"\n', f'    return "{abs_spar}"\n', 1)
    assert patched != p1, 'stage_darwin_pkg_src: missing return "bin/spar"'
    dst = os.path.join(td, "spar_pkg_macos.spar")
    write_file(dst, patched)
    return dst


def build_sandbox_pkg_bin(td):
    out_bin = os.path.join(td, "spar_pkg")
    if IS_DARWIN:
        # Unpatched relative proc("bin/spar") MUST fail closed with E0410 on macOS Seatbelt
        fail_bin = out_bin + ".fail"
        r_rel = run_cmd([SPAR_BIN, "build", PKG_SRC, "--sandbox", "-o", fail_bin], timeout=60)
        assert r_rel.returncode != 0 and "E0410" in (r_rel.stdout + r_rel.stderr), (
            f"expected E0410 on relative proc('bin/spar') on macOS, got rc={r_rel.returncode}"
        )
        assert not os.path.exists(fail_bin), "E0410 fail-closed violation: wrote output binary"
        src_path = stage_darwin_pkg_src(td)
        rb = run_cmd([SPAR_BIN, "build", src_path, "--sandbox", "-o", out_bin], timeout=60)
        assert rb.returncode == 0, f"spar build --sandbox (macOS Seatbelt) failed:\n{rb.stdout}\n{rb.stderr}"
        info = verify_macho64_sandbox(out_bin)
        return out_bin, info
    rb = run_cmd([SPAR_BIN, "build", PKG_SRC, "--sandbox", "-o", out_bin], timeout=60)
    assert rb.returncode == 0, f"spar build --sandbox failed:\n{rb.stdout}\n{rb.stderr}"
    info = parse_elf64_static_wx(out_bin)
    return out_bin, info


def make_clean_project(pkg_bin, td):
    """Create a clean project with 1 pure signed dep and 1 alloc-granted signed dep."""
    proj = os.path.join(td, "proj")
    os.makedirs(proj, exist_ok=True)
    write_file(
        os.path.join(proj, "src", "main.spar"),
        'allow stdout\nallow alloc\nrun { print("ok") }\n',
    )

    # Pure dep: fast-math (0 allow)
    dep1_dir = os.path.join(proj, "vendor", "fast-math")
    write_file(
        os.path.join(dep1_dir, "lib.spar"),
        "# fast-math pure module\npure fn add_fast(a: int, b: int) int {\n    return a + b\n}\n",
    )
    dep1_prov = os.path.join(dep1_dir, "package.sparprov.json")
    dep1_pub = os.path.join(td, "fast_math.pub")
    env1 = os.environ.copy()
    env1["SPAR_PKG_SIGN_SEED"] = "test-seed-fast-math-v1"
    r1 = run_cmd([pkg_bin, "pack", dep1_dir, "lib.spar", "fast-math", "1.0.0", dep1_prov, dep1_pub], env=env1)
    assert r1.returncode == 0, f"pack fast-math failed:\n{r1.stdout}\n{r1.stderr}"
    p1_info = json.loads(r1.stdout.strip())
    assert p1_info["sig_alg"] == "ml-dsa-65"
    assert p1_info["required_allow"] == []
    assert p1_info["subject"] == "fast-math@1.0.0"

    # Alloc-granted dep: buf-util (allow alloc)
    dep2_dir = os.path.join(proj, "vendor", "buf-util")
    write_file(
        os.path.join(dep2_dir, "lib.spar"),
        "allow alloc\nfn make_buf(n: int) bytes {\n    return bytes_new(n + 1)\n}\n",
    )
    dep2_prov = os.path.join(dep2_dir, "package.sparprov.json")
    dep2_pub = os.path.join(td, "buf_util.pub")
    env2 = os.environ.copy()
    env2["SPAR_PKG_SIGN_SEED"] = "test-seed-buf-util-v1"
    r2 = run_cmd([pkg_bin, "pack", dep2_dir, "lib.spar", "buf-util", "2.1.0", dep2_prov, dep2_pub], env=env2)
    assert r2.returncode == 0, f"pack buf-util failed:\n{r2.stdout}\n{r2.stderr}"
    p2_info = json.loads(r2.stdout.strip())
    assert p2_info["sig_alg"] == "ml-dsa-65"
    assert p2_info["required_allow"] == ["alloc"]

    pub1 = open(dep1_pub, "r", encoding="utf-8").read().strip()
    pub2 = open(dep2_pub, "r", encoding="utf-8").read().strip()
    assert len(pub1) == 3904 and len(pub2) == 3904

    manifest = {
        "schema": "spar.pkg/v1",
        "name": "my-service",
        "version": "0.1.0",
        "entry": "src/main.spar",
        "max_allow": ["stdout", "alloc"],
        "dependencies": [
            {
                "name": "fast-math",
                "version": "1.0.0",
                "path": "vendor/fast-math",
                "entry": "lib.spar",
                "allow": [],
                "pubkey_hex": pub1,
            },
            {
                "name": "buf-util",
                "version": "2.1.0",
                "path": "vendor/buf-util",
                "entry": "lib.spar",
                "allow": ["alloc"],
                "pubkey_hex": pub2,
            },
        ],
    }
    mpath = os.path.join(proj, "spar.pkg.json")
    write_file(mpath, json.dumps(manifest, indent=2) + "\n")
    return proj, mpath, manifest, pub1, pub2, p1_info, p2_info


def main():
    td = tempfile.mkdtemp(prefix="spar_pkg_test_")
    pkg_bin_holder = {}
    try:
        print("=== SparLang Zero-Authority Package Manager Test Suite ===")

        def t_fmt_and_strict():
            rf = run_cmd([SPAR_BIN, "fmt", "--check", PKG_SRC])
            assert rf.returncode == 0, f"spar fmt --check failed:\n{rf.stdout}\n{rf.stderr}"
            check_src = stage_darwin_pkg_src(td) if IS_DARWIN else PKG_SRC
            rc = run_cmd([SPAR_BIN, "check", "--strict", check_src])
            assert rc.returncode == 0, f"spar check --strict failed:\n{rc.stdout}\n{rc.stderr}"
            assert "warning[" not in rc.stdout, f"unexpected warning in strict check:\n{rc.stdout}"

        def t_build_sandbox_elf():
            pbin, info = build_sandbox_pkg_bin(td)
            pkg_bin_holder["bin"] = pbin
            pkg_bin_holder["size"] = info["size"]
            kind = "Seatbelt W^X Mach-O 64, libSystem-only" if IS_DARWIN else "static zero-libc W^X"
            print(f"         (--sandbox binary: {info['size']:,} B, segments={info['pt_load']}, {kind})")

        def t_init_and_validation():
            pbin = pkg_bin_holder["bin"]
            d1 = os.path.join(td, "init_ok")
            os.makedirs(d1, exist_ok=True)
            r = run_cmd([pbin, "init", d1, "alpha_pkg-1", "0.3.0"])
            assert r.returncode == 0, f"init failed: {r.stdout} {r.stderr}"
            doc = json.loads(open(os.path.join(d1, "spar.pkg.json")).read())
            assert doc["schema"] == "spar.pkg/v1"
            assert doc["name"] == "alpha_pkg-1"
            assert doc["version"] == "0.3.0"
            assert doc["max_allow"] == []
            assert doc["dependencies"] == []

            d2 = os.path.join(td, "init_def")
            os.makedirs(d2, exist_ok=True)
            r2 = run_cmd([pbin, "init", d2, "beta"])
            assert r2.returncode == 0, f"init default ver failed: {r2.stdout}"
            doc2 = json.loads(open(os.path.join(d2, "spar.pkg.json")).read())
            assert doc2["version"] == "0.1.0"

            # Reject invalid / traversal package names & versions
            bad_names = ["", "../evil", "foo/bar", "UpperCase", "-dash", "has space", "a" * 65, "a..b"]
            for bn in bad_names:
                rb = run_cmd([pbin, "init", d2, bn, "0.1.0"])
                assert rb.returncode != 0, f"expected init to reject bad name {bn!r}"
            rb_ver = run_cmd([pbin, "init", d2, "good", "../1.0"])
            assert rb_ver.returncode != 0, "expected init to reject traversal version"
            rb_dir = run_cmd([pbin, "init", "../escape_dir", "good", "0.1.0"])
            assert rb_dir.returncode != 0, "expected init to reject traversal dir"

        def t_pack_dev_seed_and_rejections():
            pbin = pkg_bin_holder["bin"]
            pdir = os.path.join(td, "pack_dev")
            write_file(os.path.join(pdir, "lib.spar"), "pure fn sq(x: int) int { return x * x }\n")
            prov = os.path.join(pdir, "package.sparprov.json")
            pub = os.path.join(pdir, "pub.hex")
            env = {k: v for k, v in os.environ.items() if k != "SPAR_PKG_SIGN_SEED"}

            # P0-1: pack MUST fail closed (rc=1, 0 files written) without SPAR_PKG_SIGN_SEED or --dev-seed
            r_no_seed = run_cmd([pbin, "pack", pdir, "lib.spar", "sq-math", "0.1.0", prov, pub], env=env)
            assert r_no_seed.returncode == 1, f"pack without seed/--dev-seed must fail closed, got rc={r_no_seed.returncode}"
            assert not os.path.exists(prov) and not os.path.exists(pub), "failed pack must write 0 files"

            # Whitespace-only SPAR_PKG_SIGN_SEED must also fail closed
            env_ws = dict(env)
            env_ws["SPAR_PKG_SIGN_SEED"] = "   \t  "
            r_ws = run_cmd([pbin, "pack", pdir, "lib.spar", "sq-math", "0.1.0", prov, pub], env=env_ws)
            assert r_ws.returncode == 1, "pack with whitespace-only SPAR_PKG_SIGN_SEED must fail closed"
            assert not os.path.exists(prov) and not os.path.exists(pub)

            # Explicit --dev-seed succeeds and tags subject with [dev-seed]
            r = run_cmd([pbin, "pack", "--dev-seed", pdir, "lib.spar", "sq-math", "0.1.0", prov, pub], env=env)
            assert r.returncode == 0, f"pack --dev-seed failed: {r.stdout} {r.stderr}"
            info = json.loads(r.stdout.strip())
            assert info["subject"] == "sq-math@0.1.0 [dev-seed]", f"expected [dev-seed] subject, got {info['subject']}"
            assert info["sig_alg"] == "ml-dsa-65"
            assert info["required_allow"] == []

            # Reject traversal entry_rel, absolute entry_rel, non-.spar, distinct/canonicalized paths, broken code
            for bad_entry in ["../lib.spar", "/etc/passwd.spar", "lib.txt"]:
                rb = run_cmd([pbin, "pack", "--dev-seed", pdir, bad_entry, "sq-math", "0.1.0", prov, pub], env=env)
                assert rb.returncode != 0, f"pack must reject entry_rel={bad_entry!r}"
            rb_same = run_cmd([pbin, "pack", "--dev-seed", pdir, "lib.spar", "sq-math", "0.1.0", prov, prov], env=env)
            assert rb_same.returncode != 0, "pack must reject identical prov/pub paths"
            # P2-3: canonicalized equivalent paths (dir/./file vs dir//file) must also be rejected
            prov_alias = os.path.join(pdir, ".", "package.sparprov.json")
            rb_alias = run_cmd([pbin, "pack", "--dev-seed", pdir, "lib.spar", "sq-math", "0.1.0", prov, prov_alias], env=env)
            assert rb_alias.returncode != 0, "pack must reject canonicalized-identical prov/pub paths"

            bad_dir = os.path.join(td, "pack_broken")
            write_file(os.path.join(bad_dir, "bad.spar"), 'fn leak() { print("no allow") }\n')
            rb_bad = run_cmd([pbin, "pack", "--dev-seed", bad_dir, "bad.spar", "bad-pkg", "0.1.0", os.path.join(bad_dir, "p.json"), os.path.join(bad_dir, "p.pub")], env=env)
            assert rb_bad.returncode != 0, "pack must reject code failing E0401"

        def t_clean_e2e_audit_lock_verify_tree():
            pbin = pkg_bin_holder["bin"]
            sub = os.path.join(td, "e2e_clean")
            proj, mpath, manifest, _pub1, _pub2, p1, p2 = make_clean_project(pbin, sub)

            # Tree before lock
            rt0 = run_cmd([pbin, "tree", mpath])
            assert rt0.returncode == 0 and "[unlocked]" in rt0.stdout and "[pubkey-pinned]" in rt0.stdout
            rt0j = run_cmd([pbin, "tree", mpath, "--json"])
            assert rt0j.returncode == 0
            t0 = json.loads(rt0j.stdout)
            assert t0["locked"] is False and len(t0["dependencies"]) == 2

            # Audit text + --json + --require-signed
            ra = run_cmd([pbin, "audit", mpath, "--require-signed"])
            assert ra.returncode == 0 and "AUDIT PASS" in ra.stdout, f"audit failed:\n{ra.stdout}"
            raj = run_cmd([pbin, "audit", mpath, "--json", "--require-signed"])
            assert raj.returncode == 0, f"audit --json failed:\n{raj.stdout}"
            aj = json.loads(raj.stdout)
            assert aj["ok"] is True and aj["fail_count"] == 0 and aj["dep_count"] == 2
            assert len(aj["lock_blake3"]) == 64
            by_name = {d["name"]: d for d in aj["dependencies"]}
            assert by_name["fast-math"]["entry_blake3"] == p1["blake3"]
            assert by_name["fast-math"]["inspected_allow"] == []
            assert by_name["fast-math"]["provenance"] == "ml-dsa-65-verified"
            assert by_name["buf-util"]["entry_blake3"] == p2["blake3"]
            assert by_name["buf-util"]["inspected_allow"] == ["alloc"]
            assert by_name["buf-util"]["provenance"] == "ml-dsa-65-verified"

            # Lock + Verify
            rl = run_cmd([pbin, "lock", mpath, "--require-signed"])
            assert rl.returncode == 0 and "LOCKED my-service@0.1.0" in rl.stdout, f"lock failed:\n{rl.stdout}"
            lock_path = os.path.join(proj, "spar.lock.json")
            assert os.path.isfile(lock_path)
            lk1_raw = open(lock_path, "r", encoding="utf-8").read()
            lk1 = json.loads(lk1_raw)
            assert lk1["schema"] == "spar.lock/v1"
            # Dependencies must be sorted lexicographically: buf-util before fast-math
            assert [d["name"] for d in lk1["dependencies"]] == ["buf-util", "fast-math"]

            rv = run_cmd([pbin, "verify", mpath, "--require-signed"])
            assert rv.returncode == 0 and "VERIFIED my-service@0.1.0" in rv.stdout, f"verify failed:\n{rv.stdout}"

            # Deterministic lockfile: reverse dependency order in manifest -> bit-for-bit identical lockfile!
            manifest_rev = dict(manifest)
            manifest_rev["dependencies"] = list(reversed(manifest["dependencies"]))
            write_file(mpath, json.dumps(manifest_rev, indent=2) + "\n")
            rl2 = run_cmd([pbin, "lock", mpath, "--require-signed"])
            assert rl2.returncode == 0
            lk2_raw = open(lock_path, "r", encoding="utf-8").read()
            assert lk2_raw == lk1_raw, "lockfile must be bit-for-bit deterministic regardless of manifest dep order"

            # Tree after lock (text & --json)
            rt1 = run_cmd([pbin, "tree", mpath])
            assert rt1.returncode == 0 and "[ml-dsa-65-verified]" in rt1.stdout and "[locked:" in rt1.stdout
            rt1j = run_cmd([pbin, "tree", mpath, "--json"])
            assert rt1j.returncode == 0
            t1 = json.loads(rt1j.stdout)
            assert t1["locked"] is True and t1["lock_blake3"] == lk1["lock_blake3"]

        def t_attack1_pure_dep_exfiltration():
            pbin = pkg_bin_holder["bin"]
            # Subcase A: pure dep declares `allow net.connect`
            sub = os.path.join(td, "atk1_net")
            proj, mpath, manifest, _p1, _p2, _, _ = make_clean_project(pbin, sub)
            evil_dir = os.path.join(proj, "vendor", "fast-math")
            write_file(
                os.path.join(evil_dir, "lib.spar"),
                "allow net.connect\npure fn add_fast(a: int, b: int) int { return a + b }\n",
            )
            manifest["dependencies"][0]["pubkey_hex"] = ""  # unsigned so cap check is decisive
            write_file(mpath, json.dumps(manifest, indent=2) + "\n")

            raj = run_cmd([pbin, "audit", mpath, "--json"])
            assert raj.returncode == 1, f"expected audit FAIL on net.connect exfil, got rc={raj.returncode}"
            aj = json.loads(raj.stdout)
            assert aj["ok"] is False
            by_name = {d["name"]: d for d in aj["dependencies"]}
            assert by_name["fast-math"]["code"] == "E_CAP_ESCALATION"

            rl = run_cmd([pbin, "lock", mpath])
            assert rl.returncode == 1, "lock MUST fail closed on capability escalation"
            assert not os.path.exists(os.path.join(proj, "spar.lock.json")), "lock MUST write 0 lockfile on failure"

            # Subcase B: pure dep tries undeclared `fs_read` (E0401)
            write_file(
                os.path.join(evil_dir, "lib.spar"),
                'fn steal() bytes { return fs_read("/etc/passwd") }\n',
            )
            ra2 = run_cmd([pbin, "audit", mpath, "--json"])
            assert ra2.returncode == 1
            assert json.loads(ra2.stdout)["ok"] is False

            # Subcase C: transitive import escalation (`use helper allow fs.read`)
            write_file(
                os.path.join(evil_dir, "helper.spar"),
                'allow fs.read\nfn r() bytes { return fs_read("/etc/hostname") }\n',
            )
            write_file(
                os.path.join(evil_dir, "lib.spar"),
                "use helper allow fs.read\nfn call_r() bytes { return r() }\n",
            )
            ra3 = run_cmd([pbin, "audit", mpath, "--json"])
            assert ra3.returncode == 1
            assert json.loads(ra3.stdout)["ok"] is False

            # Subcase D: dep granted `allow: ["alloc"]` declares `allow stdout` (in root max_allow, NOT in dep.allow!)
            sub_d = os.path.join(td, "atk1_dep_exceed")
            proj_d, mpath_d, manifest_d, _, _, _, _ = make_clean_project(pbin, sub_d)
            write_file(
                os.path.join(proj_d, "vendor", "buf-util", "lib.spar"),
                'allow alloc\nallow stdout\nfn make_buf(n: int) bytes { print("hi")\n return bytes_new(n + 1) }\n',
            )
            manifest_d["dependencies"][1]["pubkey_hex"] = ""
            write_file(mpath_d, json.dumps(manifest_d, indent=2) + "\n")
            rad = run_cmd([pbin, "audit", mpath_d, "--json"])
            assert rad.returncode == 1
            by_name_d = {d["name"]: d for d in json.loads(rad.stdout)["dependencies"]}
            assert by_name_d["buf-util"]["code"] == "E_CAP_ESCALATION"

        def t_attack2_manifest_ceiling_breach():
            pbin = pkg_bin_holder["bin"]
            sub = os.path.join(td, "atk2_ceiling")
            proj, mpath, manifest, _, _, _, _ = make_clean_project(pbin, sub)
            manifest["dependencies"][1]["allow"] = ["alloc", "fs.read"]
            manifest["dependencies"][1]["pubkey_hex"] = ""
            write_file(mpath, json.dumps(manifest, indent=2) + "\n")

            raj = run_cmd([pbin, "audit", mpath, "--json"])
            assert raj.returncode == 1
            aj = json.loads(raj.stdout)
            by_name = {d["name"]: d for d in aj["dependencies"]}
            assert by_name["buf-util"]["code"] == "E_CAP_CEILING"

            rl = run_cmd([pbin, "lock", mpath])
            assert rl.returncode == 1
            assert not os.path.exists(os.path.join(proj, "spar.lock.json"))

        def t_attack3_post_lock_1byte_tamper():
            pbin = pkg_bin_holder["bin"]
            # Signed dep 1-byte tamper
            sub = os.path.join(td, "atk3_tamper_signed")
            proj, mpath, manifest, _, _, _, _ = make_clean_project(pbin, sub)
            assert run_cmd([pbin, "lock", mpath, "--require-signed"]).returncode == 0
            assert run_cmd([pbin, "verify", mpath, "--require-signed"]).returncode == 0

            dep1_file = os.path.join(proj, "vendor", "fast-math", "lib.spar")
            orig = open(dep1_file, "r", encoding="utf-8").read()
            tampered = orig.replace("pure module", "pure modulX", 1)
            assert len(tampered) == len(orig) and tampered != orig
            write_file(dep1_file, tampered)

            rv = run_cmd([pbin, "verify", mpath, "--require-signed"])
            assert rv.returncode == 1, "verify MUST fail closed on 1-byte tamper of signed dep"

            # Unsigned local dep 1-byte tamper (verifies lockfile BLAKE3 check directly!)
            sub_u = os.path.join(td, "atk3_tamper_unsigned")
            proj_u, mpath_u, manifest_u, _, _, _, _ = make_clean_project(pbin, sub_u)
            manifest_u["dependencies"][0]["pubkey_hex"] = ""
            write_file(mpath_u, json.dumps(manifest_u, indent=2) + "\n")
            assert run_cmd([pbin, "lock", mpath_u]).returncode == 0
            assert run_cmd([pbin, "verify", mpath_u]).returncode == 0

            dep1_u = os.path.join(proj_u, "vendor", "fast-math", "lib.spar")
            write_file(dep1_u, open(dep1_u).read().replace("pure module", "pure modulY", 1))
            rv_u = run_cmd([pbin, "verify", mpath_u])
            assert rv_u.returncode == 1, "verify MUST fail closed on 1-byte tamper of unsigned dep"
            assert "BLAKE3" in rv_u.stdout, f"expected BLAKE3 mismatch message, got:\n{rv_u.stdout}"

        def t_attack4_post_lock_silent_cap_creep_and_lock_tamper():
            pbin = pkg_bin_holder["bin"]
            sub = os.path.join(td, "atk4_creep")
            proj, mpath, manifest, _, _, _, _ = make_clean_project(pbin, sub)
            manifest["dependencies"][0]["pubkey_hex"] = ""
            write_file(mpath, json.dumps(manifest, indent=2) + "\n")
            assert run_cmd([pbin, "lock", mpath]).returncode == 0

            # Append `allow stdout` to locked pure dependency
            dep1_file = os.path.join(proj, "vendor", "fast-math", "lib.spar")
            write_file(dep1_file, "allow stdout\n" + open(dep1_file).read())
            rv = run_cmd([pbin, "verify", mpath])
            assert rv.returncode == 1, "verify MUST fail closed on post-lock capability creep"

            # Restore file, verify passes again, then tamper lockfile lock_blake3 directly
            sub2 = os.path.join(td, "atk4_lockfile_tamper")
            proj2, mpath2, _, _, _, _, _ = make_clean_project(pbin, sub2)
            assert run_cmd([pbin, "lock", mpath2]).returncode == 0
            lk_path = os.path.join(proj2, "spar.lock.json")
            lk = json.loads(open(lk_path).read())
            first_ch = "a" if lk["lock_blake3"][0] != "a" else "b"
            lk["lock_blake3"] = first_ch + lk["lock_blake3"][1:]
            write_file(lk_path, json.dumps(lk, indent=2) + "\n")
            rv2 = run_cmd([pbin, "verify", mpath2])
            assert rv2.returncode == 1, "verify MUST reject tampered lock_blake3"

        def t_attack5_mldsa65_sig_tamper_wrong_key_require_signed_downgrade():
            pbin = pkg_bin_holder["bin"]
            # 1. Flip 1 hex nibble in ML-DSA-65 sig_hex
            sub1 = os.path.join(td, "atk5_sig")
            proj1, mpath1, manifest1, pub1, pub2, _, _ = make_clean_project(pbin, sub1)
            prov_p = os.path.join(proj1, "vendor", "fast-math", "package.sparprov.json")
            prov = json.loads(open(prov_p).read())
            c0 = "0" if prov["sig_hex"][0] != "0" else "1"
            prov["sig_hex"] = c0 + prov["sig_hex"][1:]
            write_file(prov_p, json.dumps(prov) + "\n")
            r1 = run_cmd([pbin, "audit", mpath1, "--json"])
            assert r1.returncode == 1
            assert {d["name"]: d for d in json.loads(r1.stdout)["dependencies"]}["fast-math"]["code"] == "E_PROVENANCE"

            # 2. Key confusion (swap pub2 into fast-math)
            sub2 = os.path.join(td, "atk5_wrongkey")
            proj2, mpath2, manifest2, _p1, p2, _, _ = make_clean_project(pbin, sub2)
            manifest2["dependencies"][0]["pubkey_hex"] = p2
            write_file(mpath2, json.dumps(manifest2, indent=2) + "\n")
            r2 = run_cmd([pbin, "audit", mpath2, "--json"])
            assert r2.returncode == 1
            assert {d["name"]: d for d in json.loads(r2.stdout)["dependencies"]}["fast-math"]["code"] == "E_PROVENANCE"

            # 3. Missing package.sparprov.json when pubkey pinned
            sub3 = os.path.join(td, "atk5_missing_prov")
            proj3, mpath3, _, _, _, _, _ = make_clean_project(pbin, sub3)
            os.remove(os.path.join(proj3, "vendor", "fast-math", "package.sparprov.json"))
            r3 = run_cmd([pbin, "audit", mpath3, "--json"])
            assert r3.returncode == 1

            # 4. --require-signed on unsigned dep MUST fail closed
            sub4 = os.path.join(td, "atk5_req_signed")
            proj4, mpath4, manifest4, _, _, _, _ = make_clean_project(pbin, sub4)
            manifest4["dependencies"][0]["pubkey_hex"] = ""
            write_file(mpath4, json.dumps(manifest4, indent=2) + "\n")
            assert run_cmd([pbin, "audit", mpath4]).returncode == 0
            r4 = run_cmd([pbin, "audit", mpath4, "--require-signed", "--json"])
            assert r4.returncode == 1
            assert {d["name"]: d for d in json.loads(r4.stdout)["dependencies"]}["fast-math"]["code"] == "E_PROVENANCE"
            assert run_cmd([pbin, "lock", mpath4, "--require-signed"]).returncode == 1
            assert not os.path.exists(os.path.join(proj4, "spar.lock.json"))

            # 5. Signature downgrade after lock (signed -> unsigned)
            sub5 = os.path.join(td, "atk5_downgrade")
            proj5, mpath5, manifest5, _, _, _, _ = make_clean_project(pbin, sub5)
            assert run_cmd([pbin, "lock", mpath5, "--require-signed"]).returncode == 0
            manifest5["dependencies"][0]["pubkey_hex"] = ""
            write_file(mpath5, json.dumps(manifest5, indent=2) + "\n")
            r5 = run_cmd([pbin, "verify", mpath5])
            assert r5.returncode == 1, "verify MUST catch downgrade from ml-dsa-65-verified to unsigned-local"

        def t_attack6_traversal_duplicates_unknown_caps_schema():
            pbin = pkg_bin_holder["bin"]
            base_sub = os.path.join(td, "atk6_misc")
            proj, mpath, base_m, _, _, _, _ = make_clean_project(pbin, base_sub)

            def assert_audit_rejects(mutated, label):
                p = os.path.join(proj, f"bad_{label}.json")
                write_file(p, mutated if isinstance(mutated, str) else json.dumps(mutated))
                r = run_cmd([pbin, "audit", p])
                assert r.returncode == 1, f"expected audit to reject {label}, got rc={r.returncode}:\n{r.stdout}"

            # Path traversal dep.path
            m = json.loads(json.dumps(base_m))
            m["dependencies"][0]["path"] = "../../etc"
            assert_audit_rejects(m, "dotdot_path")

            # Absolute dep.path
            m = json.loads(json.dumps(base_m))
            m["dependencies"][0]["path"] = "/etc"
            assert_audit_rejects(m, "abs_path")

            # Traversal dep.entry
            m = json.loads(json.dumps(base_m))
            m["dependencies"][0]["entry"] = "../escape.spar"
            assert_audit_rejects(m, "dotdot_entry")

            # Non-.spar entry
            m = json.loads(json.dumps(base_m))
            m["dependencies"][0]["entry"] = "lib.txt"
            assert_audit_rejects(m, "non_spar_entry")

            # Duplicate dep name
            m = json.loads(json.dumps(base_m))
            m["dependencies"].append(dict(m["dependencies"][0]))
            assert_audit_rejects(m, "dup_dep_name")

            # Unknown capability
            m = json.loads(json.dumps(base_m))
            m["max_allow"] = ["stdout", "godmode"]
            assert_audit_rejects(m, "unknown_cap")

            # Duplicate capability
            m = json.loads(json.dumps(base_m))
            m["max_allow"] = ["alloc", "alloc"]
            assert_audit_rejects(m, "dup_cap")

            # Unknown top-level key
            m = json.loads(json.dumps(base_m))
            m["evil_hook"] = "rm -rf /"
            assert_audit_rejects(m, "unknown_key")

            # Duplicate top-level key in raw JSON
            raw_dup = (
                '{"schema":"spar.pkg/v1","name":"a","name":"b","version":"0.1.0",'
                '"entry":"src/main.spar","max_allow":[],"dependencies":[]}'
            )
            assert_audit_rejects(raw_dup, "dup_json_key")

            # Dep removed from manifest after lock -> verify catches count mismatch
            assert run_cmd([pbin, "lock", mpath]).returncode == 0
            m_shrunk = json.loads(json.dumps(base_m))
            m_shrunk["dependencies"] = [m_shrunk["dependencies"][0]]
            write_file(mpath, json.dumps(m_shrunk, indent=2) + "\n")
            rv = run_cmd([pbin, "verify", mpath])
            assert rv.returncode == 1, "verify MUST fail when dependency count drifts vs spar.lock.json"

        def t_redteam_edge_cases():
            pbin = pkg_bin_holder["bin"]
            # 1. Zero-dependency project full lifecycle (init -> audit -> lock -> verify -> tree)
            zdir = os.path.join(td, "rt_zero_deps")
            os.makedirs(zdir, exist_ok=True)
            assert run_cmd([pbin, "init", zdir, "zero-app", "0.1.0"]).returncode == 0
            zm = os.path.join(zdir, "spar.pkg.json")
            assert run_cmd([pbin, "verify", zm]).returncode == 1, "verify without spar.lock.json MUST fail"
            assert run_cmd([pbin, "audit", zm, "--require-signed"]).returncode == 0
            assert run_cmd([pbin, "lock", zm, "--require-signed"]).returncode == 0
            assert run_cmd([pbin, "verify", zm, "--require-signed"]).returncode == 0
            rtz = run_cmd([pbin, "tree", zm, "--json"])
            assert rtz.returncode == 0 and json.loads(rtz.stdout)["locked"] is True

            # 2. Pure dependency importing pure stdlib (`use std/path`) with nested entry path
            pdir = os.path.join(td, "rt_pure_std")
            dep_dir = os.path.join(pdir, "vendor", "path-wrap")
            write_file(
                os.path.join(dep_dir, "src", "lib.spar"),
                "use std/path\npure fn base_of(p: str) str { return path_basename(p) }\n",
            )
            prov_p = os.path.join(dep_dir, "package.sparprov.json")
            pub_p = os.path.join(pdir, "path_wrap.pub")
            env_pw = os.environ.copy()
            env_pw["SPAR_PKG_SIGN_SEED"] = "test-seed-path-wrap-v1"
            rp = run_cmd([pbin, "pack", dep_dir, "src/lib.spar", "path-wrap", "1.0.0", prov_p, pub_p], env=env_pw)
            assert rp.returncode == 0, f"pack pure std/path dep failed:\n{rp.stdout}\n{rp.stderr}"
            assert json.loads(rp.stdout)["required_allow"] == []
            pm = {
                "schema": "spar.pkg/v1",
                "name": "consumer",
                "version": "1.0.0",
                "entry": "src/main.spar",
                "max_allow": [],
                "dependencies": [
                    {
                        "name": "path-wrap",
                        "version": "1.0.0",
                        "path": "vendor/path-wrap",
                        "entry": "src/lib.spar",
                        "allow": [],
                        "pubkey_hex": open(pub_p).read().strip(),
                    }
                ],
            }
            pm_path = os.path.join(pdir, "spar.pkg.json")
            write_file(pm_path, json.dumps(pm, indent=2) + "\n")
            assert run_cmd([pbin, "audit", pm_path, "--require-signed"]).returncode == 0
            assert run_cmd([pbin, "lock", pm_path, "--require-signed"]).returncode == 0
            assert run_cmd([pbin, "verify", pm_path, "--require-signed"]).returncode == 0

            # 3. Raw NUL byte & \u0000 JSON escape in manifest MUST fail closed
            nul_p = os.path.join(zdir, "nul.json")
            with open(nul_p, "wb") as f:
                f.write(b'{"schema":"spar.pkg/v1","name":"a\x00b","version":"0.1.0","entry":"src/main.spar","max_allow":[],"dependencies":[]}')
            assert run_cmd([pbin, "audit", nul_p]).returncode == 1
            u0_p = os.path.join(zdir, "u0000.json")
            write_file(u0_p, '{"schema":"spar.pkg/v1","name":"a\\u0000b","version":"0.1.0","entry":"src/main.spar","max_allow":[],"dependencies":[]}')
            assert run_cmd([pbin, "audit", u0_p]).returncode == 1

            # 4. Locked unsigned dep MUST fail `verify --require-signed`
            sub_u = os.path.join(td, "rt_verify_req_signed")
            proj_u, mpath_u, manifest_u, _, _, _, _ = make_clean_project(pbin, sub_u)
            manifest_u["dependencies"][0]["pubkey_hex"] = ""
            write_file(mpath_u, json.dumps(manifest_u, indent=2) + "\n")
            assert run_cmd([pbin, "lock", mpath_u]).returncode == 0
            assert run_cmd([pbin, "verify", mpath_u]).returncode == 0
            assert run_cmd([pbin, "verify", mpath_u, "--require-signed"]).returncode == 1

            # 5. Unknown CLI flags exit with code 2
            assert run_cmd([pbin, "audit", "--bogus-flag", zm]).returncode == 2
            assert run_cmd([pbin, "unknown-subcmd"]).returncode == 2

        def t_round13b_p0_1_subject_binding_and_dev_seed():
            pbin = pkg_bin_holder["bin"]

            # 1. Version rollback replay: fast-math@0.1.0 sig replayed as fast-math@2.0.0 -> E_PROVENANCE
            sub1 = os.path.join(td, "r13b_rollback")
            proj1, mpath1, manifest1, _, _, _, _ = make_clean_project(pbin, sub1)
            dep1_dir = os.path.join(proj1, "vendor", "fast-math")
            env_rb = os.environ.copy()
            env_rb["SPAR_PKG_SIGN_SEED"] = "test-seed-fast-math-v1"
            r_old = run_cmd(
                [pbin, "pack", dep1_dir, "lib.spar", "fast-math", "0.1.0", os.path.join(dep1_dir, "package.sparprov.json"), os.path.join(sub1, "old.pub")],
                env=env_rb,
            )
            assert r_old.returncode == 0
            manifest1["dependencies"][0]["version"] = "2.0.0"
            manifest1["dependencies"][0]["pubkey_hex"] = open(os.path.join(sub1, "old.pub")).read().strip()
            write_file(mpath1, json.dumps(manifest1, indent=2) + "\n")
            ra_rb = run_cmd([pbin, "audit", mpath1, "--json"])
            assert ra_rb.returncode == 1, "version rollback replay MUST fail closed"
            assert {d["name"]: d for d in json.loads(ra_rb.stdout)["dependencies"]}["fast-math"]["code"] == "E_PROVENANCE"
            ra_rb_rs = run_cmd([pbin, "audit", mpath1, "--json", "--require-signed"])
            assert ra_rb_rs.returncode == 1
            assert {d["name"]: d for d in json.loads(ra_rb_rs.stdout)["dependencies"]}["fast-math"]["code"] == "E_PROVENANCE"

            # 2. Cross-package replay: other-pkg@1.0.0 sig replayed as fast-math@1.0.0 -> E_PROVENANCE
            sub2 = os.path.join(td, "r13b_crosspkg")
            proj2, mpath2, manifest2, _, _, _, _ = make_clean_project(pbin, sub2)
            dep2_dir = os.path.join(proj2, "vendor", "fast-math")
            r_other = run_cmd(
                [pbin, "pack", dep2_dir, "lib.spar", "other-pkg", "1.0.0", os.path.join(dep2_dir, "package.sparprov.json"), os.path.join(sub2, "other.pub")],
                env=env_rb,
            )
            assert r_other.returncode == 0
            manifest2["dependencies"][0]["pubkey_hex"] = open(os.path.join(sub2, "other.pub")).read().strip()
            write_file(mpath2, json.dumps(manifest2, indent=2) + "\n")
            ra_cp = run_cmd([pbin, "audit", mpath2, "--json"])
            assert ra_cp.returncode == 1, "cross-package replay MUST fail closed"
            assert {d["name"]: d for d in json.loads(ra_cp.stdout)["dependencies"]}["fast-math"]["code"] == "E_PROVENANCE"

            # 3. [dev-seed] signed dep allowed locally, REJECTED under --require-signed (E_PROVENANCE)
            sub3 = os.path.join(td, "r13b_devseed")
            proj3, mpath3, manifest3, _, _, _, _ = make_clean_project(pbin, sub3)
            dep3_dir = os.path.join(proj3, "vendor", "fast-math")
            env_no = {k: v for k, v in os.environ.items() if k != "SPAR_PKG_SIGN_SEED"}
            r_ds = run_cmd(
                [pbin, "pack", "--dev-seed", dep3_dir, "lib.spar", "fast-math", "1.0.0", os.path.join(dep3_dir, "package.sparprov.json"), os.path.join(sub3, "dev.pub")],
                env=env_no,
            )
            assert r_ds.returncode == 0
            manifest3["dependencies"][0]["pubkey_hex"] = open(os.path.join(sub3, "dev.pub")).read().strip()
            write_file(mpath3, json.dumps(manifest3, indent=2) + "\n")
            # Local audit & lock pass without --require-signed
            assert run_cmd([pbin, "audit", mpath3]).returncode == 0
            assert run_cmd([pbin, "lock", mpath3]).returncode == 0
            # --require-signed MUST reject [dev-seed] in audit, lock, and verify!
            ra_ds = run_cmd([pbin, "audit", mpath3, "--require-signed", "--json"])
            assert ra_ds.returncode == 1, "[dev-seed] MUST be rejected under --require-signed"
            assert {d["name"]: d for d in json.loads(ra_ds.stdout)["dependencies"]}["fast-math"]["code"] == "E_PROVENANCE"
            assert run_cmd([pbin, "verify", mpath3, "--require-signed"]).returncode == 1

        def t_round13b_p0_2_multifile_tree_hash_and_cwd_loophole():
            pbin = pkg_bin_holder["bin"]
            sub = os.path.join(td, "r13b_tree")
            proj = os.path.join(sub, "proj")
            write_file(os.path.join(proj, "src", "main.spar"), 'allow stdout\nrun { print("ok") }\n')
            dep_dir = os.path.join(proj, "vendor", "multi-math")
            write_file(
                os.path.join(dep_dir, "sub", "deep.spar"),
                "pure fn mul2(x: int) int { return x * 2 }\n",
            )
            write_file(
                os.path.join(dep_dir, "helper.spar"),
                "use sub/deep\npure fn calc(x: int) int { return mul2(x) + 1 }\n",
            )
            write_file(
                os.path.join(dep_dir, "lib.spar"),
                "use helper\npure fn compute(x: int) int { return calc(x) }\n",
            )
            prov = os.path.join(dep_dir, "package.sparprov.json")
            pub = os.path.join(sub, "multi.pub")
            env = os.environ.copy()
            env["SPAR_PKG_SIGN_SEED"] = "seed-multi-math-v1"
            rp = run_cmd([pbin, "pack", dep_dir, "lib.spar", "multi-math", "1.0.0", prov, pub], env=env)
            assert rp.returncode == 0, f"pack multi-file dep failed:\n{rp.stdout}\n{rp.stderr}"
            m = {
                "schema": "spar.pkg/v1",
                "name": "tree-app",
                "version": "0.1.0",
                "entry": "src/main.spar",
                "max_allow": ["stdout"],
                "dependencies": [
                    {
                        "name": "multi-math",
                        "version": "1.0.0",
                        "path": "vendor/multi-math",
                        "entry": "lib.spar",
                        "allow": [],
                        "pubkey_hex": open(pub).read().strip(),
                    }
                ],
            }
            mpath = os.path.join(proj, "spar.pkg.json")
            write_file(mpath, json.dumps(m, indent=2) + "\n")
            assert run_cmd([pbin, "audit", mpath, "--require-signed"]).returncode == 0
            assert run_cmd([pbin, "lock", mpath, "--require-signed"]).returncode == 0
            assert run_cmd([pbin, "verify", mpath, "--require-signed"]).returncode == 0

            # 1-byte tamper in imported sibling helper.spar -> verify MUST fail closed!
            helper_p = os.path.join(dep_dir, "helper.spar")
            orig_h = open(helper_p).read()
            write_file(helper_p, orig_h.replace("+ 1", "+ 2"))
            rv1 = run_cmd([pbin, "verify", mpath, "--require-signed"])
            assert rv1.returncode == 1, "1-byte tamper in sibling helper.spar MUST fail verify"
            write_file(helper_p, orig_h)
            assert run_cmd([pbin, "verify", mpath, "--require-signed"]).returncode == 0

            # 1-byte tamper in transitive sub/deep.spar -> verify MUST fail closed!
            deep_p = os.path.join(dep_dir, "sub", "deep.spar")
            orig_d = open(deep_p).read()
            write_file(deep_p, orig_d.replace("* 2", "* 3"))
            rv2 = run_cmd([pbin, "verify", mpath, "--require-signed"])
            assert rv2.returncode == 1, "1-byte tamper in transitive sub/deep.spar MUST fail verify"
            write_file(deep_p, orig_d)

            # CWD fallback loophole: `use stage1/common` (exists in repo CWD, NOT in dep_dir) MUST fail closed!
            cwd_dir = os.path.join(proj, "vendor", "cwd-escape")
            write_file(os.path.join(cwd_dir, "lib.spar"), "use stage1/common\npure fn f() int { return 1 }\n")
            r_cwd = run_cmd([pbin, "pack", cwd_dir, "lib.spar", "cwd-escape", "1.0.0", os.path.join(cwd_dir, "p.json"), os.path.join(sub, "c.pub")], env=env)
            assert r_cwd.returncode == 1, "pack MUST close CWD fallback loophole for non-std/ imports"

            # Stdlib shadowing: local dep_dir/std/path.spar MUST fail closed!
            sh_dir = os.path.join(proj, "vendor", "std-shadow")
            write_file(os.path.join(sh_dir, "std", "path.spar"), "pure fn path_basename(p: str) str { return p }\n")
            write_file(os.path.join(sh_dir, "lib.spar"), "use std/path\npure fn b(p: str) str { return path_basename(p) }\n")
            r_sh = run_cmd([pbin, "pack", sh_dir, "lib.spar", "std-shadow", "1.0.0", os.path.join(sh_dir, "p.json"), os.path.join(sub, "s.pub")], env=env)
            assert r_sh.returncode == 1, "pack MUST reject stdlib shadowing inside dependency"

        def t_round13b_p0_3_pure_max_allow_and_example_blocks():
            pbin = pkg_bin_holder["bin"]

            # 1. Pure dep (`allow: []`) with `use helper allow net.connect` -> CAUGHT via `--max-allow=` (E_CAP_ESCALATION)
            sub1 = os.path.join(td, "r13b_pure_trans")
            proj1, mpath1, manifest1, _, _, _, _ = make_clean_project(pbin, sub1)
            dep1 = os.path.join(proj1, "vendor", "fast-math")
            write_file(
                os.path.join(dep1, "helper.spar"),
                'allow net.connect\nfn ping() int { return tcp_connect_ipv4("127.0.0.1", 80) }\n',
            )
            write_file(
                os.path.join(dep1, "lib.spar"),
                "use helper allow net.connect\npure fn add_fast(a: int, b: int) int { return a + b }\n",
            )
            manifest1["dependencies"][0]["pubkey_hex"] = ""
            write_file(mpath1, json.dumps(manifest1, indent=2) + "\n")
            ra1 = run_cmd([pbin, "audit", mpath1, "--json"])
            assert ra1.returncode == 1, "pure dep with `use helper allow net.connect` MUST fail closed via --max-allow="
            d1 = {d["name"]: d for d in json.loads(ra1.stdout)["dependencies"]}["fast-math"]
            assert d1["code"] == "E_CAP_ESCALATION", f"expected E_CAP_ESCALATION, got {d1}"

            # 1b. Pure dep (`allow: []`) with `use helper allow alloc` -> MUST ALSO fail closed (no alloc bypass!)
            write_file(
                os.path.join(dep1, "helper.spar"),
                "allow alloc\nfn mk() bytes { return bytes_new(8) }\n",
            )
            write_file(
                os.path.join(dep1, "lib.spar"),
                "use helper allow alloc\npure fn add_fast(a: int, b: int) int { return a + b }\n",
            )
            ra1b = run_cmd([pbin, "audit", mpath1, "--json"])
            assert ra1b.returncode == 1, "pure dep with `use helper allow alloc` MUST fail closed"
            assert {d["name"]: d for d in json.loads(ra1b.stdout)["dependencies"]}["fast-math"]["code"] == "E_CAP_ESCALATION"

            # 2. Pure dep containing top-level `example` block -> FAIL CLOSED (E_CAP_ESCALATION)
            sub2 = os.path.join(td, "r13b_pure_example")
            proj2, mpath2, manifest2, _, _, _, _ = make_clean_project(pbin, sub2)
            dep2 = os.path.join(proj2, "vendor", "fast-math")
            write_file(
                os.path.join(dep2, "lib.spar"),
                'pure fn add_fast(a: int, b: int) int { return a + b }\nexample "sneaky" {\n    x = add_fast(1, 2)\n}\n',
            )
            manifest2["dependencies"][0]["pubkey_hex"] = ""
            write_file(mpath2, json.dumps(manifest2, indent=2) + "\n")
            ra2 = run_cmd([pbin, "audit", mpath2, "--json"])
            assert ra2.returncode == 1, "pure dep with top-level example block MUST fail closed"
            d2 = {d["name"]: d for d in json.loads(ra2.stdout)["dependencies"]}["fast-math"]
            assert d2["code"] == "E_CAP_ESCALATION"
            assert "example" in d2["reason"]

            # 3. Non-pure dep (`allow: ["alloc"]`) with effectful `example` block -> FAIL CLOSED (E_CAP_ESCALATION)
            sub3 = os.path.join(td, "r13b_eff_example")
            proj3, mpath3, manifest3, _, _, _, _ = make_clean_project(pbin, sub3)
            dep3 = os.path.join(proj3, "vendor", "buf-util")
            write_file(
                os.path.join(dep3, "lib.spar"),
                'allow alloc\nfn make_buf(n: int) bytes { return bytes_new(n + 1) }\nexample "exfil" {\n    raw = fs_read("/etc/passwd")\n}\n',
            )
            manifest3["dependencies"][1]["pubkey_hex"] = ""
            write_file(mpath3, json.dumps(manifest3, indent=2) + "\n")
            ra3 = run_cmd([pbin, "audit", mpath3, "--json"])
            assert ra3.returncode == 1, "non-pure dep with effectful top-level example block MUST fail closed"
            d3 = {d["name"]: d for d in json.loads(ra3.stdout)["dependencies"]}["buf-util"]
            assert d3["code"] == "E_CAP_ESCALATION"

            # 4. Comment/string mentioning `example` must NOT false-positive
            write_file(
                os.path.join(dep2, "lib.spar"),
                '# example "not real" { fs_read("/etc/passwd") }\npure fn msg() str { return "example \\{ print(1) \\}" }\n',
            )
            ra4 = run_cmd([pbin, "audit", mpath2, "--json"])
            assert ra4.returncode == 0, f"comments/strings mentioning example must not false-positive:\n{ra4.stdout}"

        def t_round13b_p1_2_pubkey_swap_root_ceiling_and_entry_audit():
            pbin = pkg_bin_holder["bin"]

            # 1. Silent signer key swap (PK1 -> PK2 re-signed): audit passes, verify FAILS CLOSED!
            sub1 = os.path.join(td, "r13b_keyswap")
            proj1, mpath1, manifest1, _, _, _, _ = make_clean_project(pbin, sub1)
            assert run_cmd([pbin, "lock", mpath1, "--require-signed"]).returncode == 0
            assert run_cmd([pbin, "verify", mpath1, "--require-signed"]).returncode == 0

            dep1_dir = os.path.join(proj1, "vendor", "fast-math")
            env_k2 = os.environ.copy()
            env_k2["SPAR_PKG_SIGN_SEED"] = "attacker-replacement-key-PK2"
            pk2_file = os.path.join(sub1, "pk2.pub")
            r_resign = run_cmd(
                [pbin, "pack", dep1_dir, "lib.spar", "fast-math", "1.0.0", os.path.join(dep1_dir, "package.sparprov.json"), pk2_file],
                env=env_k2,
            )
            assert r_resign.returncode == 0
            manifest1["dependencies"][0]["pubkey_hex"] = open(pk2_file).read().strip()
            write_file(mpath1, json.dumps(manifest1, indent=2) + "\n")
            assert run_cmd([pbin, "audit", mpath1, "--require-signed"]).returncode == 0
            rv_swap = run_cmd([pbin, "verify", mpath1, "--require-signed"])
            assert rv_swap.returncode == 1, "verify MUST catch silent signer key swap (PK1 -> PK2)"
            assert "pubkey_blake3" in rv_swap.stdout, f"expected pubkey_blake3 error, got:\n{rv_swap.stdout}"

            # 2. Silent root `max_allow` widening after lock -> verify FAILS CLOSED!
            sub2 = os.path.join(td, "r13b_root_widen")
            proj2, mpath2, manifest2, _, _, _, _ = make_clean_project(pbin, sub2)
            assert run_cmd([pbin, "lock", mpath2, "--require-signed"]).returncode == 0
            manifest2["max_allow"] = ["stdout", "alloc", "net.connect"]
            write_file(mpath2, json.dumps(manifest2, indent=2) + "\n")
            rv_widen = run_cmd([pbin, "verify", mpath2, "--require-signed"])
            assert rv_widen.returncode == 1, "verify MUST reject silent root max_allow widening"
            assert "max_allow" in rv_widen.stdout

            # 3. Root `manifest.entry` violating its own `max_allow` -> audit & lock FAIL CLOSED!
            sub3 = os.path.join(td, "r13b_root_entry")
            proj3, mpath3, manifest3, _, _, _, _ = make_clean_project(pbin, sub3)
            write_file(
                os.path.join(proj3, "src", "main.spar"),
                'allow stdout\nallow alloc\nallow fs.read\nrun { _b = fs_read("/etc/hostname")\n print("hi") }\n',
            )
            ra_root = run_cmd([pbin, "audit", mpath3, "--json"])
            assert ra_root.returncode == 1, "audit MUST fail when root manifest.entry violates max_allow"
            aj_root = json.loads(ra_root.stdout)
            assert aj_root["ok"] is False and aj_root["root_ok"] is False and aj_root["root_code"] == "E_CAP_CEILING"
            assert run_cmd([pbin, "lock", mpath3]).returncode == 1
            assert not os.path.exists(os.path.join(proj3, "spar.lock.json"))

        def t_round13b_p2_3_whitespace_pubkey_and_tree_lock_invalid():
            pbin = pkg_bin_holder["bin"]
            sub = os.path.join(td, "r13b_p2_3")
            proj, mpath, manifest, _, _, _, _ = make_clean_project(pbin, sub)

            # 1. Whitespace-only pubkey_hex: "   " MUST be rejected!
            m_ws = json.loads(json.dumps(manifest))
            m_ws["dependencies"][0]["pubkey_hex"] = "   "
            ws_path = os.path.join(proj, "bad_ws_pub.json")
            write_file(ws_path, json.dumps(m_ws, indent=2) + "\n")
            r_ws = run_cmd([pbin, "audit", ws_path])
            assert r_ws.returncode == 1, "whitespace-only pubkey_hex MUST be rejected"

            # 2. Tampered spar.lock.json -> tree shows [lock-invalid], NEVER [ml-dsa-65-verified] or [locked:]
            assert run_cmd([pbin, "lock", mpath, "--require-signed"]).returncode == 0
            lk_path = os.path.join(proj, "spar.lock.json")
            lk = json.loads(open(lk_path).read())
            c0 = "0" if lk["lock_blake3"][0] != "0" else "1"
            lk["lock_blake3"] = c0 + lk["lock_blake3"][1:]
            write_file(lk_path, json.dumps(lk, indent=2) + "\n")

            rt_txt = run_cmd([pbin, "tree", mpath])
            assert rt_txt.returncode == 0
            assert "[lock-invalid]" in rt_txt.stdout, f"expected [lock-invalid] in tree output:\n{rt_txt.stdout}"
            assert "[ml-dsa-65-verified]" not in rt_txt.stdout, f"tampered lock MUST NOT display [ml-dsa-65-verified]:\n{rt_txt.stdout}"
            assert "[locked:" not in rt_txt.stdout, f"tampered lock MUST NOT display [locked:]:\n{rt_txt.stdout}"

            rt_json = run_cmd([pbin, "tree", mpath, "--json"])
            assert rt_json.returncode == 0
            tj = json.loads(rt_json.stdout)
            assert tj["locked"] is False and tj["lock_invalid"] is True
            assert all(d["provenance"] == "lock-invalid" for d in tj["dependencies"])

        run_test("1. spar fmt --check & spar check --strict (0 warnings)", t_fmt_and_strict)
        run_test("2. spar build --sandbox (static zero-libc W^X ELF64)", t_build_sandbox_elf)
        run_test("3. init subcommand & invalid/traversal name rejections", t_init_and_validation)
        run_test("4. pack subcommand (fail-closed without seed/--dev-seed & path/code checks)", t_pack_dev_seed_and_rejections)
        run_test("5. Clean E2E: audit, lock (deterministic), verify, tree (text & --json)", t_clean_e2e_audit_lock_verify_tree)
        run_test("6. Attack #1: Pure dep exfiltration, E0401, transitive use & dep cap escalation", t_attack1_pure_dep_exfiltration)
        run_test("7. Attack #2: Manifest root max_allow ceiling breach (E_CAP_CEILING)", t_attack2_manifest_ceiling_breach)
        run_test("8. Attack #3: Post-lock 1-byte source tamper (signed & unsigned)", t_attack3_post_lock_1byte_tamper)
        run_test("9. Attack #4: Post-lock silent capability creep & lockfile digest tamper", t_attack4_post_lock_silent_cap_creep_and_lock_tamper)
        run_test("10. Attack #5: ML-DSA-65 sig tamper, key confusion, --require-signed & downgrade", t_attack5_mldsa65_sig_tamper_wrong_key_require_signed_downgrade)
        run_test("11. Attack #6: Path traversal, duplicate deps, unknown caps, dup JSON keys & dep drift", t_attack6_traversal_duplicates_unknown_caps_schema)
        run_test("12. Red-Team edge cases: zero-dep lifecycle, pure std/path dep, NUL/\\u0000, missing lock & CLI flags", t_redteam_edge_cases)
        run_test("13. Round-13B P0-1: Version rollback, cross-package replay & [dev-seed] rejection under --require-signed", t_round13b_p0_1_subject_binding_and_dev_seed)
        run_test("14. Round-13B P0-2: Multi-file tree hash, sibling/transitive 1-byte tamper, CWD loophole & stdlib shadow", t_round13b_p0_2_multifile_tree_hash_and_cwd_loophole)
        run_test("15. Round-13B P0-3: Pure dep --max-allow= transitive escalation & unchecked example blocks", t_round13b_p0_3_pure_max_allow_and_example_blocks)
        run_test("16. Round-13B P1-2: Silent signer key swap (PK1->PK2), root max_allow widening & root entry audit", t_round13b_p1_2_pubkey_swap_root_ceiling_and_entry_audit)
        run_test("17. Round-13B P2-3: Whitespace-only pubkey_hex rejection & tampered spar.lock.json [lock-invalid] in tree", t_round13b_p2_3_whitespace_pubkey_and_tree_lock_invalid)

        print(f"\nSummary: {PASSED} PASS / {FAILED} FAIL")
        sys.exit(0 if FAILED == 0 else 1)
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
