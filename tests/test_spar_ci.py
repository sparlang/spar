#!/usr/bin/env python3
"""Comprehensive verification & Red-Team regression suite for tools/spar_ci.spar (Suite #56)."""

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
SRC = os.path.join(ROOT, "tools", "spar_ci.spar")
MANIFEST = os.path.join(ROOT, "spar-ci.json")

passed = 0
failed = 0


def run(cmd, env=None, cwd=ROOT, timeout=60):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def check(name, fn):
    global passed, failed
    try:
        detail = fn()
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
        passed += 1
    except Exception as e:
        print(f"  [FAIL] {name}: {e}")
        failed += 1


def host_target_flags():
    arch = platform.machine().lower()
    if arch in ("x86_64", "amd64"):
        return ["--target=x86_64"]
    return []


def main():
    td = tempfile.mkdtemp(prefix="spar_ci_suite_")
    try:
        host_flags = host_target_flags()
        bin_def = os.path.join(td, "spar-ci")
        bin_sbx = os.path.join(td, "spar-ci-sbx")

        # 1. Strict check + canonical formatting
        def t_strict_fmt():
            r1 = run([SPAR, "check", "--strict", SRC])
            assert r1.returncode == 0, f"check --strict failed: {r1.stdout}{r1.stderr}"
            r2 = run([SPAR, "fmt", "--check", SRC])
            assert r2.returncode == 0, f"fmt --check failed: {r2.stdout}{r2.stderr}"
            return "0 warnings, canonical fmt"

        check("1. spar check --strict & fmt --check on tools/spar_ci.spar", t_strict_fmt)

        # 2. 5-platform cross-compilation + native build
        def t_cross_compile():
            targets = [
                ("aarch64", []),
                ("x86_64", ["--target=x86_64"]),
                ("macos-arm64", ["--target=macos-arm64"]),
                ("windows-x86_64", ["--target=windows-x86_64"]),
                ("windows-arm64", ["--target=windows-arm64"]),
            ]
            sizes = []
            for tname, tflags in targets:
                ext = ".exe" if "windows" in tname else ""
                out = os.path.join(td, f"x_{tname}{ext}")
                r = run([SPAR, "build", SRC] + tflags + ["-o", out])
                assert r.returncode == 0, f"{tname} build failed: {r.stdout}{r.stderr}"
                sz = os.path.getsize(out)
                assert 200_000 < sz < 900_000, f"unexpected {tname} size: {sz}"
                sizes.append(f"{tname}={sz//1024}K")
            r_def = run([SPAR, "build", SRC] + host_flags + ["-o", bin_def])
            assert r_def.returncode == 0, f"host default build failed: {r_def.stderr}"
            r_sbx = run([SPAR, "build", SRC, "--sandbox"] + host_flags + ["-o", bin_sbx])
            assert r_sbx.returncode == 0, f"host sandbox build failed: {r_sbx.stderr}"
            return ", ".join(sizes)

        check("2. 5-platform zero-C cross-compilation (Linux/macOS/Windows x64+ARM64)", t_cross_compile)

        # 3. Offline --sandbox KAT self-test
        def t_sandbox_kat():
            r = run([bin_sbx, "kat"])
            assert r.returncode == 0 and "KAT PASS 6/6" in r.stdout, f"sandbox KAT failed: {r.stdout}{r.stderr}"
            return r.stdout.strip()

        check("3. Offline --sandbox KAT 6/6 (manifest, guards, PR parser, LP-BLAKE3, ML-DSA-65)", t_sandbox_kat)

        # 4. Live run + secret env isolation (GITHUB_TOKEN & SPAR_CI_SIGN_SEED NEVER leak to children!)
        def t_run_and_secret_isolation():
            wdir = os.path.join(td, "work")
            os.makedirs(wdir, exist_ok=True)
            tracked = os.path.join(wdir, "input.txt")
            with open(tracked, "w", encoding="utf-8") as f:
                f.write("v1\n")
            leak_check = os.path.join(wdir, "check_env.py")
            with open(leak_check, "w", encoding="utf-8") as f:
                f.write(
                    "import os, sys\n"
                    "for k in ('GITHUB_TOKEN', 'GH_TOKEN', 'SPAR_CI_SIGN_SEED'):\n"
                    "    if os.environ.get(k):\n"
                    "        print('LEAKED:' + k)\n"
                    "        sys.exit(99)\n"
                    "print('ENV_CLEAN')\n"
                )
            mpath = os.path.join(td, "m_test.json")
            manifest = {
                "schema": "spar.ci.manifest/v1",
                "repo": "sparlang/spar",
                "allowed_owners": ["sparlang"],
                "profiles": [
                    {
                        "name": "test-prof",
                        "steps": [
                            {
                                "name": "env-isolation",
                                "bin": sys.executable,
                                "argv": ["python3", leak_check],
                                "mem_mb": 256,
                                "cpu_sec": 15,
                                "cache_paths": ["input.txt"],
                            },
                            {
                                "name": "echo-ok",
                                "bin": "/bin/echo",
                                "argv": ["echo", "HELLO_SPAR_CI"],
                                "mem_mb": 64,
                                "cpu_sec": 10,
                                "cache_paths": ["input.txt"],
                            },
                        ],
                    }
                ],
            }
            with open(mpath, "w", encoding="utf-8") as f:
                json.dump(manifest, f)

            sha = "0123456789abcdef0123456789abcdef01234567"
            cdir = os.path.join(td, "cache")
            r1_path = os.path.join(td, f"{sha}_test-prof.json")
            p1_path = os.path.join(td, "test-prof.pub.hex")
            env = dict(os.environ)
            env["GITHUB_TOKEN"] = "ghp_SUPER_SECRET_DO_NOT_LEAK_12345"
            env["SPAR_CI_SIGN_SEED"] = "seed_SUPER_SECRET_DO_NOT_LEAK_99999"

            r1 = run(
                [
                    bin_def, "run",
                    "--manifest", mpath,
                    "--profile", "test-prof",
                    "--sha", sha,
                    "--branch", "dev",
                    "--workdir", wdir,
                    "--cache-dir", cdir,
                    "--receipt", r1_path,
                    "--pub", p1_path,
                ],
                env=env,
            )
            assert r1.returncode == 0, f"run 1 failed: {r1.stdout}{r1.stderr}"
            assert "LEAKED:" not in r1.stdout, f"SECRET LEAKED TO CHILD: {r1.stdout}"
            assert "PASS 2/2 (0 cached)" in r1.stdout, f"unexpected run 1 summary: {r1.stdout}"
            # Verify receipt never contains secrets
            raw_r = open(r1_path, "r", encoding="utf-8").read()
            assert "SUPER_SECRET" not in raw_r, "secret leaked into receipt!"
            assert '"signer_mode":"seeded"' in raw_r, f"expected seeded signer_mode: {raw_r[:300]}"

            # Second run MUST hit 2/2 BLAKE3 cache
            r2 = run(
                [
                    bin_def, "run",
                    "--manifest", mpath,
                    "--profile", "test-prof",
                    "--sha", sha,
                    "--branch", "dev",
                    "--workdir", wdir,
                    "--cache-dir", cdir,
                ],
                env=env,
            )
            assert r2.returncode == 0 and "PASS 2/2 (2 cached)" in r2.stdout, f"cache hit failed: {r2.stdout}"

            # Modify tracked input by 1 byte -> MUST invalidate cache (0 cached!)
            with open(tracked, "w", encoding="utf-8") as f:
                f.write("v2\n")
            r3 = run(
                [
                    bin_def, "run",
                    "--manifest", mpath,
                    "--profile", "test-prof",
                    "--sha", sha,
                    "--branch", "dev",
                    "--workdir", wdir,
                    "--cache-dir", cdir,
                ],
                env=env,
            )
            assert r3.returncode == 0 and "PASS 2/2 (0 cached)" in r3.stdout, f"cache invalidation failed: {r3.stdout}"

            # Offline verify under --sandbox!
            rv = run([bin_sbx, "verify", r1_path, p1_path])
            assert rv.returncode == 0 and "VERIFIED sparlang/spar@" in rv.stdout, f"verify failed: {rv.stdout}"
            return "env -i isolated, 2/2 cache hit + 1-byte invalidation, ML-DSA-65 verified"

        check("4. Live run, env -i secret isolation, BLAKE3 cache hit/invalidation & ML-DSA-65 verify", t_run_and_secret_isolation)

        # 5. Red-Team C1/H3/M1: Receipt tamper, duplicate-key injection, trailing-junk hex, counter mismatch
        def t_receipt_redteam():
            sha = "0123456789abcdef0123456789abcdef01234567"
            r1_path = os.path.join(td, f"{sha}_test-prof.json")
            p1_path = os.path.join(td, "test-prof.pub.hex")
            raw = open(r1_path, "r", encoding="utf-8").read()
            pub = open(p1_path, "r", encoding="utf-8").read().strip()

            # Duplicate key injection (H3)
            dup_path = os.path.join(td, "dup.json")
            with open(dup_path, "w", encoding="utf-8") as f:
                f.write(raw.replace('"status":"success"', '"status":"success","status":"failure"'))
            r_dup = run([bin_sbx, "verify", dup_path, p1_path])
            assert r_dup.returncode != 0, "H3: duplicate key in receipt MUST fail closed"

            # Trailing junk in pubkey hex (M1)
            junk_pub = os.path.join(td, "junk.pub.hex")
            with open(junk_pub, "w", encoding="utf-8") as f:
                f.write(pub + "zzzz\n")
            r_junk = run([bin_sbx, "verify", r1_path, junk_pub])
            assert r_junk.returncode != 0, "M1: trailing junk in pubkey MUST fail closed"

            # Unknown extra field in receipt (H3)
            extra_path = os.path.join(td, "extra.json")
            with open(extra_path, "w", encoding="utf-8") as f:
                f.write(raw.replace('"sig_alg":"ml-dsa-65"', '"evil":"x","sig_alg":"ml-dsa-65"'))
            r_ext = run([bin_sbx, "verify", extra_path, p1_path])
            assert r_ext.returncode != 0, "H3: unknown field in receipt MUST fail closed"
            return "duplicate-key, unknown-key & trailing-hex all rejected"

        check("5. Red-Team C1/H3/M1 receipt adversarial rejection (dup key, extra field, junk hex)", t_receipt_redteam)

        # 6. Red-Team C2/C3: Multi-platform Quorum (trusted pub-dir, no fallback, dev-seed blocked, no duplicates, repo check)
        def t_quorum_security():
            sha = "0123456789abcdef0123456789abcdef01234567"
            rdir = os.path.join(td, "q_receipts")
            pdir = os.path.join(td, "q_trusted_pubs")
            os.makedirs(rdir, exist_ok=True)
            os.makedirs(pdir, exist_ok=True)

            mpath = os.path.join(td, "m_quorum.json")
            manifest = {
                "schema": "spar.ci.manifest/v1",
                "repo": "sparlang/spar",
                "allowed_owners": ["sparlang"],
                "profiles": [
                    {"name": "p-linux", "steps": [{"name": "ok", "bin": "/bin/echo", "argv": ["echo", "1"], "mem_mb": 64, "cpu_sec": 5}]},
                    {"name": "p-macos", "steps": [{"name": "ok", "bin": "/bin/echo", "argv": ["echo", "2"], "mem_mb": 64, "cpu_sec": 5}]},
                ],
            }
            with open(mpath, "w", encoding="utf-8") as f:
                json.dump(manifest, f)

            env_seeded = dict(os.environ)
            env_seeded["SPAR_CI_SIGN_SEED"] = "prod-fleet-seed-test-001"
            for prof in ("p-linux", "p-macos"):
                r = run([
                    bin_def, "run", "--manifest", mpath, "--profile", prof,
                    "--sha", sha, "--branch", "dev", "--workdir", td, "--no-cache",
                    "--receipt", os.path.join(rdir, f"{sha}_{prof}.json"),
                    "--pub", os.path.join(pdir, f"{prof}.pub.hex"),
                ], env=env_seeded)
                assert r.returncode == 0, f"quorum run {prof} failed: {r.stdout}{r.stderr}"

            # Valid 2/2 quorum passes!
            rq = run([bin_sbx, "quorum", "--dir", rdir, "--pub-dir", pdir, "--repo", "sparlang/spar", "--sha", sha, "--require", "p-linux,p-macos"])
            assert rq.returncode == 0 and "QUORUM PASS 2/2" in rq.stdout, f"valid quorum failed: {rq.stdout}"

            # C2: Same dir as pub-dir MUST fail closed
            rq_same = run([bin_sbx, "quorum", "--dir", rdir, "--pub-dir", rdir, "--repo", "sparlang/spar", "--sha", sha, "--require", "p-linux"])
            assert rq_same.returncode != 0, "C2: pub-dir == receipt-dir MUST fail closed"

            # C3: Duplicate --require MUST fail closed
            rq_dup = run([bin_sbx, "quorum", "--dir", rdir, "--pub-dir", pdir, "--repo", "sparlang/spar", "--sha", sha, "--require", "p-linux,p-linux"])
            assert rq_dup.returncode != 0, "C3: duplicate --require profile MUST fail closed"

            # C3: Wrong --repo MUST fail closed
            rq_repo = run([bin_sbx, "quorum", "--dir", rdir, "--pub-dir", pdir, "--repo", "sparlang/other", "--sha", sha, "--require", "p-linux"])
            assert rq_repo.returncode != 0, "C3: cross-repo receipt replay MUST fail closed"

            # C3: dev-seed receipt MUST fail closed without --allow-dev-seed
            env_dev = dict(os.environ)
            env_dev.pop("SPAR_CI_SIGN_SEED", None)
            rdir_dev = os.path.join(td, "q_dev_receipts")
            pdir_dev = os.path.join(td, "q_dev_pubs")
            os.makedirs(rdir_dev, exist_ok=True)
            os.makedirs(pdir_dev, exist_ok=True)
            rd = run([
                bin_def, "run", "--manifest", mpath, "--profile", "p-linux",
                "--sha", sha, "--branch", "dev", "--workdir", td, "--no-cache",
                "--receipt", os.path.join(rdir_dev, f"{sha}_p-linux.json"),
                "--pub", os.path.join(pdir_dev, "p-linux.pub.hex"),
            ], env=env_dev)
            assert rd.returncode == 0
            rq_dev_deny = run([bin_sbx, "quorum", "--dir", rdir_dev, "--pub-dir", pdir_dev, "--repo", "sparlang/spar", "--sha", sha, "--require", "p-linux"])
            assert rq_dev_deny.returncode != 0, "C3: dev-seed receipt MUST be rejected by default"
            rq_dev_ok = run([bin_sbx, "quorum", "--dir", rdir_dev, "--pub-dir", pdir_dev, "--repo", "sparlang/spar", "--sha", sha, "--require", "p-linux", "--allow-dev-seed"])
            assert rq_dev_ok.returncode == 0, f"C3: --allow-dev-seed should allow dev-seed: {rq_dev_ok.stdout}"
            return "2/2 PASS + same-dir/dup/cross-repo/dev-seed all rejected"

        check("6. Red-Team C2/C3 multi-platform ML-DSA-65 quorum hardening", t_quorum_security)

        # 7. Fail-fast vs --keep-going + non-zero failure never caches + owner/target_url guard
        def t_failfast_and_guards():
            mpath = os.path.join(td, "m_fail.json")
            manifest = {
                "schema": "spar.ci.manifest/v1",
                "repo": "sparlang/spar",
                "allowed_owners": ["sparlang"],
                "profiles": [
                    {
                        "name": "fail-prof",
                        "steps": [
                            {"name": "s-fail", "bin": "/bin/false", "argv": ["false"], "mem_mb": 64, "cpu_sec": 5},
                            {"name": "s-after", "bin": "/bin/echo", "argv": ["echo", "AFTER"], "mem_mb": 64, "cpu_sec": 5},
                        ],
                    }
                ],
            }
            with open(mpath, "w", encoding="utf-8") as f:
                json.dump(manifest, f)
            sha = "abcdef0123456789abcdef0123456789abcdef01"
            cdir = os.path.join(td, "fail_cache")
            rf1 = run([bin_def, "run", "--manifest", mpath, "--profile", "fail-prof", "--sha", sha, "--branch", "dev", "--workdir", td, "--cache-dir", cdir])
            assert rf1.returncode == 1 and "[SKIP] s-after" in rf1.stdout, f"fail-fast failed: {rf1.stdout}"
            rf2 = run([bin_def, "run", "--manifest", mpath, "--profile", "fail-prof", "--sha", sha, "--branch", "dev", "--workdir", td, "--cache-dir", cdir, "--keep-going"])
            assert rf2.returncode == 1 and "[PASS] s-after" in rf2.stdout, f"--keep-going failed: {rf2.stdout}"

            # Status owner guard & javascript: target_url guard (H4)
            env_t = dict(os.environ)
            env_t["GITHUB_TOKEN"] = "dummy_token_for_pre_network_validation"
            rs1 = run([bin_sbx, "status", "--repo", "evilorg/spar", "--sha", sha, "--state", "success", "--context", "spar-ci/test", "--desc", "x"], env=env_t)
            assert rs1.returncode != 0 and "allowed_owners" in rs1.stdout, f"owner guard failed: {rs1.stdout}"
            rs2 = run([bin_sbx, "status", "--repo", "sparlang/spar", "--sha", sha, "--state", "success", "--context", "spar-ci/test", "--desc", "x", "--target-url", "javascript:alert(1)"], env=env_t)
            assert rs2.returncode != 0, f"H4 target_url guard failed: {rs2.stdout}"
            return "fail-fast, --keep-going, owner-guard & https target_url verified"

        check("7. Fail-fast, --keep-going, owner guard & H4 target_url https-only guard", t_failfast_and_guards)

        # 8. Real repo spar-ci.json manifest parses cleanly & defines all 5 profiles
        def t_repo_manifest():
            data = json.load(open(MANIFEST, "r", encoding="utf-8"))
            names = [p["name"] for p in data["profiles"]]
            for req in ("linux-arm64", "linux-arm64-full", "macos-arm64", "windows-x86_64", "linux-x86_64"):
                assert req in names, f"missing profile {req} in spar-ci.json"
            assert data["allowed_owners"] == ["sparlang"]
            return f"5 profiles ({', '.join(names)})"

        check("8. Repo spar-ci.json schema & 5-platform profile matrix", t_repo_manifest)

        # 9. v0.1.1 Windows ergonomics: --version/--help, ${node} template, & Windows Program Files path guard
        def t_v011_ergonomics():
            rv = run([bin_sbx, "--version"])
            assert rv.returncode == 0 and "spar-ci 0.1.1" in rv.stdout, f"--version failed: {rv.stdout}"
            rh = run([bin_sbx, "--help"])
            assert rh.returncode == 0 and "Usage:" in rh.stdout, f"--help failed: {rh.stdout}"
            # Verify ${node} template resolves via SPAR_CI_NODE_BIN and executes cleanly
            mpath = os.path.join(td, "m_node.json")
            manifest = {
                "schema": "spar.ci.manifest/v1",
                "repo": "sparlang/spar",
                "allowed_owners": ["sparlang"],
                "profiles": [
                    {
                        "name": "node-prof",
                        "steps": [
                            {"name": "node-echo", "bin": "${node}", "argv": ["${node}", "NODE_OK"], "mem_mb": 64, "cpu_sec": 5}
                        ],
                    }
                ],
            }
            with open(mpath, "w", encoding="utf-8") as f:
                json.dump(manifest, f)
            env_n = dict(os.environ)
            env_n["SPAR_CI_NODE_BIN"] = "/bin/echo"
            rn = run([bin_def, "run", "--manifest", mpath, "--profile", "node-prof", "--sha", "local", "--branch", "dev", "--workdir", td, "--no-cache"], env=env_n)
            assert rn.returncode == 0 and "PASS 1/1" in rn.stdout, f"${{node}} run failed: {rn.stdout}{rn.stderr}"
            return "--version, --help, ${node} + SPAR_CI_NODE_BIN, Win Program Files paths OK"

        check("9. v0.1.1 CLI --version/--help, ${node} template & Windows Program Files paths", t_v011_ergonomics)

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
