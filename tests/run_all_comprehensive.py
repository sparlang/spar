#!/usr/bin/env python3
"""Unified runner for Spar's full regression + comprehensive audit/stress/interlink test suites."""

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)

SUITES = [
    ("core_regression_81", os.path.join(TESTS_DIR, "run_tests.py"), False),
    ("stdlib_all_packages", os.path.join(TESTS_DIR, "test_stdlib_all_packages.py"), True),
    ("stress_and_pressure", os.path.join(TESTS_DIR, "test_stress_and_pressure.py"), True),
    ("security_adversarial", os.path.join(TESTS_DIR, "test_security_adversarial.py"), True),
    ("compiler_cli_x64", os.path.join(TESTS_DIR, "test_compiler_cli_x64.py"), True),
    ("interlinked_pipelines", os.path.join(TESTS_DIR, "test_interlinked_pipelines.py"), True),
    ("cross_package_interop", os.path.join(TESTS_DIR, "test_cross_package_interop.py"), True),
    ("track2_net_crypto_pki", os.path.join(TESTS_DIR, "test_track2_net_crypto_pki.py"), True),
    ("track3_arena_perf", os.path.join(TESTS_DIR, "test_track3_arena_perf.py"), True),
    ("track4_macos_check_guide", os.path.join(TESTS_DIR, "test_track4_macos_check_guide.py"), True),
    ("horizon_pqc_prover_sim", os.path.join(TESTS_DIR, "test_horizon_pqc_prover_sim.py"), True),
    ("cross_platform_matrix", os.path.join(TESTS_DIR, "test_cross_platform_matrix.py"), True),
    ("standalone_lsp_editors", os.path.join(TESTS_DIR, "test_spar_lsp.py"), False),
    ("zero_authority_pkg_mgr", os.path.join(TESTS_DIR, "test_spar_pkg.py"), False),
    ("mcp_v2_llm_enablement", os.path.join(TESTS_DIR, "test_spar_mcp_llm.py"), False),
    ("core_systems_v05", os.path.join(TESTS_DIR, "test_core_v05.py"), False),
    ("stdlib_math_stats_time", os.path.join(TESTS_DIR, "test_stdlib_math_stats_time.py"), False),
    ("stdlib_regex_csv_router", os.path.join(TESTS_DIR, "test_stdlib_regex_csv_router.py"), False),
    ("core_ergonomics_v06", os.path.join(TESTS_DIR, "test_core_v06.py"), False),
    ("stdlib_ml_engine", os.path.join(TESTS_DIR, "test_std_ml.py"), False),
    ("showcases_v06", os.path.join(TESTS_DIR, "test_showcases_v06.py"), False),
    ("simd_f64_kernels", os.path.join(TESTS_DIR, "test_simd_f64.py"), False),
    ("compute_primitives_v07", os.path.join(TESTS_DIR, "test_compute_primitives.py"), False),
    ("v06_dce_and_infra", os.path.join(TESTS_DIR, "test_v06_dce_and_infra.py"), False),
    ("v06_step3a_p0_fixes", os.path.join(TESTS_DIR, "test_v06_step3a_p0_fixes.py"), False),
    ("v06_step3b_arena_and_stdlib", os.path.join(TESTS_DIR, "test_v06_step3b_arena_and_stdlib.py"), False),
    ("v06_core_speed", os.path.join(TESTS_DIR, "test_v06_core_speed.py"), False),
    ("v06_step4_fs_stderr", os.path.join(TESTS_DIR, "test_v06_step4_fs_stderr.py"), False),
    ("v06_step5_bugfixes", os.path.join(TESTS_DIR, "test_v06_step5_bugfixes.py"), False),
    ("v06_turbo_perf", os.path.join(TESTS_DIR, "test_v06_turbo_perf.py"), False),
    ("v06_turbo_concurrency", os.path.join(TESTS_DIR, "test_v06_turbo_concurrency.py"), False),
    ("v06_canonical_fmt", os.path.join(TESTS_DIR, "test_v06_canonical_fmt.py"), False),
    ("v061_fixes", os.path.join(TESTS_DIR, "test_v061_fixes.py"), False),
    ("v062_features", os.path.join(TESTS_DIR, "test_v062_features.py"), False),
    ("v063_features", os.path.join(TESTS_DIR, "test_v063_features.py"), False),
    ("v064_perf_wave", os.path.join(TESTS_DIR, "test_v064_perf_wave.py"), False),
    ("v065_flagship_fixes", os.path.join(TESTS_DIR, "test_v065_flagship_fixes.py"), False),
    ("v066_parallel_alloc_win_ratchet", os.path.join(TESTS_DIR, "test_v066_parallel_alloc_win_ratchet.py"), False),
    ("v067_perf_wave2_and_fixes", os.path.join(TESTS_DIR, "test_v067_perf_wave2_and_fixes.py"), False),
    ("v068_perf_wave3", os.path.join(TESTS_DIR, "test_v068_perf_wave3.py"), False),
    ("v069_perf_wave4", os.path.join(TESTS_DIR, "test_v069_perf_wave4.py"), False),
    ("v0610_perf_wave5", os.path.join(TESTS_DIR, "test_v0610_perf_wave5.py"), False),
    ("v0611_perf_wave6", os.path.join(TESTS_DIR, "test_v0611_perf_wave6.py"), False),
    ("v0612_perf_wave7", os.path.join(TESTS_DIR, "test_v0612_perf_wave7.py"), False),
    ("v0613_deflate_dirtyped_wave8", os.path.join(TESTS_DIR, "test_v0613_deflate_dirtyped_wave8.py"), False),
    ("v0614_nofollow_stdin_crc32_patches", os.path.join(TESTS_DIR, "test_v0614_nofollow_stdin_crc32_patches.py"), False),
    ("v0615_infer_range_write_perf10", os.path.join(TESTS_DIR, "test_v0615_infer_range_write_perf10.py"), False),
    ("v0616_macho_q4k_macos_ratchet_dx", os.path.join(TESTS_DIR, "test_v0616_macho_q4k_macos_ratchet_dx.py"), False),
    ("v070_formal_models", os.path.join(TESTS_DIR, "test_formal_models.py"), False),
    ("v070_net_scalability", os.path.join(TESTS_DIR, "test_v070_net_scalability.py"), False),
    ("v070_wasm32_emitter", os.path.join(TESTS_DIR, "test_wasm32.py"), False),
    ("v072_perf_jump_map_csel_hardening", os.path.join(TESTS_DIR, "test_v072_perf_jump_map_csel_hardening.py"), False),
    ("v080_wave1", os.path.join(TESTS_DIR, "test_v080_wave1.py"), False),
    ("v080_wave2", os.path.join(TESTS_DIR, "test_v080_wave2.py"), False),
    ("v080_wave3", os.path.join(TESTS_DIR, "test_v080_wave3.py"), False),
    ("spar_ci_runner", os.path.join(TESTS_DIR, "test_spar_ci.py"), False),
    ("phase_a_v082", os.path.join(TESTS_DIR, "test_phase_a_v082.py"), False),
    ("phase_b_wave1", os.path.join(TESTS_DIR, "test_phase_b_wave1.py"), False),
    ("v090_v4_diff_opt_fuzz", os.path.join(TESTS_DIR, "test_v4_diff_opt_fuzz.py"), False),
    ("v090_v2b_refines_twins", os.path.join(TESTS_DIR, "test_v2b_refines_twins.py"), False),
    ("v090_wave2_opt_v3", os.path.join(TESTS_DIR, "test_v090_wave2_opt_v3.py"), False),
    ("v090_o4_autovec", os.path.join(TESTS_DIR, "test_v090_o4_autovec.py"), False),
    ("v090_quic_pqc_transport", os.path.join(TESTS_DIR, "test_v090_quic.py"), False),
    ("v090_io_uring_async", os.path.join(TESTS_DIR, "test_v090_io_uring.py"), False),
    ("v090_i1_cpp_interop", os.path.join(TESTS_DIR, "test_v090_i1_interop.py"), False),
    ("v090_o5_stack_arrays", os.path.join(TESTS_DIR, "test_v090_o5_stack_arrays.py"), False),
    ("v091_p1_unix_shm", os.path.join(TESTS_DIR, "test_v091_p1_unix_shm.py"), False),
    ("v091_p2_pty_inotify", os.path.join(TESTS_DIR, "test_v091_p2_pty_inotify.py"), False),
    ("v091_p2b_fd_io_waitpid", os.path.join(TESTS_DIR, "test_v091_p2b_fd_io_waitpid.py"), False),
    ("v091_wave2_c1_p1_m1_a1", os.path.join(TESTS_DIR, "test_v091_wave2_c1_p1_m1_a1.py"), False),
    ("v091_wave3_t1_taint", os.path.join(TESTS_DIR, "test_v091_wave3_t1_taint.py"), False),
    ("v091_std_codec", os.path.join(TESTS_DIR, "test_v091_std_codec.py"), False),
    ("v091_std_trace_verified", os.path.join(TESTS_DIR, "test_v091_std_trace_verified.py"), False),
    ("v091_std_mesh_pqc", os.path.join(TESTS_DIR, "test_v091_std_mesh_pqc.py"), False),
    ("v092_wave1_generics_alias", os.path.join(TESTS_DIR, "test_v092_wave1_generics_alias.py"), False),
    ("v092_wave2_cpu_opt", os.path.join(TESTS_DIR, "test_v092_wave2_cpu_opt.py"), False),
    ("v092_wave3_cpu_opt", os.path.join(TESTS_DIR, "test_v092_wave3_cpu_opt.py"), False),
    ("v092_wave4_zero_alloc_slices", os.path.join(TESTS_DIR, "test_v092_wave4_zero_alloc_slices.py"), False),
    ("v092_wave5_security_fs", os.path.join(TESTS_DIR, "test_v092_wave5_security_fs.py"), False),
    ("v092_wave6_opt_prover", os.path.join(TESTS_DIR, "test_v092_wave6_opt_prover.py"), False),
    ("v092_rings1_4_formal_verify", os.path.join(TESTS_DIR, "test_v092_rings1_4_formal_verify.py"), False),
    ("v092_ring5a_machine_code_tv", os.path.join(TESTS_DIR, "test_v092_ring5a_machine_code_tv.py"), False),
    ("v092_ring5b_x64_tv", os.path.join(TESTS_DIR, "test_v092_ring5b_x64_tv.py"), False),
    ("v092_wave7_cpu_opt", os.path.join(TESTS_DIR, "test_v092_wave7_cpu_opt.py"), False),
    ("v092_wave8_crypto_lstat_wasm", os.path.join(TESTS_DIR, "test_v092_wave8_crypto_lstat_wasm.py"), False),
    ("v092_wave9a_arena_atomic", os.path.join(TESTS_DIR, "test_v092_wave9a_arena_atomic.py"), False),
    ("v092_wave9b_crypto_5limb_wycheproof", os.path.join(TESTS_DIR, "test_v092_wave9b_crypto_5limb_wycheproof.py"), False),
    ("v092_wave10a_core_security", os.path.join(TESTS_DIR, "test_v092_wave10a_core_security.py"), False),
    ("v092_wave10b_cpu_infer_sparow", os.path.join(TESTS_DIR, "test_v092_wave10b_cpu_infer_sparow.py"), False),
    ("v092_wave10c_issue116_ergonomics", os.path.join(TESTS_DIR, "test_v092_wave10c_issue116_ergonomics.py"), False),
    ("v092_wave11ab_path_safe_export_pce", os.path.join(TESTS_DIR, "test_v092_wave11ab_path_safe_export_pce.py"), False),
    ("v092_wave11c_issue117_118_secret_fs", os.path.join(TESTS_DIR, "test_v092_wave11c_issue117_118_secret_fs.py"), False),
    ("conformance_rfc8259_wycheproof_stdlib_simd", os.path.join(TESTS_DIR, "test_conformance_rfc_wycheproof.py"), False),
    ("stage2_proto_typed_ssa_experiment1a", os.path.join(ROOT, "stage2_proto", "test_stage2_proto.py"), False),
    ("wave13b_debug_traps_backtraces", os.path.join(TESTS_DIR, "test_debug_traps_backtraces.py"), False),
    ("wave13c_sparmith_4way_diff_fuzzer", os.path.join(TESTS_DIR, "test_sparmith_fuzz.py"), False),
    ("wave13d_sys_geteuid_fs_lstat_uid", os.path.join(TESTS_DIR, "test_uid_lstat_uid.py"), False),
    ("wave16a_signalfd_fexecve", os.path.join(TESTS_DIR, "test_signalfd_fexecve.py"), False),
    ("wave16c_spar_lock_e0414", os.path.join(TESTS_DIR, "test_spar_lock_e0414.py"), False),
    ("wave17b_domain_taint_sinks", os.path.join(TESTS_DIR, "test_domain_taint_sinks.py"), False),
    ("wave17c_os_primitives", os.path.join(TESTS_DIR, "test_wave17c_os_primitives.py"), False),
    ("wave21b_dpor_model_checker", os.path.join(TESTS_DIR, "test_wave21b_dpor.py"), False),
    ("v094_sandbox_parity", os.path.join(TESTS_DIR, "test_v094_sandbox_parity.py"), False),
    ("v094_tinyasr_sparow", os.path.join(TESTS_DIR, "test_v094_tinyasr_sparow.py"), False),
    ("v095_sparow_cartridges", os.path.join(TESTS_DIR, "test_sparow_cartridges.py"), False),
    ("v095_sparow_infer_v2", os.path.join(TESTS_DIR, "test_v095_sparow_infer_v2.py"), False),
    ("v095_issue139_record_seq_index", os.path.join(TESTS_DIR, "test_issue139_record_seq_index.py"), False),
    ("v095_issue140_non_record_field", os.path.join(TESTS_DIR, "test_issue140_non_record_field.py"), False),
    ("v095_std_gen_arena", os.path.join(TESTS_DIR, "test_gen_arena.py"), False),
    ("v095_issue143_macos_seatbelt_write_only", os.path.join(TESTS_DIR, "test_issue143_macos_seatbelt_write_only.py"), False),
]

# Suites exercising Linux-only kernel APIs (ELF/readelf, io_uring, PTY, inotify,
# signalfd, memfd_create, /proc/self, Landlock/Seccomp, Linux epoll) — skipped cleanly on macOS.
LINUX_ONLY_SUITES = {
    "interlinked_pipelines": "Linux Landlock/Seccomp pipeline checks",
    "v070_net_scalability": "Linux epoll + GNU objdump scalability suite",
    "v090_io_uring_async": "Linux io_uring kernel API",
    "v091_p1_unix_shm": "Linux memfd_create / /proc/self / AF_UNIX SCM_RIGHTS",
    "v091_p2_pty_inotify": "Linux PTY + inotify kernel APIs",
    "v091_p2b_fd_io_waitpid": "Linux PTY / memfd_create / AF_UNIX primitives",
    "v091_wave3_t1_taint": "Linux PTY / memfd_create / AF_UNIX taint sinks",
    "v092_ring5a_machine_code_tv": "Linux ELF64 AArch64 machine-code translation validation",
    "v092_ring5b_x64_tv": "Linux ELF64 x86_64 machine-code translation validation",
    "v092_wave10a_core_security": "Linux /proc/self security verification",
    "v092_wave11ab_path_safe_export_pce": "Linux /proc/self + ELF64 PCE verification",
    "wave16a_signalfd_fexecve": "Linux signalfd / fexecve / PTY kernel APIs",
    "wave17b_domain_taint_sinks": "Linux AF_UNIX domain taint sinks",
    "wave17c_os_primitives": "Linux PTY / signalfd / /proc/self OS primitives",
}


def main():
    json_out_path = None
    for arg in sys.argv[1:]:
        if arg.startswith("--json-out="):
            json_out_path = arg.split("=", 1)[1]

    is_darwin = platform.system() == "Darwin"
    td = tempfile.mkdtemp(prefix="spar_all_tests_")
    summary_rows = []
    full_details = {}
    tot_passed = 0
    tot_failed = 0
    tot_holes = 0
    tot_skipped = 0
    t_all0 = time.perf_counter()

    try:
        for name, script, supports_json in SUITES:
            if is_darwin and name in LINUX_ONLY_SUITES:
                reason = LINUX_ONLY_SUITES[name]
                print(f"\n{'='*72}\n>>> [SKIP (Linux-only)] Suite: {name} ({os.path.basename(script)}) — {reason}\n{'='*72}")
                tot_skipped += 1
                full_details[name] = {
                    "suite": name,
                    "status": "SKIP (Linux-only)",
                    "reason": reason,
                    "passed": 0,
                    "failed": 0,
                    "audit_holes": 0,
                    "returncode": 0,
                }
                summary_rows.append({
                    "suite": name,
                    "file": os.path.relpath(script, ROOT),
                    "status": "SKIP (Linux-only)",
                    "passed": 0,
                    "audit_holes": 0,
                    "failed": 0,
                    "total": 0,
                    "seconds": 0.0,
                    "rc": 0,
                })
                continue

            # The Linux prototype runner executes ELF files. On Darwin, exercise
            # the Mach-O backend natively and inspect the Linux outputs instead.
            if is_darwin and name == "stage2_proto_typed_ssa_experiment1a":
                script = os.path.join(TESTS_DIR, "test_stage2_macos.spar")
            print(f"\n{'='*72}\n>>> Running Suite: {name} ({os.path.basename(script)})\n{'='*72}")
            jpath = os.path.join(td, f"{name}.json")
            t0 = time.perf_counter()
            if script.endswith(".spar"):
                spar = os.path.abspath(os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar")))
                scratch = tempfile.mkdtemp(prefix=name + "_", dir=td)
                exe = os.path.join(scratch, "runner")
                r = subprocess.run([spar, "build", "--strict", "--strict-taint", "--strict-safety", script, "-o", exe],
                                   cwd=ROOT, capture_output=True, text=True, timeout=300)
                if r.returncode == 0:
                    r = subprocess.run([exe, spar, scratch], cwd=ROOT, capture_output=True, text=True, timeout=300)
            else:
                cmd = [sys.executable, script]
                if supports_json:
                    cmd.append(f"--json-out={jpath}")
                r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=300)
            dt_s = time.perf_counter() - t0
            print(r.stdout.rstrip())
            if r.stderr.strip():
                print("[stderr]", r.stderr.strip())

            if supports_json and os.path.exists(jpath):
                data = json.load(open(jpath, "r", encoding="utf-8"))
                p = int(data.get("passed", 0))
                f = int(data.get("failed", 0))
                h = int(data.get("audit_holes", 0))
                full_details[name] = data
            else:
                m = re.search(r"(\d+)\s+(?:passed|PASS)\s*[,/]\s*(\d+)\s+(?:failed|FAIL)", r.stdout)
                p = int(m.group(1)) if m else 0
                f = int(m.group(2)) if m else (0 if r.returncode == 0 else 1)
                if script.endswith(".spar") and not (p or f):
                    print("[FAIL] Native suite returned no checks")
                    f = 1
                h = 0
                full_details[name] = {
                    "suite": name,
                    "passed": p,
                    "failed": f,
                    "audit_holes": h,
                    "returncode": r.returncode,
                }

            if r.returncode != 0 and f == 0:
                f = 1

            tot_passed += p
            tot_failed += f
            tot_holes += h
            summary_rows.append({
                "suite": name,
                "file": os.path.relpath(script, ROOT),
                "status": "PASS" if f == 0 else "FAIL",
                "passed": p,
                "audit_holes": h,
                "failed": f,
                "total": p + h + f,
                "seconds": round(dt_s, 2),
                "rc": r.returncode,
            })

        total_sec = round(time.perf_counter() - t_all0, 2)
        print("\n" + "=" * 72)
        print("SPAR COMPREHENSIVE TEST SUMMARY")
        print("=" * 72)
        print("| Suite | File | Status | Passed | Confirmed Audit Holes | Failed | Total | Time (s) |")
        print("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |")
        for row in summary_rows:
            print(
                f"| `{row['suite']}` | `{row['file']}` | {row['status']} | {row['passed']} | "
                f"{row['audit_holes']} | {row['failed']} | {row['total']} | {row['seconds']:.2f} |"
            )
        skip_note = f" ({tot_skipped} skipped Linux-only)" if tot_skipped else ""
        print(
            f"| **TOTAL** | **{len(summary_rows)} suites{skip_note}** | **{'PASS' if tot_failed == 0 else 'FAIL'}** | **{tot_passed}** | **{tot_holes}** | "
            f"**{tot_failed}** | **{tot_passed + tot_holes + tot_failed}** | **{total_sec:.2f}** |"
        )

        if json_out_path:
            out_obj = {
                "total_passed": tot_passed,
                "total_audit_holes": tot_holes,
                "total_failed": tot_failed,
                "total_skipped": tot_skipped,
                "total_cases": tot_passed + tot_holes + tot_failed,
                "total_seconds": total_sec,
                "suites": summary_rows,
                "details": full_details,
            }
            with open(json_out_path, "w", encoding="utf-8") as fp:
                json.dump(out_obj, fp, indent=2)
            print(f"\nSaved aggregated JSON results to {json_out_path}")

        return 0 if tot_failed == 0 else 1
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
