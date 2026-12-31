#!/usr/bin/env python3
"""Wave 13C (Pillar 7): `sparmith` 4-Way Differential Compiler Fuzzer.

Generates deterministic, type-safe, UB-free randomized SparLang programs
exercising:
  - Nested `if / elif / else` diamond CFGs & short-circuit boolean logic
  - `for i in lo..hi` and `for cond` loops with nested `break` / `continue`
  - Multi-field `record` construction, reads, updates, and function calls
  - Helper functions (multi-param integer & float, cross-calls, calls inside loops)
  - Wrapping (`+%`, `-%`, `*%`) & checked arithmetic, bitwise/shifts, div/mod (divisor != 0)
  - `bytes` & `[int]` array allocations, indexed reads/writes, and BCE patterns
  - IEEE-754 `float` arithmetic, FMA chains, and `as float` / `as int` conversions

Every generated program is compiled and executed across ALL independent backends
available on the host:
  1. `stage1 --opt=0`        (unoptimized reference oracle)
  2. `stage1` (default opt)  (hot-local regalloc, LICM, BCE, leaf inliner, prover)
  3. `stage2_proto --no-opt` (flat-arena Typed SSA unoptimized, Linux AArch64 / x86_64)
  4. `stage2_proto` (SSA O2) (Inlining, SROA, GVN, Dom-BCE, LICM, If-Conv, Linear-Scan)

Asserts 100% bit-identical stdout + exit code across every backend.
"""

import os
import platform
import random
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOST_ARCH = platform.machine().lower()
HOST_OS = platform.system().lower()
DEFAULT_SPAR = os.path.join(ROOT, "bin", "spar.exe" if HOST_OS == "windows" else "spar")
SPAR = os.environ.get("SPAR_BIN", DEFAULT_SPAR)
STAGE2_SRC = os.path.join(ROOT, "stage2_proto", "spar2.spar")
CAN_STAGE2 = HOST_OS == "linux" and HOST_ARCH in ("aarch64", "arm64", "x86_64", "amd64")
STAGE2_TARGET = ["--target=x86_64"] if HOST_ARCH in ("x86_64", "amd64") else ["--target=aarch64"]


class SparSmith:
    """Deterministic generator of terminating, overflow-safe SparLang programs."""

    def __init__(self, seed: int, include_floats: bool = True, include_arrays: bool = True):
        self.rng = random.Random(seed)
        self.seed = seed
        self.include_floats = include_floats
        self.include_arrays = include_arrays
        self.var_seq = 0
        self.brk_cnt = 0

    def small_const(self) -> str:
        return str(self.rng.choice([-17, -7, -3, -1, 0, 1, 2, 3, 5, 7, 11, 13, 19, 31, 63, 127]))

    def int_atom(self, ivars) -> str:
        if ivars and self.rng.random() < 0.72:
            return self.rng.choice(ivars)
        return self.small_const()

    def int_expr(self, ivars, depth: int = 0) -> str:
        if depth >= 2 or self.rng.random() < 0.35:
            return self.int_atom(ivars)
        kind = self.rng.choice(["wrap", "bit", "shift", "div", "cmp_tern"])
        a = self.int_expr(ivars, depth + 1)
        b = self.int_expr(ivars, depth + 1)
        if kind == "wrap":
            op = self.rng.choice(["+%", "-%", "*%"])
            return f"({a} {op} {b})"
        if kind == "bit":
            op = self.rng.choice(["&", "|", "^"])
            return f"({a} {op} {b})"
        if kind == "shift":
            op = self.rng.choice(["<<", ">>"])
            sh = self.rng.randint(0, 7)
            return f"({a} {op} {sh})"
        if kind == "div":
            # Guaranteed non-zero small divisor in [1..13], avoiding INT64_MIN / -1
            d = self.rng.choice([2, 3, 5, 7, 11, 13])
            op = self.rng.choice(["/", "%"])
            return f"(({a} & 65535) {op} {d})"
        # Safe checked small-range arithmetic
        op = self.rng.choice(["+", "-", "*"])
        return f"(({a} & 255) {op} ({b} & 255))"

    def bool_expr(self, ivars) -> str:
        a = self.int_atom(ivars)
        b = self.int_atom(ivars)
        op = self.rng.choice(["==", "!=", "<", "<=", ">", ">="])
        base = f"(({a} & 1023) {op} ({b} & 1023))"
        if self.rng.random() < 0.35:
            c = self.int_atom(ivars)
            d = self.int_atom(ivars)
            op2 = self.rng.choice(["<", ">=", "==", "!="])
            comb = self.rng.choice(["and", "or"])
            return f"({base} {comb} (({c} & 1023) {op2} ({d} & 1023)))"
        return base

    def gen_stmts(self, mut_vars, read_vars, indent: str, depth: int, in_loop: bool, count: int) -> list[str]:
        out = []
        for _ in range(count):
            choices = ["assign", "assign"]
            if depth < 3:
                choices.append("if")
            if depth < 2:
                choices.append("for_range")
                choices.append("for_cond")
            if in_loop and self.brk_cnt < 10:
                choices.append("brk_cnt")
            act = self.rng.choice(choices)
            if act == "assign":
                v = self.rng.choice(mut_vars)
                out.append(f"{indent}{v} = {self.int_expr(read_vars, 0)}")
            elif act == "if":
                cond = self.bool_expr(read_vars)
                out.append(f"{indent}if {cond} {{")
                out.extend(self.gen_stmts(mut_vars, read_vars, indent + "    ", depth + 1, in_loop, self.rng.randint(1, 2)))
                if self.rng.random() < 0.5:
                    cond2 = self.bool_expr(read_vars)
                    out.append(f"{indent}}} elif {cond2} {{")
                    out.extend(self.gen_stmts(mut_vars, read_vars, indent + "    ", depth + 1, in_loop, 1))
                if self.rng.random() < 0.7:
                    out.append(f"{indent}}} else {{")
                    out.extend(self.gen_stmts(mut_vars, read_vars, indent + "    ", depth + 1, in_loop, self.rng.randint(1, 2)))
                out.append(f"{indent}}}")
            elif act == "for_range":
                self.var_seq += 1
                iv = f"k_{depth}_{self.var_seq}"
                hi = self.rng.randint(3, 12)
                out.append(f"{indent}for {iv} in 0..{hi} {{")
                out.extend(self.gen_stmts(mut_vars, read_vars + [iv], indent + "    ", depth + 1, True, self.rng.randint(1, 2)))
                out.append(f"{indent}}}")
            elif act == "for_cond":
                self.var_seq += 1
                cv = f"w_{depth}_{self.var_seq}"
                lim = self.rng.randint(3, 10)
                out.append(f"{indent}{cv} = 0")
                out.append(f"{indent}for {cv} < {lim} {{")
                out.append(f"{indent}    {cv} = {cv} + 1")
                out.extend(self.gen_stmts(mut_vars, read_vars + [cv], indent + "    ", depth + 1, True, 1))
                out.append(f"{indent}}}")
            elif act == "brk_cnt":
                self.brk_cnt += 1
                cond = self.bool_expr(read_vars)
                kw = self.rng.choice(["break", "continue"])
                out.append(f"{indent}if {cond} {{ {kw} }}")
        return out

    def generate(self) -> str:
        lines = []
        if self.include_arrays:
            lines.append("allow stdout, alloc")
        else:
            lines.append("allow stdout")
        lines.append("")

        # Record definition (tests SROA, record passing, field mutation)
        lines.extend([
            "record Pair {",
            "    a: int",
            "    b: int",
            "    c: int",
            "}",
            "",
        ])

        # Helper 1: pure integer leaf/multi-stmt fn
        p1_vars = ["p0", "p1", "p2"]
        lines.append("pure fn f1(p0: int, p1: int, p2: int) int {")
        lines.append("    acc = (p0 +% p1) ^ (p2 *% 3)")
        lines.append("    t0 = p0 +% 7")
        lines.append("    t1 = p1 -% 11")
        lines.extend(self.gen_stmts(["acc", "t0", "t1"], ["acc", "t0", "t1", "p0", "p1", "p2"], "    ", 0, False, self.rng.randint(2, 4)))
        lines.append("    return (acc +% t0) ^ t1")
        lines.append("}")
        lines.append("")

        # Helper 2: record transform fn (exercises SROA + inlining)
        lines.append("pure fn step_pair(x: int, y: int, z: int) Pair {")
        lines.append("    na = f1(x, y, z)")
        lines.append("    nb = (y +% (na & 255)) ^ (z & 63)")
        lines.append("    nc = (z -% (nb & 127)) +% (x & 31)")
        lines.append("    return Pair(a: na, b: nb, c: nc)")
        lines.append("}")
        lines.append("")

        # Helper 3: optional float FMA/comparison kernel (exact integer-valued floats -> bit-exact parity!)
        if self.include_floats:
            c1 = float(self.rng.choice([1, 2, 3, 4])) * 0.5
            c2 = float(self.rng.choice([1, 2, 3])) * 0.25
            lines.extend([
                "pure fn fp_mix(n: int) int {",
                f"    acc = {c1}",
                f"    step = {c2}",
                "    for i in 0..n {",
                "        fi = (i & 15) as float",
                "        acc = (acc * 1.0) + (fi * step)",
                "        if acc > 50.0 {",
                "            acc = acc - 25.0",
                "        }",
                "    }",
                "    return (acc * 4.0) as int",
                "}",
                "",
            ])

        # Helper 4: optional array / bytes BCE + memory kernel
        if self.include_arrays:
            sz = self.rng.randint(16, 64)
            lines.extend([
                "fn mem_mix(seed: int) int {",
                f"    n = {sz}",
                "    buf = bytes_zeroed(n)",
                "    arr = ints_new(n)",
                "    s = seed",
                "    for i in 0..n {",
                "        s = ((s *% 1103515245) +% 12345) & 0x7FFFFFFF",
                "        bytes_set(buf, i, s & 255)",
                "        ints_set(arr, i, (s >> 8) & 1023)",
                "    }",
                "    for i in 0..n {",
                "        bytes_set(buf, i, (bytes_get(buf, i) ^ i) & 255)",
                "    }",
                "    tot = 0",
                "    for i in 0..n {",
                "        bv = bytes_get(buf, i)",
                "        av = arr[i]",
                "        if (bv & 1) == 0 {",
                "            tot = (tot +% av) ^ bv",
                "        } else {",
                "            tot = tot -% (bv *% 3)",
                "        }",
                "    }",
                "    return tot",
                "}",
                "",
            ])

        # Main run block combining everything deterministically
        lines.append("run {")
        lines.append(f"    v0 = {self.rng.randint(-100, 100)}")
        lines.append(f"    v1 = {self.rng.randint(-100, 100)}")
        lines.append(f"    v2 = {self.rng.randint(-100, 100)}")
        lines.append("    p = Pair(a: v0, b: v1, c: v2)")
        iters = self.rng.randint(4, 14)
        lines.append(f"    for r in 0..{iters} {{")
        lines.append("        p = step_pair(p.a +% r, p.b -% r, p.c ^ r)")
        lines.append("        v0 = v0 +% (p.a & 4095)")
        lines.append("        v1 = v1 ^ (p.b & 4095)")
        lines.append("        v2 = v2 -% (p.c & 4095)")
        lines.extend(self.gen_stmts(["v0", "v1", "v2"], ["v0", "v1", "v2", "r"], "        ", 1, True, self.rng.randint(1, 2)))
        lines.append("    }")
        lines.append("    res = (v0 +% v1) ^ ((v2 +% p.a) ^ (p.b +% p.c))")
        if self.include_floats:
            lines.append(f"    res = res ^ fp_mix({self.rng.randint(5, 25)})")
        if self.include_arrays:
            lines.append(f"    res = res +% mem_mix({self.seed + 1337})")
        lines.append("    print(res)")
        lines.append("}")
        return "\n".join(lines) + "\n"


def run_cmd(cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def main():
    num_seeds = int(os.environ.get("SPARMITH_SEEDS", "60"))
    td = tempfile.mkdtemp(prefix="sparmith_fuzz_")
    passed = 0
    failed = 0
    s2_bin = None

    try:
        if CAN_STAGE2 and os.path.exists(STAGE2_SRC):
            s2_bin = os.path.join(td, "spar2")
            rb = run_cmd([SPAR, "build", STAGE2_SRC, "-o", s2_bin], timeout=60)
            if rb.returncode != 0:
                print(f"  [FAIL] Build stage2_proto/spar2.spar: {rb.stdout} {rb.stderr}")
                sys.exit(1)

        # Backends list: (label, build_cmd_fn)
        backends = [
            ("stage1_O0", lambda sp, bp: [SPAR, "build", "--opt=0", sp, "-o", bp]),
            ("stage1_O2", lambda sp, bp: [SPAR, "build", sp, "-o", bp]),
        ]
        if s2_bin is not None:
            backends.extend([
                ("stage2_noopt", lambda sp, bp: [s2_bin, "build", "--no-opt"] + STAGE2_TARGET + [sp, "-o", bp]),
                ("stage2_O2", lambda sp, bp: [s2_bin, "build"] + STAGE2_TARGET + [sp, "-o", bp]),
            ])

        print(f"sparmith 4-way differential fuzzer: {num_seeds} seeds x {len(backends)} backends ({', '.join(b[0] for b in backends)})")

        for seed in range(1, num_seeds + 1):
            # Vary feature subsets: pure int/record/cfg, int+float, int+arrays, all features
            inc_f = (seed % 3 != 0)
            inc_a = (seed % 4 != 0)
            src = SparSmith(seed, include_floats=inc_f, include_arrays=inc_a).generate()
            sp = os.path.join(td, f"s_{seed}.spar")
            with open(sp, "w", encoding="utf-8") as f:
                f.write(src)

            results = {}
            seed_ok = True
            err_msg = ""
            ext = ".exe" if HOST_OS == "windows" else ""
            for label, cmd_fn in backends:
                bp = os.path.join(td, f"b_{seed}_{label}{ext}")
                try:
                    rb = run_cmd(cmd_fn(sp, bp))
                    if rb.returncode != 0:
                        seed_ok = False
                        err_msg = f"{label} build failed (rc={rb.returncode}): {(rb.stdout + rb.stderr).strip()[:200]}"
                        break
                    rr = run_cmd([bp], timeout=10)
                    results[label] = (rr.returncode, rr.stdout, rr.stderr)
                except subprocess.TimeoutExpired:
                    seed_ok = False
                    err_msg = f"{label} timed out"
                    break

            if seed_ok:
                ref = results["stage1_O0"]
                if ref[0] != 0:
                    seed_ok = False
                    err_msg = f"stage1_O0 runtime trap rc={ref[0]} stderr={ref[2]!r}"
                else:
                    for label, val in results.items():
                        if val != ref:
                            seed_ok = False
                            err_msg = f"MISMATCH {label}={val!r} vs stage1_O0={ref!r}"
                            break

            if seed_ok:
                passed += 1
            else:
                failed += 1
                print(f"  [FAIL] seed={seed}: {err_msg}")
                if failed <= 3:
                    print("--- Failing program (seed=%d) ---\n%s---" % (seed, src))
                if failed >= 10:
                    print("  (stopping early after 10 failures)")
                    break

        if failed == 0:
            print(f"  [PASS] {passed}/{num_seeds} randomized programs matched bit-for-bit across all {len(backends)} backends")

        # Wave 21A: Self-hosted Zero-C tools/sparmith.spar (29 KB --sandbox binary) 5-Way External-Oracle Fuzzing
        # Compares independent C99 oracle (when a live working gcc/clang is available) against stage1 (O0/O2) & stage2_proto (no-opt/O2)!
        sparmith_src = os.path.join(ROOT, "tools", "sparmith.spar")
        if os.path.exists(sparmith_src):
            rc_chk = run_cmd([SPAR, "check", "--strict", "--strict-taint", "--strict-safety", "--strict-fmt", sparmith_src])
            if rc_chk.returncode != 0:
                failed += 1
                print(f"  [FAIL] tools/sparmith.spar strict checks failed: {(rc_chk.stdout + rc_chk.stderr)[:200]}")
            else:
                ext = ".exe" if HOST_OS == "windows" else ""
                sm_bin = os.path.join(td, f"sparmith{ext}")
                bld_flags = ["--sandbox"] if HOST_OS in ("linux", "darwin", "windows") else []
                rc_sm = run_cmd([SPAR, "build"] + bld_flags + [sparmith_src, "-o", sm_bin])
                if rc_sm.returncode != 0:
                    failed += 1
                    print(f"  [FAIL] tools/sparmith.spar build failed: {(rc_sm.stdout + rc_sm.stderr)[:200]}")
                else:
                    # Red-Team H1/H2: probe live C99 compiler before enabling optional external C oracle
                    # (never trips macOS Zero-Xcode /usr/bin/gcc stub, Clang -Wself-assign/-Wparentheses-equality, or MinGW MSVCRT)
                    c_cc_cmd = None
                    cc_flags = ["-std=c99", "-O3", "-Wall", "-Wno-tautological-compare", "-Wno-self-assign", "-Wno-parentheses-equality", "-Werror"]
                    probe_c = os.path.join(td, "cc_probe.c")
                    probe_b = os.path.join(td, f"cc_probe{ext}")
                    with open(probe_c, "w", encoding="utf-8") as f:
                        f.write('#include <stdio.h>\n#include <stdint.h>\n#include <inttypes.h>\nint main(void){int64_t x=7;x=x;if((x==7))printf("%" PRId64 "\\n",x);return 0;}\n')
                    for cand in ("gcc", "clang"):
                        cc_path = shutil.which(cand)
                        if not cc_path:
                            continue
                        if HOST_OS == "darwin" and cc_path == "/usr/bin/gcc":
                            # Only use /usr/bin/gcc on macOS if Xcode/CLT is actually active (respect Zero-Xcode Macs)
                            rx_x = run_cmd(["xcode-select", "-p"], timeout=5)
                            if rx_x.returncode != 0:
                                continue
                        try:
                            rp = run_cmd([cc_path] + cc_flags + [probe_c, "-o", probe_b], timeout=10)
                            if rp.returncode == 0:
                                rpx = run_cmd([probe_b], timeout=5)
                                if rpx.returncode == 0 and rpx.stdout.strip() == "7":
                                    c_cc_cmd = [cc_path] + cc_flags
                                    break
                        except subprocess.TimeoutExpired:
                            pass

                    c_seeds = max(1, min(20, num_seeds))
                    c_ok = 0
                    for seed in range(1, c_seeds + 1):
                        try:
                            r_sp = run_cmd([sm_bin, str(seed), "spar"], timeout=10)
                            r_cp = run_cmd([sm_bin, str(seed), "c"], timeout=10)
                        except subprocess.TimeoutExpired:
                            failed += 1
                            print(f"  [FAIL] sparmith binary timed out on seed={seed}")
                            break
                        if r_sp.returncode != 0 or r_cp.returncode != 0:
                            failed += 1
                            print(f"  [FAIL] sparmith binary failed on seed={seed}: rc={r_sp.returncode}/{r_cp.returncode}")
                            break
                        sp_f = os.path.join(td, f"sm_{seed}.spar")
                        cp_f = os.path.join(td, f"sm_{seed}.c")
                        with open(sp_f, "w", encoding="utf-8") as f:
                            f.write(r_sp.stdout)
                        with open(cp_f, "w", encoding="utf-8") as f:
                            f.write(r_cp.stdout)

                        sm_res = {}
                        ok_s = True
                        if c_cc_cmd is not None:
                            cb = os.path.join(td, f"sm_c_{seed}{ext}")
                            try:
                                rg = run_cmd(c_cc_cmd + [cp_f, "-o", cb], timeout=15)
                                if rg.returncode != 0:
                                    ok_s = False
                                    print(f"  [FAIL] sparmith seed={seed} C99 oracle build failed: {rg.stderr[:200]}")
                                else:
                                    rr = run_cmd([cb], timeout=10)
                                    sm_res["c99_O3"] = (rr.returncode, rr.stdout.strip(), rr.stderr)
                            except subprocess.TimeoutExpired:
                                ok_s = False
                                print(f"  [FAIL] sparmith seed={seed} C99 oracle timed out")
                        if ok_s:
                            for label, cmd_fn in backends:
                                bp = os.path.join(td, f"sm_{seed}_{label}{ext}")
                                try:
                                    rb = run_cmd(cmd_fn(sp_f, bp), timeout=20)
                                    if rb.returncode != 0:
                                        ok_s = False
                                        print(f"  [FAIL] sparmith seed={seed} {label} build failed: {(rb.stdout + rb.stderr)[:200]}")
                                        break
                                    rr = run_cmd([bp], timeout=10)
                                    sm_res[label] = (rr.returncode, rr.stdout.strip(), rr.stderr)
                                except subprocess.TimeoutExpired:
                                    ok_s = False
                                    print(f"  [FAIL] sparmith seed={seed} {label} timed out")
                                    break
                        if ok_s:
                            vals = list(sm_res.values())
                            if vals[0][0] != 0 or not vals[0][1] or vals[0][2] != "" or len(set(vals)) != 1:
                                failed += 1
                                print(f"  [FAIL] sparmith seed={seed} external-oracle mismatch: {sm_res}")
                                break
                            c_ok += 1
                        else:
                            failed += 1
                            break
                    if c_ok == c_seeds:
                        passed += 1
                        ways = len(backends) + (1 if c_cc_cmd is not None else 0)
                        print(f"  [PASS] Wave 21A tools/sparmith.spar (--sandbox): {c_ok}/{c_seeds} seeds bit-exact across {ways} independent compilers (c99_oracle={c_cc_cmd is not None})")
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
