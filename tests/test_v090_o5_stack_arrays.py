#!/usr/bin/env python3
"""Suite #66 (v0.9.0 O5): Stack-Allocated Fixed Value Arrays ([int; N], [float; N], [val; N])."""

import ctypes
import glob
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
IS_LINUX_ARM64 = (platform.system() == "Linux" and platform.machine().lower() in ("aarch64", "arm64"))
IS_LINUX_X64 = (platform.system() == "Linux" and platform.machine().lower() in ("x86_64", "amd64"))
NODE = shutil.which("node")

PASS = 0
FAIL = 0


def run(cmd, cwd=ROOT, timeout=90):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def check(name, fn):
    global PASS, FAIL
    try:
        detail = fn()
        PASS += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    except Exception as exc:
        FAIL += 1
        print(f"  [FAIL] {name}: {exc}")


def write_src(td: str, rel: str, code: str) -> str:
    p = os.path.join(td, rel)
    with open(p, "w", encoding="utf-8") as fp:
        fp.write(code)
    return p


def build_and_run(td: str, name: str, code: str, extra_args=None, expect_rc=0):
    src = write_src(td, f"{name}.spar", code)
    out = os.path.join(td, name)
    cmd = [SPAR, "build", src, "-o", out]
    if extra_args:
        cmd.extend(extra_args)
    b = run(cmd)
    if b.returncode != 0:
        raise AssertionError(f"build failed ({b.returncode}): {b.stdout}\n{b.stderr}")
    r = run([out])
    if r.returncode != expect_rc:
        raise AssertionError(
            f"run rc={r.returncode} want {expect_rc}: stdout={r.stdout!r} stderr={r.stderr!r}"
        )
    return out, r.stdout, src


def expect_compile_error(td: str, name: str, code: str, want_code: str, extra_args=None):
    src = write_src(td, f"{name}.spar", code)
    out = os.path.join(td, name)
    cmd = [SPAR, "build", src, "-o", out]
    if extra_args:
        cmd.extend(extra_args)
    b = run(cmd)
    combined = (b.stdout or "") + "\n" + (b.stderr or "")
    if b.returncode == 0:
        raise AssertionError(f"expected compile error {want_code}, but build succeeded!")
    if want_code not in combined:
        raise AssertionError(f"expected {want_code} in diagnostics, got:\n{combined}")


def disasm_x64_find_rep_stosq(bin_path: str):
    """Verify x86_64 ELF64 binary contains valid `cld; rep stosq` (FC F3 48 AB)."""
    raw = open(bin_path, "rb").read()
    if raw[:4] != b"\x7fELF":
        raise AssertionError("not an ELF binary")
    e_machine = struct.unpack_from("<H", raw, 18)[0]
    if e_machine != 62:
        raise AssertionError(f"expected EM_X86_64 (62), got {e_machine}")
    e_phoff = struct.unpack_from("<Q", raw, 32)[0]
    e_phnum = struct.unpack_from("<H", raw, 56)[0]
    text_bytes = b""
    text_va = 0
    for pi in range(e_phnum):
        p_type, p_flags, p_off, p_va, _pa, p_fsz, _msz, _al = struct.unpack_from(
            "<IIQQQQQQ", raw, e_phoff + pi * 56
        )
        if p_type == 1 and (p_flags & 1):
            if p_flags & 2:
                raise AssertionError("W^X violated on x86_64 executable segment")
            text_bytes = raw[p_off : p_off + p_fsz]
            text_va = p_va
            break
    if not text_bytes:
        raise AssertionError("no executable PT_LOAD segment found")
    needle = b"\xfc\xf3\x48\xab"
    pos = text_bytes.find(needle)
    if pos < 0:
        raise AssertionError("did not find `cld; rep stosq` (FC F3 48 AB) in x86_64 .text")

    # Optional libLLVM decode confirmation when available on host
    libs = sorted(glob.glob("/usr/lib/*/libLLVM-*.so*") + glob.glob("/usr/lib/libLLVM*.so*"))
    llvm_note = "raw-bytes"
    if libs:
        try:
            lib = ctypes.CDLL(libs[0])
            for init_fn in (
                "LLVMInitializeX86TargetInfo",
                "LLVMInitializeX86TargetMC",
                "LLVMInitializeX86Disassembler",
            ):
                getattr(lib, init_fn)()
            lib.LLVMCreateDisasm.argtypes = [
                ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p
            ]
            lib.LLVMCreateDisasm.restype = ctypes.c_void_p
            lib.LLVMDisasmInstruction.argtypes = [
                ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint64,
                ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t
            ]
            lib.LLVMDisasmInstruction.restype = ctypes.c_size_t
            lib.LLVMDisasmDispose.argtypes = [ctypes.c_void_p]
            ctx = lib.LLVMCreateDisasm(b"x86_64-unknown-linux-gnu", None, 0, None, None)
            if ctx:
                try:
                    sub = text_bytes[pos : pos + 4]
                    buf = (ctypes.c_ubyte * len(sub))(*sub)
                    out_s = ctypes.create_string_buffer(128)
                    n1 = lib.LLVMDisasmInstruction(ctx, buf, len(sub), text_va + pos, out_s, 128)
                    i1 = out_s.value.decode("utf-8", "replace").strip()
                    sub2 = text_bytes[pos + n1 : pos + 4]
                    buf2 = (ctypes.c_ubyte * len(sub2))(*sub2)
                    n2 = lib.LLVMDisasmInstruction(ctx, buf2, len(sub2), text_va + pos + n1, out_s, 128)
                    i2 = out_s.value.decode("utf-8", "replace").strip()
                    if "cld" not in i1 or "stosq" not in i2:
                        raise AssertionError(f"libLLVM decoded unexpected insns: {i1!r}, {i2!r}")
                    llvm_note = f"libLLVM:{i1}; {i2}"
                finally:
                    lib.LLVMDisasmDispose(ctx)
        except AssertionError:
            raise
        except Exception:
            pass
    return f"va=0x{text_va + pos:x}, {llvm_note}"


def main():
    td = tempfile.mkdtemp(prefix="spar_o5_test_")
    try:
        print("=" * 72)
        print("Suite #66 (v0.9.0 O5): Stack-Allocated Fixed Value Arrays")
        print("=" * 72)

        # 1. Pure 0-allow Keccak-25 + BLAKE3-16 + const size + inspect 0 runtime checks
        def test_pure_int_fixed_arrays():
            code = """allow stdout

const KECCAK_LANES = 25
const UNROLL_N = 8

pure fn keccak_mix(s: [int; KECCAK_LANES]) int {
    acc = 0
    for i in 0..25 {
        ints_set(s, i, s[i] ^ (i * 0x101))
    }
    for i in 0..25 {
        acc += s[i]
    }
    return acc
}

pure fn small_unrolled() int {
    u: [int; UNROLL_N] = [42; UNROLL_N]
    tot = 0
    for i in 0..8 {
        tot += u[i]
    }
    return tot
}

pure fn pure_driver() int {
    st: [int; KECCAK_LANES] = [0; KECCAK_LANES]
    r1 = keccak_mix(st)
    # Reassignment of typed fixed-array binding preserves known length
    st: [int; 25] = [1; 25]
    r2 = keccak_mix(st)
    # BLAKE3-16 state
    b16: [int; 16] = [3; 16]
    s16 = 0
    for i in 0..16 {
        s16 += b16[i]
    }
    return r1 + r2 + s16 + small_unrolled()
}

run {
    print(pure_driver())
}
"""
            _, stdout, src = build_and_run(td, "pure_int_fixed", code)
            # Compute expected result in Python
            s1 = [0 ^ (i * 0x101) for i in range(25)]
            s2 = [1 ^ (i * 0x101) for i in range(25)]
            want = sum(s1) + sum(s2) + (3 * 16) + (42 * 8)
            got = int(stdout.strip())
            if got != want:
                raise AssertionError(f"got {got}, want {want}")

            # Verify spar inspect proves 0 runtime bounds checks inside pure functions
            insp = run([SPAR, "inspect", src, "--json"])
            if insp.returncode != 0:
                raise AssertionError(f"inspect failed: {insp.stderr}")
            info = json.loads(insp.stdout)
            if info.get("alloc_budget", 0) != 0:
                raise AssertionError(f"expected alloc_budget=0, got {info.get('alloc_budget')}")
            fns = {f["name"]: f for f in info.get("functions", [])}
            km = fns.get("keccak_mix", {})
            if km.get("runtime_checks", 99) != 0 or km.get("proven_checks", 0) < 2:
                raise AssertionError(f"keccak_mix bounds not statically proved: {km}")
            return f"sum={got}, keccak_mix proven={km.get('proven_checks')}, runtime_checks=0, alloc_budget=0"

        check("1. Pure 0-allow Keccak-25 / BLAKE3-16 / const N / 0 runtime bounds checks", test_pure_int_fixed_arrays)

        # 2. Pure 0-allow Float Vec4 + Mat4 + O4 auto-vec composition
        def test_pure_float_mat4():
            code = """allow stdout

const MAT4_N = 16

pure fn mat4_mul(a: [float; MAT4_N], b: [float; MAT4_N], out: [float; MAT4_N]) {
    for r in 0..4 {
        for c in 0..4 {
            acc = 0.0
            for k in 0..4 {
                acc = acc + (a[(r * 4) + k] * b[(k * 4) + c])
            }
            floats_set_idx = (r * 4) + c
            out[floats_set_idx] = acc
        }
    }
}

pure fn vec4_dot(x: [float; 4], y: [float; 4]) float {
    s = 0.0
    for i in 0..4 {
        s = s + (x[i] * y[i])
    }
    return s
}

pure fn run_math() int {
    # Identity * scaled matrix + Vec4 dot
    a: [float; 16] = [0.0; 16]
    b: [float; 16] = [2.0; 16]
    out: [float; 16] = [0.0; 16]
    for i in 0..4 {
        a[(i * 4) + i] = 3.0
    }
    mat4_mul(a, b, out)
    # Every entry in out should be 3.0 * 2.0 = 6.0 -> sum = 96.0
    msum = 0.0
    for i in 0..16 {
        msum = msum + out[i]
    }
    v1: [float; 4] = [1.5; 4]
    v2: [float; 4] = [2.0; 4]
    d = vec4_dot(v1, v2)
    # 96.0 + 12.0 = 108.0 -> 1080
    return ((msum + d) * 10.0) as int
}

run {
    print(run_math())
}
"""
            _, stdout, src = build_and_run(td, "pure_float_mat4", code)
            got = int(stdout.strip())
            if got != 1080:
                raise AssertionError(f"got {got}, want 1080")
            insp = run([SPAR, "inspect", src, "--json"])
            info = json.loads(insp.stdout)
            if "alloc" in str(info.get("allowed", "")):
                raise AssertionError(f"unexpected alloc capability: {info.get('allowed')}")
            return f"mat4+vec4*10={got}, pure 0-alloc"

        check("2. Pure 0-allow float Vec4 / Mat4 fixed arrays + O4 loop composition", test_pure_float_mat4)

        # 3. Compile-time fail-closed diagnostics
        def test_compile_time_diagnostics():
            # E0601: N=0, N=65, N=-1 in repeat init and type annotations
            expect_compile_error(td, "err_n0", "run { a = [0; 0]\n }", "E0601")
            expect_compile_error(td, "err_n65", "run { a = [0; 65]\n }", "E0601")
            expect_compile_error(td, "err_neg", "run { a = [0; -2]\n }", "E0601")
            expect_compile_error(td, "err_p65", "fn f(a: [int; 65]) int { return len(a) }\nrun { }", "E0601")
            expect_compile_error(td, "err_pneg", "fn f(a: [int; -4]) int { return len(a) }\nrun { }", "E0601")
            expect_compile_error(td, "err_ret65", "fn f() [int; 65] { return [0; 4] }\nrun { }", "E0601")
            expect_compile_error(td, "err_opt_fix", "run { x: [int; 4]? = none\n }", "E0601")
            expect_compile_error(td, "err_str_ty", "fn f(a: [str; 4]) int { return len(a) }\nrun { }", "E0601")

            # E0603: Static known-length mismatch on typed binding
            expect_compile_error(td, "err_len_mis", "run { x: [int; 4] = [0; 8]\n }", "E0603")
            expect_compile_error(td, "err_len_lit", "run { x: [float; 4] = [1.0, 2.0]\n }", "E0603")

            # E0301: Non-scalar repeat initializer
            expect_compile_error(td, "err_str_rep", 'run { x = ["hi"; 4]\n }', "E0301")

            # E0404: Stack-frame overflow (> 61,440 B total fixed arrays in one fn, 64 KB frame cap)
            # 117 x [0; 64] = 117 x (66 * 8 = 528 B) = 61,776 B > 61,440 B
            arr_lines = "\n".join(f"    a{i} = [0; 64]" for i in range(117))
            overflow_code = f"run {{\n{arr_lines}\n}}\n"
            expect_compile_error(td, "err_frame_ovf", overflow_code, "E0404")

            # E0407: Secret cannot be placed in stack array
            secret_code = """run {
    s = secret_new("hunter2")
    a = [s; 4]
}
"""
            expect_compile_error(td, "err_secret", secret_code, "E0407")
            return "13/13 diagnostics verified (E0601/E0603/E0301/E0404/E0407)"

        check("3. Compile-time fail-closed diagnostics (E0601, E0603, E0301, E0404, E0407)", test_compile_time_diagnostics)

        # 4. Runtime trap 103 when passing wrong-length dynamic sequence to [int; N]
        def test_runtime_length_traps():
            # 4a: Param length mismatch -> trap 103
            code_bad_param = """allow alloc
allow stdout

fn need4(a: [int; 4]) int {
    return a[0] + a[3]
}

run {
    d = ints_new(3)
    ints_set(d, 0, 10)
    ints_set(d, 1, 20)
    ints_set(d, 2, 30)
    print(need4(d))
}
"""
            build_and_run(td, "rt_bad_param", code_bad_param, expect_rc=103)

            # 4b: Typed local binding dynamic mismatch -> trap 103
            code_bad_local = """allow alloc
allow stdout

fn make_dyn(n: int) [int] {
    d = ints_new(n)
    for i in 0..n { ints_set(d, i, i) }
    return d
}

run {
    d = make_dyn(5)
    x: [int; 4] = d
    print(x[0])
}
"""
            build_and_run(td, "rt_bad_local", code_bad_local, expect_rc=103)

            # 4c: Exact dynamic length -> succeeds!
            code_ok_dyn = """allow alloc
allow stdout

fn need4(a: [int; 4]) int {
    return a[0] + a[3]
}

run {
    d = ints_new(4)
    ints_set(d, 0, 11)
    ints_set(d, 1, 22)
    ints_set(d, 2, 33)
    ints_set(d, 3, 44)
    x: [int; 4] = d
    print(need4(x))
}
"""
            _, stdout, _ = build_and_run(td, "rt_ok_dyn", code_ok_dyn, expect_rc=0)
            if stdout.strip() != "55":
                raise AssertionError(f"got {stdout.strip()!r}, want '55'")
            return "bad param -> trap 103, bad local -> trap 103, exact dyn(4) -> 55"

        check("4. Runtime trap 103 on dynamic length mismatch + exact dynamic match", test_runtime_length_traps)

        # 5. spar fmt idempotent formatting of [int; N] and [val; N]
        def test_spar_fmt():
            src = write_src(
                td,
                "fmt_o5.spar",
                "pure fn f(a: [int; 25], b: [float; 4]) int {\n    x: [int; 25] = [0; 25]\n    return x[0] + a[0]\n}\n",
            )
            r1 = run([SPAR, "fmt", src])
            if r1.returncode != 0:
                raise AssertionError(f"spar fmt failed: {r1.stderr}")
            if "[int; 25]" not in r1.stdout or "[0; 25]" not in r1.stdout or "[float; 4]" not in r1.stdout:
                raise AssertionError(f"bad formatting:\n{r1.stdout}")
            if "[int ;" in r1.stdout or "[0 ;" in r1.stdout:
                raise AssertionError(f"extra space before semicolon:\n{r1.stdout}")
            src2 = write_src(td, "fmt_o5_2.spar", r1.stdout)
            r2 = run([SPAR, "fmt", src2])
            if r2.stdout != r1.stdout:
                raise AssertionError("spar fmt not idempotent")
            return "exact `[int; 25]` / `[0; 25]`, 2-pass idempotent"

        check("5. spar fmt formatting & idempotency for `[T; N]` and `[val; N]`", test_spar_fmt)

        # 6. Quantitative benchmark: stack [0; 25] (0 alloc) vs heap ints_new(25)
        def test_benchmark_stack_vs_heap():
            iters = 3000000 if platform.system() == "Darwin" else 200000
            stack_code = f"""allow stdout

pure fn step_stack(seed: int) int {{
    s: [int; 25] = [seed; 25]
    acc = 0
    for j in 0..25 {{
        ints_set(s, j, s[j] ^ (j * 17))
        acc += s[j]
    }}
    return acc
}}

run {{
    tot = 0
    for i in 0..{iters} {{
        tot += step_stack(i)
    }}
    print(tot)
}}
"""
            heap_code = f"""allow alloc
allow stdout

fn step_heap(seed: int) int {{
    s = ints_new(25)
    for j in 0..25 {{
        ints_set(s, j, seed)
    }}
    acc = 0
    for j in 0..25 {{
        ints_set(s, j, s[j] ^ (j * 17))
        acc += s[j]
    }}
    return acc
}}

run {{
    tot = 0
    for i in 0..{iters} {{
        tot += step_heap(i)
    }}
    print(tot)
}}
"""
            s_bin, _, _ = build_and_run(td, "bench_stack", stack_code)
            h_bin, _, _ = build_and_run(td, "bench_heap", heap_code)

            # Take min of 3 runs for each binary to eliminate single-sample P-core/E-core scheduling jitter
            s_times = []
            h_times = []
            rs = None
            rh = None
            for _ in range(3):
                t0 = time.perf_counter()
                rs = run([s_bin])
                s_times.append((time.perf_counter() - t0) * 1000.0)
                t1 = time.perf_counter()
                rh = run([h_bin])
                h_times.append((time.perf_counter() - t1) * 1000.0)
            dt_stack = min(s_times)
            dt_heap = min(h_times)

            if rs.stdout.strip() != rh.stdout.strip():
                raise AssertionError(f"checksum mismatch: stack={rs.stdout.strip()} heap={rh.stdout.strip()}")
            speedup = dt_heap / max(dt_stack, 0.001)
            if speedup < 1.5:
                raise AssertionError(
                    f"expected >= 1.5x speedup for stack [0; 25] vs heap ints_new(25), got {speedup:.2f}x "
                    f"(stack={dt_stack:.2f}ms, heap={dt_heap:.2f}ms)"
                )
            return f"stack={dt_stack:.1f}ms vs heap={dt_heap:.1f}ms ({speedup:.2f}x faster, 0 heap allocs)"

        check("6. Quantitative benchmark: stack `[seed; 25]` vs heap `ints_new(25)` (200K iters)", test_benchmark_stack_vs_heap)

        # 7. Cross-platform 5-target --sandbox builds + x86_64 `cld; rep stosq` + Node Wasm32 live run
        def test_cross_platform_and_wasm():
            cross_src = write_src(
                td,
                "o5_cross.spar",
                """allow stdout

pure fn sum_state(s: [int; 25]) int {
    acc = 0
    for i in 0..25 {
        acc += s[i]
    }
    return acc
}

run {
    a: [int; 25] = [7; 25]
    b: [float; 4] = [2.5; 4]
    print(sum_state(a) + ((b[0] * 4.0) as int))
}
""",
            )
            targets = [
                ("aarch64", "o5_a64"),
                ("x86_64", "o5_x64"),
                ("macos-arm64", "o5_mac"),
                ("windows-x86_64", "o5_win64.exe"),
                ("windows-arm64", "o5_wina64.exe"),
            ]
            x64_path = None
            for tgt, fname in targets:
                outp = os.path.join(td, fname)
                b = run([SPAR, "build", f"--target={tgt}", "--sandbox", cross_src, "-o", outp])
                if b.returncode != 0:
                    raise AssertionError(f"--target={tgt} --sandbox failed: {b.stdout}\n{b.stderr}")
                raw = open(outp, "rb").read()
                if tgt == "x86_64":
                    x64_path = outp
                elif tgt in ("macos-arm64", "windows-arm64"):
                    # Zero raw `svc #0` (0xD4000001) on Darwin / Windows ARM64
                    if b"\x01\x00\x00\xd4" in raw:
                        raise AssertionError(f"{tgt} binary contains forbidden raw `svc #0`")

            x64_info = disasm_x64_find_rep_stosq(x64_path)

            # Live native execution of --sandbox build on host
            host_bin = os.path.join(td, "o5_a64" if IS_LINUX_ARM64 else "o5_x64")
            if IS_LINUX_ARM64 or IS_LINUX_X64:
                rh = run([host_bin])
                if rh.returncode != 0 or rh.stdout.strip() != "185":
                    raise AssertionError(f"host --sandbox run failed: rc={rh.returncode}, out={rh.stdout!r}")

            # Wasm32 build + live Node.js execution
            wasm_src = write_src(
                td,
                "o5_wasm.spar",
                """allow alloc
allow stdout

fn sum16(a: [int; 16]) int {
    s = 0
    for i in 0..16 {
        s += a[i]
    }
    return s
}

run {
    a: [int; 16] = [5; 16]
    f: [float; 4] = [1.5; 4]
    print(sum16(a) + ((f[0] + f[3]) as int))
}
""",
            )
            wasm_out = os.path.join(td, "o5_wasm.wasm")
            bw = run([SPAR, "build", "--target=wasm32", wasm_src, "-o", wasm_out])
            if bw.returncode != 0:
                raise AssertionError(f"wasm32 build failed: {bw.stdout}\n{bw.stderr}")

            wasm_note = f"wasm={os.path.getsize(wasm_out)}B"
            if NODE:
                js = r"""
const fs = require('fs');
const bytes = fs.readFileSync(process.argv[2]);
let mem = null;
let out = '';
const imports = {
  wasi_snapshot_preview1: {
    fd_write(fd, iovs, iovs_len, nwritten) {
      const dv = new DataView(mem.buffer);
      let written = 0;
      for (let i = 0; i < iovs_len; i++) {
        const ptr = dv.getUint32(iovs + i * 8, true);
        const len = dv.getUint32(iovs + i * 8 + 4, true);
        out += Buffer.from(mem.buffer, ptr, len).toString('utf8');
        written += len;
      }
      dv.setUint32(nwritten, written, true);
      return 0;
    },
    proc_exit(code) { process.exit(code); },
    clock_time_get(id, prec, outPtr) {
      new DataView(mem.buffer).setBigUint64(outPtr, 0n, true);
      return 0;
    },
    random_get(buf, len) { return 0; }
  }
};
WebAssembly.instantiate(bytes, imports).then(({ instance }) => {
  mem = instance.exports.memory;
  instance.exports._start();
  process.stdout.write(out);
});
"""
                jsp = write_src(td, "run_wasm.js", js)
                rn = run([NODE, jsp, wasm_out])
                if rn.returncode != 0 or rn.stdout.strip() != "83":
                    raise AssertionError(f"node wasm32 failed: rc={rn.returncode}, out={rn.stdout!r}, err={rn.stderr!r}")
                wasm_note += ", node=83"

            return f"5-target --sandbox OK, x64({x64_info}), {wasm_note}"

        check("7. 5-target --sandbox builds + x86_64 `cld; rep stosq` + Wasm32 live run", test_cross_platform_and_wasm)

        # 8. Red-Team C1: Bounds-check elision bypass via vty != dty (empty [], cross-type, erased seq)
        def test_rt_c1_reassignment_soundness():
            # Variant A: x: [float; 64] = [] -> compile error E0603 (cannot set known_len=64 on 0-len [])
            expect_compile_error(
                td, "rt_c1_a",
                "run {\n    x: [float; 64] = [0.0; 64]\n    x: [float; 64] = []\n    x[63] = 1.0\n}\n",
                "E0603",
            )
            # Variant B: x: [int; 64] = [1.0] -> compile error E0301
            expect_compile_error(
                td, "rt_c1_b",
                "run {\n    x: [int; 64] = [0; 64]\n    x: [int; 64] = [1.0]\n    ints_set(x, 63, 7)\n}\n",
                "E0301",
            )
            # Variant C: erased nested seq outer[0] -> runtime trap 103 (never OOB write!)
            code_c = """run {
    outer = [[1]]
    x: [int; 64] = [0; 64]
    x: [int; 64] = outer[0]
    ints_set(x, 63, 7)
}
"""
            build_and_run(td, "rt_c1_c", code_c, expect_rc=103)
            return "C1 Variants A(E0603), B(E0301), C(trap 103) all blocked"

        check("8. Red-Team C1: vty != dty reassignment OOB bypass blocked (Variants A/B/C)", test_rt_c1_reassignment_soundness)

        # 9. Red-Team C2 + H1 + H3: zero-call seq-returning fn, pure fn leak E0401, return length E0603/trap 103, Result Err
        def test_rt_c2_h1_h3_returns():
            # C2: zero-call fn returning [int; 4] must save x30 and NOT hang/crash!
            code_c2 = """allow alloc
allow stdout

fn id4(a: [int; 4]) [int; 4] {
    return a
}

run {
    a: [int; 4] = [7; 4]
    b = id4(a)
    print(b[0] + b[3])
}
"""
            _, out_c2, _ = build_and_run(td, "rt_c2_id4", code_c2)
            if out_c2.strip() != "14":
                raise AssertionError(f"C2 id4 got {out_c2!r}, want '14'")

            # H1: pure fn returning [int; 25] must fail closed with E0401 (no silent mmap!)
            expect_compile_error(
                td, "rt_h1_pure_ret",
                "pure fn leak() [int; 25] {\n    return [0; 25]\n}\nrun { _ = leak()\n }\n",
                "E0401",
            )

            # H1b: Result Err returning stack array (promoted safely, no UAF!)
            code_h1b = """allow alloc
allow stdout

fn mk_err() int ! [int] {
    fail [9; 4]
}

fn fwd_err() int ! [int] {
    r = mk_err()
    return r
}

run {
    _ = fwd_err() catch e {
        print(e[0] + e[3])
        0
    }
}
"""
            _, out_h1b, _ = build_and_run(td, "rt_h1_res_err", code_h1b)
            if out_h1b.strip() != "18":
                raise AssertionError(f"H1b Result Err got {out_h1b!r}, want '18'")

            # H3: return length mismatch -> compile-time E0603 & runtime trap 103
            expect_compile_error(
                td, "rt_h3_static",
                "allow alloc\nfn lie() [int; 25] {\n    return [0; 4]\n}\nrun { _ = lie()\n }\n",
                "E0603",
            )
            code_h3_dyn = """allow alloc
fn lie_dyn(n: int) [int; 4] {
    d = ints_new(n)
    return d
}
run {
    _ = lie_dyn(3)
}
"""
            build_and_run(td, "rt_h3_dyn", code_h3_dyn, expect_rc=103)
            return "C2 id4=14, H1 pure-ret E0401 + Result-Err=18, H3 static E0603 + dyn trap 103"

        check("9. Red-Team C2/H1/H3: zero-call return LR, pure-ret E0401, Result Err, return length", test_rt_c2_h1_h3_returns)

        # 10. Red-Team H2 + H4: Record methods O5 validation/trap 103 + mixed record/arena/array frame overflow E0404
        def test_rt_h2_h4_methods_and_frame():
            # H2a: Record method invalid [int; 999] -> E0601
            expect_compile_error(
                td, "rt_h2_bad",
                "record Box { v: int\n fn bad(a: [int; 999]) int { return v }\n}\nrun { }\n",
                "E0601",
            )
            # H2b: Record method runtime trap 103 on wrong dynamic length
            code_h2_trap = """allow alloc
record Box {
    v: int
    fn take4(a: [int; 4]) int {
        return v + a[0] + a[3]
    }
}
run {
    b = Box(v: 1)
    d = ints_new(2)
    _ = b.take4(d)
}
"""
            build_and_run(td, "rt_h2_trap", code_h2_trap, expect_rc=103)

            # H2c: Record method exact length works with 0 allocs
            code_h2_ok = """allow stdout
record Box {
    v: int
    fn take4(a: [int; 4]) int {
        return v + a[0] + a[3]
    }
}
run {
    b = Box(v: 10)
    a: [int; 4] = [5; 4]
    print(b.take4(a))
}
"""
            _, out_h2, _ = build_and_run(td, "rt_h2_ok", code_h2_ok)
            if out_h2.strip() != "20":
                raise AssertionError(f"H2c got {out_h2!r}, want '20'")

            # H4: 116 x [0; 64] (61,248 B <= 61,440 B) + big record (560 B -> 61,808 B > 61,440 B) -> E0404!
            fields = "\n".join(f"    f{i}: int = {i}" for i in range(70))
            arr116 = "\n".join(f"    a{i} = [0; 64]" for i in range(116))
            code_h4 = f"""record Big70 {{
{fields}
}}
run {{
{arr116}
    r = Big70()
}}
"""
            expect_compile_error(td, "rt_h4_rec_ovf", code_h4, "E0404")
            return "H2 method E0601/trap103/ok=20, H4 mixed array+record E0404"

        check("10. Red-Team H2/H4: Record method O5 enforcement + mixed st[72] overflow E0404", test_rt_h2_h4_methods_and_frame)

        # 11. Red-Team M1 + M2 + L1: Nested/compound E0601, local-to-local E0603, bool reject, unknown ident no desync
        def test_rt_m1_m2_l1():
            # M1: nested [[int; 999]], Result [int; 999] ! str, record field [int; 999], int ! [int; 4] no leak
            expect_compile_error(td, "rt_m1_nest", "fn f(x: [[int; 999]]) {}\nrun { }\n", "E0601")
            expect_compile_error(td, "rt_m1_res", "fn f() [int; 999] ! str { fail \"x\" }\nrun { }\n", "E0601")
            expect_compile_error(td, "rt_m1_fld", "record Bad { a: [int; 999] }\nrun { }\n", "E0601")

            # M2: local-to-local length mismatch caught statically with E0603!
            expect_compile_error(
                td, "rt_m2_loc",
                "run {\n    a: [int; 8] = [0; 8]\n    b: [int; 4] = a\n}\n",
                "E0603",
            )
            # L1: [true; 4] rejected with E0301; [0; UNKNOWN] rejected cleanly with E0601 (no E0109 desync)
            expect_compile_error(td, "rt_l1_bool", "run { x = [true; 4]\n }\n", "E0301")
            expect_compile_error(td, "rt_l1_unk", "run { x = [0; NO_SUCH_CONST]\n }\n", "E0601")
            return "M1 nested/Result/field E0601, M2 local->local E0603, L1 bool/ident clean"

        check("11. Red-Team M1/M2/L1: Nested/compound E0601, local-to-local E0603, bool/ident", test_rt_m1_m2_l1)

        # 12. Red-Team C3 + H5: Wasm32 i32 array literals + static E0603 + runtime length trap
        def test_rt_c3_h5_wasm():
            # H5a: Wasm32 static E0603 & invalid return type E0601
            expect_compile_error(
                td, "rt_h5_w603", "allow alloc\nrun { x: [int; 4] = [0; 8]\n }\n", "E0603",
                extra_args=["--target=wasm32"],
            )
            expect_compile_error(
                td, "rt_h5_wret", "allow alloc\nfn f() [int; 65] { return [0; 4] }\nrun { }\n", "E0601",
                extra_args=["--target=wasm32"],
            )
            # C3: Wasm32 [true, false] and ["hi", "lo"] must emit valid WebAssembly bytecode!
            wasm_c3 = write_src(
                td, "rt_c3_wasm.spar",
                'allow alloc\nallow stdout\nrun {\n    bs = [true, false]\n    ss = ["hi", "lo"]\n    print(len(bs) + len(ss))\n}\n',
            )
            wasm_c3_out = os.path.join(td, "rt_c3.wasm")
            bc3 = run([SPAR, "build", "--target=wasm32", wasm_c3, "-o", wasm_c3_out])
            if bc3.returncode != 0:
                raise AssertionError(f"C3 wasm32 build failed: {bc3.stdout}\n{bc3.stderr}")

            # H5b: Wasm32 dynamic length mismatch must trap (unreachable) at runtime!
            wasm_h5 = write_src(
                td, "rt_h5_trap.spar",
                "allow alloc\nfn need4(a: [int; 4]) int { return a[0] }\nrun {\n    d = ints_new(3)\n    _ = need4(d)\n}\n",
            )
            wasm_h5_out = os.path.join(td, "rt_h5_trap.wasm")
            bh5 = run([SPAR, "build", "--target=wasm32", wasm_h5, "-o", wasm_h5_out])
            if bh5.returncode != 0:
                raise AssertionError(f"H5b wasm32 build failed: {bh5.stdout}\n{bh5.stderr}")

            note = "builds OK"
            if NODE:
                jsp = write_src(
                    td, "run_wasm_rt.js",
                    r"""
const fs = require('fs');
const bytes = fs.readFileSync(process.argv[2]);
let mem = null;
let out = '';
const imports = {
  wasi_snapshot_preview1: {
    fd_write(fd, iovs, iovs_len, nwritten) {
      const dv = new DataView(mem.buffer);
      let written = 0;
      for (let i = 0; i < iovs_len; i++) {
        const ptr = dv.getUint32(iovs + i * 8, true);
        const len = dv.getUint32(iovs + i * 8 + 4, true);
        out += Buffer.from(mem.buffer, ptr, len).toString('utf8');
        written += len;
      }
      dv.setUint32(nwritten, written, true);
      return 0;
    },
    proc_exit(code) { process.exit(code); },
    clock_time_get(id, prec, outPtr) { new DataView(mem.buffer).setBigUint64(outPtr, 0n, true); return 0; },
    random_get(buf, len) { return 0; }
  }
};
WebAssembly.instantiate(bytes, imports).then(({ instance }) => {
  mem = instance.exports.memory;
  instance.exports._start();
  process.stdout.write(out);
}).catch(e => { process.stderr.write(String(e)); process.exit(99); });
""",
                )
                rc3 = run([NODE, jsp, wasm_c3_out])
                if rc3.returncode != 0 or rc3.stdout.strip() != "4":
                    raise AssertionError(f"C3 node failed: rc={rc3.returncode}, out={rc3.stdout!r}, err={rc3.stderr!r}")
                rh5 = run([NODE, jsp, wasm_h5_out])
                if rh5.returncode == 0:
                    raise AssertionError("H5b wasm32 did not trap on wrong dynamic length!")
                note = "C3 node=4 (valid i32/str bytecode), H5b node trapped on dyn(3)"
            return f"H5 E0603/E0601 OK, {note}"

        check("12. Red-Team C3/H5: Wasm32 valid i32/str array bytecode + E0603 + dyn length trap", test_rt_c3_h5_wasm)

        # 13. ISSUE-102 regression: large dynamic stack frames (> 8 KB, up to 64 KB) with 252+ record-default [] expansions
        def test_issue_102_dynamic_frames():
            code_102 = """allow stdout
allow alloc 64MB

record Box {
    f0: [int] = []
    f1: [int] = []
    f2: [int] = []
    f3: [int] = []
    f4: [int] = []
    f5: [int] = []
    f6: [int] = []
    f7: [int] = []
    f8: [int] = []
    f9: [int] = []
    f10: [int] = []
    f11: [int] = []
    f12: [int] = []
    f13: [int] = []
}

fn many_boxes() int {
    # 24 x (112 B record + 14 x 16 B empty seqs) = 8,064 B -> triggers dynamic 12 KB stack frame!
    xs = [
        Box(), Box(), Box(), Box(), Box(), Box(), Box(), Box(),
        Box(), Box(), Box(), Box(), Box(), Box(), Box(), Box(),
        Box(), Box(), Box(), Box(), Box(), Box(), Box(), Box()
    ]
    return len(xs)
}

run {
    print(many_boxes())
}
"""
            _, stdout, src = build_and_run(td, "issue_102_boxes", code_102)
            if stdout.strip() != "24":
                raise AssertionError(f"ISSUE-102 got {stdout.strip()!r}, want '24'")
            # Verify all 5 native targets compile cleanly with dynamic frame patching
            for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
                outp = os.path.join(td, f"issue102_{tgt}")
                b = run([SPAR, "build", f"--target={tgt}", "--sandbox", src, "-o", outp])
                if b.returncode != 0:
                    raise AssertionError(f"ISSUE-102 --target={tgt} failed: {b.stdout}\n{b.stderr}")
            return "24 Box() (336 [] defaults, >8KB dynamic frame) -> 24 + 5-target --sandbox OK"

        check("13. ISSUE-102 regression: >8 KB dynamic stack frames (24 Box() / 336 [] defaults) across 5 targets", test_issue_102_dynamic_frames)

        print(f"\nSuite #66 Summary: {PASS} passed, {FAIL} failed")
        return 0 if FAIL == 0 else 1
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
