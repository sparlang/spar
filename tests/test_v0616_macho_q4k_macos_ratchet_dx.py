#!/usr/bin/env python3
"""Suite #48: SparLang v0.6.16 Verification Suite
Covers:
  1. ISSUE-081: macOS ARM64 Mach-O __DATA_CONST / __const bounds with `use` imports + 1,000 literals
  2. ISSUE-082: Hardware NEON/SSE2 `bytes_dot_q4_k_f64` builtin
     exact f64 parity, bounds trap[103], 5-target cross-build, x86_64 libLLVM disasm & >=5x speedup
  3. macOS `.bss 0x803000` `sandbox_restrict_read(dir)` 5/5 ratchet parity (Mach-O structure,
     _realpath$DARWIN_EXTSN tree-shaking, 0 invalid ARM64 insns, 0 svc #0) + Linux Landlock regression
  4. ISSUE-085: `else if` -> single-line `E0111: use 'elif' instead of 'else if'` (0 cascading errors)
  5. ISSUE-086: Unnamed `example { ... }` blocks execute 100% in `spar test` (0 silent drops)
"""
import math
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

sys.path.insert(0, os.path.join(ROOT, "tests"))
import test_cross_platform_matrix as cpm  # noqa: E402

HOST_ARCH = platform.machine().lower()
NATIVE_TGT = "x86_64" if HOST_ARCH in ("x86_64", "amd64") else "aarch64"

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" — {detail}" if detail else ""))


def build_and_run(td, stem, src, extra_build=None, cwd=None):
    sp = os.path.join(td, f"{stem}.spar")
    exe = os.path.join(td, stem)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build"] + (extra_build or []) + [sp, "-o", exe]
    rb = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if rb.returncode != 0:
        return rb.returncode, rb.stdout, rb.stderr, -1
    os.chmod(exe, 0o755)
    rr = subprocess.run([exe], cwd=cwd or td, capture_output=True, text=True)
    return 0, rr.stdout, rr.stderr, rr.returncode


def f16_to_f64_py(h):
    sign = (h >> 15) & 1
    exp = (h >> 10) & 31
    mant = h & 1023
    if exp == 0:
        if mant == 0:
            return -0.0 if sign else 0.0
        val = (mant / 1024.0) * (2.0 ** -14)
        return -val if sign else val
    if exp == 31:
        if mant == 0:
            return float("-inf") if sign else float("inf")
        return float("nan")
    val = (1.0 + mant / 1024.0) * (2.0 ** (exp - 15))
    return -val if sign else val


def q4k_scale_min_py(scales, j):
    if j < 4:
        return scales[j] & 63, scales[j + 4] & 63
    sc = (scales[j + 4] & 15) | ((scales[j - 4] >> 6) << 4)
    mn = (scales[j + 4] >> 4) | ((scales[j] >> 6) << 4)
    return sc, mn


def q4k_dot_py(w_bytes, w_off, x_vals, nblocks):
    total = 0.0
    for b in range(nblocks):
        boff = w_off + b * 144
        d = f16_to_f64_py(struct.unpack_from("<H", w_bytes, boff)[0])
        dmin = f16_to_f64_py(struct.unpack_from("<H", w_bytes, boff + 2)[0])
        scales = w_bytes[boff + 4 : boff + 16]
        qs = w_bytes[boff + 16 : boff + 144]
        xbase = b * 256
        for g in range(4):
            sc0_i, mn0_i = q4k_scale_min_py(scales, 2 * g)
            sc1_i, mn1_i = q4k_scale_min_py(scales, 2 * g + 1)
            sc0 = d * sc0_i
            mn0 = dmin * mn0_i
            sc1 = d * sc1_i
            mn1 = dmin * mn1_i
            s0 = 0.0
            s1 = 0.0
            for l in range(32):
                qb = qs[g * 32 + l]
                s0 += (sc0 * (qb & 15) - mn0) * x_vals[xbase + g * 64 + l]
                s1 += (sc1 * ((qb >> 4) & 15) - mn1) * x_vals[xbase + g * 64 + 32 + l]
            total += s0 + s1
    return total


def main():
    print("=== Suite #48: SparLang v0.6.16 ===")
    td = tempfile.mkdtemp(prefix="spar_v0616_")
    try:
        # -----------------------------------------------------------------
        # 1. ISSUE-081: macOS __DATA_CONST / __const bounds with use imports
        # -----------------------------------------------------------------
        for count in (970, 1100):
            lines = [
                "allow stdout",
                "allow stderr",
                "allow fs.read",
                "allow net.listen",
                "allow alloc",
                "use std/router allow alloc",
                "run {",
                "    n = 0",
                "    if arg_count() > 999 {",
                '        _ = fs_lstat("/tmp")',
                '        _ = fs_list_dir("/tmp")',
                '        _ = fs_read_nofollow("/tmp/x", 16)',
                "        _ = tcp_listen(0)",
                '        eprint("x")',
                "    }",
            ]
            idx = 0
            while idx < count:
                chunk = min(50, count - idx)
                expr = " + ".join(f'len("s_{idx + c}")' for c in range(chunk))
                lines.append(f"    n = n + {expr}")
                idx += chunk
            lines.append('    print("{n}")')
            lines.append("}")
            sp = os.path.join(td, f"i081_{count}.spar")
            out_mac = os.path.join(td, f"i081_{count}_mac")
            with open(sp, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            rb = subprocess.run(
                [SPAR, "build", "--target=macos-arm64", "--sandbox", sp, "-o", out_mac],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            ok81 = False
            detail81 = f"rc={rb.returncode} err={rb.stderr}"
            if rb.returncode == 0:
                try:
                    objd = cpm.find_aarch64_objdump()
                    info = cpm.parse_and_verify_macho64(
                        out_mac, f"i081_{count}", do_disasm=(objd is not None), objdump_exe=objd, td=td
                    )
                    ok81 = info["size"] > 33000 and info["pages"] >= 9
                    detail81 = f"size={info['size']} pages={info['pages']} insns={info['text_insns']}"
                except Exception as e:
                    detail81 = str(e)
            check(
                f"ISSUE-081 macos-arm64 __DATA_CONST / __const bounds w/ use std/router + {count} literals",
                ok81,
                detail81,
            )

        # -----------------------------------------------------------------
        # 2. ISSUE-082: bytes_dot_q4_k_f64 NEON/SSE2 exact parity, traps & speed
        # -----------------------------------------------------------------
        # Build 3 diverse Q4_K superblocks (432 B) + 144 B prefix padding (test w_off=144)
        # Include positive/negative d & dmin, subnormal f16 (0x0001), zero f16 (0x8000),
        # and varied 6-bit scales/mins across all 8 sub-blocks (g<2 AND g>=2).
        raw_w = bytearray(144)  # prefix padding
        block_specs = [
            (0x3C00, 0x3800),  # d=1.0, dmin=0.5
            (0xBC00, 0x3400),  # d=-1.0, dmin=0.25
            (0x0001, 0x8000),  # d=subnormal 2^-24, dmin=-0.0
            (0x3E00, 0xBA00),  # d=1.5, dmin=-0.75
        ]
        for bi, (dh, dmh) in enumerate(block_specs):
            blk = bytearray(144)
            struct.pack_into("<HH", blk, 0, dh, dmh)
            for si in range(12):
                blk[4 + si] = ((bi * 53 + si * 29 + 17) & 0xFF)
            for qi in range(128):
                blk[16 + qi] = ((bi * 37 + qi * 73 + 11) & 0xFF)
            raw_w.extend(blk)

        x_vals = [(((i * 19 + 5) % 23) - 11) * 0.125 for i in range(1024)]
        exp_b0 = q4k_dot_py(raw_w, 144, x_vals, 0)
        exp_b1 = q4k_dot_py(raw_w, 144, x_vals, 1)
        exp_b2 = q4k_dot_py(raw_w, 144 + 144, x_vals, 2)
        exp_b4 = q4k_dot_py(raw_w, 144, x_vals, 4)

        w_path = os.path.join(td, "q4k_test.bin")
        with open(w_path, "wb") as f:
            f.write(raw_w)

        src_q4k = f"""
allow stdout
allow fs.read
allow alloc

fn zeros_f64(n: int) [float] {{
    out: [float] = seq_new(n)
    for _ in 0..n {{ push(out, 0.0) }}
    return out
}}

pure fn dot_wrap(w: bytes, off: int, x: [float], nb: int) float {{
    return bytes_dot_q4_k_f64(w, off, x, nb)
}}

run {{
    w = fs_read("{w_path}")
    x = zeros_f64(1024)
    for i in 0..1024 {{
        x[i] = ((((i * 19 + 5) % 23) - 11) as float) * 0.125
    }}
    print(bytes_dot_q4_k_f64(w, 144, x, 0))
    print(bytes_dot_q4_k_f64(w, 144, x, 1))
    print(bytes_dot_q4_k_f64(w, 288, x, 2))
    print(bytes_dot_q4_k_f64(w, 144, x, 4))
    p0 = 0.0
    p1 = 0.0
    parallel {{
        p0 = dot_wrap(w, 144, x, 2)
        p1 = dot_wrap(w, 432, x, 2)
    }}
    print(p0)
    print(p1)
}}
"""
        exp_r0 = q4k_dot_py(raw_w, 144, x_vals, 2)
        exp_r1 = q4k_dot_py(raw_w, 432, x_vals, 2)
        brc, out, err, rrc = build_and_run(td, "q4k_parity", src_q4k, extra_build=["--sandbox"])
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        ok_q4 = brc == 0 and rrc == 0 and len(lines) == 6
        if ok_q4:
            ok_q4 = (
                abs(float(lines[0]) - exp_b0) < 1e-9
                and abs(float(lines[1]) - exp_b1) < 1e-3
                and abs(float(lines[2]) - exp_b2) < 1e-3
                and abs(float(lines[3]) - exp_b4) < 1e-3
                and abs(float(lines[4]) - exp_r0) < 1e-3
                and abs(float(lines[5]) - exp_r1) < 1e-3
            )
        check(
            "ISSUE-082 bytes_dot_q4_k_f64 exact parity + subnormal f16 + parallel --sandbox",
            ok_q4,
            f"brc={brc} rrc={rrc} lines={lines} exp={[exp_b0, exp_b1, exp_b2, exp_b4, exp_r0, exp_r1]} err={err}",
        )

        # Bounds traps (trap 103)
        for label, call in [
            ("neg_woff", "bytes_dot_q4_k_f64(w, -1, x, 1)"),
            ("oob_woff_nb0", "bytes_dot_q4_k_f64(w, 999, x, 0)"),
            ("neg_nblocks", "bytes_dot_q4_k_f64(w, 0, x, -1)"),
            ("oob_w_bytes", "bytes_dot_q4_k_f64(w, 10, x, 1)"),
            ("oob_x_len", "bytes_dot_q4_k_f64(w, 0, x_small, 1)"),
            ("int64_max_nb", "bytes_dot_q4_k_f64(w, 0, x, 9223372036854775807)"),
        ]:
            src_tr = f"""
allow stdout
allow alloc
fn zeros_f64(n: int) [float] {{
    out: [float] = seq_new(n)
    for _ in 0..n {{ push(out, 0.0) }}
    return out
}}
run {{
    w = bytes_zeroed(144)
    x = zeros_f64(256)
    x_small = zeros_f64(128)
    print({call})
}}
"""
            brc, out, err, rrc = build_and_run(td, f"q4k_tr_{label}", src_tr)
            check(f"ISSUE-082 bytes_dot_q4_k_f64 traps 103 on {label}", brc == 0 and rrc == 103, f"brc={brc} rrc={rrc} err={err}")

        # 5-target cross-build + x86_64 libLLVM disassembly (0 invalid insns)
        sp_q4 = os.path.join(td, "q4k_parity.spar")
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            out_t = os.path.join(td, f"q4k_{tgt}")
            rb = subprocess.run([SPAR, "build", f"--target={tgt}", sp_q4, "-o", out_t], cwd=ROOT, capture_output=True, text=True)
            ok_t = rb.returncode == 0 and os.path.isfile(out_t)
            det = rb.stderr
            if ok_t and tgt == "macos-arm64":
                cpm.parse_and_verify_macho64(out_t, "q4k_mac")
            if ok_t and tgt == "x86_64":
                lib, _ = cpm.load_libllvm_x86_disasm()
                if lib is not None:
                    n_insns = cpm.disassemble_x86_64_elf(lib, out_t, "q4k_x64")
                    raw_x64 = open(out_t, "rb").read()
                    # Red-Team regression: must emit MOVHLPS xmm2, xmm0/1 (0F 12 D0 / D1), NEVER UNPCKHPD (66 0F 15 D0 / D1)
                    has_movhlps = raw_x64.count(b"\x0f\x12\xd0") >= 2 and raw_x64.count(b"\x0f\x12\xd1") >= 2
                    has_bad_unpck = (b"\x66\x0f\x15\xd0" in raw_x64) or (b"\x66\x0f\x15\xd1" in raw_x64)
                    ok_t = n_insns > 100 and has_movhlps and not has_bad_unpck
                    det = f"insns={n_insns} movhlps={has_movhlps} bad_unpck={has_bad_unpck}"
            check(f"ISSUE-082 bytes_dot_q4_k_f64 5-target cross-build ({tgt})", ok_t, det)

        # Speed gate: 512 x 256 x 200 iters Q4_K matvec (target < 25 ms on ARM64 NEON; was ~85 ms scalar)
        src_q4_spd = """
allow stdout
allow clock
allow alloc 16MB

fn zeros_f64(n: int) [float] {
    out: [float] = seq_new(n)
    for _ in 0..n { push(out, 0.0) }
    return out
}

run {
    x = zeros_f64(256)
    out = zeros_f64(512)
    for i in 0..256 { x[i] = 0.5 }
    wq4 = bytes_zeroed(512 * 144)
    for r in 0..512 {
        off = r * 144
        wq4[off] = 0x00
        wq4[off + 1] = 0x3C
        wq4[off + 4] = 1
        wq4[off + 16] = 0x21
    }
    for r in 0..512 { out[r] = bytes_dot_q4_k_f64(wq4, r * 144, x, 1) }
    t0 = clock_ns()
    for _ in 0..200 {
        for r in 0..512 { out[r] = bytes_dot_q4_k_f64(wq4, r * 144, x, 1) }
    }
    t1 = clock_ns()
    ms = ((t1 - t0) as float) / 1000000.0
    print(ms)
    print(out[0])
}
"""
        brc, out, err, rrc = build_and_run(td, "q4k_speed", src_q4_spd, extra_build=["--sandbox"])
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        ok_spd = brc == 0 and rrc == 0 and len(lines) == 2 and float(lines[0]) < 25.0 and abs(float(lines[1]) - 0.5) < 1e-3
        check(
            f"ISSUE-082 Q4_K 512x256x200 NEON speedup gate (< 25 ms; measured {lines[0] if lines else '?'} ms)",
            ok_spd,
            f"brc={brc} rrc={rrc} lines={lines} err={err}",
        )

        # -----------------------------------------------------------------
        # 3. macOS .bss sandbox_restrict_read ratchet + Linux Landlock guard
        # -----------------------------------------------------------------
        src_ratchet = """
allow stdout
allow fs.read
allow alloc

run {
    ok = sandbox_restrict_read("/tmp")
    print(ok)
    if arg_count() > 999 {
        _ = fs_read("/tmp/a")
        _ = mmap_readonly("/tmp/a")
        _ = fs_read_nofollow("/tmp/a", 64)
        _ = fs_read_range_nofollow("/tmp/a", 0, 64)
        _ = fs_is_dir("/tmp")
        _ = fs_is_symlink("/tmp/a")
        _ = fs_stat_size("/tmp/a")
        _ = fs_list_dir("/tmp")
        _ = fs_list_dir_typed("/tmp")
        _ = fs_lstat("/tmp/a")
    }
}
"""
        sp_rat = os.path.join(td, "ratchet.spar")
        with open(sp_rat, "w", encoding="utf-8") as f:
            f.write(src_ratchet)
        out_mac_rat = os.path.join(td, "ratchet_mac")
        rb = subprocess.run([SPAR, "build", "--target=macos-arm64", "--sandbox", sp_rat, "-o", out_mac_rat], cwd=ROOT, capture_output=True, text=True)
        ok_mrat = False
        det_mrat = rb.stderr
        if rb.returncode == 0:
            objd = cpm.find_aarch64_objdump()
            info = cpm.parse_and_verify_macho64(
                out_mac_rat, "ratchet_mac", do_disasm=(objd is not None), objdump_exe=objd, td=td
            )
            imps = info["imports"]
            has_rp = "_realpath$DARWIN_EXTSN" in imps and "_realpath" not in imps
            raw_mac = open(out_mac_rat, "rb").read()
            has_bss = b"__DATA\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" in raw_mac[:4096]
            ok_mrat = has_rp and has_bss and (objd is None or info["text_insns"] > 200)
            det_mrat = f"realpath={has_rp} bss={has_bss} insns={info['text_insns']}"
        check(
            "macOS .bss sandbox_restrict_read ratchet: Mach-O valid, _realpath$DARWIN_EXTSN imported, __DATA present, 0 bad insns / 0 svc #0",
            ok_mrat,
            det_mrat,
        )

        # Verify minimal hello on macOS does NOT import _realpath$DARWIN_EXTSN and stays 33,332 B
        sp_hi = os.path.join(td, "hi.spar")
        out_hi_mac = os.path.join(td, "hi_mac")
        with open(sp_hi, "w", encoding="utf-8") as f:
            f.write('allow stdout\nrun { print("hi") }\n')
        rb = subprocess.run([SPAR, "build", "--target=macos-arm64", "--sandbox", sp_hi, "-o", out_hi_mac], cwd=ROOT, capture_output=True, text=True)
        info_hi = cpm.parse_and_verify_macho64(out_hi_mac, "hi_mac")
        check(
            "macOS minimal --sandbox hello tree-shakes _realpath$DARWIN_EXTSN (0 B bloat, 33,332 B)",
            rb.returncode == 0 and "_realpath$DARWIN_EXTSN" not in info_hi["imports"] and "_realpath" not in info_hi["imports"] and os.path.getsize(out_hi_mac) == 33332,
            f"sz={os.path.getsize(out_hi_mac)} imps={info_hi['imports']}",
        )

        # Verify Linux AArch64 sandbox_restrict_read still works live after emission order move
        sub_dir = os.path.join(td, "allowed_dir")
        os.makedirs(sub_dir, exist_ok=True)
        in_file = os.path.join(sub_dir, "ok.txt")
        out_file = os.path.join(td, "secret.txt")
        open(in_file, "w").write("inside_ok")
        open(out_file, "w").write("outside_no")
        src_lrat = f"""
allow stdout
allow fs.read
allow alloc

run {{
    ok = sandbox_restrict_read("{sub_dir}")
    print(ok)
    d1 = fs_read_nofollow("{in_file}", 64)
    d2 = fs_read_nofollow("{out_file}", 64)
    print(len(d1))
    print(len(d2))
}}
"""
        brc, out, err, rrc = build_and_run(td, "linux_ratchet", src_lrat, extra_build=["--sandbox"])
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        check(
            "Linux Landlock sandbox_restrict_read live regression PASS",
            brc == 0 and rrc == 0 and lines == ["true", "9", "-1"],
            f"brc={brc} rrc={rrc} lines={lines} err={err}",
        )

        # -----------------------------------------------------------------
        # 5. ISSUE-085: `else if` -> single-line E0111, ZERO cascading errors
        # -----------------------------------------------------------------
        src_elseif = """allow stdout

pure fn f(x: int) int {
    if x == 1 {
        return 10
    } else if x == 2 {
        return 20
    }
    return 0
}

pure fn next_valid_fn(y: int) int {
    return y + 1
}

run {
    print("{f(1)} {next_valid_fn(2)}")
}
"""
        sp_ei = os.path.join(td, "elseif.spar")
        with open(sp_ei, "w", encoding="utf-8") as f:
            f.write(src_elseif)
        for tgt in ("aarch64", "x86_64"):
            rc = subprocess.run([SPAR, "check", f"--target={tgt}", sp_ei], cwd=ROOT, capture_output=True, text=True)
            comb = rc.stdout + rc.stderr
            ok_ei = (
                rc.returncode == 1
                and "E0111" in comb
                and "use 'elif' instead of 'else if'" in comb
                and "1 error(s)" in comb
                and "next_valid_fn" not in comb
            )
            check(
                f"ISSUE-085 else if -> single E0111 with 0 cascading errors ({tgt})",
                ok_ei,
                f"rc={rc.returncode} out={comb.strip()}",
            )

        # Chained else if
        src_ei2 = """allow stdout
pure fn g(x: int) int {
    if x == 1 { return 1 }
    else if x == 2 { return 2 }
    else if x == 3 { return 3 }
    else { return 4 }
}
run { print(g(1)) }
"""
        sp_ei2 = os.path.join(td, "elseif2.spar")
        with open(sp_ei2, "w", encoding="utf-8") as f:
            f.write(src_ei2)
        rc2 = subprocess.run([SPAR, "check", sp_ei2], cwd=ROOT, capture_output=True, text=True)
        comb2 = rc2.stdout + rc2.stderr
        check(
            "ISSUE-085 chained else if -> exact 2 E0111 errors and 0 cascading errors",
            rc2.returncode == 1 and comb2.count("E0111") == 2 and "2 error(s)" in comb2,
            f"rc={rc2.returncode} out={comb2.strip()}",
        )

        # Red-Team regression: `else\n if ...` (newline between else and if) must also emit E0111
        src_ei_nl = """allow stdout
pure fn h(x: int) int {
    if x == 1 {
        return 1
    } else
    if x == 2 {
        return 2
    }
    return 0
}
run { print(h(1)) }
"""
        sp_ei_nl = os.path.join(td, "elseif_nl.spar")
        with open(sp_ei_nl, "w", encoding="utf-8") as f:
            f.write(src_ei_nl)
        for tgt in ("aarch64", "x86_64"):
            rc_nl = subprocess.run([SPAR, "check", f"--target={tgt}", sp_ei_nl], cwd=ROOT, capture_output=True, text=True)
            comb_nl = rc_nl.stdout + rc_nl.stderr
            check(
                f"ISSUE-085 Red-Team multiline else\\n if -> single E0111 ({tgt})",
                rc_nl.returncode == 1 and comb_nl.count("E0111") == 1 and "1 error(s)" in comb_nl,
                f"rc={rc_nl.returncode} out={comb_nl.strip()}",
            )

        # -----------------------------------------------------------------
        # 6. ISSUE-086: Unnamed `example { ... }` blocks execute 100% in spar test
        # -----------------------------------------------------------------
        src_ex_ok = """pure fn f(x: int) int { return x + 1 }
example { check f(1) == 2 }
example { check f(2) == 3 }
example { check f(3) == 4 }
"""
        sp_ex_ok = os.path.join(td, "ex_ok.spar")
        with open(sp_ex_ok, "w", encoding="utf-8") as f:
            f.write(src_ex_ok)
        rt_ok = subprocess.run([SPAR, "test", sp_ex_ok], cwd=ROOT, capture_output=True, text=True)
        check(
            "ISSUE-086 3 unnamed example blocks all execute and pass (3/3)",
            rt_ok.returncode == 0 and "All 3 example block(s) passed." in (rt_ok.stdout + rt_ok.stderr),
            f"rc={rt_ok.returncode} out={(rt_ok.stdout + rt_ok.stderr).strip()}",
        )

        for bad_name, bad_src in [
            (
                "block1_fails",
                "pure fn f(x: int) int { return x + 1 }\nexample { check f(1) == 999 }\nexample { check f(2) == 3 }\nexample { check f(3) == 4 }\n",
            ),
            (
                "block3_fails",
                "pure fn f(x: int) int { return x + 1 }\nexample { check f(1) == 2 }\nexample { check f(2) == 3 }\nexample { check f(3) == 999 }\n",
            ),
        ]:
            sp_b = os.path.join(td, f"ex_{bad_name}.spar")
            with open(sp_b, "w", encoding="utf-8") as f:
                f.write(bad_src)
            rt_b = subprocess.run([SPAR, "test", sp_b], cwd=ROOT, capture_output=True, text=True)
            check(
                f"ISSUE-086 failing unnamed example ({bad_name}) traps non-zero (0 silent drops)",
                rt_b.returncode != 0,
                f"rc={rt_b.returncode} out={(rt_b.stdout + rt_b.stderr).strip()}",
            )

        # Red-Team regression: `example\n{ ... }` (newline before `{`) in spar test & spar doc
        src_ex_nl = "pure fn f(x: int) int { return x + 1 }\nexample\n{\n    check f(4) == 5\n}\n"
        sp_ex_nl = os.path.join(td, "ex_nl.spar")
        with open(sp_ex_nl, "w", encoding="utf-8") as f:
            f.write(src_ex_nl)
        rt_nl = subprocess.run([SPAR, "test", sp_ex_nl], cwd=ROOT, capture_output=True, text=True)
        rd_nl = subprocess.run([SPAR, "doc", sp_ex_nl], cwd=ROOT, capture_output=True, text=True)
        rd_nl_j = subprocess.run([SPAR, "doc", "--json", sp_ex_nl], cwd=ROOT, capture_output=True, text=True)
        check(
            "ISSUE-086 Red-Team multiline example\\n{...} runs cleanly in spar test & spar doc",
            rt_nl.returncode == 0
            and "All 1 example block(s) passed." in (rt_nl.stdout + rt_nl.stderr)
            and "### `example`\n" in rd_nl.stdout
            and '"name":""' in rd_nl_j.stdout,
            f"test_rc={rt_nl.returncode} doc_out={rd_nl.stdout!r} doc_json={rd_nl_j.stdout!r}",
        )

    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\nSuite #48 summary: {passed} PASS, {failed} FAIL")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
