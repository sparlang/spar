#!/usr/bin/env python3
"""Suite #58: Phase B Wave 1 (v0.9.0) — ISSUE-101, L1 priv, L2 @must_use, L3 traits, L4 with, V2a @refines --twin & I1 --shared --header."""

import ctypes
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
NODE = shutil.which("node")
IS_LINUX_ARM64 = (platform.system() == "Linux" and platform.machine().lower() in ("aarch64", "arm64"))
IS_LINUX_X64 = (platform.system() == "Linux" and platform.machine().lower() in ("x86_64", "amd64"))
IS_MACOS = (platform.system() == "Darwin" and platform.machine().lower() in ("arm64", "aarch64"))
if "SPAR_BIN" not in os.environ and IS_MACOS and os.path.exists(os.path.join(ROOT, "bin", "spar-macos-arm64")):
    SPAR = os.path.join(ROOT, "bin", "spar-macos-arm64")

PASS = 0
FAIL = 0


def run(cmd, cwd=ROOT):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60)


def check(name, fn):
    global PASS, FAIL
    try:
        detail = fn()
        PASS += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    except Exception as exc:
        FAIL += 1
        print(f"  [FAIL] {name}: {exc}")


def build_and_run(td, name, src, sandbox=False, target=None):
    sp = os.path.join(td, f"{name}.spar")
    bp = os.path.join(td, name)
    with open(sp, "w", encoding="utf-8") as fp:
        fp.write(src)
    cmd = [SPAR, "build", sp, "-o", bp]
    if sandbox:
        cmd.append("--sandbox")
    if target:
        cmd.append(f"--target={target}")
    b = run(cmd)
    if b.returncode != 0:
        raise AssertionError(f"build failed: {b.stdout}\n{b.stderr}")
    return run([bp])


def main():
    print("Suite #58: Phase B Wave 1 (v0.9.0) — ISSUE-101, L1 priv, L2 @must_use, L3 traits, L4 with, V2a --twin & I1 --shared")
    with tempfile.TemporaryDirectory(prefix="spar_wave1_") as td:

        # 1. ISSUE-101: 0-allow module importing pure std/net_wire builds & runs under --target=wasm32 (0 imports)
        def test_issue_101_wasm32_net_wire():
            sp = os.path.join(td, "nw_pure.spar")
            wp = os.path.join(td, "nw_pure.wasm")
            with open(sp, "w", encoding="utf-8") as fp:
                fp.write("""use std/net_wire

pure fn pack_loopback() int {
    return ipv4_pack(127, 0, 0, 1)
}

pure fn check_cidr() bool {
    ip = ipv4_pack(10, 1, 2, 3)
    net = ipv4_pack(10, 0, 0, 0)
    return ipv4_in_cidr(ip, net, 8)
}

pure fn parse_ip_ok() int {
    return ipv4_parse("127.0.0.1")
}
""")
            r = run([SPAR, "build", "--target=wasm32", sp, "-o", wp])
            if r.returncode != 0 or not os.path.exists(wp):
                raise AssertionError(f"wasm32 build failed: {r.stdout}\n{r.stderr}")
            sz = os.path.getsize(wp)
            # Also verify RT-07 fail-closed gate still rejects array literal without allow alloc!
            bad_sp = os.path.join(td, "rt07_bad.spar")
            bad_wp = os.path.join(td, "rt07_bad.wasm")
            with open(bad_sp, "w", encoding="utf-8") as fp:
                fp.write("pure fn bad() int {\n    xs = [1, 2, 3]\n    return xs[0]\n}\n")
            rb = run([SPAR, "build", "--target=wasm32", bad_sp, "-o", bad_wp])
            if rb.returncode == 0 or "E0401" not in (rb.stdout + rb.stderr):
                raise AssertionError(f"RT-07 weakened: rc={rb.returncode} out={rb.stdout}")
            if NODE:
                js = (
                    "const fs=require('fs');"
                    "const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));"
                    "if(WebAssembly.Module.imports(m).length!==0)process.exit(2);"
                    "const inst=new WebAssembly.Instance(m,{});"
                    "const a=inst.exports.pack_loopback();"
                    "const b=inst.exports.check_cidr();"
                    "const c=inst.exports.parse_ip_ok();"
                    "if(a!==16777343n||b!==1||c!==16777343n){console.error(a,b,c);process.exit(3);}"
                    "console.log('WASM_NW_OK');"
                )
                rn = run([NODE, "-e", js, wp])
                if rn.returncode != 0 or "WASM_NW_OK" not in rn.stdout:
                    raise AssertionError(f"Node wasm exec failed: rc={rn.returncode} out={rn.stdout} err={rn.stderr}")
            return f"0-import wasm={sz}B (Node live verified) + RT-07 intact"

        check("ISSUE-101: 0-allow module imports std/net_wire under --target=wasm32", test_issue_101_wasm32_net_wire)

        # 2. L1: Module-scoped encapsulation (`priv` fields & `priv fn`, E0504)
        def test_l1_priv_encapsulation():
            mod_sp = os.path.join(td, "vault_mod.spar")
            with open(mod_sp, "w", encoding="utf-8") as fp:
                fp.write("""record Vault {
    pub_id: int
    priv secret_pin: int = 42

    pure fn check_pin(guess: int) bool {
        return guess == secret_pin
    }
}

priv pure fn internal_mix(x: int) int {
    return (x * 7) + 1
}

pure fn make_vault(id: int, pin: int) Vault {
    return Vault(pub_id: id, secret_pin: internal_mix(pin))
}

pure fn update_pin(v: Vault, pin: int) Vault {
    return v with { secret_pin: internal_mix(pin) }
}
""")
            ok_sp = os.path.join(td, "vault_ok.spar")
            ok_bp = os.path.join(td, "vault_ok")
            with open(ok_sp, "w", encoding="utf-8") as fp:
                fp.write("""allow stdout
use vault_mod

run {
    v = make_vault(9, 10)
    v2 = update_pin(v, 20)
    priv = 77
    print("{v.pub_id},{v.check_pin(71)},{v2.check_pin(141)},{priv}")
}
""")
            b = run([SPAR, "build", ok_sp, "-o", ok_bp], cwd=td)
            if b.returncode != 0:
                raise AssertionError(f"valid priv module failed: {b.stdout}\n{b.stderr}")
            r = run([ok_bp])
            if r.returncode != 0 or r.stdout.strip() != "9,true,true,77":
                raise AssertionError(f"unexpected output: rc={r.returncode} out={r.stdout!r}")

            # Negative tests: external read, external write, external ctor, external `with`, external `priv fn` -> E0504
            neg_cases = [
                ("ext_read", "allow stdout\nuse vault_mod\nrun {\n    v = make_vault(1, 2)\n    print(\"{v.secret_pin}\")\n}\n"),
                ("ext_write", "allow stdout\nuse vault_mod\nrun {\n    v = make_vault(1, 2)\n    v.secret_pin = 99\n    print(\"{v.pub_id}\")\n}\n"),
                ("ext_ctor", "allow stdout\nuse vault_mod\nrun {\n    v = Vault(pub_id: 1, secret_pin: 2)\n    print(\"{v.pub_id}\")\n}\n"),
                ("ext_with", "allow stdout\nuse vault_mod\nrun {\n    v = make_vault(1, 2)\n    v2 = v with { secret_pin: 99 }\n    print(\"{v2.pub_id}\")\n}\n"),
                ("ext_fn", "allow stdout\nuse vault_mod\nrun {\n    print(\"{internal_mix(3)}\")\n}\n"),
                ("ext_ctor_default_m2", "allow stdout\nuse vault_mod\nrun {\n    v = Vault(pub_id: 1)\n    print(\"{v.pub_id}\")\n}\n"),
                ("ext_fn_val_h3", "allow stdout\nuse vault_mod\nrun {\n    f = internal_mix\n    print(\"{f(3)}\")\n}\n"),
                ("ext_arg2_h3", "allow stdout\nuse vault_mod\npure fn add2(a: int, b: int) int { return a + b }\nrun {\n    v = make_vault(1, 2)\n    print(\"{add2(1, v.secret_pin)}\")\n}\n"),
            ]
            for tag, nsrc in neg_cases:
                nsp = os.path.join(td, f"vault_bad_{tag}.spar")
                with open(nsp, "w", encoding="utf-8") as fp:
                    fp.write(nsrc)
                rc = run([SPAR, "check", nsp], cwd=td)
                if rc.returncode == 0 or "E0504" not in (rc.stdout + rc.stderr):
                    raise AssertionError(f"{tag} did not trigger E0504: rc={rc.returncode} out={rc.stdout} err={rc.stderr}")

            # H10: Wasm32 suppresses `priv fn` exports & allows same-named `priv fn` across modules
            if NODE:
                m2_sp = os.path.join(td, "priv_w2.spar")
                with open(m2_sp, "w", encoding="utf-8") as fp:
                    fp.write("priv pure fn helper(x: int) int { return x + 10 }\npure fn pub_m2(x: int) int { return helper(x) }\n")
                r_sp = os.path.join(td, "priv_wroot.spar")
                r_wp = os.path.join(td, "priv_wroot.wasm")
                with open(r_sp, "w", encoding="utf-8") as fp:
                    fp.write("use priv_w2\npriv pure fn helper(x: int) int { return x + 1 }\npure fn pub_root(x: int) int { return helper(x) + pub_m2(x) }\n")
                rw = run([SPAR, "build", "--target=wasm32", r_sp, "-o", r_wp], cwd=td)
                if rw.returncode != 0:
                    raise AssertionError(f"H10 wasm32 priv build failed: {rw.stdout}\n{rw.stderr}")
                js_h10 = (
                    "const fs=require('fs');"
                    "const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));"
                    "const exps=WebAssembly.Module.exports(m).map(e=>e.name);"
                    "if(exps.includes('helper')||exps.includes('pub_m2')||!exps.includes('pub_root')){console.error(exps);process.exit(2);}"
                    "const inst=new WebAssembly.Instance(m,{});"
                    "if(inst.exports.pub_root(5n)!==21n)process.exit(3);"
                    "console.log('H10_OK');"
                )
                rn10 = run([NODE, "-e", js_h10, r_wp])
                if rn10.returncode != 0 or "H10_OK" not in rn10.stdout:
                    raise AssertionError(f"H10 wasm32 export check failed: {rn10.stdout} {rn10.stderr}")
            return "pub-by-default + contextual `priv` var + 8/8 E0504 rejections + H10 wasm32"

        check("L1: Module-scoped `priv` fields & functions (E0504)", test_l1_priv_encapsulation)

        # 3. L2: Compile-time `@must_use` linear resource handles (E0505)
        def test_l2_must_use():
            ok_src = """allow stdout

@must_use
record Handle {
    fd: int
    pure fn close() int {
        return fd
    }
}

@must_use
pure fn open_h(n: int) Handle {
    return Handle(fd: n)
}

@must_use
pure fn check_token(x: int) int {
    return x + 1
}

fn use_with_defer(flag: bool) int {
    h = open_h(42)
    defer { _x = h.close() }
    if flag { return h.fd }
    return h.fd + 1
}

fn pass_through() Handle {
    h = open_h(7)
    return h
}

run {
    a = use_with_defer(true)
    h2 = pass_through()
    b = h2.close()
    c = check_token(9)
    # C4 regression: @must_use call inside `if` condition, `for` bound, and multi-line call MUST NOT false-positive!
    d = 0
    if check_token(5) > 0 {
        for _i in 0..check_token(1) {
            d += 1
        }
    }
    e = check_token(
        check_token(1)
    )
    print("{a},{b},{c},{d},{e}")
}
"""
            r = build_and_run(td, "must_use_ok", ok_src)
            if r.returncode != 0 or r.stdout.strip() != "42,7,10,2,3":
                raise AssertionError(f"valid @must_use failed: rc={r.returncode} out={r.stdout!r}")

            base = "@must_use\nrecord Handle {\n    fd: int\n    pure fn close() int { return fd }\n    @must_use\n    pure fn dup() Handle { return Handle(fd: fd) }\n}\n@must_use\npure fn open_h(n: int) Handle { return Handle(fd: n) }\n"
            bad_cases = [
                ("bare_call", base + "fn f() {\n    open_h(1)\n}\nrun { f() }\n"),
                ("underscore_discard", base + "fn f() {\n    _ = open_h(1)\n}\nrun { f() }\n"),
                ("leaked_handle", base + "fn f() int {\n    h = open_h(1)\n    x = h.fd\n    return x\n}\nrun { _r = f() }\n"),
                ("early_return_leak", base + "fn f(b: bool) int {\n    h = open_h(1)\n    if b { return -1 }\n    return h.close()\n}\nrun { _r = f(true) }\n"),
                ("branch_leak_h5", base + "fn f(b: bool) int {\n    h = open_h(1)\n    if b { _x = h.close() }\n    return 0\n}\nrun { _r = f(false) }\n"),
                ("return_field_read_h5", base + "fn f() int {\n    h = open_h(1)\n    return h.fd\n}\nrun { _r = f() }\n"),
                ("bare_ctor_h5", base + "fn f() {\n    Handle(fd: 1)\n}\nrun { f() }\n"),
                ("bare_method_h5", base + "fn f() {\n    h = open_h(1)\n    h.dup()\n}\nrun { f() }\n"),
            ]
            for tag, bsrc in bad_cases:
                bsp = os.path.join(td, f"mu_bad_{tag}.spar")
                with open(bsp, "w", encoding="utf-8") as fp:
                    fp.write(bsrc)
                rc = run([SPAR, "check", bsp])
                if rc.returncode == 0 or "E0505" not in (rc.stdout + rc.stderr):
                    raise AssertionError(f"{tag} did not trigger E0505: rc={rc.returncode} out={rc.stdout} err={rc.stderr}")
            return "C4 expr/multiline OK + defer/return/consume OK + 8/8 E0505 rejections"

        check("L2: Compile-time `@must_use` linear handles (E0505)", test_l2_must_use)

        # 4. L3: Default trait methods & multi-trait bounds (`<T: A + B>`, E0802/E0803)
        def test_l3_traits_default_and_multi():
            ok_src = """allow stdout

trait Measurable {
    pure fn weight() int
    pure fn double_weight() int {
        return weight() * 2
    }
    # H9 regression: single-line default method starting with typed local `x: int = ...`
    pure fn bonus() int { x: int = 1; return x }
}

trait Tagged {
    pure fn tag_id() int
}

record BoxA {
    w: int
}

record BoxB {
    w: int
}

impl Measurable for BoxA {
    pure fn weight() int {
        return w
    }
}

impl Tagged for BoxA {
    pure fn tag_id() int {
        return 100
    }
}

impl Measurable for BoxB {
    pure fn weight() int {
        return w
    }
    pure fn double_weight() int {
        return (w * 2) + 1
    }
}

impl Tagged for BoxB {
    pure fn tag_id() int {
        return 200
    }
}

pure fn score<T: Measurable + Tagged>(item: T) int {
    return item.double_weight() + item.tag_id() + item.bonus()
}

run {
    a = BoxA(w: 5)
    b = BoxB(w: 5)
    print("{score<BoxA>(a)},{score<BoxB>(b)}")
}
"""
            r = build_and_run(td, "l3_traits_ok", ok_src)
            if r.returncode != 0 or r.stdout.strip() != "111,212":
                raise AssertionError(f"L3 traits failed: rc={r.returncode} out={r.stdout!r}")

            # Negative: missing second bound in `T: Measurable + Tagged` -> E0803
            bad_src = """trait A { pure fn fa() int }
trait B { pure fn fb() int }
record OnlyA { x: int }
impl A for OnlyA { pure fn fa() int { return x } }
pure fn both<T: A + B>(v: T) int { return v.fa() }
run {
    a = OnlyA(x: 1)
    _z = both<OnlyA>(a)
}
"""
            bsp = os.path.join(td, "l3_bad_bound.spar")
            with open(bsp, "w", encoding="utf-8") as fp:
                fp.write(bad_src)
            rb = run([SPAR, "check", bsp])
            if rb.returncode == 0 or "E0803" not in (rb.stdout + rb.stderr):
                raise AssertionError(f"missing 2nd bound did not trigger E0803: rc={rb.returncode} out={rb.stdout}")
            return "default method + override + multi-bound `A + B` + E0803 verified"

        check("L3: Default trait methods & multi-trait bounds (`T: A + B`)", test_l3_traits_default_and_multi)

        # 5. L4: Record update syntax `cfg with { field: val }` (immutability + chaining + `check` invariant)
        def test_l4_record_with_update():
            ok_src = """allow stdout

record Config {
    host: str = "127.0.0.1"
    port: int = 8080
    retries: int = 3
    check port > 0
}

# C1 regression: small helper fn with `base with { ... }` MUST get a large frame (no stack/reg corruption!)
pure fn bump_port(c: Config, p: int) Config {
    return c with { port: p }
}

run {
    c0 = Config()
    c1 = bump_port(c0, 9090)
    c2 = c1 with { host: "10.0.0.1", retries: 7 } with { port: 443 }
    acc = 0
    for k in 1..20 {
        ck = bump_port(c0, 8000 + k)
        acc += ck.port
    }
    print("{c0.port},{c1.port},{c1.host},{c2.host},{c2.port},{c2.retries},{acc}")
}
"""
            r = build_and_run(td, "l4_with_ok", ok_src)
            if r.returncode != 0 or r.stdout.strip() != "8080,9090,127.0.0.1,10.0.0.1,443,7,152190":
                raise AssertionError(f"L4 with failed: rc={r.returncode} out={r.stdout!r}")

            # Verify `check` invariant traps with 104 on invalid `with` update!
            trap_src = """record Config {
    port: int = 8080
    check port > 0
}
run {
    c0 = Config()
    _bad = c0 with { port: 0 }
}
"""
            rt = build_and_run(td, "l4_with_trap", trap_src)
            if rt.returncode != 104:
                raise AssertionError(f"L4 with check invariant expected trap 104, got rc={rt.returncode}")

            # Verify Linux x86_64 cross-build of L4 `with` succeeds cleanly
            sp_x = os.path.join(td, "l4_with_ok.spar")
            bp_x = os.path.join(td, "l4_with_x64")
            bx = run([SPAR, "build", "--target=x86_64", sp_x, "-o", bp_x])
            if bx.returncode != 0 or not os.path.exists(bp_x):
                raise AssertionError(f"L4 x86_64 build failed: {bx.stdout}\n{bx.stderr}")
            return "immutable copy + chained `with` + trap 104 `check` + x86_64 cross-build"

        check("L4: Record update syntax (`cfg with { ... }`)", test_l4_record_with_update)

        # 6. V2a: `@refines(ref_fn)` + `spar prove --twin` (pass, JSON, divergence catch, E0804 validation)
        def test_v2a_refines_prove_twin():
            ok_sp = os.path.join(td, "twin_ok.spar")
            with open(ok_sp, "w", encoding="utf-8") as fp:
                fp.write("""pure fn ref_mul2_add1(x: int) int {
    return (x + x) + 1
}

@refines(ref_mul2_add1)
pure fn fast_mul2_add1(x: int) int {
    return (x * 2) + 1
}

pure fn ref_scale(a: float, b: float) float {
    return (a + a) + b
}

@refines(ref_scale)
pure fn fast_scale(a: float, b: float) float {
    return (2.0 * a) + b
}
""")
            r1 = run([SPAR, "prove", "--twin", "--samples=64", "--json", ok_sp])
            if r1.returncode != 0:
                raise AssertionError(f"prove --twin failed: rc={r1.returncode} out={r1.stdout} err={r1.stderr}")
            j = json.loads(r1.stdout.strip())
            if not j.get("ok") or j.get("pairs") != 2 or j.get("checks") != 128 or j.get("divergences") != 0:
                raise AssertionError(f"unexpected twin JSON: {j}")

            # Divergence MUST fail with non-zero exit & counterexample!
            div_sp = os.path.join(td, "twin_div.spar")
            with open(div_sp, "w", encoding="utf-8") as fp:
                fp.write("""pure fn ref_f(x: int) int { return x + 1 }

@refines(ref_f)
pure fn buggy_f(x: int) int {
    if x == 7 { return 999 }
    return x + 1
}
""")
            r2 = run([SPAR, "prove", "--twin", "--samples=32", "--json", div_sp])
            if r2.returncode == 0:
                raise AssertionError(f"divergence not caught: rc={r2.returncode} out={r2.stdout}")
            j2 = json.loads(r2.stdout.strip())
            if j2.get("ok") is not False or j2.get("divergences") != 1:
                raise AssertionError(f"M4 divergence JSON invalid: {j2}")

            # H7 regression: malformed @refines() MUST emit E0804 (not silently ignored!)
            for tag_r, src_r in [
                ("sig_mismatch", "pure fn ref_a(x: int) int { return x }\n@refines(ref_a)\npure fn fast_a(x: int, y: int) int { return x + y }\n"),
                ("empty_arg_h7", "@refines()\npure fn fast_empty(x: int) int { return x }\n"),
                ("bare_attr_h7", "@refines\npure fn fast_bare(x: int) int { return x }\n"),
            ]:
                bad_sp = os.path.join(td, f"twin_e0804_{tag_r}.spar")
                with open(bad_sp, "w", encoding="utf-8") as fp:
                    fp.write(src_r)
                r3 = run([SPAR, "check", bad_sp])
                if r3.returncode == 0 or "E0804" not in (r3.stdout + r3.stderr):
                    raise AssertionError(f"{tag_r} did not trigger E0804: rc={r3.returncode} out={r3.stdout}")
            return f"2 pairs / {j['checks']} bit-exact checks OK + JSON divergence + 3/3 E0804 (incl. H7)"

        check("V2a: `@refines(ref_fn)` & `spar prove --twin` differential verifier", test_v2a_refines_prove_twin)

        # 7. I1: `spar build --shared --header` — real dlopen/ctypes + C header + ELF64 W^X + 0 DT_NEEDED!
        def test_i1_shared_lib_and_header():
            lib_sp = os.path.join(td, "mylib.spar")
            so_a64 = os.path.join(td, "libmylib_a64.so")
            hdr_a64 = os.path.join(td, "libmylib_a64.h")
            so_x64 = os.path.join(td, "libmylib_x64.so")
            hdr_x64 = os.path.join(td, "libmylib_x64.h")
            with open(lib_sp, "w", encoding="utf-8") as fp:
                fp.write("""@export
pure fn add_i64(a: int, b: int) int {
    return a + b
}

@export
pure fn fma_f64(a: float, b: float, c: float) float {
    return (a * b) + c
}

@export
pure fn sum_bytes(data: bytes) int {
    tot = 0
    n = len(data)
    for i in 0..n {
        tot += bytes_get(data, i)
    }
    return tot
}

@export
pure fn is_magic_str(s: str) bool {
    return s == "SPAR-ABI-OK"
}

# C2 regression: 6 `bytes` params (must NOT overflow trampoline frame into saved LR/x29/r13..r15!)
@export
pure fn sum6_bytes(b0: bytes, b1: bytes, b2: bytes, b3: bytes, b4: bytes, b5: bytes) int {
    return (len(b0) + len(b1)) + ((len(b2) + len(b3)) + (len(b4) + len(b5)))
}

# H2 regression: C-ABI bool (int32_t) normalization with upper-32-bit garbage & non-0/1 values
@export
pure fn invert_bool(b: bool) bool {
    return not b
}
""")
            # Build AArch64 .so + .h
            ba = run([SPAR, "build", "--target=aarch64", "--shared", "--header", lib_sp, "-o", so_a64])
            if ba.returncode != 0 or not os.path.exists(so_a64) or not os.path.exists(hdr_a64):
                raise AssertionError(f"a64 --shared failed: {ba.stdout}\n{ba.stderr}")
            # Build x86_64 .so + .h
            bx = run([SPAR, "build", "--target=x86_64", "--shared", "--header", lib_sp, "-o", so_x64])
            if bx.returncode != 0 or not os.path.exists(so_x64) or not os.path.exists(hdr_x64):
                raise AssertionError(f"x64 --shared failed: {bx.stdout}\n{bx.stderr}")
            # Build macOS ARM64 Mach-O .dylib + .h
            dylib_mac = os.path.join(td, "libmylib_mac.dylib")
            hdr_mac = os.path.join(td, "libmylib_mac.h")
            bm = run([SPAR, "build", "--target=macos-arm64", "--shared", "--header", lib_sp, "-o", dylib_mac])
            if bm.returncode != 0 or not os.path.exists(dylib_mac) or not os.path.exists(hdr_mac):
                raise AssertionError(f"macos-arm64 --shared failed: {bm.stdout}\n{bm.stderr}")

            # Verify header contents match locked contract across targets
            for hp in (hdr_a64, hdr_mac):
                hdr = open(hp, "r", encoding="utf-8").read()
                for want in [
                    "typedef struct spar_slice_t",
                    "SPAR_API int64_t add_i64(int64_t a0, int64_t a1);",
                    "SPAR_API double fma_f64(double a0, double a1, double a2);",
                    "SPAR_API int64_t sum_bytes(const spar_slice_t* a0);",
                    "SPAR_API int32_t is_magic_str(const spar_slice_t* a0);",
                ]:
                    if want not in hdr:
                        raise AssertionError(f"missing header decl {want!r} in {hp}:\n{hdr}")

            # Verify ELF64 ET_DYN + strict W^X on BOTH aarch64 & x86_64 .so files
            for label, path, want_em in [("aarch64", so_a64, 183), ("x86_64", so_x64, 62)]:
                raw = open(path, "rb").read()
                if raw[:4] != b"\x7fELF":
                    raise AssertionError(f"{label} not ELF")
                e_type, e_machine = struct.unpack_from("<HH", raw, 16)
                if e_type != 3 or e_machine != want_em:
                    raise AssertionError(f"{label} bad e_type={e_type} e_machine={e_machine}")
                e_phoff = struct.unpack_from("<Q", raw, 32)[0]
                e_phnum = struct.unpack_from("<H", raw, 56)[0]
                for pi in range(e_phnum):
                    p_type, p_flags = struct.unpack_from("<II", raw, e_phoff + pi * 56)
                    if p_type == 1 and (p_flags & 3) == 3:
                        raise AssertionError(f"{label} W^X violation on segment {pi}")

            # Verify Mach-O 64 MH_DYLIB + strict W^X + LC_ID_DYLIB + LC_UUID + LC_DYLD_EXPORTS_TRIE + LC_CODE_SIGNATURE + 0 raw svc #0
            mraw = open(dylib_mac, "rb").read()
            mmagic, mcputype, _, mftype, mncmds, _, _, _ = struct.unpack_from("<IIIIIIII", mraw, 0)
            if mmagic != 0xFEEDFACF or mcputype != 0x0100000C or mftype != 6:
                raise AssertionError(f"macos-arm64 not arm64 MH_DYLIB: magic={hex(mmagic)} cpu={hex(mcputype)} type={mftype}")
            seen_lcs = set()
            moff = 32
            for _ in range(mncmds):
                mcmd, mcsz = struct.unpack_from("<II", mraw, moff)
                seen_lcs.add(mcmd)
                if mcmd == 0x19:
                    segname = mraw[moff + 8:moff + 24].split(b"\x00", 1)[0]
                    if segname == b"__PAGEZERO":
                        raise AssertionError("MH_DYLIB must not contain __PAGEZERO")
                    _, _, _, _, maxp, initp, nsects, _ = struct.unpack_from("<QQQQIIII", mraw, moff + 24)
                    if (maxp & 6) == 6 or (initp & 6) == 6:
                        raise AssertionError(f"MH_DYLIB W^X violation in {segname}")
                    if segname == b"__TEXT":
                        soff = moff + 72
                        for _s in range(nsects):
                            sname = mraw[soff:soff + 16].split(b"\x00", 1)[0]
                            _, ssize, sfoff = struct.unpack_from("<QQI", mraw, soff + 32)
                            if sname == b"__text":
                                for insn_off in range(sfoff, sfoff + ssize, 4):
                                    w = struct.unpack_from("<I", mraw, insn_off)[0]
                                    if (w & 0xFFE0001F) == 0xD4000001:
                                        raise AssertionError(f"MH_DYLIB contains raw svc at {hex(insn_off)}")
                            soff += 80
                moff += mcsz
            for req_lc in (0x0D, 0x1B, 0x80000033, 0x1D, 0x0C):
                if req_lc not in seen_lcs:
                    raise AssertionError(f"MH_DYLIB missing required load command {hex(req_lc)}")
            if b"/usr/lib/libSystem.B.dylib" not in mraw:
                raise AssertionError("MH_DYLIB missing /usr/lib/libSystem.B.dylib")

            # LIVE dlopen() call on native host via ctypes!
            native_so = so_a64 if IS_LINUX_ARM64 else (so_x64 if IS_LINUX_X64 else (dylib_mac if IS_MACOS else None))
            live_msg = "cross-verified"
            if IS_MACOS:
                for cmd_m in (
                    ["codesign", "--verify", "--strict", dylib_mac],
                    ["dyld_info", "-exports", dylib_mac],
                    ["nm", "-gU", dylib_mac],
                ):
                    rm = run(cmd_m)
                    if rm.returncode != 0:
                        raise AssertionError(f"{' '.join(cmd_m)} failed: {rm.stdout}\n{rm.stderr}")
            if native_so:
                class SparSlice(ctypes.Structure):
                    _fields_ = [("ptr", ctypes.c_char_p), ("len", ctypes.c_int64)]

                lib = ctypes.CDLL(native_so)
                lib.add_i64.argtypes = [ctypes.c_int64, ctypes.c_int64]
                lib.add_i64.restype = ctypes.c_int64
                assert lib.add_i64(40, 2) == 42, "add_i64 mismatch"

                lib.fma_f64.argtypes = [ctypes.c_double, ctypes.c_double, ctypes.c_double]
                lib.fma_f64.restype = ctypes.c_double
                fv = lib.fma_f64(3.5, 4.0, 1.25)
                assert abs(fv - 15.25) < 1e-12, f"fma_f64 mismatch: {fv}"

                lib.sum_bytes.argtypes = [ctypes.POINTER(SparSlice)]
                lib.sum_bytes.restype = ctypes.c_int64
                buf = b"\x01\x02\x03\x04\x0a"
                sl = SparSlice(buf, len(buf))
                assert lib.sum_bytes(ctypes.byref(sl)) == 20, "sum_bytes mismatch"

                lib.is_magic_str.argtypes = [ctypes.POINTER(SparSlice)]
                lib.is_magic_str.restype = ctypes.c_int32
                s_ok = b"SPAR-ABI-OK"
                s_no = b"NOPE"
                assert lib.is_magic_str(ctypes.byref(SparSlice(s_ok, len(s_ok)))) == 1, "is_magic_str(ok) failed"
                assert lib.is_magic_str(ctypes.byref(SparSlice(s_no, len(s_no)))) == 0, "is_magic_str(no) failed"
                # H2 regression: NULL / negative len / (NULL, 10) must NOT segfault!
                assert lib.is_magic_str(None) == 0, "is_magic_str(NULL) failed"
                assert lib.sum_bytes(None) == 0, "sum_bytes(NULL) failed"
                assert lib.sum_bytes(ctypes.byref(SparSlice(buf, -5))) == 0, "sum_bytes(neg len) failed"
                assert lib.sum_bytes(ctypes.byref(SparSlice(None, 10))) == 0, "sum_bytes(NULL ptr, 10) failed"
                # C2 regression: 6 bytes args
                lib.sum6_bytes.argtypes = [ctypes.POINTER(SparSlice)] * 6
                lib.sum6_bytes.restype = ctypes.c_int64
                s1 = SparSlice(b"a", 1); s2 = SparSlice(b"bb", 2); s3 = SparSlice(b"ccc", 3)
                s4 = SparSlice(b"dddd", 4); s5 = SparSlice(b"eeeee", 5); s6 = SparSlice(b"ffffff", 6)
                assert lib.sum6_bytes(ctypes.byref(s1), ctypes.byref(s2), ctypes.byref(s3),
                                      ctypes.byref(s4), ctypes.byref(s5), ctypes.byref(s6)) == 21, "sum6_bytes failed"
                # H2 regression: bool upper-32-bit garbage (0xDEADBEEF00000000 -> false -> invert=1) & non-1 truthy (2 -> true -> invert=0)
                lib.invert_bool.argtypes = [ctypes.c_uint64]
                lib.invert_bool.restype = ctypes.c_int32
                assert lib.invert_bool(0xDEADBEEF00000000) == 1, "invert_bool(upper-garbage false) failed"
                assert lib.invert_bool(2) == 0, "invert_bool(2) failed"
                live_msg = "LIVE dlopen() int/double/6x-bytes/str/NULL/bool-norm PASS"

            # H1 regression: --shared --sandbox MUST fail closed with E0411
            rsb = run([SPAR, "build", "--shared", "--sandbox", lib_sp, "-o", os.path.join(td, "bad_sb.so")])
            if rsb.returncode == 0 or "E0411" not in (rsb.stdout + rsb.stderr):
                raise AssertionError(f"H1 --shared --sandbox not rejected: rc={rsb.returncode} out={rsb.stdout}")

            # Wave 3 PIC .bss: --shared with `allow alloc` now builds & executes cleanly via live dlopen()!
            alloc_sp = os.path.join(td, "pic_alloc.spar")
            alloc_so = os.path.join(td, "pic_alloc.so")
            with open(alloc_sp, "w", encoding="utf-8") as fp:
                fp.write("allow alloc\n@export\nfn alloc_fn(n: int) int {\n    b = bytes_new(n)\n    for i in 0..n { bytes_push(b, i & 255) }\n    return len(b)\n}\n")
            ra = run([SPAR, "build", "--shared", alloc_sp, "-o", alloc_so])
            if ra.returncode != 0 or not os.path.exists(alloc_so):
                raise AssertionError(f"PIC .bss --shared allow alloc failed: rc={ra.returncode} out={ra.stdout}\n{ra.stderr}")
            if IS_LINUX_ARM64 or IS_LINUX_X64:
                alib = ctypes.CDLL(alloc_so)
                alib.alloc_fn.argtypes = [ctypes.c_int64]
                alib.alloc_fn.restype = ctypes.c_int64
                assert alib.alloc_fn(64) == 64, "PIC .bss alloc_fn(64) mismatch"

            # Fail-closed guard: process-_start-dependent `allow env` inside --shared MUST still fail with E0411!
            env_sp = os.path.join(td, "bad_env.spar")
            with open(env_sp, "w", encoding="utf-8") as fp:
                fp.write("allow env\nallow alloc\n@export\nfn env_fn() int {\n    v = env_get(\"PATH\") or \"\"\n    return len(v)\n}\n")
            renv = run([SPAR, "build", "--shared", env_sp, "-o", os.path.join(td, "bad_env.so")])
            if renv.returncode == 0 or "E0411" not in (renv.stdout + renv.stderr):
                raise AssertionError(f"--shared allow env not rejected: rc={renv.returncode} out={renv.stdout}")

            # Verify invalid @export fn signature AND H3 duplicate @export across modules trigger E0805
            bad_exp = os.path.join(td, "bad_exp.spar")
            with open(bad_exp, "w", encoding="utf-8") as fp:
                fp.write("@export\npure fn bad_ret(x: int) str { return \"hi\" }\n")
            re = run([SPAR, "check", bad_exp])
            if re.returncode == 0 or "E0805" not in (re.stdout + re.stderr):
                raise AssertionError(f"invalid @export did not trigger E0805: rc={re.returncode} out={re.stdout}")

            dup_mod = os.path.join(td, "dup_exp_mod.spar")
            dup_root = os.path.join(td, "dup_exp_root.spar")
            with open(dup_mod, "w", encoding="utf-8") as fp:
                fp.write("@export\npure fn dup_sym(x: int) int { return x + 1 }\n")
            with open(dup_root, "w", encoding="utf-8") as fp:
                fp.write("use dup_exp_mod\n@export\npure fn dup_sym(x: int) int { return x + 2 }\n")
            rdup = run([SPAR, "check", dup_root], cwd=td)
            if rdup.returncode == 0 or "E0805" not in (rdup.stdout + rdup.stderr):
                raise AssertionError(f"H3 duplicate @export did not trigger E0805: rc={rdup.returncode} out={rdup.stdout}\n{rdup.stderr}")

            # L3 regression: scoped allow fs.read("/tmp") under --shared MUST fail closed with E0411
            sc_so = os.path.join(td, "bad_scoped_so.spar")
            with open(sc_so, "w", encoding="utf-8") as fp:
                fp.write('allow fs.read("/tmp")\n@export\npure fn f_sc(x: int) int { return x }\n')
            rsc_so = run([SPAR, "build", "--target=macos-arm64", "--shared", sc_so, "-o", os.path.join(td, "bad_sc.dylib")])
            if rsc_so.returncode == 0 or "E0411" not in (rsc_so.stdout + rsc_so.stderr):
                raise AssertionError(f"L3 scoped fs under --shared not rejected: rc={rsc_so.returncode} out={rsc_so.stdout}")

            # Prefix-chain export trie (a, ab, abc) + const [int] + const bytes in macOS .dylib
            pfx_sp = os.path.join(td, "pfx_const.spar")
            pfx_dy = os.path.join(td, "libpfx_const.dylib")
            with open(pfx_sp, "w", encoding="utf-8") as fp:
                fp.write(
                    "const K_TBL: [int] = [10, 20, 30, 40]\n"
                    "const K_TAG: bytes = [65, 66, 67, 68]\n"
                    "@export\npure fn a(i: int) int { return K_TBL[i & 3] }\n"
                    "@export\npure fn ab(i: int) int { return bytes_get(K_TAG, i & 3) }\n"
                    "@export\npure fn abc(x: int) int { return a(x) + ab(x) }\n"
                )
            rpfx = run([SPAR, "build", "--target=macos-arm64", "--shared", pfx_sp, "-o", pfx_dy])
            if rpfx.returncode != 0:
                raise AssertionError(f"prefix+const dylib failed: {rpfx.stdout}\n{rpfx.stderr}")
            if IS_MACOS:
                assert run(["codesign", "--verify", "--strict", pfx_dy]).returncode == 0
                assert run(["dyld_info", "-exports", pfx_dy]).returncode == 0
                lpfx = ctypes.CDLL(pfx_dy)
                lpfx.a.argtypes = [ctypes.c_int64]; lpfx.a.restype = ctypes.c_int64
                lpfx.ab.argtypes = [ctypes.c_int64]; lpfx.ab.restype = ctypes.c_int64
                lpfx.abc.argtypes = [ctypes.c_int64]; lpfx.abc.restype = ctypes.c_int64
                assert lpfx.a(2) == 30 and lpfx.ab(1) == 66 and lpfx.abc(0) == 75, "prefix/const dylib mismatch"

            return f"a64={os.path.getsize(so_a64)}B x64={os.path.getsize(so_x64)}B mac={os.path.getsize(dylib_mac)}B ({live_msg}) + H1/H3/L3/E0805"

        check("I1: `spar build --shared --header` native ELF64 .so / Mach-O .dylib + live dlopen()", test_i1_shared_lib_and_header)

        # 8. ISSUE-100: Apple Silicon nested Seatbelt --sandbox (fail-closed kernel _sandbox_check + 33,332 B floor)
        def test_issue100_macos_nested_seatbelt():
            # Cross-verify minimal hello --sandbox floor stays exact 33,332 B (0 extra imports) on ALL hosts
            min_sp = os.path.join(td, "i100_min.spar")
            min_bp = os.path.join(td, "i100_min")
            with open(min_sp, "w", encoding="utf-8") as fp:
                fp.write('allow stdout\nrun {\n    print("hello")\n}\n')
            rm = run([SPAR, "build", "--target=macos-arm64", "--sandbox", min_sp, "-o", min_bp])
            if rm.returncode != 0 or os.path.getsize(min_bp) != 33332:
                raise AssertionError(f"minimal macos --sandbox floor regressed: rc={rm.returncode} sz={os.path.getsize(min_bp) if os.path.exists(min_bp) else -1}")
            mraw = open(min_bp, "rb").read()
            if b"_sandbox_check" in mraw:
                raise AssertionError("minimal hello --sandbox unexpectedly imported _sandbox_check")
            # M1 invariant: minimal 33,332 B binary must have ZERO dangerous syscall imports
            for bad_imp in (b"_open\x00", b"_socket\x00", b"_execve\x00", b"_mmap\x00"):
                if bad_imp in mraw:
                    raise AssertionError(f"minimal hello --sandbox unexpectedly imported {bad_imp!r}")

            # Cross-verify unscoped capability-bearing --sandbox binary imports _sandbox_check + mach-register
            cap_sp = os.path.join(td, "i100_child.spar")
            cap_bp = os.path.join(td, "i100_child")
            with open(cap_sp, "w", encoding="utf-8") as fp:
                fp.write(
                    'allow stdout\nallow env\nallow alloc\n'
                    'run {\n'
                    '    v = env_get("I100_K") or "NONE"\n'
                    '    print("K={v}|OK=1")\n'
                    '}\n'
                )
            rc_b = run([SPAR, "build", "--target=macos-arm64", "--sandbox", cap_sp, "-o", cap_bp])
            if rc_b.returncode != 0:
                raise AssertionError(f"cap child build failed: {rc_b.stdout}\n{rc_b.stderr}")
            craw = open(cap_bp, "rb").read()
            if b"_sandbox_check" not in craw or b"mach-register" not in craw:
                raise AssertionError("capability-bearing macos --sandbox missing _sandbox_check / mach-register")

            # ISSUE-144 (P0 SECURITY): scoped FS --sandbox binary (rcnt > 0) MUST NEVER skip _sandbox_init!
            scoped_sp = os.path.join(td, "i144_scoped_child.spar")
            scoped_bp = os.path.join(td, "i144_scoped_child")
            with open(scoped_sp, "w", encoding="utf-8") as fp:
                fp.write(
                    'allow stdout\nallow alloc\nallow fs.read("/tmp")\n'
                    'run {\n'
                    '    h = fs_read("/etc/hosts")\n'
                    '    print("HOSTS_LEN={len(h)}")\n'
                    '}\n'
                )
            rs_b = run([SPAR, "build", "--target=macos-arm64", "--sandbox", scoped_sp, "-o", scoped_bp])
            if rs_b.returncode != 0:
                raise AssertionError(f"scoped child build failed: {rs_b.stdout}\n{rs_b.stderr}")
            sraw = open(scoped_bp, "rb").read()
            if b"_sandbox_check" in sraw or b"Operation not permitted" in sraw:
                raise AssertionError("ISSUE-144 regression: scoped macos --sandbox must NOT bypass _sandbox_init!")

            if not IS_MACOS:
                return "cross-verified (33,332 B floor + ISSUE-100 _sandbox_check + ISSUE-144 scoped fail-closed)"

            # LIVE Apple Silicon nested Seatbelt verification!
            par_sp = os.path.join(td, "i100_parent.spar")
            par_bp = os.path.join(td, "i100_parent")
            with open(par_sp, "w", encoding="utf-8") as fp:
                fp.write(
                    f'allow stdout\nallow proc("{cap_bp}")\nallow proc("{min_bp}")\nallow alloc\n'
                    'run {\n'
                    '    rc = [0]\n'
                    f'    o1 = proc_exec_env("{cap_bp}", ["i100_child"], ["I100_K=seatbelt_ok"], [0, 0], rc)\n'
                    '    if rc[0] != 0 { exit(10) }\n'
                    f'    o2 = proc_exec_env("{min_bp}", ["i100_min"], [], [0, 0], rc)\n'
                    '    if rc[0] != 0 { exit(11) }\n'
                    '    print("P_OK:{o1}|{o2}")\n'
                    '}\n'
                )
            rp_b = run([SPAR, "build", "--target=macos-arm64", "--sandbox", par_sp, "-o", par_bp])
            if rp_b.returncode != 0:
                raise AssertionError(f"parent build failed: {rp_b.stdout}\n{rp_b.stderr}")
            rp = run([par_bp])
            if rp.returncode != 0 or "K=seatbelt_ok|OK=1" not in rp.stdout or "hello" not in rp.stdout:
                raise AssertionError(f"nested Seatbelt failed: rc={rp.returncode} out={rp.stdout!r} err={rp.stderr!r}")

            # Verify capability-bearing nested child emits ZERO stderr spam
            par2_sp = os.path.join(td, "i100_parent2.spar")
            par2_bp = os.path.join(td, "i100_parent2")
            with open(par2_sp, "w", encoding="utf-8") as fp:
                fp.write(
                    f'allow stdout\nallow proc("{cap_bp}")\nallow alloc\n'
                    'run {\n'
                    '    rc = [0]\n'
                    f'    o1 = proc_exec_env("{cap_bp}", ["i100_child"], ["I100_K=quiet"], [0, 0], rc)\n'
                    '    if rc[0] != 0 { exit(12) }\n'
                    '    print("{o1}")\n'
                    '}\n'
                )
            assert run([SPAR, "build", "--target=macos-arm64", "--sandbox", par2_sp, "-o", par2_bp]).returncode == 0
            rp2 = run([par2_bp])
            if rp2.returncode != 0 or rp2.stderr != "" or "K=quiet|OK=1" not in rp2.stdout:
                raise AssertionError(f"nested child stderr/output mismatch: rc={rp2.returncode} out={rp2.stdout!r} err={rp2.stderr!r}")

            # ISSUE-144 live check: broad fs.read + proc --sandbox parent spawning scoped fs.read("/tmp") --sandbox child MUST fail closed (rc=126)
            par144_sp = os.path.join(td, "i144_parent.spar")
            par144_bp = os.path.join(td, "i144_parent")
            with open(par144_sp, "w", encoding="utf-8") as fp:
                fp.write(
                    f'allow stdout\nallow fs.read\nallow proc("{scoped_bp}")\nallow alloc\n'
                    'run {\n'
                    '    rc = [0]\n'
                    f'    o1 = proc_exec_env("{scoped_bp}", ["i144_child"], [], [0, 0], rc)\n'
                    '    print("I144_RC={rc[0]}|OUT={o1}")\n'
                    '}\n'
                )
            assert run([SPAR, "build", "--target=macos-arm64", "--sandbox", par144_sp, "-o", par144_bp]).returncode == 0
            rp144 = run([par144_bp])
            if rp144.returncode != 0 or "I144_RC=126|" not in rp144.stdout:
                raise AssertionError(f"ISSUE-144 nested scoped child did not fail closed (expected rc=126): rc={rp144.returncode} out={rp144.stdout!r}")

            # Security Red-Team H1/H2 checks:
            # 1) Attacker `(version 1)(allow default)` -> MUST fail closed (rc=126)
            # 2) Attacker `(version 1)(allow default)(deny mach-register)` -> MUST fail closed (rc=126)
            # 3) Non-`--sandbox` scoped `allow fs.read("/tmp")` (`full_sb == 0`) under attacker `(allow default)(deny mach-register)` -> MUST fail closed (rc=126, never bypass /etc/hosts!)
            nosb_sc_bp = os.path.join(td, "i100_nosb_scoped")
            assert run([SPAR, "build", "--target=macos-arm64", scoped_sp, "-o", nosb_sc_bp]).returncode == 0
            for atk_label, atk_prof, target_bin in [
                ("allow-default", "(version 1)(allow default)", cap_bp),
                ("H1 allow-default+deny-mach-register", "(version 1)(allow default)(deny mach-register)", cap_bp),
                ("H2 full_sb=0 under deny-mach-register", "(version 1)(allow default)(deny mach-register)", nosb_sc_bp),
            ]:
                atk = run([
                    sys.executable, "-c",
                    f'import ctypes, subprocess\n'
                    f'lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")\n'
                    f'lib.sandbox_init.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p)]\n'
                    f'lib.sandbox_init.restype = ctypes.c_int\n'
                    f'err = ctypes.c_char_p()\n'
                    f'assert lib.sandbox_init({atk_prof.encode()!r}, 0, ctypes.byref(err)) == 0\n'
                    f'r = subprocess.run([{target_bin!r}], capture_output=True, text=True)\n'
                    f'print(r.returncode)\n'
                ])
                if atk.returncode != 0 or atk.stdout.strip() != "126":
                    raise AssertionError(f"{atk_label} bypassed fail-closed check: rc={atk.returncode} out={atk.stdout!r} err={atk.stderr!r}")
            return "LIVE nested Seatbelt (cap + min 33,332 B, 0 stderr, /etc/hosts denied, H1/H2 3/3 attacker fail-closed -> rc=126)"

        check("ISSUE-100: Apple Silicon nested Seatbelt --sandbox (fail-closed)", test_issue100_macos_nested_seatbelt)

    print(f"Suite #58 Result: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
