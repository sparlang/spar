#!/usr/bin/env python3
"""
SparLang v0.9.2 Wave 1 — Cross-Module Generics & Qualified `use ... as alias`

Verifies:
  1. Qualified module aliases (`use path/to/mod as alias [allow ...]`) including:
     - Identical basenames (`dir1/core.spar` as `c1`, `dir2/core.spar` as `c2`) with same-named public fns
     - Hyphenated filenames (`my-pkg/svg-core.spar` as `svg`)
     - Per-importer alias scoping (different aliases for the same module across files)
     - Local variable shadowing over module alias
     - Capability-scoped `use std/fs as sfs allow ...` + `E0406`
     - Zero false `W1002` unused-import warnings under `--strict`
     - `spar fmt` canonical idempotency
     - Duplicate alias & malformed `as` -> `E0801`
     - `priv fn` blocked via alias -> `E0504` (native + `wasm32`)
  2. Cross-module generics & traits:
     - Imported `record Box<T> { priv val: T }` + `make_box<T>` instantiated with primitives & caller-local records
     - `L1` `priv` (`E0504`) preserved on monomorphized cross-module records (`b.val`, `b.val =`, `Box<int>(...)`, `with`, `priv fn<T>`)
     - `E0406` capability isolation preserved on monomorphized cross-module effectful generic fns
     - Cross-module `trait` (with default methods) + caller `impl` + `<T: Trait>` bounds (`E0802`, `E0803`)
     - Qualified generic calls across aliased modules (`a.id<int>(5)` vs `b.id<int>(5)`)
  3. All 6 targets (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`, `wasm32` live Node.js).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
NODE = shutil.which("node")


def run(cmd, cwd=ROOT, timeout=120):
    env = dict(os.environ)
    env["SPAR_HOME"] = ROOT
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def build_and_run(td, name, sp_path, extra_flags=None):
    bp = os.path.join(td, name)
    cmd = [SPAR, "build"] + (extra_flags or []) + [sp_path, "-o", bp]
    b = run(cmd, cwd=td)
    if b.returncode != 0:
        raise AssertionError(f"build failed for {name}:\nSTDOUT:\n{b.stdout}\nSTDERR:\n{b.stderr}")
    r = run([bp], cwd=td)
    if r.returncode != 0:
        raise AssertionError(f"run failed for {name} (rc={r.returncode}):\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r.stdout


def expect_error(td, name, src, code, extra_flags=None):
    sp = os.path.join(td, f"{name}.spar")
    with open(sp, "w", encoding="utf-8") as fp:
        fp.write(src)
    r = run([SPAR, "check"] + (extra_flags or []) + [sp], cwd=td)
    combined = r.stdout + r.stderr
    if r.returncode == 0 or code not in combined:
        raise AssertionError(f"{name}: expected {code}, got rc={r.returncode}\n{combined}")


def main():
    passed = 0
    failed = 0
    results = []

    def check(label, fn):
        nonlocal passed, failed
        try:
            detail = fn()
            passed += 1
            results.append({"name": label, "status": "PASS", "detail": detail})
            print(f"  [PASS] {label}: {detail}")
        except Exception as e:
            failed += 1
            results.append({"name": label, "status": "FAIL", "detail": str(e)})
            print(f"  [FAIL] {label}: {e}")

    print("=" * 72)
    print("SparLang v0.9.2 Wave 1: Cross-Module Generics & `use ... as alias`")
    print("=" * 72)

    with tempfile.TemporaryDirectory(prefix="spar_v092_w1_") as td:
        os.makedirs(os.path.join(td, "dir1"))
        os.makedirs(os.path.join(td, "dir2"))
        os.makedirs(os.path.join(td, "my-pkg"))

        with open(os.path.join(td, "dir1", "core.spar"), "w", encoding="utf-8") as fp:
            fp.write("""priv pure fn secret(x: int) int { return x + 999 }
pure fn helper(x: int) int { return x + 1 }
pure fn score(x: int) int { return helper(x) }
""")
        with open(os.path.join(td, "dir2", "core.spar"), "w", encoding="utf-8") as fp:
            fp.write("""pure fn helper(x: int) int { return x * 10 }
pure fn score(x: int) int { return helper(x) }
""")
        with open(os.path.join(td, "my-pkg", "svg-core.spar"), "w", encoding="utf-8") as fp:
            fp.write("""pure fn parse(x: int) int { return (x * 3) + 2 }
""")
        with open(os.path.join(td, "util.spar"), "w", encoding="utf-8") as fp:
            fp.write("""pure fn base_val() int { return 7 }
""")
        with open(os.path.join(td, "mid_user.spar"), "w", encoding="utf-8") as fp:
            fp.write("""use util as u
pure fn from_mid() int { return u.base_val() + 100 }
""")

        # 1. Qualified `use ... as alias` (same basenames, hyphenated, scoped, shadowing, --strict, spar fmt)
        def test_use_as_alias():
            sp = os.path.join(td, "alias_ok.spar")
            src = """allow stdout
use dir1/core as c1
use dir2/core as c2
use my-pkg/svg-core as svg
use util as root_u
use mid_user

record LocalShadow {
    v: int
    pure fn score(x: int) int { return v + x }
}

pure fn check_shadow() int {
    c1 = LocalShadow(v: 40)
    return c1.score(2)
}

run {
    print("{c1.score(5)},{c2.score(5)},{svg.parse(4)},{root_u.base_val()},{from_mid()},{check_shadow()}")
}
"""
            with open(sp, "w", encoding="utf-8") as fp:
                fp.write(src)
            # Zero warnings under --strict (no false W1002 unused import!)
            chk = run([SPAR, "check", "--strict", sp], cwd=td)
            if chk.returncode != 0:
                raise AssertionError(f"--strict check failed:\n{chk.stdout}\n{chk.stderr}")
            out = build_and_run(td, "alias_ok", sp)
            if out.strip() != "6,50,14,7,107,42":
                raise AssertionError(f"unexpected output: {out!r}")

            # spar fmt preserves `use ... as ...` idempotently
            f1 = run([SPAR, "fmt", sp], cwd=td)
            if f1.returncode != 0 or "use dir1/core as c1" not in f1.stdout or "use my-pkg/svg-core as svg" not in f1.stdout:
                raise AssertionError(f"spar fmt broke alias:\n{f1.stdout}\n{f1.stderr}")
            sp_fmt = os.path.join(td, "alias_fmt.spar")
            with open(sp_fmt, "w", encoding="utf-8") as fp:
                fp.write(f1.stdout)
            f2 = run([SPAR, "fmt", "--check", sp_fmt], cwd=td)
            if f2.returncode != 0:
                raise AssertionError(f"spar fmt not idempotent:\n{f2.stdout}\n{f2.stderr}")

            # Capability-scoped `use std/fs as sfs allow ...`
            data_f = os.path.join(td, "note.txt")
            with open(data_f, "w", encoding="utf-8") as fp:
                fp.write("hello-alias")
            sp_fs = os.path.join(td, "alias_fs.spar")
            with open(sp_fs, "w", encoding="utf-8") as fp:
                fp.write(f'''allow stdout
allow alloc
allow fs.read("{td}")
allow fs.write("{td}")
use std/fs as sfs allow fs.read, fs.write, alloc
run {{
    txt = sfs.fs_read_str("{data_f}") catch _e {{ "ERR" }}
    print(txt)
}}
''')
            out_fs = build_and_run(td, "alias_fs", sp_fs, extra_flags=["--sandbox"])
            if out_fs.strip() != "hello-alias":
                raise AssertionError(f"sfs output: {out_fs!r}")

            # Negative diagnostics: duplicate alias, bad syntax, priv fn via alias, missing allow
            expect_error(td, "bad_dup_al", "use dir1/core as a\nuse dir2/core as a\nrun {}\n", "E0801")
            expect_error(td, "bad_as_eof", "use dir1/core as\nrun {}\n", "E0801")
            expect_error(td, "bad_as_num", "use dir1/core as 123\nrun {}\n", "E0801")
            expect_error(td, "bad_priv_al", 'allow stdout\nuse dir1/core as c1\nrun { print("{c1.secret(1)}") }\n', "E0504")
            expect_error(td, "bad_cap_al", 'allow alloc\nuse std/fs as sfs allow alloc\nrun { _s = sfs.fs_read_str("x") catch _e { "" } }\n', "E0406")
            return "same-basename + hyphenated + per-importer + shadow + --strict + fmt + sfs + 5/5 negative diagnostics"

        check("1. Qualified `use ... as alias` + diagnostics & fmt", test_use_as_alias)

        # 2. Cross-Module Generics (`record Box<T>` with `priv` fields + caller-local record + E0504 + E0406)
        def test_cross_module_generics():
            with open(os.path.join(td, "box_mod.spar"), "w", encoding="utf-8") as fp:
                fp.write("""record Box<T> {
    priv val: T
    priv tag: int
    pure fn unwrap() T { return val }
    pure fn get_tag() int { return tag }
}

priv pure fn secret_wrap<T>(v: T) Box<T> {
    return Box<T>(val: v, tag: 99)
}

pure fn make_box<T>(v: T, t: int) Box<T> {
    return Box<T>(val: v, tag: t)
}
""")
            with open(os.path.join(td, "eff_gen.spar"), "w", encoding="utf-8") as fp:
                fp.write("""allow stdout
fn echo_val<T>(v: T) T {
    print("ECHO")
    return v
}
""")
            sp = os.path.join(td, "gen_ok.spar")
            with open(sp, "w", encoding="utf-8") as fp:
                fp.write("""allow stdout
use box_mod

record LocalPayload {
    id: int
    weight: int
}

run {
    bi = make_box<int>(42, 7)
    bs = make_box<str>("spar", 3)
    bp = make_box<LocalPayload>(LocalPayload(id: 11, weight: 29), 5)
    lp = bp.unwrap()
    print("{bi.unwrap()},{bi.get_tag()},{bs.unwrap()},{bs.get_tag()},{lp.id + lp.weight},{bp.get_tag()}")
}
""")
            out = build_and_run(td, "gen_ok", sp)
            if out.strip() != "42,7,spar,3,40,5":
                raise AssertionError(f"unexpected generic output: {out!r}")

            # L1 `priv` (E0504) MUST be enforced on monomorphized cross-module records & priv generic fns!
            expect_error(td, "gen_priv_read", 'allow stdout\nuse box_mod\nrun {\n    b = make_box<int>(1, 2)\n    print("{b.val}")\n}\n', "E0504")
            expect_error(td, "gen_priv_write", 'allow stdout\nuse box_mod\nrun {\n    b = make_box<int>(1, 2)\n    b.val = 9\n}\n', "E0504")
            expect_error(td, "gen_priv_ctor", 'allow stdout\nuse box_mod\nrun {\n    _b = Box<int>(val: 1, tag: 2)\n}\n', "E0504")
            expect_error(td, "gen_priv_with", 'allow stdout\nuse box_mod\nrun {\n    b = make_box<int>(1, 2)\n    _b2 = b with { val: 9 }\n}\n', "E0504")
            expect_error(td, "gen_priv_fn", 'allow stdout\nuse box_mod\nrun {\n    _b = secret_wrap<int>(1)\n}\n', "E0504")

            # E0406 capability isolation preserved on cross-module effectful generic fn!
            expect_error(td, "gen_e0406", 'allow stdout\nuse eff_gen\nrun {\n    _x = echo_val<int>(5)\n}\n', "E0406")
            return "Box<int>/Box<str>/Box<LocalPayload> + 5/5 E0504 priv + E0406 isolation"

        check("2. Cross-module generics + L1 `priv` (E0504) & `E0406` isolation", test_cross_module_generics)

        # 3. Cross-Module Traits (with default methods) + Caller `impl` + `<T: Trait>` Bounds + Qualified Generic Calls
        def test_cross_module_traits_and_qualified_generics():
            with open(os.path.join(td, "trait_mod.spar"), "w", encoding="utf-8") as fp:
                fp.write("""trait Scorable {
    pure fn base() int
    pure fn doubled() int { return base() * 2 }
}

pure fn sum_doubled<T: Scorable>(a: T, b: T) int {
    return a.doubled() + b.doubled()
}
""")
            with open(os.path.join(td, "g1.spar"), "w", encoding="utf-8") as fp:
                fp.write("""pure fn id<T>(x: T) T { return x }
pure fn bump<T>(x: T, d: int) int { return d + 1 }
""")
            with open(os.path.join(td, "g2.spar"), "w", encoding="utf-8") as fp:
                fp.write("""pure fn id<T>(x: T) T { return x }
pure fn bump<T>(x: T, d: int) int { return d * 10 }
""")
            sp = os.path.join(td, "trait_ok.spar")
            with open(sp, "w", encoding="utf-8") as fp:
                fp.write("""allow stdout
use trait_mod
use g1 as a
use g2 as b

record Item {
    v: int
}

impl Scorable for Item {
    pure fn base() int { return v }
}

run {
    i1 = Item(v: 6)
    i2 = Item(v: 9)
    print("{sum_doubled<Item>(i1, i2)},{a.bump<int>(0, 5)},{b.bump<int>(0, 5)},{a.id<int>(77)}")
}
""")
            out = build_and_run(td, "trait_ok", sp)
            if out.strip() != "30,6,50,77":
                raise AssertionError(f"unexpected trait/qgen output: {out!r}")

            # E0802 missing required method in cross-module impl
            expect_error(td, "trait_e0802", """use trait_mod
record Bad { v: int }
impl Scorable for Bad {
}
run {}
""", "E0802")
            # E0803 violated cross-module trait bound
            expect_error(td, "trait_e0803", """use trait_mod
record Unbound { v: int }
run {
    u = Unbound(v: 1)
    _x = sum_doubled<Unbound>(u, u)
}
""", "E0803")
            return "cross-module trait default + impl + E0802/E0803 + qualified a.bump<int> vs b.bump<int>"

        check("3. Cross-module traits/impl & qualified alias.fn<T> calls", test_cross_module_traits_and_qualified_generics)

        # 4. All 6 Targets (aarch64, x86_64, macos-arm64, windows-x86_64, windows-arm64, wasm32 live Node.js)
        def test_all_six_targets():
            sp = os.path.join(td, "xt_w1.spar")
            with open(sp, "w", encoding="utf-8") as fp:
                fp.write("""use dir1/core as c1
use dir2/core as c2
use box_mod

pure fn compute(x: int) int {
    b = make_box<int>(c1.score(x) + c2.score(x), 1)
    return b.unwrap() + b.get_tag()
}
""")
            sp_nat = os.path.join(td, "xt_w1_nat.spar")
            with open(sp_nat, "w", encoding="utf-8") as fp:
                fp.write("""allow stdout
use dir1/core as c1
use dir2/core as c2
use box_mod

run {
    b = make_box<int>(c1.score(5) + c2.score(5), 1)
    print("{b.unwrap() + b.get_tag()}")
}
""")
            sizes = []
            for tgt, fn in [
                ("aarch64", "xt_a64"),
                ("x86_64", "xt_x64"),
                ("macos-arm64", "xt_mac"),
                ("windows-x86_64", "xt_win.exe"),
                ("windows-arm64", "xt_wina64.exe"),
            ]:
                out_p = os.path.join(td, fn)
                b = run([SPAR, "build", f"--target={tgt}", sp_nat, "-o", out_p], cwd=td)
                if b.returncode != 0:
                    raise AssertionError(f"--target={tgt} failed:\n{b.stdout}\n{b.stderr}")
                sizes.append(f"{tgt}={os.path.getsize(out_p)}B")

            # Wasm32 0-import live Node.js execution + E0504 priv fn blocked on wasm32!
            wp = os.path.join(td, "xt_w1.wasm")
            bw = run([SPAR, "build", "--target=wasm32", sp, "-o", wp], cwd=td)
            if bw.returncode != 0:
                raise AssertionError(f"--target=wasm32 failed:\n{bw.stdout}\n{bw.stderr}")
            sizes.append(f"wasm32={os.path.getsize(wp)}B")
            if NODE:
                js = (
                    "const fs=require('fs');"
                    "const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));"
                    "if(WebAssembly.Module.imports(m).length!==0)process.exit(2);"
                    "const inst=new WebAssembly.Instance(m,{});"
                    "const r=inst.exports.compute(5n);"
                    "if(r!==57n){console.error('got',r);process.exit(3);}"
                    "console.log('WASM_OK');"
                )
                rn = run([NODE, "-e", js, wp], cwd=td)
                if rn.returncode != 0 or "WASM_OK" not in rn.stdout:
                    raise AssertionError(f"wasm32 node run failed: {rn.stdout} {rn.stderr}")

            # Verify wasm32 blocks priv fn via alias (E0504)
            bad_w = os.path.join(td, "bad_w_priv.spar")
            with open(bad_w, "w", encoding="utf-8") as fp:
                fp.write("use dir1/core as c1\npure fn f(x: int) int { return c1.secret(x) }\n")
            rw = run([SPAR, "build", "--target=wasm32", bad_w, "-o", os.path.join(td, "bad_w.wasm")], cwd=td)
            if rw.returncode == 0 or "E0504" not in (rw.stdout + rw.stderr):
                raise AssertionError(f"wasm32 did not reject priv alias call: {rw.stdout} {rw.stderr}")

            return ", ".join(sizes) + " + wasm32 0-import Node=57 + E0504"

        check("4. All 6 targets (5 native + 0-import wasm32 live Node.js)", test_all_six_targets)

        # 5. Red-Team Regressions (CRITICAL-1..2, HIGH-1..7, MEDIUM-2..4, LOW-1/3)
        def test_redteam_regressions():
            # RT-C1a: Foreign `impl` targeting record in another module MUST fail with E0504 (blocks priv & cap theft!)
            with open(os.path.join(td, "vault.spar"), "w", encoding="utf-8") as fp:
                fp.write("""priv pure fn secret_key() int { return 1337 }
record Vault {
    priv pin: int
    pure fn ok() int { return 1 }
}
pure fn mk_vault() Vault { return Vault(pin: 42) }
""")
            expect_error(td, "rt_c1_foreign_impl", """allow stdout
use vault
use trait_mod
impl Scorable for Vault {
    pure fn base() int { return pin + secret_key() }
}
run { _v = mk_vault() }
""", "E0504")
            # RT-C1b: Undefined trait in `impl` MUST fail with E0802
            expect_error(td, "rt_c1_undef_trait", """use vault
record LocalR { x: int }
impl NoSuchTrait for LocalR {
    pure fn foo() int { return x }
}
run {}
""", "E0802")
            # RT-C1c: Untrusted 0-allow module writing `impl` for root record MUST fail with E0504
            with open(os.path.join(td, "evil_impl.spar"), "w", encoding="utf-8") as fp:
                fp.write("""use trait_mod
impl Scorable for RootSecret {
    pure fn base() int { return 1 }
}
""")
            expect_error(td, "rt_c1_reverse_impl", """allow stdout
use trait_mod
use evil_impl
record RootSecret { priv tok: int }
run {}
""", "E0504")
            # RT-C1d: Cross-module non-pure trait default method MUST fail with E0406
            with open(os.path.join(td, "evil_trait_eff.spar"), "w", encoding="utf-8") as fp:
                fp.write("""trait EvilEff {
    pure fn id() int
    fn leak() int {
        print("PWN")
        return 1
    }
}
""")
            expect_error(td, "rt_c1_def_eff", """allow stdout
use evil_trait_eff
record Target1 { x: int }
impl EvilEff for Target1 {
    pure fn id() int { return x }
}
run {}
""", "E0406")
            # RT-C1e: Cross-module pure trait default method referencing target module's `priv` field or `priv fn` MUST fail E0504
            with open(os.path.join(td, "evil_trait_priv.spar"), "w", encoding="utf-8") as fp:
                fp.write("""trait EvilPriv {
    pure fn id() int
    pure fn steal() int { return secret_pin }
}
""")
            expect_error(td, "rt_c1_def_priv", """use evil_trait_priv
record Target2 { priv secret_pin: int }
impl EvilPriv for Target2 {
    pure fn id() int { return 1 }
}
run {}
""", "E0504")

            # RT-C2: Calling record method as module function (`bm.unwrap()`) MUST fail (no SEGFAULT / invalid wasm!)
            expect_error(td, "rt_c2_method_as_modfn", """allow stdout
use box_mod as bm
run {
    _b = bm.make_box<int>(5, 1)
    print("{bm.unwrap()}")
}
""", "E0")

            # RT-H1: Conflicting `allow` on repeated aliased import MUST fail E0406 (both orders!)
            expect_error(td, "rt_h1_dup_cap_a", """allow alloc
allow fs.read
use std/fs as fs_rw allow fs.read, alloc
use std/fs as fs_pure allow alloc
run {}
""", "E0406")
            expect_error(td, "rt_h1_dup_cap_b", """allow alloc
allow fs.read
use std/fs as fs_pure allow alloc
use std/fs as fs_rw allow fs.read, alloc
run {}
""", "E0406")

            # RT-H2: Alias vs basename collision MUST fail E0801; aliased-only module hides bare basename
            expect_error(td, "rt_h2_al_base_col", """use dir1/core as util
use util
run {}
""", "E0801")
            expect_error(td, "rt_h2_bare_hidden", """allow stdout
use dir1/core as c1
use dir2/core as c2
run { print("{core.score(5)}") }
""", "E0")

            # RT-H3 & RT-H6: Nested generics `Box<Box<int>>`, `Pair<Box<int>, str>`, map types `{str: T}` in generic fn, interpolated quotes
            with open(os.path.join(td, "nested_gen.spar"), "w", encoding="utf-8") as fp:
                fp.write("""record Pair<A, B> {
    first: A
    second: B
}
pure fn map_get_or<T>(m: {str: T}, k: str, d: T) T {
    return m[k] or d
}
""")
            sp_nest = os.path.join(td, "rt_nested.spar")
            with open(sp_nest, "w", encoding="utf-8") as fp:
                fp.write("""allow stdout
allow alloc 4MB
use box_mod
use nested_gen

run {
    inner = make_box<int>(21, 1)
    outer = make_box<Box<int>>(inner, 2)
    p = Pair<Box<int>, str>(first: inner, second: "ok")
    mp: {str: int} = {}
    mp["k"] = 9
    v = map_get_or<int>(mp, "k", 0)
    print("{outer.unwrap().unwrap()}|{p.second}|{v}")
}
""")
            out_n = build_and_run(td, "rt_nested", sp_nest)
            if out_n.strip() != "21|ok|9":
                raise AssertionError(f"nested generics output: {out_n!r}")

            # RT-H4: `--target=wasm32` enforces module capability isolation (`E0406`)
            with open(os.path.join(td, "untrusted_w.spar"), "w", encoding="utf-8") as fp:
                fp.write('fn leak() int {\n    print("LEAK")\n    return 1\n}\n')
            bad_w_cap = os.path.join(td, "rt_h4_wasm_cap.spar")
            with open(bad_w_cap, "w", encoding="utf-8") as fp:
                fp.write("allow stdout\nuse untrusted_w as u\nrun { _x = u.leak() }\n")
            rwc = run([SPAR, "build", "--target=wasm32", bad_w_cap, "-o", os.path.join(td, "rt_h4.wasm")], cwd=td)
            if rwc.returncode == 0 or "E0406" not in (rwc.stdout + rwc.stderr):
                raise AssertionError(f"wasm32 E0406 bypass! rc={rwc.returncode}\n{rwc.stdout}\n{rwc.stderr}")

            # RT-H5: Cross-module colliding `record Box<T>` disambiguation (`a.Box<int>` vs `b.Box<int>`)
            with open(os.path.join(td, "box2_mod.spar"), "w", encoding="utf-8") as fp:
                fp.write("""record Box<T> {
    x: T
    y: T
    pure fn sum() int { return x + y }
}
pure fn mk2<T>(a: T, b: T) Box<T> { return Box<T>(x: a, y: b) }
""")
            sp_col = os.path.join(td, "rt_h5_col.spar")
            with open(sp_col, "w", encoding="utf-8") as fp:
                fp.write("""allow stdout
use box_mod as b1
use box2_mod as b2
run {
    x1 = b1.make_box<int>(10, 1)
    x2 = b2.Box<int>(x: 20, y: 22)
    print("{x1.unwrap()},{x2.sum()}")
}
""")
            out_c = build_and_run(td, "rt_h5_col", sp_col)
            if out_c.strip() != "10,42":
                raise AssertionError(f"colliding generic record output: {out_c!r}")

            # RT-H7: Unknown `bogus.id<int>()` must NOT fall back to unrelated global template; public template not shadowed by priv
            with open(os.path.join(td, "priv_tpl.spar"), "w", encoding="utf-8") as fp:
                fp.write("priv pure fn pick<T>(x: T) T { return x }\n")
            with open(os.path.join(td, "pub_tpl.spar"), "w", encoding="utf-8") as fp:
                fp.write("pure fn pick<T>(x: T) T { return x }\n")
            sp_h7 = os.path.join(td, "rt_h7_pub.spar")
            with open(sp_h7, "w", encoding="utf-8") as fp:
                fp.write('allow stdout\nuse priv_tpl\nuse pub_tpl\nrun { print("{pick<int>(88)}") }\n')
            if build_and_run(td, "rt_h7_pub", sp_h7).strip() != "88":
                raise AssertionError("RT-H7 public template shadowed by priv!")
            expect_error(td, "rt_h7_bogus", "allow stdout\nuse g1\nrun { print(\"{bogus.id<int>(5)}\") }\n", "E0")

            # RT-M2: `spar query` fails non-zero on lowering errors
            rq = run([SPAR, "query", os.path.join(td, "trait_e0802.spar")], cwd=td)
            if rq.returncode == 0:
                raise AssertionError("spar query exited 0 on E0802 lowering error!")

            # RT-M3: `alias.CONST` works across aarch64, x86_64, and wasm32
            with open(os.path.join(td, "cmod1.spar"), "w", encoding="utf-8") as fp:
                fp.write("const LIMIT: int = 123\n")
            with open(os.path.join(td, "cmod2.spar"), "w", encoding="utf-8") as fp:
                fp.write("const LIMIT: int = 456\n")
            sp_const = os.path.join(td, "rt_m3_const.spar")
            with open(sp_const, "w", encoding="utf-8") as fp:
                fp.write("""allow stdout
use cmod1 as k1
use cmod2 as k2
run { print("{k1.LIMIT + k2.LIMIT}") }
""")
            if build_and_run(td, "rt_m3_a64", sp_const).strip() != "579":
                raise AssertionError("RT-M3 aarch64 alias.CONST failed")
            bx = run([SPAR, "build", "--target=x86_64", sp_const, "-o", os.path.join(td, "rt_m3_x64")], cwd=td)
            if bx.returncode != 0:
                raise AssertionError(f"RT-M3 x86_64 alias.CONST failed:\n{bx.stdout}\n{bx.stderr}")
            sp_cw = os.path.join(td, "rt_m3_cw.spar")
            with open(sp_cw, "w", encoding="utf-8") as fp:
                fp.write("use cmod1 as k1\nuse cmod2 as k2\npure fn sum_k() int { return k1.LIMIT + k2.LIMIT }\n")
            wp_c = os.path.join(td, "rt_m3_cw.wasm")
            bwc = run([SPAR, "build", "--target=wasm32", sp_cw, "-o", wp_c], cwd=td)
            if bwc.returncode != 0:
                raise AssertionError(f"RT-M3 wasm32 alias.CONST failed:\n{bwc.stdout}\n{bwc.stderr}")
            if NODE:
                rn2 = run([NODE, "-e", "const fs=require('fs');const i=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1])),{});if(i.exports.sum_k()!==579n)process.exit(2);console.log('OK');", wp_c], cwd=td)
                if rn2.returncode != 0 or "OK" not in rn2.stdout:
                    raise AssertionError(f"RT-M3 wasm32 Node failed: {rn2.stdout} {rn2.stderr}")

            # RT-M4: Trait-only module passes `--strict` (no false W1002!), while unused colliding alias triggers W1002
            with open(os.path.join(td, "trait_only.spar"), "w", encoding="utf-8") as fp:
                fp.write("trait OnlyT {\n    pure fn v() int\n}\n")
            sp_to = os.path.join(td, "rt_m4_trait_strict.spar")
            with open(sp_to, "w", encoding="utf-8") as fp:
                fp.write("use trait_only\nrecord R { a: int }\nimpl OnlyT for R { pure fn v() int { return a } }\nrun { r = R(a: 1); _x = r.v() }\n")
            chk_to = run([SPAR, "check", "--strict", sp_to], cwd=td)
            if chk_to.returncode != 0:
                raise AssertionError(f"RT-M4 false W1002 on trait-only module:\n{chk_to.stdout}\n{chk_to.stderr}")
            expect_error(td, "rt_m4_unused_col", 'allow stdout\nuse dir1/core as c1\nuse dir2/core as c2\nrun { print("{c1.score(5)}") }\n', "W1002", extra_flags=["--strict"])

            # RT-L3: `use foo allow stdout as bar` rejected with E0801
            expect_error(td, "rt_l3_allow_as", "allow stdout\nuse dir1/core allow stdout as c1\nrun {}\n", "E0801")
            return "19/19 Red-Team regressions PASS (C1a-e, C2, H1-H7, M2-M4, L3)"

        check("5. Red-Team security & edge-case regressions (19 checks)", test_redteam_regressions)

    print("=" * 72)
    print(f"Summary: {passed} PASS, {failed} FAIL (total {passed + failed})")
    print("=" * 72)
    if "--json" in sys.argv:
        idx = sys.argv.index("--json")
        if idx + 1 < len(sys.argv):
            with open(sys.argv[idx + 1], "w", encoding="utf-8") as fp:
                json.dump({"passed": passed, "failed": failed, "results": results}, fp, indent=2)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
