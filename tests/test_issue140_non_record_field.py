#!/usr/bin/env python3
"""ISSUE-140 Regression Suite: Reject `.field` / `.method(...)` on Non-Record Types.

Verifies that `.field` projection, field assignment, indexed field assignment, and
`.method(...)` calls on ANY non-record receiver (`[int]` e.g. `fs_lstat(...)`,
`int`, `float`, `bool`, `str`, `bytes`, `[str]`, `[float]`, `{str: int}`, `int?`,
`Choice` value, unindexed `[Record]`, etc.) as well as unknown fields/methods on
known `record` types are rejected at compile time with clear diagnostics across
`spar check`, `spar check --strict ...`, and `spar build` on ALL targets
(`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`, `wasm32`).

Also verifies zero regressions on valid `record.field`, nested `r.a.b`,
`[Record][i].field`, `r.method(...)`, `Choice.Variant`, and `use ... as alias`.
"""

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

passed = 0
failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def run_cmd(args: list[str], cwd: str = ROOT) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=60)


def expect_reject(
    td: str,
    tag: str,
    src: str,
    exp_code: str,
    exp_substrings: list[str],
    extra_flags: list[str] | None = None,
) -> None:
    path = os.path.join(td, f"{tag}.spar")
    with open(path, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "check"] + (extra_flags or []) + [path]
    r = run_cmd(cmd)
    out = r.stdout + "\n" + r.stderr
    ok = (r.returncode != 0) and (exp_code in out) and all(s in out for s in exp_substrings)
    detail = f"rc={r.returncode}" if ok else f"rc={r.returncode}, out={out.strip()[:220]!r}"
    check(f"reject {tag}", ok, detail)


def expect_build_reject(
    td: str,
    tag: str,
    src: str,
    target: str,
    exp_code: str,
    exp_substrings: list[str],
) -> None:
    path = os.path.join(td, f"{tag}_{target.replace('-', '_')}.spar")
    out_bin = os.path.join(td, f"{tag}_{target.replace('-', '_')}.out")
    with open(path, "w", encoding="utf-8") as f:
        f.write(src)
    r = run_cmd([SPAR, "build", f"--target={target}", path, "-o", out_bin])
    out = r.stdout + "\n" + r.stderr
    ok = (
        (r.returncode != 0)
        and (not os.path.exists(out_bin))
        and (exp_code in out)
        and all(s in out for s in exp_substrings)
    )
    detail = f"target={target}, rc={r.returncode}" if ok else f"target={target}, rc={r.returncode}, out={out.strip()[:220]!r}"
    check(f"build reject {tag} [--target={target}]", ok, detail)


def main() -> int:
    print("== ISSUE-140: Non-Record Field/Method Projection Rejection Suite ==")
    with tempfile.TemporaryDirectory(prefix="spar_issue140_") as td:
        # 1. Exact ISSUE-140 reproducer from agent:spar-os
        repro_src = (
            'allow stdout, fs.read, alloc 4MB\n'
            'fn main() {\n'
            '    vb_st = fs_lstat("Makefile")\n'
            '    print("{vb_st.kind} {vb_st.size}")\n'
            '}\n'
        )
        expect_reject(td, "repro_check", repro_src, "E0304", ["'kind'", "'size'", "'[int]'"])
        expect_reject(
            td,
            "repro_strict",
            repro_src,
            "E0304",
            ["'kind'", "'size'", "'[int]'"],
            extra_flags=["--strict", "--strict-taint", "--strict-safety", "--strict-fmt"],
        )
        # Verify --diag=json output structure
        repro_path = os.path.join(td, "repro_json.spar")
        with open(repro_path, "w", encoding="utf-8") as f:
            f.write(repro_src)
        rj = run_cmd([SPAR, "check", "--diag=json", repro_path])
        jlines = [ln for ln in rj.stdout.splitlines() if ln.strip().startswith("{")]
        jok = False
        if rj.returncode != 0 and len(jlines) >= 2:
            try:
                d0 = json.loads(jlines[0])
                d1 = json.loads(jlines[1])
                jok = (
                    d0.get("code") == "E0304"
                    and "'kind'" in d0.get("message", "")
                    and "'[int]'" in d0.get("message", "")
                    and d1.get("code") == "E0304"
                    and "'size'" in d1.get("message", "")
                )
            except Exception:
                jok = False
        check("repro --diag=json structured E0304", jok, f"rc={rj.returncode}, lines={len(jlines)}")

        # Reproducer across native targets (aarch64, x86_64, macos-arm64, windows-x86_64, windows-arm64)
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            expect_build_reject(td, "repro", repro_src, tgt, "E0304", ["'kind'", "'[int]'"])

        # Pure non-record `[int]` across ALL 6 targets including wasm32
        pure_seq_src = (
            "allow alloc 1MB\n"
            "fn bad() int {\n"
            "    xs = [10, 20, 30]\n"
            "    return xs.kind\n"
            "}\n"
            "run {\n"
            "    _ = bad()\n"
            "}\n"
        )
        for tgt in ("aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64", "wasm32"):
            expect_build_reject(td, "pure_int_seq", pure_seq_src, tgt, "E0304", ["'kind'", "'[int]'"])

        # 2. Exhaustive non-record receiver types
        cases = [
            (
                "direct_fs_lstat_call",
                'allow stdout, fs.read, alloc 4MB\nrun {\n    print(fs_lstat("Makefile").kind)\n}\n',
                "E0304",
                ["'kind'", "'[int]'"],
            ),
            (
                "int_field",
                "allow stdout\nrun {\n    x = 42\n    print(x.foo)\n}\n",
                "E0304",
                ["'foo'", "'int'"],
            ),
            (
                "float_field",
                "allow stdout\nrun {\n    x = 3.14\n    print(x.real)\n}\n",
                "E0304",
                ["'real'", "'float'"],
            ),
            (
                "bool_field",
                "allow stdout\nrun {\n    b = true\n    print(b.flag)\n}\n",
                "E0304",
                ["'flag'", "'bool'"],
            ),
            (
                "str_field",
                'allow stdout\nrun {\n    s = "hello"\n    print(s.len)\n}\n',
                "E0304",
                ["'len'", "'str'"],
            ),
            (
                "bytes_field",
                "allow stdout, alloc 1MB\nrun {\n    b = bytes_new(8)\n    print(b.size)\n}\n",
                "E0304",
                ["'size'", "'bytes'"],
            ),
            (
                "str_seq_field",
                'allow stdout, alloc 1MB\nrun {\n    ss = ["a", "b"]\n    print(ss.first)\n}\n',
                "E0304",
                ["'first'", "'[str]'"],
            ),
            (
                "float_seq_field",
                "allow stdout, alloc 1MB\nrun {\n    fs = [1.0, 2.0]\n    print(fs.val)\n}\n",
                "E0304",
                ["'val'", "'[float]'"],
            ),
            (
                "map_field",
                'allow stdout, alloc 1MB\nrun {\n    m = {"a": 1}\n    print(m.a)\n}\n',
                "E0304",
                ["'a'", "'{str: int}'"],
            ),
            (
                "opt_int_field",
                "allow stdout\nfn f(o: int?) int {\n    return o.val\n}\nrun {\n    print(f(none))\n}\n",
                "E0304",
                ["'val'", "'int?'"],
            ),
            (
                "choice_val_field",
                "allow stdout\nchoice Color { Red, Blue }\nrun {\n    c = Color.Red\n    print(c.tag)\n}\n",
                "E0304",
                ["'tag'", "'Color'"],
            ),
            (
                "rec_seq_unindexed_field",
                "allow stdout, alloc 1MB\nrecord Pt { x: int, y: int }\nrun {\n    ps = [Pt(x: 1, y: 2)]\n    print(ps.x)\n}\n",
                "E0304",
                ["'x'", "'[Pt]'"],
            ),
            (
                "int_seq_elem_field",
                "allow stdout, alloc 1MB\nrun {\n    xs = [1, 2, 3]\n    print(xs[0].kind)\n}\n",
                "E0304",
                ["'kind'", "'int'"],
            ),
            (
                "nested_rec_scalar_field",
                "allow stdout\nrecord Box { a: int }\nrun {\n    b = Box(a: 7)\n    print(b.a.sub)\n}\n",
                "E0304",
                ["'sub'", "'int'"],
            ),
            (
                "non_record_field_assign",
                "allow alloc 1MB\nrun {\n    xs = [1, 2, 3]\n    xs.kind = 5\n}\n",
                "E0304",
                ["'kind'", "'[int]'"],
            ),
            (
                "non_record_indexed_field_assign",
                "allow alloc 1MB\nrun {\n    xs = [1, 2, 3]\n    xs.items[0] = 5\n}\n",
                "E0304",
                ["'items'", "'[int]'"],
            ),
            (
                "non_record_method_call_seq",
                "allow alloc 1MB\nrun {\n    xs = [1, 2, 3]\n    xs.push(4)\n}\n",
                "E0310",
                ["'push'", "'[int]'"],
            ),
            (
                "non_record_method_call_str",
                'allow stdout\nrun {\n    s = "abc"\n    print(s.upper())\n}\n',
                "E0310",
                ["'upper'", "'str'"],
            ),
            (
                "record_unknown_field_read",
                "allow stdout\nrecord Pt { x: int, y: int }\nrun {\n    p = Pt(x: 1, y: 2)\n    print(p.z)\n}\n",
                "E0304",
                ["'z'"],
            ),
            (
                "record_unknown_field_assign",
                "record Pt { x: int, y: int }\nrun {\n    p = Pt(x: 1, y: 2)\n    p.z = 9\n}\n",
                "E0304",
                ["'z'"],
            ),
            (
                "record_unknown_indexed_field_assign",
                "record Pt { x: int, y: int }\nrun {\n    p = Pt(x: 1, y: 2)\n    p.missing[0] = 9\n}\n",
                "E0304",
                ["'missing'"],
            ),
            (
                "record_unknown_method",
                "record Pt { x: int, y: int }\nrun {\n    p = Pt(x: 1, y: 2)\n    p.nope(1)\n}\n",
                "E0310",
                ["'nope'"],
            ),
        ]
        for tag, src, code, subs in cases:
            expect_reject(td, tag, src, code, subs)

        # Also verify x86_64 backend catches non-record field assign & method call identically
        for tag, src, code, subs in (
            (
                "x64_field_assign",
                "allow alloc 1MB\nrun {\n    xs = [1, 2]\n    xs.kind = 5\n}\n",
                "E0304",
                ["'kind'", "'[int]'"],
            ),
            (
                "x64_idx_field_assign",
                "allow alloc 1MB\nrun {\n    xs = [1, 2]\n    xs.items[0] = 5\n}\n",
                "E0304",
                ["'items'", "'[int]'"],
            ),
            (
                "x64_non_record_method",
                "allow alloc 1MB\nrun {\n    xs = [1, 2]\n    xs.push(4)\n}\n",
                "E0310",
                ["'push'", "'[int]'"],
            ),
            (
                "x64_record_unknown_field",
                "record Pt { x: int }\nrun {\n    p = Pt(x: 1)\n    _ = p.z\n}\n",
                "E0304",
                ["'z'"],
            ),
        ):
            expect_build_reject(td, tag, src, "x86_64", code, subs)

        # 3. Positive / Non-regression tests: valid record, [Record], method, Choice, use...as alias
        helper_mod = os.path.join(td, "helper_mod.spar")
        with open(helper_mod, "w", encoding="utf-8") as f:
            f.write(
                "const MAGIC = 42\n"
                "pure fn double_it(v: int) int {\n"
                "    return v * 2\n"
                "}\n"
            )
        valid_src = (
            "allow stdout, alloc 4MB\n"
            "use helper_mod as hm\n"
            "\n"
            "choice Mode {\n"
            "    Off,\n"
            "    Level(int)\n"
            "}\n"
            "\n"
            "record Inner {\n"
            "    val: int\n"
            "}\n"
            "\n"
            "record Item {\n"
            "    id: int\n"
            "    inner: Inner\n"
            "    xs: [int]\n"
            "    pure fn total() int {\n"
            "        return id + inner.val\n"
            "    }\n"
            "    fn bump(d: int) {\n"
            "        id = id + d\n"
            "    }\n"
            "}\n"
            "\n"
            "run {\n"
            "    it = Item(id: 10, inner: Inner(val: 5), xs: [1, 2])\n"
            "    it.bump(3)\n"
            "    it.xs[0] = 9\n"
            "    arr: [Item] = [it]\n"
            "    m1 = Mode.Off\n"
            "    m2 = Mode.Level(7)\n"
            "    mv = match m1 {\n"
            "        Mode.Off { 1 }\n"
            "        Mode.Level(n) { n }\n"
            "    } + match m2 {\n"
            "        Mode.Off { 0 }\n"
            "        Mode.Level(n) { n }\n"
            "    }\n"
            '    print("{arr[0].id} {arr[0].inner.val} {arr[0].total()} {arr[0].xs[0]} {mv} {hm.double_it(hm.MAGIC)}")\n'
            "}\n"
        )
        valid_path = os.path.join(td, "valid_all.spar")
        valid_bin = os.path.join(td, "valid_all.bin")
        with open(valid_path, "w", encoding="utf-8") as f:
            f.write(valid_src)

        rc_chk = run_cmd([SPAR, "check", valid_path])
        check("valid constructs pass spar check", rc_chk.returncode == 0, rc_chk.stdout.strip()[:120])

        rc_bld = run_cmd([SPAR, "build", valid_path, "-o", valid_bin])
        check("valid constructs build natively", rc_bld.returncode == 0, rc_bld.stdout.strip()[:120])
        if rc_bld.returncode == 0:
            rc_run = run_cmd([valid_bin])
            exp_line = "13 5 18 9 8 84"
            check(
                "valid constructs execute with exact output",
                rc_run.returncode == 0 and rc_run.stdout.strip() == exp_line,
                f"got={rc_run.stdout.strip()!r}, exp={exp_line!r}",
            )

        # Cross-compile valid program to x86_64, macos-arm64, windows-x86_64, windows-arm64
        for tgt in ("x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"):
            tbin = os.path.join(td, f"valid_{tgt.replace('-', '_')}.out")
            rt = run_cmd([SPAR, "build", f"--target={tgt}", valid_path, "-o", tbin])
            check(
                f"valid constructs cross-build [--target={tgt}]",
                rt.returncode == 0 and os.path.exists(tbin),
                f"rc={rt.returncode}",
            )

    print(f"\nISSUE-140 suite: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
