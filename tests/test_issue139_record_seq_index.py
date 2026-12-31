#!/usr/bin/env python3
"""ISSUE-139 Regression Suite: First-Class Typed `[Record]` & `[Record]?` Indexing,
Field Access, Loops, Return Values, and Multi-Target Cross-Compilation.

Verifies that unannotated indexing (`c = xs[0]`, `c = ys[0]`, `c = get_cands()[i]`),
direct field projection (`ys[0].a`, `h.items[0].inner.x`), `for c in ys`,
indexed mutation `ys[i] = ...`, optional `[Record]?`, and nested records work
identically across AArch64, x86_64, macOS ARM64, and Windows x86_64/ARM64
(with fail-closed diagnostic on Wasm32).
"""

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


PROG_MAIN = r'''
allow stdout, alloc 16MB

record Inner {
    x: int
    tag: str
}

record Cand {
    a: int
    b: int
    inner: Inner
}

record Holder {
    items: [Cand]
}

fn make_cands(n: int)[Cand] {
    out: [Cand] = seq_new(n)
    for i in 0..n {
        push(out, Cand(a: i * 10 + 7, b: i * 100 + 900, inner: Inner(x: i + 1, tag: "ok")))
    }
    return out
}

fn make_cands_res(ok: bool)[Cand] ! str {
    if not ok { fail "nope" }
    out: [Cand] = []
    push(out, Cand(a: 33, b: 44, inner: Inner(x: 9, tag: "res")))
    return out
}

fn sum_param(cs: [Cand]) int {
    acc = 0
    for i in 0..len(cs) {
        cur = cs[i]
        acc += cur.a + cur.b + cur.inner.x
    }
    return acc
}

fn make_cands_lit()[Cand] {
    return [
        Cand(a: 11, b: 22, inner: Inner(x: 101, tag: "lit1")),
        Cand(a: 33, b: 44, inner: Inner(x: 202, tag: "lit2")),
    ]
}

fn clobber_stack(n: int) int {
    buf = [999, 888, 777, 666, 555, 444, 333, 222]
    acc = n
    for i in 0..len(buf) { acc += buf[i] }
    return acc
}

fn sum_for_in(cs: [Cand]) int {
    acc = 0
    for cur in cs {
        acc += cur.a + cur.inner.x
    }
    return acc
}

run {
    # 1. Exact ISSUE-139 reproducer: seq_new(8) annotated + unannotated
    xs: [Cand] = seq_new(8)
    push(xs, Cand(a: 7, b: 900, inner: Inner(x: 3, tag: "s")))
    c1: Cand = xs[0]
    print("typed_annot: a={c1.a} b={c1.b} x={c1.inner.x}")
    c1u = xs[0]
    print("unannot_seq_new: a={c1u.a} b={c1u.b} x={c1u.inner.x}")

    # 2. Exact ISSUE-139 reproducer: empty literal `ys: [Cand] = []`
    ys: [Cand] = []
    push(ys, Cand(a: 7, b: 900, inner: Inner(x: 5, tag: "e")))
    push(ys, Cand(a: 11, b: 22, inner: Inner(x: 6, tag: "e2")))
    c2 = ys[0]
    print("empty_lit: a={c2.a} b={c2.b} x={c2.inner.x}")

    # 3. Unannotated non-empty record seq literal
    zs = [Cand(a: 19, b: 29, inner: Inner(x: 7, tag: "lit"))]
    c3 = zs[0]
    print("rec_lit: a={c3.a} b={c3.b} x={c3.inner.x}")

    # 4. Unannotated empty literal upgraded on first push
    ws = []
    push(ws, Cand(a: 55, b: 66, inner: Inner(x: 8, tag: "up")))
    c4 = ws[0]
    print("upgraded_empty: a={c4.a} b={c4.b} x={c4.inner.x}")

    # 5. Direct field access on indexed expressions & function calls
    print("direct_idx: a={ys[1].a} b={ys[1].b} x={ys[1].inner.x}")
    c5 = make_cands(3)[2]
    print("fn_ret_idx: a={c5.a} b={c5.b} x={c5.inner.x}")
    print("fn_ret_direct: a={make_cands(2)[1].a}")

    # 6. Result-returning [Cand] ! str
    r_cs = make_cands_res(true) or []
    cr = r_cs[0]
    print("res_idx: a={cr.a} b={cr.b} x={cr.inner.x}")

    # 7. Nested record field holding [Cand]
    h = Holder(items: ys)
    ch = h.items[1]
    print("holder_idx: a={ch.a} x={h.items[0].inner.x}")

    # 8. Loop indexing `for i in 0..len(ys)` + `for cur in ys` + param [Cand]
    loop_sum = 0
    for i in 0..len(ys) {
        cur = ys[i]
        loop_sum += cur.a + cur.b + cur.inner.x
    }
    print("loop_sum={loop_sum} param_sum={sum_param(ys)} for_in_sum={sum_for_in(ys)}")

    # 9. Indexed element replacement `ys[0] = ...`
    ys[0] = Cand(a: 100, b: 200, inner: Inner(x: 9, tag: "rep"))
    crepl = ys[0]
    print("replaced: a={crepl.a} b={crepl.b} x={crepl.inner.x}")

    # 10. Optional `[Cand]?` fallback with `or`
    opt_some: [Cand]? = ys
    opt_none: [Cand]? = none
    u_some = opt_some or []
    u_none = opt_none or zs
    print("opt_or: a1={u_some[0].a} a2={u_none[0].a}")

    # 11. Returning a `[Cand(...), Cand(...)]` literal must heap-clone elements (0 stack UAF!)
    lit_ret = make_cands_lit()
    _clob = clobber_stack(7)
    lr0 = lit_ret[0]
    lr1 = lit_ret[1]
    print("lit_ret: {lr0.a},{lr0.b},{lr0.inner.x};{lr1.a},{lr1.b},{lr1.inner.x}")
}
'''

PROG_BAD_PUSH = r'''
allow stdout, alloc 16MB
record Cand { a: int, b: int }
record Other { q: int }
run {
    ys: [Cand] = []
    push(ys, Other(q: 1))
}
'''

PROG_BAD_OR_OTHER = r'''
allow stdout, alloc 16MB
record Cand { a: int, b: int }
record Other { q: int }
run {
    opt_none: [Cand]? = none
    bad = opt_none or [Other(q: 1)]
    print("{len(bad)}")
}
'''

PROG_BAD_OR_INT = r'''
allow stdout, alloc 16MB
record Cand { a: int, b: int }
run {
    opt_none: [Cand]? = none
    bad = opt_none or 42
    print("{bad}")
}
'''

PROG_BAD_LIT_OTHER = r'''
allow stdout, alloc 16MB
record Cand { a: int, b: int }
record Other { q: int }
run {
    bad = [Cand(a: 1, b: 2), Other(q: 3)]
    print("{len(bad)}")
}
'''

PROG_BAD_LIT_INT = r'''
allow stdout, alloc 16MB
record Cand { a: int, b: int }
run {
    bad = [Cand(a: 1, b: 2), 42]
    print("{len(bad)}")
}
'''

PROG_BAD_PARFOR_IND = r'''
allow stdout, alloc 16MB
record Cand { a: int, b: int }
pure fn takes_cands(cs: [Cand]) int {
    return len(cs)
}
run {
    ys: [Cand] = [Cand(a: 1, b: 2)]
    out = [0, 0, 0, 0]
    par for i in 0..4 {
        f: pure fn([Cand]) int = takes_cands
        out[i] = f(ys)
    }
    print("{out[0]}")
}
'''

PROG_SCHEMA_OPT_REC_SEQ = r'''
allow stdout, alloc 16MB
record Cand { a: int, b: int }
@schema
record Wrap {
    items: [Cand]?
}
run {
    print(schema_json(Wrap))
}
'''


def main() -> int:
    print(f"ISSUE-139 Regression Suite (compiler: {SPAR})")
    with tempfile.TemporaryDirectory(prefix="spar_issue139_") as tmp:
        src_path = os.path.join(tmp, "repro_full.spar")
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(PROG_MAIN)

        # 1. Native build + run
        bin_path = os.path.join(tmp, "repro_full")
        r_b = run_cmd([SPAR, "build", src_path, "-o", bin_path])
        check("Native build succeeds", r_b.returncode == 0, r_b.stderr.strip() if r_b.returncode else "ok")
        if r_b.returncode == 0:
            r_run = run_cmd([bin_path])
            out = r_run.stdout.strip().splitlines()
            expected = [
                "typed_annot: a=7 b=900 x=3",
                "unannot_seq_new: a=7 b=900 x=3",
                "empty_lit: a=7 b=900 x=5",
                "rec_lit: a=19 b=29 x=7",
                "upgraded_empty: a=55 b=66 x=8",
                "direct_idx: a=11 b=22 x=6",
                "fn_ret_idx: a=27 b=1100 x=3",
                "fn_ret_direct: a=17",
                "res_idx: a=33 b=44 x=9",
                "holder_idx: a=11 x=5",
                "loop_sum=951 param_sum=951 for_in_sum=29",
                "replaced: a=100 b=200 x=9",
                "opt_or: a1=100 a2=19",
                "lit_ret: 11,22,101;33,44,202",
            ]
            check(
                "Native runtime output exact (all 14 checks incl. return [Cand(...)] 0-UAF)",
                r_run.returncode == 0 and out == expected,
                "exact match" if out == expected else f"got={out!r} expected={expected!r}",
            )

        # 2. Strict check (4 flags)
        r_chk = run_cmd([SPAR, "check", "--strict", "--strict-taint", "--strict-safety", src_path])
        check("Strict check clean", r_chk.returncode == 0, r_chk.stderr.strip() if r_chk.returncode else "ok")

        # 3. Negative type-safety & concurrency regressions
        neg_cases = [
            ("Type mismatch push([Cand], Other) -> E0301", "bad_push.spar", PROG_BAD_PUSH, "E0301"),
            ("Optional [Cand]? or [Other] -> E0301", "bad_or_other.spar", PROG_BAD_OR_OTHER, "E0301"),
            ("Optional [Cand]? or 42 -> E0301", "bad_or_int.spar", PROG_BAD_OR_INT, "E0301"),
            ("Heterogeneous [Cand, Other] -> E0301", "bad_lit_other.spar", PROG_BAD_LIT_OTHER, "E0301"),
            ("Heterogeneous [Cand, 42] -> E0301", "bad_lit_int.spar", PROG_BAD_LIT_INT, "E0301"),
            ("par for indirect pure fn([Cand]) int -> E0503", "bad_parfor_ind.spar", PROG_BAD_PARFOR_IND, "E0503"),
        ]
        for label, fname, code_txt, want_err in neg_cases:
            p_neg = os.path.join(tmp, fname)
            with open(p_neg, "w", encoding="utf-8") as f:
                f.write(code_txt)
            r_neg = run_cmd([SPAR, "check", p_neg])
            comb = r_neg.stdout + r_neg.stderr
            check(label, r_neg.returncode != 0 and want_err in comb, f"{want_err} emitted" if want_err in comb else comb.strip())
            # Also verify x86_64 rejects par for indirect call symmetrically!
            if want_err == "E0503":
                out_neg_x = os.path.join(tmp, "bad_parfor_x64")
                r_nx = run_cmd([SPAR, "build", "--target=x86_64", p_neg, "-o", out_neg_x])
                comb_x = r_nx.stdout + r_nx.stderr
                check("x86_64 par for indirect pure fn([Cand]) int -> E0503", r_nx.returncode != 0 and "E0503" in comb_x, "E0503 emitted" if "E0503" in comb_x else comb_x.strip())

        # 4. @schema with optional `items: [Cand]?` emits array+null JSON schema
        sch_path = os.path.join(tmp, "schema_opt.spar")
        sch_bin = os.path.join(tmp, "schema_opt")
        with open(sch_path, "w", encoding="utf-8") as f:
            f.write(PROG_SCHEMA_OPT_REC_SEQ)
        r_sb = run_cmd([SPAR, "build", sch_path, "-o", sch_bin])
        if r_sb.returncode == 0:
            r_sr = run_cmd([sch_bin])
            s_out = r_sr.stdout.strip()
            ok_sch = (
                r_sr.returncode == 0
                and '"anyOf":[{"type":"array","items":' in s_out
                and '{"type":"null"}' in s_out
                and '"a":{"type":"integer"}' in s_out
            )
            check("@schema items: [Cand]? emits array+null+Cand schema", ok_sch, s_out if not ok_sch else "ok")
        else:
            check("@schema items: [Cand]? builds", False, (r_sb.stdout + r_sb.stderr).strip())

        # 5. Wasm32 fail-closed check on [Record] seq ops
        wasm_out = os.path.join(tmp, "repro_wasm.wasm")
        r_w = run_cmd([SPAR, "build", "--target=wasm32", src_path, "-o", wasm_out])
        comb_w = r_w.stdout + r_w.stderr
        check(
            "Wasm32 fails closed on [Record] seq ops (E0411/E0303)",
            r_w.returncode != 0 and ("E0411" in comb_w or "E0303" in comb_w),
            "fail-closed" if r_w.returncode != 0 else "unexpectedly succeeded",
        )

        # 6. Cross-compilation checks across x86_64, macOS ARM64, Windows x86_64, Windows ARM64
        for tgt, ext in [
            ("x86_64", ""),
            ("macos-arm64", ""),
            ("windows-x86_64", ".exe"),
            ("windows-arm64", ".exe"),
        ]:
            out_t = os.path.join(tmp, f"repro_{tgt}{ext}")
            r_t = run_cmd([SPAR, "build", f"--target={tgt}", src_path, "-o", out_t])
            ok_t = r_t.returncode == 0 and os.path.exists(out_t) and os.path.getsize(out_t) > 512
            check(
                f"Cross-compile --target={tgt}",
                ok_t,
                f"{os.path.getsize(out_t)} B" if ok_t else (r_t.stdout + r_t.stderr).strip(),
            )

    print(f"\nSummary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
