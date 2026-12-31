#!/usr/bin/env python3
"""Comprehensive test & adversarial verification suite for:
  - std/regex.spar  (Linear-time ReDoS-immune Thompson NFA)
  - std/csv.spar    (Strict RFC 4180 CSV parser, encoder & tabular wrangling)
  - std/table.spar  (Additive columnar analytics helpers + legacy compat)
  - std/router.spar (Pure HTTP/1.1 server request parser, router & response builder)
"""

import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

MODULES = [
    "std/regex.spar",
    "std/csv.spar",
    "std/table.spar",
    "std/router.spar",
]

_passed = 0
_failed = 0


def run_cmd(args, cwd=ROOT, timeout=30):
    return subprocess.run(
        args,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def run_spar(code, sandbox=True, timeout=30):
    with tempfile.TemporaryDirectory(prefix="spar_std2b_") as td:
        src = os.path.join(td, "main.spar")
        with open(src, "w", encoding="utf-8") as f:
            f.write(code)
        cmd = [SPAR_BIN, "run"]
        if sandbox:
            cmd.append("--sandbox")
        cmd.append(src)
        return run_cmd(cmd, timeout=timeout)


def build_spar(code, target=None, sandbox=False, timeout=30):
    td = tempfile.TemporaryDirectory(prefix="spar_std2b_bld_")
    src = os.path.join(td.name, "main.spar")
    ext = ".exe" if target == "windows-x86_64" else ""
    out = os.path.join(td.name, "app" + ext)
    with open(src, "w", encoding="utf-8") as f:
        f.write(code)
    cmd = [SPAR_BIN, "build"]
    if target:
        cmd.append(f"--target={target}")
    if sandbox:
        cmd.append("--sandbox")
    cmd.extend([src, "-o", out])
    res = run_cmd(cmd, timeout=timeout)
    return td, out, res


def run_test(group, name, fn):
    global _passed, _failed
    t0 = time.monotonic()
    try:
        detail = fn() or "ok"
        ms = int((time.monotonic() - t0) * 1000)
        _passed += 1
        print(f"  [PASS] ({group}) {name} ({ms}ms) -- {detail}")
    except Exception as e:
        ms = int((time.monotonic() - t0) * 1000)
        _failed += 1
        print(f"  [FAIL] ({group}) {name} ({ms}ms): {e}")


# =============================================================================
# 1. Static Verification Gates (fmt, strict check, inspect caps, E0406)
# =============================================================================

def test_fmt_check():
    for mod in MODULES:
        r = run_cmd([SPAR_BIN, "fmt", "--check", mod])
        assert r.returncode == 0, f"fmt --check failed on {mod}: {r.stdout}{r.stderr}"
    return "4/4 formatted cleanly"


def test_strict_check():
    for mod in MODULES:
        r = run_cmd([SPAR_BIN, "check", "--strict", mod])
        assert r.returncode == 0, f"check --strict failed on {mod}: {r.stdout}{r.stderr}"
        assert "warning[" not in (r.stdout + r.stderr), f"unexpected warning in {mod}: {r.stdout}{r.stderr}"
    return "4/4 strict check 0 warnings"


def test_inspect_alloc_only():
    for mod in MODULES:
        r = run_cmd([SPAR_BIN, "inspect", "--json", mod])
        assert r.returncode == 0, f"inspect failed on {mod}: {r.stdout}{r.stderr}"
        info = json.loads(r.stdout)
        allowed = info.get("allowed", "")
        assert allowed == "alloc", f"{mod} allowed={allowed!r}, expected 'alloc' ONLY"
        assert info.get("ffi_libs", []) == [], f"{mod} has ffi_libs"
        assert info.get("proc_bins", []) == [], f"{mod} has proc_bins"
    return "4/4 allowed=['alloc'] only"


def test_capability_attenuation_e0406():
    for mod in ["std/regex", "std/csv", "std/table", "std/router"]:
        code = f"allow stdout\nuse {mod}\nrun {{ print(\"x\") }}\n"
        with tempfile.TemporaryDirectory(prefix="spar_e0406_") as td:
            src = os.path.join(td, "main.spar")
            with open(src, "w", encoding="utf-8") as f:
                f.write(code)
            r = run_cmd([SPAR_BIN, "check", src])
            assert r.returncode != 0, f"importing {mod} without allow alloc should fail"
            assert "E0406" in (r.stdout + r.stderr), f"expected E0406 for {mod}: {r.stdout}{r.stderr}"
    return "4/4 enforce E0406"


# =============================================================================
# 2. std/regex.spar Tests (Thompson NFA + ReDoS Linear-Time Proof)
# =============================================================================

def test_regex_core_syntax():
    code = r'''allow stdout
allow alloc
use std/regex allow alloc

fn check_re() bool ! str {
    # Literals & dot (does not match \n)
    r_lit = try regex_compile("hello")
    if not regex_is_match(r_lit, "say hello world") { fail "lit1" }
    if regex_is_match(r_lit, "say helo world") { fail "lit2" }

    r_dot = try regex_compile("a.c")
    if not regex_is_match(r_dot, "abc") { fail "dot1" }
    if regex_is_match(r_dot, "a\nc") { fail "dot_nl" }

    # Anchors ^ and $
    r_anc = try regex_compile("^hello$")
    if not regex_is_match(r_anc, "hello") { fail "anc1" }
    if regex_is_match(r_anc, "hello!") { fail "anc2" }
    if regex_is_match(r_anc, " hello") { fail "anc3" }

    r_empty = try regex_compile("^$")
    if not regex_is_match(r_empty, "") { fail "empty1" }
    if regex_is_match(r_empty, "x") { fail "empty2" }

    # Quantifiers *, +, ? (greedy)
    r_star = try regex_compile("ab*c")
    if not regex_is_match(r_star, "ac") { fail "star0" }
    if not regex_is_match(r_star, "abbbbc") { fail "star4" }

    r_plus = try regex_compile("ab+c")
    if regex_is_match(r_plus, "ac") { fail "plus0" }
    if not regex_is_match(r_plus, "abc") { fail "plus1" }

    r_q = try regex_compile("colou?r")
    if not regex_is_match(r_q, "color") { fail "q0" }
    if not regex_is_match(r_q, "colour") { fail "q1" }
    if regex_is_match(r_q, "colouur") { fail "q2" }

    # Alternation and nested groups
    r_alt = try regex_compile("^(cat|dog|bird)$")
    if not regex_is_match(r_alt, "dog") { fail "alt1" }
    if regex_is_match(r_alt, "fish") { fail "alt2" }

    r_grp = try regex_compile("^((ab|cd)+)ef$")
    if not regex_is_match(r_grp, "abcdabef") { fail "grp1" }
    if regex_is_match(r_grp, "ef") { fail "grp2" }

    # Leftmost-first greedy match semantics
    r_lm = try regex_compile("a.*b|cd")
    m = regex_find(r_lm, "acdb")
    if (not m.matched) or ((m.start != 0) or ((m.end != 4) or (m.text != "acdb"))) {
        fail "leftmost"
    }

    # No-match sentinel fields
    mn = regex_find(r_lit, "nope")
    if mn.matched or ((mn.start != -1) or ((mn.end != -1) or (mn.text != ""))) {
        fail "nomatch"
    }
    return true
}

run {
    ok = check_re() catch e {
        print("ERR:" + e)
        false
    }
    print("REGEX_CORE:", ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "REGEX_CORE: true", r.stdout + r.stderr
    return "literals, ., ^, $, *, +, ?, |, nested groups, leftmost-first"


def test_regex_classes_and_escapes():
    code = r'''allow stdout
allow alloc
use std/regex allow alloc

fn check_cls() bool ! str {
    r1 = try regex_compile("^[a-z0-9_]+$")
    if not regex_is_match(r1, "spar_lang_05") { fail "cls1" }
    if regex_is_match(r1, "Spar-05") { fail "cls2" }

    r_neg = try regex_compile("^[^0-9]+$")
    if not regex_is_match(r_neg, "abc_XYZ") { fail "neg1" }
    if regex_is_match(r_neg, "abc5") { fail "neg2" }

    # Escapes inside char class: \], \\, \-, \d, \w, \s
    r_ec = try regex_compile("^[\\]\\-\\\\a]+$")
    if not regex_is_match(r_ec, "]-\\a") { fail "ec1" }
    if regex_is_match(r_ec, "b") { fail "ec2" }

    r_sh_in = try regex_compile("^[\\d\\s]+$")
    if not regex_is_match(r_sh_in, "12 34\t56") { fail "shin1" }
    if regex_is_match(r_sh_in, "12a") { fail "shin2" }

    # Standalone shorthand classes
    r_d = try regex_compile("^\\d+\\D\\w+\\W\\s+\\S+$")
    if not regex_is_match(r_d, "42-foo_1! \tbar") { fail "sh1" }
    if regex_is_match(r_d, "429123 ! bar") { fail "sh2" }
    r_nd = try regex_compile("^\\D+$")
    if (not regex_is_match(r_nd, "abc-!")) or regex_is_match(r_nd, "ab5c") { fail "sh3" }

    # Escaped metacharacters + \n \r \t
    r_meta = try regex_compile("^\\.\\*\\+\\?\\(\\)\\[\\]\\\{\\\}\\^\\$\\|\\\\\\t\\r\\n$")
    if not regex_is_match(r_meta, ".*+?()[]\{\}^$|\\\t\r\n") { fail "meta" }

    # Leading / trailing literal dash in class
    r_dash = try regex_compile("^[-a]+$")
    if not regex_is_match(r_dash, "-a-a") { fail "dash1" }
    r_dash2 = try regex_compile("^[a-]+$")
    if not regex_is_match(r_dash2, "a-a-") { fail "dash2" }

    return true
}

run {
    ok = check_cls() catch e {
        print("ERR:" + e)
        false
    }
    print("REGEX_CLS:", ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "REGEX_CLS: true", r.stdout + r.stderr
    return "[a-z], [^0-9], escapes, \\d/\\D/\\w/\\W/\\s/\\S"


def test_regex_bounded_rep():
    code = r'''allow stdout
allow alloc
use std/regex allow alloc

fn check_rep() bool ! str {
    r_exact = try regex_compile("^a\{3\}$")
    if regex_is_match(r_exact, "aa") { fail "ex2" }
    if not regex_is_match(r_exact, "aaa") { fail "ex3" }
    if regex_is_match(r_exact, "aaaa") { fail "ex4" }

    r_min = try regex_compile("^a\{2,\}$")
    if regex_is_match(r_min, "a") { fail "min1" }
    if not regex_is_match(r_min, "aa") { fail "min2" }
    if not regex_is_match(r_min, "aaaaaa") { fail "min6" }

    r_rng = try regex_compile("^(ab)\{2,4\}$")
    if regex_is_match(r_rng, "ab") { fail "rng1" }
    if not regex_is_match(r_rng, "abab") { fail "rng2" }
    if not regex_is_match(r_rng, "ababab") { fail "rng3" }
    if not regex_is_match(r_rng, "abababab") { fail "rng4" }
    if regex_is_match(r_rng, "ababababab") { fail "rng5" }

    r_zero = try regex_compile("^a\{0\}b$")
    if not regex_is_match(r_zero, "b") { fail "z0" }
    if regex_is_match(r_zero, "ab") { fail "z1" }

    r_zrng = try regex_compile("^a\{0,2\}b$")
    if not regex_is_match(r_zrng, "b") { fail "zr0" }
    if not regex_is_match(r_zrng, "ab") { fail "zr1" }
    if not regex_is_match(r_zrng, "aab") { fail "zr2" }
    if regex_is_match(r_zrng, "aaab") { fail "zr3" }

    return true
}

run {
    ok = check_rep() catch e {
        print("ERR:" + e)
        false
    }
    print("REGEX_REP:", ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "REGEX_REP: true", r.stdout + r.stderr
    return "{n}, {n,}, {n,m}, {0}, {0,m}"


def test_regex_find_replace_split_and_zero_len():
    code = r'''allow stdout
allow alloc
use std/regex allow alloc

fn check_ops() bool ! str {
    # find_all + regex_match_at
    r_num = try regex_compile("\\d+")
    ml = regex_find_all(r_num, "a12b345c6")
    if ml.count != 3 { fail "fa_cnt" }
    m0 = regex_match_at(ml, 0)
    m1 = regex_match_at(ml, 1)
    m2 = regex_match_at(ml, 2)
    if (m0.text != "12") or ((m1.text != "345") or (m2.text != "6")) { fail "fa_txt" }
    if (m0.start != 1) or ((m1.start != 4) or (m2.end != 9)) { fail "fa_pos" }

    # find_from offset
    mf = regex_find_from(r_num, "a12b345c6", 3)
    if (not mf.matched) or (mf.text != "345") { fail "ff" }

    # replace_all
    rep = regex_replace_all(r_num, "x=10, y=200", "#")
    if rep != "x=#, y=#" { fail "rep1:" + rep }

    # split
    r_sep = try regex_compile("[,;\\s]+")
    sp = regex_split(r_sep, "one, two;  three\tfour")
    if len(sp) != 4 { fail "sp_len" }
    if (sp[0] != "one") or ((sp[1] != "two") or ((sp[2] != "three") or (sp[3] != "four"))) {
        fail "sp_vals"
    }

    # Zero-length match termination safety on find_all, replace_all, split
    r_z = try regex_compile("a*")
    zl = regex_find_all(r_z, "aba")
    if zl.count < 2 { fail "z_fa" }
    zr = regex_replace_all(r_z, "b", "X")
    if zr != "XbX" { fail "z_rep:" + zr }

    r_empty = try regex_compile("")
    zs = regex_split(r_empty, "abc")
    if (len(zs) != 3) or ((zs[0] != "a") or ((zs[1] != "b") or (zs[2] != "c"))) {
        fail "z_split"
    }

    return true
}

run {
    ok = check_ops() catch e {
        print("ERR:" + e)
        false
    }
    print("REGEX_OPS:", ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "REGEX_OPS: true", r.stdout + r.stderr
    return "find_from, find_all, replace_all, split, zero-len termination"


def test_regex_invalid_and_safety_caps():
    code = r'''allow stdout
allow alloc
use std/regex allow alloc

fn must_fail(pat: str) bool {
    ok = true
    _ = regex_compile(pat) catch _e {
        ok = false
        Regex(pattern: "", op: ints_new(0), arg1: ints_new(0), out1: ints_new(0), out2: ints_new(0), cc_words: ints_new(0), start: 0, nstates: 0)
    }
    return not ok
}

run {
    bad: [str] = [
        "*abc",
        "+abc",
        "?abc",
        "\{2\}",
        "a**",
        "a++",
        "a+?",
        "a\{2\}*",
        "(abc",
        "abc)",
        "[a-z",
        "[]",
        "[^]",
        "[z-a]",
        "[\\d-z]",
        "abc\\",
        "a\{5,2\}",
        "a\{65\}",
        "a\{1,65\}",
        "a\{\}",
        "a\{x\}",
        "(((a\{10\})\{10\})\{25\})"
    ]
    all_rejected = true
    for i in 0..len(bad) {
        if not must_fail(bad[i]) {
            print("UNEXPECTED_PASS:", bad[i])
            all_rejected = false
        }
    }
    print("REGEX_INVALID:", all_rejected, len(bad))
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "REGEX_INVALID: true 22", r.stdout + r.stderr
    return "22/22 invalid & zip-bomb patterns rejected"


def test_regex_redos_linear_time():
    code = r'''allow stdout
allow alloc
allow clock
use std/regex allow alloc

run {
    s = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac"
    r1 = regex_compile("(a+)+b") catch _e { exit(2)
        Regex(pattern: "", op: ints_new(0), arg1: ints_new(0), out1: ints_new(0), out2: ints_new(0), cc_words: ints_new(0), start: 0, nstates: 0)
    }
    r2 = regex_compile("(a|aa)+b") catch _e { exit(2)
        Regex(pattern: "", op: ints_new(0), arg1: ints_new(0), out1: ints_new(0), out2: ints_new(0), cc_words: ints_new(0), start: 0, nstates: 0)
    }
    r3 = regex_compile("((a*)*)*b") catch _e { exit(2)
        Regex(pattern: "", op: ints_new(0), arg1: ints_new(0), out1: ints_new(0), out2: ints_new(0), cc_words: ints_new(0), start: 0, nstates: 0)
    }
    t0 = clock_ns()
    m1 = regex_is_match(r1, s)
    m2 = regex_is_match(r2, s)
    m3 = regex_is_match(r3, s)
    dt_us = (clock_ns() - t0) / 1000
    print("REDOS:", m1, m2, m3, dt_us)
}
'''
    td, bin_path, bres = build_spar(code, sandbox=True)
    try:
        assert bres.returncode == 0, f"build failed: {bres.stdout}{bres.stderr}"
        t0 = time.monotonic()
        rr = run_cmd([bin_path], timeout=5)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert rr.returncode == 0, f"run failed: {rr.stdout}{rr.stderr}"
        parts = rr.stdout.strip().split()
        assert len(parts) == 5 and parts[:4] == ["REDOS:", "false", "false", "false"], rr.stdout
        inner_us = int(parts[4])
        # Assert linear-time inner NFA execution (<10 ms) separately from OS process-spawn + Seatbelt init jitter
        assert inner_us < 10_000, f"ReDoS inner regex match too slow: {inner_us}us >= 10000us"
        wall_budget_ms = 250.0
        assert elapsed_ms < wall_budget_ms, f"ReDoS process wallclock too slow: {elapsed_ms:.2f}ms >= {wall_budget_ms}ms"
        return f"3 evil ReDoS patterns on 61-byte input in {inner_us}us inner ({elapsed_ms:.2f}ms process wallclock)"
    finally:
        td.cleanup()


# =============================================================================
# 3. std/csv.spar Tests (RFC 4180 + Wrangling + Join)
# =============================================================================

def test_csv_rfc4180_and_roundtrip():
    code = r'''allow stdout
allow alloc
use std/csv allow alloc

fn check_csv() bool ! str {
    # Quotes, commas, escaped "", embedded \n and \r\n, CRLF and LF, trailing newline
    raw = "id,note,val\r\n1,\"hello, world\",\"a\"\"b\"\r\n2,\"line1\nline2\",\"cr\r\nlf\"\n3,,tail\n"
    rows = try csv_parse(raw)
    if csv_rows_count(rows) != 4 { fail "nrows" }
    if csv_row_get(rows, 1, 1) != "hello, world" { fail "r1c1" }
    if csv_row_get(rows, 1, 2) != "a\"b" { fail "r1c2" }
    if csv_row_get(rows, 2, 1) != "line1\nline2" { fail "r2c1" }
    if csv_row_get(rows, 2, 2) != "cr\r\nlf" { fail "r2c2" }
    if (csv_row_get(rows, 3, 1) != "") or (csv_row_get(rows, 3, 2) != "tail") { fail "r3" }

    # Trailing comma at EOF -> empty last field
    tc = try csv_parse("a,b,")
    if (csv_rows_count(tc) != 1) or ((csv_row_len(tc, 0) != 3) or (csv_row_get(tc, 0, 2) != "")) {
        fail "trail_comma"
    }

    # Round-trip encode -> parse
    tbl = try csv_parse_table(raw)
    enc = csv_encode_table(tbl)
    tbl2 = try csv_parse_table(enc)
    if (tbl2.nrows != 3) or (tbl2.ncols != 3) { fail "rt_dim" }
    if csv_table_get(tbl2, 1, 1) != "line1\nline2" { fail "rt_nl" }
    if csv_table_get(tbl2, 0, 2) != "a\"b" { fail "rt_q" }
    if csv_table_get(tbl2, 1, 2) != "cr\r\nlf" { fail "rt_crlf" }

    # encode_field & encode_row
    if csv_encode_field("plain") != "plain" { fail "ef1" }
    if csv_encode_field("a,b") != "\"a,b\"" { fail "ef2" }
    if csv_encode_field("x\"y") != "\"x\"\"y\"" { fail "ef3" }
    er = csv_encode_row(["k", "v,1", "q\"2"])
    if er != "k,\"v,1\",\"q\"\"2\"" { fail "er:" + er }

    return true
}

run {
    ok = check_csv() catch e {
        print("ERR:" + e)
        false
    }
    print("CSV_RFC4180:", ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "CSV_RFC4180: true", r.stdout + r.stderr
    return "quotes, commas, escaped quotes, embedded LF/CRLF, round-trip"


def test_csv_malformed_errors():
    code = r'''allow stdout
allow alloc
use std/csv allow alloc

fn parse_fails(s: str) bool {
    ok = true
    _ = csv_parse(s) catch _e {
        ok = false
        CsvRows(cells: seq_new(1), row_starts: ints_new(0), row_lens: ints_new(0), nrows: 0)
    }
    return not ok
}

fn table_fails(s: str) bool {
    ok = true
    _ = csv_parse_table(s) catch _e {
        ok = false
        CsvTable(headers: seq_new(1), cells: seq_new(1), ncols: 0, nrows: 0)
    }
    return not ok
}

run {
    p1 = parse_fails("\"unclosed")
    p2 = parse_fails("\"abc\"garbage,2")
    p3 = parse_fails("a\"b,c")
    p4 = parse_fails("a\rb")
    p5 = parse_fails("\"ok\"\rnext")
    t1 = table_fails("")
    t2 = table_fails("a,b\n1,2,3\n")
    t3 = table_fails("a,b\n1\n")
    ok = p1 and (p2 and (p3 and (p4 and (p5 and (t1 and (t2 and t3))))))
    print("CSV_BAD:", ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "CSV_BAD: true", r.stdout + r.stderr
    return "unclosed quote, trailing garbage, bare quote, bare CR, ragged rows"


def test_csv_wrangling_sort_and_join():
    code = r'''allow stdout
allow alloc
use std/csv allow alloc

fn check_wrangle() bool ! str {
    sales = "id,region,item,amount\n1,us,a,50\n2,eu,b,20\n3,us,c,30\n4,ap,d,-10\n5,eu,e,40\n"
    t = try csv_parse_table(sales)

    # col_index & col
    if csv_table_col_index(t, "region") != 1 { fail "ci1" }
    if csv_table_col_index(t, "missing") != -1 { fail "ci2" }
    reg_col = try csv_table_col(t, "region")
    if (len(reg_col) != 5) or (reg_col[3] != "ap") { fail "col" }

    # select
    sel = try csv_table_select(t, ["item", "amount"])
    if (sel.ncols != 2) or ((sel.nrows != 5) or (csv_table_get(sel, 2, 0) != "c")) { fail "sel" }

    # filter_eq
    us = try csv_table_filter_eq(t, "region", "us")
    if (us.nrows != 2) or ((csv_table_get(us, 0, 0) != "1") or (csv_table_get(us, 1, 0) != "3")) { fail "flt" }

    # group_count & group_sum_int
    cnts: {str: int} = {}
    gc = try csv_table_group_count(t, "region", cnts)
    if (gc != 3) or (((cnts["us"] or 0) != 2) or (((cnts["eu"] or 0) != 2) or ((cnts["ap"] or 0) != 1))) {
        fail "gc"
    }
    sums: {str: int} = {}
    gs = try csv_table_group_sum_int(t, "region", "amount", sums)
    if (gs != 3) or (((sums["us"] or 0) != 80) or (((sums["eu"] or 0) != 60) or ((sums["ap"] or 0) != -10))) {
        fail "gs"
    }

    # sort_by (lexicographical asc/desc) & sort_by_int (numeric asc/desc)
    s_asc = try csv_table_sort_by(t, "region", true)
    if (csv_table_get(s_asc, 0, 1) != "ap") or ((csv_table_get(s_asc, 1, 0) != "2") or (csv_table_get(s_asc, 2, 0) != "5")) {
        fail "sort_str_asc_stable"
    }
    s_desc = try csv_table_sort_by(t, "region", false)
    if (csv_table_get(s_desc, 0, 1) != "us") or (csv_table_get(s_desc, 4, 1) != "ap") {
        fail "sort_str_desc"
    }
    sn = try csv_table_sort_by_int(t, "amount", true)
    if (csv_table_get(sn, 0, 3) != "-10") or (csv_table_get(sn, 4, 3) != "50") {
        fail "sort_int_asc"
    }

    # inner_join with duplicate keys (N:M) AND overlapping column names (`tag` collision)
    left_csv = "k,tag,lv\nA,l1,10\nA,l2,20\nB,l3,30\nC,l4,40\n"
    right_csv = "k,tag,rv\nA,r1,100\nA,r2,200\nB,r3,300\nD,r4,400\n"
    lt = try csv_parse_table(left_csv)
    rt = try csv_parse_table(right_csv)
    jt = try csv_table_inner_join(lt, rt, "k")
    # Expected headers: ["k", "tag", "lv", "right_tag", "rv"]
    # Expected rows: A has 2x2=4 rows, B has 1x1=1 row -> total 5 rows
    if (jt.ncols != 5) or (jt.nrows != 5) { fail "join_dim" }
    if (jt.headers[3] != "right_tag") or (jt.headers[4] != "rv") { fail "join_hdr" }
    if (csv_table_get(jt, 0, 1) != "l1") or (csv_table_get(jt, 0, 3) != "r1") { fail "join_r0" }
    if (csv_table_get(jt, 1, 1) != "l1") or (csv_table_get(jt, 1, 3) != "r2") { fail "join_r1" }
    if (csv_table_get(jt, 3, 1) != "l2") or (csv_table_get(jt, 3, 4) != "200") { fail "join_r3" }
    if (csv_table_get(jt, 4, 0) != "B") or (csv_table_get(jt, 4, 4) != "300") { fail "join_r4" }

    return true
}

run {
    ok = check_wrangle() catch e {
        print("ERR:" + e)
        false
    }
    print("CSV_WRANGLE:", ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "CSV_WRANGLE: true", r.stdout + r.stderr
    return "select, filter_eq, group_count, group_sum_int, sort_by, N:M inner_join + right_ collision"


# =============================================================================
# 4. std/table.spar Additive Columnar Helpers Tests
# =============================================================================

def test_table_additive_extensions():
    code = r'''allow stdout
allow alloc
use std/table allow alloc

run {
    keys = ["us", "eu", "us", "ap", "eu", "us", "ap"]
    vals = [10, 50, 999, 30, 50, 25, -5]
    bm = bitmap_all_valid(7)
    # Mark row 2 (`999`) and row 6 (`-5`) as NULL
    bitmap_set_valid(bm, 2, false)
    bitmap_set_valid(bm, 6, false)

    # 1. table_group_count_all
    gc = table_group_count_all(keys, bm)
    gc_ok = (gc.count == 3) and
            ((gc.keys[0] == "us") and ((gc.vals[0] == 2) and
             ((gc.keys[1] == "eu") and ((gc.vals[1] == 2) and
              ((gc.keys[2] == "ap") and (gc.vals[2] == 1))))))

    # 2. table_group_sum_all
    gs = table_group_sum_all(keys, vals, bm)
    gs_ok = (gs.count == 3) and
            ((gs.vals[0] == 35) and ((gs.vals[1] == 100) and (gs.vals[2] == 30)))

    # 3. table_filter_range_indices (valid rows in [20, 60] -> indices 1, 3, 4, 5)
    ri = table_filter_range_indices(vals, bm, 20, 60)
    ri_ok = (len(ri) == 4) and
            ((ri[0] == 1) and ((ri[1] == 3) and ((ri[2] == 4) and (ri[3] == 5))))
    ri_empty = table_filter_range_indices(vals, bm, 100, 50)
    ri_ok = ri_ok and (len(ri_empty) == 0)

    # 4. table_top_k_indices (top 3 valid: row 1 (50), row 4 (50 tie-break), row 3 (30); row 2 (999) is NULL!)
    tk = table_top_k_indices(vals, bm, 3)
    tk_ok = (len(tk) == 3) and ((tk[0] == 1) and ((tk[1] == 4) and (tk[2] == 3)))
    tk0 = table_top_k_indices(vals, bm, 0)
    tk99 = table_top_k_indices(vals, bm, 99)
    tk_ok = tk_ok and ((len(tk0) == 0) and (len(tk99) == 5))

    # 5. Legacy table_group_count / table_group_sum backward compatibility
    lcnts: {str: int} = {}
    lsums: {str: int} = {}
    lc = table_group_count(keys, bm, 7, lcnts)
    ls = table_group_sum(keys, vals, bm, 7, lsums)
    leg_ok = (lc == 3) and ((ls == 3) and (((lcnts["us"] or 0) == 2) and ((lsums["us"] or 0) == 35)))

    print("TABLE_EXT:", gc_ok, gs_ok, ri_ok, tk_ok, leg_ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "TABLE_EXT: true true true true true", r.stdout + r.stderr
    return "group_count_all, group_sum_all, filter_range_indices, top_k_indices + legacy compat"


# =============================================================================
# 5. std/router.spar Tests (HTTP/1.1 Parser, Smuggling Defense, Router, Responses)
# =============================================================================

def test_router_url_and_query():
    code = r'''allow stdout
allow alloc
use std/router allow alloc

fn check_q() bool ! str {
    d = try http_url_decode("hello+world%21%2F%3F%41")
    if d != "hello world!/?A" { fail "dec:" + d }

    q = try http_parse_query("?a=1&b=hello+world&flag&a=99")
    if q.count != 3 { fail "qcnt" }
    if query_get(q, "a") != "99" { fail "qa" }
    if query_get(q, "b") != "hello world" { fail "qb" }
    if (not query_has(q, "flag")) or (query_get(q, "flag") != "") { fail "qflag" }
    if query_has(q, "missing") { fail "qmiss" }

    q0 = try http_parse_query("")
    if q0.count != 0 { fail "q0" }

    # Reject malformed % escapes and %00 NUL injection
    bad1 = false
    _ = http_url_decode("abc%2") catch _e { bad1 = true
        ""
    }
    bad2 = false
    _ = http_url_decode("abc%GG") catch _e { bad2 = true
        ""
    }
    bad3 = false
    _ = http_url_decode("abc%00def") catch _e { bad3 = true
        ""
    }
    if not (bad1 and (bad2 and bad3)) { fail "bad_pct" }
    return true
}

run {
    ok = check_q() catch e {
        print("ERR:" + e)
        false
    }
    print("ROUTER_QUERY:", ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "ROUTER_QUERY: true", r.stdout + r.stderr
    return "url_decode, parse_query, dup-key last-wins, %00 & malformed % rejected"


def test_router_http_request_and_anti_smuggling():
    code = r'''allow stdout
allow alloc
use std/router allow alloc

fn req_fails(raw: str) bool {
    ok = true
    _ = http_parse_server_request(raw) catch _e {
        ok = false
        HttpServerReq(method: "", raw_target: "", path: "", query: "", version: "", header_names: seq_new(1), header_vals: seq_new(1), body: "")
    }
    return not ok
}

fn check_req() bool ! str {
    raw = "POST /api/v1/items?limit=10&sort=asc HTTP/1.1\r\nHost: example.com\r\nX-Custom-Token:  abc123 \r\nContent-Length: 13\r\n\r\n\{\"name\":\"ok\"\}"
    req = try http_parse_server_request(raw)
    if (req.method != "POST") or (req.version != "HTTP/1.1") { fail "rl" }
    if (req.path != "/api/v1/items") or (req.query != "limit=10&sort=asc") { fail "tgt" }
    if http_req_header(req, "host") != "example.com" { fail "host" }
    if http_req_header(req, "X-CUSTOM-TOKEN") != "abc123" { fail "tok" }
    if not http_req_has_header(req, "content-length") { fail "has_cl" }
    if req.body != "\{\"name\":\"ok\"\}" { fail "body:" + req.body }

    # F06 regression: trailing smuggled bytes exceeding Content-Length MUST be rejected fail-closed
    if not req_fails("POST /api/v1/items HTTP/1.1\r\nHost: example.com\r\nContent-Length: 13\r\n\r\n\{\"name\":\"ok\"\}TRAILING") { fail "trail_cl" }
    if not req_fails("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\nGET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n") { fail "smuggle_cl0" }

    # Anti-smuggling rejections:
    # 1. Bare LF smuggling
    if not req_fails("GET / HTTP/1.1\nHost: a\r\n\r\n") { fail "bare_lf" }
    # 2. Bare CR smuggling
    if not req_fails("GET / HTTP/1.1\rHost: a\r\n\r\n") { fail "bare_cr" }
    # 3. Obsolete line folding (obs-fold)
    if not req_fails("GET / HTTP/1.1\r\nHost: a\r\n folded: val\r\n\r\n") { fail "obs_fold" }
    # 4. Space before colon in header name
    if not req_fails("GET / HTTP/1.1\r\nHost : a\r\n\r\n") { fail "hdr_sp" }
    # 5. Conflicting duplicate Content-Length
    if not req_fails("POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n123456") { fail "dup_cl" }
    # 6. CL + TE request smuggling
    if not req_fails("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n") { fail "cl_te" }
    # 7. Truncated body
    if not req_fails("POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nshort") { fail "trunc" }
    # 8. Invalid version
    if not req_fails("GET / HTTP/2.0\r\nHost: a\r\n\r\n") { fail "ver" }
    # 9. Negative Content-Length
    if not req_fails("POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n") { fail "neg_cl" }

    # 10. Missing Host in HTTP/1.1
    if not req_fails("GET / HTTP/1.1\r\n\r\n") { fail "no_host" }
    # 11. Duplicate Host headers
    if not req_fails("GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n") { fail "dup_host" }
    # 12. Leading-zero Content-Length
    if not req_fails("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 05\r\n\r\n12345") { fail "lz_cl" }
    # 13. Duplicate identical Content-Length
    if not req_fails("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n12345") { fail "dup_eq_cl" }
    # 14. Trailing smuggled bytes without Content-Length
    if not req_fails("GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /admin HTTP/1.1\r\nHost: a\r\n\r\n") { fail "trail_nocl" }
    # 15. Fragment `#` in request target
    if not req_fails("GET /admin#frag HTTP/1.1\r\nHost: a\r\n\r\n") { fail "frag" }

    # HTTP/1.0 without Host is allowed per RFC 9112
    r10 = try http_parse_server_request("GET /legacy HTTP/1.0\r\n\r\n")
    if (r10.version != "HTTP/1.0") or (r10.path != "/legacy") { fail "h10" }

    return true
}

run {
    ok = check_req() catch e {
        print("ERR:" + e)
        false
    }
    print("ROUTER_REQ:", ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "ROUTER_REQ: true", r.stdout + r.stderr
    return "HTTP/1.1 parse + 15 smuggling/malformed rejections + HTTP/1.0 compat"


def test_router_matching_and_responses():
    code = r'''allow stdout
allow alloc
use std/router allow alloc

run {
    r = http_router_new()
    a1 = http_route_add(r, "GET", "/", 1)
    a2 = http_route_add(r, "GET", "/health", 2)
    a3 = http_route_add(r, "GET", "/users/:id/posts/:post_id", 3)
    a4 = http_route_add(r, "GET", "/static/*filepath", 4)
    a5 = http_route_add(r, "ANY", "/ping", 5)
    a6 = http_route_add(r, "*", "/deep/:a/:b/:c/:d/:e", 6)

    # Invalid routes rejected
    b1 = http_route_add(r, "GET", "no-slash", 99)
    b2 = http_route_add(r, "GET", "/users/:", 99)
    b3 = http_route_add(r, "GET", "/static/*mid/end", 99)
    b4 = http_route_add(r, "GET", "/dup/:id/:id", 99)
    b5 = http_route_add(r, "", "/ok", 99)
    reg_ok = (a1 and (a2 and (a3 and (a4 and (a5 and a6))))) and
             ((not b1) and ((not b2) and ((not b3) and ((not b4) and (not b5)))))

    m1 = http_route_match(r, "GET", "/")
    m2 = http_route_match(r, "GET", "/health/")
    m2_case = http_route_match(r, "get", "/health")
    m3 = http_route_match(r, "GET", "/users/42/posts/99")
    m3_empty = http_route_match(r, "GET", "/users//posts/99")
    m4 = http_route_match(r, "GET", "/static/css/app.min.css")
    m4_empty = http_route_match(r, "GET", "/static/")
    m4_no = http_route_match(r, "GET", "/staticx/css/app.css")
    m5 = http_route_match(r, "DELETE", "/ping")
    m6 = http_route_match(r, "PATCH", "/deep/1/2/3/4/5")

    match_ok = (m1.matched and (m1.handler_id == 1)) and
               ((m2.matched and (m2.handler_id == 2)) and
                ((not m2_case.matched) and
                 ((m3.matched and ((m3.handler_id == 3) and ((route_param(m3, "id") == "42") and (route_param(m3, "post_id") == "99")))) and
                  ((not m3_empty.matched) and
                   ((m4.matched and ((m4.handler_id == 4) and (route_param(m4, "filepath") == "css/app.min.css"))) and
                    ((m4_empty.matched and (route_param(m4_empty, "filepath") == "")) and
                     ((not m4_no.matched) and
                      ((m5.matched and (m5.handler_id == 5)) and
                       (m6.matched and ((route_param(m6, "a") == "1") and (route_param(m6, "e") == "5")))))))))))

    # Status texts + response builders + CRLF splitting defense
    st_ok = (http_status_text(200) == "OK") and
            ((http_status_text(201) == "Created") and
             ((http_status_text(204) == "No Content") and
              ((http_status_text(404) == "Not Found") and
               ((http_status_text(422) == "Unprocessable Entity") and
                ((http_status_text(429) == "Too Many Requests") and
                 (http_status_text(503) == "Service Unavailable"))))))

    res_j = http_res_json(200, "\{\"ok\":true\}")
    res_t = http_res_text(201, "created!")
    res_e = http_res_error_json(400, "bad \"input\"\nline2\\end")
    res_split = http_res_build(200, "text/plain\r\nSet-Cookie: evil=1", "safe")

    res_ok = str_contains(res_j, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n") and
             (str_contains(res_t, "HTTP/1.1 201 Created\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 8\r\n") and
              (str_contains(res_e, "\{\"error\":\"bad \\\"input\\\"\\nline2\\\\end\"\}") and
               ((not str_contains(res_split, "Set-Cookie")) and
                str_contains(res_split, "Content-Type: application/octet-stream\r\nContent-Length: 4\r\n"))))

    print("ROUTER_MATCH_RES:", reg_ok, match_ok, st_ok, res_ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "ROUTER_MATCH_RES: true true true true", r.stdout + r.stderr
    return "exact, :param (5+ params), *wildcard, ANY/*, JSON error escape, CRLF defense"


# =============================================================================
# 6. Cross-Target Compilation Matrix (x86_64, macos-arm64, windows-x86_64)
# =============================================================================

CROSS_TARGET_CODE = r'''allow stdout
allow alloc

use std/regex allow alloc
use std/csv allow alloc
use std/table allow alloc
use std/router allow alloc

run {
    re = regex_compile("[a-z]+\\d+") catch _e { exit(1)
        Regex(pattern: "", op: ints_new(0), arg1: ints_new(0), out1: ints_new(0), out2: ints_new(0), cc_words: ints_new(0), start: 0, nstates: 0)
    }
    m = regex_find(re, "id=item42")
    tbl = csv_parse_table("k,v\nx,10\ny,20\n") catch _e { exit(1)
        CsvTable(headers: seq_new(1), cells: seq_new(1), ncols: 0, nrows: 0)
    }
    bm = bitmap_all_valid(2)
    tk = table_top_k_indices([10, 20], bm, 1)
    rtr = http_router_new()
    _ = http_route_add(rtr, "GET", "/items/:id", 7)
    rm = http_route_match(rtr, "GET", "/items/42")
    res = http_res_json(200, "\{\"ok\":true\}")
    print("CROSS:", m.text, tbl.nrows, tk[0], rm.handler_id, len(res))
}
'''


def make_cross_target_test(target, expected_magic):
    def _fn():
        td, out_path, bres = build_spar(CROSS_TARGET_CODE, target=target)
        try:
            assert bres.returncode == 0, f"cross build --target={target} failed: {bres.stdout}{bres.stderr}"
            assert os.path.exists(out_path), f"missing output {out_path}"
            size = os.path.getsize(out_path)
            with open(out_path, "rb") as f:
                magic = f.read(4)
            assert magic.startswith(expected_magic), f"bad magic for {target}: {magic!r}"
            return f"compiled {size:,} B ({magic.hex()})"
        finally:
            td.cleanup()
    return _fn


def test_red_team_regressions():
    code = r'''allow stdout
allow alloc

use std/regex allow alloc
use std/csv allow alloc
use std/table allow alloc
use std/router allow alloc

fn re_fails(pat: str) bool {
    ok = true
    _ = regex_compile(pat) catch _e {
        ok = false
        Regex(pattern: "", op: ints_new(0), arg1: ints_new(0), out1: ints_new(0), out2: ints_new(0), cc_words: ints_new(0), start: 0, nstates: 0)
    }
    return not ok
}

fn check_rt() bool ! str {
    # 1. std/regex: unknown escapes inside [...] MUST fail, never silently match literal chars
    if not re_fails("[\\x00-\\x1f]") { fail "re_hex_class" }
    if not re_fails("[\\0]") { fail "re_nul_class" }
    if not re_fails("[\\a]") { fail "re_a_class" }
    if not re_fails("[a-\\z]") { fail "re_hi_class" }

    # 2. std/csv: INT64_MIN map sentinel & overflow-safe catchable errors
    t_min = try csv_parse_table("k,v\na,-9223372036854775808\na,1\n")
    s_min: {str: int} = {}
    _ = try csv_table_group_sum_int(t_min, "k", "v", s_min)
    if (s_min["a"] or 0) != -9223372036854775807 { fail "csv_i64min" }

    t_ovf = try csv_parse_table("k,v\na,9223372036854775807\na,1\n")
    s_ovf: {str: int} = {}
    ovf_caught = false
    _ = csv_table_group_sum_int(t_ovf, "k", "v", s_ovf) catch _e {
        ovf_caught = true
        0
    }
    if not ovf_caught { fail "csv_ovf_pos" }

    t_ovf2 = try csv_parse_table("k,v\na,-9223372036854775808\na,-1\n")
    s_ovf2: {str: int} = {}
    ovf2_caught = false
    _ = csv_table_group_sum_int(t_ovf2, "k", "v", s_ovf2) catch _e {
        ovf2_caught = true
        0
    }
    if not ovf2_caught { fail "csv_ovf_neg" }

    # 3. std/table: INT64_MIN map sentinel in legacy table_group_sum & table_group_sum_all
    i64_min = (-9223372036854775807) - 1
    bm2 = bitmap_all_valid(2)
    tsums: {str: int} = {}
    _ = table_group_sum(["a", "a"], [i64_min, 1], bm2, 2, tsums)
    if (tsums["a"] or 0) != -9223372036854775807 { fail "tbl_i64min_leg" }
    tg = table_group_sum_all(["a", "a"], [i64_min, 1], bm2)
    if tg.vals[0] != -9223372036854775807 { fail "tbl_i64min_all" }

    # 4. std/router: multi-slash non-collapse, 204 bodyless, whitespace CT sanitize
    rtr = http_router_new()
    _ = http_route_add(rtr, "GET", "/", 1)
    _ = http_route_add(rtr, "GET", "/admin", 2)
    if http_route_add(rtr, "GET", "//", 9) { fail "rtr_add_dbl" }
    if http_route_add(rtr, "GET", "/admin///", 9) { fail "rtr_add_trp" }
    if http_route_match(rtr, "GET", "//").matched { fail "rtr_match_dbl" }
    if http_route_match(rtr, "GET", "/admin///").matched { fail "rtr_match_trp" }

    r204 = http_res_build(204, "text/plain", "should-not-appear")
    if str_contains(r204, "Content-Length") or str_contains(r204, "should-not-appear") {
        fail "rtr_204"
    }
    rws = http_res_build(200, "   \t ", "ok")
    if not str_contains(rws, "Content-Type: application/octet-stream\r\n") {
        fail "rtr_ws_ct"
    }

    # 5. F05: std/regex arena-bounded scratch reuse in find_all / replace_all / split
    # ~1,000-state NFA (8 * 64 'b' states ~= 1,030 states) run over 2,000 'a's inside 4 MiB arena
    arena 4194304 {
        big_re = try regex_compile("a|b\{64\}b\{64\}b\{64\}b\{64\}b\{64\}b\{64\}b\{64\}b\{64\}")
        if big_re.nstates < 900 { fail "re_f05_nstates" }
        abuf = bytes_new(2048)
        for _i in 0..2000 {
            bytes_push(abuf, 97)
        }
        a2000 = str_slice(abuf, 0, len(abuf))
        fa = regex_find_all(big_re, a2000)
        if fa.count != 2000 { fail "re_f05_cnt" }
        rep_a = regex_replace_all(big_re, a2000, "x")
        if (len(rep_a) != 2000) or (str_byte(rep_a, 0) != 120) { fail "re_f05_rep" }
        sp_a = regex_split(big_re, a2000)
        if len(sp_a) != 2001 { fail "re_f05_split" }
    }

    # 6. F07: std/router strict Host validation (allow host, host:port, [::1], [::1]:port; reject empty/bad)
    r_h1 = try http_parse_server_request("GET / HTTP/1.1\r\nHost: localhost:8080\r\n\r\n")
    r_h2 = try http_parse_server_request("GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n")
    r_h3 = try http_parse_server_request("GET / HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n")
    if (http_req_header(r_h1, "host") != "localhost:8080") or ((http_req_header(r_h2, "host") != "[::1]") or (http_req_header(r_h3, "host") != "[::1]:8443")) {
        fail "rtr_f07_valid"
    }
    bad_hosts = [
        "GET / HTTP/1.1\r\nHost:   \r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a b\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\tb\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: evil.com/path\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: evil.com?q=1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: evil.com#frag\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: user@evil.com\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: :8080\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: evil.com:99999\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: [::1\r\n\r\n"
    ]
    for bi in 0..len(bad_hosts) {
        h_ok = true
        _ = http_parse_server_request(bad_hosts[bi]) catch _e {
            h_ok = false
            HttpServerReq(method: "", raw_target: "", path: "", query: "", version: "", header_names: seq_new(1), header_vals: seq_new(1), body: "")
        }
        if h_ok { fail "rtr_f07_bad" }
    }

    # 7. F08: std/router http_path_decode preserves '+' while decoding %XX and rejecting %00 / bad hex
    pd = try http_path_decode("/files/c++%20guide%2B1.txt")
    if pd != "/files/c++ guide+1.txt" { fail "rtr_f08_dec:" + pd }
    pd_bad1 = false
    _ = http_path_decode("/a%00b") catch _e { pd_bad1 = true
        ""
    }
    pd_bad2 = false
    _ = http_path_decode("/a%GG") catch _e { pd_bad2 = true
        ""
    }
    if (not pd_bad1) or (not pd_bad2) { fail "rtr_f08_bad" }

    # 8. F09: std/router origin-form raw_target (`/` or `OPTIONS *`)
    r_opt = try http_parse_server_request("OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n")
    if (r_opt.method != "OPTIONS") or (r_opt.path != "*") { fail "rtr_f09_opt" }
    bad_tgts = [
        "GET * HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET http://evil.com/admin HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET relative/path HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ]
    for ti in 0..len(bad_tgts) {
        t_ok = true
        _ = http_parse_server_request(bad_tgts[ti]) catch _e {
            t_ok = false
            HttpServerReq(method: "", raw_target: "", path: "", query: "", version: "", header_names: seq_new(1), header_vals: seq_new(1), body: "")
        }
        if t_ok { fail "rtr_f09_bad" }
    }

    # 9. F10: std/router _rtr_sanitize_content_type trims only OWS so leading/trailing CR/LF falls back
    rct_tr = http_res_build(200, "text/plain\r\n", "ok")
    rct_ld = http_res_build(200, "\ntext/plain", "ok")
    rct_ows = http_res_build(200, "  text/plain \t ", "ok")
    if not str_contains(rct_tr, "Content-Type: application/octet-stream\r\n") { fail "rtr_f10_tr" }
    if not str_contains(rct_ld, "Content-Type: application/octet-stream\r\n") { fail "rtr_f10_ld" }
    if not str_contains(rct_ows, "Content-Type: text/plain\r\n") { fail "rtr_f10_ows" }

    # 10. F13: std/csv duplicate header validation in csv_parse_table & csv_table_select
    dup_hdr_caught = false
    _ = csv_parse_table("a,b,a\n1,2,3\n") catch _e {
        dup_hdr_caught = true
        CsvTable(headers: seq_new(1), cells: seq_new(1), ncols: 0, nrows: 0)
    }
    if not dup_hdr_caught { fail "csv_f13_hdr" }
    t_uniq = try csv_parse_table("a,b\n1,2\n")
    dup_sel_caught = false
    _ = csv_table_select(t_uniq, ["a", "a"]) catch _e {
        dup_sel_caught = true
        CsvTable(headers: seq_new(1), cells: seq_new(1), ncols: 0, nrows: 0)
    }
    if not dup_sel_caught { fail "csv_f13_sel" }

    return true
}

run {
    ok = check_rt() catch e {
        print("ERR:" + e)
        false
    }
    print("RED_TEAM_OK:", ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0 and r.stdout.strip() == "RED_TEAM_OK: true", r.stdout + r.stderr
    return "all 4 modules red-team regressions locked"


def main():
    print("=== Track 2B Stdlib Suite: std/regex, std/csv, std/table, std/router ===")

    run_test("static", "fmt --check all 4 modules", test_fmt_check)
    run_test("static", "check --strict (0 warnings) all 4 modules", test_strict_check)
    run_test("static", "inspect --json allowed=['alloc'] ONLY", test_inspect_alloc_only)
    run_test("static", "E0406 capability attenuation enforced", test_capability_attenuation_e0406)

    run_test("regex", "core syntax, anchors, quantifiers, groups, leftmost-first", test_regex_core_syntax)
    run_test("regex", "character classes, negation, shorthands, escapes", test_regex_classes_and_escapes)
    run_test("regex", "bounded repetitions {n}, {n,}, {n,m}, {0,m}", test_regex_bounded_rep)
    run_test("regex", "find_from, find_all, replace_all, split & zero-len safety", test_regex_find_replace_split_and_zero_len)
    run_test("regex", "invalid regex & zip-bomb state cap rejection", test_regex_invalid_and_safety_caps)
    run_test("regex", "ReDoS linear-time proof ((a+)+b on a*60+c < 50ms)", test_regex_redos_linear_time)

    run_test("csv", "RFC 4180 quotes, embedded LF/CRLF, escaped quotes & round-trip", test_csv_rfc4180_and_roundtrip)
    run_test("csv", "malformed CSV & ragged row rejection", test_csv_malformed_errors)
    run_test("csv", "select, filter, group_count/sum, stable sort, N:M inner_join", test_csv_wrangling_sort_and_join)

    run_test("table", "group_count_all, group_sum_all, filter_range_indices, top_k_indices", test_table_additive_extensions)

    run_test("router", "url_decode, parse_query & %00/malformed rejection", test_router_url_and_query)
    run_test("router", "HTTP/1.1 request parser & 15 anti-smuggling checks", test_router_http_request_and_anti_smuggling)
    run_test("router", "route matching (:param, *wildcard, ANY/*) & CRLF-safe responses", test_router_matching_and_responses)

    run_test("redteam", "adversarial regressions (INT64_MIN, overflow, class escapes, smuggling, 204)", test_red_team_regressions)

    run_test("cross", "compile all 4 modules -> --target=x86_64 (ELF64)", make_cross_target_test("x86_64", b"\x7fELF"))
    run_test("cross", "compile all 4 modules -> --target=macos-arm64 (Mach-O)", make_cross_target_test("macos-arm64", b"\xcf\xfa\xed\xfe"))
    run_test("cross", "compile all 4 modules -> --target=windows-x86_64 (PE32+)", make_cross_target_test("windows-x86_64", b"MZ"))

    print(f"\nSUMMARY: {_passed} PASS / {_failed} FAIL")
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
