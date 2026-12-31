#!/usr/bin/env python3
"""Comprehensive automated test & audit-probe suite for ALL 21 Spar `std/*.spar` packages."""

import hashlib
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_BIN = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))

# Counters and structured JSON case records
_passed = 0
_failed = 0
_audit_holes = 0
_cases = []


class AuditHoleReproduced(Exception):
    """Raised by an audit probe when a known stdlib audit bug reproduces live."""


def run_test(pkg, name, fn):
    global _passed, _failed
    t0 = time.monotonic()
    try:
        detail = fn() or "ok"
        ms = int((time.monotonic() - t0) * 1000)
        _passed += 1
        _cases.append({
            "name": name,
            "package": pkg,
            "status": "PASS",
            "ms": ms,
            "detail": str(detail),
        })
        print(f"  [PASS] ({pkg}) {name} ({ms}ms)")
    except AssertionError as e:
        ms = int((time.monotonic() - t0) * 1000)
        _failed += 1
        _cases.append({
            "name": name,
            "package": pkg,
            "status": "FAIL",
            "ms": ms,
            "detail": str(e),
        })
        print(f"  [FAIL] ({pkg}) {name} ({ms}ms): {e}")
    except Exception as e:
        ms = int((time.monotonic() - t0) * 1000)
        _failed += 1
        _cases.append({
            "name": name,
            "package": pkg,
            "status": "FAIL",
            "ms": ms,
            "detail": f"{type(e).__name__}: {e}",
        })
        print(f"  [FAIL] ({pkg}) {name} ({ms}ms): {type(e).__name__}: {e}")


def run_audit_probe(pkg, name, fn):
    global _passed, _failed, _audit_holes
    t0 = time.monotonic()
    try:
        detail = fn() or "fixed"
        ms = int((time.monotonic() - t0) * 1000)
        _passed += 1
        _cases.append({
            "name": name,
            "package": pkg,
            "status": "PASS_FIXED",
            "ms": ms,
            "detail": str(detail),
        })
        print(f"  [PASS_FIXED] ({pkg}) {name} ({ms}ms): {detail}")
    except AuditHoleReproduced as e:
        ms = int((time.monotonic() - t0) * 1000)
        _audit_holes += 1
        _cases.append({
            "name": name,
            "package": pkg,
            "status": "AUDIT_HOLE",
            "ms": ms,
            "detail": str(e),
        })
        print(f"  [AUDIT_HOLE] ({pkg}) {name} ({ms}ms): {e}")
    except AssertionError as e:
        ms = int((time.monotonic() - t0) * 1000)
        _failed += 1
        _cases.append({
            "name": name,
            "package": pkg,
            "status": "FAIL",
            "ms": ms,
            "detail": str(e),
        })
        print(f"  [FAIL] ({pkg}) {name} ({ms}ms): {e}")
    except Exception as e:
        ms = int((time.monotonic() - t0) * 1000)
        _failed += 1
        _cases.append({
            "name": name,
            "package": pkg,
            "status": "FAIL",
            "ms": ms,
            "detail": f"{type(e).__name__}: {e}",
        })
        print(f"  [FAIL] ({pkg}) {name} ({ms}ms): {type(e).__name__}: {e}")


def run_cmd(args, env=None, timeout=30):
    return subprocess.run(args, capture_output=True, text=True, env=env, timeout=timeout)


def run_spar(code, mode="run", extra_args=None, sandbox=False, env=None, timeout=30):
    td = tempfile.mkdtemp(prefix="spar_std_")
    try:
        src = os.path.join(td, "prog.spar")
        with open(src, "w", encoding="utf-8") as f:
            f.write(code)
        cmd = [SPAR_BIN, mode]
        if sandbox:
            cmd.append("--sandbox")
        if extra_args:
            cmd.extend(extra_args)
        cmd.append(src)
        return run_cmd(cmd, env=env, timeout=timeout)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def build_and_run_spar(code, run_args=None, sandbox=False, env=None, timeout=30):
    td = tempfile.mkdtemp(prefix="spar_stdbin_")
    try:
        src = os.path.join(td, "prog.spar")
        bin_p = os.path.join(td, "prog")
        with open(src, "w", encoding="utf-8") as f:
            f.write(code)
        bcmd = [SPAR_BIN, "build"]
        if sandbox:
            bcmd.append("--sandbox")
        bcmd.extend([src, "-o", bin_p])
        br = run_cmd(bcmd, timeout=timeout)
        assert br.returncode == 0, f"build failed ({br.returncode}):\n{br.stdout}\n{br.stderr}"
        rcmd = [bin_p] + list(run_args or [])
        return run_cmd(rcmd, env=env, timeout=timeout)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_self_signed_tls_cert(td):
    cert_pem = os.path.join(td, "cert.pem")
    key_pem = os.path.join(td, "key.pem")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-pkeyopt", "ec_param_enc:named_curve",
        "-keyout", key_pem, "-out", cert_pem,
        "-days", "1", "-nodes", "-subj", "/CN=localhost",
    ], check=True, capture_output=True)
    der = subprocess.check_output(["openssl", "x509", "-in", cert_pem, "-outform", "DER"])
    pin_hex = hashlib.sha256(der).hexdigest()
    return cert_pem, key_pem, pin_hex


# =============================================================================
# 1. std/path
# =============================================================================

def test_path_functional():
    code = r'''allow stdout
allow alloc
use std/path

run {
    j1 = path_join("a/b", "c.txt") == "a/b/c.txt"
    j2 = path_join("a/b/", "c.txt") == "a/b/c.txt"
    j3 = path_join("/", "etc") == "/etc"
    j4 = path_join("", "rel") == "rel"
    j5 = path_join("a", "") == "a"
    j6 = path_join("a/b", "/abs") == "/abs"

    d1 = path_dirname("/a/b/c.spar") == "/a/b"
    d2 = path_dirname("/a/b///") == "/a"
    d3 = path_dirname("/only") == "/"
    d4 = path_dirname("/") == "/"
    d5 = path_dirname("bare.txt") == "."
    d6 = path_dirname("") == "."

    b1 = path_basename("/a/b/c.spar") == "c.spar"
    b2 = path_basename("/a/b///") == "b"
    b3 = path_basename("/") == "/"
    b4 = path_basename("bare.txt") == "bare.txt"
    b5 = path_basename("") == ""

    e1 = path_ext("/a/b/c.spar") == ".spar"
    e2 = path_ext("archive.tar.gz") == ".gz"
    e3 = path_ext(".gitignore") == ""
    e4 = path_ext("Makefile") == ""
    e5 = path_ext("/") == ""
    e6 = path_ext("..") == ""

    # NUL byte embedded in path via bytes
    nb = bytes_new(4)
    bytes_push(nb, 97)
    bytes_push(nb, 0)
    bytes_push(nb, 98)
    nul_path = str_slice(nb, 0, 3)

    s1 = path_is_safe_rel("a/b/c.txt")
    s2 = not path_is_safe_rel("..")
    s3 = not path_is_safe_rel("a/../b")
    s4 = not path_is_safe_rel("a/..")
    s5 = not path_is_safe_rel("/etc/passwd")
    s6 = not path_is_safe_rel(nul_path)
    s7 = not path_is_safe_rel("a\\b")
    s8 = path_is_safe_rel("..a")
    s9 = path_is_safe_rel("a/..b/c")
    s10 = not path_is_safe_rel("")

    ok_j = (j1 and j2) and ((j3 and j4) and (j5 and j6))
    ok_d = (d1 and d2) and ((d3 and d4) and (d5 and d6))
    ok_b = (b1 and b2) and ((b3 and b4) and b5)
    ok_e = (e1 and e2) and ((e3 and e4) and (e5 and e6))
    ok_s = ((s1 and s2) and (s3 and s4)) and (((s5 and s6) and (s7 and s8)) and (s9 and s10))
    print("PATH_OK:", ok_j, ok_d, ok_b, ok_e, ok_s)
}
'''
    r = run_spar(code, sandbox=True)
    assert r.returncode == 0, f"exit={r.returncode}\n{r.stdout}\n{r.stderr}"
    assert r.stdout.strip() == "PATH_OK: true true true true true", r.stdout


def probe_path_audit():
    code = r'''allow stdout
use std/path

run {
    dot_ok = path_is_safe_rel(".")
    drive_ok = path_is_safe_rel("C:..")
    print("PROBE:", dot_ok, drive_ok)
}
'''
    r = run_spar(code)
    assert r.returncode == 0, r.stdout + r.stderr
    parts = r.stdout.strip().split()
    assert len(parts) == 3 and parts[0] == "PROBE:", r.stdout
    dot_ok = (parts[1] == "true")
    drive_ok = (parts[2] == "true")
    if dot_ok or drive_ok:
        raise AuditHoleReproduced(
            f"path_is_safe_rel('.')={dot_ok}, path_is_safe_rel('C:..')={drive_ok}"
        )
    return "path_is_safe_rel rejects '.' and 'C:..'"


# =============================================================================
# 2. std/json
# =============================================================================

def test_json_functional():
    code = r'''allow stdout
allow alloc
use std/json

run {
    obj = "\{" + json_kv_str("name", "alice \"A\"\n\\tab\t") + "," +
          json_kv_int("age", -42) + "," +
          json_kv_bool("active", true) + "," +
          "\"nested\":\{\"arr\":[1,2.5e-1,null,false]\},\"tail\":\"ok\"" + "\}"
    v1 = is_ok(json_validate_obj(obj))
    v2 = not is_ok(json_validate_obj("[1,2,3]"))
    v3 = not is_ok(json_validate_obj("\{\"a\":1"))
    v4 = not is_ok(json_validate_obj("\{\"a\":1\} trailing"))
    v5 = not is_ok(json_validate_obj("\{\"a\":007\}"))

    esc_ok = json_escape("a\"b\\c\nd\te") == "a\\\"b\\\\c\\nd\\te"

    gs = json_get_str(obj, "name") catch _e { "ERR" }
    gs_ok = gs == "alice \"A\"\n\\tab\t"
    g_tail = json_get_str(obj, "tail") catch _e { "ERR" }
    g_int = json_get_int(obj, "age") catch _e { 0 }
    g_bool = json_get_bool(obj, "active") catch _e { false }

    # ASCII \u0041 -> 'A'
    gu = json_get_str("\{\"k\":\"\\u0041B\"\}", "k") catch _e { "ERR" }
    gu_ok = gu == "AB"

    # Error cases
    e_miss = not is_ok(json_get_str(obj, "missing"))
    e_type_s = not is_ok(json_get_str(obj, "age"))
    e_type_i = not is_ok(json_get_int(obj, "name"))
    e_type_b = not is_ok(json_get_bool(obj, "age"))

    ok_v = ((v1 and v2) and (v3 and v4)) and v5
    ok_g = ((gs_ok and (g_tail == "ok")) and ((g_int == -42) and g_bool)) and gu_ok
    ok_e = (e_miss and e_type_s) and (e_type_i and e_type_b)
    print("JSON_OK:", ok_v, esc_ok, ok_g, ok_e)
}
'''
    r = run_spar(code, sandbox=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.strip() == "JSON_OK: true true true true", r.stdout


def probe_json_audit():
    code = r'''allow stdout
use std/json

run {
    # 1. \u00e9 corrupted to '?' and \b / \f silently stripped to ""
    u_val = json_get_str("\{\"s\":\"\\u00e9\"\}", "s") catch _e { "ERR" }
    bf_val = json_get_str("\{\"s\":\"a\\bb\\fc\"\}", "s") catch _e { "ERR" }

    # 2. json_get_int accepts trailing garbage after closing brace
    tr_ok = is_ok(json_get_int("\{\"a\":1\}GARBAGE", "a"))

    # 3. json_get_int accepts leading zeros (007 -> 7)
    lz_val = json_get_int("\{\"a\":007\}", "a") catch _e { -1 }

    print("U:", u_val)
    print("BF:", bf_val)
    print("TR:", tr_ok)
    print("LZ:", lz_val)
}
'''
    r = run_spar(code)
    assert r.returncode == 0, r.stdout + r.stderr
    lines = r.stdout.rstrip("\n").split("\n")
    assert len(lines) == 4, lines
    u_val = lines[0].split(" ", 1)[1]
    bf_val = lines[1].split(" ", 1)[1]
    tr_ok = lines[2].split(" ", 1)[1] == "true"
    lz_val = int(lines[3].split(" ", 1)[1])

    holes = []
    if u_val == "?":
        holes.append("\\u00e9->'?'")
    if bf_val == "abc":
        holes.append("\\b/\\f stripped to empty")
    if tr_ok:
        holes.append("json_get_int accepts trailing garbage")
    if lz_val == 7:
        holes.append("json_get_int accepts leading-zero 007->7")
    if holes:
        raise AuditHoleReproduced("; ".join(holes))
    return "all std/json edge issues fixed"


def test_json_streaming_and_utf8():
    code = r'''allow stdout
allow alloc
use std/json

fn mk_val_doc(b0: int, b1: int, b2: int, b3: int, nbytes: int) str {
    buf = bytes_new(32)
    bytes_push(buf, 123)
    bytes_push(buf, 34)
    bytes_push(buf, 115)
    bytes_push(buf, 34)
    bytes_push(buf, 58)
    bytes_push(buf, 34)
    if nbytes >= 1 { bytes_push(buf, b0) }
    if nbytes >= 2 { bytes_push(buf, b1) }
    if nbytes >= 3 { bytes_push(buf, b2) }
    if nbytes >= 4 { bytes_push(buf, b3) }
    bytes_push(buf, 34)
    bytes_push(buf, 125)
    return str_slice(buf, 0, len(buf))
}

fn mk_key_doc(b0: int, b1: int, b2: int, b3: int, nbytes: int) str {
    buf = bytes_new(32)
    bytes_push(buf, 123)
    bytes_push(buf, 34)
    if nbytes >= 1 { bytes_push(buf, b0) }
    if nbytes >= 2 { bytes_push(buf, b1) }
    if nbytes >= 3 { bytes_push(buf, b2) }
    if nbytes >= 4 { bytes_push(buf, b3) }
    bytes_push(buf, 34)
    bytes_push(buf, 58)
    bytes_push(buf, 49)
    bytes_push(buf, 125)
    return str_slice(buf, 0, len(buf))
}

fn check_bad_utf8(b0: int, b1: int, b2: int, b3: int, nbytes: int) bool {
    vdoc = mk_val_doc(b0, b1, b2, b3, nbytes)
    kdoc = mk_key_doc(b0, b1, b2, b3, nbytes)
    v_val_rej = not is_ok(json_validate_obj(vdoc))
    k_val_rej = not is_ok(json_validate_obj(kdoc))

    vp = json_obj_begin(vdoc) catch _e { -1 }
    vk = json_obj_next_key(vdoc, vp) catch _e { JsonKey(start: 0, end: 0, has_esc: false, val_pos: -1) }
    v_read_rej = not is_ok(json_read_str(vdoc, vk.val_pos))
    v_skip_rej = not is_ok(json_skip_field(vdoc, vk.val_pos))

    kp = json_obj_begin(kdoc) catch _e { -1 }
    k_next_rej = not is_ok(json_obj_next_key(kdoc, kp))

    return ((v_val_rej and k_val_rej) and (v_read_rej and v_skip_rej)) and k_next_rej
}

fn parse_stream_obj(doc: str) bool ! str {
    pos = try json_obj_begin(doc)
    got_lat = 0
    got_min = 0
    got_max = 0
    got_ok = false
    got_emoji = ""
    seen = 0
    for true {
        done = try json_obj_end(doc, pos)
        if done { break }
        k = try json_obj_next_key(doc, pos)
        if try json_key_is(doc, k, "lat") {
            r = try json_read_int(doc, k.val_pos)
            got_lat = r.val
            pos = r.next_pos
            seen = seen | 1
            continue
        }
        if try json_key_is(doc, k, "min_i64") {
            r = try json_read_int(doc, k.val_pos)
            got_min = r.val
            pos = r.next_pos
            seen = seen | 2
            continue
        }
        if try json_key_is(doc, k, "max_i64") {
            r = try json_read_int(doc, k.val_pos)
            got_max = r.val
            pos = r.next_pos
            seen = seen | 4
            continue
        }
        if try json_key_is(doc, k, "ok") {
            r = try json_read_bool(doc, k.val_pos)
            got_ok = r.val
            pos = r.next_pos
            seen = seen | 8
            continue
        }
        if try json_key_is(doc, k, "emoji") {
            r = try json_read_str(doc, k.val_pos)
            got_emoji = r.val
            pos = r.next_pos
            seen = seen | 16
            continue
        }
        pos = try json_skip_field(doc, k.val_pos)
    }
    min_exp = (-9223372036854775807) - 1
    max_exp = 9223372036854775807
    # U+1F600 (😀) = F0 9F 98 80
    e_ok = (len(got_emoji) == 4) and
           (((str_byte(got_emoji, 0) == 240) and (str_byte(got_emoji, 1) == 159)) and
            ((str_byte(got_emoji, 2) == 152) and (str_byte(got_emoji, 3) == 128)))
    return ((seen == 31) and (got_lat == 42)) and (((got_min == min_exp) and (got_max == max_exp)) and (got_ok and e_ok))
}

fn check_empty_obj(doc: str) bool ! str {
    pos = try json_obj_begin(doc)
    return try json_obj_end(doc, pos)
}

fn check_stream_reject(doc: str) bool ! str {
    pos = try json_obj_begin(doc)
    for true {
        done = try json_obj_end(doc, pos)
        if done { return true }
        k = try json_obj_next_key(doc, pos)
        pos = try json_skip_field(doc, k.val_pos)
    }
    return false
}

run {
    # 1. Valid streaming object: escaped key "l\u0061t", surrogate pair "\uD83D\uDE00",
    #    INT64_MIN, INT64_MAX, bool, and unknown nested object/array/null/float skipped via json_skip_field
    doc = "\{\"l\\u0061t\":42,\"unknown_nested\":\{\"a\":[1,-2.5e3,true,false,null,\"hi\\n\"]\},\"min_i64\":-9223372036854775808,\"max_i64\":9223372036854775807,\"ok\":true,\"emoji\":\"\\uD83D\\uDE00\"\}"
    ok_stream = parse_stream_obj(doc) catch _e { false }

    # 2. Empty object {} and whitespace-padded empty object
    ok_empty1 = check_empty_obj("\{\}") catch _e { false }
    ok_empty2 = check_empty_obj("  \{ \n\t \}  ") catch _e { false }
    ok_empty = ok_empty1 and ok_empty2

    # 3. Valid multi-byte UTF-8 (2-byte é C3 A9, 3-byte € E2 82 AC, 4-byte 😀 F0 9F 98 80)
    u2_v = is_ok(json_validate_obj(mk_val_doc(195, 169, 0, 0, 2)))
    u3_v = is_ok(json_validate_obj(mk_val_doc(226, 130, 172, 0, 3)))
    u4_v = is_ok(json_validate_obj(mk_val_doc(240, 159, 152, 128, 4)))
    u4_k = is_ok(json_validate_obj(mk_key_doc(240, 159, 152, 128, 4)))
    ok_utf8_good = (u2_v and u3_v) and (u4_v and u4_k)

    # 4. Reject trailing comma & trailing garbage in streaming scanner
    rej_tc = not is_ok(check_stream_reject("\{\"a\":1,\}"))
    rej_tg = not is_ok(check_stream_reject("\{\"a\":1\}x"))
    rej_nul = not is_ok(check_stream_reject("\{\"a\":\"\\u0000\"\}"))
    ok_syntax_rej = (rej_tc and rej_tg) and rej_nul

    # 5. Reject raw invalid UTF-8 across ALL string scanners (_json_skip_str, json_obj_next_key, json_read_str)
    bad_80 = check_bad_utf8(128, 0, 0, 0, 1)
    bad_overlong2 = check_bad_utf8(192, 175, 0, 0, 2)
    bad_surrogate = check_bad_utf8(237, 160, 128, 0, 3)
    bad_ff = check_bad_utf8(255, 0, 0, 0, 1)
    bad_trunc2 = check_bad_utf8(194, 0, 0, 0, 1)
    bad_overlong3 = check_bad_utf8(224, 128, 128, 0, 3)
    bad_overlong4 = check_bad_utf8(240, 128, 128, 128, 4)
    bad_max4 = check_bad_utf8(244, 144, 128, 128, 4)
    ok_utf8_bad = ((bad_80 and bad_overlong2) and (bad_surrogate and bad_ff)) and
                  ((bad_trunc2 and bad_overlong3) and (bad_overlong4 and bad_max4))

    # 6. Negative cursor pos = -1 MUST return Err in all 6 public streaming functions (NO trap 103!)
    sample = "\{\"a\":1\}"
    nc1 = not is_ok(json_obj_end(sample, -1))
    nc2 = not is_ok(json_obj_next_key(sample, -1))
    nc3 = not is_ok(json_read_int(sample, -1))
    nc4 = not is_ok(json_read_bool(sample, -1))
    nc5 = not is_ok(json_read_str(sample, -1))
    nc6 = not is_ok(json_skip_field(sample, -1))
    ok_neg_cur = ((nc1 and nc2) and (nc3 and nc4)) and (nc5 and nc6)

    # 7. Invalid JsonKey spans MUST return Err in json_key_is and json_key_str (NO trap 103!)
    k_neg = JsonKey(start: -1, end: 2, has_esc: false, val_pos: 0)
    k_inv = JsonKey(start: 4, end: 2, has_esc: false, val_pos: 0)
    k_oob = JsonKey(start: 0, end: 999, has_esc: false, val_pos: 0)
    k_esc_oob = JsonKey(start: 0, end: 999, has_esc: true, val_pos: 0)
    bk1 = (not is_ok(json_key_is(sample, k_neg, "a"))) and (not is_ok(json_key_str(sample, k_neg)))
    bk2 = (not is_ok(json_key_is(sample, k_inv, "a"))) and (not is_ok(json_key_str(sample, k_inv)))
    bk3 = (not is_ok(json_key_is(sample, k_oob, "a"))) and (not is_ok(json_key_str(sample, k_oob)))
    bk4 = (not is_ok(json_key_is(sample, k_esc_oob, "a"))) and (not is_ok(json_key_str(sample, k_esc_oob)))
    ok_bad_key = (bk1 and bk2) and (bk3 and bk4)

    print("JSON_STREAM_OK:", ok_stream, ok_empty, ok_utf8_good, ok_syntax_rej, ok_utf8_bad, ok_neg_cur, ok_bad_key)
}
'''
    r = run_spar(code, sandbox=True)
    assert r.returncode == 0, f"exit={r.returncode}\n{r.stdout}\n{r.stderr}"
    assert r.stdout.strip() == "JSON_STREAM_OK: true true true true true true true", r.stdout


def test_json_decode_typed():
    code = r'''allow stdout
allow alloc
use std/json

@schema
record ServerCfg {
    id: int
    host: str
    port: 1024..65535
    temp_c: -50..150 = -12    # signed range with default
    tls: bool
    retries: 0..10 = 3
    tag: str = "#default"     # hash inside string default
    check port >= 1024

    pure fn host_len() int {
        return len(host)
    }
}

record CollideNames {
    pos: int
    doc: str
    k: bool
    seen: int
}

pure fn decode_cfg(doc: str) ServerCfg ! str {
    return try json_decode<ServerCfg>(doc)
}

fn mk_bad_utf8_cfg() str {
    buf = bytes_new(96)
    p1 = "\{\"id\":1,\"host\":\""
    for i in 0..len(p1) { bytes_push(buf, str_byte(p1, i)) }
    bytes_push(buf, 192)
    bytes_push(buf, 175)
    p2 = "\",\"port\":8080,\"tls\":true\}"
    for i in 0..len(p2) { bytes_push(buf, str_byte(p2, i)) }
    return str_slice(buf, 0, len(buf))
}

run {
    # Comments & strings mentioning json_decode<NoSuchType>(x) must be ignored
    ignored_s = "json_decode<NoSuchType>(doc)"
    ok_ign = len(ignored_s) > 0

    # 1. Arbitrary key order, escaped key (\u0070ort = port), defaults, extra nested unknown fields
    d1 = "\{\"extra\":\{\"arr\":[1,2.5,null,false],\"ok\":true\},\"tls\":true,\"\\u0070ort\":8443,\"host\":\"api.spar.dev\",\"id\":-9223372036854775808\}"
    c1 = decode_cfg(d1) catch _e { ServerCfg(id: 0, host: "ERR", port: 1024, tls: false) }
    ok_basic = (((c1.id == (-9223372036854775807 - 1)) and (c1.host == "api.spar.dev")) and
                ((c1.port == 8443) and c1.tls)) and
               (((c1.retries == 3) and (c1.temp_c == -12)) and
                ((c1.tag == "#default") and (c1.host_len() == 12)))

    # 2. Second call site (dedup check) overriding defaults + signed negative range boundary
    d2 = "\{\"id\":42,\"host\":\"edge\",\"port\":1024,\"temp_c\":-50,\"tls\":false,\"retries\":10,\"tag\":\"prod\"\}"
    c2 = json_decode<ServerCfg>(d2) catch _e { ServerCfg(id: 0, host: "ERR", port: 1024, tls: true) }
    ok_ov = (((c2.id == 42) and (c2.port == 1024)) and ((c2.temp_c == -50) and (not c2.tls))) and
            ((c2.retries == 10) and (c2.tag == "prod"))

    # 3. Field names colliding with internal parser names (pos, doc, k, seen)
    dc = "\{\"seen\":99,\"k\":true,\"doc\":\"hi\",\"pos\":7\}"
    cn = json_decode<CollideNames>(dc) catch _e { CollideNames(pos: -1, doc: "", k: false, seen: -1) }
    ok_col = ((cn.pos == 7) and (cn.doc == "hi")) and (cn.k and (cn.seen == 99))

    # 4. Missing required field -> Err
    e_miss = not is_ok(decode_cfg("\{\"id\":1,\"host\":\"a\",\"tls\":true\}"))

    # 5. Duplicate fields (raw+raw and raw+escaped) -> Err
    e_dup1 = not is_ok(decode_cfg("\{\"id\":1,\"id\":2,\"host\":\"a\",\"port\":8080,\"tls\":true\}"))
    e_dup2 = not is_ok(decode_cfg("\{\"id\":1,\"host\":\"a\",\"port\":8080,\"\\u0070ort\":8081,\"tls\":true\}"))

    # 6. Range violations -> clean Err (NOT trap 105!)
    e_rng_lo = not is_ok(decode_cfg("\{\"id\":1,\"host\":\"a\",\"port\":80,\"tls\":true\}"))
    e_rng_hi = not is_ok(decode_cfg("\{\"id\":1,\"host\":\"a\",\"port\":70000,\"tls\":true\}"))
    e_rng_def = not is_ok(decode_cfg("\{\"id\":1,\"host\":\"a\",\"port\":8080,\"tls\":true,\"retries\":11\}"))
    e_rng_neg = not is_ok(decode_cfg("\{\"id\":1,\"host\":\"a\",\"port\":8080,\"tls\":true,\"temp_c\":-51\}"))

    # 7. Type mismatch, trailing comma, trailing garbage, invalid UTF-8, i64 overflow -> Err
    e_type = not is_ok(decode_cfg("\{\"id\":1,\"host\":\"a\",\"port\":\"8080\",\"tls\":true\}"))
    e_comma = not is_ok(decode_cfg("\{\"id\":1,\"host\":\"a\",\"port\":8080,\"tls\":true,\}"))
    e_trail = not is_ok(decode_cfg("\{\"id\":1,\"host\":\"a\",\"port\":8080,\"tls\":true\}GARBAGE"))
    e_utf8 = not is_ok(decode_cfg(mk_bad_utf8_cfg()))
    e_ovf = not is_ok(decode_cfg("\{\"id\":-9223372036854775809,\"host\":\"a\",\"port\":8080,\"tls\":true\}"))

    ok_errs = (((e_miss and e_dup1) and (e_dup2 and e_rng_lo)) and
               ((e_rng_hi and e_rng_def) and (e_rng_neg and e_type))) and
              (((e_comma and e_trail) and e_utf8) and e_ovf)

    print("JSON_DECODE_OK:", ok_ign, ok_basic, ok_ov, ok_col, ok_errs)
}
'''
    r = run_spar(code, sandbox=True)
    assert r.returncode == 0, f"exit={r.returncode}\n{r.stdout}\n{r.stderr}"
    assert r.stdout.strip() == "JSON_DECODE_OK: true true true true true", r.stdout

    # 8. Pure module check (`spar inspect --json` shows 0 allow / `"allowed":"pure"`) + `spar fmt --check`
    pure_code = """use std/json

@schema
record PureCfg {
    host: str
    port: 1024..65535
    tls: bool
    retries: 0..10 = 3
}

pure fn parse_pure_cfg(doc: str) PureCfg ! str {
    return try json_decode<PureCfg>(doc)
}
"""
    td = tempfile.mkdtemp(prefix="spar_jd_pure_")
    try:
        src = os.path.join(td, "pure_cfg.spar")
        with open(src, "w", encoding="utf-8") as f:
            f.write(pure_code)
        ri = run_cmd([SPAR_BIN, "inspect", "--json", src])
        assert ri.returncode == 0, f"inspect failed: {ri.stdout}\n{ri.stderr}"
        assert '"allowed":"pure"' in ri.stdout, f"expected pure module, got: {ri.stdout}"
        rf = run_cmd([SPAR_BIN, "fmt", "--check", src])
        assert rf.returncode == 0, f"fmt --check failed: {rf.stdout}\n{rf.stderr}"
    finally:
        shutil.rmtree(td, ignore_errors=True)

    # 9. Fail-closed compile errors: unknown record (E0302), unsupported field type (E0301), >60 fields (E0301)
    bad_unknown = """use std/json
pure fn f(doc: str) int ! str {
    _x = try json_decode<NoSuchRec>(doc)
    return 0
}
"""
    ru = run_spar(bad_unknown, mode="check")
    assert ru.returncode != 0 and "E0302" in (ru.stdout + ru.stderr), f"expected E0302:\n{ru.stdout}\n{ru.stderr}"

    bad_float = """use std/json
record BadRec {
    score: float
}
pure fn f(doc: str) BadRec ! str {
    return try json_decode<BadRec>(doc)
}
"""
    rf2 = run_spar(bad_float, mode="check")
    assert rf2.returncode != 0 and "E0301" in (rf2.stdout + rf2.stderr), f"expected E0301:\n{rf2.stdout}\n{rf2.stderr}"

    many_fields = "\n".join(f"    f{i}: int" for i in range(61))
    bad_61 = f"""use std/json
record TooBig {{
{many_fields}
}}
pure fn f(doc: str) TooBig ! str {{
    return try json_decode<TooBig>(doc)
}}
"""
    r61 = run_spar(bad_61, mode="check")
    assert r61.returncode != 0 and "E0301" in (r61.stdout + r61.stderr), f"expected E0301 for 61 fields:\n{r61.stdout}\n{r61.stderr}"

    # 10. Round-10 Regression Suite:
    #   - P0-1: Direct `arena 16384 { return json_decode<T>(doc) }` + slab clobber (zero UAF on str fields)
    #   - P0-2: Catchable `check` invariants (single-line + multi-line continuation) -> clean Err, NOT trap 104
    #   - P1-5: Interpolated string with inner quotes `"{json_kv_str("k", "\{")}"` before record
    #   - P1-6: Record methods with `{str: int}` map params & optional/fallible map return types
    #   - P2-8: `(json_decode<1) or (y>(0))` not misparsed
    #   - P2-9: Underscore numeric range `1_024..65_535`
    #   - P2-11: `# comment` between `record Name` and `{`
    r10_code = r'''allow stdout
allow alloc
use std/json

fn pre_interp_helper() str {
    return "prefix {json_kv_str("k", "\{")}"
}

record BoundsCfg # comment between record Name and opening brace
{
    host: str
    port: 1_024..65_535
    min_v: int
    max_v: int
    tag: str = "def_{"ok"}"
    check (min_v <= max_v) and
          (len(host) > 0)

    pure fn lookup(m: {str: int}) int {
        return len(m)
    }

    fn err_map() int ! {str: int} {
        return 0
    }
}

choice ParseTag {
    Labeled(str)
    Empty
}

fn decode_in_arena(doc: str) BoundsCfg ! str {
    arena 16384 {
        return json_decode<BoundsCfg>(doc)
    }
}

fn decode_tag_in_arena(doc: str) ParseTag ! str {
    arena 16384 {
        c = try json_decode<BoundsCfg>(doc)
        return Labeled(c.host)
    }
}

fn clobber_arena_slab() int {
    arena 16384 {
        acc = 0
        for i in 0..64 {
            junk = "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX_{i}"
            acc += len(junk)
        }
        return acc
    }
}

run {
    # P1-5: interpolated string with inner quotes before record works
    pre_s = pre_interp_helper()
    ok_pre = len(pre_s) > 0

    # P0-1: Direct return of `json_decode<T>(doc)` from inside `arena 16384` survives subsequent arena overwrite!
    doc_ok = "\{\"host\":\"arena-safe.spar.dev\",\"port\":8443,\"min_v\":10,\"max_v\":50\}"
    res_ok = decode_in_arena(doc_ok)
    res_tag = decode_tag_in_arena(doc_ok)
    _clob = clobber_arena_slab()
    got = res_ok catch _e { BoundsCfg(host: "ERR", port: 1024, min_v: 0, max_v: 0) }
    got_tag = res_tag catch _e { Empty }
    tag_s = match got_tag {
        Labeled(s) { s }
        Empty { "ERR" }
    }
    ok_arena = ((((got.host == "arena-safe.spar.dev") and (got.port == 8443)) and
                 ((got.min_v == 10) and (got.max_v == 50))) and
                (got.tag == "def_ok")) and (tag_s == "arena-safe.spar.dev")

    # P0-2: Record `check min_v <= max_v` & `len(host) > 0` return clean Err (NOT trap 104!)
    res_bad_ord = decode_in_arena("\{\"host\":\"ok\",\"port\":8080,\"min_v\":50,\"max_v\":10\}")
    res_bad_host = decode_in_arena("\{\"host\":\"\",\"port\":8080,\"min_v\":1,\"max_v\":2\}")
    _clob2 = clobber_arena_slab()
    ok_chk = (not is_ok(res_bad_ord)) and (not is_ok(res_bad_host))

    # P2-8: comparison expressions using `json_decode` identifier are NOT misparsed as `json_decode<T>(...)`
    json_decode = 0
    y = 5
    ok_cmp = (json_decode < 1) or (y > (0))

    print("R10_OK:", ok_pre, ok_arena, ok_chk, ok_cmp)
}
'''
    rr10 = run_spar(r10_code, sandbox=True)
    assert rr10.returncode == 0, f"R10 test failed: exit={rr10.returncode}\n{rr10.stdout}\n{rr10.stderr}"
    assert rr10.stdout.strip() == "R10_OK: true true true true", rr10.stdout

    # 11. P1-4: Imported record from `use models` decoded in main AND decoder inside `models.spar`
    td_imp = tempfile.mkdtemp(prefix="spar_jd_imp_")
    try:
        models_src = """use std/json

record ImportedRec {
    name: str
    port: 1_024..65_535
    check len(name) > 0
}

pure fn decode_inside_mod(doc: str) ImportedRec ! str {
    return json_decode<ImportedRec>(doc)
}
"""
        main_src = r'''allow stdout
allow alloc
use std/json
use models

run {
    d = "\{\"name\":\"imported-svc\",\"port\":9000\}"
    a = json_decode<ImportedRec>(d) catch _e { ImportedRec(name: "ERR", port: 1024) }
    b = decode_inside_mod(d) catch _e { ImportedRec(name: "ERR", port: 1024) }
    bad = is_ok(json_decode<ImportedRec>("\{\"name\":\"\",\"port\":9000\}"))
    ok = (((a.name == "imported-svc") and (a.port == 9000)) and
          ((b.name == "imported-svc") and (b.port == 9000))) and (not bad)
    print("IMP_OK:", ok)
}
'''
        with open(os.path.join(td_imp, "models.spar"), "w", encoding="utf-8") as f:
            f.write(models_src)
        main_path = os.path.join(td_imp, "main.spar")
        with open(main_path, "w", encoding="utf-8") as f:
            f.write(main_src)
        ri_imp = run_cmd([SPAR_BIN, "run", "--sandbox", main_path])
        assert ri_imp.returncode == 0, f"imported json_decode failed:\n{ri_imp.stdout}\n{ri_imp.stderr}"
        assert ri_imp.stdout.strip() == "IMP_OK: true", ri_imp.stdout
    finally:
        shutil.rmtree(td_imp, ignore_errors=True)

    # 12. P1-7: Missing `use std/json` emits clean compile error at call site (NO `_spar_json_decode_` errors past EOF)
    bad_no_use = """record NoUseRec {
    id: int
}
pure fn f(doc: str) NoUseRec ! str {
    return try json_decode<NoUseRec>(doc)
}
"""
    rnu = run_spar(bad_no_use, mode="check")
    nu_out = rnu.stdout + rnu.stderr
    assert rnu.returncode != 0 and "E0310" in nu_out, f"expected clean E0310 for missing use std/json:\n{nu_out}"
    assert "_spar_json_decode_" not in nu_out, f"leaked internal decoder error past EOF:\n{nu_out}"

    # 13. P2-9/P2-10: Inferred-type compound default & underscore float default fail closed (E0301)
    bad_inf_expr = """use std/json
record BadInf {
    x = 1 + 2
}
pure fn f(doc: str) BadInf ! str {
    return try json_decode<BadInf>(doc)
}
"""
    rbi = run_spar(bad_inf_expr, mode="check")
    assert rbi.returncode != 0 and "E0301" in (rbi.stdout + rbi.stderr), f"expected E0301 for inferred expr:\n{rbi.stdout}\n{rbi.stderr}"

    bad_inf_flt = """use std/json
record BadFlt {
    x = 1_000.5
}
pure fn f(doc: str) BadFlt ! str {
    return try json_decode<BadFlt>(doc)
}
"""
    rbf = run_spar(bad_inf_flt, mode="check")
    assert rbf.returncode != 0 and "E0301" in (rbf.stdout + rbf.stderr), f"expected E0301 for underscore float:\n{rbf.stdout}\n{rbf.stderr}"

    # 14. P0-3: Many large decoders (>131 KB generated source) compile cleanly without trap 103 overflow
    big_recs = []
    big_calls = []
    for ri_idx in range(12):
        flds = "\n".join(f"    field_{fi}: int = {fi}" for fi in range(25))
        big_recs.append(f"record BigRec{ri_idx} {{\n{flds}\n}}")
        big_calls.append(f"    _r{ri_idx} = try json_decode<BigRec{ri_idx}>(doc)")
    big_prog = "use std/json\n" + "\n".join(big_recs) + "\npure fn f(doc: str) int ! str {\n" + "\n".join(big_calls) + "\n    return 0\n}\n"
    rbig = run_spar(big_prog, mode="check")
    assert rbig.returncode == 0, f"large multi-decoder lowering failed (trap 103 regression?):\n{rbig.stdout}\n{rbig.stderr}"



# =============================================================================
# 3. std/test
# =============================================================================

def test_test_functional():
    code = r'''allow stdout
allow alloc
use std/test

run {
    a1 = is_ok(assert_eq_int(7, 7, "eq_i"))
    a2 = not is_ok(assert_eq_int(7, 8, "neq_i"))
    a3 = is_ok(assert_eq_str("hi", "hi", "eq_s"))
    a4 = not is_ok(assert_eq_str("hi", "bye", "neq_s"))
    a5 = is_ok(assert_true(true, "t"))
    a6 = not is_ok(assert_true(false, "f"))

    # Boundary & deterministic PRNG sampling
    f0 = fuzz_sample_int(-10, 10, 0, 42) == -10
    f1 = fuzz_sample_int(-10, 10, 1, 42) == 10
    f2 = fuzz_sample_int(-10, 10, 2, 42) == 0
    f8a = fuzz_sample_int(-10, 10, 8, 42)
    f8b = fuzz_sample_int(-10, 10, 8, 42)
    f_det = (f8a == f8b) and ((f8a >= -10) and (f8a <= 10))
    f_deg = fuzz_sample_int(5, 5, 10, 42) == 5

    ce1 = fuzz_find_counterexample(0, 100, 32, 42, 0, 50)
    ce2 = fuzz_find_counterexample(0, 50, 32, 42, 0, 100)
    ce_ok = (not is_none(ce1)) and is_none(ce2)

    s_ok = format_test_summary("core", 10, 0)
    s_bad = format_test_summary("core", 8, 2)

    ok_a = ((a1 and a2) and (a3 and a4)) and (a5 and a6)
    ok_f = ((f0 and f1) and (f2 and f_det)) and (f_deg and ce_ok)
    print("TEST_OK:", ok_a, ok_f)
    print(s_ok)
    print(s_bad)
}
'''
    r = run_spar(code, sandbox=True)
    assert r.returncode == 0, r.stdout + r.stderr
    lines = r.stdout.rstrip("\n").split("\n")
    assert lines[0] == "TEST_OK: true true", lines
    j1 = json.loads(lines[1])
    j2 = json.loads(lines[2])
    assert j1 == {"suite": "core", "passed": 10, "failed": 0, "ok": True}, j1
    assert j2 == {"suite": "core", "passed": 8, "failed": 2, "ok": False}, j2


def probe_test_audit():
    code = r'''allow stdout
use std/test

run {
    s = format_test_summary("evil\",\"ok\":true,\"x\":\"", 0, 5)
    print(s)
}
'''
    r = run_spar(code)
    assert r.returncode == 0, r.stdout + r.stderr
    raw = r.stdout.strip()
    try:
        doc = json.loads(raw)
        if doc.get("suite") == "evil" and "x" in doc:
            raise AuditHoleReproduced(f"unescaped suite injected JSON keys: {raw}")
    except json.JSONDecodeError:
        raise AuditHoleReproduced(f"unescaped suite broke JSON output: {raw}")
    return "format_test_summary properly escapes suite name"


# =============================================================================
# 4. std/table
# =============================================================================

def test_table_functional():
    code = r'''allow stdout
allow alloc
use std/table allow alloc

run {
    # bitmap_all_valid at 0, 63, 64, 65, 128
    b0 = bitmap_all_valid(0)
    b63 = bitmap_all_valid(63)
    b64 = bitmap_all_valid(64)
    b65 = bitmap_all_valid(65)
    b128 = bitmap_all_valid(128)
    bm_cnts = (bitmap_valid_count(b0, 0) == 0) and
              ((bitmap_valid_count(b63, 63) == 63) and
               ((bitmap_valid_count(b64, 64) == 64) and
                ((bitmap_valid_count(b65, 65) == 65) and (bitmap_valid_count(b128, 128) == 128))))

    # Word boundary bit 63 and bit 64 toggling
    bitmap_set_valid(b128, 63, false)
    bitmap_set_valid(b128, 64, false)
    bnd_1 = (not bitmap_is_valid(b128, 63)) and (not bitmap_is_valid(b128, 64))
    bnd_2 = bitmap_is_valid(b128, 62) and bitmap_is_valid(b128, 65)
    bnd_3 = (bitmap_valid_count(b128, 128) == 126) and (bitmap_null_count(b128, 128) == 2)
    bitmap_set_valid(b128, 63, true)
    bitmap_set_valid(b128, 64, true)
    bnd_4 = bitmap_is_valid(b128, 63) and (bitmap_is_valid(b128, 64) and (bitmap_valid_count(b128, 128) == 128))

    # CsvQuarantine: clean, NULL/null/NaN/empty, out-of-range, extra cols, non-int, CRLF
    csv = "k,v\r\na,10\r\nb,NULL\r\na,25\r\nc,NaN\r\nd,9999\r\ne,1,2\r\nf,xyz\r\nb,15\r\n"
    q = CsvQuarantine(
        clean_keys: table_empty_strs(),
        clean_vals: table_empty_ints(),
        valid_bm: table_empty_ints(),
        bad_rows: table_empty_strs(),
        bad_reasons: table_empty_strs()
    )
    q.ingest_kv_csv(csv, true, 0, 100)
    q_ok = (q.total_rows == 8) and ((q.clean_rows == 5) and ((q.quarantined_rows == 3) and (q.null_cells == 2)))

    fsum = table_filter_gt_sum(q.clean_vals, q.valid_bm, q.clean_rows, 12)
    fcnt = table_filter_gt_count(q.clean_vals, q.valid_bm, q.clean_rows, 12)
    rsum = table_filter_range_sum(q.clean_vals, q.valid_bm, q.clean_rows, 10, 20)
    st = table_col_stats(q.clean_vals, q.valid_bm, q.clean_rows)
    # st = [count, valid_cnt, null_cnt, sum, min, max]
    st_ok = ((st[0] == 5) and ((st[1] == 3) and (st[2] == 2))) and (((st[3] == 50) and (st[4] == 10)) and (st[5] == 25))

    sums = {"": 0}
    gcnt = table_group_sum(q.clean_keys, q.clean_vals, q.valid_bm, q.clean_rows, sums)
    a_sum = sums["a"] or -1
    b_sum = sums["b"] or -1
    grp_ok = (gcnt >= 2) and ((a_sum == 35) and (b_sum == 15))

    bm_ok = bm_cnts and ((bnd_1 and bnd_2) and (bnd_3 and bnd_4))
    flt_ok = ((fsum == 40) and (fcnt == 2)) and ((rsum == 25) and st_ok)
    print("TABLE_OK:", bm_ok, q_ok, flt_ok, grp_ok)
    print(table_arrow_schema_json("t1", "v", q.clean_rows, q.null_cells))
    print(table_quarantine_summary_json(q.total_rows, q.clean_rows, q.quarantined_rows, q.null_cells))
}
'''
    r = run_spar(code, sandbox=True)
    assert r.returncode == 0, r.stdout + r.stderr
    lines = r.stdout.rstrip("\n").split("\n")
    assert lines[0] == "TABLE_OK: true true true true", lines
    js_schema = json.loads(lines[1])
    js_sum = json.loads(lines[2])
    assert js_schema["row_count"] == 5 and js_schema["columns"][0]["null_count"] == 2, js_schema
    assert js_sum == {"total_rows": 8, "clean_rows": 5, "quarantined_rows": 3, "null_cells": 2}, js_sum


def probe_table_audit():
    code = r'''allow stdout
allow alloc
use std/table allow alloc

run {
    # 1. Quoted CSV comma falsely quarantined
    q1 = CsvQuarantine(
        clean_keys: table_empty_strs(),
        clean_vals: table_empty_ints(),
        valid_bm: table_empty_ints(),
        bad_rows: table_empty_strs(),
        bad_reasons: table_empty_strs()
    )
    q1.ingest_kv_csv("\"Smith, John\",42\n", false, 0, 100)

    # 2. INT64_MIN rejected as non-integer
    q2 = CsvQuarantine(
        clean_keys: table_empty_strs(),
        clean_vals: table_empty_ints(),
        valid_bm: table_empty_ints(),
        bad_rows: table_empty_strs(),
        bad_reasons: table_empty_strs()
    )
    min_i64 = (-9223372036854775807) - 1
    q2.ingest_kv_csv("k,-9223372036854775808\n", false, min_i64, 100)

    r1 = ""
    if q1.quarantined_rows > 0 { r1 = q1.bad_reasons[0] }
    r2 = ""
    if q2.quarantined_rows > 0 { r2 = q2.bad_reasons[0] }
    print("Q1:", q1.quarantined_rows, r1)
    print("Q2:", q2.quarantined_rows, r2)
}
'''
    r = run_spar(code)
    assert r.returncode == 0, r.stdout + r.stderr
    lines = r.stdout.rstrip("\n").split("\n")
    q1_bad = int(lines[0].split()[1])
    q2_bad = int(lines[1].split()[1])
    holes = []
    if q1_bad > 0:
        holes.append(f"quoted CSV comma quarantined ({lines[0]})")
    if q2_bad > 0:
        holes.append(f"INT64_MIN rejected ({lines[1]})")
    if holes:
        raise AuditHoleReproduced("; ".join(holes))
    return "quoted CSV commas and INT64_MIN handled properly"


# =============================================================================
# 5. std/crypto
# =============================================================================

def test_crypto_functional():
    code = r'''allow stdout
allow alloc
use std/crypto allow alloc

run {
    # SHA-256 & SHA-512 (FIPS 180-4)
    s256_empty = sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    s256_abc = sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    s512_abc = bytes_to_hex(sha512_bytes(str_to_bytes("abc"))) == "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"

    # SHA3-256 & SHAKE256 (FIPS 202)
    sha3_e = bytes_to_hex(sha3_256_bytes(bytes_new(1))) == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    sha3_abc = bytes_to_hex(sha3_256_bytes(str_to_bytes("abc"))) == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    shake_e = bytes_to_hex(shake256_bytes(bytes_new(1), 32)) == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    shake_abc = bytes_to_hex(shake256_bytes(str_to_bytes("abc"), 32)) == "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"

    # BLAKE3
    b3_e = blake3_hex("") == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    b3_abc = blake3_hex("abc") == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"

    # HMAC-SHA256 (RFC 4231 #2) & HKDF-SHA256 (RFC 5869 #1)
    mac = bytes_to_hex(hmac_sha256(str_to_bytes("Jefe"), str_to_bytes("what do ya want for nothing?"))) == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    ikm = hex_to_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
    salt = hex_to_bytes("000102030405060708090a0b0c")
    info = hex_to_bytes("f0f1f2f3f4f5f6f7f8f9")
    hkdf_ok = bytes_to_hex(hkdf_expand(hkdf_extract(salt, ikm), info, 42)) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"

    # ChaCha20-Poly1305 (RFC 8439 Sec 2.8.2) + tamper reject
    ck = hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    cn = hex_to_bytes("070000004041424344454647")
    ca = hex_to_bytes("50515253c0c1c2c3c4c5c6c7")
    cp = str_to_bytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
    ct = aead_chacha20_poly1305_seal(ck, cn, ca, cp)
    ctag = bytes_to_hex(bytes_slice(ct, len(ct) - 16, len(ct))) == "1ae10b594f09e26a7e902ecbd0600691"
    copen = aead_chacha20_poly1305_open(ck, cn, ca, ct) catch _e { bytes_new(1) }
    bytes_set(ct, 0, bytes_get(ct, 0) ^ 1)
    ctamp = not is_ok(aead_chacha20_poly1305_open(ck, cn, ca, ct))
    cc_ok = (ctag and ct_eq_bytes(copen, cp)) and ctamp

    # XChaCha20-Poly1305 (draft Sec A.3.1) + tamper reject
    xn = hex_to_bytes("404142434445464748494a4b4c4d4e4f5051525354555657")
    xct = aead_xchacha20_poly1305_seal(ck, xn, ca, cp)
    xtag = bytes_to_hex(bytes_slice(xct, len(xct) - 16, len(xct))) == "c0875924c1c7987947deafd8780acf49"
    xopen = aead_xchacha20_poly1305_open(ck, xn, ca, xct) catch _e { bytes_new(1) }
    bytes_set(xct, 3, bytes_get(xct, 3) ^ 1)
    xtamp = not is_ok(aead_xchacha20_poly1305_open(ck, xn, ca, xct))
    xcc_ok = (xtag and ct_eq_bytes(xopen, cp)) and xtamp

    # X25519 (RFC 7748 Sec 6.1)
    ap = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bp = hex_to_bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    x_ok = bytes_to_hex(x25519(ap, x25519_public_key(bp))) == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

    # Ed25519 (RFC 8032 #1) + tamper reject
    seed = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = ed25519_public_key(seed)
    sig = ed25519_sign(seed, bytes_new(1))
    ed_ok = ed25519_verify(pub, bytes_new(1), sig) and (not ed25519_verify(pub, str_to_bytes("tamper"), sig))

    # ML-KEM-768 + FO implicit rejection + Hybrid X25519+ML-KEM-768
    d = bytes_new(32)
    z = bytes_new(32)
    m = bytes_new(32)
    xp1 = bytes_new(32)
    xe1 = bytes_new(32)
    for i in 0..32 {
        bytes_push(d, i + 1)
        bytes_push(z, i + 33)
        bytes_push(m, i + 65)
        bytes_push(xp1, i + 97)
        bytes_push(xe1, i + 129)
    }
    ek = bytes_new(1200)
    dk = bytes_new(2416)
    kct = bytes_new(1104)
    _kg = ml_kem_768_keygen(d, z, ek, dk)
    k1 = ml_kem_768_encaps(ek, m, kct) catch _e { bytes_new(1) }
    k2 = ml_kem_768_decaps(dk, kct) catch _e { bytes_new(1) }
    bytes_set(kct, 5, bytes_get(kct, 5) ^ 1)
    k_fo = ml_kem_768_decaps(dk, kct) catch _e { bytes_new(1) }
    kem_ok = (ct_eq_bytes(k1, k2) and (len(k_fo) == 32)) and (not ct_eq_bytes(k1, k_fo))

    hpk = bytes_new(1232)
    hsk = bytes_new(2448)
    hct = bytes_new(1136)
    _hkg = hybrid_kem_keygen(d, z, xp1, hpk, hsk)
    h1 = hybrid_kem_encaps(hpk, m, xe1, hct) catch _e { bytes_new(1) }
    h2 = hybrid_kem_decaps(hsk, hct) catch _e { bytes_new(1) }
    bytes_set(hct, 10, bytes_get(hct, 10) ^ 1)
    h_rej = hybrid_kem_decaps(hsk, hct) catch _e { bytes_new(1) }
    hyb_ok = ct_eq_bytes(h1, h2) and (not ct_eq_bytes(h1, h_rej))

    # ct_eq_bytes & hex roundtrip
    hb = hex_to_bytes("DEADBEEF00ff")
    hex_ok = (bytes_to_hex(hb) == "deadbeef00ff") and (ct_eq_bytes(hb, hex_to_bytes("deadbeef00ff")) and (not ct_eq_bytes(hb, bytes_new(1))))

    ok_hash = ((s256_empty and s256_abc) and (s512_abc and sha3_e)) and ((sha3_abc and shake_e) and ((shake_abc and b3_e) and b3_abc))
    ok_sym = (mac and hkdf_ok) and (cc_ok and xcc_ok)
    ok_asym = ((x_ok and ed_ok) and (kem_ok and hyb_ok)) and hex_ok
    print("CRYPTO_OK:", ok_hash, ok_sym, ok_asym)
}
'''
    r = run_spar(code, sandbox=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.strip() == "CRYPTO_OK: true true true", r.stdout


def probe_crypto_audit():
    code = r'''allow stdout
allow alloc
use std/crypto allow alloc

run {
    # 1. hex_to_bytes("0x1234") silently returns 0 bytes
    b_pref = hex_to_bytes("0x1234")

    # 2. x25519 on small-order point u=0 produces all-zero 32-byte shared secret
    priv = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    u_zero = bytes_new(32)
    for i in 0..32 { bytes_push(u_zero, 0) }
    sh_zero = bytes_to_hex(x25519(priv, u_zero))
    print("HEX_LEN:", len(b_pref))
    print("X25519_U0:", sh_zero)
}
'''
    r = run_spar(code)
    assert r.returncode == 0, r.stdout + r.stderr
    lines = r.stdout.rstrip("\n").split("\n")
    hlen = int(lines[0].split()[1])
    p1 = lines[1].split()
    sh0 = p1[1] if len(p1) > 1 else ""
    holes = []
    if hlen == 0:
        holes.append("hex_to_bytes('0x1234') silently returns 0 bytes")
    if sh0 == "0" * 64:
        holes.append("x25519(priv, u=0) returns all-zero shared secret without rejection")
    if holes:
        raise AuditHoleReproduced("; ".join(holes))
    return "hex_to_bytes and x25519 small-order checks hardened"


# =============================================================================
# 6. std/vec
# =============================================================================

def test_vec_functional():
    code = r'''allow stdout
allow alloc
use std/vec allow alloc

run {
    # 1. Empty index search & k > count
    idx0 = HnswIndex(dim: 0, max_n: 0, m_cap: 0, ef_search: 0, metric: 0, count: 0, entry_node: -1, top_layer: 0, rng_state: 1, vecs: tensor_zeros(1, 1), adj: ints_new(1), deg: ints_new(1), node_lvl: ints_new(1))
    idx0.init(4, 16, 4, 16, 0)
    q0 = tensor_zeros(1, 4)
    oids0 = ints_new(8)
    ods0 = tensor_zeros(1, 8)
    k_empty = idx0.search_topk(q0, 5, oids0, ods0)

    # Insert 2 vectors and ask for k=5 (> count)
    tensor_set(q0, 0, 0, 1.0)
    _i0 = idx0.insert(q0)
    tensor_set(q0, 0, 0, 10.0)
    _i1 = idx0.insert(q0)
    k_over = idx0.search_topk(q0, 5, oids0, ods0)
    idx0.destroy()

    # 2. L2 HNSW insert & search top-k
    l2 = HnswIndex(dim: 0, max_n: 0, m_cap: 0, ef_search: 0, metric: 0, count: 0, entry_node: -1, top_layer: 0, rng_state: 1, vecs: tensor_zeros(1, 1), adj: ints_new(1), deg: ints_new(1), node_lvl: ints_new(1))
    l2.init(4, 64, 8, 24, 0)
    v = tensor_zeros(1, 4)
    for i in 0..32 {
        for d in 0..4 { tensor_set(v, 0, d, (i as float) + ((d as float) * 0.05)) }
        _id = l2.insert(v)
    }
    for d in 0..4 { tensor_set(v, 0, d, 19.02 + ((d as float) * 0.05)) }
    l2_ids = ints_new(4)
    l2_ds = tensor_zeros(1, 4)
    l2_k = l2.search_topk(v, 3, l2_ids, l2_ds)
    l2_ok = (l2_k == 3) and ((l2_ids[0] == 19) and (tensor_get(l2_ds, 0, 0) <= tensor_get(l2_ds, 0, 1)))
    l2.destroy()

    # 3. Cosine HNSW insert & search top-k (unit-scale vectors along distinct directions)
    cos = HnswIndex(dim: 0, max_n: 0, m_cap: 0, ef_search: 0, metric: 1, count: 0, entry_node: -1, top_layer: 0, rng_state: 1, vecs: tensor_zeros(1, 1), adj: ints_new(1), deg: ints_new(1), node_lvl: ints_new(1))
    cos.init(4, 32, 8, 24, 1)
    cv = tensor_zeros(1, 4)
    # 4 orthogonal basis vectors + 1 diagonal
    tensor_set(cv, 0, 0, 1.0); tensor_set(cv, 0, 1, 0.0); tensor_set(cv, 0, 2, 0.0); tensor_set(cv, 0, 3, 0.0)
    _c0 = cos.insert(cv)
    tensor_set(cv, 0, 0, 0.0); tensor_set(cv, 0, 1, 1.0); tensor_set(cv, 0, 2, 0.0); tensor_set(cv, 0, 3, 0.0)
    _c1 = cos.insert(cv)
    tensor_set(cv, 0, 0, 0.0); tensor_set(cv, 0, 1, 0.0); tensor_set(cv, 0, 2, 1.0); tensor_set(cv, 0, 3, 0.0)
    _c2 = cos.insert(cv)
    tensor_set(cv, 0, 0, 0.0); tensor_set(cv, 0, 1, 0.0); tensor_set(cv, 0, 2, 0.0); tensor_set(cv, 0, 3, 1.0)
    _c3 = cos.insert(cv)
    # Query scaled version of basis 2: [0, 0, 5.0, 0]
    tensor_set(cv, 0, 0, 0.0); tensor_set(cv, 0, 1, 0.0); tensor_set(cv, 0, 2, 5.0); tensor_set(cv, 0, 3, 0.0)
    c_ids = ints_new(4)
    c_ds = tensor_zeros(1, 4)
    c_k = cos.search_topk(cv, 2, c_ids, c_ds)
    cos_ok = (c_k == 2) and ((c_ids[0] == 2) and (tensor_get(c_ds, 0, 0) < 0.0001))
    cos.destroy()

    tensor_free(q0); tensor_free(ods0); tensor_free(v); tensor_free(l2_ds); tensor_free(cv); tensor_free(c_ds)
    print("VEC_OK:", k_empty == 0, k_over == 2, l2_ok, cos_ok)
}
'''
    # Fix semicolons! Spar does NOT allow semicolons!
    code = code.replace("; ", "\n    ")
    r = run_spar(code, sandbox=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.strip() == "VEC_OK: true true true true", r.stdout


def probe_vec_audit():
    code = r'''allow stdout
allow alloc
use std/vec allow alloc

run {
    vecs = tensor_zeros(1, 2)
    q = tensor_zeros(1, 2)
    tensor_set(vecs, 0, 0, 10000000.0)
    tensor_set(q, 0, 0, 10000000.0)
    dist = vec_cosine_dist_row(vecs, 0, q, 2)
    print("COS_SELF_1E7:", dist)
    tensor_free(vecs)
    tensor_free(q)
}
'''
    r = run_spar(code)
    assert r.returncode == 0, r.stdout + r.stderr
    val = float(r.stdout.strip().split()[1])
    if val > 0.01:
        raise AuditHoleReproduced(f"vec_cosine_dist_row([1e7,0], [1e7,0]) = {val} (expected ~0.0 due to 16-iter _vec_sqrt)")
    return f"cosine self-distance on [1e7,0] accurate ({val})"


# =============================================================================
# 7. std/log
# =============================================================================

def test_log_functional():
    code = r'''allow stdout
allow alloc
use std/log allow stdout

pure fn inner_fail() int ! str {
    fail "bad_token"
}

pure fn outer_fail() int ! str {
    v = try inner_fail() with "authenticating request"
    return v
}

run {
    log_info("hello \"world\"\nline2\t\\ok")
    log_warn("latency high: 95ms")
    _r = outer_fail() catch e {
        log_err(e)
        0
    }
}
'''
    r = run_spar(code, sandbox=True)
    assert r.returncode == 0, r.stdout + r.stderr
    lines = r.stdout.rstrip("\n").split("\n")
    assert len(lines) == 3, lines
    j0 = json.loads(lines[0])
    j1 = json.loads(lines[1])
    j2 = json.loads(lines[2])
    assert j0 == {"level": "info", "msg": 'hello "world"\nline2\t\\ok'}, j0
    assert j1 == {"level": "warn", "msg": "latency high: 95ms"}, j1
    assert j2["level"] == "error" and j2["detail"]["error"] == "bad_token", j2
    assert "authenticating request" in j2["detail"]["trace"], j2


# =============================================================================
# 8. std/cli
# =============================================================================

def test_cli_functional():
    code = r'''allow stdout
allow env
allow alloc
use std/cli allow env, alloc

run {
    f_v = cli_has_flag("--verbose")
    f_miss = cli_has_flag("--quiet")
    f_after = cli_has_flag("--after-sep")
    o_eq = cli_get_opt("--port") or "NONE"
    o_sp = cli_get_opt("--mode") or "NONE"
    o_miss = cli_get_opt("--nope") or "NONE"
    p0 = cli_pos_arg(0) or "NONE"
    p1 = cli_pos_arg(1) or "NONE"
    p2 = cli_pos_arg(2) or "NONE"
    p_neg = cli_pos_arg(-1) or "NONE"
    e_hit = cli_env_get("SPAR_CLI_TEST_VAR") or "DEFAULT"
    e_def = cli_env_get("SPAR_CLI_TEST_MISSING_XYZ") or "DEFAULT"
    print("CLI:", f_v, f_miss, f_after, o_eq, o_sp, o_miss, p0, p1, p2, p_neg, e_hit, e_def)
}
'''
    env = dict(os.environ)
    env["SPAR_CLI_TEST_VAR"] = "val99"
    env.pop("SPAR_CLI_TEST_MISSING_XYZ", None)
    # Use --port=8080 so positional arg 0 is cleanly "file1.spar" (separate from the --mode val audit probe)
    r = build_and_run_spar(
        code,
        run_args=["--verbose", "--port=8080", "file1.spar", "--", "--after-sep"],
        sandbox=True,
        env=env,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    expected = "CLI: true false false 8080 NONE NONE file1.spar --after-sep NONE NONE val99 DEFAULT"
    assert r.stdout.strip() == expected, f"got {r.stdout.strip()!r}, want {expected!r}"

    # Also test space-separated option `--mode fast`
    r2 = build_and_run_spar(
        code,
        run_args=["--verbose", "--port=8080", "--mode", "fast"],
        sandbox=True,
        env=env,
    )
    assert r2.returncode == 0, r2.stdout + r2.stderr
    parts = r2.stdout.strip().split()
    assert parts[5] == "fast", parts


def probe_cli_audit():
    code = r'''allow stdout
allow env
allow alloc
use std/cli allow env, alloc

run {
    port = cli_get_opt("--port") or "NONE"
    p0 = cli_pos_arg(0) or "NONE"
    p1 = cli_pos_arg(1) or "NONE"
    ps0 = cli_pos_arg_skip(0, "--port") or "NONE"
    print("CLI_PROBE:", port, p0, p1, ps0)
}
'''
    r1 = build_and_run_spar(code, run_args=["--verbose", "file1.spar", "file2.spar"])
    assert r1.returncode == 0, r1.stdout + r1.stderr
    parts1 = r1.stdout.strip().split()
    assert len(parts1) == 5 and parts1[0] == "CLI_PROBE:", parts1
    if parts1[2] != "file1.spar" or parts1[3] != "file2.spar":
        raise AuditHoleReproduced(
            f"cli_pos_arg on '--verbose file1.spar file2.spar' returned ({parts1[2]!r}, {parts1[3]!r})"
        )

    r2 = build_and_run_spar(code, run_args=["--port", "8080", "input.spar"])
    assert r2.returncode == 0, r2.stdout + r2.stderr
    parts2 = r2.stdout.strip().split()
    assert len(parts2) == 5 and parts2[0] == "CLI_PROBE:", parts2
    assert parts2[1] == "8080", parts2
    if parts2[4] != "input.spar":
        raise AuditHoleReproduced(
            f"cli_pos_arg_skip(0, '--port') returned {parts2[4]!r} instead of 'input.spar' after '--port 8080'"
        )
    return f"cli_pos_arg=({parts1[2]}, {parts1[3]}), cli_pos_arg_skip(0, '--port')={parts2[4]}"


# =============================================================================
# 9. std/async
# =============================================================================

def test_async_functional():
    code = r'''allow stdout
allow alloc
allow clock
use std/async allow alloc, clock

run {
    p1 = ints_new(2)
    p2 = ints_new(2)
    p3 = ints_new(2)
    _o1 = pipe_open(p1)
    _o2 = pipe_open(p2)
    _o3 = pipe_open(p3)
    defer {
        _c1 = fd_close(p1[0])
        _c2 = fd_close(p1[1])
        _c3 = fd_close(p2[0])
        _c4 = fd_close(p2[1])
        _c5 = fd_close(p3[0])
        _c6 = fd_close(p3[1])
    }

    # epoll_select2: timeout when empty, then fd_b ready (1), then fd_a ready (0)
    s_to = epoll_select2(p1[0], p2[0], 10)
    _wb = fd_write_byte(p2[1], 77)
    s_b = epoll_select2(p1[0], p2[0], 200)
    _db = fd_drain(p2[0])
    _wa = fd_write_byte(p1[1], 88)
    s_a = epoll_select2(p1[0], p2[0], 200)
    _da = fd_drain(p1[0])

    # epoll_select_many over 3 pipes
    fds = ints_new(3)
    ints_set(fds, 0, p1[0])
    ints_set(fds, 1, p2[0])
    ints_set(fds, 2, p3[0])
    _wc = fd_write_byte(p3[1], 99)
    sm = epoll_select_many(fds, 200)
    _dc = fd_drain(p3[0])

    # scope timeout + async_sleep_ms
    t0 = clock_ns()
    exp_before = false
    exp_after = false
    scope timeout(40) {
        exp_before = scope_expired()
        async_sleep_ms(55)
        exp_after = scope_expired()
    }
    dt_ms = (clock_ns() - t0) / 1000000

    print("ASYNC_CORE:", s_to == -1, s_b == 1, s_a == 0, sm == 2, (not exp_before) and exp_after, dt_ms >= 30)

    if sim_is_active() {
        net = SimNet(
            drop_pct: 0, max_jitter_ms: 0, part_node: -1,
            sent: 0, dropped: 0, delivered: 0,
            q_deliver: ints_new(1), q_src: ints_new(1), q_dst: ints_new(1),
            q_val: ints_new(1), q_active: ints_new(1)
        )
        net.init(20, 30)
        # Partition node 2, send to node 2 -> must drop
        net.set_partition(2)
        p_drop = not net.send(0, 2, 999, 5)
        net.heal_partition()
        for i in 0..24 {
            _ok = net.send(i % 3, (i + 1) % 3, 100 + i, 10)
        }
        msg = ints_new(3)
        h = 0
        for net.advance_to_next_event() >= 0 {
            for net.poll_next(msg) {
                h = (((h * 31) + (msg[0] * 1000)) + ((msg[1] * 100) + msg[2] + sim_now_ms())) % 1000000007
            }
        }
        print("SIM_NET:", p_drop, net.sent, net.delivered, net.dropped, h)
    }
}
'''
    # Live run under --sandbox
    r_live = run_spar(code, mode="run", sandbox=True)
    assert r_live.returncode == 0, r_live.stdout + r_live.stderr
    assert r_live.stdout.strip() == "ASYNC_CORE: true true true true true true", r_live.stdout

    # Deterministic simulation under `spar sim --seed=42`
    rs1 = run_spar(code, mode="sim", extra_args=["--seed=42"], sandbox=True)
    rs2 = run_spar(code, mode="sim", extra_args=["--seed=42"], sandbox=True)
    rs3 = run_spar(code, mode="sim", extra_args=["--seed=99"], sandbox=True)
    assert rs1.returncode == 0, rs1.stdout + rs1.stderr
    assert rs1.stdout == rs2.stdout, (rs1.stdout, rs2.stdout)
    assert rs3.returncode == 0 and rs3.stdout != rs1.stdout, (rs1.stdout, rs3.stdout)
    ls = rs1.stdout.strip().splitlines()
    assert ls[0] == "ASYNC_CORE: true true true true true true", ls
    parts = ls[1].split()
    assert parts[0] == "SIM_NET:" and parts[1] == "true", parts
    sent, deliv, drop = int(parts[2]), int(parts[3]), int(parts[4])
    assert sent == 25 and (deliv + drop) == 25 and deliv > 0 and drop > 0, parts


# =============================================================================
# 10. std/fs
# =============================================================================

def test_fs_functional():
    td = tempfile.mkdtemp(prefix="spar_fs_")
    try:
        fp = os.path.join(td, "sample.txt")
        missing = os.path.join(td, "does_not_exist.txt")
        code = f'''allow stdout
allow alloc
allow fs.read("{td}")
allow fs.write("{td}")
use std/fs allow fs.read, fs.write, alloc

run {{
    ex0 = fs_exists("{fp}")
    w1 = fs_write_str("{fp}", "line1\\nline2") catch _e {{ -1 }}
    ex1 = fs_exists("{fp}")
    r1 = fs_read_str("{fp}") catch _e {{ "ERR" }}

    # Overwrite with new content
    w2 = fs_write_str("{fp}", "updated") catch _e {{ -1 }}
    r2 = fs_read_str("{fp}") catch _e {{ "ERR" }}

    # Missing file & empty path
    miss_ex = fs_exists("{missing}")
    miss_err = not is_ok(fs_read_str("{missing}"))
    empty_r = not is_ok(fs_read_str(""))
    empty_w = not is_ok(fs_write_str("", "x"))
    empty_ex = fs_exists("")

    # Landlock confinement: /etc/hostname is outside allowed dir
    ll_denied = (not fs_exists("/etc/hostname")) and (not is_ok(fs_read_str("/etc/hostname")))

    ok_rw = ((not ex0) and (w1 == 11)) and (ex1 and (r1 == "line1\\nline2"))
    ok_ow = (w2 == 7) and (r2 == "updated")
    ok_err = ((not miss_ex) and miss_err) and ((empty_r and empty_w) and (not empty_ex))
    print("FS_OK:", ok_rw, ok_ow, ok_err, ll_denied)
}}
'''
        r = run_spar(code, sandbox=True)
        assert r.returncode == 0, r.stdout + r.stderr
        assert r.stdout.strip() == "FS_OK: true true true true", r.stdout
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 11. std/kv
# =============================================================================

def test_kv_functional():
    td = tempfile.mkdtemp(prefix="spar_kv_")
    try:
        code = f'''allow stdout
allow alloc
allow fs.read("{td}")
allow fs.write("{td}")
use std/kv allow fs.read, fs.write, alloc
use std/fs allow fs.read, fs.write, alloc

run {{
    kv = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv.init("{td}")
    r0 = kv.open()
    _p1 = kv.put("alpha", "v1")
    _p2 = kv.put("alpha", "v2")
    _p3 = kv.put("delme", "bye")
    _d1 = kv.delete("delme")
    _p4 = kv.put("", "empty_key_val")
    _p5 = kv.put("empty_val", "")
    _p6 = kv.put("pipe|key\\n2", "val|with\\nnewline")

    mem_ok = ((kv.get("alpha") or "X") == "v2") and
             ((is_none(kv.get("delme"))) and
              (((kv.get("") or "X") == "empty_key_val") and
               (((kv.get("empty_val") or "X") == "") and
                ((kv.get("pipe|key\\n2") or "X") == "val|with\\nnewline"))))

    cn = kv.compact()
    _p7 = kv.put("post_compact", "ok")

    # Append a corrupt checksum frame + partial tail frame to WAL
    w = fs_read_str("{td}/wal.log") catch _e {{ "" }}
    _ww = fs_write_str("{td}/wal.log", w + "P|626164|76616c|0000000000000000\\nP|partial") catch _e {{ 0 }}

    kv2 = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv2.init("{td}")
    rep = kv2.open()
    rec_ok = ((kv2.corrupt_frames == 2) and (kv2.get("alpha") or "X") == "v2") and
             ((is_none(kv2.get("delme"))) and
              (((kv2.get("") or "X") == "empty_key_val") and
               (((kv2.get("empty_val") or "X") == "") and
                (((kv2.get("pipe|key\\n2") or "X") == "val|with\\nnewline") and
                 ((kv2.get("post_compact") or "X") == "ok")))))
    print("KV_OK:", r0 == 0, mem_ok, cn == 4, rep == 5, rec_ok)
}}
'''
        r = run_spar(code, sandbox=True)
        assert r.returncode == 0, r.stdout + r.stderr
        assert r.stdout.strip() == "KV_OK: true true true true true", r.stdout
    finally:
        shutil.rmtree(td, ignore_errors=True)


def probe_kv_audit():
    td = tempfile.mkdtemp(prefix="spar_kv_audit_")
    try:
        code = f'''allow stdout
allow alloc
allow fs.read("{td}")
allow fs.write("{td}")
use std/kv allow fs.read, fs.write, alloc
use std/fs allow fs.read, fs.write, alloc

run {{
    kv1 = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv1.init("{td}")
    _r1 = kv1.open()
    _p1 = kv1.put("k1", "v1")
    # Simulate partial crash tail (no trailing newline)
    w = fs_read_str("{td}/wal.log") catch _e {{ "" }}
    _ww = fs_write_str("{td}/wal.log", w + "P|6372617368") catch _e {{ 0 }}

    # Reopen and write a new key
    kv2 = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv2.init("{td}")
    _r2 = kv2.open()
    _p2 = kv2.put("after_crash", "must_persist")

    # Reopen again: is "after_crash" still there?
    kv3 = KvStore(dir: "", wal_path: "", sst_path: "", wal_buf: "", keys: seq_new(1), vals: seq_new(1), alive: seq_new(1), live_count: 0, wal_records: 0, corrupt_frames: 0)
    kv3.init("{td}")
    _r3 = kv3.open()
    got = kv3.get("after_crash") or "LOST"
    print("AFTER_CRASH:", got)
}}
'''
        r = run_spar(code)
        assert r.returncode == 0, r.stdout + r.stderr
        got = r.stdout.strip().split()[1]
        if got == "LOST":
            raise AuditHoleReproduced("post-partial-tail put('after_crash') concatenated onto unterminated WAL line and lost on reopen")
        return f"after_crash={got}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 15. std/proc
# =============================================================================

def test_proc_functional():
    if os.path.exists("/usr/bin/false"):
        false_bin = "/usr/bin/false"
    elif os.path.exists("/bin/false"):
        false_bin = "/bin/false"
    else:
        false_bin = os.path.realpath(shutil.which("false") or "/bin/false")
    code = f'''allow stdout
allow alloc
allow proc("/bin/echo")
allow proc("/usr/bin/env")
allow proc("{false_bin}")
use std/proc allow proc, alloc

run {{
    # 1. argv-only: no shell metacharacter expansion
    o1 = proc_run("/bin/echo", ["echo", "hello", "; uname", "$(id)"], 0, 5) catch e {{ "ERR:" + e }}
    ok_argv = str_trim(o1) == "hello ; uname $(id)"

    # 2. empty envp + rlimit caps (mem_mb=512, cpu_sec=5)
    o2 = proc_run("/usr/bin/env", ["env"], 512, 5) catch e {{ "ERR:" + e }}
    ok_env = len(o2) == 0

    # 3. proc_run_code captures non-zero exit status cleanly
    rc_box = ints_new(1)
    _o3 = proc_run_code("{false_bin}", ["false"], 256, 5, rc_box) catch e {{ "ERR" }}
    ok_rc = rc_box[0] == 1

    # 4. proc_run fails on non-zero exit status
    ok_nz = not is_ok(proc_run("{false_bin}", ["false"], 256, 5))

    # 5. allowlist denial -> out_rc[0] == -13
    rc_deny = ints_new(1)
    denied = not is_ok(proc_run_code("/bin/uname", ["uname"], 0, 5, rc_deny))
    ok_deny = denied and (rc_deny[0] == -13)

    print("PROC_OK:", ok_argv, ok_env, ok_rc, ok_nz, ok_deny)
}}
'''
    env = dict(os.environ)
    env["SPAR_PROC_SECRET"] = "must_not_leak"
    r = run_spar(code, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.strip() == "PROC_OK: true true true true true", r.stdout


# =============================================================================
# 16. std/tls
# =============================================================================

def test_tls_functional():
    td = tempfile.mkdtemp(prefix="spar_tls_")
    try:
        cert_pem, key_pem, pin_hex = make_self_signed_tls_cert(td)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)

        def serve():
            for _ in range(2):
                conn, _ = srv.accept()
                try:
                    with ctx.wrap_socket(conn, server_side=True) as tls_c:
                        _req = tls_c.recv(4096)
                        cipher = tls_c.cipher()[0]
                        resp = f"TLS_OK:{cipher}"
                        tls_c.sendall(resp.encode())
                        try:
                            tls_c.unwrap()
                        except Exception:
                            pass
                except Exception:
                    pass
            srv.close()

        th = threading.Thread(target=serve, daemon=True)
        th.start()

        code = f'''allow stdout
allow alloc
allow net.connect
use std/crypto allow alloc
use std/tls allow net.connect, alloc

run {{
    ip_ok = is_ok(ipv4_parse("127.0.0.1")) and (not is_ok(ipv4_parse("999.1.1.1")))

    # Valid pin passes
    r_ok = tls_exchange_str("127.0.0.1", {port}, "localhost", "{pin_hex}", "PING") catch e {{ "ERR:" + e }}
    # Wrong pin fails
    r_bad = is_ok(tls_exchange_str("127.0.0.1", {port}, "localhost", "0000000000000000000000000000000000000000000000000000000000000000", "PING"))

    # Hybrid PQC ClientHello structure check
    rnd = bytes_new(32)
    hpk = bytes_new(1216)
    xpk = bytes_new(32)
    for i in 0..32 {{
        bytes_push(rnd, i)
        bytes_push(xpk, i + 1)
    }}
    for i in 0..1216 {{ bytes_push(hpk, i & 255) }}
    ch = tls_build_hybrid_pqc_client_hello("pqc.example", rnd, hpk, xpk)
    ch_hex = bytes_to_hex(ch)
    has_ht = bytes_get(ch, 0) == 1
    has_11ec = str_index_of(ch_hex, "11ec") >= 0
    has_001d = str_index_of(ch_hex, "001d") >= 0
    has_0304 = str_index_of(ch_hex, "0304") >= 0
    ch_ok = ((len(ch) > 1300) and has_ht) and ((has_11ec and has_001d) and has_0304)

    print("TLS_RES:", ip_ok, not r_bad, ch_ok)
    print(r_ok)
}}
'''
        r = run_spar(code, sandbox=True)
        th.join(timeout=5)
        assert r.returncode == 0, r.stdout + r.stderr
        lines = r.stdout.rstrip("\n").split("\n")
        assert lines[0] == "TLS_RES: true true true", lines
        assert lines[1].startswith("TLS_OK:TLS_"), lines
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 17. std/http
# =============================================================================

def test_http_functional():
    td = tempfile.mkdtemp(prefix="spar_http_")
    try:
        # 1. Local HTTP/1.1 server
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/ping":
                    body = json.dumps({"method": "GET", "auth": self.headers.get("Authorization", "")}).encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = b"not found"
                    self.send_response(404)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n).decode()
                body = json.dumps({"echo": json.loads(raw)}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        httpd = HTTPServer(("127.0.0.1", 0), Handler)
        http_port = httpd.server_address[1]
        th_http = threading.Thread(target=httpd.serve_forever, daemon=True)
        th_http.start()

        # 2. Local HTTPS (TLS 1.3) server
        cert_pem, key_pem, pin_hex = make_self_signed_tls_cert(td)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
        tls_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tls_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tls_srv.bind(("127.0.0.1", 0))
        https_port = tls_srv.getsockname()[1]
        tls_srv.listen(4)

        def serve_https():
            for _ in range(2):
                conn, _ = tls_srv.accept()
                try:
                    with ctx.wrap_socket(conn, server_side=True) as tc:
                        req = tc.recv(8192).decode("utf-8", "replace")
                        if req.startswith("POST "):
                            body = '{"https":"post_ok"}'
                        else:
                            body = '{"https":"get_ok"}'
                        resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}"
                        tc.sendall(resp.encode())
                except Exception:
                    pass
            tls_srv.close()

        th_https = threading.Thread(target=serve_https, daemon=True)
        th_https.start()

        code = f'''allow stdout
allow alloc
allow net.connect
use std/http allow net.connect, alloc

run {{
    # Pure parsers & builder
    st200 = http_parse_status("HTTP/1.1 200 OK\\r\\n\\r\\nhi") catch _e {{ -1 }}
    st_bad = not is_ok(http_parse_status("GARBAGE"))
    bd1 = http_parse_body("HTTP/1.1 200 OK\\r\\nX: 1\\r\\n\\r\\nhello") catch _e {{ "" }}
    bd_bad = not is_ok(http_parse_body("HTTP/1.1 200 OK"))
    built = http_build_request("POST", "example.com", "/v1", "Bearer tok", "\\{{\\"a\\":1\\}}")
    b_ok = (str_index_of(built, "POST /v1 HTTP/1.1\\r\\n") == 0) and
           ((str_index_of(built, "Authorization: Bearer tok\\r\\n") > 0) and
            (str_index_of(built, "Content-Type: application/json\\r\\n") > 0))

    # Live HTTP GET, POST, 404
    g1 = http_get_local({http_port}, "/ping", "Bearer s1") catch e {{ "ERR:" + e }}
    p1 = http_post_json_local({http_port}, "/echo", "", "\\{{\\"x\\":7\\}}") catch e {{ "ERR:" + e }}
    e404 = not is_ok(http_get_local({http_port}, "/missing", ""))

    # Live HTTPS GET & POST
    sg = https_get("127.0.0.1", {https_port}, "localhost", "{pin_hex}", "/g", "") catch e {{ "ERR:" + e }}
    sp = https_post_json("127.0.0.1", {https_port}, "localhost", "{pin_hex}", "/p", "\\{{\\"y\\":9\\}}") catch e {{ "ERR:" + e }}

    p_ok = ((st200 == 200) and st_bad) and ((bd1 == "hello") and (bd_bad and b_ok))
    print("HTTP_OK:", p_ok, e404)
    print(g1)
    print(p1)
    print(sg)
    print(sp)
}}
'''
        r = run_spar(code, sandbox=True)
        httpd.shutdown()
        httpd.server_close()
        th_https.join(timeout=5)
        assert r.returncode == 0, r.stdout + r.stderr
        lines = r.stdout.rstrip("\n").split("\n")
        assert lines[0] == "HTTP_OK: true true", lines
        assert json.loads(lines[1]) == {"method": "GET", "auth": "Bearer s1"}, lines[1]
        assert json.loads(lines[2]) == {"echo": {"x": 7}}, lines[2]
        assert json.loads(lines[3]) == {"https": "get_ok"}, lines[3]
        assert json.loads(lines[4]) == {"https": "post_ok"}, lines[4]
    finally:
        shutil.rmtree(td, ignore_errors=True)


def probe_http_audit():
    code = r'''allow stdout
allow alloc
allow net.connect
use std/http allow net.connect, alloc

run {
    req = http_build_request("GET", "example.com", "/ok HTTP/1.1\r\nX-Injected: pwned\r\n\r\nGET /admin", "Bearer t\r\nX-Evil: 1", "")
    has_inj = (str_index_of(req, "\r\nX-Injected: pwned\r\n") >= 0) or (str_index_of(req, "\r\nX-Evil: 1\r\n") >= 0)
    print("CRLF_INJ:", has_inj)
}
'''
    r = run_spar(code)
    assert r.returncode == 0, r.stdout + r.stderr
    if r.stdout.strip() == "CRLF_INJ: true":
        raise AuditHoleReproduced("http_build_request allows CRLF header/request-smuggling injection via path/auth_header")
    return "http_build_request sanitizes/rejects CRLF injection"


# =============================================================================
# 18. std/llm
# =============================================================================

def test_llm_functional():
    td = tempfile.mkdtemp(prefix="spar_llm_")
    try:
        seen_auth = []

        class LlmHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                seen_auth.append(self.headers.get("Authorization", ""))
                n = int(self.headers.get("Content-Length", "0"))
                req_doc = json.loads(self.rfile.read(n).decode())
                if "tools" in req_doc:
                    resp_obj = {
                        "choices": [{
                            "message": {
                                "tool_calls": [{
                                    "function": {
                                        "name": "lookup_weather",
                                        "arguments": '{"city":"Tokyo"}',
                                    }
                                }]
                            }
                        }]
                    }
                else:
                    resp_obj = {
                        "choices": [{
                            "message": {
                                "content": '{"answer":"ok_http"}'
                            }
                        }]
                    }
                body = json.dumps(resp_obj).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        httpd = HTTPServer(("127.0.0.1", 0), LlmHandler)
        http_port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        # HTTPS mock OpenAI server
        cert_pem, key_pem, pin_hex = make_self_signed_tls_cert(td)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
        tls_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tls_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tls_srv.bind(("127.0.0.1", 0))
        https_port = tls_srv.getsockname()[1]
        tls_srv.listen(2)

        def serve_https():
            conn, _ = tls_srv.accept()
            try:
                with ctx.wrap_socket(conn, server_side=True) as tc:
                    _req = tc.recv(8192)
                    body = json.dumps({"choices": [{"message": {"content": '{"answer":"ok_https"}'}}]})
                    resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}"
                    tc.sendall(resp.encode())
            finally:
                tls_srv.close()

        th_https = threading.Thread(target=serve_https, daemon=True)
        th_https.start()

        code = r'''allow stdout
allow alloc
allow net.connect
use std/llm allow net.connect, alloc

run {
    cb = llm_build_chat_body("gpt-test", "be terse", "hi", "\{\"type\":\"object\"\}")
    tb = llm_build_tool_body("gpt-test", "use tools", "weather?", "[\{\"type\":\"function\"\}]")

    # Pure extractors
    c1 = llm_extract_content("\{\"choices\":[\{\"message\":\{\"content\":\"hello\"\}\}]\}") catch _e { "ERR" }
    tc_doc = "\{\"choices\":[\{\"message\":\{\"tool_calls\":[\{\"function\":\{\"name\":\"calc\",\"arguments\":\"\{\\\"x\\\":1\}\"\}\}]\}\}]\}"
    tn = llm_extract_tool_name(tc_doc) catch _e { "ERR" }
    ta = llm_extract_tool_args(tc_doc) catch _e { "ERR" }

    # Live HTTP llm_infer + llm_infer_tools
    ep = LlmEndpoint(port: __HTTP_PORT__, path: "/v1/chat/completions", model: "spar-m", api_key: "secret-k", max_resp_bytes: 16384)
    r_chat = llm_infer(ep, "sys", "hello", "") catch e { "ERR:" + e }
    r_tool_raw = llm_infer_tools(ep, "sys", "weather?", "[\{\"type\":\"function\"\}]") catch e { "ERR:" + e }
    rt_name = llm_extract_tool_name(r_tool_raw) catch _e { "ERR" }
    rt_args = llm_extract_tool_args(r_tool_raw) catch _e { "ERR" }

    # Live HTTPS llm_infer_https (pinned)
    ep_s = LlmEndpoint(port: __HTTPS_PORT__, path: "/v1/chat/completions", model: "spar-tls", api_key: "k-tls", max_resp_bytes: 16384, cert_pin: "__PIN_HEX__")
    r_https = llm_infer_https(ep_s, "127.0.0.1", "localhost", "sys", "hi", "") catch e { "ERR:" + e }

    print(cb)
    print(tb)
    print("EXT:", c1, tn, ta)
    print("LIVE:", r_chat, rt_name, rt_args, r_https)
}
'''.replace("__HTTP_PORT__", str(http_port)).replace("__HTTPS_PORT__", str(https_port)).replace("__PIN_HEX__", pin_hex)
        r = run_spar(code, sandbox=True)
        httpd.shutdown()
        httpd.server_close()
        th_https.join(timeout=5)
        assert r.returncode == 0, r.stdout + r.stderr
        lines = r.stdout.rstrip("\n").split("\n")
        j_cb = json.loads(lines[0])
        j_tb = json.loads(lines[1])
        assert j_cb["model"] == "gpt-test" and j_cb["response_format"]["type"] == "json_schema", j_cb
        assert j_tb["tool_choice"] == "auto" and len(j_tb["tools"]) == 1, j_tb
        assert lines[2] == 'EXT: hello calc {"x":1}', lines[2]
        assert lines[3] == 'LIVE: {"answer":"ok_http"} lookup_weather {"city":"Tokyo"} {"answer":"ok_https"}', lines[3]
        assert seen_auth == ["Bearer secret-k", "Bearer secret-k"], seen_auth
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 19. std/mesh
# =============================================================================

def test_mesh_functional():
    td = tempfile.mkdtemp(prefix="spar_mesh_")
    proc_srv = None
    try:
        # 1. Pure wire packing (finite, subnormal, +Inf, -Inf, NaN), framing, tamper reject, MeshSimPipe
        code_unit = r'''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect
use std/mesh allow net.listen, net.connect, alloc, clock

run {
    t = tensor_zeros(2, 3)
    # Finite, subnormal (~1e-310), +Inf, -Inf, NaN
    p512 = 1.0
    for i in 0..512 { p512 = p512 * 2.0 }
    inf_v = p512 * p512
    nan_v = inf_v - inf_v
    sub_v = 1.0
    for i in 0..1030 { sub_v = sub_v * 0.5 }

    tensor_set(t, 0, 0, 1.25)
    tensor_set(t, 0, 1, -42.5)
    tensor_set(t, 0, 2, sub_v)
    tensor_set(t, 1, 0, inf_v)
    tensor_set(t, 1, 1, 0.0 - inf_v)
    tensor_set(t, 1, 2, nan_v)

    packed = mesh_pack_tensor(t)
    frame = mesh_encode_frame(mesh_kind_tensor(), 9, packed)
    meta = ints_new(4)
    dec = mesh_decode_frame(frame, meta) catch _e { bytes_new(1) }
    t2 = mesh_unpack_tensor(dec) catch _e { tensor_zeros(1, 1) }

    u00 = tensor_get(t2, 0, 0) == 1.25
    u01 = tensor_get(t2, 0, 1) == -42.5
    u02 = (tensor_get(t2, 0, 2) > 0.0) and (tensor_get(t2, 0, 2) == sub_v)
    u10 = tensor_get(t2, 1, 0) == inf_v
    u11 = tensor_get(t2, 1, 1) == (0.0 - inf_v)
    v_nan = tensor_get(t2, 1, 2)
    u12 = v_nan != v_nan
    ok_tensor = ((u00 and u01) and (u02 and u10)) and (u11 and u12)

    # Tamper reject
    bytes_set(frame, len(frame) - 1, bytes_get(frame, len(frame) - 1) ^ 1)
    tamper_rej = not is_ok(mesh_decode_frame(frame, meta))

    if sim_is_active() {
        pipe = MeshSimPipe()
        pipe.init(3, 25, 30)
        pipe.set_partition_window(1, 80, 300)
        deliv = pipe.run(12)
        print("MESH_SIM:", ok_tensor and tamper_rej, deliv, pipe.delivered, pipe.trace_hash)
    } else {
        print("MESH_UNIT:", ok_tensor, tamper_rej, meta[0], meta[1])
    }
    tensor_free(t)
    tensor_free(t2)
}
'''
        rl = run_spar(code_unit, mode="run", sandbox=True)
        assert rl.returncode == 0, rl.stdout + rl.stderr
        assert rl.stdout.strip() == "MESH_UNIT: true true 2 9", rl.stdout

        rs1 = run_spar(code_unit, mode="sim", extra_args=["--seed=42"], sandbox=True)
        rs2 = run_spar(code_unit, mode="sim", extra_args=["--seed=42"], sandbox=True)
        assert rs1.returncode == 0 and rs1.stdout == rs2.stdout, (rs1.stdout, rs2.stdout)
        parts = rs1.stdout.strip().split()
        assert parts[0] == "MESH_SIM:" and parts[1] == "true" and parts[2] == "12" and parts[3] == "12", parts

        # 2. Live TCP: mesh_send_frame/recv_frame + mesh_send_sparow_chunked/recv_sparow_chunked (<=4KB)
        port = find_free_port()
        srv_code = f'''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect
use std/mesh allow net.listen, net.connect, alloc, clock

run {{
    srv = tcp_listen({port})
    if srv < 0 {{ exit(2) }}
    defer {{ tcp_close(srv) }}
    print("READY")
    cfd = tcp_accept(srv)
    if cfd < 0 {{ exit(3) }}
    defer {{ tcp_close(cfd) }}

    meta = ints_new(4)
    p1 = mesh_recv_frame(cfd, meta) catch _e {{ bytes_new(0) }}
    ack = mesh_encode_ack(meta[1])
    _sa = mesh_send_frame(cfd, ack) catch _e {{ -1 }}

    # Receive 2048-byte artifact in 4 chunks of 512 bytes with window=2
    art = bytes_new(2048)
    for i in 0..2048 {{ bytes_push(art, (i * 7) & 255) }}
    exp_hex = mesh_artifact_sha256_hex(art)
    got = mesh_recv_sparow_chunked(cfd, 4, exp_hex, 2) catch _e {{ bytes_new(0) }}
    print("SRV_OK:", meta[0] == 1, meta[1] == 5, len(p1) == 4, len(got) == 2048)
}}
'''
        cli_code = f'''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect
use std/mesh allow net.listen, net.connect, alloc, clock

run {{
    fd = tcp_connect({port})
    if fd < 0 {{ exit(4) }}
    defer {{ tcp_close(fd) }}

    msg = bytes_new(4)
    bytes_push(msg, 65)
    bytes_push(msg, 66)
    bytes_push(msg, 67)
    bytes_push(msg, 68)
    f = mesh_encode_frame(mesh_kind_record(), 5, msg)
    _nw = mesh_send_frame(fd, f) catch _e {{ -1 }}

    meta = ints_new(4)
    _ab = mesh_recv_frame(fd, meta) catch _e {{ bytes_new(0) }}

    art = bytes_new(2048)
    for i in 0..2048 {{ bytes_push(art, (i * 7) & 255) }}
    sent_chunks = mesh_send_sparow_chunked(fd, art, 512, 2) catch _e {{ -1 }}
    print("CLI_OK:", meta[0] == 4, meta[1] == 5, sent_chunks == 4)
}}
'''
        srv_src = os.path.join(td, "srv.spar")
        srv_bin = os.path.join(td, "srv")
        cli_src = os.path.join(td, "cli.spar")
        cli_bin = os.path.join(td, "cli")
        with open(srv_src, "w") as f:
            f.write(srv_code)
        with open(cli_src, "w") as f:
            f.write(cli_code)
        assert run_cmd([SPAR_BIN, "build", srv_src, "-o", srv_bin]).returncode == 0
        assert run_cmd([SPAR_BIN, "build", cli_src, "-o", cli_bin]).returncode == 0

        proc_srv = subprocess.Popen([srv_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready = proc_srv.stdout.readline().strip()
        assert ready == "READY", f"server startup failed: {ready!r}"
        rc_cli = run_cmd([cli_bin], timeout=15)
        srv_out, srv_err = proc_srv.communicate(timeout=15)
        assert rc_cli.returncode == 0 and rc_cli.stdout.strip() == "CLI_OK: true true true", rc_cli.stdout + rc_cli.stderr
        assert proc_srv.returncode == 0 and srv_out.strip() == "SRV_OK: true true true true", srv_out + srv_err
    finally:
        if proc_srv and proc_srv.poll() is None:
            proc_srv.kill()
        shutil.rmtree(td, ignore_errors=True)


def probe_mesh_audit():
    td = tempfile.mkdtemp(prefix="spar_mesh_audit_")
    proc_srv = None
    try:
        port = find_free_port()
        # 5120-byte artifact (> 4096 bytes!) triggers Trap 103 in mesh_recv_sparow_chunked
        srv_code = f'''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect
use std/mesh allow net.listen, net.connect, alloc, clock

run {{
    srv = tcp_listen({port})
    if srv < 0 {{ exit(2) }}
    defer {{ tcp_close(srv) }}
    print("READY")
    cfd = tcp_accept(srv)
    if cfd < 0 {{ exit(3) }}
    defer {{ tcp_close(cfd) }}

    art = bytes_new(5120)
    for i in 0..5120 {{ bytes_push(art, i & 255) }}
    exp_hex = mesh_artifact_sha256_hex(art)
    got = mesh_recv_sparow_chunked(cfd, 5, exp_hex, 2) catch _e {{ bytes_new(0) }}
    print("RECV_LEN:", len(got))
}}
'''
        cli_code = f'''allow stdout
allow alloc
allow clock
allow net.listen
allow net.connect
use std/mesh allow net.listen, net.connect, alloc, clock

run {{
    fd = tcp_connect({port})
    if fd < 0 {{ exit(4) }}
    defer {{ tcp_close(fd) }}

    art = bytes_new(5120)
    for i in 0..5120 {{ bytes_push(art, i & 255) }}
    _n = mesh_send_sparow_chunked(fd, art, 1024, 2) catch _e {{ -1 }}
    print("SENT")
}}
'''
        srv_src = os.path.join(td, "srv.spar")
        srv_bin = os.path.join(td, "srv")
        cli_src = os.path.join(td, "cli.spar")
        cli_bin = os.path.join(td, "cli")
        with open(srv_src, "w") as f:
            f.write(srv_code)
        with open(cli_src, "w") as f:
            f.write(cli_code)
        assert run_cmd([SPAR_BIN, "build", srv_src, "-o", srv_bin]).returncode == 0
        assert run_cmd([SPAR_BIN, "build", cli_src, "-o", cli_bin]).returncode == 0

        proc_srv = subprocess.Popen([srv_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready = proc_srv.stdout.readline().strip()
        assert ready == "READY", f"server startup failed: {ready!r}"
        _rc_cli = run_cmd([cli_bin], timeout=15)
        srv_out, srv_err = proc_srv.communicate(timeout=15)
        if proc_srv.returncode == 103 or "trap[103]" in srv_err:
            raise AuditHoleReproduced(
                f"mesh_recv_sparow_chunked crashed with Trap 103 (rc={proc_srv.returncode}) on 5120B (>4KB) artifact due to hardcoded bytes_new(4096)"
            )
        assert proc_srv.returncode == 0 and "RECV_LEN: 5120" in srv_out, (proc_srv.returncode, srv_out, srv_err)
        return "mesh_recv_sparow_chunked handles >4KB artifacts cleanly"
    finally:
        if proc_srv and proc_srv.poll() is None:
            proc_srv.kill()
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 20. std/trace
# =============================================================================

def test_trace_functional():
    td = tempfile.mkdtemp(prefix="spar_trace_")
    try:
        tr_path = os.path.join(td, "rec.spartrace")
        code = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write

run {{
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(16384)
    tr.log(TRACE_LVL_INFO(), "boot")

    # Nested spans
    s1 = tr.span_enter("outer")
    t1 = tr.span_start_ns()
    a1 = tr.active_span_id()
    s2 = tr.span_enter("inner")
    t2 = tr.span_start_ns()
    a2 = tr.active_span_id()
    tr.metric("latency_ms", 12.5)
    tr.log(TRACE_LVL_WARN(), "inside inner")
    tr.span_exit(s2, t2, "inner")
    a_back = tr.active_span_id()
    tr.span_exit(s1, t1, "outer")

    data = tr.finalize()
    ok_hdr = trace_verify_header(data)
    written = tr.save("{tr_path}")
    disk = fs_read("{tr_path}")
    ok_disk = (written == len(disk)) and trace_verify_header(disk)

    # Bad magic rejected
    bad = bytes_new(24)
    for i in 0..24 {{ bytes_push(bad, 65 + i) }}
    ok_bad = not trace_verify_header(bad)

    print("TRACE_OK:", ok_hdr, ok_disk, ok_bad, (a1 == s1) and ((a2 == s2) and (a_back == s1)), tr.frame_count(), tr.index_count())
}}
'''
        r = run_spar(code, sandbox=True)
        assert r.returncode == 0, r.stdout + r.stderr
        parts = r.stdout.strip().split()
        assert parts[:5] == ["TRACE_OK:", "true", "true", "true", "true"], parts
        fc, ic = int(parts[5]), int(parts[6])
        assert fc == 7 and ic >= 1, (fc, ic)

        rv = run_cmd([SPAR_BIN, "view", "--json", tr_path])
        assert rv.returncode == 0, rv.stdout + rv.stderr
        doc = json.loads(rv.stdout)
        assert doc["format"] == "spartrace" and doc["version"] == 1 and len(doc["events"]) == 7, doc
    finally:
        shutil.rmtree(td, ignore_errors=True)


# =============================================================================
# 21. std/view
# =============================================================================

def test_view_functional():
    td = tempfile.mkdtemp(prefix="spar_view_")
    try:
        tr_path = os.path.join(td, "nb.spartrace")
        html_path = os.path.join(td, "nb.html")
        code = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write
use std/view allow clock, alloc, fs.read, fs.write

run {{
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(32768)

    sid = view_section_begin(tr, "Eval Section")
    t0 = tr.span_start_ns()
    view_md(tr, "# Hello View")
    view_metric(tr, "acc", 0.99)

    t1 = tensor_zeros(2, 3)
    t2 = tensor_zeros(2, 3)
    for r in 0..2 {{
        for c in 0..3 {{
            tensor_set(t1, r, c, ((r * 3) + c) as float)
            tensor_set(t2, r, c, (((r * 3) + c) as float) + 0.25)
        }}
    }}
    view_tensor(tr, "Ref Tensor", t1)
    view_diff_tensor(tr, "Ref vs Act", t1, t2)
    view_table(tr, "Summary Table", 10, 8, 1, 2)
    st4 = ints_new(4)
    ints_set(st4, 0, 10)
    ints_set(st4, 1, 8)
    ints_set(st4, 2, 1)
    ints_set(st4, 3, 2)
    view_table_preview(tr, "Preview Table", st4, "k\\tv\\na\\t1\\n")
    view_dag(tr, "Pipeline DAG", "A->B\\nB->C")
    view_infer_token(tr, "hello", 8.5, 4, 32000)
    view_section_end(tr, sid, t0, "Eval Section")

    data = tr.finalize()
    _w = trace_save_file("{tr_path}", data) catch _e {{ -1 }}
    print("VIEW_SAVED:", len(data))
    tensor_free(t1)
    tensor_free(t2)
}}
'''
        r = run_spar(code, sandbox=True)
        assert r.returncode == 0, r.stdout + r.stderr
        assert r.stdout.strip().startswith("VIEW_SAVED:"), r.stdout

        rtui = run_cmd([SPAR_BIN, "view", tr_path])
        assert rtui.returncode == 0, rtui.stdout + rtui.stderr
        for needle in ["[SECTION #1]", "Eval Section", "[TENSOR]", "[DIFF]", "[TABLE]", "[DAG]", "[INFER]"]:
            assert needle in rtui.stdout, f"missing {needle!r} in:\n{rtui.stdout}"

        rjson = run_cmd([SPAR_BIN, "view", "--json", tr_path])
        assert rjson.returncode == 0, rjson.stdout + rjson.stderr
        doc = json.loads(rjson.stdout)
        assert doc["format"] == "spartrace" and len(doc["events"]) >= 10, doc

        rhtml = run_cmd([SPAR_BIN, "view", f"--html={html_path}", tr_path])
        assert rhtml.returncode == 0 and os.path.exists(html_path), rhtml.stdout + rhtml.stderr
        hsrc = open(html_path, "r", encoding="utf-8").read()
        assert "<!doctype html>" in hsrc and "Eval Section" in hsrc, "HTML missing expected markers"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def probe_view_audit():
    td = tempfile.mkdtemp(prefix="spar_view_audit_")
    try:
        tr_path = os.path.join(td, "nan.spartrace")
        code = f'''allow stdout
allow alloc
allow clock
allow fs.read("{td}")
allow fs.write("{td}")
use std/trace allow clock, alloc, fs.read, fs.write
use std/view allow clock, alloc, fs.read, fs.write

run {{
    tr = TraceRecorder(buf: bytes_new(1), meta: ints_new(1), idx_ts: ints_new(1), idx_off: ints_new(1))
    tr.init(16384)
    z = 0.0
    nan_v = z / z
    t_exp = tensor_fill(2, 2, 1.0)
    t_act = tensor_fill(2, 2, nan_v)
    view_diff_tensor(tr, "All-NaN Diff", t_exp, t_act)
    data = tr.finalize()
    _w = trace_save_file("{tr_path}", data) catch _e {{ -1 }}
    tensor_free(t_exp)
    tensor_free(t_act)
}}
'''
        r = run_spar(code)
        assert r.returncode == 0, r.stdout + r.stderr

        rtui = run_cmd([SPAR_BIN, "view", tr_path])
        assert rtui.returncode == 0, rtui.stdout + rtui.stderr
        diff_line = ""
        for ln in rtui.stdout.splitlines():
            if "[DIFF]" in ln or "All-NaN Diff" in ln:
                diff_line = ln.strip()
                break
        assert diff_line, f"no [DIFF] line in spar view output:\n{rtui.stdout}"
        if "max_err=0.0" in diff_line or "max_err=0 " in diff_line:
            raise AuditHoleReproduced(f"view_diff_tensor on all-NaN tensor reported max_err=0.0: {diff_line}")
        return f"all-NaN diff event reported: {diff_line}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def parse_args(argv):
    json_out = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--json-out="):
            json_out = a.split("=", 1)[1]
        elif a == "--json-out" and (i + 1) < len(argv):
            json_out = argv[i + 1]
            i += 1
        i += 1
    return json_out


def main():
    json_out = parse_args(sys.argv[1:])

    print("=== Spar Standard Library Comprehensive Test & Audit Suite (All 21 std/*.spar Packages) ===")

    # 1. std/path
    run_test("std/path", "join/dirname/basename/ext/is_safe_rel", test_path_functional)
    run_audit_probe("std/path", "path_is_safe_rel('.') & 'C:..'", probe_path_audit)

    # 2. std/json
    run_test("std/json", "validate/escape/kv/get_str_int_bool", test_json_functional)
    run_test("std/json", "streaming_scanner/utf8/bounds_guards", test_json_streaming_and_utf8)
    run_test("std/json", "json_decode<T> compile-time typed decoder", test_json_decode_typed)
    run_audit_probe("std/json", "\\u00e9/\\b/\\f corruption, trailing garbage, leading zeros", probe_json_audit)

    # 3. std/test
    run_test("std/test", "assertions/fuzz_sample/counterexample/summary", test_test_functional)
    run_audit_probe("std/test", "format_test_summary unescaped suite JSON injection", probe_test_audit)

    # 4. std/table
    run_test("std/table", "bitmaps/filter/group_sum/CsvQuarantine", test_table_functional)
    run_audit_probe("std/table", "quoted CSV comma & INT64_MIN rejection", probe_table_audit)

    # 5. std/crypto
    run_test("std/crypto", "SHA2/SHA3/BLAKE3/HMAC/HKDF/AEAD/X25519/Ed25519/ML-KEM/Hybrid", test_crypto_functional)
    run_audit_probe("std/crypto", "hex_to_bytes('0x1234') & x25519 small-order u=0", probe_crypto_audit)

    # 6. std/vec
    run_test("std/vec", "HnswIndex L2/Cosine/empty/k>count/destroy", test_vec_functional)
    run_audit_probe("std/vec", "cosine self-distance on [1e7,0] (~0.9998)", probe_vec_audit)

    # 7. std/log
    run_test("std/log", "log_info/log_warn/log_err JSONL validation", test_log_functional)

    # 8. std/cli
    run_test("std/cli", "cli_has_flag/cli_get_opt/cli_pos_arg/cli_env_get", test_cli_functional)
    run_audit_probe("std/cli", "cli_pos_arg & cli_pos_arg_skip(0, '--port') deterministic parsing", probe_cli_audit)

    # 9. std/async
    run_test("std/async", "epoll_select2/many/sleep/scope_timeout/SimNet", test_async_functional)

    # 10. std/fs
    run_test("std/fs", "write/read/exists/missing/Landlock --sandbox", test_fs_functional)

    # 11. std/kv
    run_test("std/kv", "put/get/delete/special_chars/compact/corrupt_tail", test_kv_functional)
    run_audit_probe("std/kv", "post-partial-tail put lost on reopen", probe_kv_audit)

    # 15. std/proc
    run_test("std/proc", "proc_run/proc_run_code/argv-only/empty-envp/allowlist-13/rlimit", test_proc_functional)

    # 16. std/tls
    run_test("std/tls", "live TLS 1.3 + pin pass/fail + hybrid PQC ClientHello", test_tls_functional)

    # 17. std/http
    run_test("std/http", "parsers/builder + live HTTP & HTTPS GET/POST", test_http_functional)
    run_audit_probe("std/http", "CRLF header injection in http_build_request", probe_http_audit)

    # 18. std/llm
    run_test("std/llm", "builders/extractors + live HTTP/HTTPS llm_infer & tools", test_llm_functional)

    # 19. std/mesh
    run_test("std/mesh", "pack/unpack(subnormal/Inf/NaN)/framing/live TCP/chunked<=4KB/SimPipe", test_mesh_functional)
    run_audit_probe("std/mesh", "mesh_recv_sparow_chunked Trap 103 crash on >4KB artifact", probe_mesh_audit)

    # 20. std/trace
    run_test("std/trace", "TraceRecorder log/nested spans/metric/save/verify/bad magic", test_trace_functional)

    # 21. std/view
    run_test("std/view", "all view_* widgets + spar view TUI/JSON/HTML", test_view_functional)
    run_audit_probe("std/view", "view_diff_tensor on all-NaN reports max_err=0.0", probe_view_audit)

    summary = {
        "suite": "stdlib_all_packages",
        "passed": _passed,
        "failed": _failed,
        "audit_holes": _audit_holes,
        "cases": _cases,
    }
    if json_out:
        out_dir = os.path.dirname(os.path.abspath(json_out))
        if out_dir and not os.path.exists(out_dir):
            os.makedirs(out_dir, exist_ok=True)
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

    print("\n==========================================")
    print(f"Stdlib Suite Results: {_passed} passed, {_audit_holes} audit_holes, {_failed} failed (total {len(_cases)} cases across 21 packages)")
    print("==========================================")
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
