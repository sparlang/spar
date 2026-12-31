#!/usr/bin/env python3
"""Suite #85: v0.9.2 Wave 8 — ISSUE-104 Streaming HW SHA-256 & BLAKE3,
ISSUE-101 Pure wasm32 std/net_wire, and ISSUE-111 fs_lstat Nanosecond mtime.

Multi-arch safe (Linux AArch64 + Linux x86_64) with cross-compilation checks
for macos-arm64, windows-x86_64, windows-arm64, and wasm32.
"""

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
NODE = shutil.which("node")

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def build_and_run(tmp, name, src, extra_build=None, run_args=None, expect_rc=0):
    sp = os.path.join(tmp, f"{name}.spar")
    bp = os.path.join(tmp, name)
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SPAR, "build", sp, "-o", bp] + (extra_build or [])
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        return False, f"build failed rc={r.returncode}: {r.stdout} {r.stderr}", ""
    rr = subprocess.run([bp] + (run_args or []), cwd=tmp, capture_output=True, text=True, timeout=60)
    if rr.returncode != expect_rc:
        return False, f"run rc={rr.returncode} (expected {expect_rc}): stdout={rr.stdout!r} stderr={rr.stderr!r}", rr.stdout
    return True, f"rc={rr.returncode}", rr.stdout


def main():
    print("=== Suite #85: v0.9.2 Wave 8 (ISSUE-104 Streaming Crypto, ISSUE-101 wasm32 net_wire, ISSUE-111 fs_lstat mtime) ===")
    tmp = tempfile.mkdtemp(prefix="spar_suite85_")
    try:
        # ------------------------------------------------------------------
        # 1. ISSUE-104: Streaming HW SHA-256 & Streaming BLAKE3
        # ------------------------------------------------------------------
        test_lens = [0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 1023, 1024, 1025, 2048, 2049, 3072, 4096, 65537]
        py_sha256 = {}
        for L in test_lens:
            buf = bytes(((i * 31 + 17) & 0xFF) for i in range(L))
            py_sha256[L] = hashlib.sha256(buf).hexdigest()

        stream_src = """allow stdout
allow alloc
use std/crypto allow alloc

fn make_pattern(n: int) bytes {
    b = bytes_new(n + 16)
    for i in 0..n {
        bytes_push(b, ((i * 31) + 17) & 255)
    }
    return b
}

pure fn run_sha256_worker(s: Sha256Stream, msg: bytes, split: int, out: bytes) int {
    sha256_stream_reset(s)
    n = len(msg)
    if split > 0 and split < n {
        if sha256_stream_update(s, msg, 0, split) != split { return -1 }
        if sha256_stream_update(s, msg, split, n - split) != (n - split) { return -1 }
    } else {
        if sha256_stream_update(s, msg, 0, n) != n { return -1 }
    }
    return sha256_stream_final_into(s, out, 0)
}

pure fn run_b3_worker(s: Blake3Stream, msg: bytes, split: int, out: bytes) int {
    blake3_stream_reset(s)
    n = len(msg)
    if split > 0 and split < n {
        if blake3_stream_update(s, msg, 0, split) != split { return -1 }
        if blake3_stream_update(s, msg, split, n - split) != (n - split) { return -1 }
    } else {
        if blake3_stream_update(s, msg, 0, n) != n { return -1 }
    }
    return blake3_stream_final_into(s, out, 0)
}

fn check_len_splits(s256: Sha256Stream, sb3: Blake3Stream, n: int) bool {
    msg = make_pattern(n)
    ref256 = sha256_bytes(msg)
    refb3 = blake3_bytes(msg)
    splits = [1, 7, 63, 64, 65, 137, 1024, 4096]
    dst = bytes_zeroed(40)

    # Full single-shot update
    sha256_stream_reset(s256)
    r0 = sha256_stream_update(s256, msg, 0, n)
    if r0 != n { return false }
    if sha256_stream_final_into(s256, dst, 4) != 32 { return false }
    for i in 0..32 {
        if bytes_get(dst, 4 + i) != bytes_get(ref256, i) { return false }
    }
    if sha256_stream_update(s256, msg, 0, 0) != -1 { return false }
    if sha256_stream_final_into(s256, dst, 0) != -1 { return false }

    blake3_stream_reset(sb3)
    rb0 = blake3_stream_update(sb3, msg, 0, n)
    if rb0 != n { return false }
    if blake3_stream_final_into(sb3, dst, 4) != 32 { return false }
    for i in 0..32 {
        if bytes_get(dst, 4 + i) != bytes_get(refb3, i) { return false }
    }
    if blake3_stream_update(sb3, msg, 0, 0) != -1 { return false }
    if blake3_stream_final_into(sb3, dst, 0) != -1 { return false }

    # Chunked splits
    for si in 0..len(splits) {
        step = splits[si]
        if (n > 8192) and (step < 64) { continue }
        sha256_stream_reset(s256)
        blake3_stream_reset(sb3)
        pos = 0
        for pos < n {
            take = step
            if (n - pos) < take { take = n - pos }
            if sha256_stream_update(s256, msg, pos, take) != take { return false }
            if blake3_stream_update(sb3, msg, pos, take) != take { return false }
            if sha256_stream_update(s256, msg, pos, 0) != 0 { return false }
            if blake3_stream_update(sb3, msg, pos, 0) != 0 { return false }
            pos += take
        }
        d256 = sha256_stream_final(s256)
        db3 = blake3_stream_final(sb3)
        if not ct_eq_bytes(d256, ref256) { return false }
        if not ct_eq_bytes(db3, refb3) { return false }
    }
    print("LEN:" + int_to_str(n) + ":" + bytes_to_hex(ref256))
    return true
}

run {
    s256 = sha256_stream_new()
    sb3 = blake3_stream_new()
    lens = [0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 1023, 1024, 1025, 2048, 2049, 3072, 4096, 65537]
    for i in 0..len(lens) {
        if not check_len_splits(s256, sb3, lens[i]) {
            print("FAIL_LEN:" + int_to_str(lens[i]))
            exit(1)
        }
    }

    # Invalid off / n guards
    small = make_pattern(16)
    sha256_stream_reset(s256)
    blake3_stream_reset(sb3)
    bad = 0
    if sha256_stream_update(s256, small, -1, 4) != -1 { bad += 1 }
    if sha256_stream_update(s256, small, 0, -1) != -1 { bad += 1 }
    if sha256_stream_update(s256, small, 17, 0) != -1 { bad += 1 }
    if sha256_stream_update(s256, small, 10, 7) != -1 { bad += 1 }
    if blake3_stream_update(sb3, small, -1, 4) != -1 { bad += 1 }
    if blake3_stream_update(sb3, small, 0, -1) != -1 { bad += 1 }
    if blake3_stream_update(sb3, small, 17, 0) != -1 { bad += 1 }
    if blake3_stream_update(sb3, small, 10, 7) != -1 { bad += 1 }
    print("BAD_GUARDS:" + int_to_str(bad))

    # Double-final fail-closed check (RT-H1): second call without reset returns empty bytes (len==0)
    dbl_bad = 0
    sha256_stream_reset(s256)
    _ = sha256_stream_update(s256, small, 0, 16)
    f1_256 = sha256_stream_final(s256)
    f2_256 = sha256_stream_final(s256)
    if len(f1_256) != 32 or len(f2_256) != 0 { dbl_bad += 1 }
    blake3_stream_reset(sb3)
    _ = blake3_stream_update(sb3, small, 0, 16)
    f1_b3 = blake3_stream_final(sb3)
    f2_b3 = blake3_stream_final(sb3)
    if len(f1_b3) != 32 or len(f2_b3) != 0 { dbl_bad += 1 }
    print("DBL_FINAL_BAD:" + int_to_str(dbl_bad))

    # Scalar fallback parity check (RT-M3): force meta[2]=2 (scalar) and compare with HW sha256_bytes
    sc_bad = 0
    sc_lens = [0, 55, 56, 64, 128, 1025]
    for si in 0..len(sc_lens) {
        smsg = make_pattern(sc_lens[si])
        sref = sha256_bytes(smsg)
        sha256_stream_reset(s256)
        ints_set(s256.meta, 2, 2)
        if sha256_stream_update(s256, smsg, 0, len(smsg)) != len(smsg) { sc_bad += 1 }
        sd = sha256_stream_final(s256)
        if not ct_eq_bytes(sd, sref) { sc_bad += 1 }
    }
    print("SCALAR_BAD:" + int_to_str(sc_bad))

    # Pure 0-alloc execution inside parallel {} (proves pure fn contract & thread safety)
    pmsg = make_pattern(4099)
    pref256 = sha256_bytes(pmsg)
    prefb3 = blake3_bytes(pmsg)
    s256_a = sha256_stream_new()
    s256_b = sha256_stream_new()
    sb3_a = blake3_stream_new()
    sb3_b = blake3_stream_new()
    out_a = bytes_zeroed(32)
    out_b = bytes_zeroed(32)
    out_c = bytes_zeroed(32)
    out_d = bytes_zeroed(32)
    parallel {
        ra = run_sha256_worker(s256_a, pmsg, 1000, out_a)
        rb = run_sha256_worker(s256_b, pmsg, 0, out_b)
        rc = run_b3_worker(sb3_a, pmsg, 1024, out_c)
        rd = run_b3_worker(sb3_b, pmsg, 0, out_d)
    }
    par_ok = (ra == 32 and rb == 32 and rc == 32 and rd == 32) and (ct_eq_bytes(out_a, pref256) and ct_eq_bytes(out_b, pref256) and ct_eq_bytes(out_c, prefb3) and ct_eq_bytes(out_d, prefb3))
    if par_ok {
        print("PAR_OK:true")
    } else {
        print("PAR_OK:false")
    }
}
"""
        ok, msg, out = build_and_run(tmp, "stream_crypto", stream_src, extra_build=["--sandbox"])
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        got_sha = {}
        for ln in lines:
            if ln.startswith("LEN:"):
                _, ls, hx = ln.split(":", 2)
                got_sha[int(ls)] = hx
        sha_match = (len(got_sha) == len(test_lens)) and all(got_sha.get(L) == py_sha256[L] for L in test_lens)
        check("ISSUE-104 Streaming SHA-256 & BLAKE3 parity across 18 boundary lengths x 8 split sizes (--sandbox)",
              ok and sha_match and ("BAD_GUARDS:0" in lines) and ("DBL_FINAL_BAD:0" in lines)
              and ("SCALAR_BAD:0" in lines) and ("PAR_OK:true" in lines),
              msg if not ok else f"matched {len(got_sha)}/{len(test_lens)} lengths + double-final + scalar + parallel OK")

        r_chk = subprocess.run([SPAR, "check", "--strict", "--strict-taint", os.path.join(tmp, "stream_crypto.spar")],
                               cwd=ROOT, capture_output=True, text=True, timeout=60)
        check("ISSUE-104 streaming crypto passes `spar check --strict --strict-taint`",
              r_chk.returncode == 0, f"rc={r_chk.returncode} {r_chk.stdout.strip()} {r_chk.stderr.strip()}")

        # OOB dst_off trap 103 tests
        for idx, (label, body) in enumerate([
            ("sha256_stream_final_into OOB dst_off traps 103",
             "s = sha256_stream_new()\ndst = bytes_zeroed(31)\n_ = sha256_stream_final_into(s, dst, 0)"),
            ("blake3_stream_final_into OOB dst_off traps 103",
             "s = blake3_stream_new()\ndst = bytes_zeroed(31)\n_ = blake3_stream_final_into(s, dst, 0)"),
            ("sha256_stream_final_into neg dst_off traps 103",
             "s = sha256_stream_new()\ndst = bytes_zeroed(64)\n_ = sha256_stream_final_into(s, dst, -1)"),
            ("blake3_stream_final_into neg dst_off traps 103",
             "s = blake3_stream_new()\ndst = bytes_zeroed(64)\n_ = blake3_stream_final_into(s, dst, -1)"),
        ]):
            tsrc = f"allow alloc\nuse std/crypto allow alloc\nrun {{\n{body}\n}}\n"
            tok, tmsg, _ = build_and_run(tmp, f"oob_{idx}", tsrc, expect_rc=103)
            check(f"ISSUE-104 {label}", tok, tmsg)

        x64_bin = os.path.join(tmp, "stream_crypto_x64")
        rx = subprocess.run([SPAR, "build", "--target=x86_64", os.path.join(tmp, "stream_crypto.spar"), "-o", x64_bin],
                            cwd=ROOT, capture_output=True, text=True, timeout=60)
        check("ISSUE-104 streaming crypto cross-builds cleanly for --target=x86_64",
              rx.returncode == 0 and os.path.exists(x64_bin), f"rc={rx.returncode}")

        # ------------------------------------------------------------------
        # 2. ISSUE-101: Pure 0-allow std/net_wire under --target=wasm32
        # ------------------------------------------------------------------
        wasm_nw_src = """use std/net_wire

pure fn check_ip() int {
    ip = ipv4_parse("127.0.0.1")
    if not ipv4_in_cidr(ip, ipv4_parse("127.0.0.0"), 8) { return -1 }
    return ipv4_octet(ip, 0) * 1000 + ipv4_octet(ip, 3)
}

pure fn check_varint_len(v: int) int {
    return quic_varint_len(v)
}

fn encode_wire(out: bytes, v: int) int {
    _ = put_be_u16(out, 0x1234)
    _ = quic_varint_encode(out, v)
    return len(out)
}
"""
        nw_sp = os.path.join(tmp, "wasm_net_wire.spar")
        nw_wp = os.path.join(tmp, "wasm_net_wire.wasm")
        with open(nw_sp, "w", encoding="utf-8") as f:
            f.write(wasm_nw_src)
        rw = subprocess.run([SPAR, "build", "--target=wasm32", nw_sp, "-o", nw_wp],
                            cwd=ROOT, capture_output=True, text=True, timeout=60)
        wbytes = open(nw_wp, "rb").read() if (rw.returncode == 0 and os.path.exists(nw_wp)) else b""
        check("ISSUE-101 pure 0-allow `use std/net_wire` compiles cleanly on --target=wasm32",
              rw.returncode == 0 and wbytes[:8] == b"\x00asm\x01\x00\x00\x00",
              f"rc={rw.returncode}, {len(wbytes)} B {rw.stderr.strip()}")

        if NODE and rw.returncode == 0:
            js = r"""
const fs = require('fs');
const bytes = fs.readFileSync(process.argv[2]);
const mod = new WebAssembly.Module(bytes);
const imps = WebAssembly.Module.imports(mod);
const inst = new WebAssembly.Instance(mod, {});
const ip = inst.exports.check_ip();
const vl1 = inst.exports.check_varint_len(63n);
const vl2 = inst.exports.check_varint_len(64n);
const vl4 = inst.exports.check_varint_len(16384n);
const rawPtr = inst.exports.spar_alloc(64);
const buf = inst.exports.spar_bytes_wrap(rawPtr, 64);
const wlen = inst.exports.encode_wire(buf, 16384n);
const mem = new Uint8Array(inst.exports.memory.buffer);
const dataPtr = inst.exports.spar_bytes_ptr(buf);
const b0 = mem[dataPtr + 64], b1 = mem[dataPtr + 65];
console.log(JSON.stringify({imports: imps.length, ip: ip.toString(), vl1: vl1.toString(), vl2: vl2.toString(), vl4: vl4.toString(), wlen: wlen.toString(), b0, b1}));
"""
            jp = os.path.join(tmp, "run_nw.js")
            with open(jp, "w", encoding="utf-8") as f:
                f.write(js)
            rn = subprocess.run([NODE, jp, nw_wp], capture_output=True, text=True, timeout=30)
            check("ISSUE-101 wasm32 std/net_wire executes live in Node.js with 0 imports (incl. bytes_push auto-grow)",
                  rn.returncode == 0 and '"imports":0' in rn.stdout and '"ip":"127001"' in rn.stdout
                  and '"vl1":"1"' in rn.stdout and '"vl2":"2"' in rn.stdout and '"vl4":"4"' in rn.stdout
                  and '"wlen":"70"' in rn.stdout and '"b0":18' in rn.stdout and '"b1":52' in rn.stdout,
                  rn.stdout.strip() or rn.stderr.strip())

        alloc_deny_sp = os.path.join(tmp, "wasm_deny_alloc.spar")
        with open(alloc_deny_sp, "w", encoding="utf-8") as f:
            f.write("pure fn bad() int {\n    b = bytes_new(16)\n    return len(b)\n}\n")
        rd = subprocess.run([SPAR, "build", "--target=wasm32", alloc_deny_sp, "-o", os.path.join(tmp, "bad.wasm")],
                            cwd=ROOT, capture_output=True, text=True, timeout=30)
        check("ISSUE-101 wasm32 still rejects bytes_new without allow alloc (E0401)",
              rd.returncode != 0 and ("E0401" in rd.stdout or "E0401" in rd.stderr),
              f"rc={rd.returncode}")

        # ------------------------------------------------------------------
        # 3. ISSUE-111: fs_lstat nanosecond mtime (out[6]=mtime_sec, out[7]=mtime_ns)
        # ------------------------------------------------------------------
        test_file = os.path.join(tmp, "mtime_target.txt")
        with open(test_file, "wb") as f:
            f.write(b"hello-lstat-mtime!")
        target_sec = 1700000123
        target_ns = 456789000
        os.utime(test_file, ns=(target_sec * 1_000_000_000 + target_ns, target_sec * 1_000_000_000 + target_ns))
        st_file = os.lstat(test_file)

        test_dir = os.path.join(tmp, "mtime_dir")
        os.mkdir(test_dir)
        st_dir = os.lstat(test_dir)

        test_link = os.path.join(tmp, "mtime_link")
        os.symlink(test_file, test_link)
        st_link = os.lstat(test_link)

        missing_path = os.path.join(tmp, "does_not_exist_xyz")
        epoch_file = os.path.join(tmp, "epoch_zero.txt")
        with open(epoch_file, "wb") as f:
            f.write(b"z")
        os.utime(epoch_file, ns=(999999999, 999999999))
        st_epoch = os.lstat(epoch_file)

        no_perm_dir = os.path.join(tmp, "no_perm_dir")
        os.mkdir(no_perm_dir)
        deny_target = os.path.join(no_perm_dir, "secret.txt")
        with open(deny_target, "wb") as f:
            f.write(b"secret")
        os.chmod(no_perm_dir, 0)

        lstat_src = """allow stdout
allow fs.read
allow alloc

fn dump(tag: str, p: str) {
    st = fs_lstat(p)
    print(tag + ":" + int_to_str(len(st)) + ":" + int_to_str(st[0]) + ":" + int_to_str(st[1]) + ":" + int_to_str(st[5]) + ":" + int_to_str(st[6]) + ":" + int_to_str(st[7]))
}

run {
    dump("FILE", arg_at(1))
    dump("DIR", arg_at(2))
    dump("LINK", arg_at(3))
    dump("MISS", arg_at(4))
    dump("EMPTY", "")
    dump("DENY", arg_at(6))
    dump("EPOCH", arg_at(5))
}
"""
        ok_ls, msg_ls, out_ls = build_and_run(
            tmp, "lstat_mtime", lstat_src,
            extra_build=["--sandbox"],
            run_args=[test_file, test_dir, test_link, missing_path, epoch_file, deny_target]
        )
        rows = {}
        for ln in out_ls.splitlines():
            parts = ln.strip().split(":")
            if len(parts) == 7:
                rows[parts[0]] = [int(x) for x in parts[1:]]

        exp_file_sec = int(st_file.st_mtime_ns // 1_000_000_000)
        exp_file_ns = int(st_file.st_mtime_ns % 1_000_000_000)
        exp_dir_sec = int(st_dir.st_mtime_ns // 1_000_000_000)
        exp_dir_ns = int(st_dir.st_mtime_ns % 1_000_000_000)
        exp_link_sec = int(st_link.st_mtime_ns // 1_000_000_000)
        exp_link_ns = int(st_link.st_mtime_ns % 1_000_000_000)

        check("ISSUE-111 fs_lstat returns 8 ints + exact mtime_sec & mtime_ns on regular file (--sandbox)",
              ok_ls and rows.get("FILE") == [8, 1, 18, 0, exp_file_sec, exp_file_ns],
              msg_ls if not ok_ls else f"got={rows.get('FILE')} exp={[8, 1, 18, 0, exp_file_sec, exp_file_ns]}")
        check("ISSUE-111 fs_lstat returns exact mtime_sec & mtime_ns on directory (--sandbox)",
              ok_ls and rows.get("DIR") is not None and rows["DIR"][0] == 8 and rows["DIR"][1] == 2
              and rows["DIR"][3] == 0 and rows["DIR"][4] == exp_dir_sec and rows["DIR"][5] == exp_dir_ns,
              f"got={rows.get('DIR')} exp_mtime=({exp_dir_sec},{exp_dir_ns})")
        check("ISSUE-111 fs_lstat does not follow symlink and returns symlink's own mtime (--sandbox)",
              ok_ls and rows.get("LINK") is not None and rows["LINK"][0] == 8 and rows["LINK"][1] == 3
              and rows["LINK"][3] == 0 and rows["LINK"][4] == exp_link_sec and rows["LINK"][5] == exp_link_ns,
              f"got={rows.get('LINK')} exp_mtime=({exp_link_sec},{exp_link_ns})")
        check("ISSUE-111 fs_lstat missing file returns len=8, errno=ENOENT, mtime_sec=0, mtime_ns=0",
              ok_ls and rows.get("MISS") is not None and rows["MISS"][0] == 8 and rows["MISS"][1] == 0
              and rows["MISS"][3] == 2 and rows["MISS"][4] == 0 and rows["MISS"][5] == 0,
              f"got={rows.get('MISS')}")
        check("ISSUE-111 fs_lstat empty path returns len=8, errno!=0, mtime=(0,0) (RT-M3)",
              ok_ls and rows.get("EMPTY") is not None and rows["EMPTY"][0] == 8 and rows["EMPTY"][1] == 0
              and rows["EMPTY"][3] != 0 and rows["EMPTY"][4] == 0 and rows["EMPTY"][5] == 0,
              f"got={rows.get('EMPTY')}")
        check("ISSUE-111 fs_lstat EACCES on chmod-000 dir returns errno=13 & zero mtime leak (RT-M3)",
              ok_ls and rows.get("DENY") is not None and rows["DENY"][0] == 8 and rows["DENY"][1] == 0
              and (rows["DENY"][3] == 13 or os.geteuid() == 0) and rows["DENY"][4] == 0 and rows["DENY"][5] == 0,
              f"got={rows.get('DENY')}")
        exp_ep_sec = int(st_epoch.st_mtime_ns // 1_000_000_000)
        exp_ep_ns = int(st_epoch.st_mtime_ns % 1_000_000_000)
        check("ISSUE-111 fs_lstat epoch 0 + 999999999ns boundary exact (RT-M3)",
              ok_ls and rows.get("EPOCH") == [8, 1, 1, 0, exp_ep_sec, exp_ep_ns],
              f"got={rows.get('EPOCH')} exp={[8, 1, 1, 0, exp_ep_sec, exp_ep_ns]}")

        if ok_ls:
            new_sec = 1765432109
            new_ns = 987654321
            os.utime(test_file, ns=(new_sec * 1_000_000_000 + new_ns, new_sec * 1_000_000_000 + new_ns))
            st_file2 = os.lstat(test_file)
            rr2 = subprocess.run([os.path.join(tmp, "lstat_mtime"), test_file, test_dir, test_link, missing_path, epoch_file, deny_target],
                                 cwd=tmp, capture_output=True, text=True, timeout=30)
            f2_line = [ln for ln in rr2.stdout.splitlines() if ln.startswith("FILE:")]
            f2_parts = [int(x) for x in f2_line[0].split(":")[1:]] if f2_line else []
            exp2_sec = int(st_file2.st_mtime_ns // 1_000_000_000)
            exp2_ns = int(st_file2.st_mtime_ns % 1_000_000_000)
            check("ISSUE-111 fs_lstat reflects updated utime nanosecond mtime immediately",
                  rr2.returncode == 0 and f2_parts == [8, 1, 18, 0, exp2_sec, exp2_ns],
                  f"got={f2_parts} exp={[8, 1, 18, 0, exp2_sec, exp2_ns]}")
        else:
            check("ISSUE-111 fs_lstat reflects updated utime nanosecond mtime immediately", False, "skipped due to build failure")

        # Cross-compile fs_lstat across all 5 native targets
        lstat_sp = os.path.join(tmp, "lstat_mtime.spar")
        for tgt, ext in [
            ("aarch64", "a64"),
            ("x86_64", "x64"),
            ("macos-arm64", "macho"),
            ("windows-x86_64", "win64.exe"),
            ("windows-arm64", "wina64.exe"),
        ]:
            outp = os.path.join(tmp, f"lstat_{ext}")
            rt = subprocess.run([SPAR, "build", f"--target={tgt}", lstat_sp, "-o", outp],
                                cwd=ROOT, capture_output=True, text=True, timeout=60)
            sz = os.path.getsize(outp) if (rt.returncode == 0 and os.path.exists(outp)) else 0
            extra_ok = True
            detail = f"{sz} B"
            if tgt == "windows-arm64" and rt.returncode == 0 and sz > 0:
                raw = open(outp, "rb").read()
                pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
                n_sec = struct.unpack_from("<H", raw, pe_off + 6)[0]
                opt_sz = struct.unpack_from("<H", raw, pe_off + 20)[0]
                sec_off = pe_off + 24 + opt_sz
                svc_cnt = 0
                for si in range(n_sec):
                    sname = raw[sec_off + si * 40 : sec_off + si * 40 + 8].rstrip(b"\x00")
                    if sname == b".text":
                        raw_sz = struct.unpack_from("<I", raw, sec_off + si * 40 + 16)[0]
                        raw_ptr = struct.unpack_from("<I", raw, sec_off + si * 40 + 20)[0]
                        tsec = raw[raw_ptr : raw_ptr + raw_sz]
                        for off in range(0, len(tsec) - 3, 4):
                            w = struct.unpack_from("<I", tsec, off)[0]
                            if w == 0xD4000001:
                                svc_cnt += 1
                extra_ok = (svc_cnt == 0)
                detail += f", svc#0={svc_cnt}"
            check(f"ISSUE-111 fs_lstat cross-builds cleanly for --target={tgt}",
                  rt.returncode == 0 and sz > 0 and extra_ok, detail)

        # Cross-build Windows --sandbox armed fs_lstat (BY_HANDLE_FILE_INFORMATION path, RT-M3)
        win_sb_sp = os.path.join(tmp, "lstat_win_sb.spar")
        with open(win_sb_sp, "w", encoding="utf-8") as f:
            f.write('allow stdout\nallow fs.read("C:\\\\sandbox")\nallow alloc\nrun {\n    st = fs_lstat("C:\\\\sandbox\\\\a.txt")\n    print(int_to_str(st[6]) + ":" + int_to_str(st[7]))\n}\n')
        for wtgt, wext in [("windows-x86_64", "win64_sb.exe"), ("windows-arm64", "wina64_sb.exe")]:
            wout = os.path.join(tmp, wext)
            rw_sb = subprocess.run([SPAR, "build", f"--target={wtgt}", "--sandbox", win_sb_sp, "-o", wout],
                                   cwd=ROOT, capture_output=True, text=True, timeout=60)
            check(f"ISSUE-111 Windows --sandbox armed fs_lstat cross-builds for --target={wtgt} (RT-M3)",
                  rw_sb.returncode == 0 and os.path.exists(wout) and os.path.getsize(wout) > 0,
                  f"rc={rw_sb.returncode} {os.path.getsize(wout) if os.path.exists(wout) else 0} B")

        # Compile-time E0603 check: st[8] must be rejected at compile time (len == 8)
        oob_ls_sp = os.path.join(tmp, "lstat_oob8.spar")
        with open(oob_ls_sp, "w", encoding="utf-8") as f:
            f.write('allow stdout\nallow fs.read\nallow alloc\nrun {\n    st = fs_lstat("/tmp")\n    print(int_to_str(st[8]))\n}\n')
        ro8 = subprocess.run([SPAR, "check", oob_ls_sp], cwd=ROOT, capture_output=True, text=True, timeout=30)
        check("ISSUE-111 compile-time prover rejects fs_lstat(...)[8] with E0603",
              ro8.returncode != 0 and ("E0603" in ro8.stdout or "E0603" in ro8.stderr),
              f"rc={ro8.returncode}")

    finally:
        no_perm_cleanup = os.path.join(tmp, "no_perm_dir")
        if os.path.isdir(no_perm_cleanup):
            os.chmod(no_perm_cleanup, 0o700)
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nSuite #85 summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
