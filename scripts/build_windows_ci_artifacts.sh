#!/usr/bin/env bash
# Cross-compile the live Windows PE32+ CI execution matrix from Linux ARM64/x86_64
# Outputs verified PE32+ executables into $1 (default: win_ci_artifacts).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OUT_DIR="${1:-win_ci_artifacts}"
SPAR_BIN="${SPAR_BIN:-./bin/spar}"
SRC_DIR="$(mktemp -d "${TMPDIR:-/tmp}/spar_win_ci_src_XXXXXX")"
trap 'rm -rf "$SRC_DIR"' EXIT

mkdir -p "$OUT_DIR"

# 1. Minimal hello.exe (exact 2,048 B floor, kernel32.dll-only)
cat > "$SRC_DIR/hello.spar" <<'SPAR'
allow stdout
run { print("hello") }
SPAR

# 2. Compute + records + B10 return copy + maps + floats
cat > "$SRC_DIR/compute_records.spar" <<'SPAR'
allow stdout
allow alloc

record Vec2 {
    x: int
    y: int
}

fn mk_vec(a: int, b: int) Vec2 {
    return Vec2(x: a + b, y: a * b)
}

run {
    v = mk_vec(6, 7)
    m = {"a": v.x, "b": v.y}
    s = (m["a"] or 0) + (m["b"] or 0)
    f = 3.14
    print("COMPUTE_OK", v.x, v.y, s, f)
}
SPAR

# 3. Arena O(1) bump-reclaim + string split/concat
cat > "$SRC_DIR/arena_strings.spar" <<'SPAR'
allow stdout
allow alloc

run {
    arena 65536 {
        parts = str_split("win64,pe32,spar", ",")
        joined = parts[0] + "-" + parts[2]
        u = arena_used()
        if u <= 0 { exit(10) }
        print("ARENA_OK", joined)
    }
}
SPAR

# 4. Native Win32 FS I/O + env_get(TEMP) + QPC/FileTime clocks + GetCurrentProcessId
cat > "$SRC_DIR/fs_io.spar" <<'SPAR'
allow stdout
allow alloc
allow fs.read
allow fs.write
allow clock
allow env

run {
    t0 = clock_ns()
    u0 = clock_unix_sec()
    pid = sys_getpid()
    if (t0 <= 0 or u0 < 1700000000) or pid <= 0 { exit(11) }
    base = env_get("TEMP") or (env_get("TMPDIR") or "/tmp")
    p = base + "/spar_win_ci_" + int_to_str(pid) + ".txt"
    payload = "hello-native-win64-pe32"
    buf = bytes_new(32)
    for i in 0..len(payload) {
        bytes_push(buf, str_byte(payload, i))
    }
    w = fs_write_file(p, buf)
    if w != len(payload) { exit(12) }
    rd = fs_read(p)
    _ul = sys_unlink(p)
    if len(rd) != len(payload) { exit(13) }
    for i in 0..len(payload) {
        if bytes_get(rd, i) != str_byte(payload, i) { exit(14) }
    }
    print("FS_IO_OK", len(rd))
}
SPAR

# 5. Pure std/json + json_decode<T>
cat > "$SRC_DIR/json_decode.spar" <<'SPAR'
allow stdout
allow alloc

use std/json

record WinCfg {
    target: str
    port: int
    ok: bool
}

run {
    raw = "\{\"target\":\"windows-x86_64\",\"port\":8080,\"ok\":true\}"
    c = json_decode<WinCfg>(raw) catch _e { WinCfg(target: "ERR", port: 0, ok: false) }
    if (c.target != "windows-x86_64") or (c.port != 8080 or (not c.ok)) { exit(20) }
    print("JSON_OK", c.target, c.port, c.ok)
}
SPAR

# 6. Live BCryptGenRandom + SHA-256 + BLAKE3 + NIST FIPS 204 ML-DSA-65 PQC
cat > "$SRC_DIR/crypto_mldsa65.spar" <<'SPAR'
allow stdout
allow alloc
allow rand

use std/crypto allow alloc

run {
    xi = bytes_new(32)
    n1 = rand_bytes(xi, 32)
    rnd = bytes_new(32)
    n2 = rand_bytes(rnd, 32)
    if n1 != 32 or n2 != 32 { exit(30) }
    d1 = sha256_hex("spar-win64-pe32")
    d2 = blake3_hex("spar-win64-pe32")
    if len(d1) != 64 or len(d2) != 64 { exit(31) }
    pk = bytes_new(1952)
    sk = bytes_new(4032)
    rc_kg = ml_dsa_65_keygen(xi, pk, sk)
    if rc_kg != 0 { exit(32) }
    msg = str_to_bytes("hello-pqc-windows")
    ctx = bytes_new(0)
    sig = ml_dsa_65_sign(sk, msg, ctx, rnd) catch _e { bytes_new(0) }
    if len(sig) == 0 { exit(33) }
    ok_v = ml_dsa_65_verify(pk, msg, ctx, sig)
    if not ok_v { exit(34) }
    print("CRYPTO_MLDSA65_OK", n1, len(d1), len(d2), ok_v)
}
SPAR

# 7. CPUID-guarded AVX2/FMA Tensor ops (add/sub/mul/scale_add/sum/dot/matmul)
cat > "$SRC_DIR/tensor_avx2.spar" <<'SPAR'
allow stdout
allow alloc

run {
    a = tensor_fill(4, 4, 2.0)
    b = tensor_fill(4, 4, 3.0)
    s_add = tensor_add(a, b)
    s_sub = tensor_sub(b, a)
    s_mul = tensor_mul(a, b)
    s_sa = tensor_scale_add(a, 2.0, 3.0)
    mm = tensor_matmul(a, b)
    dt = tensor_dot(a, b)
    sum_add = tensor_sum(s_add)
    sum_sub = tensor_sum(s_sub)
    sum_mul = tensor_sum(s_mul)
    sum_sa = tensor_sum(s_sa)
    sum_mm = tensor_sum(mm)
    _f1 = tensor_free(a)
    _f2 = tensor_free(b)
    _f3 = tensor_free(s_add)
    _f4 = tensor_free(s_sub)
    _f5 = tensor_free(s_mul)
    _f6 = tensor_free(s_sa)
    _f7 = tensor_free(mm)
    if (sum_add != 80.0 or sum_sub != 16.0) or (sum_mul != 96.0 or sum_sa != 112.0) { exit(40) }
    if sum_mm != 384.0 or dt != 96.0 { exit(41) }
    print("TENSOR_AVX2_OK", sum_mm, dt, sum_sa)
}
SPAR

# 8. Runtime safety trap (INT64_MIN / -1 -> trap 101!)
cat > "$SRC_DIR/trap_overflow.spar" <<'SPAR'
allow stdout

fn div_checked(a: int, b: int) int {
    return a / b
}

run {
    x = -9223372036854775807 - 1
    y = div_checked(x, -1)
    print(y)
}
SPAR

CASES=(hello compute_records arena_strings fs_io json_decode crypto_mldsa65 tensor_avx2 trap_overflow)
for name in "${CASES[@]}"; do
    "$SPAR_BIN" build "$SRC_DIR/$name.spar" --target=windows-x86_64 -o "$OUT_DIR/$name.exe"
    python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/$name.exe" >/dev/null
    echo "[win-ci] Verified $OUT_DIR/$name.exe ($(stat -c%s "$OUT_DIR/$name.exe") B)"
done

# 8b. Native Windows --sandbox hello (Job Objects + Mitigations + Privilege Drop + Low Integrity)
"$SPAR_BIN" build "$SRC_DIR/hello.spar" --target=windows-x86_64 --sandbox -o "$OUT_DIR/hello_sandbox.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/hello_sandbox.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/hello_sandbox.exe ($(stat -c%s "$OUT_DIR/hello_sandbox.exe") B)"

# 8c. Native Windows --sandbox scoped FS confinement (allows C:\Windows\System32\drivers\etc, blocks C:\Windows\win.ini)
cat > "$SRC_DIR/sandbox_scoped_fs.spar" <<'SPAR'
allow stdout
allow alloc
allow fs.read("C:\\Windows\\System32\\drivers\\etc")

run {
    ok_b = fs_read("C:\\Windows\\System32\\drivers\\etc\\hosts")
    bad_b = fs_read("C:\\Windows\\win.ini")
    bad_tr = fs_read("C:\\Windows\\System32\\drivers\\etc\\..\\..\\..\\win.ini")
    if len(ok_b) <= 0 { exit(51) }
    if len(bad_b) >= 0 { exit(52) }
    if len(bad_tr) >= 0 { exit(53) }
    print("WIN_SANDBOX_FS_OK", len(ok_b), len(bad_b), len(bad_tr))
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/sandbox_scoped_fs.spar" --target=windows-x86_64 --sandbox -o "$OUT_DIR/sandbox_scoped_fs.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/sandbox_scoped_fs.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/sandbox_scoped_fs.exe ($(stat -c%s "$OUT_DIR/sandbox_scoped_fs.exe") B)"

# 8d. Native Windows proc_exec (stdout capture + exit code + allow proc("...") allowlist rejection -13)
cat > "$SRC_DIR/proc_exec_test.spar" <<'SPAR'
allow stdout
allow alloc
allow proc("C:\\Windows\\System32\\cmd.exe")

use std/proc allow proc, alloc

run {
    rc1 = ints_new(1)
    out1 = proc_run_code("C:\\Windows\\System32\\cmd.exe", ["cmd.exe", "/c", "echo", "WIN_PROC_OK"], 0, 0, rc1) catch _e { "" }
    if rc1[0] != 0 { exit(61) }
    if str_index_of(out1, "WIN_PROC_OK") < 0 { exit(62) }
    rc2 = ints_new(1)
    _out2 = proc_exec("C:\\Windows\\System32\\whoami.exe", ["whoami.exe"], [0, 0], rc2)
    if rc2[0] != -13 { exit(63) }
    print("WIN_PROC_EXEC_OK", rc1[0], rc2[0])
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/proc_exec_test.spar" --target=windows-x86_64 -o "$OUT_DIR/proc_exec_test.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/proc_exec_test.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/proc_exec_test.exe ($(stat -c%s "$OUT_DIR/proc_exec_test.exe") B)"

# 8e. Slice 2: Multi-core CreateThread parallel + par_map (8192 elements >= 4096 threshold!)
cat > "$SRC_DIR/par_threads_test.spar" <<'SPAR'
allow stdout
allow alloc

pure fn mix_val(x: int) int {
    return (x * 3) + 7
}

run {
    parallel {
        a = mix_val(100)
        b = mix_val(200)
        c = mix_val(300)
    }
    if (a != 307 or b != 607) or c != 907 { exit(71) }
    xs = ints_new(8192)
    for i in 0..8192 { ints_set(xs, i, i + 1) }
    ys = par_map(xs, mix_val)
    if len(ys) != 8192 { exit(72) }
    tot = 0
    for i in 0..8192 { tot += ys[i] }
    # sum_{k=1..8192} (3k + 7) = 3 * 8192 * 8193 / 2 + 7 * 8192 = 100675584 + 57344 = 100732928
    if tot != 100732928 { exit(73) }
    print("WIN_PAR_THREADS_OK", a + b + c, tot)
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/par_threads_test.spar" --target=windows-x86_64 -o "$OUT_DIR/par_threads_test.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/par_threads_test.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/par_threads_test.exe ($(stat -c%s "$OUT_DIR/par_threads_test.exe") B)"

# 8f. Slice 2: Native kernel32-only std/async reactor UNDER --sandbox (pipes, epoll_select2, timers, fd_drain unsignal, double-close safety)
cat > "$SRC_DIR/async_reactor_test.spar" <<'SPAR'
allow stdout
allow alloc
allow clock

use std/async allow alloc, clock

run {
    p1 = ints_new(2)
    p2 = ints_new(2)
    if pipe_open(p1) != 0 { exit(81) }
    if pipe_open(p2) != 0 { exit(82) }
    if fd_write_byte(p2[1], 42) != 1 { exit(83) }
    sel = epoll_select2(p1[0], p2[0], 500)
    if sel != 1 { exit(84) }
    dr = fd_drain(p2[0])
    if dr != 1 { exit(85) }
    t0 = clock_ns()
    async_sleep_ms(15)
    t1 = clock_ns()
    if (t1 - t0) < 5000000 { exit(87) }
    # Verify timer fd_drain clears manual-reset signaled state (second epoll_wait MUST return 0, not spin!)
    tfd = timer_new(5)
    ep = epoll_new()
    _ea = epoll_add(ep, tfd, 1)
    out = ints_new(2)
    n1 = epoll_wait(ep, out, 500)
    if n1 != 1 { exit(88) }
    d1 = fd_drain(tfd)
    if d1 != 8 { exit(89) }
    n2 = epoll_wait(ep, out, 15)
    if n2 != 0 { exit(90) }
    # Verify double-close & invalid negative FD safety (no AV!)
    _ce1 = fd_close(ep)
    _ce2 = fd_close(ep)
    _ct1 = fd_close(tfd)
    _cbad = fd_close(-65536)
    _c1 = fd_close(p1[0])
    _c2 = fd_close(p1[1])
    _c3 = fd_close(p2[0])
    _c4 = fd_close(p2[1])
    print("WIN_ASYNC_OK", sel, dr, d1, n2)
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/async_reactor_test.spar" --target=windows-x86_64 --sandbox -o "$OUT_DIR/async_reactor_test.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/async_reactor_test.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/async_reactor_test.exe ($(stat -c%s "$OUT_DIR/async_reactor_test.exe") B)"

# 8g. Slice 2: Native Windows crypt32.dll Root CA store (+ x509_pem_to_der_list!) + iphlpapi.dll DNS + GetSystemDirectoryA hosts
cat > "$SRC_DIR/win_ca_dns_test.spar" <<'SPAR'
allow stdout
allow alloc
allow fs.read
allow clock
allow net.connect

use std/x509 allow alloc
use std/dns allow net.connect, fs.read, alloc
use std/https allow net.connect, fs.read, clock, alloc

run {
    ca = https_load_system_ca() catch _e { "" }
    if len(ca) < 4096 { exit(91) }
    if str_index_of(ca, "-----BEGIN CERTIFICATE-----") < 0 { exit(92) }
    ders = x509_pem_to_der_list(ca) catch _e { bytes_new(0) }
    if len(ders) < 1024 { exit(96) }
    hp = sys_hosts_path()
    if str_index_of(hp, "\\drivers\\etc\\hosts") < 0 { exit(93) }
    hraw = fs_read(hp)
    if len(hraw) <= 0 { exit(94) }
    ns = dns_system_nameservers()
    if len(ns) < 7 { exit(95) }
    print("WIN_CA_DNS_OK", len(ca), len(ders), len(hraw), ns)
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/win_ca_dns_test.spar" --target=windows-x86_64 -o "$OUT_DIR/win_ca_dns_test.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/win_ca_dns_test.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/win_ca_dns_test.exe ($(stat -c%s "$OUT_DIR/win_ca_dns_test.exe") B)"

# 8h. Slice 2: CommandLineToArgvW backslash + quote round-trip (proc_exec -> _rt_win_argv_init)
cat > "$SRC_DIR/argv_quote_test.spar" <<'SPAR'
allow stdout
allow alloc
allow env
allow proc

run {
    ac = arg_count()
    if ac >= 2 and (arg_at(1) == "--child") {
        if ac != 6 { exit(41) }
        if arg_at(2) != "hello world" { exit(42) }
        if arg_at(3) != "a\"b" { exit(43) }
        if arg_at(4) != "C:\\dir with space\\" { exit(44) }
        if len(arg_at(5)) != 0 { exit(45) }
        print("ARGV_CHILD_OK")
        exit(0)
    }
    self_bin = arg_at(0)
    rc_box = ints_new(1)
    out = proc_exec(self_bin, [self_bin, "--child", "hello world", "a\"b", "C:\\dir with space\\", ""], [0, 0], rc_box)
    if rc_box[0] != 0 { exit(46) }
    if str_index_of(out, "ARGV_CHILD_OK") < 0 { exit(47) }
    print("WIN_ARGV_ROUNDTRIP_OK", rc_box[0])
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/argv_quote_test.spar" --target=windows-x86_64 -o "$OUT_DIR/argv_quote_test.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/argv_quote_test.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/argv_quote_test.exe ($(stat -c%s "$OUT_DIR/argv_quote_test.exe") B)"

# 8i. v0.5 Core Combo: arena_reset() + native [float] sequences + anonymous fn/pure fn indirect calls
cat > "$SRC_DIR/v05_core_combo.spar" <<'SPAR'
allow stdout
allow alloc

pure fn apply_pure(f: pure fn(int) int, x: int) int {
    return f(x)
}

fn apply_bin(f: fn(int, int) int, a: int, b: int) int {
    return f(a, b)
}

fn make_adder() pure fn(int) int {
    return pure fn(x: int) int {
        return x + 100
    }
}

run {
    # 1. arena_reset() O(1) bump reclaim inside 64 KiB slab
    u1 = 0
    u2 = -1
    u_after = 0
    acc = 0
    arena 65536 {
        b0 = bytes_new(1024)
        bytes_push(b0, 77)
        u1 = arena_used()
        arena_reset()
        u2 = arena_used()
        for i in 0..500 {
            arena_reset()
            b = bytes_new(4096)
            bytes_push(b, i & 127)
            acc += bytes_get(b, 0)
        }
        u_after = arena_used()
    }
    if (u1 <= 0 or u2 != 0) or (u_after <= 0 or u_after >= 65536) { exit(10) }
    if acc != 31054 { exit(11) }

    # 2. Native first-class [float] sequences (literal, indexing, push, mut, for-in, sum)
    flit = [1.5, 2.5, 3.0]
    xs: [float] = seq_new(4)
    push(xs, 1.5)
    push(xs, 2.5)
    push(xs, 6.0)
    xs[2] = 4.0
    fsum = 0.0
    for x in xs {
        fsum = fsum + x
    }
    fsum2 = sum(flit)
    if (fsum != 8.0 or fsum2 != 7.0) or flit[1] != 2.5 { exit(12) }

    # 3. Anonymous fn(...) / pure fn(...) & indirect calls (arg, var, returned fn)
    r1 = apply_pure(pure fn(x: int) int { return (x * 3) + 1 }, 10)
    comb = fn(a: int, b: int) int { return (a * 10) + b }
    r2 = comb(4, 2)
    r3 = apply_bin(comb, 2, 7)
    add100 = make_adder()
    r4 = add100(23)
    if (r1 != 31 or r2 != 42) or (r3 != 27 or r4 != 123) { exit(13) }

    ftot = (fsum + fsum2) as int
    rtot = (r1 + r2) + (r3 + r4)
    print("V05_CORE_OK", u2, acc, ftot, rtot)
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/v05_core_combo.spar" --target=windows-x86_64 -o "$OUT_DIR/v05_core_combo.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/v05_core_combo.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/v05_core_combo.exe ($(stat -c%s "$OUT_DIR/v05_core_combo.exe") B)"

# 8j. v0.5 stdin_read_n(max_n) on piped input (0, negative, 5, 64, EOF)
cat > "$SRC_DIR/v05_stdin_read_n.spar" <<'SPAR'
allow stdin
allow stdout
allow alloc

run {
    e0 = stdin_read_n(0)
    eneg = stdin_read_n(-7)
    if len(e0) != 0 or len(eneg) != 0 { exit(20) }
    c1 = stdin_read_n(5)
    c2 = stdin_read_n(64)
    eof = stdin_read_n(16)
    if len(c1) != 5 or len(eof) != 0 { exit(21) }
    joined = c1 + c2
    if len(joined) != (len(c1) + len(c2)) { exit(22) }
    print("STDIN_N_OK", len(e0), len(c1), len(c2), len(eof), joined)
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/v05_stdin_read_n.spar" --target=windows-x86_64 -o "$OUT_DIR/v05_stdin_read_n.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/v05_stdin_read_n.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/v05_stdin_read_n.exe ($(stat -c%s "$OUT_DIR/v05_stdin_read_n.exe") B)"

# 8k. v0.5 Pure Stdlib Wave: std/math + std/stats + std/time
cat > "$SRC_DIR/v05_stdlib_math_stats_time.spar" <<'SPAR'
allow stdout
allow alloc

use std/math
use std/stats allow alloc
use std/time

fn run_mst() str ! str {
    eps = 0.000000001
    # 1. std/math transcendentals (0 allow)
    s = math_sin(math_pi() * 0.5)
    c = math_cos(math_pi())
    e = math_exp(1.0)
    l = math_ln(e)
    q = math_sqrt(2.0)
    if (math_abs(s - 1.0) > eps or math_abs(c + 1.0) > eps) or (math_abs(l - 1.0) > eps or math_abs((q * q) - 2.0) > eps) {
        fail "math"
    }
    m_ck = math_round((((s + c) + (e + l)) + q) * 1000000.0) as int

    # 2. std/stats descriptive + OLS + softmax
    xs = [1.0, 2.0, 3.0, 4.0, 5.0]
    ys = [5.0, 7.0, 9.0, 11.0, 13.0]
    mean_v = try stats_mean(xs)
    med_v = try stats_median(xs)
    sd_v = try stats_stddev(xs)
    slope_v = try stats_ols_slope(xs, ys)
    ic_v = try stats_ols_intercept(xs, ys)
    sm = try stats_softmax([0.0, 0.0, 0.0, 0.0])
    sm2 = try stats_softmax([1.0, 2.0, 3.0])
    if (math_abs(mean_v - 3.0) > eps or math_abs(med_v - 3.0) > eps) or (math_abs(slope_v - 2.0) > eps or math_abs(ic_v - 3.0) > eps) {
        fail "stats1"
    }
    if (math_abs(sm[0] - 0.25) > eps or math_abs(((sm2[0] + sm2[1]) + sm2[2]) - 1.0) > eps) or (sm2[2] <= sm2[1] or sm2[1] <= sm2[0]) {
        fail "stats2"
    }
    s_ck = math_round((((mean_v + med_v) + (sd_v + slope_v)) + (ic_v + sm[0])) * 10000.0) as int

    # 3. std/time RFC 3339 parse/format/calendar math (0 allow)
    dt = try time_parse_rfc3339("2024-02-29T23:59:30Z")
    u = try time_to_unix(dt)
    dt2 = try time_add_sec(dt, 30)
    fmt = try time_format_rfc3339(dt2)
    u2 = try time_to_unix(dt2)
    dt3 = time_from_unix(u2)
    doy = try time_day_of_year(2024, 3, 1)
    if (u != 1709251170 or u2 != 1709251200) or (fmt != "2024-03-01T00:00:00Z" or doy != 61) {
        fail "time1"
    }
    if ((not time_is_leap_year(2024)) or time_is_leap_year(2100)) or (time_days_in_month(2024, 2) != 29 or dt3.day != 1) {
        fail "time2"
    }
    p1 = ("STDLIB_MST_OK " + int_to_str(m_ck)) + (" " + int_to_str(s_ck))
    p2 = (" " + fmt) + (" " + int_to_str(doy))
    return p1 + p2
}

run {
    res = run_mst() catch e { "ERR:" + e }
    if str_index_of(res, "STDLIB_MST_OK") != 0 {
        print(res)
        exit(30)
    }
    print(res)
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/v05_stdlib_math_stats_time.spar" --target=windows-x86_64 -o "$OUT_DIR/v05_stdlib_math_stats_time.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/v05_stdlib_math_stats_time.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/v05_stdlib_math_stats_time.exe ($(stat -c%s "$OUT_DIR/v05_stdlib_math_stats_time.exe") B)"

# 8l. v0.5 Stdlib Wave: std/regex (Thompson NFA + ReDoS) + std/csv (RFC 4180) + std/router (:param/*wild + query)
cat > "$SRC_DIR/v05_stdlib_regex_csv_router.spar" <<'SPAR'
allow stdout
allow alloc

use std/regex allow alloc
use std/csv allow alloc
use std/router allow alloc

fn run_rcr() str ! str {
    # 1. std/regex Thompson NFA matching + ReDoS immunity
    re_kv = try regex_compile("[a-z]+=[0-9]+")
    ml = regex_find_all(re_kv, "req=42 status=200 ok=1")
    if ml.count != 3 { fail "regex1" }
    m0 = regex_match_at(ml, 0)
    if (not m0.matched) or m0.text != "req=42" { fail "regex2" }
    re_evil = try regex_compile("(a+)+b")
    if regex_is_match(re_evil, "aaaaaaaaaaaaaaaaaaaaaaaac") { fail "regex3" }

    # 2. std/csv RFC 4180 parsing (quoted commas, escaped quotes & embedded newline)
    raw_csv = "name,note,val\n\"Acme, Inc.\",\"line1\nline2\",10\n\"Pro \"\"Max\"\"\",plain,25\n"
    tbl = try csv_parse_table(raw_csv)
    if tbl.nrows != 2 or tbl.ncols != 3 { fail "csv1" }
    c00 = csv_table_get(tbl, 0, 0)
    c01 = csv_table_get(tbl, 0, 1)
    c10 = csv_table_get(tbl, 1, 0)
    if (c00 != "Acme, Inc." or c01 != "line1\nline2") or c10 != "Pro \"Max\"" { fail "csv2" }

    # 3. std/router HTTP :param / *wild route matching + query decoding
    r = http_router_new()
    _a1 = http_route_add(r, "GET", "/users/:id/posts/:pid", 10)
    _a2 = http_route_add(r, "GET", "/static/*filepath", 20)
    req1 = try http_parse_server_request("GET /users/42/posts/99?tag=hello%20world&k=a+b HTTP/1.1\r\nHost: example.com\r\n\r\n")
    rm1 = http_route_match(r, req1.method, req1.path)
    if (not rm1.matched) or rm1.handler_id != 10 { fail "rtr1" }
    uid = route_param(rm1, "id")
    pid = route_param(rm1, "pid")
    q1 = try http_parse_query(req1.query)
    tag = query_get(q1, "tag")
    kv = query_get(q1, "k")
    if (uid != "42" or pid != "99") or (tag != "hello world" or kv != "a b") { fail "rtr2" }
    rm2 = http_route_match(r, "GET", "/static/js/app.js")
    fp = route_param(rm2, "filepath")
    if (not rm2.matched) or (rm2.handler_id != 20 or fp != "js/app.js") { fail "rtr3" }

    p1 = ("STDLIB_RCR_OK " + int_to_str(ml.count)) + (" " + int_to_str(tbl.nrows))
    p2 = ((" " + uid) + (":" + pid)) + (" " + fp)
    return p1 + p2
}

run {
    res = run_rcr() catch e { "ERR:" + e }
    if str_index_of(res, "STDLIB_RCR_OK") != 0 {
        print(res)
        exit(31)
    }
    print(res)
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/v05_stdlib_regex_csv_router.spar" --target=windows-x86_64 -o "$OUT_DIR/v05_stdlib_regex_csv_router.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/v05_stdlib_regex_csv_router.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/v05_stdlib_regex_csv_router.exe ($(stat -c%s "$OUT_DIR/v05_stdlib_regex_csv_router.exe") B)"

# 8m. v0.6 Core Parity: B10 return-ring deep unring, arena-routed {str: str} maps, stack-seq [-8] push, pure hw f64_*
cat > "$SRC_DIR/v06_core_unring_maps_f64.spar" <<'SPAR'
allow stdout
allow alloc

record V6Inner {
    a: int
    b: int
}

record V6Outer {
    tag: int
    inner: V6Inner
}

fn make_nested(t: int, x: int, y: int) V6Outer {
    return V6Outer(tag: t, inner: V6Inner(a: x, b: y))
}

pure fn hw_f64_check() int {
    r1 = f64_sqrt(625.0)
    r2 = f64_abs(-7.5)
    r3 = f64_floor(-2.3)
    r4 = f64_ceil(-2.3)
    r5 = f64_trunc(-2.9)
    r6 = f64_fma(2.5, 4.0, 1.5)
    if (r1 != 25.0 or r2 != 7.5) or (r3 != -3.0 or r4 != -2.0) { return -1 }
    if r5 != -2.0 or r6 != 11.5 { return -2 }
    tot = (((r1 + r2) + (r3 + r4)) + (r5 + r6))
    return tot as int
}

run {
    # 1. B10 deep return-ring unring survival across 10,000 nested returns (~320 KB > 2.4x 128 KB ring wraps)
    first_o = make_nested(1, 10, 20)
    for i in 0..10000 {
        tmp = make_nested(i + 2, i + 100, i + 200)
        if tmp.inner.a != (i + 100) { exit(41) }
    }
    if first_o.inner.a != 10 or first_o.inner.b != 20 { exit(42) }

    # 2. Arena-routed {str: str} maps (insert, overwrite, rehash, delete, arena_reset)
    u_after = -1
    arena 65536 {
        hdrs: {str: str} = {"Host": "spar.dev", "Mode": "win64"}
        hdrs["Mode"] = "pe32+"
        for k in 0..24 {
            hdrs["k" + int_to_str(k)] = "v" + int_to_str(k)
        }
        if (hdrs["Host"] != "spar.dev" or hdrs["Mode"] != "pe32+") or hdrs["k23"] != "v23" { exit(43) }
        if hdrs["missing"] != "" or has(hdrs, "missing") { exit(44) }
        if (not map_delete(hdrs, "Host")) or has(hdrs, "Host") { exit(45) }
        if arena_used() <= 0 { exit(46) }
        arena_reset()
        u_after = arena_used()
    }
    if u_after != 0 { exit(47) }

    # 3. Stack seq literal [-8] tagged cap header + push growth
    xs = [10, 20, 30]
    push(xs, 40)
    push(xs, 50)
    if len(xs) != 5 { exit(48) }
    seq_sum = xs[0] + xs[4]

    # 4. Pure 0-allow hardware f64_{sqrt,abs,floor,ceil,trunc,fma}
    hw_s = hw_f64_check()
    if hw_s != 37 { exit(49) }

    print("V06_CORE_OK", first_o.inner.a, first_o.inner.b, u_after, seq_sum, hw_s)
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/v06_core_unring_maps_f64.spar" --target=windows-x86_64 -o "$OUT_DIR/v06_core_unring_maps_f64.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/v06_core_unring_maps_f64.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/v06_core_unring_maps_f64.exe ($(stat -c%s "$OUT_DIR/v06_core_unring_maps_f64.exe") B)"

# 8n. v0.6 Zero-C AVX2/FMA SIMD f64_{dot,l2_sq,axpy,gemm} + tensor_*_row + std/ml live verification
cat > "$SRC_DIR/v06_simd_f64_ml.spar" <<'SPAR'
allow stdout
allow alloc

use std/ml allow alloc

fn run_v06_simd_ml() str ! str {
    # 1. SIMD f64_dot, f64_l2_sq, f64_axpy across 17-element AVX2+SSE2+scalar tails
    a: [float] = []
    b: [float] = []
    y: [float] = []
    for i in 0..17 {
        push(a, (i + 1) as float)
        push(b, ((i % 3) + 1) as float)
        push(y, 1.0)
    }
    dot17 = f64_dot(a, 0, b, 0, 17) as int
    l2_17 = f64_l2_sq(a, 0, b, 0, 17) as int
    f64_axpy(y, 1, a, 1, 2.0, 15)
    if ((y[0] != 1.0 or y[16] != 1.0) or (y[5] != 13.0 or y[15] != 33.0)) { fail "axpy" }

    # 2. SIMD f64_gemm (NN, accum=0 and accum=1)
    ga = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]
    gb = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]
    gc = [0.0, 0.0, 0.0, 0.0]
    f64_gemm(ga, gb, gc, 2, 3, 2, 0, 0, 0)
    f64_gemm(ga, gb, gc, 2, 3, 2, 0, 0, 1)
    gsum = (((gc[0] + gc[1]) + (gc[2] + gc[3])) as int)

    # 3. tensor_dot_row & tensor_l2_sq_row (2x9 Tensors)
    ta = tensor_zeros(2, 9)
    tb = tensor_zeros(2, 9)
    for j in 0..9 {
        tensor_set(ta, 1, j, (j + 1) as float)
        tensor_set(tb, 1, j, 2.0)
    }
    tdot = tensor_dot_row(ta, 1, tb, 1) as int
    tl2 = tensor_l2_sq_row(ta, 1, tb, 1) as int
    _fa = tensor_free(ta)
    _fb = tensor_free(tb)

    # 4. std/ml: K-Means++, LoRA forward, DPO loss, Cosine LR, & AllReduce mean
    pts = [0.0, 0.0, 0.0, 1.0, 1.0, 0.0, 10.0, 10.0, 10.0, 11.0, 11.0, 10.0]
    km = try ml_kmeans_fit(pts, 6, 2, 2, 10, 42)
    kp = try ml_kmeans_predict(km, pts, 6)
    if ((kp[0] != kp[1] or kp[0] != kp[2]) or (kp[3] != kp[4] or kp[3] != kp[5])) or kp[0] == kp[3] { fail "kmeans" }
    lora = try ml_lora_new(4, 4, 2, 4.0, 7)
    lx = [1.0, 2.0, 3.0, 4.0]
    ly = try ml_lora_forward(lora, lx, 1)
    if len(ly) != 4 { fail "lora" }
    dpo = try ml_dpo_loss(2.0, 1.0, 1.0, 1.0, 0.1)
    if dpo <= 0.0 or dpo >= 1.0 { fail "dpo" }
    clr = try ml_cosine_lr(5, 2, 10, 0.1, 0.0)
    if clr <= 0.0 or clr > 0.1 { fail "clr" }
    ar = try ml_allreduce_mean([1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0], 2, 4)
    arsum = (((ar[0] + ar[1]) + (ar[2] + ar[3])) as int)

    s1 = (("V06_SIMD_ML_OK " + int_to_str(dot17)) + (" " + int_to_str(l2_17))) + (" " + int_to_str(gsum))
    s2 = ((" " + int_to_str(tdot)) + (" " + int_to_str(tl2))) + (" " + int_to_str(arsum))
    return s1 + s2
}

run {
    res = run_v06_simd_ml() catch e { "ERR:" + e }
    if str_index_of(res, "V06_SIMD_ML_OK") != 0 {
        print(res)
        exit(51)
    }
    print(res)
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/v06_simd_f64_ml.spar" --target=windows-x86_64 -o "$OUT_DIR/v06_simd_f64_ml.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/v06_simd_f64_ml.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/v06_simd_f64_ml.exe ($(stat -c%s "$OUT_DIR/v06_simd_f64_ml.exe") B)"

# 8o. v0.6 SIMD fail-closed O(1) bounds trap (f64_dot OOB -> trap 103!)
cat > "$SRC_DIR/v06_simd_trap.spar" <<'SPAR'
allow stdout
allow alloc

run {
    a = [1.0, 2.0, 3.0, 4.0]
    b = [1.0, 2.0, 3.0, 4.0]
    v = f64_dot(a, 0, b, 0, 10)
    print(v)
}
SPAR
"$SPAR_BIN" build "$SRC_DIR/v06_simd_trap.spar" --target=windows-x86_64 -o "$OUT_DIR/v06_simd_trap.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/v06_simd_trap.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/v06_simd_trap.exe ($(stat -c%s "$OUT_DIR/v06_simd_trap.exe") B)"

# 9. Full self-hosted Spar compiler for native Windows
"$SPAR_BIN" build stage1/spar1.spar --target=windows-x86_64 -o "$OUT_DIR/spar-windows-x86_64.exe"
python3 tests/test_windows_pe64.py --verify-pe "$OUT_DIR/spar-windows-x86_64.exe" >/dev/null
echo "[win-ci] Verified $OUT_DIR/spar-windows-x86_64.exe ($(stat -c%s "$OUT_DIR/spar-windows-x86_64.exe") B)"
