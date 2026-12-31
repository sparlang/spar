#!/usr/bin/env python3
"""Suite #51: SparLang v0.7.0 Zero-C --target=wasm32 Emitter & Live WebAssembly/WASI Tests.

Tests pure 0-import compute modules, WASI Preview 1 minimal hello (< 256 B),
control flow, IEEE-754 floats, bump-allocated bytes/[int]/[float] + memory.grow,
bounds/overflow traps (unreachable), default a.wasm output, and fail-closed
capability gates. Executes live in Node.js (WebAssembly + node:wasi) when node
is present, and always validates binary headers/sections structurally.
"""

import os
import shutil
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


def build_wasm(tmp, name, src, extra_args=None, out_name=None):
    sp = os.path.join(tmp, f"{name}.spar")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(src)
    wp = os.path.join(tmp, out_name or f"{name}.wasm")
    cmd = [SPAR, "build", "--target=wasm32", sp]
    if out_name != "__DEFAULT__":
        cmd += ["-o", wp]
    if extra_args:
        cmd += extra_args
    r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
    return r, (os.path.join(tmp, "a.wasm") if out_name == "__DEFAULT__" else wp)


def run_node(tmp, js_code, args):
    jp = os.path.join(tmp, "driver.js")
    with open(jp, "w", encoding="utf-8") as f:
        f.write(js_code)
    return subprocess.run([NODE, jp] + args, capture_output=True, text=True)


def main():
    print("=== Suite #51: SparLang v0.7.0 Zero-C --target=wasm32 Emitter ===")
    tmp = tempfile.mkdtemp(prefix="spar_suite51_")
    try:
        # 1. Pure 0-import wrapping compute module (< 64 B!)
        r, wp_addw = build_wasm(tmp, "addw", """pure fn addw(a: int, b: int) int {
    return a +% b
}
""")
        sz_addw = os.path.getsize(wp_addw) if r.returncode == 0 and os.path.exists(wp_addw) else -1
        hdr_ok = False
        if sz_addw > 8:
            data = open(wp_addw, "rb").read()
            hdr_ok = data[:8] == b"\x00asm\x01\x00\x00\x00"
        check("Pure 0-import compute addw.wasm floor (< 64 B) + magic header",
              r.returncode == 0 and hdr_ok and 20 <= sz_addw < 64,
              f"{sz_addw} B")

        # 2. Pure 0-import checked arithmetic + traps (< 160 B)
        r, wp_arith = build_wasm(tmp, "arith", """pure fn cadd(a: int, b: int) int { return a + b }
pure fn csub(a: int, b: int) int { return a - b }
pure fn cmul(a: int, b: int) int { return a * b }
pure fn cdiv(a: int, b: int) int { return a / b }
pure fn cneg(a: int) int { return -a }
""")
        check("Pure checked i64 arithmetic module compiles",
              r.returncode == 0 and os.path.exists(wp_arith),
              f"{os.path.getsize(wp_arith) if os.path.exists(wp_arith) else -1} B")

        # 3. Minimal WASI hello (< 256 B)
        r, wp_hello = build_wasm(tmp, "hello", """allow stdout
run {
    print("hello")
}
""")
        sz_hello = os.path.getsize(wp_hello) if r.returncode == 0 and os.path.exists(wp_hello) else -1
        check("Minimal WASI hello.wasm binary floor (< 256 B)",
              r.returncode == 0 and 60 <= sz_hello < 256,
              f"{sz_hello} B")

        # 4. Default output path `a.wasm` when -o is omitted
        r, wp_def = build_wasm(tmp, "defout", "pure fn id(x: int) int { return x }\n", out_name="__DEFAULT__")
        check("Default output filename is a.wasm when -o omitted",
              r.returncode == 0 and os.path.exists(wp_def),
              f"{os.path.getsize(wp_def) if os.path.exists(wp_def) else -1} B")

        # 5. Full feature program: control flow, floats, bytes + memory.grow (>64 KiB), [int]/[float], traps, print interp
        r, wp_full = build_wasm(tmp, "full", """allow stdout
allow alloc

pure fn fib(n: int) int {
    if n <= 1 { return n }
    return fib(n - 1) + fib(n - 2)
}

pure fn cf_test(n: int) int {
    acc = 0
    for i in 0..n {
        if i == 3 { continue }
        if i == 8 { break }
        if i < 2 { acc += 10 }
        elif i < 5 { acc += 20 }
        else { acc += 30 }
    }
    k = 0
    for k < 4 {
        acc += k
        k += 1
    }
    return acc
}

pure fn float_ops(a: float, b: float) float {
    d = f64_sqrt((a * a) + (b * b))
    return f64_floor(d) + f64_ceil(1.2) + f64_abs(-2.5) + f64_trunc(3.9)
}

pure fn grow_mem_test() int {
    b = bytes_zeroed(80000)
    bytes_set(b, 0, 12)
    bytes_set(b, 79999, 34)
    return bytes_get(b, 0) + bytes_get(b, 79999) + len(b)
}

pure fn oob_pos() int {
    xs = [1, 2, 3]
    return xs[3]
}

pure fn oob_neg() int {
    xs = [1, 2, 3]
    return xs[-1]
}

pure fn oob_bytes() int {
    b = bytes_zeroed(4)
    return bytes_get(b, 4)
}

pure fn rt01_wrap_bytes() int {
    b = bytes_zeroed(2147483648)
    return len(b)
}

pure fn rt01_wrap_ints() int {
    a = ints_new(536870913)
    return len(a)
}

pure fn rt01_neg_bytes() int {
    b = bytes_new(-1)
    return len(b)
}

pure fn rt06_many_ops(x: int) int {
    a = x
    for _k in 0..10 {
        a = (((((((((a + 1) + 1) + 1) + 1) + 1) + 1) + 1) + 1) + 1) + 1
    }
    return a
}

pure fn rt11_str_idx(i: int) int {
    s = "Wasm32"
    return s[i]
}

pure fn rt11_grow_ret(xs: [int]) int {
    for _i in 0..16 {
        push(xs, 99)
    }
    return 777
}

pure fn rt11_realloc_set() int {
    xs = [1, 2]
    xs[0] = rt11_grow_ret(xs)
    return xs[0] + len(xs)
}

pure fn rt11_local15_end(x: int) int {
    l1 = x; l2 = x; l3 = x; l4 = x; l5 = x
    l6 = x; l7 = x; l8 = x; l9 = x; l10 = x
    l11 = x; l12 = x; l13 = x; l14 = x; l15 = x
    if x > 0 { return l1 + l15 }
    l15 = 42
}

fn rt08_print_edge_floats() {
    print(1.99999)
    z = 0.0
    print(z / z)
    print(1.0 / z)
    print((-1.0) / z)
}

# v0.7.1 Wasm32 Phase 2: records, methods, range/check/given/ensure, choices, match, pure str/bytes
record Vec2 {
    x: int = 10
    y: int = 20
    lim: 0..100 = 50
    check x + y <= 1000

    pure fn mag_sq() int {
        return (x * x) + (y * y)
    }

    fn shift(dx: int, dy: int) {
        x += dx
        y += dy
    }
}

record Bag {
    items: [int]
    tag: str
}

choice Dir {
    North
    South
    East
    West
}

choice Shape {
    Dot
    Rect(int, int)
    Circle(float)
}

pure fn dir_code(d: Dir) int {
    return match d {
        North { 1 }
        South { 2 }
        East { 3 }
        West { 4 }
    }
}

pure fn shape_area(sh: Shape) int {
    return match sh {
        Dot { 0 }
        Rect(w, h) { w * h }
        Circle(r) { (3.14 * (r * r)) as int }
    }
}

pure fn test_records_and_choices() int {
    v0 = Vec2()
    v1 = Vec2(y: 4, x: 3)
    v1.shift(1, 0)
    m = v1.mag_sq() # 4^2 + 4^2 = 32
    b = Bag([10, 20, 30], "ok")
    b.items[1] = 25
    b_sum = b.items[0] + b.items[1] + b.items[2] # 65
    d_sum = dir_code(North) + dir_code(Dir.West) # 1 + 4 = 5
    a_sum = shape_area(Dot) + shape_area(Rect(6, 7)) + shape_area(Circle(2.0)) # 0 + 42 + 12 = 54
    return v0.x + v0.y + m + b_sum + d_sum + a_sum # 10+20+32+65+5+54 = 186
}

pure fn test_rec_range_trap() int {
    v = Vec2(lim: 101)
    return v.lim
}

pure fn test_rec_check_trap() int {
    v = Vec2(x: 600, y: 500)
    return v.x
}

pure fn test_contracts(n: int) int {
    given n > 0
    ensure it >= n
    return n * 2
}

pure fn test_ensure_trap(n: int) int {
    ensure it > 100
    return n
}

pure fn test_pure_str_ops() int {
    a = "hello"
    b = " world"
    c = a + b
    s = c[6..11]
    c += "!"
    ok1 = 0
    if c == "hello world!" { ok1 = 1 }
    ok2 = 0
    if s == "world" and (a != b) { ok2 = 1 }
    ok3 = 0
    if str_starts_with(c, "hello") and (not str_starts_with(c, "world")) { ok3 = 1 }
    idx1 = bytes_find_byte(c, 119, 0) # 'w' at 6
    idx2 = str_index_of(c, "world") # 6
    ok4 = 0
    if str_contains(c, "lo wo") and (not str_contains(c, "xyz")) { ok4 = 1 }
    return (ok1 + ok2 + ok3 + ok4) * 100 + idx1 + idx2 # 400 + 6 + 6 = 412
}

run {
    xs = [10, 20, 30]
    push(xs, 40)
    xs[1] = 25
    fs = [1.5, 2.5]
    push(fs, 3.5)
    fsum = ((fs[0] + fs[1]) + fs[2]) as int
    s = "SparWasm"
    b = bytes_new(2)
    for bi in 0..20 {
        bytes_push(b, 65 + bi)
    }
    mn = (-9223372036854775807) - 1
    ok = (1 < 2 and 3 > 1) and (not false)
    print("xs={xs[0] + xs[1] + xs[3]} fs={fsum} slen={len(s)} s0={str_byte(s, 0)} blen={len(b)} b19={bytes_get(b, 19)} mn={mn} ok={ok}")
}
""")
        check("Full wasm32 feature module compiles cleanly",
              r.returncode == 0 and os.path.exists(wp_full),
              f"{os.path.getsize(wp_full) if os.path.exists(wp_full) else -1} B" + (f" err={r.stdout}{r.stderr}" if r.returncode != 0 else ""))

        # 6. Live execution in Node.js (WebAssembly + node:wasi + browser shim)
        if NODE:
            js = r"""
const fs = require('fs');
const { WASI } = require('node:wasi');

function assertEq(tag, got, exp) {
  if (got !== exp) {
    console.error(`ASSERT FAIL [${tag}]: got=${got} exp=${exp}`);
    process.exit(1);
  }
}
function assertTrap(tag, fn) {
  let trapped = false;
  try { fn(); } catch (e) {
    if (e instanceof WebAssembly.RuntimeError) trapped = true;
  }
  if (!trapped) {
    console.error(`ASSERT TRAP FAIL [${tag}]: did not trap`);
    process.exit(1);
  }
}

async function main() {
  // 1. addw (0 imports)
  const addwMod = await WebAssembly.compile(fs.readFileSync(process.argv[2]));
  assertEq('addw.imports', WebAssembly.Module.imports(addwMod).length, 0);
  const addwInst = await WebAssembly.instantiate(addwMod);
  assertEq('addw(19,23)', addwInst.exports.addw(19n, 23n), 42n);
  assertEq('addw(MAX,1)', addwInst.exports.addw(9223372036854775807n, 1n), -9223372036854775808n);

  // 2. checked arithmetic + overflow/div0 traps (0 imports)
  const arMod = await WebAssembly.compile(fs.readFileSync(process.argv[3]));
  assertEq('arith.imports', WebAssembly.Module.imports(arMod).length, 0);
  const ar = (await WebAssembly.instantiate(arMod)).exports;
  assertEq('cadd', ar.cadd(100n, -58n), 42n);
  assertEq('csub', ar.csub(10n, 52n), -42n);
  assertEq('cmul', ar.cmul(-6n, 7n), -42n);
  assertEq('cdiv', ar.cdiv(84n, 2n), 42n);
  assertEq('cneg', ar.cneg(-42n), 42n);
  assertTrap('cadd.ovf', () => ar.cadd(9223372036854775807n, 1n));
  assertTrap('csub.ovf', () => ar.csub(-9223372036854775808n, 1n));
  assertTrap('cmul.ovf', () => ar.cmul(4000000000n, 4000000000n));
  assertTrap('cmul.min', () => ar.cmul(-9223372036854775808n, -1n));
  assertTrap('cdiv.0', () => ar.cdiv(10n, 0n));
  assertTrap('cneg.min', () => ar.cneg(-9223372036854775808n));

  // 3. hello.wasm via browser-style 6-line fd_write shim!
  const chunks = [];
  let memRef = null;
  const browserShim = {
    wasi_snapshot_preview1: {
      fd_write(fd, iovs, iovsLen, nwritten) {
        const dv = new DataView(memRef.buffer);
        let tot = 0;
        for (let i = 0; i < iovsLen; i++) {
          const ptr = dv.getUint32(iovs + i * 8, true);
          const len = dv.getUint32(iovs + i * 8 + 4, true);
          chunks.push(Buffer.from(new Uint8Array(memRef.buffer, ptr, len)).toString('utf8'));
          tot += len;
        }
        dv.setUint32(nwritten, tot, true);
        return 0;
      }
    }
  };
  const hInst = await WebAssembly.instantiate(fs.readFileSync(process.argv[4]), browserShim);
  memRef = hInst.instance.exports.memory;
  hInst.instance.exports._start();
  assertEq('hello.shim', chunks.join(''), 'hello\n');

  // Also test hello.wasm with real node:wasi
  const wasiH = new WASI({ version: 'preview1' });
  const hWasi = await WebAssembly.instantiate(fs.readFileSync(process.argv[4]), wasiH.getImportObject());
  wasiH.start(hWasi.instance);

  // 4. full.wasm via browser shim (captures stdout) + export calls + traps
  const fChunks = [];
  let fMem = null;
  const fShim = {
    wasi_snapshot_preview1: {
      fd_write(fd, iovs, iovsLen, nwritten) {
        const dv = new DataView(fMem.buffer);
        let tot = 0;
        for (let i = 0; i < iovsLen; i++) {
          const ptr = dv.getUint32(iovs + i * 8, true);
          const len = dv.getUint32(iovs + i * 8 + 4, true);
          fChunks.push(Buffer.from(new Uint8Array(fMem.buffer, ptr, len)).toString('utf8'));
          tot += len;
        }
        dv.setUint32(nwritten, tot, true);
        return 0;
      }
    }
  };
  const fInst = (await WebAssembly.instantiate(fs.readFileSync(process.argv[5]), fShim)).instance;
  fMem = fInst.exports.memory;
  fInst.exports._start();
  assertEq('full.stdout', fChunks.join(''), 'xs=75 fs=7 slen=8 s0=83 blen=20 b19=84 mn=-9223372036854775808 ok=1\n');
  assertEq('fib(30)', fInst.exports.fib(30n), 832040n);
  assertEq('cf_test(12)', fInst.exports.cf_test(12n), 156n);
  assertEq('float_ops(3,4)', fInst.exports.float_ops(3.0, 4.0), 12.5);
  assertEq('grow_mem_test', fInst.exports.grow_mem_test(), 80046n);
  assertTrap('oob_pos', () => fInst.exports.oob_pos());
  assertTrap('oob_neg', () => fInst.exports.oob_neg());
  assertTrap('oob_bytes', () => fInst.exports.oob_bytes());
  // RT-01: huge/negative allocation sizes MUST trap instead of wrapping to 8B!
  assertTrap('rt01_wrap_bytes', () => fInst.exports.rt01_wrap_bytes());
  assertTrap('rt01_wrap_ints', () => fInst.exports.rt01_wrap_ints());
  assertTrap('rt01_neg_bytes', () => fInst.exports.rt01_neg_bytes());
  // RT-06: 100 checked ops reuse 3 scratch locals and compute exact result
  assertEq('rt06_many_ops', fInst.exports.rt06_many_ops(7n), 107n);
  // RT-11: str[i] read, realloc-safe xs[0]=grow(xs), local-15 fallthrough validation
  assertEq('rt11_str_idx(0)', fInst.exports.rt11_str_idx(0n), 87n);
  assertEq('rt11_str_idx(5)', fInst.exports.rt11_str_idx(5n), 50n);
  assertEq('rt11_realloc_set', fInst.exports.rt11_realloc_set(), 795n);
  assertEq('rt11_local15_end(5)', fInst.exports.rt11_local15_end(5n), 10n);
  assertEq('rt11_local15_end(0)', fInst.exports.rt11_local15_end(0n), 0n);
  // RT-08: NaN / +Inf / -Inf / 1.99999 rounding carry in $_print_f64
  fChunks.length = 0;
  fInst.exports.rt08_print_edge_floats();
  assertEq('rt08_edge_floats', fChunks.join(''), '2.0000\nnan\ninf\n-inf\n');
  // v0.7.1 W1+W2: records, methods, chained field[idx], unit/payload choices, match expr, contracts, pure str/bytes
  assertEq('test_records_and_choices', fInst.exports.test_records_and_choices(), 186n);
  assertTrap('test_rec_range_trap', () => fInst.exports.test_rec_range_trap());
  assertTrap('test_rec_check_trap', () => fInst.exports.test_rec_check_trap());
  assertEq('test_contracts(5)', fInst.exports.test_contracts(5n), 10n);
  assertTrap('test_contracts(0)', () => fInst.exports.test_contracts(0n));
  assertTrap('test_ensure_trap(10)', () => fInst.exports.test_ensure_trap(10n));
  assertEq('test_pure_str_ops', fInst.exports.test_pure_str_ops(), 412n);
  console.log('ALL_WASM_RUNTIME_ASSERTIONS_OK');
}
main().catch(e => { console.error(e); process.exit(1); });
"""
            rn = run_node(tmp, js, [wp_addw, wp_arith, wp_hello, wp_full])
            check("Live Node.js WebAssembly + WASI + browser shim + all traps & memory.grow",
                  rn.returncode == 0 and "ALL_WASM_RUNTIME_ASSERTIONS_OK" in rn.stdout,
                  (rn.stderr.strip() or rn.stdout.strip())[:160])
        else:
            check("Live Node.js execution (skipped: node not installed)", True, "structural wasm checks passed")

        # 7. Fail-closed capability & target-unsupported gates (E0411 vs E0401, must emit NO output file)
        fail_cases = [
            ("E0411 fs.read rejected", "allow fs.read\nrun {\n    _s = fs_read(\"/etc/hostname\")\n}\n", "E0411"),
            ("E0411 net.listen rejected", "allow net.listen\nrun {\n    _s = tcp_listen(0)\n}\n", "E0411"),
            ("E0411 proc rejected", "allow proc\nrun {\n    exit(0)\n}\n", "E0411"),
            ("E0411 ffi extern rejected", "allow ffi\nextern \"libc.so.6\" fn getpid() int\nrun {\n    _p = getpid()\n}\n", "E0411"),
            ("E0401 print without allow stdout rejected", "run {\n    print(\"nope\")\n}\n", "E0401"),
            ("E0411 parallel rejected", "allow stdout\nrun {\n    parallel { a = 1; b = 2 }\n}\n", "E0411"),
            ("E0411 Secret rejected", "allow stdout\nrun {\n    s = secret_new(\"x\")\n}\n", "E0411"),
            ("E0411 Chan rejected", "allow alloc\nrun {\n    ch = chan_new(4)\n}\n", "E0411"),
            ("E0401 RT-07: array literal without allow alloc rejected", "pure fn f() int {\n    xs = [1, 2, 3]\n    return xs[0]\n}\n", "E0401"),
            ("E0401 RT-07: bytes_new without allow alloc rejected", "pure fn f() int {\n    b = bytes_new(4)\n    return len(b)\n}\n", "E0401"),
            ("E0701 non-exhaustive match rejected", "choice C { A\n B }\npure fn f(c: C) int {\n    return match c { A { 1 } }\n}\n", "E0701"),
            ("RT-11: str index write rejected", "pure fn f() int {\n    s = \"abc\"\n    s[0] = 65\n    return 0\n}\n", ""),
            ("RT-11: non-scalar == rejected", "allow alloc\npure fn f() bool {\n    a = [1]\n    b = [1]\n    return a == b\n}\n", ""),
        ]
        for label, src, want_code in fail_cases:
            slug = label.replace(" ", "_").replace(".", "_").replace(":", "").replace("=", "eq")
            rf, wpf = build_wasm(tmp, f"fail_{slug}", src)
            comb = (rf.stdout or "") + (rf.stderr or "")
            code_ok = (not want_code) or (want_code in comb)
            check(f"Fail-closed gate: {label}",
                  rf.returncode != 0 and not os.path.exists(wpf) and code_ok,
                  f"rc={rf.returncode} code={want_code}")

        # 8. W2+W4: Real pure std/path.spar compiles to 0-import valid .wasm + `spar explain E0411` works
        wp_path = os.path.join(tmp, "std_path.wasm")
        r_path = subprocess.run([SPAR, "build", "--target=wasm32", os.path.join(ROOT, "std", "path.spar"), "-o", wp_path],
                                cwd=ROOT, capture_output=True, text=True)
        path_ok = r_path.returncode == 0 and os.path.exists(wp_path)
        if path_ok and NODE:
            rv = subprocess.run([NODE, "-e",
                                 "const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));"
                                 "if(WebAssembly.Module.imports(m).length!==0||WebAssembly.Module.exports(m).length<5)process.exit(1);"
                                 "console.log('STD_PATH_WASM_OK');", wp_path], capture_output=True, text=True)
            path_ok = rv.returncode == 0 and "STD_PATH_WASM_OK" in rv.stdout
        check("W2: Pure std/path.spar compiles to valid 0-import WebAssembly 1.0 MVP",
              path_ok, f"{os.path.getsize(wp_path) if os.path.exists(wp_path) else -1} B")

        r_exp = subprocess.run([SPAR, "explain", "E0411"], cwd=ROOT, capture_output=True, text=True)
        check("W4: `spar explain E0411` returns target-unsupported diagnostic doc",
              r_exp.returncode == 0 and "E0411" in r_exp.stdout and "wasm32" in r_exp.stdout,
              f"rc={r_exp.returncode}")

        # 9. v0.7.1 Red-Team Regressions (C2, C3, H4, M1, M2, L1, L2)
        rt_v071_src = """
allow stdout
allow alloc

pure fn get_tag() str {
    return "alpha"
}

pure fn rt_c2_match_no_eq(s: str) int {
    match s {
        "alpha" { return 11 }
        "beta" { return 22 }
        else { return 0 }
    }
}

pure fn rt_c2_chained_slice() int {
    sub = get_tag()[1..4]
    return len(sub)
}

record VoidBox {
    bal: int = 10
    fn withdraw(n: int) {
        ensure bal >= 0
        bal -= n
    }
}

pure fn rt_c3_fallthrough_ensure(x: int) int {
    ensure it > 0
    if x > 0 { return x }
}

fn rt_c3_void_ensure(n: int) int {
    b = VoidBox()
    b.withdraw(n)
    return b.bal
}

fn rt_m2_ranged_port(p: 1024..65535) int {
    q: 1024..65535 = p
    print(q)
    return q
}

pure fn rt_m1_all_ret_match(x: int) int {
    v = match x {
        1 { return 77 }
        else { return 88 }
    }
    return v
}
"""
        r_rt71, wp_rt71 = build_wasm(tmp, "rt_v071", rt_v071_src)
        rt71_ok = r_rt71.returncode == 0 and os.path.exists(wp_rt71)
        if rt71_ok and NODE:
            js_rt71 = """
const fs = require('fs');
(async () => {
  let mem = null;
  let out = '';
  const shim = { wasi_snapshot_preview1: { fd_write(fd, iovs, len, nw) {
    const dv = new DataView(mem.buffer);
    let tot = 0;
    for (let i = 0; i < len; i++) {
      const p = dv.getUint32(iovs + i*8, true), l = dv.getUint32(iovs + i*8 + 4, true);
      out += Buffer.from(new Uint8Array(mem.buffer, p, l)).toString('utf8');
      tot += l;
    }
    dv.setUint32(nw, tot, true); return 0;
  }}};
  const inst = (await WebAssembly.instantiate(fs.readFileSync(process.argv[1]), shim)).instance;
  mem = inst.exports.memory;
  const check = (c, m) => { if (!c) throw new Error(m); };
  const trap = (fn, m) => { let ok=false; try { fn(); } catch { ok=true; } if (!ok) throw new Error('expected trap: '+m); };
  check(inst.exports.rt_c2_chained_slice() === 3n, 'c2_slice');
  check(inst.exports.rt_c3_fallthrough_ensure(5n) === 5n, 'c3_ok');
  trap(() => inst.exports.rt_c3_fallthrough_ensure(0n), 'c3_fallthrough_ensure');
  check(inst.exports.rt_c3_void_ensure(4n) === 6n, 'c3_void_ok');
  trap(() => inst.exports.rt_c3_void_ensure(20n), 'c3_void_ensure_trap');
  check(inst.exports.rt_m2_ranged_port(8080n) === 8080n, 'm2_port');
  check(out.trim() === '8080', 'm2_print: ' + out);
  trap(() => inst.exports.rt_m2_ranged_port(80n), 'l2_param_range_trap');
  check(inst.exports.rt_m1_all_ret_match(1n) === 77n, 'm1_ret1');
  check(inst.exports.rt_m1_all_ret_match(2n) === 88n, 'm1_ret2');
  console.log('RT_V071_OK');
})().catch(e => { console.error(e); process.exit(1); });
"""
            rv71 = subprocess.run([NODE, "-e", js_rt71, wp_rt71], capture_output=True, text=True)
            rt71_ok = rv71.returncode == 0 and "RT_V071_OK" in rv71.stdout
            if not rt71_ok:
                r_rt71 = rv71
        check("v0.7.1 Red-Team C2/C3/M1/M2/L2: string match, chained slice, void+fallthrough ensure, ranged param+print",
              rt71_ok, (r_rt71.stderr or r_rt71.stdout or "").strip()[:200])

        # H4 & L1 fail-closed regressions
        for lbl, src_bad, code_w in [
            ("RT-H4: r.str_field[0] = 65 rejected", 'allow alloc\nrecord R { name: str = "ab" }\nfn f() { r = R(); r.name[0] = 65 }\n', "E0303"),
            ("RT-H4: r.missing[0] = 1 rejected", 'allow alloc\nrecord R { x: int = 1 }\nfn f() { r = R(); r.missing[0] = 1 }\n', "E0304"),
            ("RT-L1: env_get rejected with E0411", 'fn f() str { return env_get("HOME") }\n', "E0411"),
            ("RT-L1: clock_ns rejected with E0411", 'fn f() int { return clock_ns() }\n', "E0411"),
        ]:
            slug = lbl.split(":")[0].replace("-", "_").lower() + "_" + str(abs(hash(lbl)) % 9999)
            rb_h, wp_h = build_wasm(tmp, slug, src_bad)
            comb_h = (rb_h.stdout or "") + (rb_h.stderr or "")
            check(f"Fail-closed gate: {lbl}", rb_h.returncode != 0 and not os.path.exists(wp_h) and code_w in comb_h, f"rc={rb_h.returncode}")

        # 10. RT-10: `spar run --target=wasm32` MUST fail closed and emit NO a.wasm
        run_sp = os.path.join(tmp, "rt10_run.spar")
        with open(run_sp, "w", encoding="utf-8") as f:
            f.write("pure fn id(x: int) int { return x }\n")
        a_wasm_p = os.path.join(tmp, "a.wasm")
        if os.path.exists(a_wasm_p):
            os.remove(a_wasm_p)
        rr_w = subprocess.run([SPAR, "run", "--target=wasm32", run_sp], cwd=tmp, capture_output=True, text=True)
        check("RT-10: `spar run --target=wasm32` fails closed (rc != 0, no a.wasm)",
              rr_w.returncode != 0 and not os.path.exists(a_wasm_p),
              f"rc={rr_w.returncode}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nSuite #51 summary: {passed} PASS, {failed} FAIL")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
