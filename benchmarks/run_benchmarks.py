#!/usr/bin/env python3
"""Honest, reproducible baseline benchmark suite: Spar vs C (gcc), Node.js (V8), Python 3."""

import os
import resource
import statistics
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR_STAGE0 = os.path.join(ROOT, "bin", "spar")
SPAR1_SRC = os.path.join(ROOT, "stage1", "spar1.spar")


def run_timed(cmd, runs=3):
    times = []
    out = ""
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, text=True, check=True)
        t1 = time.perf_counter()
        times.append((t1 - t0) * 1000.0)
        out = r.stdout.strip()
    return statistics.median(times), out


def measure_rss_kb(cmd):
    r = subprocess.run(["/usr/bin/time", "-f", "%M", *cmd],
                       capture_output=True, text=True)
    # /usr/bin/time writes max RSS (KB) to stderr (last line)
    lines = [ln.strip() for ln in r.stderr.strip().splitlines() if ln.strip()]
    try:
        return int(lines[-1])
    except Exception:
        return -1


def main():
    with tempfile.TemporaryDirectory(prefix="sparbench_") as td:
        # Build fresh self-hosted SparLang compiler from source using zero-C bin/spar
        spar_self = os.path.join(ROOT, "bin", "spar")
        spar2_bin = os.path.join(td, "spar2")
        subprocess.run([spar_self, "build", SPAR1_SRC, "-o", spar2_bin], check=True, capture_output=True)

        # ------------------------------------------------------------------
        # 1. Hello World: Binary Size, Compile Time, Cold-Start & Peak RSS
        # ------------------------------------------------------------------
        spar_hello_src = os.path.join(td, "hello.spar")
        with open(spar_hello_src, "w") as f:
            f.write('allow stdout\nrun {\n    print("hello")\n}\n')
        c_hello_src = os.path.join(td, "hello.c")
        with open(c_hello_src, "w") as f:
            f.write('#include <stdio.h>\nint main(void){puts("hello");return 0;}\n')
        py_hello_src = os.path.join(td, "hello.py")
        with open(py_hello_src, "w") as f:
            f.write('print("hello")\n')
        js_hello_src = os.path.join(td, "hello.js")
        with open(js_hello_src, "w") as f:
            f.write('console.log("hello");\n')

        spar0_hello = os.path.join(td, "hello_spar0")
        spar2_hello = os.path.join(td, "hello_spar2")
        c_dyn_hello = os.path.join(td, "hello_c_dyn")
        c_sta_hello = os.path.join(td, "hello_c_static")

        t_spar0_c, _ = run_timed([SPAR_STAGE0, "build", spar_hello_src, "-o", spar0_hello], runs=5)
        t_spar2_c, _ = run_timed([spar2_bin, spar_hello_src, "-o", spar2_hello], runs=5)
        t_gcc_c, _ = run_timed(["gcc", "-O2", c_hello_src, "-o", c_dyn_hello], runs=5)
        subprocess.run(["gcc", "-O2", "-static", c_hello_src, "-o", c_sta_hello], check=True)

        print("=== 1. Storage Efficiency, Compile Speed, Cold-Start & RSS (Hello World) ===")
        print(f"{'Target':<24} {'Binary':>10} {'Compile':>10} {'ColdStart':>11} {'Peak RSS':>10}")
        rows = [
            ("Spar (stage0)",       os.path.getsize(spar0_hello), t_spar0_c, [spar0_hello]),
            ("Spar (spar self)",  os.path.getsize(spar2_hello), t_spar2_c, [spar2_hello]),
            ("C gcc -O2 (dynamic)",  os.path.getsize(c_dyn_hello), t_gcc_c, [c_dyn_hello]),
            ("C gcc -O2 (static)",   os.path.getsize(c_sta_hello), t_gcc_c, [c_sta_hello]),
            ("Node.js v22",          0, 0.0, ["node", js_hello_src]),
            ("Python 3.12",          0, 0.0, ["python3", py_hello_src]),
        ]
        for label, sz, ct, cmd in rows:
            cs, _ = run_timed(cmd, runs=25)
            rss = measure_rss_kb(cmd)
            sz_s = f"{sz:,} B" if sz else "runtime"
            ct_s = f"{ct:.2f} ms" if ct else "n/a"
            rss_s = f"{rss:,} KB" if rss >= 0 else "n/a"
            print(f"{label:<24} {sz_s:>10} {ct_s:>10} {cs:>8.2f} ms {rss_s:>10}")

        # ------------------------------------------------------------------
        # 2. Bench A: Recursive fib(34) (~18.4M calls)
        # ------------------------------------------------------------------
        spar_fib_src = os.path.join(td, "fib.spar")
        with open(spar_fib_src, "w") as f:
            f.write("""allow stdout
pure fn fib(n: int) int {
    if n <= 1 { return n }
    return fib(n - 1) + fib(n - 2)
}
run {
    print("{fib(34)}")
}
""")
        c_fib_src = os.path.join(td, "fib.c")
        with open(c_fib_src, "w") as f:
            f.write("""#include <stdio.h>
#include <stdint.h>
int64_t fib(int64_t n) { return n <= 1 ? n : fib(n-1) + fib(n-2); }
int main(void) { printf("%lld\\n", (long long)fib(34)); return 0; }
""")
        js_fib_src = os.path.join(td, "fib.js")
        with open(js_fib_src, "w") as f:
            f.write("function fib(n){return n<=1?n:fib(n-1)+fib(n-2);} console.log(fib(34));\n")
        py_fib_src = os.path.join(td, "fib.py")
        with open(py_fib_src, "w") as f:
            f.write("def fib(n):\n    return n if n <= 1 else fib(n-1) + fib(n-2)\nprint(fib(34))\n")

        b_fib_n0 = os.path.join(td, "fib_n0")
        b_fib_n2 = os.path.join(td, "fib_n2")
        b_fib_c0 = os.path.join(td, "fib_c0")
        b_fib_c2 = os.path.join(td, "fib_c2")
        subprocess.run([SPAR_STAGE0, "build", spar_fib_src, "-o", b_fib_n0], check=True, capture_output=True)
        subprocess.run([spar2_bin, spar_fib_src, "-o", b_fib_n2], check=True, capture_output=True)
        subprocess.run(["gcc", "-O0", c_fib_src, "-o", b_fib_c0], check=True)
        subprocess.run(["gcc", "-O2", c_fib_src, "-o", b_fib_c2], check=True)

        print("\n=== 2. Bench A: Recursive fib(34) (5,702,887) ===")
        for label, cmd in [
            ("C gcc -O2",           [b_fib_c2]),
            ("C gcc -O0",           [b_fib_c0]),
            ("Node.js v22 (V8)",    ["node", js_fib_src]),
            ("Spar (stage0)",      [b_fib_n0]),
            ("Spar (spar self)", [b_fib_n2]),
            ("Python 3.12",         ["python3", py_fib_src]),
        ]:
            ms, out = run_timed(cmd, runs=3)
            assert out == "5702887", f"{label} wrong output: {out}"
            print(f"  {label:<22} {ms:>9.2f} ms")

        # ------------------------------------------------------------------
        # 3. Bench B: Tight Integer Loop (sum 0..50,000,000)
        # ------------------------------------------------------------------
        spar_loop_src = os.path.join(td, "loop.spar")
        with open(spar_loop_src, "w") as f:
            f.write("""allow stdout
run {
    s = 0
    for i in 0..50000000 {
        s = s +% i
    }
    print("{s}")
}
""")
        c_loop_src = os.path.join(td, "loop.c")
        with open(c_loop_src, "w") as f:
            f.write("""#include <stdio.h>
#include <stdint.h>
int main(void) {
    volatile int64_t n = 50000000;
    int64_t s = 0;
    for (int64_t i = 0; i < n; i++) s += i;
    printf("%lld\\n", (long long)s);
    return 0;
}
""")
        js_loop_src = os.path.join(td, "loop.js")
        with open(js_loop_src, "w") as f:
            f.write("let s=0; for(let i=0;i<50000000;i++) s+=i; console.log(s);\n")
        py_loop_src = os.path.join(td, "loop.py")
        with open(py_loop_src, "w") as f:
            f.write("s=0\nfor i in range(50000000):\n    s+=i\nprint(s)\n")

        b_lp_n0 = os.path.join(td, "lp_n0")
        b_lp_n2 = os.path.join(td, "lp_n2")
        b_lp_c0 = os.path.join(td, "lp_c0")
        b_lp_c2 = os.path.join(td, "lp_c2")
        subprocess.run([SPAR_STAGE0, "build", spar_loop_src, "-o", b_lp_n0], check=True, capture_output=True)
        subprocess.run([spar2_bin, spar_loop_src, "-o", b_lp_n2], check=True, capture_output=True)
        subprocess.run(["gcc", "-O0", c_loop_src, "-o", b_lp_c0], check=True)
        subprocess.run(["gcc", "-O2", c_loop_src, "-o", b_lp_c2], check=True)

        print("\n=== 3. Bench B: Tight Integer Loop (50,000,000 iterations) ===")
        for label, cmd in [
            ("C gcc -O2",           [b_lp_c2]),
            ("C gcc -O0",           [b_lp_c0]),
            ("Node.js v22 (V8)",    ["node", js_loop_src]),
            ("Spar (stage0)",      [b_lp_n0]),
            ("Spar (spar self)", [b_lp_n2]),
            ("Python 3.12",         ["python3", py_loop_src]),
        ]:
            ms, out = run_timed(cmd, runs=3)
            assert out == "1249999975000000", f"{label} wrong output: {out}"
            print(f"  {label:<22} {ms:>9.2f} ms")

        # ------------------------------------------------------------------
        # 4. Bench C: Fair Contiguous Array Scan (10M ints x 20 real passes = 1.6 GB RAM!)
        # ------------------------------------------------------------------
        spar_arr_src = os.path.join(td, "arr.spar")
        with open(spar_arr_src, "w") as f:
            f.write("""allow stdout
allow alloc
pure fn sum_all(xs: [int]) int {
    s = 0
    for i in 0..len(xs) {
        s = s +% xs[i]
    }
    return s
}
run {
    n = 10000000
    xs = ints_new(n)
    for i in 0..n {
        ints_set(xs, i, i & 255)
    }
    tot = 0
    for r in 0..20 {
        ints_set(xs, 0, r)
        tot = tot +% sum_all(xs)
    }
    print("{tot}")
}
""")
        spar_arr_par_src = os.path.join(td, "arr_par.spar")
        with open(spar_arr_par_src, "w") as f:
            f.write("""allow stdout
allow alloc
run {
    n = 10000000
    xs = ints_new(n)
    for i in 0..n {
        ints_set(xs, i, i & 255)
    }
    tot = 0
    for r in 0..20 {
        ints_set(xs, 0, r)
        tot = tot +% sum(xs)
    }
    print("{tot}")
}
""")
        c_arr_src = os.path.join(td, "arr.c")
        with open(c_arr_src, "w") as f:
            f.write("""#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
__attribute__((noinline)) int64_t sum_all(const int64_t *xs, int64_t n) {
    int64_t s = 0;
    for (int64_t i = 0; i < n; i++) s += xs[i];
    return s;
}
int main(void) {
    int64_t n = 10000000;
    int64_t *xs = calloc(n, sizeof(int64_t));
    for (int64_t i = 0; i < n; i++) xs[i] = i & 255;
    int64_t tot = 0;
    for (int r = 0; r < 20; r++) {
        xs[0] = r;
        tot += sum_all(xs, n);
    }
    printf("%lld\\n", (long long)tot);
    return 0;
}
""")
        js_arr_src = os.path.join(td, "arr.js")
        with open(js_arr_src, "w") as f:
            f.write("""const n=10000000; const xs=new Float64Array(n);
for(let i=0;i<n;i++) xs[i]=i&255;
let tot=0;
for(let r=0;r<20;r++){xs[0]=r;let s=0;for(let i=0;i<n;i++)s+=xs[i];tot+=s;}
console.log(tot);
""")
        py_arr_src = os.path.join(td, "arr.py")
        with open(py_arr_src, "w") as f:
            f.write("""n=10000000
xs=[i & 255 for i in range(n)]
tot=0
for r in range(20):
    xs[0] = r
    tot += sum(xs)
print(tot)
""")

        b_ar_n0 = os.path.join(td, "ar_n0")
        b_ar_n0_par = os.path.join(td, "ar_n0_par")
        b_ar_n2_par = os.path.join(td, "ar_n2_par")
        b_ar_c0 = os.path.join(td, "ar_c0")
        b_ar_c2 = os.path.join(td, "ar_c2")
        subprocess.run([SPAR_STAGE0, "build", spar_arr_src, "-o", b_ar_n0], check=True, capture_output=True)
        subprocess.run([SPAR_STAGE0, "build", spar_arr_par_src, "-o", b_ar_n0_par], check=True, capture_output=True)
        subprocess.run([spar2_bin, spar_arr_par_src, "-o", b_ar_n2_par], check=True, capture_output=True)
        subprocess.run(["gcc", "-O0", c_arr_src, "-o", b_ar_c0], check=True)
        subprocess.run(["gcc", "-O2", c_arr_src, "-o", b_ar_c2], check=True)

        print("\n=== 4. Bench C: Contiguous Array Scan (10M ints x 20 real passes = 1.6 GB) ===")
        for label, cmd in [
            ("Spar (stage0) NEON+MC", [b_ar_n0_par]),
            ("Spar (spar) NEON+MC", [b_ar_n2_par]),
            ("C gcc -O2",              [b_ar_c2]),
            ("Spar scalar (stage0)",  [b_ar_n0]),
            ("C gcc -O0",              [b_ar_c0]),
            ("Node.js v22 (V8)",       ["node", js_arr_src]),
            ("Python 3.12",            ["python3", py_arr_src]),
        ]:
            ms, out = run_timed(cmd, runs=3)
            rss = measure_rss_kb(cmd)
            assert out == "25499836350", f"{label} wrong output: {out}"
            print(f"  {label:<22} {ms:>9.2f} ms   (Peak RSS: {rss:,} KB)")

        # ------------------------------------------------------------------
        # 5. Bench D: Hash Map Workload (100k inserts + 200k lookups + 50k deletes)
        # ------------------------------------------------------------------
        spar_map_src = os.path.join(td, "hashmap.spar")
        with open(spar_map_src, "w") as f:
            f.write("""allow stdout
allow alloc
run {
    m: {int: int} = {}
    for i in 0..100000 {
        k = ((i * 7919) ^ 370085) & 16777215
        m[k] = (i * 3) + 1
    }
    acc = 0
    for i in 0..100000 {
        k = ((i * 7919) ^ 370085) & 16777215
        v = m[k] or 0
        acc = acc +% v
    }
    del_cnt = 0
    for i in 0..50000 {
        k = (((i * 2) * 7919) ^ 370085) & 16777215
        if map_delete(m, k) {
            del_cnt = del_cnt + 1
        }
    }
    for i in 0..100000 {
        k = (((i + 50000) * 7919) ^ 370085) & 16777215
        v = m[k] or -1
        acc = acc +% v
    }
    print("{acc}:{len(m)}:{del_cnt}")
}
""")
        c_map_src = os.path.join(td, "hashmap.c")
        with open(c_map_src, "w") as f:
            f.write("""#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct {
    int64_t key;
    int64_t val;
    uint8_t state; /* 0 = empty, 1 = occupied, 2 = tombstone */
} Entry;

typedef struct {
    Entry *entries;
    size_t cap;
    size_t len;
    size_t used;
} HashMap;

static inline uint64_t hash_i64(int64_t k) {
    uint64_t x = (uint64_t)k;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

static void hm_init(HashMap *m, size_t cap) {
    m->entries = (Entry *)calloc(cap, sizeof(Entry));
    m->cap = cap;
    m->len = 0;
    m->used = 0;
}

static void hm_rehash(HashMap *m, size_t new_cap) {
    Entry *old = m->entries;
    size_t old_cap = m->cap;
    m->entries = (Entry *)calloc(new_cap, sizeof(Entry));
    m->cap = new_cap;
    m->len = 0;
    m->used = 0;
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < old_cap; i++) {
        if (old[i].state == 1) {
            size_t idx = (size_t)hash_i64(old[i].key) & mask;
            while (m->entries[idx].state == 1) idx = (idx + 1) & mask;
            m->entries[idx].key = old[i].key;
            m->entries[idx].val = old[i].val;
            m->entries[idx].state = 1;
            m->len++;
            m->used++;
        }
    }
    free(old);
}

static void hm_put(HashMap *m, int64_t key, int64_t val) {
    if ((m->used + 1) * 10 >= m->cap * 7) {
        hm_rehash(m, m->cap * 2);
    }
    size_t mask = m->cap - 1;
    size_t idx = (size_t)hash_i64(key) & mask;
    size_t first_tomb = (size_t)-1;
    for (;;) {
        uint8_t st = m->entries[idx].state;
        if (st == 0) {
            size_t dst = (first_tomb != (size_t)-1) ? first_tomb : idx;
            m->entries[dst].key = key;
            m->entries[dst].val = val;
            m->entries[dst].state = 1;
            m->len++;
            if (first_tomb == (size_t)-1) m->used++;
            return;
        } else if (st == 1 && m->entries[idx].key == key) {
            m->entries[idx].val = val;
            return;
        } else if (st == 2 && first_tomb == (size_t)-1) {
            first_tomb = idx;
        }
        idx = (idx + 1) & mask;
    }
}

static int hm_get(const HashMap *m, int64_t key, int64_t *out) {
    size_t mask = m->cap - 1;
    size_t idx = (size_t)hash_i64(key) & mask;
    for (;;) {
        uint8_t st = m->entries[idx].state;
        if (st == 0) return 0;
        if (st == 1 && m->entries[idx].key == key) {
            *out = m->entries[idx].val;
            return 1;
        }
        idx = (idx + 1) & mask;
    }
}

static int hm_del(HashMap *m, int64_t key) {
    size_t mask = m->cap - 1;
    size_t idx = (size_t)hash_i64(key) & mask;
    for (;;) {
        uint8_t st = m->entries[idx].state;
        if (st == 0) return 0;
        if (st == 1 && m->entries[idx].key == key) {
            m->entries[idx].state = 2;
            m->len--;
            return 1;
        }
        idx = (idx + 1) & mask;
    }
}

int main(void) {
    HashMap m;
    hm_init(&m, 16);
    for (int64_t i = 0; i < 100000; i++) {
        int64_t k = ((i * 7919) ^ 370085) & 16777215;
        hm_put(&m, k, (i * 3) + 1);
    }
    int64_t acc = 0;
    for (int64_t i = 0; i < 100000; i++) {
        int64_t k = ((i * 7919) ^ 370085) & 16777215;
        int64_t v = 0;
        if (hm_get(&m, k, &v)) acc += v;
    }
    int64_t del_cnt = 0;
    for (int64_t i = 0; i < 50000; i++) {
        int64_t k = (((i * 2) * 7919) ^ 370085) & 16777215;
        if (hm_del(&m, k)) del_cnt++;
    }
    for (int64_t i = 0; i < 100000; i++) {
        int64_t k = (((i + 50000) * 7919) ^ 370085) & 16777215;
        int64_t v = -1;
        if (hm_get(&m, k, &v)) acc += v;
        else acc += -1;
    }
    printf("%lld:%zu:%lld\\n", (long long)acc, m.len, (long long)del_cnt);
    free(m.entries);
    return 0;
}
""")
        js_map_src = os.path.join(td, "hashmap.js")
        with open(js_map_src, "w") as f:
            f.write("""const m = new Map();
for (let i = 0; i < 100000; i++) {
    const k = ((i * 7919) ^ 370085) & 16777215;
    m.set(k, (i * 3) + 1);
}
let acc = 0;
for (let i = 0; i < 100000; i++) {
    const k = ((i * 7919) ^ 370085) & 16777215;
    const v = m.get(k);
    acc += (v !== undefined ? v : 0);
}
let del_cnt = 0;
for (let i = 0; i < 50000; i++) {
    const k = (((i * 2) * 7919) ^ 370085) & 16777215;
    if (m.delete(k)) del_cnt++;
}
for (let i = 0; i < 100000; i++) {
    const k = (((i + 50000) * 7919) ^ 370085) & 16777215;
    const v = m.get(k);
    acc += (v !== undefined ? v : -1);
}
console.log(`${acc}:${m.size}:${del_cnt}`);
""")
        py_map_src = os.path.join(td, "hashmap.py")
        with open(py_map_src, "w") as f:
            f.write("""m = {}
for i in range(100000):
    k = ((i * 7919) ^ 370085) & 16777215
    m[k] = (i * 3) + 1
acc = 0
for i in range(100000):
    k = ((i * 7919) ^ 370085) & 16777215
    acc += m.get(k, 0)
del_cnt = 0
for i in range(50000):
    k = (((i * 2) * 7919) ^ 370085) & 16777215
    if k in m:
        del m[k]
        del_cnt += 1
for i in range(100000):
    k = (((i + 50000) * 7919) ^ 370085) & 16777215
    acc += m.get(k, -1)
print(f"{acc}:{len(m)}:{del_cnt}")
""")

        b_map_spar = os.path.join(td, "hashmap_spar")
        b_map_c2 = os.path.join(td, "hashmap_c2")
        subprocess.run([spar_self, "build", spar_map_src, "-o", b_map_spar], check=True, capture_output=True)
        subprocess.run(["gcc", "-O2", c_map_src, "-o", b_map_c2], check=True)

        print("\n=== 5. Bench D: Hash Map Workload (100k inserts + 200k lookups + 50k deletes) ===")
        for label, cmd in [
            ("C gcc -O2",              [b_map_c2]),
            ("Spar (bin/spar)",      [b_map_spar]),
            ("Node.js v22 (V8)",       ["node", js_map_src]),
            ("Python 3.12",            ["python3", py_map_src]),
        ]:
            ms, out = run_timed(cmd, runs=3)
            rss = measure_rss_kb(cmd)
            assert out == "20624900000:50000:50000", f"{label} wrong output: {out}"
            print(f"  {label:<22} {ms:>9.2f} ms   (Peak RSS: {rss:,} KB)")

        # ------------------------------------------------------------------
        # 6. Bench E: Multi-Core par_map Compute (1,000,000 ints mod_pow + sum)
        # ------------------------------------------------------------------
        spar_pm_src = os.path.join(td, "parmap.spar")
        with open(spar_pm_src, "w") as f:
            f.write("""allow stdout
allow alloc
pure fn mod_pow(x: int) int {
    base = (x % 65521) + 3
    exp = 65537
    res = 1
    for k in 0..17 {
        if (exp & 1) == 1 {
            res = (res * base) % 65521
        }
        base = (base * base) % 65521
        exp = exp >> 1
    }
    return res
}
run {
    n = 1000000
    xs = ints_new(n)
    for i in 0..n {
        ints_set(xs, i, i)
    }
    out = par_map(xs, mod_pow)
    s = sum(out)
    print("{s}")
}
""")
        c_pm_src = os.path.join(td, "parmap.c")
        with open(c_pm_src, "w") as f:
            f.write("""#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

static int64_t mod_pow(int64_t x) {
    int64_t base = (x % 65521) + 3;
    int64_t exp = 65537;
    int64_t res = 1;
    for (int k = 0; k < 17; k++) {
        if ((exp & 1) == 1) {
            res = (res * base) % 65521;
        }
        base = (base * base) % 65521;
        exp = exp >> 1;
    }
    return res;
}

int main(void) {
    volatile int64_t n_v = 1000000;
    int64_t n = n_v;
    int64_t *xs = (int64_t *)malloc(n * sizeof(int64_t));
    int64_t *out = (int64_t *)malloc(n * sizeof(int64_t));
    for (int64_t i = 0; i < n; i++) xs[i] = i;
    for (int64_t i = 0; i < n; i++) out[i] = mod_pow(xs[i]);
    int64_t s = 0;
    for (int64_t i = 0; i < n; i++) s += out[i];
    printf("%lld\\n", (long long)s);
    free(xs);
    free(out);
    return 0;
}
""")
        js_pm_src = os.path.join(td, "parmap.js")
        with open(js_pm_src, "w") as f:
            f.write("""function mod_pow(x) {
    let base = (x % 65521) + 3;
    let exp = 65537;
    let res = 1;
    for (let k = 0; k < 17; k++) {
        if ((exp & 1) === 1) {
            res = (res * base) % 65521;
        }
        base = (base * base) % 65521;
        exp = exp >> 1;
    }
    return res;
}
const n = 1000000;
const xs = new Int32Array(n);
const out = new Int32Array(n);
for (let i = 0; i < n; i++) xs[i] = i;
for (let i = 0; i < n; i++) out[i] = mod_pow(xs[i]);
let s = 0;
for (let i = 0; i < n; i++) s += out[i];
console.log(s);
""")
        py_pm_src = os.path.join(td, "parmap.py")
        with open(py_pm_src, "w") as f:
            f.write("""def mod_pow(x):
    base = (x % 65521) + 3
    exp = 65537
    res = 1
    for _ in range(17):
        if (exp & 1) == 1:
            res = (res * base) % 65521
        base = (base * base) % 65521
        exp >>= 1
    return res
xs = list(range(1000000))
out = [mod_pow(x) for x in xs]
print(sum(out))
""")

        b_pm_spar = os.path.join(td, "parmap_spar")
        b_pm_c2 = os.path.join(td, "parmap_c2")
        subprocess.run([spar_self, "build", spar_pm_src, "-o", b_pm_spar], check=True, capture_output=True)
        subprocess.run(["gcc", "-O2", c_pm_src, "-o", b_pm_c2], check=True)

        print("\n=== 6. Bench E: Multi-Core par_map Compute (1,000,000 ints mod_pow + sum) ===")
        for label, cmd in [
            ("Spar (bin/spar) MC",   [b_pm_spar]),
            ("C gcc -O2 (1-thread)",   [b_pm_c2]),
            ("Node.js v22 (V8)",       ["node", js_pm_src]),
            ("Python 3.12",            ["python3", py_pm_src]),
        ]:
            ms, out = run_timed(cmd, runs=3)
            rss = measure_rss_kb(cmd)
            assert out == "32759325706", f"{label} wrong output: {out}"
            print(f"  {label:<22} {ms:>9.2f} ms   (Peak RSS: {rss:,} KB)")

        # ------------------------------------------------------------------
        # 7. Bench F: Tagged Unions (choice/match) + Recoverable Errors (T ! Err) (2M iters)
        # ------------------------------------------------------------------
        spar_err_src = os.path.join(td, "choice_err.spar")
        with open(spar_err_src, "w") as f:
            f.write("""allow stdout
choice Op {
    Add(int)
    Mul(int)
    Skip
}
pure fn parse_op(i: int) int ! str {
    if (i % 5) == 0 {
        fail "bad"
    }
    return (i & 31) + 1
}
pure fn eval_op(op: Op, acc: int) int {
    match op {
        Add(v) { return acc +% v }
        Mul(v) { return (acc +% v) +% (v * 3) }
        Skip { return acc }
    }
    return acc
}
run {
    acc = 0
    for i in 0..2000000 {
        val = parse_op(i) or 0
        rem = i % 3
        op = Op.Skip
        if val > 0 {
            if rem == 0 {
                op = Add(val)
            } else {
                if rem == 1 {
                    op = Mul(val)
                }
            }
        }
        acc = eval_op(op, acc)
    }
    print("{acc}")
}
""")
        c_err_src = os.path.join(td, "choice_err.c")
        with open(c_err_src, "w") as f:
            f.write("""#include <stdio.h>
#include <stdint.h>

typedef enum { OP_ADD = 0, OP_MUL = 1, OP_SKIP = 2 } OpTag;
typedef struct {
    OpTag tag;
    int64_t val;
} Op;

static __attribute__((noinline)) int parse_op(int64_t i, int64_t *out, const char **err) {
    if ((i % 5) == 0) {
        *err = "bad";
        return 0;
    }
    *out = (i & 31) + 1;
    return 1;
}

static __attribute__((noinline)) int64_t eval_op(Op op, int64_t acc) {
    switch (op.tag) {
        case OP_ADD: return acc + op.val;
        case OP_MUL: return acc + op.val + (op.val * 3);
        case OP_SKIP: return acc;
    }
    return acc;
}

int main(void) {
    volatile int64_t n_v = 2000000;
    int64_t n = n_v;
    int64_t acc = 0;
    for (int64_t i = 0; i < n; i++) {
        int64_t val = 0;
        const char *err = NULL;
        if (!parse_op(i, &val, &err)) val = 0;
        int64_t rem = i % 3;
        Op op = { OP_SKIP, 0 };
        if (val > 0) {
            if (rem == 0) { op.tag = OP_ADD; op.val = val; }
            else if (rem == 1) { op.tag = OP_MUL; op.val = val; }
        }
        acc = eval_op(op, acc);
    }
    printf("%lld\\n", (long long)acc);
    return 0;
}
""")
        js_err_src = os.path.join(td, "choice_err.js")
        with open(js_err_src, "w") as f:
            f.write("""function parse_op(i) {
    if ((i % 5) === 0) {
        throw new Error("bad");
    }
    return (i & 31) + 1;
}
function eval_op(op, acc) {
    switch (op.tag) {
        case 0: return acc + op.val;
        case 1: return acc + op.val + (op.val * 3);
        default: return acc;
    }
}
let acc = 0;
for (let i = 0; i < 2000000; i++) {
    let val = 0;
    try {
        val = parse_op(i);
    } catch (e) {
        val = 0;
    }
    const rem = i % 3;
    let op = { tag: 2, val: 0 };
    if (val > 0) {
        if (rem === 0) op = { tag: 0, val };
        else if (rem === 1) op = { tag: 1, val };
    }
    acc = eval_op(op, acc);
}
console.log(acc);
""")
        py_err_src = os.path.join(td, "choice_err.py")
        with open(py_err_src, "w") as f:
            f.write("""def parse_op(i):
    if (i % 5) == 0:
        raise ValueError("bad")
    return (i & 31) + 1

def eval_op(op, acc):
    tag = op[0]
    if tag == 0:
        return acc + op[1]
    elif tag == 1:
        v = op[1]
        return acc + v + (v * 3)
    return acc

acc = 0
for i in range(2000000):
    try:
        val = parse_op(i)
    except ValueError:
        val = 0
    rem = i % 3
    if val > 0:
        if rem == 0:
            op = (0, val)
        elif rem == 1:
            op = (1, val)
        else:
            op = (2, 0)
    else:
        op = (2, 0)
    acc = eval_op(op, acc)
print(acc)
""")

        b_err_spar = os.path.join(td, "choice_err_spar")
        b_err_c2 = os.path.join(td, "choice_err_c2")
        subprocess.run([spar_self, "build", spar_err_src, "-o", b_err_spar], check=True, capture_output=True)
        subprocess.run(["gcc", "-O2", c_err_src, "-o", b_err_c2], check=True)

        print("\n=== 7. Bench F: Tagged Unions (choice/match) + Recoverable Errors (2,000,000 iters) ===")
        for label, cmd in [
            ("C gcc -O2",              [b_err_c2]),
            ("Spar (bin/spar)",      [b_err_spar]),
            ("Python 3.12",            ["python3", py_err_src]),
            ("Node.js v22 (V8)",       ["node", js_err_src]),
        ]:
            ms, out = run_timed(cmd, runs=3)
            rss = measure_rss_kb(cmd)
            assert out == "44000057", f"{label} wrong output: {out}"
            print(f"  {label:<22} {ms:>9.2f} ms   (Peak RSS: {rss:,} KB)")

        # ------------------------------------------------------------------
        # 8. Bench G: String Processing Pipeline (20,000 structured CSV records)
        # ------------------------------------------------------------------
        spar_str_src = os.path.join(td, "csv_pipe.spar")
        with open(spar_str_src, "w") as f:
            f.write("""allow stdout
allow alloc
run {
    rows = [
        "  alice,engineering,1042,active  ",
        "  bob,operations,2089,paused  ",
        "  carol,security,3150,active  ",
        "  dave,platform,invalid,idle  ",
        "  erin,analytics,4211,active  ",
        "  frank,infra,5309,paused  ",
        "  grace,kernel,6420,active  ",
        "  heidi,compiler,nope,idle  "
    ]
    acc = 0
    for i in 0..20000 {
        line = rows[i & 7]
        t = str_trim(line)
        parts = str_split(t, ",")
        tag = parts[0][0..3] + ":" + parts[1][0..4]
        val = str_to_int(parts[2]) or 0
        bonus = 0
        if tag == "ali:engi" or tag == "gra:kern" {
            bonus = 1
        }
        acc = acc +% val +% len(tag) +% len(parts[3]) +% bonus
    }
    print("{acc}")
}
""")
        c_str_src = os.path.join(td, "csv_pipe.c")
        with open(c_str_src, "w") as f:
            f.write("""#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static __attribute__((noinline)) int64_t process_row(const char *raw) {
    const char *s = raw;
    while (*s == ' ' || *s == '\\t' || *s == '\\r' || *s == '\\n') s++;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\\t' || s[len - 1] == '\\r' || s[len - 1] == '\\n')) len--;

    char *trimmed = (char *)malloc(len + 1);
    memcpy(trimmed, s, len);
    trimmed[len] = '\\0';

    const char *fields[4];
    size_t flens[4];
    const char *p = trimmed;
    for (int f = 0; f < 4; f++) {
        fields[f] = p;
        const char *comma = strchr(p, ',');
        if (comma) {
            flens[f] = (size_t)(comma - p);
            p = comma + 1;
        } else {
            flens[f] = strlen(p);
            p += flens[f];
        }
    }

    size_t l0 = flens[0] < 3 ? flens[0] : 3;
    size_t l1 = flens[1] < 4 ? flens[1] : 4;
    size_t tag_len = l0 + 1 + l1;
    char *tag = (char *)malloc(tag_len + 1);
    memcpy(tag, fields[0], l0);
    tag[l0] = ':';
    memcpy(tag + l0 + 1, fields[1], l1);
    tag[tag_len] = '\\0';

    char numbuf[64];
    size_t nl = flens[2] < 63 ? flens[2] : 63;
    memcpy(numbuf, fields[2], nl);
    numbuf[nl] = '\\0';
    char *endp = NULL;
    long long parsed = strtoll(numbuf, &endp, 10);
    int64_t val = (nl > 0 && endp == numbuf + nl) ? (int64_t)parsed : 0;

    int64_t bonus = (strcmp(tag, "ali:engi") == 0 || strcmp(tag, "gra:kern") == 0) ? 1 : 0;
    int64_t res = val + (int64_t)tag_len + (int64_t)flens[3] + bonus;
    free(tag);
    free(trimmed);
    return res;
}

int main(void) {
    const char *rows[8] = {
        "  alice,engineering,1042,active  ",
        "  bob,operations,2089,paused  ",
        "  carol,security,3150,active  ",
        "  dave,platform,invalid,idle  ",
        "  erin,analytics,4211,active  ",
        "  frank,infra,5309,paused  ",
        "  grace,kernel,6420,active  ",
        "  heidi,compiler,nope,idle  "
    };
    volatile int64_t n_v = 20000;
    int64_t n = n_v;
    int64_t acc = 0;
    for (int64_t i = 0; i < n; i++) {
        acc += process_row(rows[i & 7]);
    }
    printf("%lld\\n", (long long)acc);
    return 0;
}
""")
        js_str_src = os.path.join(td, "csv_pipe.js")
        with open(js_str_src, "w") as f:
            f.write("""const rows = [
    "  alice,engineering,1042,active  ",
    "  bob,operations,2089,paused  ",
    "  carol,security,3150,active  ",
    "  dave,platform,invalid,idle  ",
    "  erin,analytics,4211,active  ",
    "  frank,infra,5309,paused  ",
    "  grace,kernel,6420,active  ",
    "  heidi,compiler,nope,idle  "
];
let acc = 0;
for (let i = 0; i < 20000; i++) {
    const t = rows[i & 7].trim();
    const parts = t.split(",");
    const tag = parts[0].slice(0, 3) + ":" + parts[1].slice(0, 4);
    const n = Number(parts[2]);
    const val = Number.isInteger(n) ? n : 0;
    const bonus = (tag === "ali:engi" || tag === "gra:kern") ? 1 : 0;
    acc += val + tag.length + parts[3].length + bonus;
}
console.log(acc);
""")
        py_str_src = os.path.join(td, "csv_pipe.py")
        with open(py_str_src, "w") as f:
            f.write("""rows = [
    "  alice,engineering,1042,active  ",
    "  bob,operations,2089,paused  ",
    "  carol,security,3150,active  ",
    "  dave,platform,invalid,idle  ",
    "  erin,analytics,4211,active  ",
    "  frank,infra,5309,paused  ",
    "  grace,kernel,6420,active  ",
    "  heidi,compiler,nope,idle  ",
]
acc = 0
for i in range(20000):
    t = rows[i & 7].strip()
    parts = t.split(",")
    tag = parts[0][:3] + ":" + parts[1][:4]
    try:
        val = int(parts[2])
    except ValueError:
        val = 0
    bonus = 1 if (tag == "ali:engi" or tag == "gra:kern") else 0
    acc += val + len(tag) + len(parts[3]) + bonus
print(acc)
""")

        b_str_spar = os.path.join(td, "csv_pipe_spar")
        b_str_c2 = os.path.join(td, "csv_pipe_c2")
        subprocess.run([spar_self, "build", spar_str_src, "-o", b_str_spar], check=True, capture_output=True)
        subprocess.run(["gcc", "-O2", c_str_src, "-o", b_str_c2], check=True)

        print("\n=== 8. Bench G: String Processing Pipeline (20,000 structured CSV records) ===")
        for label, cmd in [
            ("C gcc -O2",              [b_str_c2]),
            ("Node.js v22 (V8)",       ["node", js_str_src]),
            ("Python 3.12",            ["python3", py_str_src]),
            ("Spar (bin/spar)",      [b_str_spar]),
        ]:
            ms, out = run_timed(cmd, runs=3)
            rss = measure_rss_kb(cmd)
            assert out == "55827500", f"{label} wrong output: {out}"
            print(f"  {label:<22} {ms:>9.2f} ms   (Peak RSS: {rss:,} KB)")

        # ------------------------------------------------------------------
        # 9. Bench H: 256x256 f64 Matrix Multiplication (A @ B, 5 passes)
        # ------------------------------------------------------------------
        spar_mm_src = os.path.join(td, "matmul.spar")
        with open(spar_mm_src, "w") as f:
            f.write("""allow stdout
allow alloc

run {
    a = tensor_fill(256, 256, 1.5)
    b = tensor_fill(256, 256, 2.0)
    total = 0.0
    for p in 0..5 {
        c = a @ b
        total = total + tensor_get(c, 0, 0)
        tensor_free(c)
    }
    tensor_free(a)
    tensor_free(b)
    print(total as int)
}
""")
        c_mm_src = os.path.join(td, "matmul.c")
        with open(c_mm_src, "w") as f:
            f.write("""#include <stdio.h>
#include <stdlib.h>
int main(void) {
    const int N = 256;
    double *a = (double*)malloc(N * N * sizeof(double));
    double *b = (double*)malloc(N * N * sizeof(double));
    double *c = (double*)malloc(N * N * sizeof(double));
    for (int i = 0; i < N * N; i++) { a[i] = 1.5; b[i] = 2.0; }
    double total = 0.0;
    for (int p = 0; p < 5; p++) {
        for (int i = 0; i < N * N; i++) c[i] = 0.0;
        for (int i = 0; i < N; i++) {
            for (int k = 0; k < N; k++) {
                double aik = a[i * N + k];
                for (int j = 0; j < N; j++) c[i * N + j] += aik * b[k * N + j];
            }
        }
        total += c[0];
    }
    printf("%lld\\n", (long long)total);
    free(a); free(b); free(c);
    return 0;
}
""")
        js_mm_src = os.path.join(td, "matmul.js")
        with open(js_mm_src, "w") as f:
            f.write("""const N = 256;
const a = new Float64Array(N * N).fill(1.5);
const b = new Float64Array(N * N).fill(2.0);
const c = new Float64Array(N * N);
let total = 0.0;
for (let p = 0; p < 5; p++) {
    c.fill(0.0);
    for (let i = 0; i < N; i++) {
        for (let k = 0; k < N; k++) {
            const aik = a[i * N + k];
            const rowC = i * N;
            const rowB = k * N;
            for (let j = 0; j < N; j++) c[rowC + j] += aik * b[rowB + j];
        }
    }
    total += c[0];
}
console.log(Math.trunc(total));
""")
        py_mm_src = os.path.join(td, "matmul.py")
        with open(py_mm_src, "w") as f:
            f.write("""N = 256
a = [[1.5] * N for _ in range(N)]
b = [[2.0] * N for _ in range(N)]
total = 0.0
for _ in range(5):
    c = [[0.0] * N for _ in range(N)]
    for i in range(N):
        ai = a[i]
        ci = c[i]
        for k in range(N):
            aik = ai[k]
            bk = b[k]
            for j in range(N):
                ci[j] += aik * bk[j]
    total += c[0][0]
print(int(total))
""")
        b_mm_spar = os.path.join(td, "matmul_spar")
        b_mm_c2 = os.path.join(td, "matmul_c2")
        subprocess.run([spar_self, "build", spar_mm_src, "-o", b_mm_spar], check=True, capture_output=True)
        subprocess.run(["gcc", "-O2", c_mm_src, "-o", b_mm_c2], check=True)

        print("\n=== 9. Bench H: 256x256 f64 Tensor Matmul (A @ B, 5 passes) ===")
        for label, cmd, nruns in [
            ("Spar (bin/spar) NEON+MC", [b_mm_spar], 5),
            ("C gcc -O2 (i-k-j 1T)",    [b_mm_c2], 3),
            ("Node.js v22 (V8)",        ["node", js_mm_src], 3),
            ("Python 3.12",             ["python3", py_mm_src], 1),
        ]:
            ms, out = run_timed(cmd, runs=nruns)
            rss = measure_rss_kb(cmd)
            assert out == "3840", f"{label} wrong output: {out}"
            print(f"  {label:<24} {ms:>9.2f} ms   (Peak RSS: {rss:,} KB)")

        # ------------------------------------------------------------------
        # 10. Bench I: Fused Tensor Vector Ops + O(1) CoW Clones (1M f64 x 5)
        # ------------------------------------------------------------------
        spar_tv_src = os.path.join(td, "tvec.spar")
        with open(spar_tv_src, "w") as f:
            f.write("""allow stdout
allow alloc

run {
    a = tensor_fill(1000, 1000, 1.5)
    # 500 O(1) zero-copy CoW clones + frees (value-semantics sharing of 8 MB buffer)
    for k in 0..500 {
        c = tensor_clone(a)
        tensor_free(c)
    }
    acc = 0.0
    for p in 0..5 {
        y = tensor_scale_add(a, 2.0, 1.0)
        acc = acc + tensor_dot(a, y)
        tensor_free(y)
    }
    tensor_free(a)
    print(acc as int)
}
""")
        c_tv_src = os.path.join(td, "tvec.c")
        with open(c_tv_src, "w") as f:
            f.write("""#include <stdio.h>
#include <stdlib.h>
int main(void) {
    const long N = 1000000;
    double *a = (double*)malloc(N * sizeof(double));
    double *y = (double*)malloc(N * sizeof(double));
    for (long i = 0; i < N; i++) a[i] = 1.5;
    double acc = 0.0;
    for (int p = 0; p < 5; p++) {
        double dot = 0.0;
        for (long i = 0; i < N; i++) {
            y[i] = a[i] * 2.0 + 1.0;
            dot += a[i] * y[i];
        }
        acc += dot;
    }
    printf("%lld\\n", (long long)acc);
    free(a); free(y);
    return 0;
}
""")
        js_tv_src = os.path.join(td, "tvec.js")
        with open(js_tv_src, "w") as f:
            f.write("""const N = 1000000;
const a = new Float64Array(N).fill(1.5);
const y = new Float64Array(N);
let acc = 0.0;
for (let p = 0; p < 5; p++) {
    let dot = 0.0;
    for (let i = 0; i < N; i++) {
        y[i] = a[i] * 2.0 + 1.0;
        dot += a[i] * y[i];
    }
    acc += dot;
}
console.log(Math.trunc(acc));
""")
        py_tv_src = os.path.join(td, "tvec.py")
        with open(py_tv_src, "w") as f:
            f.write("""N = 1000000
a = [1.5] * N
acc = 0.0
for _ in range(5):
    dot = 0.0
    for v in a:
        y = v * 2.0 + 1.0
        dot += v * y
    acc += dot
print(int(acc))
""")
        b_tv_spar = os.path.join(td, "tvec_spar")
        b_tv_c2 = os.path.join(td, "tvec_c2")
        subprocess.run([spar_self, "build", spar_tv_src, "-o", b_tv_spar], check=True, capture_output=True)
        subprocess.run(["gcc", "-O2", c_tv_src, "-o", b_tv_c2], check=True)

        print("\n=== 10. Bench I: Fused Tensor Vector Ops + 500x CoW Clones (1M f64 x 5) ===")
        for label, cmd, nruns in [
            ("Spar (bin/spar) NEON+CoW", [b_tv_spar], 5),
            ("C gcc -O2",                [b_tv_c2], 5),
            ("Node.js v22 (V8)",         ["node", js_tv_src], 3),
            ("Python 3.12",              ["python3", py_tv_src], 1),
        ]:
            ms, out = run_timed(cmd, runs=nruns)
            rss = measure_rss_kb(cmd)
            assert out == "30000000", f"{label} wrong output: {out}"
            print(f"  {label:<24} {ms:>9.2f} ms   (Peak RSS: {rss:,} KB)")

        # ------------------------------------------------------------------
        # 11. Bench J: Columnar Arrow Validity Bitmap Filter & Quarantine (20k rows)
        # ------------------------------------------------------------------
        # Build a 20,000-row CSV (80% valid, 10% NULL, 10% corrupt/out-of-range)
        csv_path = os.path.join(td, "bench_table.csv")
        csv_rows = ["dept,score"]
        for i in range(20000):
            m = i % 10
            dept = ["eng", "ml", "sec", "ops"][i & 3]
            if m == 0:
                csv_rows.append(f"{dept},NULL")
            elif m == 9:
                csv_rows.append(f"{dept},bad_val" if (i & 1) else f"{dept},999999")
            else:
                csv_rows.append(f"{dept},{(i * 7) % 1000}")
        with open(csv_path, "w") as f:
            f.write("\n".join(csv_rows) + "\n")

        spar_tbl_src = os.path.join(td, "table_bench.spar")
        with open(spar_tbl_src, "w") as f:
            f.write(f'''allow stdout
allow alloc
allow fs.read("{td}")
use std/table allow alloc

run {{
    raw = fs_read("{csv_path}")
    csv = str_slice(raw, 0, len(raw))
    q = CsvQuarantine(clean_keys: table_empty_strs(), clean_vals: table_empty_ints(), valid_bm: table_empty_ints(), bad_rows: table_empty_strs(), bad_reasons: table_empty_strs())
    q.ingest_kv_csv(csv, true, 0, 1000)
    fsum = table_filter_gt_sum(q.clean_vals, q.valid_bm, q.clean_rows, 500)
    print("{{fsum}}:{{q.clean_rows}}:{{q.quarantined_rows}}:{{q.null_cells}}")
}}
''')
        c_tbl_src = os.path.join(td, "table_bench.c")
        with open(c_tbl_src, "w") as f:
            f.write(f'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
int main(void) {{
    FILE *fp = fopen("{csv_path}", "r");
    char line[256];
    fgets(line, sizeof(line), fp); // header
    int64_t *vals = (int64_t*)malloc(20000 * sizeof(int64_t));
    uint64_t *bm = (uint64_t*)calloc((20000 + 63) / 64, sizeof(uint64_t));
    long clean = 0, bad = 0, nulls = 0;
    while (fgets(line, sizeof(line), fp)) {{
        char *nl = strchr(line, '\\n'); if (nl) *nl = 0;
        char *comma = strchr(line, ',');
        if (!comma) {{ bad++; continue; }}
        char *vs = comma + 1;
        if (strcmp(vs, "NULL") == 0 || *vs == 0) {{
            vals[clean] = 0; clean++; nulls++; continue;
        }}
        char *end = NULL;
        long v = strtol(vs, &end, 10);
        if (*end != 0 || v < 0 || v > 1000) {{ bad++; continue; }}
        vals[clean] = v;
        bm[clean >> 6] |= (1ULL << (clean & 63));
        clean++;
    }}
    fclose(fp);
    int64_t fsum = 0;
    for (long i = 0; i < clean; i++) {{
        if (((bm[i >> 6] >> (i & 63)) & 1ULL) && vals[i] > 500) fsum += vals[i];
    }}
    printf("%lld:%ld:%ld:%ld\\n", (long long)fsum, clean, bad, nulls);
    free(vals); free(bm);
    return 0;
}}
''')
        js_tbl_src = os.path.join(td, "table_bench.js")
        with open(js_tbl_src, "w") as f:
            f.write(f'''const fs = require("fs");
const lines = fs.readFileSync("{csv_path}", "utf8").split("\\n");
const vals = new Int32Array(20000);
const valid = new Uint8Array(20000);
let clean = 0, bad = 0, nulls = 0;
for (let i = 1; i < lines.length; i++) {{
    const l = lines[i];
    if (!l) continue;
    const c = l.indexOf(",");
    if (c < 0) {{ bad++; continue; }}
    const vs = l.slice(c + 1);
    if (vs === "NULL" || vs === "") {{ vals[clean] = 0; valid[clean] = 0; clean++; nulls++; continue; }}
    if (!/^-?\\d+$/.test(vs)) {{ bad++; continue; }}
    const v = parseInt(vs, 10);
    if (v < 0 || v > 1000) {{ bad++; continue; }}
    vals[clean] = v; valid[clean] = 1; clean++;
}}
let fsum = 0;
for (let i = 0; i < clean; i++) {{ if (valid[i] && vals[i] > 500) fsum += vals[i]; }}
console.log(`${{fsum}}:${{clean}}:${{bad}}:${{nulls}}`);
''')
        py_tbl_src = os.path.join(td, "table_bench.py")
        with open(py_tbl_src, "w") as f:
            f.write(f'''with open("{csv_path}") as f:
    lines = f.read().splitlines()[1:]
vals, valid = [], []
bad = nulls = 0
for l in lines:
    if "," not in l: bad += 1; continue
    _, vs = l.split(",", 1)
    if vs in ("", "NULL"):
        vals.append(0); valid.append(0); nulls += 1; continue
    try:
        v = int(vs)
    except ValueError:
        bad += 1; continue
    if v < 0 or v > 1000:
        bad += 1; continue
    vals.append(v); valid.append(1)
fsum = sum(v for v, ok in zip(vals, valid) if ok and v > 500)
print(f"{{fsum}}:{{len(vals)}}:{{bad}}:{{nulls}}")
''')
        b_tbl_spar = os.path.join(td, "table_spar")
        b_tbl_c2 = os.path.join(td, "table_c2")
        subprocess.run([spar_self, "build", "--sandbox", spar_tbl_src, "-o", b_tbl_spar], check=True, capture_output=True)
        subprocess.run(["gcc", "-O2", c_tbl_src, "-o", b_tbl_c2], check=True)

        print("\n=== 11. Bench J: Columnar Arrow Validity Bitmap + Quarantine CSV (20k rows) ===")
        tbl_ref = None
        for label, cmd in [
            ("Spar (std/table --sb)",  [b_tbl_spar]),
            ("C gcc -O2",              [b_tbl_c2]),
            ("Node.js v22 (V8)",       ["node", js_tbl_src]),
            ("Python 3.12",            ["python3", py_tbl_src]),
        ]:
            ms, out = run_timed(cmd, runs=3)
            rss = measure_rss_kb(cmd)
            if tbl_ref is None:
                tbl_ref = out
            assert out == tbl_ref, f"{label} mismatch: {out} != {tbl_ref}"
            print(f"  {label:<24} {ms:>9.2f} ms   (Peak RSS: {rss:,} KB)")

        # ------------------------------------------------------------------
        # 12. Bench K: Opt-In Zero-Copy C-ABI FFI Overhead (1,000,000 libm cos() calls)
        # ------------------------------------------------------------------
        spar_ffi_src = os.path.join(td, "ffi_bench.spar")
        with open(spar_ffi_src, "w") as f:
            f.write("""allow stdout
allow ffi("libm.so.6")
extern "libm.so.6" fn cos(x: float) float

run {
    acc = 0.0
    for i in 0..1000000 {
        acc = acc + cos(0.5)
    }
    print(acc as int)
}
""")
        c_ffi_src = os.path.join(td, "ffi_bench.c")
        with open(c_ffi_src, "w") as f:
            f.write("""#include <stdio.h>
#include <math.h>
int main(void) {
    volatile double x = 0.5;
    double acc = 0.0;
    for (int i = 0; i < 1000000; i++) acc += cos(x);
    printf("%lld\\n", (long long)acc);
    return 0;
}
""")
        js_ffi_src = os.path.join(td, "ffi_bench.js")
        with open(js_ffi_src, "w") as f:
            f.write("""let acc = 0.0;
for (let i = 0; i < 1000000; i++) acc += Math.cos(0.5);
console.log(Math.trunc(acc));
""")
        py_ffi_src = os.path.join(td, "ffi_bench.py")
        with open(py_ffi_src, "w") as f:
            f.write("""import math
acc = 0.0
cos = math.cos
for _ in range(1000000):
    acc += cos(0.5)
print(int(acc))
""")
        b_ffi_spar = os.path.join(td, "ffi_spar")
        b_ffi_c2 = os.path.join(td, "ffi_c2")
        subprocess.run([spar_self, "build", spar_ffi_src, "-o", b_ffi_spar], check=True, capture_output=True)
        subprocess.run(["gcc", "-O2", c_ffi_src, "-lm", "-o", b_ffi_c2], check=True)

        print("\n=== 12. Bench K: Opt-In Zero-Copy C-ABI FFI (1,000,000 libm cos() calls) ===")
        for label, cmd in [
            ("Spar (allow ffi GOT)",   [b_ffi_spar]),
            ("C gcc -O2 (-lm)",        [b_ffi_c2]),
            ("Node.js v22 (Math.cos)", ["node", js_ffi_src]),
            ("Python 3.12 (math.cos)", ["python3", py_ffi_src]),
        ]:
            ms, out = run_timed(cmd, runs=3)
            rss = measure_rss_kb(cmd)
            assert out == "877582", f"{label} wrong output: {out}"
            print(f"  {label:<24} {ms:>9.2f} ms   (Peak RSS: {rss:,} KB)")

        # ------------------------------------------------------------------
        # 13. Bench L: AI-Native Compiler Tooling Latency (M7 + M8 Commands)
        # ------------------------------------------------------------------
        print("\n=== 13. Bench L: Spar AI-Native Compiler Tooling Latency ===")
        srv_ex = os.path.join(ROOT, "examples", "sandboxed_http_service.spar")
        ai_ex = os.path.join(ROOT, "examples", "sandboxed_ai_agent.spar")
        alg_ex = os.path.join(ROOT, "examples", "algorithms.spar")
        prove_ex = os.path.join(td, "prove_bench.spar")
        with open(prove_ex, "w") as f:
            f.write("""pure fn apply_discount(price: int, pct: int) int {
    given price >= 0
    given pct >= 0
    given pct <= 100
    ensure it >= 0
    return price - ((price * pct) / 100)
}
run {}
""")
        # Prime cache for warm test --cached
        subprocess.run([spar_self, "test", "--cached", alg_ex], check=True, capture_output=True)
        for label, cmd in [
            ("spar doc --json (HTTP srv)",      [spar_self, "doc", "--json", srv_ex]),
            ("spar doc --schema --json (AI)",   [spar_self, "doc", "--schema", "--json", ai_ex]),
            ("spar query --deps --json (HTTP)", [spar_self, "query", "--deps", "compute_square", "--json", srv_ex]),
            ("spar test --cached (warm hit)",   [spar_self, "test", "--cached", alg_ex]),
            ("spar check --prove (388 probes)", [spar_self, "check", "--prove", "--diag=json", prove_ex]),
            ("spar fmt (HTTP srv)",             [spar_self, "fmt", srv_ex]),
        ]:
            ms, _ = run_timed(cmd, runs=5)
            print(f"  {label:<34} {ms:>7.2f} ms")

        # Measure spar repl per-turn AOT latency (20 turns)
        repl_in = "\n".join([f"{i} + {i}" for i in range(1, 21)] + [":quit", ""])
        t0 = time.perf_counter()
        rr = subprocess.run([spar_self, "repl", "-q"], input=repl_in, capture_output=True, text=True, check=True)
        t_repl = (time.perf_counter() - t0) * 1000.0
        assert "40\n" in rr.stdout
        print(f"  {'spar repl (AOT per-turn avg)':<34} {t_repl / 20.0:>7.2f} ms   (20 turns in {t_repl:.1f} ms)")


if __name__ == "__main__":
    main()
