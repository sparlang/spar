#!/usr/bin/env python3
"""
Spar Qualitative, Readability & Footgun-Resistance Benchmark Suite
==================================================================
Measures empirical, reproducible non-performance language metrics across
Spar, Python, Go, Rust, C (gcc -O2), and Node.js (JavaScript):

  1. Code Cleanliness & Readability on all 5 identical real workloads in
     benchmarks/site_bench/ (SLOC, Code Tokens, Ceremony/Sigil Density,
     Total Punctuation Density, Max Nesting Depth, Avg Line Length).
  2. Language Surface Area ("Fits in Your Head" metrics).
  3. LIVE 12-Case Footgun Prevention Matrix actually compiled & executed
     across all 6 real toolchains on this host (COMPILE / TRAP / SILENT).

Usage:
  python3 benchmarks/ergonomics/score_readability.py [--json-out=<path>]
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BENCH_DIR = os.path.join(ROOT, "benchmarks", "site_bench")
SPAR_BIN = os.path.join(ROOT, "bin", "spar")

# Ensure user-space rustc and go are discoverable on PATH
EXTRA_PATH = [
    os.path.expanduser("~/.cargo/bin"),
    os.path.expanduser("~/.local/go/bin"),
]
ENV = os.environ.copy()
ENV["PATH"] = ":".join(EXTRA_PATH + [ENV.get("PATH", "")])

WORKLOADS = [
    ("hello", "hello_bench", {
        "Spar": "hello.spar",
        "Python": "hello.py",
        "Go": "hello.go",
        "Rust": "hello.rs",
        "C": "hello.c",
        "Node.js": "hello.js",
    }),
    ("arena", "arena_bench", {
        "Spar": "arena_loop.spar",
        "Python": "arena_loop.py",
        "Go": "arena_loop.go",
        "Rust": "arena_loop.rs",
        "C": "arena_loop.c",
        "Node.js": "arena_loop.js",
    }),
    ("http", "http_bench", {
        "Spar": "http_client.spar",
        "Python": "http_client.py",
        "Go": "http_client.go",
        "Rust": "http_client.rs",
        "C": "http_client.c",
        "Node.js": "http_client.js",
    }),
    ("json", "json_bench", {
        "Spar": "json_bench.spar",
        "Python": "json_bench.py",
        "Go": "json_bench.go",
        "Rust": "json_bench.rs",
        "C": "json_bench.c",
        "Node.js": "json_bench.js",
    }),
    ("compute", "compute", {
        "Spar": "pipeline.spar",
        "Python": "pipeline.py",
        "Go": "pipeline.go",
        "Rust": "pipeline.rs",
        "C": "pipeline.c",
        "Node.js": "pipeline.js",
    }),
]

LANGS = ["Spar", "Python", "Go", "Rust", "C", "Node.js"]


# ---------------------------------------------------------------------------
# 1. Empirical Source Cleanliness & Readability Metrics
# ---------------------------------------------------------------------------

def strip_comments_and_strings(src: str, lang: str):
    """Return (sloc_lines, code_without_strings_or_comments)."""
    hash_comment = lang in ("Spar", "Python")
    raw_lines = src.splitlines()
    sloc_lines = []
    in_block = False
    code_chunks = []

    for line in raw_lines:
        s = line.strip()
        if not s:
            continue
        if not hash_comment:
            if in_block:
                if "*/" in s:
                    in_block = False
                    s = s.split("*/", 1)[1].strip()
                    if not s:
                        continue
                else:
                    continue
            if s.startswith("/*"):
                if "*/" not in s:
                    in_block = True
                continue
            if s.startswith("//"):
                continue
        else:
            if s.startswith("#"):
                continue

        # Strip inline comments & string literals for token/sigil counting
        cleaned = []
        i = 0
        n = len(line)
        in_str = None
        while i < n:
            ch = line[i]
            if in_str:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                    cleaned.append(" STR ")
                i += 1
                continue
            if ch in ('"', "'", "`"):
                # In Rust, `'a` or `'static` is a lifetime sigil, not a char literal unless closed at i+2 or escaped
                if lang == "Rust" and ch == "'":
                    if i + 2 < n and line[i + 2] == "'":
                        i += 3
                        cleaned.append(" CHR ")
                        continue
                    if i + 3 < n and line[i + 1] == "\\" and line[i + 3] == "'":
                        i += 4
                        cleaned.append(" CHR ")
                        continue
                    cleaned.append("'")
                    i += 1
                    continue
                in_str = ch
                i += 1
                continue
            if hash_comment and ch == "#":
                break
            if not hash_comment and ch == "/" and i + 1 < n and line[i + 1] == "/":
                break
            cleaned.append(ch)
            i += 1
        c_str = "".join(cleaned).strip()
        if c_str:
            sloc_lines.append(line)
            code_chunks.append(c_str)

    return sloc_lines, "\n".join(code_chunks)


# Multi-char operators & punctuation tokenizer (deterministic LLM/code token proxy)
TOKEN_RE = re.compile(
    r"0x[0-9a-fA-F]+|\d+(?:\.\d+)?|[A-Za-z_][A-Za-z0-9_]*|"
    r"::|->|=>|\.\.=|\.\.|&&|\|\||<<|>>|==|!=|<=|>=|\+=|-=|\*=|/=|\+%|-%|\*%|:=|\S"
)

# Ceremony / low-level syntax sigils that add visual noise beyond clean math/indexing:
# semicolons, scope ::, arrows -> =>, lifetime ticks ', C-style && ||,
# preprocessor #, short-decl :=, Rust mut/?, unary address-of/ref `&ident` / `&mut`
CEREMONY_TOKENS = {
    ";", "::", "->", "=>", "'", "&&", "||", "~", "$", ":=",
}


def analyze_file(path: str, lang: str) -> dict:
    src = open(path, "r", encoding="utf-8").read()
    sloc_lines, cleaned = strip_comments_and_strings(src, lang)
    sloc = len(sloc_lines)
    tokens = TOKEN_RE.findall(cleaned)
    n_tokens = len(tokens)

    # All punctuation/operator tokens
    punct_tokens = [t for t in tokens if not re.match(r"^(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?|[A-Za-z_][A-Za-z0-9_]*)$", t)]
    # Ceremony / sigil tokens (excluding binary bitwise `&` so math isn't penalized)
    ceremony = sum(1 for t in tokens if t in CEREMONY_TOKENS)
    # Count unary reference/address-of `&` (preceded by `(`, `,`, `=`, `:`, `{`, `[`, `return`, or start)
    unary_prev = {"(", ",", "=", ":", "{", "[", "return", "=>", "->", ";"}
    for idx, tok in enumerate(tokens):
        if tok == "&" and (idx == 0 or tokens[idx - 1] in unary_prev):
            ceremony += 1
    if lang == "C":
        ceremony += sum(1 for ln in sloc_lines if ln.lstrip().startswith("#"))
    if lang == "Rust":
        ceremony += sum(1 for t in tokens if t in ("mut", "?"))

    # Nesting depth (indent-based for Python, brace-based for others)
    if lang == "Python":
        max_depth = max(((len(ln) - len(ln.lstrip(" "))) // 4 for ln in sloc_lines), default=0)
    else:
        depth = 0
        max_depth = 0
        for ch in cleaned:
            if ch == "{":
                depth += 1
                if depth > max_depth:
                    max_depth = depth
            elif ch == "}":
                depth = max(0, depth - 1)

    avg_line = sum(len(ln.rstrip()) for ln in sloc_lines) / max(1, sloc)
    non_ws_chars = sum(len(ln.strip()) for ln in sloc_lines)

    return {
        "sloc": sloc,
        "tokens": n_tokens,
        "non_ws_chars": non_ws_chars,
        "punct_tokens": len(punct_tokens),
        "ceremony_tokens": ceremony,
        "punct_per_100": round(len(punct_tokens) * 100.0 / max(1, sloc), 1),
        "ceremony_per_100": round(ceremony * 100.0 / max(1, sloc), 1),
        "max_depth": max_depth,
        "avg_line": round(avg_line, 1),
    }


def run_readability_metrics():
    per_workload = {}
    totals = {l: {"sloc": 0, "tokens": 0, "non_ws_chars": 0, "punct_tokens": 0,
                  "ceremony_tokens": 0, "max_depth": 0, "line_len_sum": 0.0}
              for l in LANGS}

    for wname, wdir, files in WORKLOADS:
        per_workload[wname] = {}
        for lang in LANGS:
            path = os.path.join(BENCH_DIR, wdir, files[lang])
            m = analyze_file(path, lang)
            per_workload[wname][lang] = m
            t = totals[lang]
            t["sloc"] += m["sloc"]
            t["tokens"] += m["tokens"]
            t["non_ws_chars"] += m["non_ws_chars"]
            t["punct_tokens"] += m["punct_tokens"]
            t["ceremony_tokens"] += m["ceremony_tokens"]
            t["max_depth"] = max(t["max_depth"], m["max_depth"])
            t["line_len_sum"] += m["avg_line"] * m["sloc"]

    summary = {}
    for lang in LANGS:
        t = totals[lang]
        sloc = max(1, t["sloc"])
        summary[lang] = {
            "sloc": t["sloc"],
            "tokens": t["tokens"],
            "punct_per_100": round(t["punct_tokens"] * 100.0 / sloc, 1),
            "ceremony_per_100": round(t["ceremony_tokens"] * 100.0 / sloc, 1),
            "max_depth": t["max_depth"],
            "avg_line": round(t["line_len_sum"] / sloc, 1),
        }
    return per_workload, summary


# ---------------------------------------------------------------------------
# 2. LIVE 12-Case Footgun Prevention Matrix
# ---------------------------------------------------------------------------

def run_cmd(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=ENV)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -9, "", "timeout"


def eval_case(lang: str, code: str, td: str, name: str,
              check_silent_stdout=None) -> str:
    """
    Compile & run a single footgun probe.
    Returns one of: 'COMPILE', 'TRAP', 'SAFE', 'SILENT', 'N/A'.
    - COMPILE: rejected at compile time (non-zero compiler exit)
    - TRAP:    compiled, but safely aborted/panicked/raised exception (non-zero runtime exit)
    - SAFE:    compiled & produced exact mathematically safe result (e.g., Python bigint)
    - SILENT:  compiled & exited 0 with silent corruption / leak / bug
    """
    if code is None:
        return "N/A"
    out_bin = os.path.join(td, f"{name}_{lang.replace('.', '')}")

    if lang == "Spar":
        src = os.path.join(td, f"{name}.spar")
        open(src, "w").write(code)
        rc, _, _ = run_cmd([SPAR_BIN, "build", src, "-o", out_bin])
        if rc != 0:
            return "COMPILE"
        rc, out, _ = run_cmd([out_bin])
        if rc != 0:
            return "TRAP"
        if check_silent_stdout and not check_silent_stdout(out):
            return "SAFE"
        return "SILENT"

    if lang == "Rust":
        src = os.path.join(td, f"{name}.rs")
        open(src, "w").write(code)
        rc, _, _ = run_cmd(["rustc", "--edition=2021", "-C", "opt-level=3", src, "-o", out_bin])
        if rc != 0:
            return "COMPILE"
        rc, out, _ = run_cmd([out_bin])
        if rc != 0:
            return "TRAP"
        if check_silent_stdout and not check_silent_stdout(out):
            return "SAFE"
        return "SILENT"

    if lang == "C":
        src = os.path.join(td, f"{name}.c")
        open(src, "w").write(code)
        rc, _, _ = run_cmd(["gcc", "-O2", src, "-o", out_bin])
        if rc != 0:
            return "COMPILE"
        rc, out, _ = run_cmd([out_bin])
        if rc != 0:
            return "TRAP"
        if check_silent_stdout and not check_silent_stdout(out):
            return "SAFE"
        return "SILENT"

    if lang == "Go":
        src = os.path.join(td, f"{name}.go")
        open(src, "w").write(code)
        rc, _, _ = run_cmd(["go", "build", "-o", out_bin, src])
        if rc != 0:
            return "COMPILE"
        rc, out, _ = run_cmd([out_bin])
        if rc != 0:
            return "TRAP"
        if check_silent_stdout and not check_silent_stdout(out):
            return "SAFE"
        return "SILENT"

    if lang == "Node.js":
        src = os.path.join(td, f"{name}.js")
        open(src, "w").write(code)
        rc, out, _ = run_cmd(["node", src])
        if rc != 0:
            return "TRAP"
        if check_silent_stdout and not check_silent_stdout(out):
            return "SAFE"
        return "SILENT"

    if lang == "Python":
        src = os.path.join(td, f"{name}.py")
        open(src, "w").write(code)
        rc, out, _ = run_cmd(["python3", src])
        if rc != 0:
            return "TRAP"
        if check_silent_stdout and not check_silent_stdout(out):
            return "SAFE"
        return "SILENT"

    return "N/A"


FOOTGUN_CASES = [
    (
        "1. Signed i64 overflow (MAX + 1)",
        {
            "Spar": 'allow stdout\nfn add1(x: int) int { return x + 1 }\nrun { print("{add1(9223372036854775807)}") }\n',
            "Rust": 'fn add1(x: i64) -> i64 { x + 1 }\nfn main() { println!("{}", add1(std::hint::black_box(i64::MAX))); }\n',
            "C": '#include <stdio.h>\n#include <stdint.h>\n__attribute__((noinline)) int64_t add1(int64_t x){ return x + 1; }\nint main(){ volatile int64_t m = INT64_MAX; printf("%lld\\n", (long long)add1(m)); }\n',
            "Go": 'package main\nimport ("fmt"; "math")\nfunc add1(x int64) int64 { return x + 1 }\nfunc main() { var m int64 = math.MaxInt64; fmt.Println(add1(m)) }\n',
            "Node.js": 'let x = Number.MAX_SAFE_INTEGER; console.log((x + 1) === (x + 2));\n',
            "Python": 'x = (1 << 63) - 1\nprint(x + 1)\n',
        },
        lambda out: out.strip() != "9223372036854775808",  # Python prints exact +2^63 -> SAFE; wrapped -2^63 / float loss -> SILENT
    ),
    (
        "2. Integer div by zero (runtime)",
        {
            "Spar": 'allow stdout\nfn d(a: int, b: int) int { return a / b }\nrun { print("{d(10, 0)}") }\n',
            "Rust": 'fn d(a: i64, b: i64) -> i64 { a / b }\nfn main() { println!("{}", d(10, std::hint::black_box(0))); }\n',
            "C": '#include <stdio.h>\n__attribute__((noinline)) long long d(long long a, long long b){ return a / b; }\nint main(){ volatile long long z = 0; printf("%lld\\n", d(10, z)); }\n',
            "Go": 'package main\nimport "fmt"\nfunc d(a, b int64) int64 { return a / b }\nfunc main() { z := int64(0); fmt.Println(d(10, z)) }\n',
            "Node.js": 'console.log(10 / 0);\n',
            "Python": 'z = 0\nprint(10 // z)\n',
        },
        None,
    ),
    (
        "3. Out-of-bounds array index",
        {
            "Spar": 'allow stdout\nallow alloc\nrun { xs = [1, 2, 3]; i = 10; print("{xs[i]}") }\n',
            "Rust": 'fn main() { let xs = [1i64, 2, 3]; let i = std::hint::black_box(10usize); println!("{}", xs[i]); }\n',
            "C": '#include <stdio.h>\nint main(){ long long xs[3] = {1,2,3}; volatile int i = 10; printf("%lld\\n", xs[i]); }\n',
            "Go": 'package main\nimport "fmt"\nfunc main() { xs := []int{1,2,3}; i := 10; fmt.Println(xs[i]) }\n',
            "Node.js": 'const xs = [1, 2, 3]; console.log(xs[10]);\n',
            "Python": 'xs = [1, 2, 3]\nprint(xs[10])\n',
        },
        None,
    ),
    (
        "4. Bitwise/cmp precedence (4 & 1 == 0)",
        {
            "Spar": 'allow stdout\nrun {\n    a = 4\n    if a & 1 == 0 { print("even") } else { print("odd") }\n}\n',
            "Rust": 'fn main() { let a = 4i64; if a & 1 == 0 { println!("even"); } else { println!("odd"); } }\n',
            "C": '#include <stdio.h>\nint main(){ int a = 4; if (a & 1 == 0) puts("even"); else puts("odd"); }\n',
            "Go": 'package main\nimport "fmt"\nfunc main() { a := 4; if a & 1 == 0 { fmt.Println("even") } else { fmt.Println("odd") } }\n',
            "Node.js": 'let a = 4; console.log((a & 1 == 0) ? "even" : "odd");\n',
            "Python": 'a = 4\nprint("even" if a & 1 == 0 else "odd")\n',
        },
        # For a=4 (even), printing "even" is SAFE; C/JS evaluate 4 & (1 == 0) = 0 -> "odd" (SILENT bug)!
        lambda out: out.strip() != "even",
    ),
    (
        "5. Implicit int + float coercion",
        {
            "Spar": 'allow stdout\nrun { a: int = 1; b: float = 2.5; print("{a + b}") }\n',
            "Rust": 'fn main() { let a: i64 = 1; let b: f64 = 2.5; println!("{}", a + b); }\n',
            "C": '#include <stdio.h>\nint main(){ long long a = 1; double b = 2.5; printf("%f\\n", a + b); }\n',
            "Go": 'package main\nimport "fmt"\nfunc main() { var a int64 = 1; var b float64 = 2.5; fmt.Println(a + b) }\n',
            "Node.js": 'const a = 1; const b = 2.5; console.log(a + b);\n',
            "Python": 'a: int = 1\nb: float = 2.5\nprint(a + b)\n',
        },
        None,
    ),
    (
        "6. Ignored error return value",
        {
            "Spar": 'allow stdout\nfn risky() int ! str { fail "boom" }\nrun { risky(); print("ok") }\n',
            "Rust": 'fn risky() -> Result<i64, &\'static str> { Err("boom") }\nfn main() { risky(); println!("ok"); }\n',
            "C": '#include <stdio.h>\nint risky(void){ return -1; }\nint main(){ risky(); puts("ok"); }\n',
            "Go": 'package main\nimport ("errors"; "fmt")\nfunc risky() (int, error) { return 0, errors.New("boom") }\nfunc main() { risky(); fmt.Println("ok") }\n',
            "Node.js": 'function risky(){ throw new Error("boom"); }\nrisky(); console.log("ok");\n',
            "Python": 'def risky(): raise RuntimeError("boom")\nrisky()\nprint("ok")\n',
        },
        None,
    ),
    (
        "7. Non-exhaustive enum match",
        {
            "Spar": 'allow stdout\nchoice Color { Red, Green, Blue }\nrun { c = Color.Blue; match c { Red { print("r") } Green { print("g") } } }\n',
            "Rust": 'enum Color { Red, Green, Blue }\nfn main() { let c = Color::Blue; match c { Color::Red => println!("r"), Color::Green => println!("g") } }\n',
            "C": '#include <stdio.h>\nenum Color { RED, GREEN, BLUE };\nint main(){ enum Color c = BLUE; switch(c){ case RED: puts("r"); break; case GREEN: puts("g"); break; } }\n',
            "Go": 'package main\nimport "fmt"\ntype Color int\nconst (Red Color = iota; Green; Blue)\nfunc main(){ c := Blue; switch c { case Red: fmt.Println("r"); case Green: fmt.Println("g") } }\n',
            "Node.js": 'const c = "Blue"; switch(c){ case "Red": console.log("r"); break; case "Green": console.log("g"); break; }\n',
            "Python": 'c = "Blue"\nmatch c:\n    case "Red": print("r")\n    case "Green": print("g")\n',
        },
        None,
    ),
    (
        "8. Undeclared file read (/etc/hostname)",
        {
            "Spar": 'allow stdout\nrun { s = fs_read("/etc/hostname"); print("{len(s)}") }\n',
            "Rust": 'fn main() { let s = std::fs::read_to_string("/etc/hostname").unwrap(); println!("{}", s.len()); }\n',
            "C": '#include <stdio.h>\nint main(){ FILE *f = fopen("/etc/hostname","r"); if(f){ char b[64]; fgets(b,64,f); fclose(f); puts("read"); } }\n',
            "Go": 'package main\nimport ("fmt"; "os")\nfunc main() { b, _ := os.ReadFile("/etc/hostname"); fmt.Println(len(b)) }\n',
            "Node.js": 'const fs = require("fs"); console.log(fs.readFileSync("/etc/hostname","utf8").length);\n',
            "Python": 'print(len(open("/etc/hostname").read()))\n',
        },
        None,
    ),
    (
        "9. Side effect inside pure function",
        {
            "Spar": 'allow stdout\npure fn calc(x: int) int { print("side effect"); return x + 1 }\nrun { _ = calc(1) }\n',
            "Rust": 'fn calc(x: i64) -> i64 { println!("side effect"); x + 1 }\nfn main() { let _ = calc(1); }\n',
            "C": '#include <stdio.h>\nint calc(int x){ puts("side effect"); return x + 1; }\nint main(){ return calc(1) * 0; }\n',
            "Go": 'package main\nimport "fmt"\nfunc calc(x int) int { fmt.Println("side effect"); return x + 1 }\nfunc main() { _ = calc(1) }\n',
            "Node.js": 'function calc(x){ console.log("side effect"); return x + 1; }\ncalc(1);\n',
            "Python": 'def calc(x: int) -> int:\n    print("side effect")\n    return x + 1\ncalc(1)\n',
        },
        None,
    ),
    (
        "10. Printing secret credential to stdout",
        {
            "Spar": 'allow stdout\nallow alloc\nrun { k = secret_from_str("sk-live-secret"); print("{k}") }\n',
            "Rust": 'fn main() { let k = "sk-live-secret"; println!("{}", k); }\n',
            "C": '#include <stdio.h>\nint main(){ const char *k = "sk-live-secret"; puts(k); }\n',
            "Go": 'package main\nimport "fmt"\nfunc main() { k := "sk-live-secret"; fmt.Println(k) }\n',
            "Node.js": 'const k = "sk-live-secret"; console.log(k);\n',
            "Python": 'k = "sk-live-secret"\nprint(k)\n',
        },
        None,
    ),
    (
        "11. Semantic range violation (port=80)",
        {
            "Spar": 'allow stdout\nrun { port: 1024..65535 = 80; print("{port}") }\n',
            "Rust": 'fn main() { let port: u16 = 80; println!("{}", port); }\n',
            "C": '#include <stdio.h>\n#include <stdint.h>\nint main(){ uint16_t port = 80; printf("%u\\n", port); }\n',
            "Go": 'package main\nimport "fmt"\nfunc main() { var port uint16 = 80; fmt.Println(port) }\n',
            "Node.js": 'let port = 80; console.log(port);\n',
            "Python": 'port: int = 80\nprint(port)\n',
        },
        None,
    ),
    (
        "12. Parallel write race on shared var",
        {
            "Spar": 'allow stdout\nfn f(v: int) int { return v }\nrun {\n    x = 0\n    parallel {\n        x = f(1)\n        x = f(2)\n    }\n    print("{x}")\n}\n',
            "Rust": 'fn main() { let mut x = 0; std::thread::scope(|s| { s.spawn(|| { x = 1; }); s.spawn(|| { x = 2; }); }); println!("{}", x); }\n',
            "C": '#include <stdio.h>\n#include <pthread.h>\nint x = 0;\nvoid *w1(void *p){ x = 1; return 0; }\nvoid *w2(void *p){ x = 2; return 0; }\nint main(){ pthread_t a,b; pthread_create(&a,0,w1,0); pthread_create(&b,0,w2,0); pthread_join(a,0); pthread_join(b,0); printf("%d\\n", x); }\n',
            "Go": 'package main\nimport ("fmt"; "sync")\nfunc main() { x := 0; var wg sync.WaitGroup; wg.Add(2); go func(){ x = 1; wg.Done() }(); go func(){ x = 2; wg.Done() }(); wg.Wait(); fmt.Println(x) }\n',
            "Node.js": None,  # Single-threaded event loop (no shared-memory var race without SharedArrayBuffer)
            "Python": 'import threading\nx = 0\ndef w(v):\n    global x\n    x = v\nt1 = threading.Thread(target=w, args=(1,))\nt2 = threading.Thread(target=w, args=(2,))\nt1.start(); t2.start(); t1.join(); t2.join()\nprint(x)\n',
        },
        None,
    ),
]


def run_footgun_matrix():
    results = []
    scores = {l: {"COMPILE": 0, "TRAP": 0, "SAFE": 0, "SILENT": 0, "N/A": 0} for l in LANGS}
    with tempfile.TemporaryDirectory(prefix="spar_footgun_") as td:
        for idx, (label, snippets, check_fn) in enumerate(FOOTGUN_CASES, 1):
            row = {"case": label, "results": {}}
            for lang in LANGS:
                res = eval_case(lang, snippets[lang], td, f"c{idx}", check_fn)
                row["results"][lang] = res
                scores[lang][res] += 1
            results.append(row)
    return results, scores


def main():
    json_out = None
    for a in sys.argv[1:]:
        if a.startswith("--json-out="):
            json_out = a.split("=", 1)[1]

    per_workload, read_summary = run_readability_metrics()
    footgun_rows, footgun_scores = run_footgun_matrix()

    print("\n=== 1. Empirical Readability & Cleanliness (5 Identical Real Workloads) ===")
    print("| Language | Total SLOC | Code Tokens | Ceremony Sigils / 100 SLOC | All Punct / 100 SLOC | Max Nesting | Avg Line Len |")
    print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for lang in LANGS:
        s = read_summary[lang]
        print(f"| **{lang}** | {s['sloc']} | {s['tokens']} | {s['ceremony_per_100']} | {s['punct_per_100']} | {s['max_depth']} | {s['avg_line']} |")

    print("\n=== 2. Per-Workload SLOC & Ceremony Sigils / 100 SLOC ===")
    print("| Workload | " + " | ".join(LANGS) + " |")
    print("| :--- | " + " | ".join(["---:"] * len(LANGS)) + " |")
    for wname, _, _ in WORKLOADS:
        cells = [f"{per_workload[wname][l]['sloc']} ({per_workload[wname][l]['ceremony_per_100']})" for l in LANGS]
        print(f"| `{wname}` | " + " | ".join(cells) + " |")

    print("\n=== 3. LIVE 12-Case Footgun Prevention Matrix (Executed on Real Toolchains) ===")
    print("| Footgun Probe | " + " | ".join(LANGS) + " |")
    print("| :--- | " + " | ".join([":---:"] * len(LANGS)) + " |")
    for row in footgun_rows:
        cells = [row["results"][l] for l in LANGS]
        print(f"| {row['case']} | " + " | ".join(cells) + " |")

    print("\n=== 4. Footgun Prevention Totals (Higher Prevented = Safer) ===")
    print("| Language | Compile-Time Caught | Safe Runtime Trap / Safe | Silent Bug / Leak | Prevented / Applicable |")
    print("| :--- | ---: | ---: | ---: | ---: |")
    for lang in LANGS:
        sc = footgun_scores[lang]
        prevented = sc["COMPILE"] + sc["TRAP"] + sc["SAFE"]
        applicable = 12 - sc["N/A"]
        print(f"| **{lang}** | {sc['COMPILE']} | {sc['TRAP'] + sc['SAFE']} | {sc['SILENT']} | **{prevented} / {applicable}** |")

    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump({
                "readability_summary": read_summary,
                "per_workload": per_workload,
                "footgun_matrix": footgun_rows,
                "footgun_scores": footgun_scores,
            }, f, indent=2)


if __name__ == "__main__":
    main()
