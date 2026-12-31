---
name: sparlang
description: Write, review, refactor, and verify idiomatic SparLang (.spar) programs while upholding SparLang's zero-C, least-privilege capability, contract-first, and fail-closed security principles.
---

# SparLang Principles-First Coding Skill

> **Compiler:** `spar 0.9.5 — SparLang (self-hosted zero-C, created by Kirtan Desai)` | **Stdlib:** 50 zero-C modules (1231 public fns) | **Targets:** Linux AArch64 (`680 B`), Linux `x86_64` (`568 B`), Apple Silicon macOS (`33.3 KB` + Seatbelt `--sandbox`), Windows `x86_64` PE32+ (`2,048 B`).

Apply this skill whenever writing, reviewing, or refactoring SparLang (`.spar`) code. Every rule below mirrors SparLang's live self-hosted compiler and [PRINCIPLES.md](../../PRINCIPLES.md) — **never invent syntax, keywords, or stdlib APIs**.

---

## 1. Non-Negotiable Principles, Mission & Vision (The Guardrails)

**Mission & Vision:** SparLang is a compiled, memory-safe, capability-sandboxed systems and AI language built for **human + AI collaboration** — Python readability, Go simplicity, bare-metal zero-C speed, and kernel-enforced security in one self-hosted toolchain.

1. **Zero-C / Zero-External-Toolchain:** Never emit C shims, `extern fn` FFI, `libc` calls, or shell commands (`sh -c`). Never suggest `gcc`, `clang`, `llvm`, Xcode, or MSVC. Use the 50 pure-SparLang `std/*` modules first; for external binaries, use argv-only `std/proc` with an exact path (`allow proc("/usr/bin/exact")`).
2. **Least-Privilege `allow` Discipline:** Default to `pure fn` (`0 allow`). Declare ONLY minimum capabilities actually used; ALWAYS prefer path-scoped `allow fs.read("/exact/dir")`, `allow fs.write("/exact/dir")`, `allow proc("/usr/bin/exact")`, bounded `allow alloc 16MB`, and attenuated imports (`use std/log allow stdout`, `use std/fs allow fs.read, fs.write, alloc`). **NEVER** silence `E0401`/`E0406`/`E0407`/`E0408`/`E0409`/`E0410` with blanket `allow` or `@suppress` (security errors are unsuppressible).
3. **Contracts & Semantic Types First:** Encode invariants in ranged ints (`port: 1024..65535`), `record` `check`, `given`/`ensure`, exhaustive `choice`/`match`, `T ! E` + `try expr with "ctx"`, LIFO `defer`, `arena` slabs in hot loops, `Secret` (`mlock` + `secret_zero`, `E0407`) for keys/tokens, and compile-time `json_decode<T>` for JSON.
4. **One Canonical Way (Zero Footguns):** Parenthesize mixed arithmetic+bitwise and `and`+`or` (`E0201`), never chain comparisons (`a < b < c`), never mix `int + float` (`E0301`, use `as float`/`as int`), never mutate read-only params (`E0501`), escape literal braces in strings as `\{`/`\}`, and keep code formatted with `spar fmt`.
5. **Mandatory Verify Loop:** Before claiming `.spar` code is done, ALWAYS run:
   1. `spar fmt --check <file_or_dir>` (or `spar fmt -w <file_or_dir>` for recursive canonical formatting)
   2. `spar check --strict --strict-fmt --format=agent [--max-allow=<csv>] <file.spar>` (`W1008` enforces canonical format; add `--prove` for `given`/`ensure`)
   3. `spar test --sandbox <file.spar>` (or `spar run --sandbox <file.spar>`)
   4. When MCP (`spar_mcp`) is connected, use its 7 live tools instead of guessing: **`spar_principles`**, **`spar_stdlib_doc`**, **`spar_guide_list`**, **`spar_guide_get`**, **`spar_explain`**, **`spar_check`**, and **`spar_verify_code`**.

---

## 2. Exact Syntax & Type System Cheat Sheet

- **Types:** `int` (overflow-checked 64-bit; wrapping `+%`, `-%`, `*%`), `lo..hi` (auto-packed range), `float` (`f64`), `bool`, `str` (`"hi {x}"`, literal `\{` `\}`), `bytes`, `[T]`, `{K: V}`, `record`, `choice`, `T?` (`none`), `T ! E`, `Secret`, `Tensor`, `Chan`, `Chan?`.
- **Capabilities:** `allow stdout`, `allow stderr`, `allow stdin`, `allow alloc` / `allow alloc 16MB`, `allow clock`, `allow env`, `allow fs.read("/exact/dir")`, `allow fs.write("/exact/dir")`, `allow net.connect`, `allow net.listen`, `allow proc("/usr/bin/exact")`.
- **Imports & Flow:** `use std/json` (pure) or `use std/fs allow fs.read, fs.write, alloc`; `if`/`elif`/`else`; one loop `for i in 0..n` / `for x in xs` / `for cond` / `for`; `#` comments; no semicolons, no `let`/`var`/`mut`, `and`/`or`/`not`, explicit `return`.
- **v0.6.2 Speed, Security & DX Built-ins:**
  - **Growable `bytes` & zero-copy `str_slice`:** `bytes_push(buf, b)` auto-grows capacity exponentially (arena-aware, `E0407` Secret-guarded); `bytes_push_str(buf, s)` appends an entire `str`/`bytes` in one call; `bytes_clear(buf)` (`0 allow`, `pure fn` safe) resets `len(buf)` to `0` in O(1) while preserving allocated capacity; `str_slice(s, lo, hi)` on immutable `str` is an O(1) zero-copy view (copying snapshot on mutable `bytes`).
  - **Zero-`allow` CLI arguments & 5/5 runtime read-only narrowing:** `arg_count()` and `arg_at(i)` require `0 allow` in `run {}` / impure `fn` (forbidden with `E0402` in `pure fn` and `E0503` in `parallel {}`; `env_get` remains strictly gated by `allow env`; `spar inspect --json` reports `"reads_argv": true|false`). `sandbox_restrict_read(dir: str) bool` (`allow fs.read`) stacks a monotonic runtime read-only subtree ratchet across **all 5 targets**: Linux (Landlock LSM), Windows `x86_64`/ARM64 (`GetFinalPathNameByHandleW` anti-junction guard), and Apple Silicon macOS (`.bss 0x803000` atomic spinlock + `_realpath` canonicalization with parent-only resolution on `O_NOFOLLOW`/`fs_lstat` calls).
  - **Actionable diagnostics & dead string DCE:** `E0110` (missing `run { ... }` entry block in executable `spar build`/`spar run`), `E0111` (`use 'elif' instead of 'else if'` with zero cascading errors), `E0301` (`expected '<T>', got '<U>'`), `E0303`/`E0310`/`E0304` (offending symbol name), and `E0311` (`'<fn>': expected N, got M`) across human, JSON, compact, and agent formatters; dead string-literal pool DCE across all 5 targets + hot-first Linux Seccomp-BPF ordering.
- **v0.6.1 Native Concurrency, Bitwise, FS & Stderr Built-ins:**
  - **Lock-free MPMC channels (`Chan`) & 0..8-arg `parallel {}` (incl. `allow alloc` callees):** `chan_new(cap)` (`allow alloc`, power-of-two rounded), `chan_send(ch, v) bool`, `chan_recv(ch) int?`, `chan_try_send(ch, v) bool`, `chan_try_recv(ch) int?`, `chan_close(ch)`, `chan_len(ch) int`. `parallel { ... }` accepts both `pure fn` AND thread-safe `allow alloc`-only `fn` callees (e.g. `std/bigint`, `std/json`, `std/crypto`, `bytes`/`str` builders; 0..8 args per branch; `> 8` args, `Result` returns, `arena`, or any non-`alloc` effect emits `E0503`; `pure fn` remains strictly zero-alloc).
  - **Pure hardware bit ops (`0 allow`):** `bit_popcount(x)`, `bit_clz(x)`, `bit_ctz(x)`, `bit_rotl(x, k)`, `bit_rotr(x, k)`, `bit_umul128_hi(a, b)` (single-instruction AArch64 / `x86_64` codegen).
  - **Native FS, zero-init bytes, buffered stdout, SIMD search/dot-product, zero-copy move & HW CRC32 (`v0.6.4`–`v0.6.16`):** `fs_list_dir(path) [str]` (`allow fs.read, alloc`, `O_NOFOLLOW`), `fs_list_dir_typed(path) [str]` (`allow fs.read, alloc`, `O_NOFOLLOW`, single-syscall `"{kind}\t{size}\t{name}"` where `kind` is `0=unknown, 1=file, 2=dir, 3=symlink/reparse, 4=other`, `size` is `-1` on Linux/macOS or 64-bit file size on Windows), `fs_lstat(path) [int]` (`allow fs.read, alloc`, single-syscall 8-int `[kind, size, dev, ino, mode, errno, mtime_sec, mtime_ns]` where `kind` is `0=err, 1=file, 2=dir, 3=symlink, 4=other`; Windows clamps pre-1970 `FILETIME` to `0, 0`), `fs_read_nofollow(path, max_bytes) bytes` (`allow fs.read, alloc`, TOCTOU-free `O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC` / `FILE_FLAG_OPEN_REPARSE_POINT` + `fstat`/`GetFileType`+`GetFileInformationByHandle` regular-file check + bounded read with 1-byte overshoot probe; `len >= 0` ok, `-1` I/O/invalid, `-2` symlink/reparse, `-3` dir/FIFO/pipe/device, `-4` `> max_bytes`), `fs_read_range_nofollow(path, offset, max_bytes) bytes` (`allow fs.read, alloc`, atomic `O_NOFOLLOW` + regular-file check + `pread64`/`_pread`/`SetFilePointerEx`+`ReadFile` reading at most `max_bytes` from `offset >= 0` without failing on `file_size > max_bytes`; `len >= 0` actual bytes read, `-1` I/O/invalid, `-2` symlink/reparse, `-3` dir/FIFO/device), `fs_write_nofollow(path, data) int` (`allow fs.write`, atomic no-follow open without pre-check `O_TRUNC` -> regular-file verify -> `ftruncate(0)`/`SetEndOfFile` -> full write loop; `>= 0` bytes written, `-1` I/O/invalid, `-2` symlink/reparse, `-3` dir/FIFO/device), `stdin_read_max(max_bytes) bytes` (`allow stdin, alloc`, bounded streaming EOF read with 1-byte overshoot probe; `len >= 0` ok, `-1` I/O/invalid, `-4` `> max_bytes`), `fs_is_dir(path) bool` (`O_NOFOLLOW`), `fs_is_symlink(path) bool`, `fs_stat_size(path) int` (`allow fs.read`, `O_NOFOLLOW`), `bytes_zeroed(n) bytes` (`allow alloc`, O(1) OS zero-pages outside `arena`), `bytes_take_str(b) str` (`allow alloc`, O(1) zero-copy NUL-terminated ownership transfer resetting `b` to empty `{0,0,0}`, arena-domain-safe, rejects `Secret`), `bytes_crc32_update(crc, buf, start, end_pos) int` (`pure fn`, `0 allow`, exclusive-end `[start, end_pos)` IEEE 802.3 CRC-32 on `bytes` or `str`, ARMv8 HW `CRC32X`/`CRC32B` + x64 4x unrolled table), `bytes_dot_i8(a, a_off, b, b_off, n) int` (`pure fn`, `0 allow`, 100% cross-ISA bit-exact signed `int8 * int8 -> int64` dot product using NEON `smull`/`sadalp` and baseline SSE2 `pmaddwd`/`paddq` with overflow-safe `trap 103` bounds checks, zero `i16`/`i32` overflow even on `-128 * -128`), `bytes_dot_q4_k_f64(w_q4k, w_off, x, nblocks) float` (`pure fn`, `0 allow`, hardware NEON `fcvt d,h`+`fmla.2d` / SSE2 `cvtdq2pd`+`mulpd` exact IEEE-754 `f64` GGML Q4_K superblock row dot product with overflow-safe `trap 103` bounds checks), `stderr_write(s)` / `eprint(s)` (`allow stderr`), `stdout_flush()` (`allow stdout` — `print`/`stdout_write` inside loops or `fn`s automatically use a tree-shaken 8 KiB `.bss` buffer with auto-flush barriers before exit/trap/stdin/stderr/proc/tcp), pure `0 allow` NEON/SSE2 16 B/iter search intrinsics on `str` or `bytes` (all 4 `*_range` forms uniformly clamp `start < 0 -> 0` and `end` to `len(buf)`): `bytes_find_byte(buf, byte_val, start) int`, `bytes_find_byte_range(buf, byte_val, start, end) int`, `bytes_find_any3(buf, c1, c2, c3, start) int`, `bytes_find_any3_range(buf, c1, c2, c3, start, end) int`, `bytes_find_json_esc(buf, start) int`, `bytes_find_json_esc_range(buf, start, end) int` (first byte `< 32` or `'"'` or `'\'`, UTF-8 safe), `bytes_find_non_ascii(buf, start) int`, `bytes_find_non_ascii_range(buf, start, end) int` (first byte `>= 0x80`), and tree-shaken `pure fn`-safe bulk/zero-alloc append intrinsics returning `int` (`bytes_appended`): `bytes_copy_slice(dst, src, start, end_pos) int` (exclusive-end `[start, end_pos)` clamped to `[0, len(src)]`, 32/16 B/iter NEON/SSE2 bulk copy, self-append `dst == src` safe) and `bytes_push_int(dst, v) int` (zero-alloc signed 64-bit decimal incl. `INT64_MIN`).
  - **Strict `push()` diagnostics (`v0.6.15`):** Multi-level nested record `push(a.b.c.xs, v)` automatically writes back reallocated sequence handles; `spar check --strict` emits `W1005` on bare `push(param_seq, v)` in functions that do not return `[T]`.
  - **Zero-alloc Ed25519 batch verify & CNSA 2.0 Level 5 PQC (`std/crypto`):** `ws = ed25519_workspace_new()` + pure zero-alloc `ed25519_verify_ws(pub32, msg, sig64, ws) bool` (usable directly inside multi-core `parallel {}` workers; legacy `ed25519_verify` streams SHA-512 in a constant 32 KB arena), plus pure-SparLang FIPS 203 `ML-KEM-1024`, FIPS 204 `ML-DSA-87`, and FIPS 205 `SLH-DSA-SHA2-256f`.
  - **TCP networking, SO_REUSEPORT, zero-copy slice write & Slowloris socket timeouts (`allow net.listen` / `allow net.connect`, `v0.7.0`):** `tcp_listen(port) int` (`TCP_NODELAY=1`, backlog `1024`), `tcp_listen_reuseport(port) int` (`SO_REUSEPORT` on Linux/macOS, `SO_REUSEADDR` on Windows for multi-worker `parallel {}` reactors), `tcp_accept(srv) int` (`TCP_NODELAY=1`), `tcp_connect(port) int`, `tcp_connect_ipv4(ip_net_u32: int, port: int) int` (packed network-order IPv4 `int`, e.g. `16777343` for `127.0.0.1`; rejects `str` with `E0301`), `tcp_set_nodelay(fd: int, enable: int) int`, `tcp_set_timeout(fd, timeout_ms) int` or `tcp_set_timeout(fd, recv_ms, send_ms) int` (`SO_RCVTIMEO`/`SO_SNDTIMEO` across all 5 targets, returns `0` or `-errno`), `tcp_read(fd, max_n) str`, `tcp_read_bytes(fd, max_n) bytes`, `tcp_read_into(fd, buf, max_n) int`, `tcp_write(fd, s) int`, `tcp_write_bytes(fd, b) int`, `tcp_write_slice(fd, buf, off, n) int` (zero-alloc bounds-checked slice write rejecting `Secret` via `E0407`), `tcp_close(fd) int`. Also pure `0 allow` `bytes_starts_with(buf, prefix) bool` (`str` or `bytes`).
  - **Zero-C WebAssembly 1.0 MVP + WASI Preview 1 (`--target=wasm32`, `v0.7.0`):** `spar build --target=wasm32 file.spar [-o out.wasm]` emits standalone `.wasm` binaries (default `a.wasm`) directly from SparLang with zero C/LLVM/wasm-ld. Pure `0 allow` modules emit **0 imports** (`43 B` minimal compute); `allow stdout` modules tree-shake WASI `wasi_snapshot_preview1.fd_write` (`136 B` minimal hello); `allow alloc` emits bump-allocator + `memory.grow`; checked `i64` overflow and bounds violations trap via `unreachable`. Fail-closed: rejects `fs.*`, `net.*`, `proc`, `ffi`, `extern fn`, `parallel`, `Chan`, and `Secret`.
  - **Hardware crypto & big integers:** Automatic CPUID/HWCAP SHA-256 acceleration (`sha256_hex` / `sha256_bytes`), plus reusable 0-effect `Sha256Ws` / `sha256_ws_new()` / `pure fn sha256_into(...)` for multi-core `parallel {}` hashing, and 100% pure `std/bigint` (`U128`, arbitrary-precision `BigInt`, Montgomery exponentiation, Stein GCD, Miller-Rabin).
  - **Field-indexed assignment & formatting:** Direct `rec.field[idx] = val` for map, `bytes`, and `[T]` record fields; multi-path & CRLF-tolerant `spar fmt --check <p1> <p2> ...` / `spar fmt -w <dir>`.

### Verified Patterns (All Checked by `spar check --strict`)

**Records, ranges, `check`, methods, `pure fn`, `given`/`ensure`, `example`, `for i in 0..n`:**
```spar
allow stdout

record ServerConfig {
    port: 1024..65535 = 8080
    retries: 0..10 = 3
    check retries <= 10

    fn bump_retries() {
        if retries < 10 {
            retries += 1
        }
    }
}

pure fn sum_prefix(n: int) int {
    given n >= 0
    ensure it >= 0
    total = 0
    for i in 0..n {
        total += i
    }
    return total
}

example sum_prefix {
    sum_prefix(0) == 0
    sum_prefix(5) == 10
}

run {
    cfg = ServerConfig()
    cfg.bump_retries()
    print("port={cfg.port} retries={cfg.retries} sum={sum_prefix(5)}")
}
```

**Exhaustive `choice`/`match`, `T ! E` (`fail`, `try ... with`, `or`, `catch`), and LIFO `defer`:**
```spar
allow stdout

choice Verdict {
    Allow(int)
    Deny(int)
}

pure fn parse_port(p: int) int ! str {
    if (p < 1024) or (p > 65535) {
        fail "port out of range"
    }
    return p
}

pure fn check_endpoint(p: int) int ! str {
    port = try parse_port(p) with "validating endpoint"
    return port
}

pure fn label_verdict(v: Verdict) str {
    match v {
        Allow(code) { return "allow:{code}" }
        Deny(code) { return "deny:{code}" }
    }
    return "unreachable"
}

run {
    defer { print("done") }
    ok = check_endpoint(8443) or 8080
    fb = check_endpoint(80) catch err {
        print("root={err_root(err)}")
        8080
    }
    print("{label_verdict(Allow(ok))} fb={fb}")
}
```

**Scoped `allow`, bounded `allow alloc`, `arena`, `use ... allow ...`, and `json_decode<T>`:**
```spar
allow stdout
allow alloc 16MB
allow fs.read("/tmp")

use std/json
use std/log allow stdout

record JobSpec {
    id: 1..100000
    name: str
    ok: bool
}

pure fn decode_job(raw: str) JobSpec ! str {
    return try json_decode<JobSpec>(raw) with "decoding JobSpec"
}

run {
    probe = fs_read("/tmp/spar_probe_missing")
    raw = "\{" + json_kv_int("id", 7) + "," + json_kv_str("name", "build") + "," + json_kv_bool("ok", true) + "\}"
    arena 16384 {
        job = decode_job(raw) catch _e {
            JobSpec(id: 1, name: "fallback", ok: false)
        }
        log_info("probe_len={len(probe)} id={job.id} name={job.name} ok={job.ok}")
    }
}
```

**`Secret` (`E0407` guard) and native `Tensor` (`tensor_zeros`, `tensor_clone`, `@`, `tensor_free`):**
```spar
allow stdout
allow alloc

use std/crypto allow alloc

run {
    key_bytes = str_to_bytes("0123456789abcdef0123456789abcdef")
    sec = secret_from_bytes(key_bytes)
    defer { _z = secret_zero(sec) }
    digest = blake3_hex("spar-secret-demo")

    a = tensor_zeros(2, 2)
    b = tensor_clone(a)
    tensor_set(a, 0, 0, 2.0)
    tensor_set(b, 0, 0, 3.0)
    prod = a @ b
    val = tensor_get(prod, 0, 0)
    tensor_free(a)
    tensor_free(b)
    tensor_free(prod)
    print("digest={str_slice(digest, 0, 12)} secret_len={len(sec)} prod00={val}")
}
```

**Monomorphized generics `<T>` and static-dispatch `trait`/`impl`:**
```spar
allow stdout

trait Sized {
    pure fn size() int
}

record Packet {
    bytes_n: int
}

impl Sized for Packet {
    pure fn size() int { return bytes_n }
}

pure fn total_size<T: Sized>(a: T, b: T) int {
    return a.size() + b.size()
}

run {
    tot = total_size<Packet>(Packet(bytes_n: 64), Packet(bytes_n: 128))
    print("total={tot}")
}
```

**v0.6.0 Lock-free MPMC `Chan`, persistent `parallel {}`, pure `bit_popcount`, and `eprint`:**
```spar
allow stdout
allow stderr
allow alloc 4MB

pure fn produce_bits(ch: Chan, n: int) int {
    for i in 0..n {
        _ok = chan_send(ch, bit_popcount(i))
    }
    chan_close(ch)
    return n
}

pure fn consume_sum(ch: Chan) int {
    acc = 0
    for {
        v = chan_recv(ch)
        if v == none {
            break
        }
        acc += v or 0
    }
    return acc
}

run {
    ch = chan_new(64)
    parallel {
        sent = produce_bits(ch, 16)
        total = consume_sum(ch)
    }
    if sent != 16 {
        eprint("short send")
    }
    print("sent={sent} bits_sum={total}")
}
```

---

## 3. Exact Error & Lint Repair Map

| Code | Meaning | Principled Fix |
| :--- | :--- | :--- |
| `E0201` | Ambiguous precedence or chained comparison | Parenthesize `((a & b) == 0)`, `(a and b) or c`, `(0 <= x) and (x < 10)` |
| `E0301` | Type mismatch (e.g. `int + float`) | Convert explicitly (`x as float` / `x as int`) or align types |
| `E0311` | Wrong call argument count | Match exact arity via `spar doc --json` / `spar_stdlib_doc` |
| `E0401` | Disallowed effect in file | Remove side effect or add minimal scoped `allow` |
| `E0402` | Side effect in `pure fn` | Keep function pure (move I/O to caller) or drop `pure` intentionally |
| `E0404` | `arena` exceeds `allow alloc <cap>` | Lower `arena` budget or raise `allow alloc <cap>` deliberately |
| `E0406` | Module exceeds granted capabilities | Delegate module's declared caps: `use std/fs allow fs.read, fs.write, alloc` |
| `E0407` | `Secret` printed, logged, or interpolated | Never print/format `Secret`; log only `len(sec)` or hash (unsuppressible) |
| `E0408` | Classical-only KEX or signature under `--strict-pqc` | Use `hybrid_kem_*` (`X25519+ML-KEM-768`), `https_fetch_get_pqc`, or FIPS 204 `ml_dsa_65_*` signatures |
| `E0409` | Exceeds `--max-allow=<csv>` ceiling | Refactor to satisfy caller's least-privilege policy ceiling |
| `E0410` | Invalid/broad scoped path in `allow(...)` | Use canonical absolute paths without `..` or root wildcards |
| `E0411` | Feature or capability unsupported on target backend | Remove the unsupported OS/target construct (e.g. `fs.*`/`net.*`/`parallel` on `wasm32`) or target a native OS |
| `E0501` | Mutating read-only parameter | Copy to local, return new value, or use a mutating `record` method |
| `E0502` | Receiver also passed to mutating method | Copy argument into separate local before calling method |
| `E0503` | Conflicting writes in `parallel { ... }` | Bind each branch to a distinct local with independent inputs |
| `E0601` | Value outside range `lo..hi` | Validate/clamp input before construction or widen range legitimately |
| `E0603` | Sequence index out of bounds | Guard `(i >= 0) and (i < len(xs))` or iterate `for i in 0..len(xs)` |
| `E0604` | Division or modulo by zero | Guard divisor (`if d == 0 { fail ... }`) or add `given d != 0` |
| `E0605` | `ensure` or trap counterexample (`--prove`) | Fix logic bug shown by counterexample or tighten `given` |
| `E0701` | Non-exhaustive `match` on `choice` | Handle every variant explicitly |
| `E0703` | Ignored fallible `T ! E` result | Handle via `try expr with "ctx"`, `or default`, or `catch e { ... }` |
| `E0802` | Missing trait method in `impl` | Implement every method on the `trait` with matching purity |
| `E0803` | Type fails `<T: Trait>` bound | Implement `impl Trait for T { ... }` or pass conforming type |
| `W1001` | Unused local variable | Remove binding or prefix with `_` |
| `W1002` | Unused `use` import | Delete unused `use` line |
| `W1003` | Ignored error/quarantine/resource | Handle explicitly and clean up with `defer` |
| `W1004` | Over-privileged unused `allow` | Delete unused `allow` line |
| `W1008` | Non-canonical formatting under `--strict-fmt` | Run `spar fmt -w <file_or_dir>` |
| `P2001` | Quadratic `s = s + ...` in loop | Use `bytes_new` + `bytes_push` + `str_slice(buf, 0, len(buf))` |
| `P2002` | Unbounded alloc in hot loop | Wrap loop body in `arena <budget> { ... }` |

---

## 4. Compact 50-Module `std/*` Index (Live from `spar doc --json`)

| Module | Required `allow` | Key Types & Top Exported Functions |
| :--- | :--- | :--- |
| `std/async` | `alloc`, `clock` | types: `SimNet`, `IoRing`; `epoll_select2`, `epoll_select_many`, `async_sleep_ms` (+2) |
| `std/bigint` | `alloc` | types: `U128`, `BigInt`, `MontCtx`; `u64_lt`, `u64_shr`, `u128_from_int` (+39) |
| `std/cli` | `alloc`, `env` | `cli_has_flag`, `cli_get_opt`, `cli_pos_arg` (+2) |
| `std/codec` | **pure (`0`)** | `utf8_is_ascii`, `utf8_is_valid_range`, `utf8_is_valid` (+27) |
| `std/crypto` | `alloc` | types: `Sha256Ws`, `Sha256Stream`, `Ed25519Workspace`; `ct_eq_bytes`, `bytes_is_all_zero`, `bytes_concat` (+81) |
| `std/csv` | `alloc` | types: `CsvRows`, `CsvTable`; `csv_parse`, `csv_rows_count`, `csv_row_len` (+19) |
| `std/deflate` | `alloc` | `crc32_update`, `crc32`, `adler32_update` (+10) |
| `std/dfa` | **pure (`0`)** | `SDFA_HEADER_LEN`, `SDFA_VERSION`, `SDFA_FLAG_HAS_TRANSITIONS` (+16) |
| `std/dns` | `fs.read`, `alloc`, `net.connect` | `dns_ipv4_parse`, `dns_is_ipv4`, `dns_ipv4_to_str` (+9) |
| `std/dpor` | **pure (`0`)** | `DPOR_READ`, `DPOR_WRITE`, `DPOR_WRITE_LOCAL` (+25) |
| `std/fixed` | **pure (`0`)** | types: `FixedResult`; `FIXED_Q32_SHIFT`, `FIXED_Q32_ONE`, `FIXED_Q32_HALF` (+54) |
| `std/fs` | `fs.read`, `fs.write`, `alloc` | `fs_read_str`, `fs_read_nofollow_checked`, `fs_read_range_nofollow_checked` (+3) |
| `std/fs_safe` | `fs.read`, `alloc` | `fs_check_no_symlink_ancestors`, `fs_check_no_symlink_under`, `fs_errno_name` (+2) |
| `std/gen_arena` | `alloc` | types: `GenHandle`, `GenArena`; `GEN_ARENA_MAX_CAP`, `GEN_ARENA_MAX_GEN`, `gen_arena_clamp_cap` (+25) |
| `std/harness` | `stdout`, `fs.read`, `fs.write`, `alloc`, `clock`, `proc` | `h_str_eq`, `h_str_contains`, `h_str_to_bytes` (+12) |
| `std/http` | `alloc`, `net.connect` | types: `HttpReuseportConfig`; `http_parse_status`, `http_parse_body`, `http_get_header` (+25) |
| `std/https` | `fs.read`, `alloc`, `clock`, `net.connect` | types: `ParsedUrl`; `https_parse_url`, `https_load_system_ca`, `https_fetch_raw` (+4) |
| `std/infer` | `alloc` | types: `InferKvCache`, `LayerWeights`, `SchemaConstraint`; `infer_sqrt`, `infer_exp`, `infer_ln` (+40) |
| `std/infer_kernels` | `alloc` | types: `InferPagedKvQ8`; `infer_le16`, `infer_f16_to_f64`, `infer_quantize_q8_0_into` (+72) |
| `std/infer_quant` | `alloc` | types: `InferModelKvQ8`, `InferModelQuant`; `infer_quant_argmax_f32_cabi`, `infer_quant_pack_q8_0_from_f32`, `infer_quant_pack_q4_k_from_f32` (+21) |
| `std/json` | **pure (`0`)** | types: `JsonKey`, `JsonIntVal`, `JsonBoolVal`; `json_escape`, `json_str`, `json_int` (+17) |
| `std/kv` | `fs.read`, `fs.write`, `alloc` | types: `KvStore`; `kv_open`, `kv_put`, `kv_put_batch` (+7) |
| `std/llm` | `alloc`, `net.connect` | types: `LlmEndpoint`; `llm_build_chat_body`, `llm_build_tool_body`, `llm_extract_content` (+6) |
| `std/log` | `stdout` | `log_info`, `log_warn`, `log_err` |
| `std/math` | **pure (`0`)** | `math_pi`, `math_tau`, `math_e` (+40) |
| `std/mem` | **pure (`0`)** | types: `RingCursor`; `mem_lsr64`, `mem_align_up`, `mem_align_down` (+45) |
| `std/mesh` | `alloc`, `clock`, `net.listen`, `net.connect` | types: `MeshFrame`, `MeshSimPipe`, `MeshRpcFrame`; `mesh_kind_record`, `mesh_kind_tensor`, `mesh_kind_sparow_chunk` (+55) |
| `std/ml` | `alloc` | types: `StandardScaler`, `MinMaxScaler`, `SplitIndices`; `ml_scaler_fit`, `ml_scaler_transform`, `ml_scaler_fit_transform` (+47) |
| `std/net_wire` | **pure (`0`)** | `ipv4_pack`, `ipv4_parse`, `ipv4_octet` (+24) |
| `std/path` | **pure (`0`)** | `path_join`, `path_dirname`, `path_basename` (+2) |
| `std/path_safe` | **pure (`0`)** | `path_utf8_is_valid`, `path_has_ctrl_or_nul`, `path_is_unc_or_device` (+8) |
| `std/proc` | `alloc`, `proc` | `proc_run_code`, `proc_run` |
| `std/provenance` | `fs.read`, `fs.write`, `alloc` | types: `ProvenanceManifest`; `prov_hash_file`, `prov_canonical_payload`, `prov_sign_ml_dsa_65` (+6) |
| `std/quic` | `alloc` | types: `QuicConn`; `quic_client_new`, `quic_server_new`, `quic_server_set_auth_seed` (+41) |
| `std/regex` | `alloc` | types: `Regex`, `RegexMatch`, `RegexMatchList`; `regex_compile`, `regex_find_from`, `regex_find` (+5) |
| `std/router` | `alloc` | types: `StrKV`, `HttpServerReq`, `RouteMatch`; `http_url_decode`, `http_path_decode`, `http_parse_query` (+15) |
| `std/sparow` | `fs.read`, `fs.write`, `alloc` | `sparow_pack_file`, `sparow_read_file` |
| `std/sparow_convert` | `fs.read`, `fs.write`, `alloc` | `sparow_check_safe_source_path`, `sparow_route_tensor_name`, `sparow_convert_safetensors` (+6) |
| `std/sparow_pack` | `alloc` | types: `SparowWriter`; `sparow_build_contract`, `sparow_build_dfa_masks`, `sparow_build_dfa_with_transitions` (+8) |
| `std/sparow_ro` | `alloc` | types: `SparowFile`, `SparowLazyVerifier`; `SPAROW_KIND_BASE`, `SPAROW_KIND_LORA`, `SPAROW_KIND_VOCAB` (+94) |
| `std/stats` | `alloc` | `stats_sum`, `stats_mean`, `stats_variance` (+18) |
| `std/sync` | `alloc` | types: `AtomicCounter`, `AtomicFlag`, `OnceFlag`; `atomic_counter_new`, `atomic_flag_new`, `once_flag_new` (+4) |
| `std/table` | `alloc` | types: `IntColStats`, `QuarantineStats`, `CsvQuarantine`; `bitmap_word_count`, `bitmap_byte_len`, `bitmap_new` (+34) |
| `std/test` | **pure (`0`)** | `assert_eq_int`, `assert_eq_str`, `assert_true` (+4) |
| `std/time` | **pure (`0`)** | types: `DateTime`; `time_is_leap_year`, `time_days_in_month`, `time_is_valid` (+10) |
| `std/tls` | `alloc`, `net.connect` | types: `TlsConfig`, `TlsResult`, `TlsConn`; `tls_hkdf_sha384_extract`, `tls_hkdf_sha384_expand_label`, `tls_derive_secret_sha384` (+12) |
| `std/trace` | `fs.read`, `fs.write`, `alloc`, `clock` | types: `TraceRecorder`, `TraceFrame`, `AuthorityKey`; `TRACE_VERSION`, `TRACE_FLAG_HAS_INDEX`, `TRACE_KIND_LOG` (+63) |
| `std/vec` | `alloc` | types: `HnswIndex`; `vec_l2_sq_row`, `vec_l2_sq_rows`, `vec_cosine_dist_row` (+1) |
| `std/view` | `fs.read`, `fs.write`, `alloc`, `clock` | `VIEW_SUB_MD`, `VIEW_SUB_TENSOR`, `VIEW_SUB_TABLE` (+12) |
| `std/x509` | `alloc` | types: `X509Cert`; `x509_pack_push_der`, `x509_pack_append_der`, `x509_pack_der_chain` (+11) |

---

## 5. Anti-Patterns ("Do NOT Generate This")

| Habit (Python / Rust / Go / C) | Why It Fails | Idiomatic SparLang |
| :--- | :--- | :--- |
| `let x = 1` / `var` / `mut` | Not keywords | `x = 1` (`xs: [str] = []`) |
| Semicolons `x = 1;` | Syntax noise | Newline-delimited `x = 1` |
| `&&`, `||`, `!flag` | Rejected sigils | `and`, `or`, `not flag` |
| `while cond` / C `for (;;)` | One loop keyword only | `for cond { ... }` / `for i in 0..n { ... }` |
| `def f():` / `func` / `-> T` | Wrong fn syntax | `pure fn f(x: int) int { return x }` |
| `import json` | Bypasses attenuation | `use std/json` / `use std/fs allow fs.read, fs.write, alloc` |
| `try/except` / `try {} catch` | Value-level `T ! E` only | `try f() with "ctx"` / `f() or 0` / `f() catch e { ... }` |
| `null` / `nil` / `None` | Not valid keywords | `T?` with `none` or `choice` |
| `int + float` | `E0301` type mismatch | `(n as float) + 1.5` |
| `a & b == 0` / `a and b or c` / `0 <= x < 10` | `E0201` precedence/chain | `((a & b) == 0)` / `(a and b) or c` / `(0 <= x) and (x < 10)` |
| `"{"` for JSON literal brace | Starts interpolation | `"\{"` or `json_decode<T>` |
| Blanket `allow fs.read` / `allow proc` / `allow ffi` | Ambient authority | `allow fs.read("/exact/dir")`, `allow proc("/usr/bin/exact")` |
| `@suppress(E0401)` / unused `allow` | Unsuppressible / `W1004` | Fix effect boundary; delete unused `allow` |
| `print("{sec}")` | `E0407` Secret leak | `Secret` + `defer { _z = secret_zero(sec) }`, never print |
| `extern "libc.so.6"` / `sh -c` | Violates Zero-C & safety | Pure `std/*` modules & argv-only `std/proc` |
| `s = s + x` / unbounded loop alloc | `P2001` / `P2002` | `bytes_new` + `bytes_push` + `str_slice(buf, 0, len(buf))` & `arena 16384 { ... }` |
