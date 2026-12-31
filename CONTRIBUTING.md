# Contributing to SparLang

Welcome — and thank you for considering a contribution to **SparLang**! Whether you want to polish an error message, write a beginner example, expand a standard library module, or work on a native compiler backend, you're in the right place.

Before writing code or opening a PR, take five minutes to skim:

- **[PRINCIPLES.md](PRINCIPLES.md)** — Our 6 core commitments and PR checklist.
- **[SECURITY.md](SECURITY.md)** — Security guarantees and how to report vulnerabilities privately.
- **[AGENTS.md](AGENTS.md)** — Extra guardrails if you are working with an AI coding assistant.

> *New to systems terms like `W^X`, `zero-libc`, or `3-stage fixed point`? Check the friendly [Plain-English Glossary](docs/GLOSSARY.md) — no compiler background required.*

---

## 5-Minute Local Setup

SparLang compiles itself using its own standalone binary (`spar`), so **you don't need to install GCC, Clang, LLVM, Xcode, or MSVC** to build SparLang or run the pure-SparLang verifier.

> **Host binary selection:** Tracked `./bin/spar` is the **Linux ARM64 (`aarch64`)** bootstrap seed. On **Apple Silicon macOS** or **Linux `x86_64`**, install the native `spar` binary first (see [`docs/TRY_SPARLANG.md`](docs/TRY_SPARLANG.md)) and export `SPAR_BIN` once before running `make` targets:
> ```bash
> export SPAR_BIN="$(command -v spar)"
> ```
> **Full Python test harness prerequisite:** `make test` requires **Python >= 3.10** built with **OpenSSL TLS 1.3** and the **`cryptography`** package (macOS system Python 3.9/LibreSSL is too old for the TLS 1.3 suites).

```bash
# See all available developer commands
make help

# Quick smoke check (~2s) while iterating
make test-quick

# Verify all 9 constitutional checks (zero-C, 5-platform binary floors, W^X, pure stdlib, docs hygiene)
make check-principles
make check-principles-spar   # Pure-SparLang verifier (~75 ms, zero Python/Bash)

# Run the full 105-suite test gate (3,267+ checks on Linux ARM64; 91 eligible suites / 2,673 checks on macOS; 0 FAIL)
make test

# Verify an exact 3-stage bit-for-bit fixed point WITHOUT overwriting tracked bin/spar (recommended for visitors & PRs)
make verify-bootstrap

# Cross-compile standalone compiler binaries for Linux x86_64, macOS ARM64, and Windows
make seeds

# Verify llms.txt / SKILL.md stay in sync with the live compiler
make llm-context-check
```

### Optional Multi-Language Benchmarks

External comparison toolchains (`gcc`/`clang`, `rustc`, `go`, `node`, `python3` + `numpy`) are **optional** — they are never required to build or test SparLang, only to run cross-language benchmark comparisons:

```bash
make bench              # Core multi-language benchmark suite
make bench-standard     # Industry-standard CPU + HTTP/TCP benchmarks (vs Rust, Go, C, Node, Python)
```

*(macOS note: if your local Go toolchain fails with `dyld: missing LC_UUID` or CGO errors during HTTP/standard benchmarks, run `CGO_ENABLED=0 make bench` and `CGO_ENABLED=0 make bench-standard`.)*

---

## Where to Start (Pick Your Comfort Level)

You don't need to touch compiler internals to make a meaningful contribution.

### Level 1 — Great First PRs (No Compiler Internals Needed)
- **Docs & tutorials:** Improve readability, fix rough edges, or expand [examples/learn/](examples/learn/) and [guide/](guide/).
- **Helpful error guides ([`docs/diagnostics/`](docs/diagnostics/)):** Add clearer explanations and before/after examples surfaced by `./bin/spar explain <code>`.
- **Tests ([`tests/`](tests/)):** Add regression or edge-case tests to any of the 105 registered suites in [`tests/run_all_comprehensive.py`](tests/run_all_comprehensive.py).

### Level 2 — Pure-SparLang Standard Library ([`std/`](std/))
- All **43 standard library modules** are written in pure SparLang with zero C dependencies.
- **Smallest permissions possible:** Declare only the exact `allow` capabilities a module genuinely needs.
- **Pure core modules:** `std/path`, `std/json`, `std/test`, `std/math`, and `std/time` stay **100% pure (`0 allow`)**.
- **Defensive by default:** Handle bounds, negative numbers, UTF-8, NUL bytes, and malformed inputs cleanly, and pair every change with tests.

### Level 3 — Platform Verification & Benchmarks
- Platform guides live in [`docs/platforms/`](docs/platforms/):
  - [ARM64 Linux](docs/platforms/GETTING_STARTED_ARM64_LINUX.md)
  - [`x86_64` Linux](docs/platforms/GETTING_STARTED_X86_64_LINUX.md)
  - [Apple Silicon macOS](docs/platforms/GETTING_STARTED_APPLE_SILICON.md)
  - [Windows (`x86_64` & ARM64)](docs/platforms/GETTING_STARTED_WINDOWS.md)
- Keep benchmarks reproducible, checksum-verified across languages, and honest (never turn off safety checks or traps for speed).

### Level 4 — Self-Hosted Compiler ([`stage1/`](stage1/))
- Start by reading **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** to see how the **14 acyclic extracted modules + 1 driver (15 files)** under `stage1/` emit native code for Linux (`aarch64` / `x86_64`), Apple Silicon macOS, Windows (`x86_64` / ARM64), and WebAssembly (`wasm32`).
- **Verify compiler changes via `make verify-bootstrap`:** This compiles Stage 1/2/3 from your host compiler and asserts exact 3-stage bit-for-bit SHA-256 equality **without modifying tracked `bin/spar`**.
- **Reserve `bin/spar` updates for the Linux ARM64 seed owner:** Tracked `bin/spar` is the Linux ARM64 seed; only Linux ARM64 maintainers refresh committed `bin/spar` via `make bootstrap`. On macOS or Linux `x86_64`, `make bootstrap` writes to `bin/spar-macos-arm64` / `bin/spar-x86_64` (untracked) rather than overwriting `bin/spar`.
- **Leave `stage0/` untouched:** [`stage0/`](stage0/README.md) is a retired historical archive.

---

## Code Style & Review Checklist

- **Formatting:** Format `.spar` files with `./bin/spar fmt -w <file>` and check with `./bin/spar fmt --check <file>`.
- **Markdown links:** Use GitHub-friendly **relative links only** in repository docs (never machine-specific absolute paths).
- **Self-audit before opening a PR:**
  1. **Security:** Could untrusted input bypass `allow`, `--sandbox`, or path confinement? Does anything unsupported fail closed?
  2. **Safety & edge cases:** Check negative indices, `INT64_MIN`, `NaN`/`±Inf`, NUL bytes, and arena lifetimes.
  3. **Binary floors & speed:** Confirm `make check-principles` passes `9/9` and `make llm-context-check` reports `0` drift.
  4. **Tests:** Add a permanent regression test for every bug fix or edge case.

---

## Pull Request Workflow

1. Branch off `main` with a clear name (for example `docs/improve-tutorial`, `fix/wasm32-diag`, or `feat/x64-loop-opt`).
2. Run locally before pushing (on non-Linux-ARM64 POSIX hosts, ensure `export SPAR_BIN="$(command -v spar)"` is set):
   ```bash
   make check-principles && make llm-context-check && make test
   ```
   (If you edited any file in `stage1/`, run `make verify-bootstrap` first; do not overwrite or commit tracked Linux ARM64 `bin/spar` from a non-ARM64 host.)
3. Open your PR against `main` and include a brief summary of what changed and how you tested it.

Thanks for helping make SparLang fast, trustworthy, and genuinely pleasant to use!
