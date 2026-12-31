# Ready-to-Paste AI Prompts for SparLang (`spar`)

Copy and paste any prompt below into **Gemini, Claude, Cursor, or Codex** (along with [`llms.txt`](llms.txt) or [`llms-full.txt`](llms-full.txt) in context) to immediately build verified, Zero-C SparLang software.

---

## 1. Build a Strict Sandboxed Zero-C CLI Tool
> Build a minimal 2-file SparLang CLI tool (`core/filter.spar` + `log_filter.spar`) where the thin CLI entrypoint `log_filter.spar` reads a file path from `arg_at(1)`, counts lines matching a keyword from `arg_at(2)`, and prints JSON output.
> Requirements:
> - Declare ONLY minimal `allow` capabilities (`stdout`, `fs.read`, `alloc`) in `log_filter.spar` — zero `proc`, zero `net`, zero `env`.
> - Put ALL parsing and matching logic in the `100% pure` (`0 allow`, `alloc_budget: 0`) core module `core/filter.spar` with formal `given`/`ensure` contracts.
> - Use `fs_read_nofollow` + `--strict-taint` (`sanitize(...)` only after validation) and wrap per-line processing in a bounded `arena 65536`.
> - Verify with `spar check --strict --strict-taint --strict-safety --strict-fmt`, `spar check --prove core/filter.spar` (confirming verified contract count; note `--samples` applies only to `--twin` / `@refines`), and `spar build --sandbox`.

## 2. Verify Live Kernel `--sandbox` & CNSA 2.0 `ML-DSA-87` Post-Quantum Signing
> Start by running the built-in kernel sandbox proof:
> - **Linux & macOS:** `spar build --sandbox examples/sandbox_proof.spar -o /tmp/sandbox_proof && /tmp/sandbox_proof` (or `./bin/spar` on Linux ARM64)
> - **Windows (PowerShell 5.1+):** `$env:SPAR_BIN = (Get-Command spar.exe).Source; & $env:SPAR_BIN build --sandbox examples\hello.spar -o "$env:TEMP\hello_sandbox.exe"; if ($LASTEXITCODE -ne 0) { throw "Build failed" }; & "$env:TEMP\hello_sandbox.exe"`
> Then, using `std/crypto`, write a single-file SparLang program that:
> 1. Generates a CNSA 2.0 Level 5 `ML-DSA-87` keypair (wrapping secret key material in `Secret<bytes>` so it pins and auto-zeroizes on scope exit, enforced by `E0407`).
> 2. Signs a canonical JSON release manifest with `ml_dsa_87_sign`, verifies the signature with `ml_dsa_87_verify`, and includes an adversarial test proving that flipping 1 bit fails closed.
> 3. Declares minimal `allow` capabilities (`stdout`, `alloc` only — zero `fs`, zero `net`, zero `proc`) and passes `spar check --strict --strict-pqc` and `spar build --sandbox`.

## 3. Generate a Zero-Import WebAssembly (`wasm32`) Pure Compute Library
> Write a 100% pure (`0 allow`, `alloc_budget: 0`) SparLang library `json_scorer.spar` that exports a deterministic scoring function with `given`/`ensure` contracts.
> Compile it with `spar build --target=wasm32 json_scorer.spar -o json_scorer.wasm`, verify it has **0 WebAssembly imports**, and generate a minimal 20-line HTML/JS page that loads and runs it directly in the browser with zero npm packages.

## 4. Audit & Generate a Post-Quantum CBOM for an Existing SparLang Program
> Run `spar inspect <file.spar>` and `spar inspect --cbom <file.spar>` on my SparLang app. Review:
> 1. Every declared `allow` capability (flag any capability that can be removed or pushed out of pure Layer-0 modules).
> 2. Every cryptographic primitive in the CBOM (verify CNSA 2.0 / FIPS 203 `ML-KEM-1024`, FIPS 204 `ML-DSA-87`, FIPS 205 `SLH-DSA-SHA2-256f` readiness and `Secret<T>` zeroization).
> 3. Any allocations inside loops that should move into a bounded `arena` for `0 KB` RSS drift.

## 5. Cross-Compile & Verify Across All 5 Targets
> Compile my SparLang app for Linux `aarch64`, Linux `x86_64`, macOS `arm64`, Windows `x86_64`, and Windows `arm64` (`--target=...`) using a single `spar` binary, print exact binary sizes for each target, and run `spar check --prove <file.spar>` (on a file containing `given`/`ensure` contracts, reporting how many functions were verified) + `spar test` on all inline `example` blocks.
