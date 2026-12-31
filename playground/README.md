# SparLang WebAssembly Playground

Interactive, zero-framework browser demos compiled directly from pure `0 allow` SparLang to tiny `0`-import `.wasm` binaries — powered by a 33-line vanilla JS host ([`host.js`](host.js)).

## Quick Start

Run from the repository root (on Apple Silicon macOS or Linux `x86_64`, export `SPAR_BIN="$(command -v spar)"` first so `make` uses your native installed compiler instead of the Linux ARM64 `./bin/spar` seed):

```bash
export SPAR_BIN="${SPAR_BIN:-$(command -v spar || echo ./bin/spar)}"
make playground
python3 -m http.server 8080 -d playground
```

Or build the pure-SparLang builder directly (`--demos`, `--compiler`, `--all`, `--check`, `--no-node`, `--require-node`):

```bash
TMP_DIR="$(mktemp -d)"
"${SPAR_BIN:-./bin/spar}" build playground/build_playground.spar -o "$TMP_DIR/build_playground"
"$TMP_DIR/build_playground" --all
rm -rf "$TMP_DIR"
```

Open `http://localhost:8080` for the runtime demos, or `http://localhost:8080/compiler.html` for the **Zero-Backend Live Compiler Playground**.

## Zero-Backend Live Compiler Playground (`compiler.html` + `compiler.js`)

Powered by the self-hosted `0`-import WebAssembly compiler ([`stage2_proto/spar2_wasm.spar`](../stage2_proto/spar2_wasm.spar) → `dist/spar2_web.wasm`, **`898,775 B`**), running 100% client-side with zero server calls and O(1) constant-memory heap reclamation (`spar_heap_mark()` / `spar_heap_reset()`):

- **Wasm-compiling-Wasm + Live Run:** Compiles SparLang in your browser to a `0`-import child `.wasm` and executes exported pure functions live.
- **SPIR-V 1.3 GPU Compute Shaders (`.spv`):** Emits and decodes validated SPIR-V 1.3 `GLCompute` shaders directly in the browser.
- **Linux AArch64 & `x86_64` Static `W^X` ELF64 + PCE:** Emits downloadable native ELF64 and Proof-Carrying Executables (`PCE0000`).
- **Zero-Axiom Lean 4.35 CIC Proofs (`.export`):** Emits machine-checkable Lean 4 NDJSON v3.1.0 formal proof certificates (`0` axioms).

## Included Demos (`0 allow` · `0` imports)

- [`demos/mandelbrot_wasm.spar`](demos/mandelbrot_wasm.spar) — Interactive Mandelbrot & Julia explorer with a static `.rodata` color palette (**`1,525 B`**).
- [`demos/petri_wasm.spar`](demos/petri_wasm.spar) — Bit-packed 64-cell cellular automaton (Rule 110/30/90/184) and deterministic 4-place Petri net (**`1,928 B`**).
- [`demos/vector_simd_wasm.spar`](demos/vector_simd_wasm.spar) — Static `.rodata` vector dot products, IEEE-754 `f64` cosine kernel, and `bytes_find_byte` search (**`3,921 B`**).
