# Try SparLang in 60 Seconds

Go from zero to running, sandboxing, and cross-compiling native SparLang programs — plus WebAssembly — in under a minute. Everything lives inside one ~5 MB standalone binary (~1.5 MB compressed), so you don't need to install a C compiler, LLVM, Xcode, MSVC, Docker, or a package manager.

---

## Step 1: Download `spar` (~5 MB standalone / ~1.5 MB compressed)

### Fastest: One-Line Verified Installer (SHA-256 fail-closed, pinned to `v0.9.5`)

**Linux (`aarch64` / `x86_64`) & Apple Silicon macOS (`arm64`):**
```bash
curl -fsSL https://raw.githubusercontent.com/sparlang/spar/main/scripts/install.sh | SPAR_VERSION=v0.9.5 bash
export PATH="$HOME/.local/bin:$PATH"
```

**Windows (`x86_64` / `ARM64` PowerShell 5.1+ or 7+):**
```powershell
$env:SPAR_VERSION = "v0.9.5"; irm https://raw.githubusercontent.com/sparlang/spar/main/scripts/install.ps1 | iex
```

Prefer the fail-closed installers above (they download to a temporary directory and verify `SHA256SUMS.txt` before atomic installation). If you prefer to download manually, each block below fetches both the `v0.9.5` binary and `SHA256SUMS.txt` from the **same `v0.9.5` release tag** into a temporary directory and aborts on any SHA-256 mismatch before installing or executing.

> [!NOTE]
> The single `spar` binary works out of the box for the core language, kernel `--sandbox`, hardware SIMD, static `.rodata` `const` tables, `par for`, 5-target native cross-compilation, and `--target=wasm32`. If you also want all 50 built-in standard library modules (`use std/...`, including `.sparow` signed AI cartridges and `std/infer*`), clone the repo and set `SPAR_HOME` in [Step 3](#step-3-use-the-50-module-stdlib).

### Linux ARM64 (`aarch64`)

```bash
(
  set -euo pipefail
  TAG="v0.9.5"
  ASSET="spar-${TAG}-linux-aarch64"
  BASE="https://github.com/sparlang/spar/releases/download/${TAG}"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  curl -fsSL "${BASE}/${ASSET}" -o "${TMP}/${ASSET}"
  curl -fsSL "${BASE}/SHA256SUMS.txt" -o "${TMP}/SHA256SUMS.txt"
  (cd "$TMP" && grep -E "  ${ASSET}\$" SHA256SUMS.txt | sha256sum -c -)
  mkdir -p ~/.local/bin
  chmod +x "${TMP}/${ASSET}"
  mv -f "${TMP}/${ASSET}" ~/.local/bin/spar
)
export PATH="$HOME/.local/bin:$PATH"
spar --version
```

### Linux `x86_64`

```bash
(
  set -euo pipefail
  TAG="v0.9.5"
  ASSET="spar-${TAG}-linux-x86_64"
  BASE="https://github.com/sparlang/spar/releases/download/${TAG}"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  curl -fsSL "${BASE}/${ASSET}" -o "${TMP}/${ASSET}"
  curl -fsSL "${BASE}/SHA256SUMS.txt" -o "${TMP}/SHA256SUMS.txt"
  (cd "$TMP" && grep -E "  ${ASSET}\$" SHA256SUMS.txt | sha256sum -c -)
  mkdir -p ~/.local/bin
  chmod +x "${TMP}/${ASSET}"
  mv -f "${TMP}/${ASSET}" ~/.local/bin/spar
)
export PATH="$HOME/.local/bin:$PATH"
spar --version
```

### Apple Silicon macOS (`arm64`)

```bash
(
  set -euo pipefail
  TAG="v0.9.5"
  ASSET="spar-${TAG}-macos-arm64"
  BASE="https://github.com/sparlang/spar/releases/download/${TAG}"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  curl -fsSL "${BASE}/${ASSET}" -o "${TMP}/${ASSET}"
  curl -fsSL "${BASE}/SHA256SUMS.txt" -o "${TMP}/SHA256SUMS.txt"
  (cd "$TMP" && grep -E "  ${ASSET}\$" SHA256SUMS.txt | shasum -a 256 -c -)
  mkdir -p ~/.local/bin
  chmod +x "${TMP}/${ASSET}"
  mv -f "${TMP}/${ASSET}" ~/.local/bin/spar
  xattr -d com.apple.quarantine ~/.local/bin/spar 2>/dev/null || true
)
export PATH="$HOME/.local/bin:$PATH"
spar --version
```

### Windows `x86_64` (PowerShell)

```powershell
$ErrorActionPreference = "Stop"
$tag = "v0.9.5"
$asset = "spar-$tag-windows-x86_64.exe"
$base = "https://github.com/sparlang/spar/releases/download/$tag"
$tmp = Join-Path $env:TEMP ("spar-dl-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
try {
    Invoke-WebRequest -Uri "$base/$asset" -OutFile "$tmp\$asset"
    Invoke-WebRequest -Uri "$base/SHA256SUMS.txt" -OutFile "$tmp\SHA256SUMS.txt"
    $line = Get-Content "$tmp\SHA256SUMS.txt" | Where-Object { $_ -match "\s+$([regex]::Escape($asset))$" } | Select-Object -First 1
    if (-not $line) { throw "Missing checksum entry for $asset in SHA256SUMS.txt" }
    $expected = ($line -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash "$tmp\$asset" -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { throw "SHA-256 mismatch for $asset (expected $expected, got $actual)" }
    New-Item -ItemType Directory -Force -Path "$HOME\.local\bin" | Out-Null
    Move-Item -Force "$tmp\$asset" "$HOME\.local\bin\spar.exe"
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
$env:PATH = "$HOME\.local\bin;$env:PATH"
spar.exe --version
```

### Windows ARM64 (PowerShell)

```powershell
$ErrorActionPreference = "Stop"
$tag = "v0.9.5"
$asset = "spar-$tag-windows-arm64.exe"
$base = "https://github.com/sparlang/spar/releases/download/$tag"
$tmp = Join-Path $env:TEMP ("spar-dl-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
try {
    Invoke-WebRequest -Uri "$base/$asset" -OutFile "$tmp\$asset"
    Invoke-WebRequest -Uri "$base/SHA256SUMS.txt" -OutFile "$tmp\SHA256SUMS.txt"
    $line = Get-Content "$tmp\SHA256SUMS.txt" | Where-Object { $_ -match "\s+$([regex]::Escape($asset))$" } | Select-Object -First 1
    if (-not $line) { throw "Missing checksum entry for $asset in SHA256SUMS.txt" }
    $expected = ($line -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash "$tmp\$asset" -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { throw "SHA-256 mismatch for $asset (expected $expected, got $actual)" }
    New-Item -ItemType Directory -Force -Path "$HOME\.local\bin" | Out-Null
    Move-Item -Force "$tmp\$asset" "$HOME\.local\bin\spar.exe"
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
$env:PATH = "$HOME\.local\bin;$env:PATH"
spar.exe --version
```

---

## Step 2: 6 Short Examples You Can Run Right Now

Create a temporary scratch folder (`mkdir -p /tmp/try_spar && cd /tmp/try_spar`, or `mkdir $env:TEMP\try_spar; cd $env:TEMP\try_spar` on Windows) and try them in order.

### Example 1: 680-Byte Native Binary (`hello.spar`)

```bash
cat <<'EOF' > hello.spar
allow stdout

run {
    print("Hello!")
}
EOF

spar build hello.spar -o hello
./hello
wc -c hello
```

What you'll see:
- **Linux ARM64:** `680` bytes (static `W^X` ELF64, `0` shared libraries)
- **Linux `x86_64`:** `568` bytes (static `W^X` ELF64, `0` shared libraries)
- **Windows `x86_64`:** `2,048` bytes `hello.exe` (`0` CRT DLLs)
- **Windows ARM64:** `2,560` bytes `hello.exe` (`0` CRT DLLs)
- **Apple Silicon macOS:** `33,300` bytes (pure-Spar SHA-256 signed Mach-O, links only `libSystem.B.dylib`)

### Example 2: Capability Enforcement (`E0401`) & Kernel `--sandbox`

Programs start with **zero capabilities (`0 allow`)**. Watch the compiler reject an undeclared filesystem read at compile time, then compile a kernel-sandboxed binary (Landlock + Seccomp-BPF on Linux, Seatbelt SBPL on macOS, 3-layer Job/Mitigation/Low-IL on Windows):

```bash
cat <<'EOF' > denied.spar
allow stdout

run {
    # Fails at compile time with E0401: missing `allow fs.read`
    data = fs_read("hello.spar")
    print(len(data))
}
EOF

spar check denied.spar
```

Now grant `allow fs.read` + `allow alloc` and lock the binary into an OS kernel sandbox with `--sandbox`:

```bash
cat <<'EOF' > safe_cat.spar
allow stdout
allow fs.read
allow alloc

run {
    data = fs_read_nofollow("hello.spar", 4096)
    print("safely read {len(data)} bytes under kernel --sandbox")
}
EOF

spar build --sandbox safe_cat.spar -o safe_cat
./safe_cat
```

### Example 3: Contracts, Pure Functions & Built-In `spar test`

Write inline preconditions (`given`), postconditions (`ensure`), auto-packed range types, and executable `example` tests — with zero test framework dependencies:

```bash
cat <<'EOF' > contracts.spar
allow stdout

record Config {
    port: 1024..65535 = 8080
    retries: 0..10 = 3
    check retries <= 10
}

pure fn clamp_sum(nums: [int], limit: int) int {
    given len(nums) > 0 and limit > 0
    ensure it <= limit
    total = 0
    for n in nums {
        total += n
        if total >= limit { return limit }
    }
    return total
}

example clamp_sum {
    clamp_sum([10, 20, 30], 25) == 25
    clamp_sum([10, 20, 30], 100) == 60
}

run {
    cfg = Config()
    print("port={cfg.port} sum={clamp_sum([10, 20, 30], 45)}")
}
EOF

spar test contracts.spar
spar run contracts.spar
```

### Example 4: Hardware-Accelerated Pure SIMD (`bytes_dot_i8` & `bytes_crc32_update`)

Call hardware-accelerated NEON / SSE2 / CRC32 primitives directly from pure `0 allow` functions with bit-exact results across every CPU architecture:

```bash
cat <<'EOF' > simd_demo.spar
allow stdout
allow alloc

run {
    a = bytes_new(16)
    bytes_push_str(a, "ABCDEFGH12345678")
    b = bytes_new(16)
    bytes_push_str(b, "12345678ABCDEFGH")
    dot = bytes_dot_i8(a, 0, b, 0, 16)
    crc = bytes_crc32_update(0, a, 0, len(a))
    print("bytes_dot_i8={dot} crc32={crc}")
}
EOF

spar run simd_demo.spar
```

Expected output on **every** platform (Linux ARM64, Linux `x86_64`, macOS ARM64, Windows `x86_64`, Windows ARM64):

```text
bytes_dot_i8=57624 crc32=1055876233
```

### Example 5: Zero-SDK 5-Target Cross-Compilation from One Machine

Cross-compile `hello.spar` for all 5 supported OS/CPU targets right from your laptop — no Docker, no Xcode, no MSVC, no cross-linker:

```bash
spar build --target=aarch64        hello.spar -o hello-linux-arm64
spar build --target=x86_64         hello.spar -o hello-linux-x86_64
spar build --target=macos-arm64    hello.spar -o hello-macos-arm64
spar build --target=windows-x86_64 hello.spar -o hello-win-x64.exe
spar build --target=windows-arm64  hello.spar -o hello-win-arm64.exe
ls -lh hello-*
```

### Example 6: Zero-Import WebAssembly (`--target=wasm32`)

Compile pure SparLang directly to a tiny WebAssembly 1.0 module — no Emscripten, no LLVM, no `wasm-ld`:

```bash
cat <<'EOF' > math_wasm.spar
pure fn add_mul(a: int, b: int) int {
    return (a * b) + 17
}
EOF

spar build --target=wasm32 math_wasm.spar -o math_wasm.wasm
wc -c math_wasm.wasm
```

You can instantiate it right away in Node.js (or any browser) with zero imports:

```bash
node -e '
const fs = require("fs");
WebAssembly.instantiate(fs.readFileSync("math_wasm.wasm")).then(({instance}) => {
  console.log("add_mul(6, 5) =", instance.exports.add_mul(6n, 5n).toString());
});
'
```

And if a program uses `allow stdout` + `run { print("Hello!") }`, `spar build --target=wasm32` emits a ~136-byte WASI Preview 1 module that runs in `node:wasi` or a 6-line browser shim.

Want to build and run the live interactive browser demos (Mandelbrot & Julia fractals, Rule 110 / Petri net, and static `.rodata` vector search) powered by a 33-line vanilla JS host? Clone the repository in [Step 3](#step-3-use-the-50-module-stdlib) and build them from the repo root (see [Browser WebAssembly Playground](../playground/README.md)).

---

## Step 3: Use the 50-Module Stdlib

To unlock all 50 pure-SparLang standard library modules (`std/json`, `std/http`, `std/tls`, `std/quic`, `std/crypto`, `std/sparow*`, `std/infer*`, `std/gen_arena`, `std/mem`, `std/fixed`, `std/dfa`, `std/sync`, `std/fs`, etc.) and build the WebAssembly playground demos:

**Linux & macOS:**
```bash
# 1. Clone SparLang and point SPAR_HOME at it (so `use std/...` works from any directory)
git clone https://github.com/sparlang/spar.git ~/spar
cd ~/spar
export SPAR_HOME="$HOME/spar"
export SPAR_BIN="$(command -v spar)"   # Uses your installed host compiler (Linux ARM64 may also use ./bin/spar)

# 2. Try the live 5/5 POSIX kernel sandbox proof, a signed .sparow cartridge demo, or the interactive REPL
spar build --sandbox examples/sandbox_proof.spar -o /tmp/sandbox_proof && /tmp/sandbox_proof
spar run --sandbox examples/sparow_cartridges/01_rpg_npc_cartridge.spar
spar run examples/learn/01_hello.spar
spar repl

# 3. Build and serve the Browser WebAssembly Playground demos from the repository root
make playground-demos
python3 -m http.server 8080 -d playground
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/sparlang/spar.git "$HOME\spar"
cd "$HOME\spar"
$env:SPAR_HOME = "$HOME\spar"
$env:SPAR_BIN = (Get-Command spar.exe).Source

& $env:SPAR_BIN run examples\learn\01_hello.spar
& $env:SPAR_BIN build --sandbox examples\hello.spar -o "$env:TEMP\hello_sandbox.exe"
& "$env:TEMP\hello_sandbox.exe"
```

---

## Next Steps

- Launch the interactive [Browser WebAssembly Playground](../playground/README.md) (`0`-import `.wasm` demos).
- Follow the [8-step progressive tutorial](../examples/learn/README.md) or the [AI & Data track](../examples/ai_data/README.md).
- Read the [Language Specification](SPEC.md), [Plain-English Glossary](GLOSSARY.md), or [Technical Deep Dive](TECHNICAL_DEEP_DIVE.md).
- Inspect platform-specific guides: [Linux ARM64](platforms/GETTING_STARTED_ARM64_LINUX.md) · [Linux `x86_64`](platforms/GETTING_STARTED_X86_64_LINUX.md) · [Apple Silicon macOS](platforms/GETTING_STARTED_APPLE_SILICON.md) · [Windows](platforms/GETTING_STARTED_WINDOWS.md).
