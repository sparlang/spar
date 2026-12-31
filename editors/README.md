# SparLang Editor & LSP Integrations

SparLang ships a standalone, zero-C, `--sandbox`-compatible **Language Server Protocol (LSP 3.17)** server written in pure SparLang at [`tools/spar_lsp.spar`](../tools/spar_lsp.spar) with `0 B` compiler bloat.

## Supported LSP Capabilities

| Capability | LSP Method | Backing SparLang Feature |
| :--- | :--- | :--- |
| Live Diagnostics | `textDocument/publishDiagnostics` | `bin/spar check --format=agent` (`E0xxx`, `W1xxx`, `P2xxx` on unsaved buffers) |
| Hover Docs & Layout | `textDocument/hover` | `bin/spar doc --md --symbol` (signatures, `pure`/effects, `given`/`ensure`, packed `record` layout) |
| Go to Definition | `textDocument/definition` | Same-file and imported `use` / `std/*` `fn`, `record`, `choice`, `trait` declarations |
| Document Outline | `textDocument/documentSymbol` | Top-level `allow`, `record`, `choice`, `trait`, `fn`, `pure fn`, and `run` |
| Canonical Formatting | `textDocument/formatting` | `bin/spar fmt` |
| Safe Quick-Fixes | `textDocument/codeAction` | `bin/spar check --fix-safe` (`quickfix` workspace edit, never mutates on-disk file directly) |

---

## 1. Build the Sandboxed `spar-lsp` Binary

From the SparLang repository root, compile [`tools/spar_lsp.spar`](../tools/spar_lsp.spar) with Landlock LSM + Seccomp-BPF sandboxing enabled (Linux):

```bash
./bin/spar build tools/spar_lsp.spar --sandbox -o bin/spar-lsp
```

The resulting executable is a static, strict `W^X`, zero-`libc` native binary with the following exact `allow` capability set:

- `stdin`, `stdout`, `alloc`, `clock` (byte-exact `stdin_read_n` JSON-RPC stdio framing, linear buffer allocation, high-entropy scratch file names)
- `fs.read(".")`, `fs.read("/tmp")`, `fs.write("/tmp")` (read-only workspace access plus scratch files strictly under `/tmp`)
- `proc("bin/spar")` (subprocess execution restricted solely to `bin/spar`)
- **Zero network authority:** no `net.listen` or `net.connect` capabilities are declared, so Linux Seccomp-BPF and macOS Seatbelt deny all network syscalls by default.

> [!NOTE]
> **Apple Silicon macOS (`--target=macos-arm64`) Seatbelt Note:** Relative path capabilities (`allow fs.read(".")`, `allow proc("bin/spar")`) are for Linux Landlock. On macOS, Seatbelt SBPL enforces strict absolute paths (`E0410`), so update those two lines in [`tools/spar_lsp.spar`](../tools/spar_lsp.spar) to your absolute workspace and compiler paths before building with `--sandbox`:
>
> ```spar
> allow fs.read("/path/to/spar")
> allow proc("/path/to/spar/bin/spar")
> ```

---

## 2. Visual Studio Code

The VS Code extension lives in [`editors/vscode/`](vscode/):

- Manifest: [`editors/vscode/package.json`](vscode/package.json)
- Language configuration: [`editors/vscode/language-configuration.json`](vscode/language-configuration.json)
- TextMate grammar: [`editors/vscode/syntaxes/spar.tmLanguage.json`](vscode/syntaxes/spar.tmLanguage.json)
- LSP client entrypoint: [`editors/vscode/src/extension.js`](vscode/src/extension.js)

### Quick Setup

```bash
cd editors/vscode
npm install
```

Open the repository in VS Code, launch the Extension Development Host (`F5` from [`editors/vscode/`](vscode/)), or package with `vsce package` and install the `.vsix`.

Optional `.vscode/settings.json` override:

```json
{
  "sparlang.lspPath": "bin/spar-lsp"
}
```

---

## 3. Neovim (Built-in `vim.lsp.start`)

Add the following to your Neovim config (`~/.config/nvim/init.lua`):

```lua
vim.filetype.add({
  extension = {
    spar = "spar",
  },
})

vim.api.nvim_create_autocmd("FileType", {
  pattern = "spar",
  callback = function(args)
    local root = vim.fs.root(args.buf, { "bin/spar", ".git" }) or vim.fn.getcwd()
    vim.lsp.start({
      name = "spar-lsp",
      cmd = { root .. "/bin/spar-lsp" },
      root_dir = root,
    })
  end,
})

-- Always-Canonical format-on-save for .spar buffers:
vim.api.nvim_create_autocmd("BufWritePre", {
  pattern = "*.spar",
  callback = function()
    vim.lsp.buf.format({ async = false })
  end,
})
```

---

## 4. Zed

Configure a custom language server in `~/.config/zed/settings.json` pointing at the compiled binary:

```json
{
  "lsp": {
    "spar-lsp": {
      "binary": {
        "path": "bin/spar-lsp",
        "arguments": []
      }
    }
  },
  "languages": {
    "SparLang": {
      "language_servers": ["spar-lsp"],
      "format_on_save": "on"
    }
  }
}
```

---

## 5. Always-Canonical CLI & Git Pre-Commit Hook

SparLang enforces one canonical formatting style without surprising mutations during `spar build`:

```bash
# Format or check an entire directory tree recursively (skips .git, stage0, bin, target):
./bin/spar fmt -w src/
./bin/spar fmt --check src/

# Fail check on non-canonical formatting (in addition to --strict zero-warning checks):
./bin/spar check --strict --strict-fmt src/main.spar

# Optional Git pre-commit hook (checks staged .spar files):
cp scripts/pre-commit-fmt.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
```

---

## 6. Running the Live Stdio LSP Test Suite

Verify the `--sandbox` binary, all LSP methods, security boundaries, and editor JSON manifests:

```bash
python3 tests/test_spar_lsp.py
```
