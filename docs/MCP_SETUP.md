# SparLang MCP v2 Server Setup (`spar_mcp`)

[`tools/spar_mcp.spar`](../tools/spar_mcp.spar) is a **standalone, zero-C, zero-`libc`, `--sandbox`-hardened Model Context Protocol (MCP) server** speaking line-delimited JSON-RPC 2.0 over `stdio`. It equips any MCP-capable LLM (Antigravity, Gemini CLI, Claude Code, Claude Desktop, Cursor, or custom agents) with live compiler-verified tools—keeping generated code faithful to SparLang's [Design Principles](../PRINCIPLES.md) while adding **`0 B`** of bloat to [`bin/spar`](../docs/ARCHITECTURE.md).

---

## 1. Build the Sandboxed Binary

From the SparLang repository root:

```bash
./bin/spar build --sandbox tools/spar_mcp.spar -o bin/spar_mcp
```

### Security & Trust Boundary (`--sandbox`)

`bin/spar_mcp` is compiled directly into a static `W^X` native executable with an explicit least-privilege capability manifest:

| Capability | Enforcement | Purpose |
| :--- | :--- | :--- |
| `allow stdin`, `allow stdout` | Seccomp-BPF (`read`/`write`) | Line-delimited JSON-RPC 2.0 over stdio |
| `allow alloc`, `allow clock` | Seccomp-BPF (`mmap`/`munmap`/`clock_gettime`) | Linear `O(L)` JSON buffers and unpredictable temp paths |
| `allow fs.read(".")` | **Linux Landlock LSM** (read-only on repo cwd) | Reads `guide/*.spar`, `docs/diagnostics/*.md`, `std/*.spar`, and `bin/spar` |
| `allow fs.write("/tmp")` | **Linux Landlock LSM** (write/unlink ONLY in `/tmp`) | Ephemeral `/tmp/spar_mcp_*.spar` verification files (unlinked on every exit path) |
| `allow proc("bin/spar")` | **Compiled exact-path `execve` allowlist** | Spawns ONLY `bin/spar` (zero `/bin/sh`, empty child `envp`, `512 MB` RAM & `5–10 s` CPU limits) |
| `net.*`, `env`, `ffi` | **Denied (not declared)** | Zero network, zero environment scraping, zero FFI |

> **macOS Apple Silicon (`--target=macos-arm64 --sandbox`) Note:** Darwin Seatbelt SBPL (`E0410`) requires canonical absolute paths in `allow fs.read(...)` and `allow proc(...)`. For a global or macOS Seatbelt install, update `allow fs.read(...)`, `allow proc(...)`, `spar_bin_path()`, and `repo_root_fallback()` in [`tools/spar_mcp.spar`](../tools/spar_mcp.spar) to your absolute install path (or always launch with `cwd` set to the repository root) before compiling.

---

## 2. Connect Your AI Coding Assistant

### Antigravity / Gemini CLI

Add `spar` to your MCP server configuration (`~/.gemini/settings.json` or workspace `.gemini/settings.json`) and install the SparLang skill from [`skills/sparlang/SKILL.md`](../skills/sparlang/SKILL.md):

```json
{
  "mcpServers": {
    "spar": {
      "command": "./bin/spar_mcp",
      "args": [],
      "cwd": "/path/to/spar"
    }
  }
}
```

Replace `/path/to/spar` with your local clone directory (run from the repository root so workspace-relative `bin/spar`, `std/`, `guide/`, and `docs/diagnostics/` resolve cleanly).

### Claude Code / Claude Desktop

**Claude Code CLI (from the SparLang repo root):**

```bash
claude mcp add spar -- ./bin/spar_mcp
```

**Claude Desktop (`claude_desktop_config.json`):**

```json
{
  "mcpServers": {
    "spar": {
      "command": "/path/to/spar/bin/spar_mcp",
      "args": [],
      "cwd": "/path/to/spar"
    }
  }
}
```

### Cursor

1. Add `.cursor/mcp.json` in your SparLang workspace:

```json
{
  "mcpServers": {
    "spar": {
      "command": "./bin/spar_mcp",
      "args": [],
      "cwd": "/path/to/spar"
    }
  }
}
```

2. Enable the SparLang Cursor rules file at [`editors/cursor/sparlang.mdc`](../editors/cursor/sparlang.mdc) (copy into `.cursor/rules/sparlang.mdc` in external projects).

---

## 3. Available MCP Tools (7 Tools)

| # | Tool Name | Purpose | Key Arguments |
| :--- | :--- | :--- | :--- |
| 1 | **`spar_principles`** | Returns SparLang's non-negotiable constitution, mission, least-privilege checklist, and "Do NOT Generate This" anti-pattern rules grounded in [`PRINCIPLES.md`](../PRINCIPLES.md). | `topic` *(optional)*: `"all"` \| `"security"` \| `"syntax"` \| `"perf"` \| `"anti_patterns"` |
| 2 | **`spar_stdlib_doc`** | Lists all 25 `std/*` modules with exact `allow` requirements (`module: "list"`) or runs live `bin/spar doc --json` so LLMs never hallucinate stdlib signatures. | `module` *(optional)*: `"list"`, `"json"`, `"std/crypto"`, ...; `symbol` *(optional)*: exact identifier (e.g. `"ml_dsa_65_keygen"`) |
| 3 | **`spar_verify_code`** | Verifies an inline SparLang snippet in one `< 10 ms` call: `spar check --format=agent`, `spar fmt --check`, `spar inspect --json`, and optional kernel-sandboxed `spar test`; returns distinct `ok`, `formatted`, and `tests_passed` fields (`run_tests` runs only `pure`/`stdout`/`alloc`/`clock` snippets). | `code` *(required, <= 49,152 B)*, `max_allow` *(optional CSV; `""` or `"pure"` for `0 allow`)*, `strict` *(default `true`)*, `run_tests` *(default `false`)* |
| 4 | **`spar_guide_list`** | Lists all 10 verified canonical recipes in [`guide/`](../guide/) with metadata, capabilities, and antipatterns. | `query` *(optional case-insensitive filter)* |
| 5 | **`spar_guide_get`** | Retrieves full verified source code of a canonical guide by `id`. | `id` *(required, e.g. `"durable_kv_store"`)* |
| 6 | **`spar_explain`** | Loads external diagnostic documentation from [`docs/diagnostics/`](diagnostics/). | `code` *(required: `E0xxx`, `W1xxx`, or `P2xxx`)* |
| 7 | **`spar_check`** | Runs `bin/spar check --diag=json` on an on-disk `.spar` file inside the sandboxed subprocess. | `file` *(required `.spar` path; `path` alias accepted)*, `max_allow` *(optional CSV; `""` or `"pure"` for `0 allow`)*, `strict` *(default `false`)* |

---

## 4. The Principles-First Verification Loop

For hallucination-free, principles-compliant SparLang generation, instruct your agent to follow this 4-step loop:

```text
1. spar_principles(topic: "all")
     └─► Align with Zero-C, pure-by-default (0 allow), contracts, and anti-pattern guardrails

2. spar_stdlib_doc(module: "list" | "<mod>", symbol?: "<fn>")
     └─► Fetch live compiler-verified signatures & exact `use std/<mod> allow ...` imports

3. spar_guide_list / spar_guide_get
     └─► Reuse verified canonical patterns (contracts, Secret, arena, WAL KV, PQC TLS)

4. spar_verify_code(code: "...", strict: true, max_allow: "<minimal>", run_tests: true)
     └─► Single-call gate returning distinct `ok`, `formatted`, and `tests_passed` fields:
         0 errors, 0 warnings (--strict), canonical formatting, verified least-privilege effects,
         and passing `example` tests under Landlock+Seccomp (`pure`/`stdout`/`alloc`/`clock` only)
         (on any E0xxx/W1xxx/P2xxx diagnostic, call spar_explain and fix at the root)
```

---

## 5. Related Documentation

- [Design Principles (Constitution)](../PRINCIPLES.md)
- [Compiler & Runtime Architecture](ARCHITECTURE.md)
- [AI Coding Assistant Contract](../AGENTS.md)
- [LLMs Index (`llms.txt`)](../llms.txt)
- [SparLang Agent Skill (`skills/sparlang/SKILL.md`)](../skills/sparlang/SKILL.md)
- [Cursor Rules (`editors/cursor/sparlang.mdc`)](../editors/cursor/sparlang.mdc)
