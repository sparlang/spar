---
name: Bug Report
about: Report a compiler, runtime, stdlib, or security/sandbox bug in Spar
title: "[bug] "
labels: ["bug"]
assignees: []
---

## Summary

<!-- Clear, concise description of the bug. -->

## Minimal Reproducible `.spar` Snippet

```spar
allow stdout

run {
    print("repro")
}
```

## Steps to Reproduce

1. Run:
   ```bash
   ./bin/spar build repro.spar -o /tmp/repro
   /tmp/repro
   ```
2. Observe the failure or unexpected output.

## Expected Behavior

<!-- What should happen? -->

## Actual Behavior

<!-- Paste exact compiler diagnostics, exit code, or runtime output. -->

## Environment

- **Host OS & Architecture (`uname -a`):**
- **Target Flag (if cross-compiling):** (e.g., default `aarch64`, `--target=x86_64`, `--target=macos-arm64`)
- **Sandbox Flag (`--sandbox`):** Yes / No
- **Commit SHA (`git rev-parse --short HEAD`):**
- **Compiler SHA-256 (`sha256sum bin/spar` or `shasum -a 256 bin/spar`):**
