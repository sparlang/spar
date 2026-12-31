---
name: RFC / Feature Proposal
about: Propose a language, compiler, stdlib, or tooling enhancement for Spar
title: "[rfc] "
labels: ["rfc", "enhancement"]
assignees: []
---

## Summary & Motivation

<!-- What problem does this solve, and why does it belong in Spar? -->

## Alignment with `PRINCIPLES.md`

- **How does this align with `PRINCIPLES.md`?**
  <!-- Explain how this upholds Spar's core invariants (self-hosted simplicity, determinism, safety, zero bloat, auditability). -->
- **What `allow` capability (if any) does it require?**
  <!-- List exact capabilities required (or confirm `pure` / zero ambient authority). -->
- **What is its binary-size / zero-C impact?**
  <!-- Confirm zero C/LLVM/external toolchain dependencies and note any impact on compiler size, minimal binary floors (680 B aarch64 / 568 B x86_64 / <= 34 KB macos-arm64), or compile time. -->

## Proposed Design

<!-- Syntax, semantics, stdlib API, CLI flags, or IR/codegen details. Include a short `.spar` example. -->

```spar
# Example usage
```

## Security & Fail-Closed Considerations

<!-- What are the failure modes, edge cases, or sandbox/platform-parity constraints (Linux aarch64, Linux x86_64, Apple Silicon macOS)? -->

## Alternatives Considered

<!-- What simpler or existing approaches were evaluated? -->
