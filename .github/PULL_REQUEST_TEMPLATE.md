## Summary

<!-- Briefly describe what this PR changes and why. Link any related issues (e.g., Closes #123). -->

## Principles Adherence Checklist

Confirm alignment with [`PRINCIPLES.md`](../PRINCIPLES.md):

- [ ] **Zero-C / Zero-LLVM / Zero External Toolchain:** No C compiler, LLVM, assembler, linker, or third-party runtime dependency added.
- [ ] **Zero Ambient Authority:** New code declares minimal explicit `allow` capabilities; pure stdlib modules remain `"allowed":"pure"` with `"alloc_budget":0`.
- [ ] **Zero-Bloat Floors & Strict `W^X`:** Preserves the 680 B (`aarch64`) / 568 B (`x86_64`) / <= 34 KB (`macos-arm64`) minimal binary floors and strict `W^X` (no `RWE`, `INTERP`, or `DYNAMIC` segments).
- [ ] **Fail-Closed Security:** Unsupported security flags (such as `--sandbox` on unsupported targets) fail closed with non-zero exit and emit zero artifacts.
- [ ] **No Benchmark Hacks:** No workload-specific special cases, hidden caching, or benchmark-only shortcuts.

## Verification Checklist

- [ ] `make check-principles` passes locally
- [ ] `make test` passes (all 12 suites, 0 failures)
- [ ] `make fmt-check` passes
- [ ] If `stage1/spar1.spar` changed: `make bootstrap` succeeded with an exact 3-stage SHA-256 fixed point (or `make verify-bootstrap` verified)
- [ ] Red-Team / adversarial edge-case audit performed (malformed inputs, capability escapes, bounds/overflow edge cases)

## Benchmark / Test Results

| Check / Suite | Result | Details / Notes |
| --- | --- | --- |
| `make check-principles` | PASS / FAIL | e.g., 7/7 checks passed |
| `make verify-bootstrap` | PASS / FAIL / N/A | e.g., exact 3-stage SHA-256 match |
| `make test` | PASS / FAIL | e.g., 12/12 suites passed |
| Benchmarks (`make bench`, if applicable) | N/A | Before / after median numbers |
