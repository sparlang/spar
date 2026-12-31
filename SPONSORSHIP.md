# Supporting & Sponsoring SparLang (100% Open Source — Apache-2.0 / MIT)

**SparLang core (`sparlang/spar`)** is — and will remain — **100% open source** under dual **Apache License, Version 2.0 / MIT** licensing (`LICENSE-APACHE`, `LICENSE-MIT`, `NOTICE`). Standalone binaries compiled with SparLang belong 100% to their authors with zero runtime attribution required.

---

## Why Sponsor Full-Time Development?

Modern software stacks carry massive hidden costs in **security attack surface**, **DRAM consumption**, and **unnecessary GPU spend**. Funding full-time SparLang development accelerates four public-good deliverables:

1. **SparLang 1.0 & Self-Hosted 8-Target Typed-SSA Compiler (`stage2_proto`):**
   - Native zero-C codegen for Linux (`aarch64`, `x86_64`, `riscv64`), macOS (`arm64`), Windows (`x86_64`, `arm64`), WebAssembly (`wasm32`), Vulkan SPIR-V 1.3, and WebGPU WGSL 1.0.
2. **Bare-Metal Hardware Verification Lab:**
   - Dedicated CI & hardware verification for currently cross-compiled targets: **Qualcomm Snapdragon X (Windows `arm64` / `0xAA64`)**, **Linux `riscv64`**, and discrete **Vulkan / WebGPU** rigs.
3. **Zero-Axiom Formal Verification (`K0000`, `axioms=0`):**
   - Expanding machine-checked Proof-Carrying Executables (PCEs) across the SparLang compiler and standard library.
4. **Post-Quantum Cryptography & Kernel-Sandboxed Standard Library:**
   - Advancing CNSA 2.0 Level 5 cryptography (`ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA-SHA2-256f`), hybrid TLS 1.3 / QUIC, and least-privilege kernel sandboxing across Linux, macOS, Windows, and WebAssembly.

---

## Ways to Support

### 1. Individual & Corporate GitHub Sponsors
- **Community Backer ($10–$50/mo):** Helps cover bare-metal CI hardware (ARM64, Apple Silicon, Windows `x86_64` & Snapdragon X `arm64`, RISC-V) and ongoing open-source maintenance.
- **Team Sponsor ($250–$1,000/mo):** Logo/link in `README.md`, prioritized bug triage, and quarterly roadmap input.

### 2. Open-Source Infrastructure & Security Grants
- Open to equity-free public-interest grants (e.g., NLnet NGI0, OpenSSF Alpha-Omega, Sovereign Tech Agency, Mozilla/Linux Foundation security initiatives) with transparent milestone-based deliverables.

### 3. Evaluation & Founding Design Partners (2–3 Engineering Organizations)
- Pre-1.0 evaluation and engineering design-partner collaboration (research & prototype feedback prior to independent security audits) on:
  - Evaluating **CNSA 2.0 post-quantum cryptography & kernel `--sandbox`** in edge, endpoint, or cloud security prototypes
  - Evaluating **zero-C `--sandbox` binaries** as lightweight alternatives to heavy Node/Python/Go sidecars
  - Prototyping **zero-axiom formal verification** and deterministic simulation pipelines

---

## Contact

- **Creator:** Kirtan Desai (`@kirtandesai`)
- **Repository:**
  - `https://github.com/sparlang/spar`
- **Inquiries:** Open a GitHub Discussion or reach out via `@kirtandesai` on GitHub / X / LinkedIn.
