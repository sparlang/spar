# Spar Standard Library Specification: `std/crypto` (v0.1 Draft)

**Package:** `std/crypto`  
**Language:** Spar (`sparlang`)  
**Design Posture:** Post-Quantum by Default, Crypto-Agile, Zero-GC Secret Handling  
**Alignment:** NIST FIPS 203/204/205, NIST IR 8547, NSA CNSA 2.0  

---

## 1. Philosophy & Motivation

Modern systems languages cannot treat Post-Quantum Cryptography (PQC) as an optional third-party add-on. With NIST's finalized PQC standards (FIPS 203, 204, 205), the NIST IR 8547 transition roadmap, and NSA's CNSA 2.0 acceleration guidance, `std/crypto` is designed so that **the easiest, default path is quantum-resistant**, while deprecated classical algorithms are explicitly quarantined.

`std/crypto` lives in Spar's **Standard Library** to keep the core compiler small, while leveraging Spar's **Split Memory Model**, **implicit structural interfaces**, **AOT compiler**, and **zero-cost C/hardware FFI** to solve cryptographic pain points common in garbage-collected and interpreted languages.

---

## 2. Package Layout: PQC-First, Legacy Quarantined *(Proposed Draft Layout)*

> [!NOTE]
> **Draft Design Paths vs. Shipped `v0.9.5` Modules:** The hierarchical `std/crypto/*` paths below are **historical/proposed v0.1 draft design paths**. In shipped **`v0.9.5`**, these primitives live in the flat modules **`std/crypto`** (`std/crypto.spar`) and **`std/tls`** (`std/tls.spar`) (alongside `std/quic` and `std/x509`).

| Proposed Subpackage *(Shipped in `v0.9.5`)* | Default Primitives | Role & Standard |
| :--- | :--- | :--- |
| `std/crypto/kem` *(proposed — shipped in `std/crypto`)* | **ML-KEM-768** (default), **ML-KEM-1024** (CNSA 2.0), Hybrid `X25519+ML-KEM-768` | Key encapsulation (NIST FIPS 203). Reserves a clean slot for **HQC** (NIST's code-based backup). |
| `std/crypto/sign` *(proposed — shipped in `std/crypto`)* | **ML-DSA-65 / ML-DSA-87** (default), **SLH-DSA** (stateless hash-based backup) | Digital signatures (NIST FIPS 204 & 205). |
| `std/crypto/aead` *(proposed — shipped in `std/crypto`)* | **AES-256-GCM**, **XChaCha20-Poly1305** | Authenticated symmetric encryption (256-bit keys remain quantum-resistant). |
| `std/crypto/hash` *(proposed — shipped in `std/crypto`)* | **SHA-384**, **SHA-512**, **SHA3-256/512**, **BLAKE3** | Cryptographic hashing and KDFs (`HKDF`). |
| `std/crypto/tls` *(proposed — shipped in `std/tls`)* | TLS 1.3 with hybrid PQC key exchange enabled by default | Secure transport with zero-config PQC negotiation. |
| `std/crypto/legacy` *(proposed — gated via `--strict-pqc` in `std/crypto`)* | RSA, ECDSA, ECDH | Quarantined for legacy interoperability only. Triggers a compiler error under `--strict-pqc` (`E0408`). |

### Enforcing Legacy Quarantine in `spar.toml` *(Proposed Draft Syntax)*

In this v0.1 draft, importing proposed `std/crypto/legacy` was envisioned as emitting a compile-time warning (in shipped `v0.9.5`, pass `--strict-pqc` to enforce `E0408` against classical-only primitives in `std/crypto` / `std/tls`):

```toml
[crypto]
profile = "cnsa-2.0" # Options: "default", "hybrid", "cnsa-2.0"
allow_legacy = ["rsa-oaep"] # Explicitly audited exceptions
```

---

## 3. Architectural Advantages in Spar

### 3.1. Crypto-Agility via Implicit Interfaces

Both NIST and the NSA emphasize cryptographic agility—the ability to swap algorithms via configuration without rewriting application code. Using Spar's implicit structural interfaces, `std/crypto` exposes clean behavioral contracts:

```spar
type KEM interface:
    encapsulate(pub PublicKey) -> (Ciphertext, Secret[32], error)
    decapsulate(priv PrivateKey, ct Ciphertext) -> (Secret[32], error)

type Signer interface:
    sign(msg []byte) -> (Signature, error)
    verify(pub PublicKey, msg []byte, sig Signature) -> bool

type AEAD interface:
    seal(plaintext []byte, associated_data []byte) -> ([]byte, error)
    open(ciphertext []byte, associated_data []byte) -> ([]byte, error)
```

Application code accepts `crypto.KEM` or `crypto.Signer` rather than hardcoding `ML-KEM-768`, allowing enterprise policies to upgrade from `ML-KEM-768` to `ML-KEM-1024` or `HQC` through configuration alone.

### 3.2. Zero-GC Secret Memory (`crypto.Secret[N]`)

Garbage-collected languages risk leaving private keys and session secrets lingering in heap memory until collection or heap compaction. Spar's **Split Memory Model** solves this natively:

* **Non-GC Allocation:** `crypto.Secret[N]` allocates in the deterministic **Data Plane** (outside the Control Plane GC heap).
* **Memory Locking:** Uses OS-level page locking (`mlock` / `VirtualLock`) where supported to prevent secrets from being swapped to disk.
* **Deterministic Zeroization:** Buffers are securely zeroed (`explicit_bzero` / volatile scrub) the instant the value leaves scope.
* **Anti-Leak Guarantees:** `crypto.Secret[N]` deliberately omits `Stringer` and serialization traits—attempting to pass a secret to `fmt.println`, JSON encoders, or loggers is a **compile-time error**.

### 3.3. Compile-Time CBOM Generation (`spar build --cbom`)

NSA transition guidance highlights maintaining an automated Cryptography Bill of Materials (CBOM) in CycloneDX format. Because Spar is statically typed and AOT-compiled, the compiler walks the reachable call graph at build time and emits a verified `cbom.json`:

```bash
spar build --release --cbom=dist/cbom.json
```

The generated CBOM automatically inventories:
* Every cryptographic algorithm and parameter set compiled into the binary (e.g., `ML-KEM-1024`, `AES-256-GCM`).
* Key sizes and compliance profile (`default`, `hybrid`, or `cnsa-2.0`).
* Any reachable `std/crypto/legacy` imports and their exact source file locations.

### 3.4. Zero-Overhead Hardware Acceleration

Using Spar's zero-cost C/assembly FFI (with no `cgo`-style stack-switching tax), `std/crypto` dispatches directly to:
* CPU vector and crypto extensions (AES-NI, AVX-512, ARMv8 Crypto, NEON).
* Optional FIPS 140-3 validated C/assembly cryptographic modules at link time.

---

## 4. Example Usage

### Post-Quantum Hybrid Encryption

High-level, misuse-resistant defaults paired with Spar's `?` error propagation and automatic secret zeroization:

```spar
import "std/crypto"
import "std/crypto/kem"
import "std/crypto/aead"

fn encrypt_payload(recipient_pub kem.PublicKey, data []byte) -> ([]byte, error):
    # Defaults to ML-KEM-768 (or policy-configured CNSA 2.0 ML-KEM-1024)
    # shared_secret is a Data-Plane crypto.Secret[32], auto-zeroized on return
    ciphertext_key, shared_secret = kem.encapsulate(recipient_pub)?

    # Authenticated encryption via AES-256-GCM; nonce handled automatically
    cipher = aead.new(shared_secret)?
    sealed = cipher.seal(data, associated_data: ciphertext_key)?

    return crypto.pack(ciphertext_key, sealed), nil
```

### Digital Signatures (ML-DSA)

```spar
import "std/crypto/sign"

fn sign_artifact(priv sign.PrivateKey, payload []byte) -> (sign.Signature, error):
    # Defaults to ML-DSA-65 (or ML-DSA-87 under CNSA 2.0 profile)
    sig = sign.sign(priv, payload)?
    return sig, nil
```

---

## 5. Toolchain Integration

| Command | Description |
| :--- | :--- |
| `spar build --cbom` | Emits a CycloneDX-compatible Cryptography Bill of Materials (`cbom.json`) from the compiled call graph. |
| `spar check --pqc-audit` | Static analysis pass that flags any `std/crypto/legacy` usage or non-compliant key sizes. |
| `spar test --fips-selftest` | Runs Known Answer Tests (KATs) against all linked cryptographic primitives. |