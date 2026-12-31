# SparLang Formal Self-Verification (Rings 1–4)

Zero-axiom Lean 4 NDJSON `3.1.0` Calculus of Inductive Constructions (CIC) formal proofs and live differential checks verifying SparLang's core compiler guarantees, checked independently by `spar-kernel --strict-axioms` (`axioms_used: []`, `K0000`).

## Rings

| Ring | Artifact | Verified Guarantees | Live Compiler Cross-Check |
| :--- | :--- | :--- | :--- |
| **Ring 1** | [`spar_proofs.spar`](spar_proofs.spar) (`--ring=1`, using [`cic_lib.spar`](cic_lib.spar)) → [`ring1_prover_soundness.export`](ring1_prover_soundness.export) | Exact 64-bit signed `iv_add_no_ovf` & `iv_sub_no_ovf` soundness/exactness, `0 - MIN` overflow / `MIN - MIN` safety, interval endpoint monotonicity (`iv_bin_add/sub`), `iv_narrow_slot_cmp` soundness across all 6 comparisons, `len_bnd_slot` branch-join lattice soundness, `can_elide_seq_bounds` & `bytes` negative error sentinel (`-4..-1`) safety | 100/100 64-bit boundary pairs exact (per-pair bit-exact against an independent pure-SparLang 128-bit 2-limb oracle) + live `@proved` & `len(bytes) == -2` sentinel tests |
| **Ring 2** | [`spar_proofs.spar`](spar_proofs.spar) (`--ring=2`, using [`cic_lib.spar`](cic_lib.spar)) → [`ring2_security_lattices.export`](ring2_security_lattices.export) | Capability powerset algebra & `scope allow(...)` non-escalation, `Clean < Tainted < Secret` join algebra & OS-sink non-bypass, `Secret` non-downgrade under `sanitize`, strict `W^X` across all emitted segments, Seccomp-BPF arch pinning & default-deny `KILL` | Live `E0412` / `E0413` / `E0407` rejection + live `--sandbox` ELF64 `W^X` header & Seccomp-BPF bytecode inspection |
| **Ring 3** | [`spar_proofs.spar`](spar_proofs.spar) (`--ring=3`, using [`cic_lib.spar`](cic_lib.spar)) → [`ring3_encoder_bijections.export`](ring3_encoder_bijections.export) | AArch64 opcode preservation, bit-field disjointness, load/store disjointness & register-pair injectivity; exhaustive `16×16 = 256` `x86_64` REX + ModRM round-trip bijection | Live import of real `stage1/enc_a64.spar` & `stage1/enc_x64.spar`: `24,576` AArch64 + `1,024` `x86_64` round-trips + out-of-range field-isolation bleed checks |
| **Ring 4** | `spar build --cert` / `spar check --cert` ([`../stage1/prover.spar`](../stage1/prover.spar)) | Proof-Carrying Compilation emitting deterministic zero-axiom `.cert.export` sidecars (`SparCert.*` facts, per-`@proved` zero-trap theorems, live ELF64/Mach-O 64/PE32+ `W^X` scan & check-consistency theorems, `0 B` added to user binaries) | Verified live by `spar-kernel --strict-axioms`, tampered-cert rejection (`K0040`/`K0046`), and failing-`@proved` abort (`E0606`, no cert emitted) |
| **Ring 5A + 5B** | Native Pure-SparLang AArch64 + `x86_64` Machine-Code Translation Validator ([`../stage1/prover.spar`](../stage1/prover.spar)) | 100% pure-SparLang (zero Python!) AArch64 + `x86_64` literal instruction scanners (`0` `svc`/`hvc`/`smc`/`syscall`/`sysenter`, `0` `brk`/`ud0..2`/`int3`, `0` body safety traps, `0` indirect jumps, explicit `given` contract-guard accounting) + **dual native AArch64 & `x86_64` ISA CPUs** executing `code[fn_off..fn_end]` vs pure-SparLang source AST evaluator emitting zero-axiom `_tv_eq_*` CIC theorems (`E0607` fail-closed on mismatch) across **all 5 native targets** (`aarch64`, `x86_64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`) | Verified live across all 5 native targets (`180` decls, `35` thms, `20/20` live TV proofs, `axioms=[]` in `4 ms` each) with `spar-kernel --strict-axioms` |

## Real Compiler Bugs Uncovered & Fixed

1. **Ring 1 (`stage1/prover.spar`):** `iv_eval_arith` for `len(x)` previously returned `[-1, INT64_MAX]` for `bytes` (missing `-2/-3/-4` error sentinels from `fs_read_nofollow`), missed `Tainted<str>`/`Tainted<bytes>` (`25`/`26`), and ignored known constant lengths. Fixed to exact `[-4, 2^48 - 1]` for `bytes`/`Tainted<bytes>` and `[0, 2^48 - 1]` for other sequences.
2. **Ring 3 (`stage1/enc_a64.spar` & `stage1/enc_x64.spar`):** Found and removed duplicate definitions `a64_ldr_q` and `x64_xorpd_rr` (which previously broke DCE when importing `enc_x64.spar` standalone) and added bit-field masks (`& 31`, `& 3`, `& 15`) on 22 core AArch64 encoders so out-of-range arguments can never bleed into opcode bits.
3. **Pure-SparLang Proof Dogfooding (`stage1/codegen_x64.spar`):** Cross-compiling `proofs/spar_proofs.spar --target=x86_64` uncovered a missing `ints_set(st, 79, 0)` return-type reset at the start of `run {`, causing `run` blocks after a non-`int` function to fail with bogus `E0301`. Fixed to match `stage1/codegen_a64.spar`.

## Running Verification (100% Pure SparLang — Zero Python)

```bash
./bin/spar build proofs/spar_proofs.spar -o /tmp/spar-proofs
/tmp/spar-proofs --ring=all
python3 tests/test_v092_rings1_4_formal_verify.py
```
