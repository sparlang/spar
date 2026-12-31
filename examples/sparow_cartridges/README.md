# `.sparow` Fun Cartridge Showcases (Game Boy Cartridges for Modern AI)

> **What is `.sparow` (SparLang Open Weights)?**
> A single-file, zero-copy (`mmap`), **FIPS 204 ML-DSA-65 + BLAKE3** post-quantum signed AI & policy cartridge.
> One file bundles:
> - **Quantized neural weights** (`Q8_0`, `F32`, `Q4_K`, `TQ1_58` 1.58-bit ternary)
> - **An embedded `"SCNT"` domain contract** (e.g., max shop discount cap, BPM/synth waveform, calibration profile)
> - **An embedded `"SDFA"` finite-state grammar** (O(1) per-token bitmask that mathematically blocks forbidden actions, broken JSON, or sour notes)
> - **Zero executable code** (`0` Python pickle, `0` Lua/Wasm VM, `0` dynamic linker — pure read-only data)

You compile your engine **once** with `--sandbox` (kernel Landlock + Seccomp / macOS Seatbelt / Windows Job+Mitigation) and hot-swap **~7.6 KB `.sparow` cartridges** at runtime — just like snapping a new Game Boy cartridge into a console.

---

## The 4 Tiny Showcases

| # | Showcase | Cartridges Produced | Measured Cartridge Size | What It Proves |
| :- | :--- | :--- | ---: | :--- |
| **1** | [`01_rpg_npc_cartridge.spar`](01_rpg_npc_cartridge.spar) | `greedy_merchant.sparow` vs `generous_wizard.sparow` | **7,609 B** each | Hot-swap AI RPG NPC brains + `"SCNT"` discount caps + `"SDFA"` anti-cheat lock (`CHEAT_FREE_GOLD` unreachable) + live 1-bit hex-edit rejection |
| **2** | [`02_vibe_check_cartridge.spar`](02_vibe_check_cartridge.spar) | `vibe_founder.sparow` vs `vibe_engineer.sparow` | **7,617 B** each | 100% offline, <1 ms tweet/message tone classifier; hot-swap lenses to flip a hype-borderline draft from `TECHNICAL` to `HYPE`, strict `"SDFA"` JSON output, 1-bit tamper rejection |
| **3** | [`03_music_synth_cartridge.spar`](03_music_synth_cartridge.spar) | `lofi_jazz.sparow` vs `cyberpunk_arp.sparow` | **7,761 B** each | Pure Zero-C 44.1 kHz 16-bit PCM `.wav` synthesizer (`0` FFmpeg, `0` libc): hot-swap 84 BPM D-minor Lo-Fi Rhodes -> 132 BPM A-minor Cyberpunk Arp with `"SDFA"` zero-sour-note scale lock |
| **4** | [`04_tinyasr_voice_cartridge.spar`](04_tinyasr_voice_cartridge.spar) | `tinyasr_base.sparow` + `tinyasr_en.sparow` / `tinyasr_es.sparow` | **8.2 KB** demo (**218 MB** base + **19 MB** lang pack on real Apache-2.0 `TelegramMessenger/TinyASR`) | Offline streaming Zipformer + RNN-T voice cartridges: hot-swap BLAKE3-pinned EN <-> ES language sidecars on a 16 kHz WAV stream with ML-DSA-65 anti-tamper lock |

---

## Run All 4 in 6 Seconds

```bash
# 1. Game Boy-style AI RPG NPCs (packs + swaps + rejects 1-bit cheat edit)
spar run --sandbox examples/sparow_cartridges/01_rpg_npc_cartridge.spar

# 2. Offline Tweet / Message Vibe-Check (swaps Founder-Lens <-> Engineer-Lens)
spar run --sandbox examples/sparow_cartridges/02_vibe_check_cartridge.spar

# 3. Generative Lo-Fi & Cyberpunk Audio Synth (writes playable lofi_jazz.wav & cyberpunk_arp.wav into $TEMP / $TMPDIR / /tmp)
spar run --sandbox examples/sparow_cartridges/03_music_synth_cartridge.spar

# 4. Offline TinyASR Streaming Voice Cartridges (hot-swaps EN <-> ES sidecars on 16 kHz WAV + rejects 1-bit tamper)
spar run --sandbox examples/sparow_cartridges/04_tinyasr_voice_cartridge.spar
```

*(Cross-platform verified across Linux AArch64, Linux `x86_64`, Apple Silicon macOS, Windows `x86_64`, and Windows ARM64 — use `./bin/spar` on Linux ARM64 or `& $env:SPAR_BIN` in Windows PowerShell.)*

---

## Why Game Developers & Modders Care

1. **Zero-Recompile Modding & Live-Ops:** Ship new NPC personalities, boss AIs, procedural music packs, or balance tuning as **~7.6 KB `.sparow` cartridges** — no engine patch, no shader rebuild, no `40 GB` redownload.
2. **Safe User Mods (Zero Arbitrary Code Execution):** Unlike `.dll`, `.so`, Python, or unboxed Lua mods, a `.sparow` cartridge is **pure read-only data + weights + state-machine tables**. A malicious mod cannot spawn a shell, read `~/.ssh`, or escape the engine sandbox.
3. **Post-Quantum Anti-Cheat Built Into the File Format:** Flip **1 single bit** in `greedy_merchant.sparow` with a hex editor to change `max_discount=15%` to `99%` and the engine's FIPS 204 **ML-DSA-65 + BLAKE3** check rejects the cartridge fail-closed before a single weight is read.
4. **Mathematically Impossible Exploits (`"SDFA"`):** Even if an AI NPC's neural weights hallucinate, the embedded deterministic automaton strictly masks out illegal actions (e.g. `CHEAT_FREE_GOLD`, out-of-schema JSON, out-of-key notes) in O(1) per step.
