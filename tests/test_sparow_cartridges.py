#!/usr/bin/env python3
"""Comprehensive verification suite for examples/sparow_cartridges/*.spar.

Verifies:
  1. `spar check --strict` passes on all 3 showcase programs.
  2. All 3 showcases cross-compile cleanly with `--sandbox` across all 5 OS targets:
     aarch64, x86_64, macos-arm64, windows-x86_64, windows-arm64.
  3. Live native `--sandbox` execution in an isolated TEMP directory:
     - Demo 01 (RPG NPCs): exact cartridge magic ("SPRW"), hot-swap BARGAIN->SELL,
       SDFA cheat block, and 1-bit ML-DSA-65 + BLAKE3 anti-cheat rejection.
     - Demo 02 (Vibe-Check): valid JSON via json.loads() on every output line,
       CALM/TECHNICAL/PANICKED + Founder->Engineer HYPE flip, and 1-bit tamper rejection.
     - Demo 03 (Audio Synth): valid 44.1 kHz 16-bit mono RIFF WAVE files via wave.open(),
       non-silent/non-clipped RMS audio on both tracks, distinct waveforms,
       SDFA sour-note block, and 1-bit tamper rejection (refuses to write bad WAV).
"""

import json
import math
import os
import platform
import re
import struct
import subprocess
import sys
import tempfile
import wave

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPAR = os.environ.get("SPAR_BIN", os.path.join(ROOT, "bin", "spar"))
SHOWCASE_DIR = os.path.join(ROOT, "examples", "sparow_cartridges")
SHOWCASES = [
    "01_rpg_npc_cartridge.spar",
    "02_vibe_check_cartridge.spar",
    "03_music_synth_cartridge.spar",
]
TARGETS = ["aarch64", "x86_64", "macos-arm64", "windows-x86_64", "windows-arm64"]


def run_cmd(cmd, env=None):
    p = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout, p.stderr


def assert_sprw_magic(path):
    assert os.path.isfile(path), f"Missing cartridge file: {path}"
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 4096, f"Cartridge unexpectedly tiny ({len(data)} B): {path}"
    assert data[:4] == b"SPRW", f"Bad magic {data[:4]!r} in {path}"
    return len(data)


def validate_wav(path, expected_min_sec):
    assert os.path.isfile(path), f"Missing WAV file: {path}"
    with wave.open(path, "rb") as w:
        ch = w.getnchannels()
        sr = w.getframerate()
        sw = w.getsampwidth()
        n = w.getnframes()
        raw = w.readframes(n)
    assert ch == 1, f"Expected mono, got {ch}"
    assert sr == 44100, f"Expected 44100 Hz, got {sr}"
    assert sw == 2, f"Expected 16-bit PCM, got {sw * 8}-bit"
    dur = n / float(sr)
    assert dur >= expected_min_sec, f"WAV too short: {dur:.2f}s"
    samples = struct.unpack(f"<{n}h", raw)
    peak = max(abs(s) for s in samples)
    nonzero = sum(1 for s in samples if s != 0)
    rms = math.sqrt(sum(s * s for s in samples) / float(n))
    assert 10000 <= peak <= 32767, f"Unexpected peak amplitude {peak} in {path}"
    assert rms >= 2000.0, f"WAV RMS too quiet ({rms:.1f}) in {path}"
    assert nonzero > int(n * 0.95), f"Too many silent samples ({nonzero}/{n}) in {path}"
    return raw, dur, peak, rms


def main():
    passed = 0

    # 1. Strict check all 3 showcases
    for name in SHOWCASES:
        src = os.path.join(SHOWCASE_DIR, name)
        rc, out, err = run_cmd([SPAR, "check", "--strict", src])
        assert rc == 0, f"strict check failed for {name}:\n{out}\n{err}"
        assert "OK " in out, f"missing OK in strict check for {name}: {out}"
        passed += 1

    # 2. Cross-compile all 3 showcases with --sandbox across all 5 OS targets
    with tempfile.TemporaryDirectory(prefix="sparow_cart_test_") as td:
        for name in SHOWCASES:
            src = os.path.join(SHOWCASE_DIR, name)
            stem = name.replace(".spar", "")
            for tgt in TARGETS:
                out_bin = os.path.join(td, f"{stem}_{tgt}")
                rc, out, err = run_cmd([SPAR, "build", f"--target={tgt}", "--sandbox", src, "-o", out_bin])
                assert rc == 0, f"cross-build failed ({name} @ {tgt}):\n{out}\n{err}"
                assert os.path.isfile(out_bin) and os.path.getsize(out_bin) > 10000
                passed += 1

        # 3. Native sandboxed execution in isolated TEMP directory
        host_sys = platform.system().lower()
        host_arch = platform.machine().lower()
        if host_sys == "darwin":
            native_tgt = "macos-arm64"
        elif host_sys == "windows":
            native_tgt = "windows-arm64" if host_arch in ("aarch64", "arm64") else "windows-x86_64"
        else:
            native_tgt = "aarch64" if host_arch in ("aarch64", "arm64") else "x86_64"
        env = dict(os.environ)
        env["TEMP"] = td
        env["TMPDIR"] = td

        # --- Demo 01: RPG NPCs ---
        b1 = os.path.join(td, f"01_rpg_npc_cartridge_{native_tgt}")
        rc, out, err = run_cmd([b1], env=env)
        assert rc == 0, f"Demo 01 failed (rc={rc}):\n{out}\n{err}"
        assert "[Greedy Merchant] ML-DSA-65=OK | SDFA_cheat_blocked=true | action=BARGAIN | discount=15% (cap 15%) | price=170 gold" in out, out
        assert "[Generous Wizard] ML-DSA-65=OK | SDFA_cheat_blocked=true | action=SELL | discount=42% (cap 50%) | price=116 gold" in out, out
        assert "[REJECTED] Cartridge failed ML-DSA-65 + BLAKE3 anti-cheat check:" in out, out
        assert_sprw_magic(os.path.join(td, "greedy_merchant.sparow"))
        assert_sprw_magic(os.path.join(td, "generous_wizard.sparow"))
        passed += 1

        # --- Demo 02: Tweet Vibe-Check ---
        b2 = os.path.join(td, f"02_vibe_check_cartridge_{native_tgt}")
        rc, out, err = run_cmd([b2], env=env)
        assert rc == 0, f"Demo 02 failed (rc={rc}):\n{out}\n{err}"
        json_matches = re.findall(r"\[(Founder-Lens|Engineer-Lens)\]\s+(\{[^\n]+\})", out)
        assert len(json_matches) == 6, f"Expected 6 JSON verdicts, got {len(json_matches)}:\n{out}"
        verdicts = [(lens, json.loads(js)) for lens, js in json_matches]
        for lens, obj in verdicts:
            assert obj["sdfa_valid"] is True, obj
            assert obj["tone"] in ("CALM", "TECHNICAL", "HYPE", "PANICKED"), obj
            assert 0 <= obj["confidence"] <= 99, obj
        assert verdicts[0][1]["tone"] == "TECHNICAL"
        assert verdicts[1][1]["tone"] == "PANICKED"
        assert verdicts[2][1]["tone"] == "CALM"
        assert verdicts[3] == ("Founder-Lens", verdicts[3][1]) and verdicts[3][1]["tone"] == "TECHNICAL"
        assert verdicts[5] == ("Engineer-Lens", verdicts[5][1]) and verdicts[5][1]["tone"] == "HYPE"
        assert "[REJECTED] Tampered vibe cartridge:" in out, out
        assert_sprw_magic(os.path.join(td, "vibe_founder.sparow"))
        assert_sprw_magic(os.path.join(td, "vibe_engineer.sparow"))
        passed += 1

        # --- Demo 03: Generative Audio Synth ---
        b3 = os.path.join(td, f"03_music_synth_cartridge_{native_tgt}")
        rc, out, err = run_cmd([b3], env=env)
        assert rc == 0, f"Demo 03 failed (rc={rc}):\n{out}\n{err}"
        assert "[Lo-Fi Jazz (D-minor)] ML-DSA-65=OK | SDFA_sour_blocked=true | 84 BPM" in out, out
        assert "[Cyberpunk Arp (A-minor)] ML-DSA-65=OK | SDFA_sour_blocked=true | 132 BPM" in out, out
        assert "[REJECTED] Music cartridge failed ML-DSA-65 verification:" in out, out
        assert_sprw_magic(os.path.join(td, "lofi_jazz.sparow"))
        assert_sprw_magic(os.path.join(td, "cyberpunk_arp.sparow"))
        raw_lofi, dur_l, peak_l, rms_l = validate_wav(os.path.join(td, "lofi_jazz.wav"), 5.0)
        raw_cyb, dur_c, peak_c, rms_c = validate_wav(os.path.join(td, "cyberpunk_arp.wav"), 3.0)
        assert raw_lofi[:4000] != raw_cyb[:4000], "Lo-Fi and Cyberpunk WAVs must be distinct!"
        assert not os.path.exists(os.path.join(td, "lofi_jazz_bad.wav")), "Tampered cartridge must NOT write WAV!"
        passed += 1

    print(
        f"PASS: test_sparow_cartridges ({passed}/{passed} checks: "
        f"3 strict + 15 cross-target --sandbox builds + 3 native runtime/JSON/WAV/anti-tamper suites)"
    )
    print(f"Summary: {passed} PASS, 0 FAIL")


if __name__ == "__main__":
    main()
