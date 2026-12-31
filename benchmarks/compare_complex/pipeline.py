#!/usr/bin/env python3
"""Apples-to-apples Python 3 (pure + optional NumPy mode) counterpart of pipeline.spar & pipeline.c."""

import sys
import time
from dataclasses import dataclass

USE_NUMPY = "--numpy" in sys.argv
if USE_NUMPY:
    import numpy as np

MASK63 = 0x7FFFFFFFFFFFFFFF
FNV_PRIME = 1099511628211


@dataclass
class TelemetryEvent:
    id: int
    latency_us: int
    status: int
    payload_bytes: int


def mod_pow_item(x: int) -> int:
    base = (x % 65521) + 3
    return pow(base, 65537, 65521)


def stage1_sieve(limit: int) -> int:
    flags = bytearray(limit + 1)
    i = 2
    while i * i <= limit:
        if flags[i] == 0:
            flags[i * i : limit + 1 : i] = b"\x01" * (((limit - i * i) // i) + 1)
        i += 1
    count = 0
    prev = 0
    gap_hash = 17
    for p in range(2, limit + 1):
        if flags[p] == 0:
            count += 1
            if prev > 0:
                gap = p - prev
                gap_hash = ((gap_hash * 31) + gap) & MASK63
            prev = p
    return (count * 1000000) + (gap_hash % 1000000)


def stage2_parallel_crypto(n: int) -> int:
    xs = list(range(1, n + 1))
    out = [mod_pow_item(x) for x in xs]
    return sum(out)


def stage3_matmul(dim: int, rounds: int) -> int:
    if USE_NUMPY:
        i = np.arange(dim, dtype=np.int64)[:, None]
        j = np.arange(dim, dtype=np.int64)[None, :]
        a = ((i * 131 + j * 17) % 97).astype(np.float64) * 0.01
        b = ((i * 37 + j * 101) % 89).astype(np.float64) * 0.01
        diag_sum = 0.0
        for _ in range(rounds):
            c = a @ b
            diag_sum += float(np.trace(c))
        return int(diag_sum * 1000.0)

    a = [[((i * 131 + j * 17) % 97) * 0.01 for j in range(dim)] for i in range(dim)]
    b = [[((i * 37 + j * 101) % 89) * 0.01 for j in range(dim)] for i in range(dim)]
    b_t = [[b[k][j] for k in range(dim)] for j in range(dim)]
    diag_sum = 0.0
    for _ in range(rounds):
        for i in range(dim):
            ai = a[i]
            # Compute full matrix C (apples-to-apples, not diagonal shortcut!)
            row = [sum(ai[k] * b_t[j][k] for k in range(dim)) for j in range(dim)]
            diag_sum += row[i]
    return int(diag_sum * 1000.0)


def fnv_mix(h: int, v: int) -> int:
    return (((h ^ v) & MASK63) * FNV_PRIME) & MASK63


def stage4_telemetry(n: int) -> int:
    h = 1469598103934665603
    anomalies = 0
    max_lat = 0
    for i in range(n):
        lat = ((i * 73) + 19) % 400
        st = 200
        if (i % 19) == 0:
            st = 503
        if (i % 37) == 0:
            st = 429
        plen = 64 + ((i * 11) % 4096)
        ev = TelemetryEvent(i, lat, st, plen)
        if ev.latency_us > 250 or ev.status >= 500:
            anomalies += 1
        if ev.latency_us > max_lat:
            max_lat = ev.latency_us
        h = fnv_mix(h, ev.id)
        h = fnv_mix(h, ev.latency_us)
        h = fnv_mix(h, ev.status)
        h = fnv_mix(h, ev.payload_bytes)
    return ((anomalies * 10000) + max_lat) ^ (h & 0xFFFFFFFF)


def main() -> None:
    t0 = time.monotonic_ns()
    c1 = stage1_sieve(2000000)
    t1 = time.monotonic_ns()
    c2 = stage2_parallel_crypto(500000)
    t2 = time.monotonic_ns()
    c3 = stage3_matmul(256, 3)
    t3 = time.monotonic_ns()
    c4 = stage4_telemetry(100000)
    t4 = time.monotonic_ns()

    print(f"CHECKSUMS {c1} {c2} {c3} {c4}")
    print(
        f"TIMINGS_US {(t1 - t0) // 1000} {(t2 - t1) // 1000} "
        f"{(t3 - t2) // 1000} {(t4 - t3) // 1000} {(t4 - t0) // 1000}"
    )


if __name__ == "__main__":
    main()
