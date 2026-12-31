#!/usr/bin/env python3
import time

t0 = time.monotonic_ns()
acc = 0
for i in range(50000):
    buf = bytearray(4096)
    hist = [0] * 512
    h = 2166136261
    for k in range(128):
        v = (i + (k * 13)) & 255
        buf[k] = v
        h = ((h ^ v) * 16777619) & 0x7FFFFFFF
        slot = v & 511
        hist[slot] += 1
    req_id = f"req-{i}"
    acc = (acc + (h & 65535) + hist[i & 255] + len(req_id)) & 0x7FFFFFFF

elapsed_us = (time.monotonic_ns() - t0) // 1000
print(f"CHECKSUM {acc}")
print(f"ELAPSED_US {elapsed_us}")
