#!/usr/bin/env python3
import json
import time

n = 5000
docs = []
in_bytes = 0
for i in range(n):
    lat = ((i * 73) + 19) % 400
    st = 200
    if (i % 19) == 0:
        st = 503
    if (i % 37) == 0:
        st = 429
    ok_s = "true" if st == 200 else "false"
    plen = 64 + ((i * 11) % 4096)
    s = f'{{"id":{i},"service":"svc-{i % 16}","latency_us":{lat},"status":{st},"ok":{ok_s},"payload_bytes":{plen}}}'
    in_bytes += len(s)
    docs.append(s)

t0 = time.monotonic_ns()
acc = 0
for s in docs:
    d = json.loads(s)
    ok_bit = 1 if d["ok"] else 0
    v = (
        d["id"]
        + d["latency_us"] * 3
        + d["status"] * 7
        + ok_bit * 13
        + len(d["service"]) * 17
        + d["payload_bytes"] * 5
    ) & 0x7FFFFFFF
    acc = (acc + v) & 0x7FFFFFFF
elapsed_us = (time.monotonic_ns() - t0) // 1000

print(f"INPUT_BYTES {in_bytes}")
print(f"CHECKSUM {acc}")
print(f"ELAPSED_US {elapsed_us}")
