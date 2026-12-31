#!/usr/bin/env python3
import http.client
import sys
import time

if len(sys.argv) < 2:
    sys.stderr.write("usage: http_client.py <port>\n")
    sys.exit(1)

port = int(sys.argv[1])
n = 200

t0 = time.monotonic_ns()
total_bytes = 0
h = 2166136261
for _ in range(n):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/health", headers={"Connection": "close"})
    resp = conn.getresponse()
    if resp.status != 200:
        raise RuntimeError(f"bad status {resp.status}")
    body = resp.read()
    conn.close()
    total_bytes += len(body)
    for b in body:
        h = ((h ^ b) * 16777619) & 0x7FFFFFFF

elapsed_us = (time.monotonic_ns() - t0) // 1000
print(f"TOTAL_BYTES {total_bytes}")
print(f"CHECKSUM {h}")
print(f"ELAPSED_US {elapsed_us}")
