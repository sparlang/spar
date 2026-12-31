'use strict';

const MASK63 = 0x7FFFFFFFFFFFFFFFn;
const FNV_PRIME = 1099511628211n;

function modPowItem(x) {
  let base = (x % 65521) + 3;
  let exp = 65537;
  let res = 1;
  for (let k = 0; k < 17; k++) {
    if ((exp & 1) === 1) {
      res = (res * base) % 65521;
    }
    base = (base * base) % 65521;
    exp >>= 1;
  }
  return res;
}

function stage1Sieve(limit) {
  const flags = new Uint8Array(limit + 1);
  for (let i = 2; i * i <= limit; i++) {
    if (flags[i] === 0) {
      for (let j = i * i; j <= limit; j += i) {
        flags[j] = 1;
      }
    }
  }
  let count = 0n;
  let prev = 0;
  let gapHash = 17n;
  for (let p = 2; p <= limit; p++) {
    if (flags[p] === 0) {
      count += 1n;
      if (prev > 0) {
        const gap = BigInt(p - prev);
        gapHash = ((gapHash * 31n) + gap) & MASK63;
      }
      prev = p;
    }
  }
  return (count * 1000000n) + (gapHash % 1000000n);
}

function stage2Crypto(n) {
  const xs = new Int32Array(n);
  const out = new Int32Array(n);
  for (let i = 0; i < n; i++) {
    xs[i] = i + 1;
  }
  for (let i = 0; i < n; i++) {
    out[i] = modPowItem(xs[i]);
  }
  let total = 0;
  for (let i = 0; i < n; i++) {
    total += out[i];
  }
  return total;
}

function stage3Matmul(dim, rounds) {
  const elems = dim * dim;
  const a = new Float64Array(elems);
  const b = new Float64Array(elems);
  const c = new Float64Array(elems);
  for (let i = 0; i < dim; i++) {
    for (let j = 0; j < dim; j++) {
      a[i * dim + j] = ((i * 131 + j * 17) % 97) * 0.01;
      b[i * dim + j] = ((i * 37 + j * 101) % 89) * 0.01;
    }
  }
  let diagSum = 0.0;
  for (let r = 0; r < rounds; r++) {
    c.fill(0.0);
    for (let i = 0; i < dim; i++) {
      const ci = i * dim;
      for (let k = 0; k < dim; k++) {
        const aik = a[ci + k];
        const bk = k * dim;
        for (let j = 0; j < dim; j++) {
          c[ci + j] += aik * b[bk + j];
        }
      }
    }
    for (let i = 0; i < dim; i++) {
      diagSum += c[i * dim + i];
    }
  }
  return Math.trunc(diagSum * 1000.0);
}

function fnvMix(h, v) {
  const x = (h ^ BigInt(v)) & MASK63;
  return (x * FNV_PRIME) & MASK63;
}

function stage4Telemetry(n) {
  let h = 1469598103934665603n;
  let anomalies = 0;
  let maxLat = 0;
  for (let i = 0; i < n; i++) {
    const lat = ((i * 73) + 19) % 400;
    let st = 200;
    if ((i % 19) === 0) st = 503;
    if ((i % 37) === 0) st = 429;
    const plen = 64 + ((i * 11) % 4096);
    const ev = { id: i, latency_us: lat, status: st, payload_bytes: plen };
    if (ev.latency_us > 250 || ev.status >= 500) {
      anomalies++;
    }
    if (ev.latency_us > maxLat) {
      maxLat = ev.latency_us;
    }
    h = fnvMix(h, ev.id);
    h = fnvMix(h, ev.latency_us);
    h = fnvMix(h, ev.status);
    h = fnvMix(h, ev.payload_bytes);
  }
  const low32 = Number(h & 0xFFFFFFFFn);
  return ((anomalies * 10000) + maxLat) ^ low32;
}

function main() {
  const t0 = process.hrtime.bigint();
  const c1 = stage1Sieve(2000000);
  const t1 = process.hrtime.bigint();
  const c2 = stage2Crypto(500000);
  const t2 = process.hrtime.bigint();
  const c3 = stage3Matmul(256, 3);
  const t3 = process.hrtime.bigint();
  const c4 = stage4Telemetry(100000);
  const t4 = process.hrtime.bigint();

  // JS bitwise ^ returns signed 32-bit; convert via BigInt for exact unsigned XOR
  const c4Exact = (BigInt(c4 >>> 0));
  // Verify exact unsigned 64-bit XOR in stage4Telemetry
  console.log(`CHECKSUMS ${c1} ${c2} ${c3} ${c4Exact}`);
  console.log(
    `TIMINGS_US ${(t1 - t0) / 1000n} ${(t2 - t1) / 1000n} ` +
    `${(t3 - t2) / 1000n} ${(t4 - t3) / 1000n} ${(t4 - t0) / 1000n}`
  );
}

main();
