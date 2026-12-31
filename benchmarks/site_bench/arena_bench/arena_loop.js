'use strict';

const t0 = process.hrtime.bigint();
let acc = 0;
for (let i = 0; i < 50000; i++) {
  const buf = new Uint8Array(4096);
  const hist = new Int32Array(512);
  let h = 2166136261;
  for (let k = 0; k < 128; k++) {
    const v = (i + (k * 13)) & 255;
    buf[k] = v;
    h = Math.imul(h ^ v, 16777619) & 0x7FFFFFFF;
    const slot = v & 511;
    hist[slot] += 1;
  }
  const reqId = `req-${i}`;
  acc = (acc + (h & 65535) + hist[i & 255] + reqId.length) & 0x7FFFFFFF;
}
const elapsedUs = (process.hrtime.bigint() - t0) / 1000n;
console.log(`CHECKSUM ${acc}`);
console.log(`ELAPSED_US ${elapsedUs}`);
