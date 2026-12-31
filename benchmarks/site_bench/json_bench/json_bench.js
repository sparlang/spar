'use strict';

const n = 5000;
const docs = new Array(n);
let inBytes = 0;
for (let i = 0; i < n; i++) {
  const lat = ((i * 73) + 19) % 400;
  let st = 200;
  if ((i % 19) === 0) st = 503;
  if ((i % 37) === 0) st = 429;
  const ok = st === 200;
  const plen = 64 + ((i * 11) % 4096);
  const s = `{"id":${i},"service":"svc-${i % 16}","latency_us":${lat},"status":${st},"ok":${ok},"payload_bytes":${plen}}`;
  inBytes += s.length;
  docs[i] = s;
}

const t0 = process.hrtime.bigint();
let acc = 0;
for (let i = 0; i < n; i++) {
  const d = JSON.parse(docs[i]);
  const okBit = d.ok ? 1 : 0;
  const v = (d.id + d.latency_us * 3 + d.status * 7 + okBit * 13 + d.service.length * 17 + d.payload_bytes * 5) & 0x7FFFFFFF;
  acc = (acc + v) & 0x7FFFFFFF;
}
const elapsedUs = (process.hrtime.bigint() - t0) / 1000n;
console.log(`INPUT_BYTES ${inBytes}`);
console.log(`CHECKSUM ${acc}`);
console.log(`ELAPSED_US ${elapsedUs}`);
