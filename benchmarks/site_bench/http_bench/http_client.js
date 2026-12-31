'use strict';

const http = require('http');

const port = Number(process.argv[2]);
if (!port) {
  console.error('usage: node http_client.js <port>');
  process.exit(1);
}

function getOne() {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: '/health',
        method: 'GET',
        agent: false,
        headers: { Connection: 'close' },
      },
      (res) => {
        if (res.statusCode !== 200) {
          reject(new Error(`status ${res.statusCode}`));
          return;
        }
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve(Buffer.concat(chunks)));
      }
    );
    req.on('error', reject);
    req.end();
  });
}

async function main() {
  const n = 200;
  const t0 = process.hrtime.bigint();
  let totalBytes = 0;
  let h = 2166136261;
  for (let i = 0; i < n; i++) {
    const body = await getOne();
    totalBytes += body.length;
    for (let k = 0; k < body.length; k++) {
      h = Math.imul(h ^ body[k], 16777619) & 0x7FFFFFFF;
    }
  }
  const elapsedUs = (process.hrtime.bigint() - t0) / 1000n;
  console.log(`TOTAL_BYTES ${totalBytes}`);
  console.log(`CHECKSUM ${h}`);
  console.log(`ELAPSED_US ${elapsedUs}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
