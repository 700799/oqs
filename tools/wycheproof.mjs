// Runs the Wycheproof test vectors (https://github.com/C2SP/wycheproof, Apache-2.0) against the
// web scanner's own ML-KEM and ChaCha20-Poly1305 code.
//
//   node tools/wycheproof.mjs            downloads the vectors (9 MB), pinned to one commit and checked by hash
//   node tools/wycheproof.mjs DIR        uses the testvectors_v1 folder of a local copy instead
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

import { open } from '../src/chacha.js';
import * as mlkem from '../src/mlkem.js';

const COMMIT = 'cb2308fa39a7451e03405ef4796d62dc9924d82d';
const FILES = {
  'mlkem_512_keygen_seed_test.json': '877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85',
  'mlkem_512_encaps_test.json': '85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c',
  'mlkem_512_test.json': '18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20',
  'mlkem_512_semi_expanded_decaps_test.json': 'bb90c7997dc3695e52882608b7c79675a012c031dd50dc08e76c4775a762ad14',
  'mlkem_768_keygen_seed_test.json': 'fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4',
  'mlkem_768_encaps_test.json': '9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713',
  'mlkem_768_test.json': 'c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90',
  'mlkem_768_semi_expanded_decaps_test.json': 'e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a',
  'mlkem_1024_keygen_seed_test.json': 'cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5',
  'mlkem_1024_encaps_test.json': 'da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e',
  'mlkem_1024_test.json': '17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a',
  'mlkem_1024_semi_expanded_decaps_test.json': 'a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c',
  'chacha20_poly1305_test.json': 'fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d',
};

const bytes = (hex) => new Uint8Array(Buffer.from(hex, 'hex'));
const hex = (data) => Buffer.from(data).toString('hex');
const pair = (level, seed) => mlkem.keygenFromSeed(level, seed.slice(0, 32), seed.slice(32));

// Each returns whether the output matches the vector; refusing an input means throwing.
const RUN = {
  keygen_seed_test: (level, t) => { const key = pair(level, bytes(t.seed)); return hex(key.publicKey) === t.ek && hex(key.privateKey) === t.dk; },
  encaps_test: (level, t) => { const out = mlkem.encapsulateWith(level, bytes(t.ek), bytes(t.m)); return hex(out.ciphertext) === t.c && hex(out.sharedSecret) === t.K; },
  test: (level, t) => hex(mlkem.decapsulate(level, pair(level, bytes(t.seed)).privateKey, bytes(t.c))) === t.K,
  semi_expanded_decaps_test: (level, t) => hex(mlkem.decapsulate(level, bytes(t.dk), bytes(t.c))) === t.K,
};
const chacha = (t) => hex(open(bytes(t.key), bytes(t.iv), bytes(t.ct + t.tag), bytes(t.aad))) === t.msg;

async function load(name, folder) {
  if (folder) return readFile(join(folder, name));
  const resp = await fetch(`https://raw.githubusercontent.com/C2SP/wycheproof/${COMMIT}/testvectors_v1/${name}`, { signal: AbortSignal.timeout(60000) });
  if (!resp.ok) throw new Error(`${name}: HTTP ${resp.status}`);
  return Buffer.from(await resp.arrayBuffer());
}

let total = 0, failed = 0, skipped = 0;
for (const [name, expected] of Object.entries(FILES)) {
  const data = await load(name, process.argv[2]);
  if (createHash('sha256').update(data).digest('hex') !== expected) throw new Error(`${name} is not the pinned version`);
  const [, level, kind] = /^mlkem_(\d+)_(.+)\.json$/.exec(name) ?? [];
  const run = kind ? (t) => RUN[kind](Number(level), t) : chacha;
  for (const group of JSON.parse(data).testGroups) {
    for (const t of group.tests) {
      if (!kind && group.ivSize !== 96) { skipped++; continue; }        // other nonce sizes do not exist in TLS
      total++;
      let outcome;
      try { outcome = run(t) ? 'valid' : 'wrong output'; } catch { outcome = 'invalid'; }
      if (outcome === t.result) continue;
      if (failed++ < 10) console.log(`${name} test ${t.tcId} (${t.flags ?? ''} ${t.comment ?? ''}): expected ${t.result}, got ${outcome}`);
    }
  }
}
console.log(`Wycheproof: ${total} tests, ${failed} failed, ${skipped} skipped (nonce sizes TLS does not use)`);
if (failed || !total) process.exit(1);
