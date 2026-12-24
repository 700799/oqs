// ChaCha20-Poly1305 (RFC 8439), decryption only. WebCrypto does not offer it,
// and some TLS 1.3 servers accept nothing else. Used to read the server's
// handshake flight, so speed and constant time do not matter here.

import { concat, equal } from './bytes.js';

const word = (b, i) => (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;
const rotl = (v, n) => (v << n) | (v >>> (32 - n));

function block(key, nonce, counter) {
  const init = new Uint32Array(16);
  init.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  for (let i = 0; i < 8; i++) init[4 + i] = word(key, 4 * i);
  init[12] = counter;
  for (let i = 0; i < 3; i++) init[13 + i] = word(nonce, 4 * i);
  const s = init.slice();
  const quarter = (a, b, c, d) => {
    s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 16); s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 8); s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 7);
  };
  for (let round = 0; round < 10; round++) {
    quarter(0, 4, 8, 12); quarter(1, 5, 9, 13); quarter(2, 6, 10, 14); quarter(3, 7, 11, 15);
    quarter(0, 5, 10, 15); quarter(1, 6, 11, 12); quarter(2, 7, 8, 13); quarter(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const v = (s[i] + init[i]) >>> 0;
    out[4 * i] = v; out[4 * i + 1] = v >>> 8; out[4 * i + 2] = v >>> 16; out[4 * i + 3] = v >>> 24;
  }
  return out;
}

const little = (bytes) => { let n = 0n; for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]); return n; };
function poly1305(key, message) {
  const p = (1n << 130n) - 5n, r = little(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  let acc = 0n;
  for (let i = 0; i < message.length; i += 16) acc = ((acc + little(concat(message.subarray(i, i + 16), Uint8Array.of(1)))) * r) % p;
  let tag = acc + little(key.subarray(16, 32));
  return Uint8Array.from({ length: 16 }, () => { const b = Number(tag & 255n); tag >>= 8n; return b; });
}

/** Decrypt `data` (ciphertext followed by the 16-byte tag). Throws when the tag is wrong. */
export function open(key, nonce, data, aad) {
  const text = data.subarray(0, data.length - 16), pad = (n) => new Uint8Array((16 - (n % 16)) % 16);
  const lengths = new Uint8Array(16);
  new DataView(lengths.buffer).setUint32(0, aad.length, true);
  new DataView(lengths.buffer).setUint32(8, text.length, true);
  const tag = poly1305(block(key, nonce, 0), concat(aad, pad(aad.length), text, pad(text.length), lengths));
  if (data.length < 16 || !equal(tag, data.subarray(data.length - 16))) throw new Error('authentication failed');
  const out = text.slice();
  for (let i = 0; i < out.length; i += 64) {
    const stream = block(key, nonce, 1 + i / 64);
    for (let j = i; j < Math.min(i + 64, out.length); j++) out[j] ^= stream[j - i];
  }
  return out;
}
