// ML-KEM (FIPS 203), the lattice key encapsulation behind X25519MLKEM768 and
// the other post-quantum TLS groups. The scanner plays the client: it makes a
// key pair, sends the public key, and decapsulates the server's ciphertext.
// encapsulate() is here so the code can be tested against itself and against
// NIST's vectors.
//
// Not constant-time. That is acceptable for this use only: every key is made
// for one scan of a public server and thrown away, and protects nothing.

import { concat } from './bytes.js';
import { sha3_256, sha3_512, shake128, shake256 } from './sha3.js';

const Q = 3329, N = 256;
export const PARAMS = {
  512: { k: 2, eta1: 3, eta2: 2, du: 10, dv: 4 },
  768: { k: 3, eta1: 2, eta2: 2, du: 10, dv: 4 },
  1024: { k: 4, eta1: 2, eta2: 2, du: 11, dv: 5 },
};
/** Byte lengths of the encapsulation key, decapsulation key and ciphertext. */
export const sizes = (level) => {
  const { k, du, dv } = PARAMS[level];
  return { publicKey: 384 * k + 32, privateKey: 768 * k + 96, ciphertext: 32 * (du * k + dv), sharedSecret: 32 };
};

// Powers of the 256th root of unity 17, in bit-reversed order (FIPS 203 appendix A).
const ZETAS = new Uint16Array(128), GAMMAS = new Uint16Array(128);
{
  const bitrev7 = (i) => { let r = 0; for (let b = 0; b < 7; b++) r |= ((i >> b) & 1) << (6 - b); return r; };
  const pow17 = (e) => { let r = 1; for (let i = 0; i < e; i++) r = (r * 17) % Q; return r; };
  for (let i = 0; i < 128; i++) { ZETAS[i] = pow17(bitrev7(i)); GAMMAS[i] = pow17(2 * bitrev7(i) + 1); }
}

function ntt(f) {
  for (let len = 128, i = 1; len >= 2; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i++];
      for (let j = start; j < start + len; j++) {
        const t = (zeta * f[j + len]) % Q;
        f[j + len] = (f[j] - t + Q) % Q;
        f[j] = (f[j] + t) % Q;
      }
    }
  }
  return f;
}
function inverseNtt(f) {
  for (let len = 2, i = 127; len <= 128; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i--];
      for (let j = start; j < start + len; j++) {
        const t = f[j];
        f[j] = (t + f[j + len]) % Q;
        f[j + len] = (zeta * (f[j + len] - t + Q)) % Q;
      }
    }
  }
  for (let j = 0; j < N; j++) f[j] = (f[j] * 3303) % Q;   // 128^-1 mod q
  return f;
}
/** acc += a * b, all in the NTT domain. */
function multiplyAdd(acc, a, b) {
  for (let i = 0; i < 128; i++) {
    const a0 = a[2 * i], a1 = a[2 * i + 1], b0 = b[2 * i], b1 = b[2 * i + 1];
    acc[2 * i] = (acc[2 * i] + a0 * b0 + ((a1 * b1) % Q) * GAMMAS[i]) % Q;
    acc[2 * i + 1] = (acc[2 * i + 1] + a0 * b1 + a1 * b0) % Q;
  }
  return acc;
}
const poly = () => new Int32Array(N);
const add = (a, b) => { for (let i = 0; i < N; i++) a[i] = (a[i] + b[i]) % Q; return a; };

/** Uniform polynomial in the NTT domain from SHAKE128(seed) by rejection sampling. */
function sampleNtt(seed) {
  const xof = shake128(seed), f = poly();
  for (let j = 0; j < N;) {
    const b = xof.squeeze(3);
    const d1 = b[0] | ((b[1] & 15) << 8), d2 = (b[1] >> 4) | (b[2] << 4);
    if (d1 < Q) f[j++] = d1;
    if (d2 < Q && j < N) f[j++] = d2;
  }
  return f;
}
/** Small polynomial from the centred binomial distribution. */
function sampleCbd(seed, nonce, eta) {
  const bytes = shake256(concat(seed, Uint8Array.of(nonce)), 64 * eta), f = poly();
  const bit = (i) => (bytes[i >> 3] >> (i & 7)) & 1;
  for (let i = 0; i < N; i++) {
    let x = 0, y = 0;
    for (let j = 0; j < eta; j++) { x += bit(2 * i * eta + j); y += bit(2 * i * eta + eta + j); }
    f[i] = (x - y + Q) % Q;
  }
  return f;
}
const compress = (x, d) => Math.floor(((x << d) + 1664) / Q) & ((1 << d) - 1);
const decompress = (y, d) => (y * Q + (1 << (d - 1))) >> d;

/** Pack polynomials, d bits per coefficient, little-endian bit order. */
function encode(polys, d) {
  const out = new Uint8Array((polys.length * N * d) / 8);
  let pos = 0;
  for (const f of polys) for (let i = 0; i < N; i++) for (let b = 0; b < d; b++, pos++) out[pos >> 3] |= ((f[i] >> b) & 1) << (pos & 7);
  return out;
}
function decode(bytes, d, count) {
  const polys = [];
  let pos = 0;
  for (let p = 0; p < count; p++) {
    const f = poly();
    for (let i = 0; i < N; i++) for (let b = 0; b < d; b++, pos++) f[i] |= ((bytes[pos >> 3] >> (pos & 7)) & 1) << b;
    polys.push(f);
  }
  return polys;
}
/** The public matrix, indexed [row][column]. */
function matrix(rho, k) {
  return Array.from({ length: k }, (_, i) => Array.from({ length: k }, (_, j) => sampleNtt(concat(rho, Uint8Array.of(j, i)))));
}

// ---- K-PKE (FIPS 203 section 5) ---------------------------------------------
function pkeEncrypt(level, ek, message, randomness) {
  const { k, eta1, eta2, du, dv } = PARAMS[level];
  const t = decode(ek.subarray(0, 384 * k), 12, k), a = matrix(ek.subarray(384 * k), k);
  let nonce = 0;
  const y = Array.from({ length: k }, () => ntt(sampleCbd(randomness, nonce++, eta1)));
  const e1 = Array.from({ length: k }, () => sampleCbd(randomness, nonce++, eta2));
  const e2 = sampleCbd(randomness, nonce, eta2);
  const u = e1.map((noise, i) => {
    const acc = poly();
    for (let j = 0; j < k; j++) multiplyAdd(acc, a[j][i], y[j]);   // transposed matrix
    return add(inverseNtt(acc), noise);
  });
  const acc = poly();
  for (let j = 0; j < k; j++) multiplyAdd(acc, t[j], y[j]);
  const v = add(add(inverseNtt(acc), e2), decode(message, 1, 1)[0].map((bit) => decompress(bit, 1)));
  return concat(encode(u.map((f) => f.map((x) => compress(x, du))), du), encode([v.map((x) => compress(x, dv))], dv));
}
function pkeDecrypt(level, dk, ciphertext) {
  const { k, du, dv } = PARAMS[level];
  const u = decode(ciphertext.subarray(0, 32 * du * k), du, k).map((f) => ntt(f.map((x) => decompress(x, du))));
  const v = decode(ciphertext.subarray(32 * du * k), dv, 1)[0].map((x) => decompress(x, dv));
  const s = decode(dk, 12, k), acc = poly();
  for (let j = 0; j < k; j++) multiplyAdd(acc, s[j], u[j]);
  inverseNtt(acc);
  return encode([v.map((x, i) => compress((x - acc[i] + Q) % Q, 1))], 1);
}

// ---- ML-KEM (FIPS 203 sections 6 and 7) -------------------------------------
/** Deterministic key generation from the two 32-byte seeds d and z. */
export function keygenFromSeed(level, d, z) {
  const { k, eta1 } = PARAMS[level];
  const g = sha3_512(concat(d, Uint8Array.of(k))), rho = g.subarray(0, 32), sigma = g.subarray(32);
  const a = matrix(rho, k);
  let nonce = 0;
  const s = Array.from({ length: k }, () => ntt(sampleCbd(sigma, nonce++, eta1)));
  const e = Array.from({ length: k }, () => ntt(sampleCbd(sigma, nonce++, eta1)));
  const t = e.map((noise, i) => { for (let j = 0; j < k; j++) multiplyAdd(noise, a[i][j], s[j]); return noise; });
  const publicKey = concat(encode(t, 12), rho);
  return { publicKey, privateKey: concat(encode(s, 12), publicKey, sha3_256(publicKey), z) };
}
export const keygen = (level) => keygenFromSeed(level, crypto.getRandomValues(new Uint8Array(32)), crypto.getRandomValues(new Uint8Array(32)));

/** FIPS 203 section 7.2: every 12-bit coefficient of a public key must be below q. */
function checkPublicKey(level, key) {
  if (key.length !== sizes(level).publicKey) throw new Error('ML-KEM public key has the wrong length');
  for (let i = 0; i < 384 * PARAMS[level].k; i += 3) {
    const low = key[i] | (key[i + 1] & 15) << 8, high = key[i + 1] >> 4 | key[i + 2] << 4;
    if (low >= Q || high >= Q) throw new Error('ML-KEM public key is not valid');
  }
}

/** Deterministic encapsulation with the 32-byte message m. */
export function encapsulateWith(level, publicKey, m) {
  checkPublicKey(level, publicKey);
  const g = sha3_512(concat(m, sha3_256(publicKey)));
  return { sharedSecret: g.slice(0, 32), ciphertext: pkeEncrypt(level, publicKey, m, g.subarray(32)) };
}
export const encapsulate = (level, publicKey) => encapsulateWith(level, publicKey, crypto.getRandomValues(new Uint8Array(32)));

/** Returns the 32-byte shared secret (a pseudorandom one for a tampered ciphertext). */
export function decapsulate(level, privateKey, ciphertext) {
  const { k } = PARAMS[level], size = sizes(level);
  if (privateKey.length !== size.privateKey) throw new Error('ML-KEM private key has the wrong length');
  if (ciphertext.length !== size.ciphertext) throw new Error('ML-KEM ciphertext has the wrong length');
  const dk = privateKey.subarray(0, 384 * k), ek = privateKey.subarray(384 * k, 768 * k + 32);
  const h = privateKey.subarray(768 * k + 32, 768 * k + 64), z = privateKey.subarray(768 * k + 64);
  if (sha3_256(ek).some((byte, i) => byte !== h[i])) throw new Error('ML-KEM private key is not valid');   // section 7.3
  const m = pkeDecrypt(level, dk, ciphertext);
  const g = sha3_512(concat(m, h));
  const again = pkeEncrypt(level, ek, m, g.subarray(32));
  let diff = 0;
  for (let i = 0; i < ciphertext.length; i++) diff |= ciphertext[i] ^ again[i];
  return diff === 0 ? g.slice(0, 32) : shake256(concat(z, ciphertext), 32);
}
