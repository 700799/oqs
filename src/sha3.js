// SHA-3 and SHAKE (FIPS 202). WebCrypto on Node 22 and Cloudflare Workers has
// neither, and ML-KEM needs all four functions. Keccak-f[1600] is done on
// pairs of 32-bit words, following the Keccak team's compact reference.

const ROUND_CONSTANTS = [];   // [lo, hi] per round
const RHO_PI = [];            // [lane index, rotation] in the order the ρ and π steps visit lanes
{
  let r = 1;
  for (let round = 0; round < 24; round++) {
    let lo = 0, hi = 0;
    for (let j = 0; j < 7; j++) {
      r = ((r << 1) ^ ((r >> 7) * 0x71)) & 255;
      if (r & 2) { const bit = (1 << j) - 1; if (bit < 32) lo ^= 1 << bit; else hi ^= 1 << (bit - 32); }
    }
    ROUND_CONSTANTS.push([lo >>> 0, hi >>> 0]);
  }
  let x = 1, y = 0;
  for (let t = 0; t < 24; t++) {
    [x, y] = [y, (2 * x + 3 * y) % 5];
    RHO_PI.push([x + 5 * y, ((t + 1) * (t + 2) / 2) % 64]);
  }
}

/** The Keccak-f[1600] permutation on 25 lanes stored as lo, hi words. */
function permute(s) {
  const c = new Uint32Array(10);
  for (let round = 0; round < 24; round++) {
    // θ
    for (let x = 0; x < 5; x++) {
      c[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
      c[2 * x + 1] = s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
    }
    for (let x = 0; x < 5; x++) {
      const a = 2 * ((x + 4) % 5), b = 2 * ((x + 1) % 5);
      const lo = c[a] ^ ((c[b] << 1) | (c[b + 1] >>> 31)), hi = c[a + 1] ^ ((c[b + 1] << 1) | (c[b] >>> 31));
      for (let y = 0; y < 50; y += 10) { s[2 * x + y] ^= lo; s[2 * x + y + 1] ^= hi; }
    }
    // ρ and π
    let lo = s[2], hi = s[3];
    for (const [lane, rot] of RHO_PI) {
      const nextLo = s[2 * lane], nextHi = s[2 * lane + 1];
      if (rot === 0) { s[2 * lane] = lo; s[2 * lane + 1] = hi; }
      else if (rot < 32) { s[2 * lane] = (lo << rot) | (hi >>> (32 - rot)); s[2 * lane + 1] = (hi << rot) | (lo >>> (32 - rot)); }
      else if (rot === 32) { s[2 * lane] = hi; s[2 * lane + 1] = lo; }
      else { s[2 * lane] = (hi << (rot - 32)) | (lo >>> (64 - rot)); s[2 * lane + 1] = (lo << (rot - 32)) | (hi >>> (64 - rot)); }
      lo = nextLo; hi = nextHi;
    }
    // χ
    for (let y = 0; y < 50; y += 10) {
      for (let x = 0; x < 10; x++) c[x] = s[y + x];
      for (let x = 0; x < 10; x++) s[y + x] = c[x] ^ (~c[(x + 2) % 10] & c[(x + 4) % 10]);
    }
    // ι
    s[0] ^= ROUND_CONSTANTS[round][0];
    s[1] ^= ROUND_CONSTANTS[round][1];
  }
}

/** Sponge with byte-wise absorb and squeeze. rate in bytes; suffix 0x06 (SHA-3) or 0x1f (SHAKE). */
export class Sponge {
  constructor(rate, suffix) {
    this.rate = rate; this.suffix = suffix; this.pos = 0; this.squeezing = false;
    this.words = new Uint32Array(50);
    this.bytes = new Uint8Array(this.words.buffer);   // little-endian view, as on every supported platform
  }
  absorb(data) {
    for (const byte of data) {
      this.bytes[this.pos++] ^= byte;
      if (this.pos === this.rate) { permute(this.words); this.pos = 0; }
    }
    return this;
  }
  squeeze(length) {
    if (!this.squeezing) {
      this.bytes[this.pos] ^= this.suffix;
      this.bytes[this.rate - 1] ^= 0x80;
      permute(this.words);
      this.pos = 0; this.squeezing = true;
    }
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
      if (this.pos === this.rate) { permute(this.words); this.pos = 0; }
      out[i] = this.bytes[this.pos++];
    }
    return out;
  }
}

export const sha3_256 = (data) => new Sponge(136, 0x06).absorb(data).squeeze(32);
export const sha3_512 = (data) => new Sponge(72, 0x06).absorb(data).squeeze(64);
export const shake128 = (data) => new Sponge(168, 0x1f).absorb(data);          // returns the sponge: call .squeeze(n)
export const shake256 = (data, length) => new Sponge(136, 0x1f).absorb(data).squeeze(length);
