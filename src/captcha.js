// Built-in image CAPTCHA: no account, no third party, no dependencies.
//
// A short code is drawn into a small PNG with a bitmap font, then jittered,
// sheared, warped and overlaid with lines and speckle. The image is the only
// place the code appears; the accompanying id is an HMAC over the code, so
// the server stays stateless.
//
// This stops casual bots and scripts. It will not stop someone willing to run
// OCR against it, which is why it is layered with proof of work and rate
// limits, and why Cloudflare Turnstile can replace it.

import { ascii, concat, hex, random, randomInt, u32 } from './bytes.js';

export const ALPHABET = 'ACDEHJKLMNPTUWXY34679';   // no look-alikes (0/O, 1/I, 5/S, 8/B, 2/Z, G/6, Q, V/U, F/P/R)
export const LENGTH = 5;
export const WIDTH = 220, HEIGHT = 76;
const CELL = 7;

const FONT = {
  A: '01110 10001 10001 11111 10001 10001 10001', C: '01110 10001 10000 10000 10000 10001 01110',
  D: '11110 10001 10001 10001 10001 10001 11110', E: '11111 10000 10000 11110 10000 10000 11111',
  H: '10001 10001 10001 11111 10001 10001 10001', J: '00111 00010 00010 00010 00010 10010 01100',
  K: '10001 10010 10100 11000 10100 10010 10001', L: '10000 10000 10000 10000 10000 10000 11111',
  M: '10001 11011 10101 10101 10001 10001 10001', N: '10001 11001 10101 10011 10001 10001 10001',
  P: '11110 10001 10001 11110 10000 10000 10000', T: '11111 00100 00100 00100 00100 00100 00100',
  U: '10001 10001 10001 10001 10001 10001 01110', W: '10001 10001 10001 10101 10101 11011 10001',
  X: '10001 10001 01010 00100 01010 10001 10001', Y: '10001 10001 01010 00100 00100 00100 00100',
  3: '11110 00001 00001 01110 00001 00001 11110', 4: '00010 00110 01010 10010 11111 00010 00010',
  6: '00110 01000 10000 11110 10001 10001 01110', 7: '11111 00001 00010 00100 01000 01000 01000',
  9: '01110 10001 10001 01111 00001 00010 01100',
};
const uniform = (lo, hi) => lo + (crypto.getRandomValues(new Uint32Array(1))[0] / 2 ** 32) * (hi - lo);

export const randomText = () => Array.from({ length: LENGTH }, () => ALPHABET[randomInt(0, ALPHABET.length - 1)]).join('');
export const normalise = (answer) => String(answer).toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 16);

export async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(new Uint8Array(await crypto.subtle.sign('HMAC', key, ascii(text)))).slice(0, 32);
}
/** Constant-time comparison of two short strings. */
export function sameText(a, b) {
  let diff = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i % (b.length || 1));
  return diff === 0;
}

/**
 * Opaque id binding a timestamp and nonce to the expected answer and to the
 * puzzle issued with the image. The puzzle works once, so the image does too.
 */
export async function sign(secret, answer, puzzle = '', now = Date.now() / 1000) {
  const stamp = `${Math.floor(now)}.${hex(random(8))}`;
  return `${stamp}.${await hmacHex(secret, `captcha:${stamp}:${puzzle}:${normalise(answer)}`)}`;
}

/** null if `answer` matches `captchaId`, which is still fresh and came with `puzzle`; else a reason. */
export async function verify(secret, captchaId, answer, puzzle, ttl, now = Date.now() / 1000) {
  if (typeof captchaId !== 'string' || captchaId.length > 100 || typeof answer !== 'string') return 'Type the characters from the image.';
  const parts = captchaId.split('.');
  if (parts.length !== 3 || !/^\d+$/.test(parts[0])) return 'Invalid verification.';
  const age = now - Number(parts[0]);
  if (!(age >= -5 && age <= ttl)) return 'The image expired. Here is a new one.';
  const expected = await hmacHex(secret, `captcha:${parts[0]}.${parts[1]}:${puzzle}:${normalise(answer)}`);
  return sameText(expected, parts[2]) ? null : 'Those characters did not match. Here is a new image.';
}

const CRC = Uint32Array.from({ length: 256 }, (_, n) => { for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1; return n >>> 0; });
function crc32(data) {
  let c = 0xffffffff;
  for (const byte of data) c = CRC[(c ^ byte) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
async function deflate(data) {
  const stream = new Blob([data]).stream().pipeThrough(new CompressionStream('deflate'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}
/** Greyscale 8-bit PNG from WIDTH*HEIGHT pixel values. */
export async function png(pixels) {
  const raw = new Uint8Array((WIDTH + 1) * HEIGHT);
  for (let y = 0; y < HEIGHT; y++) raw.set(pixels.subarray(y * WIDTH, (y + 1) * WIDTH), y * (WIDTH + 1) + 1);
  const chunk = (kind, data) => { const body = concat(ascii(kind), data); return concat(u32(data.length), body, u32(crc32(body))); };
  return concat(Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a),
    chunk('IHDR', concat(u32(WIDTH), u32(HEIGHT), Uint8Array.of(8, 0, 0, 0, 0))),
    chunk('IDAT', await deflate(raw)), chunk('IEND', new Uint8Array(0)));
}

/** Draw `text` as a distorted greyscale PNG; returns the PNG bytes. */
export async function render(text) {
  const canvas = new Uint8Array(WIDTH * HEIGHT);   // 1 = ink
  let x = randomInt(6, 10);
  for (const ch of text) {
    const rows = FONT[ch].split(' ');
    const top = randomInt(6, HEIGHT - 7 * CELL - 6), shear = uniform(-0.22, 0.22);
    rows.forEach((bits, r) => {
      for (let c = 0; c < bits.length; c++) {
        if (bits[c] !== '1') continue;
        for (let dy = 0; dy < CELL; dy++) {
          const yy = top + r * CELL + dy, shift = Math.trunc(shear * (r * CELL + dy - 3.5 * CELL));
          for (let dx = 0; dx < CELL; dx++) {
            const xx = x + c * CELL + dx + shift;
            if (xx >= 0 && xx < WIDTH && yy >= 0 && yy < HEIGHT) canvas[yy * WIDTH + xx] = 1;
          }
        }
      }
    });
    x += 5 * CELL + randomInt(4, 7);
  }
  // Wavy horizontal and vertical displacement.
  const ampX = uniform(1.0, 2.2), ampY = uniform(1.0, 2.5), perX = uniform(45, 80), perY = uniform(70, 120);
  const phX = uniform(0, 6.28), phY = uniform(0, 6.28);
  const warped = new Uint8Array(WIDTH * HEIGHT);
  for (let yy = 0; yy < HEIGHT; yy++) {
    const dx = Math.round(ampX * Math.sin((yy / perX) * 6.28 + phX));
    for (let xx = 0; xx < WIDTH; xx++) {
      const sy = yy + Math.round(ampY * Math.sin((xx / perY) * 6.28 + phY)), sx = xx + dx;
      if (sx >= 0 && sx < WIDTH && sy >= 0 && sy < HEIGHT) warped[yy * WIDTH + xx] = canvas[sy * WIDTH + sx];
    }
  }
  // Strike-through curves, in ink and in background colour.
  for (const ink of [1, 1, 0]) {
    const y0 = uniform(10, HEIGHT - 10), y1 = uniform(10, HEIGHT - 10), bend = uniform(-14, 14);
    for (let xx = 0; xx < WIDTH; xx++) {
      const t = xx / (WIDTH - 1), yy = Math.trunc(y0 + (y1 - y0) * t + bend * Math.sin(t * 3.14));
      if (yy >= 0 && yy < HEIGHT) warped[yy * WIDTH + xx] = ink;
    }
  }
  const noise = crypto.getRandomValues(new Uint8Array(WIDTH * HEIGHT * 2));
  const pixels = new Uint8Array(WIDTH * HEIGHT);
  for (let i = 0; i < pixels.length; i++) {
    const ink = noise[2 * i] < 3 ? !warped[i] : warped[i];          // speckle, about 1.2%
    pixels[i] = (ink ? 44 : 232) + (noise[2 * i + 1] % 45) - 22;
  }
  return png(pixels);
}

/** Returns [captchaId, dataUri]. The answer is not returned anywhere else. */
export async function create(secret, puzzle) {
  const text = randomText();
  const image = await render(text);
  let binary = '';
  for (let i = 0; i < image.length; i += 4096) binary += String.fromCharCode(...image.subarray(i, i + 4096));
  return [await sign(secret, text, puzzle), 'data:image/png;base64,' + btoa(binary)];
}
