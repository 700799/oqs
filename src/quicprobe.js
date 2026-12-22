// Which TLS 1.3 group does a server pick over QUIC (HTTP/3)?
//
// Browsers move to HTTP/3 when a site advertises it, and the QUIC endpoint is
// often separate software with its own settings, so its answer can differ from
// the one over TCP. As in tlsprobe.js we send an empty key_share and read the
// group from the HelloRetryRequest. That exchange travels in QUIC Initial
// packets, whose keys are derived from the connection ID on the wire (RFC 9001
// section 5.2), so no secret is needed to read them. One datagram each way,
// two when the server first asks for address validation (Retry).

import { Reader, ascii, concat, fromHex, random, u16, u32, vec } from './bytes.js';
import { ALERTS, TLS13_CIPHERS } from './registry.js';
import { alpnExt, ext, isIp, newResult, parseServerHello, sigAlgsExt, sniExt } from './tlsprobe.js';

const SALT = fromHex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a');   // QUIC version 1
const NONE = new Uint8Array(0);

async function hmac(key, data) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}
const expand = async (secret, label, length) =>
  (await hmac(secret, concat(u16(length), vec(ascii('tls13 ' + label), 1), Uint8Array.of(0, 1)))).subarray(0, length);

/** Packet protection for Initial packets; side is 'client' or 'server'. */
export async function initialKeys(dcid, side) {
  const secret = await expand(await hmac(SALT, dcid), `${side} in`, 32);
  const hp = await crypto.subtle.importKey('raw', await expand(secret, 'quic hp', 16), 'AES-CBC', false, ['encrypt']);
  const key = await crypto.subtle.importKey('raw', await expand(secret, 'quic key', 16), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const iv = await expand(secret, 'quic iv', 12);
  return {
    // WebCrypto has no ECB mode; the first CBC block with a zero IV is the same thing.
    mask: async (sample) => new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: new Uint8Array(16) }, hp, sample)),
    async aead(op, number, aad, data) {
      const nonce = iv.slice();
      for (let i = 0; i < 4; i++) nonce[11 - i] ^= (number >>> (8 * i)) & 255;
      return new Uint8Array(await crypto.subtle[op]({ name: 'AES-GCM', iv: nonce, additionalData: aad }, key, data));
    },
  };
}

const varint = (n) => (n < 64 ? Uint8Array.of(n) : n < 16384 ? u16(0x4000 | n) : u32(0x80000000 + n));
function readVarint(r) {
  const first = r.u8();
  let value = first & 63;
  for (let i = 1; i < 1 << (first >> 6); i++) value = value * 256 + r.u8();
  return value;
}

export function quicClientHello(host, groups, scid) {
  const exts = [ext(10, vec(concat(...groups.map(u16)), 2)), sigAlgsExt(), alpnExt(['h3']), ext(43, vec(u16(0x0304), 1)),
    ext(45, vec(Uint8Array.of(1), 1)), ext(51, vec(NONE, 2)),                          // empty key_share: server chooses
    ext(57, concat(Uint8Array.of(0x0f), vec(scid, 1), Uint8Array.of(4, 4), u32(0x80100000)))];   // transport parameters
  if (host && !isIp(host)) exts.unshift(sniExt(host));
  const suites = concat(...[...TLS13_CIPHERS.keys()].slice(0, 3).map(u16));
  const body = concat(u16(0x0303), random(32), Uint8Array.of(0), vec(suites, 2), vec(Uint8Array.of(0), 1), vec(concat(...exts), 2));
  return concat(Uint8Array.of(1), vec(body, 3));
}

/** Wrap a ClientHello in one protected, padded Initial packet. */
export async function initialPacket(hello, dcid, scid, token = NONE, number = 0) {
  const frame = concat(Uint8Array.of(6, 0), varint(hello.length), hello);              // CRYPTO at offset 0
  const start = concat(Uint8Array.of(0xc3), u32(1), vec(dcid, 1), vec(scid, 1), varint(token.length), token);
  const payload = concat(frame, new Uint8Array(Math.max(0, 1200 - start.length - 2 - 4 - 16 - frame.length)));   // PADDING
  const head = concat(start, u16(0x4000 | (4 + payload.length + 16)), u32(number));
  const keys = await initialKeys(dcid, 'client');
  const packet = concat(head, await keys.aead('encrypt', number, head, payload));
  const at = head.length - 4, mask = await keys.mask(packet.subarray(at + 4, at + 20));
  packet[0] ^= mask[0] & 0x0f;
  for (let i = 0; i < 4; i++) packet[at + i] ^= mask[1 + i];
  return packet;
}

/** Decode one datagram from the server; CRYPTO data is added to `chunks` ([offset, bytes]). */
export async function readDatagram(data, dcid, chunks) {
  const out = { retry: null, unsupported: false, close: null };
  const r = new Reader(data);
  while (r.left > 20 && data[r.pos] & 0x80) {
    const start = r.pos, first = r.u8(), version = r.u32();
    r.vec(1);
    const scid = r.vec(1).slice();
    if (version === 0) { out.unsupported = true; return out; }                         // Version Negotiation
    const type = (first >> 4) & 3;
    if (type === 3) { out.retry = { scid, token: r.bytes(r.left - 16).slice() }; return out; }
    if (type === 0) r.skip(readVarint(r));
    const length = readVarint(r), at = r.pos - start;
    r.skip(length);
    if (type !== 0) continue;                                                          // needs real keys
    const packet = data.slice(start, r.pos), keys = await initialKeys(dcid, 'server');
    const mask = await keys.mask(packet.subarray(at + 4, at + 20));
    packet[0] ^= mask[0] & 0x0f;
    const size = (packet[0] & 3) + 1;
    let number = 0;
    for (let i = 0; i < size; i++) { packet[at + i] ^= mask[1 + i]; number = number * 256 + packet[at + i]; }
    const f = new Reader(await keys.aead('decrypt', number, packet.subarray(0, at + size), packet.subarray(at + size)));
    while (f.left) {
      const kind = f.u8();
      if (kind <= 1) continue;                                                         // PADDING, PING
      if (kind === 2 || kind === 3) {                                                  // ACK
        readVarint(f); readVarint(f);
        const more = 2 * readVarint(f) + 1 + (kind === 3 ? 3 : 0);
        for (let i = 0; i < more; i++) readVarint(f);
      } else if (kind === 6) {
        const offset = readVarint(f);
        chunks.push([offset, f.bytes(readVarint(f)).slice()]);
      } else {
        if (kind === 0x1c) out.close = readVarint(f);
        break;
      }
    }
  }
  return out;
}

/** Returns { group, error }: the group code the server names, or why there is none. */
export async function probe(net, address, port, host, groups, timeoutMs = 2000) {
  const scid = random(8), hello = quicClientHello(host, groups, scid);
  let dcid = random(8), chunks = [], retried = false, answer = null;
  const accept = async (data) => {
    let got;
    try { got = await readDatagram(data, dcid, chunks); } catch { return false; }      // stray or damaged datagram
    if (got.retry && !retried) {
      retried = true;
      dcid = got.retry.scid;
      chunks = [];
      return initialPacket(hello, dcid, scid, got.retry.token, 1);                     // answer on the same socket
    }
    if (got.unsupported) answer = { group: null, error: 'QUIC version 1 is not supported' };
    else if (got.close !== null) {
      const alert = got.close >= 0x100 && got.close < 0x200 ? got.close - 0x100 : null;
      answer = { group: null, error: alert === null ? `QUIC error 0x${got.close.toString(16)}` : `alert: ${ALERTS[alert] ?? alert}` };
    } else {
      const stream = concat(...chunks.sort((a, b) => a[0] - b[0]).map(([, bytes]) => bytes));
      if (stream.length < 4 || stream[0] !== 2 || stream.length < 4 + ((stream[1] << 16) | (stream[2] << 8) | stream[3])) return false;
      const res = newResult();
      parseServerHello(stream.subarray(4), res);
      answer = { group: res.group, error: res.group === null ? 'no key exchange group named' : null };
    }
    return true;
  };
  for (let attempt = 0; attempt < 2 && !answer; attempt++) {
    try { await net.udpExchange(address, port, await initialPacket(hello, dcid, scid), timeoutMs, accept); } catch (err) {
      return { group: null, error: err.code === 'ECONNREFUSED' ? 'port closed' : err.message || err.name };
    }
  }
  return answer ?? { group: null, error: 'no answer' };
}
