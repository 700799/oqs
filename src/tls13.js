// A real (but deliberately unfinished) TLS 1.3 handshake, done with WebCrypto.
//
// In TLS 1.3 the certificate is encrypted, and Cloudflare Workers expose no
// API to read a peer certificate. So we perform the key exchange ourselves
// (X25519 or P-256), derive the server handshake traffic key (RFC 8446
// section 7.1), decrypt the server's flight, and read EncryptedExtensions,
// Certificate and CertificateVerify. We then hang up without sending Finished.
//
// The same handshake can be run with a post-quantum group (ML-KEM hybrids or
// pure ML-KEM, see mlkem.js). The server's flight is encrypted under keys
// derived from the shared secret, so decrypting it proves that the server
// really completed the lattice key exchange, not merely advertised it.

import { ALERTS, SIG_SCHEMES, cipherName, groupName } from './registry.js';
import { Reader, Stream, ascii, concat, random, u16, vec } from './bytes.js';
import { HRR_RANDOM, alpnExt, ext, isIp, parseServerHello, newResult, sigAlgsExt, sniExt } from './tlsprobe.js';
import { equal } from './bytes.js';
import * as mlkem from './mlkem.js';

const SUITES = { 0x1301: { hash: 'SHA-256', hashLen: 32, keyLen: 16 }, 0x1302: { hash: 'SHA-384', hashLen: 48, keyLen: 32 } };
const X25519 = 0x001d, P256 = 0x0017;
const CLASSICAL = {
  [X25519]: { alg: { name: 'X25519' }, bits: 256, size: 32 },
  [P256]: { alg: { name: 'ECDH', namedCurve: 'P-256' }, bits: 256, size: 65 },
  0x0018: { alg: { name: 'ECDH', namedCurve: 'P-384' }, bits: 384, size: 97 },
};
// Post-quantum groups this module can complete: [ML-KEM level, classical partner, ML-KEM part first?]
// (draft-ietf-tls-ecdhe-mlkem and draft-ietf-tls-mlkem).
const POST_QUANTUM = {
  0x11ec: [768, X25519, true],      // X25519MLKEM768
  0x11eb: [768, P256, false],       // SecP256r1MLKEM768
  0x11ed: [1024, 0x0018, false],    // SecP384r1MLKEM1024
  0x0200: [512, null], 0x0201: [768, null], 0x0202: [1024, null],
};
/** Groups a full handshake can be completed with. */
export const canHandshake = (group) => group in CLASSICAL || group in POST_QUANTUM;
export const isPostQuantumHandshake = (group) => group in POST_QUANTUM;

async function hmac(hash, key, data) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}
const digest = async (hash, data) => new Uint8Array(await crypto.subtle.digest(hash, data));

/** HKDF-Expand-Label (RFC 8446 7.1). Output never exceeds one hash block here. */
async function expandLabel(hash, secret, label, context, length) {
  const info = concat(u16(length), vec(ascii('tls13 ' + label), 1), vec(context, 1), Uint8Array.of(1));
  return (await hmac(hash, secret, info)).subarray(0, length);
}

async function classicalShare(group) {
  const { alg, bits } = CLASSICAL[group];
  const pair = await crypto.subtle.generateKey(alg, true, ['deriveBits']);
  return {
    pub: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)),
    async derive(serverShare) {
      const peer = await crypto.subtle.importKey('raw', serverShare, alg, false, []);
      return new Uint8Array(await crypto.subtle.deriveBits({ name: alg.name, public: peer }, pair.privateKey, bits));
    },
  };
}
/** A key share: the bytes to send, and derive(server's share) -> shared secret. */
async function keyShare(group) {
  if (group in CLASSICAL) return classicalShare(group);
  const [level, partner, kemFirst] = POST_QUANTUM[group];
  const kem = mlkem.keygen(level), ctSize = mlkem.sizes(level).ciphertext;
  if (partner === null) return { pub: kem.publicKey, derive: async (share) => mlkem.decapsulate(level, kem.privateKey, share) };
  const classical = await classicalShare(partner), size = CLASSICAL[partner].size;
  return {
    pub: kemFirst ? concat(kem.publicKey, classical.pub) : concat(classical.pub, kem.publicKey),
    async derive(share) {
      if (share.length !== ctSize + size) throw new Error('server key share has the wrong length');
      const ct = kemFirst ? share.subarray(0, ctSize) : share.subarray(size);
      const point = kemFirst ? share.subarray(ctSize) : share.subarray(0, size);
      const kemSecret = mlkem.decapsulate(level, kem.privateKey, ct), ecSecret = await classical.derive(point);
      return kemFirst ? concat(kemSecret, ecSecret) : concat(ecSecret, kemSecret);
    },
  };
}
async function keyShares(groups) {
  const shares = {};
  for (const group of groups) shares[group] = await keyShare(group);
  return shares;
}

function clientHello(host, groups, shares) {
  const exts = [];
  if (host && !isIp(host)) exts.push(sniExt(host));
  exts.push(ext(10, vec(concat(...groups.map(u16)), 2)));
  exts.push(sigAlgsExt());
  exts.push(alpnExt(['h2', 'http/1.1']));
  exts.push(ext(43, vec(u16(0x0304), 1)));
  exts.push(ext(45, vec(Uint8Array.of(1), 1)));
  exts.push(ext(51, vec(concat(...groups.map((g) => concat(u16(g), vec(shares[g].pub, 2)))), 2)));
  const body = concat(u16(0x0303), random(32), vec(random(32), 1), vec(concat(u16(0x1302), u16(0x1301)), 2),
    vec(Uint8Array.of(0), 1), vec(concat(...exts), 2));
  return concat(Uint8Array.of(1), vec(body, 3));   // handshake message, no record header
}

/**
 * Returns { certs: Uint8Array[], alpn, cipher, group, signatureScheme, version }.
 * Throws when the server cannot do TLS 1.3 with X25519/P-256 and AES-GCM.
 */
export async function fetchCertificates(net, address, port, host, { timeoutMs = 8000, prelude = null, groups = [X25519, P256] } = {}) {
  const shares = await keyShares(groups);
  const hello = clientHello(host, groups, shares);
  const stream = new Stream(await net.connect(address, port, timeoutMs), timeoutMs);
  try {
    if (prelude) await prelude(stream);
    await stream.write(concat(Uint8Array.of(0x16), u16(0x0301), u16(hello.length), hello));

    // --- plaintext ServerHello ---
    let plain = new Uint8Array(0), serverHello = null;
    while (!serverHello) {
      const head = await stream.readExact(5);
      const payload = await stream.readExact((head[3] << 8) | head[4]);
      if (head[0] === 0x15) throw new Error(`alert: ${ALERTS[payload[1]] ?? payload[1]}`);
      if (head[0] !== 0x16) throw new Error('unexpected record before ServerHello');
      plain = concat(plain, payload);
      if (plain.length >= 4) {
        const len = (plain[1] << 16) | (plain[2] << 8) | plain[3];
        if (plain.length >= 4 + len) serverHello = plain.subarray(0, 4 + len);
      }
    }
    const sh = newResult();
    parseServerHello(serverHello.subarray(4), sh);
    if (sh.version !== 0x0304) throw new Error('server did not negotiate TLS 1.3');
    if (equal(serverHello.subarray(6, 38), HRR_RANDOM)) throw new Error(`server wants key exchange group ${groupName(sh.group)}`);
    const suite = SUITES[sh.cipher], share = shares[sh.group];
    if (!suite || !share) throw new Error('server chose an unsupported cipher or group');

    // server key_share value
    let serverPub = null;
    const r = new Reader(serverHello.subarray(4));
    r.skip(34); r.vec(1); r.skip(3);
    const exts = new Reader(r.vec(2));
    while (exts.left >= 4) {
      const type = exts.u16(), data = exts.vec(2);
      if (type === 51) serverPub = new Reader(data, 2).vec(2);
    }
    if (!serverPub) throw new Error('ServerHello without key_share');

    // --- key schedule ---
    const shared = await share.derive(serverPub);
    const { hash, hashLen, keyLen } = suite;
    const zeros = new Uint8Array(hashLen);
    const early = await hmac(hash, zeros, zeros);
    const derived = await expandLabel(hash, early, 'derived', await digest(hash, new Uint8Array(0)), hashLen);
    const handshakeSecret = await hmac(hash, derived, shared);
    const transcript = await digest(hash, concat(hello, serverHello));
    const serverSecret = await expandLabel(hash, handshakeSecret, 's hs traffic', transcript, hashLen);
    const keyBytes = await expandLabel(hash, serverSecret, 'key', new Uint8Array(0), keyLen);
    const iv = await expandLabel(hash, serverSecret, 'iv', new Uint8Array(0), 12);
    const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);

    // --- encrypted flight ---
    const out = { certs: [], alpn: null, cipher: cipherName(sh.cipher), group: groupName(sh.group),
      signatureScheme: null, version: 'TLSv1.3' };
    let seq = 0, pending = new Uint8Array(0);
    for (let records = 0; records < 64; records++) {
      const head = await stream.readExact(5);
      const payload = await stream.readExact((head[3] << 8) | head[4]);
      if (head[0] === 0x14) continue;                                 // compatibility ChangeCipherSpec
      if (head[0] !== 0x17) throw new Error('unexpected record in encrypted flight');
      const nonce = iv.slice();
      for (let i = 0, s = seq++; i < 4; i++, s = Math.floor(s / 256)) nonce[11 - i] ^= s & 255;
      let inner = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: head }, key, payload));
      let end = inner.length;
      while (end > 0 && inner[end - 1] === 0) end--;
      const type = inner[end - 1];
      inner = inner.subarray(0, end - 1);
      if (type === 0x15) throw new Error(`alert: ${ALERTS[inner[1]] ?? inner[1]}`);
      if (type !== 0x16) continue;
      pending = concat(pending, inner);
      while (pending.length >= 4) {
        const len = (pending[1] << 16) | (pending[2] << 8) | pending[3];
        if (pending.length < 4 + len) break;
        const mtype = pending[0], body = new Reader(pending.subarray(4, 4 + len));
        pending = pending.subarray(4 + len);
        if (mtype === 8) {                                            // EncryptedExtensions
          const list = new Reader(body.vec(2));
          while (list.left >= 4) {
            const type2 = list.u16(), data = list.vec(2);
            if (type2 === 16 && data.length > 3) out.alpn = String.fromCharCode(...data.subarray(3, 3 + data[2]));
          }
        } else if (mtype === 11) {                                    // Certificate
          body.vec(1);
          const list = new Reader(body.vec(3));
          while (list.left >= 3) { out.certs.push(list.vec(3).slice()); list.vec(2); }
        } else if (mtype === 15) {                                    // CertificateVerify
          const scheme = body.u16();
          out.signatureScheme = SIG_SCHEMES.get(scheme) ?? '0x' + scheme.toString(16).padStart(4, '0');
          return out;
        } else if (mtype === 20) return out;                          // Finished
      }
    }
    return out;
  } finally { stream.close(); }
}
