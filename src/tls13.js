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
//
// With `modern: true` the ClientHello is the one current browsers send (checked
// against Chromium 158): the same groups in the same order, key shares for
// X25519MLKEM768 and X25519, and TLS 1.2 as the fallback.

import { ALERTS, SIG_SCHEMES, VERSIONS, cipherName, groupName } from './registry.js';
import { Reader, Stream, ascii, concat, equal, random, u16, vec } from './bytes.js';
import { SCT, alpnExt, ext, isIp, parseServerHello, newResult, sigAlgsExt, sniExt } from './tlsprobe.js';
import * as chacha from './chacha.js';
import * as mlkem from './mlkem.js';

const SUITES = { 0x1301: { hash: 'SHA-256', hashLen: 32, keyLen: 16 }, 0x1302: { hash: 'SHA-384', hashLen: 48, keyLen: 32 },
  0x1303: { hash: 'SHA-256', hashLen: 32, keyLen: 32, chacha: true } };
/** What a current browser offers: groups, the ones it sends key shares for, signatures, and TLS 1.2 suites. */
export const MODERN_GROUPS = [0x11ec, 0x001d, 0x0017, 0x0018];
const MODERN_SHARES = [0x11ec, 0x001d];
const MODERN_SIGNATURES = [0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
const MODERN_TLS12 = [0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];
const SEGMENT = 1200;                   // bytes in the first of two writes: less than any usual packet
const pause = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });
const X25519 = 0x001d, P256 = 0x0017;
const CLASSICAL = {
  [X25519]: { alg: { name: 'X25519' }, bits: 256, size: 32 },
  [P256]: { alg: { name: 'ECDH', namedCurve: 'P-256' }, bits: 256, size: 65 },
  0x0018: { alg: { name: 'ECDH', namedCurve: 'P-384' }, bits: 384, size: 97 },
};
// Post-quantum groups this module can complete: [ML-KEM level, classical partner, ML-KEM part first?]
// (RFC 10024 and draft-ietf-tls-mlkem).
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
    classical: (serverShare) => serverShare.slice(),
    async derive(serverShare) {
      const peer = await crypto.subtle.importKey('raw', serverShare, alg, false, []);
      return new Uint8Array(await crypto.subtle.deriveBits({ name: alg.name, public: peer }, pair.privateKey, bits));
    },
  };
}
/**
 * A key share: the bytes to send (`pub`), derive(server's share) -> shared
 * secret, and classical(server's share) -> its Diffie-Hellman part, or null.
 */
async function keyShare(group) {
  if (group in CLASSICAL) return classicalShare(group);
  const [level, partner, kemFirst] = POST_QUANTUM[group];
  const kem = mlkem.keygen(level), ctSize = mlkem.sizes(level).ciphertext;
  if (partner === null) return { pub: kem.publicKey, classical: () => null, derive: async (share) => mlkem.decapsulate(level, kem.privateKey, share) };
  const classical = await classicalShare(partner), size = CLASSICAL[partner].size;
  return {
    pub: kemFirst ? concat(kem.publicKey, classical.pub) : concat(classical.pub, kem.publicKey),
    classical: (share) => (kemFirst ? share.slice(ctSize) : share.slice(0, size)),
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

function clientHello(host, groups, shares, modern, alpn) {
  const exts = [];
  if (host && !isIp(host)) exts.push(sniExt(host));
  exts.push(ext(10, vec(concat(...groups.map(u16)), 2)));
  if (modern) exts.push(ext(11, vec(Uint8Array.of(0), 1)), ext(23, new Uint8Array(0)), ext(0xff01, Uint8Array.of(0)));
  exts.push(sigAlgsExt(modern ? MODERN_SIGNATURES : undefined));
  if (alpn?.length) exts.push(alpnExt(alpn));
  exts.push(ext(SCT, new Uint8Array(0)));
  exts.push(ext(43, vec(concat(u16(0x0304), modern ? u16(0x0303) : new Uint8Array(0)), 1)));
  exts.push(ext(45, vec(Uint8Array.of(1), 1)));
  exts.push(ext(51, vec(concat(...groups.filter((g) => shares[g]).map((g) => concat(u16(g), vec(shares[g].pub, 2)))), 2)));
  const suites = [0x1302, 0x1301, 0x1303, ...(modern ? MODERN_TLS12 : [])];
  const body = concat(u16(0x0303), random(32), vec(random(32), 1), vec(concat(...suites.map(u16)), 2),
    vec(Uint8Array.of(0), 1), vec(concat(...exts), 2));
  return concat(Uint8Array.of(1), vec(body, 3));   // handshake message, no record header
}

/** An error that says how far the server got: `alert` name, or the `group` it had already agreed to. */
const failure = (message, facts = {}) => Object.assign(new Error(message), facts);

/**
 * Returns { certs: Uint8Array[], alpn, cipher, group, groupCode, serverPublic, signatureScheme, sct, version }.
 * Throws when the server cannot complete TLS 1.3 with one of `groups`.
 *
 * modern: send a browser's ClientHello instead. The server may then also answer
 * with TLS 1.2 or ask for another group; both are returned as they are, with no
 * certificates. small: leave out the ML-KEM key share. split: send the hello in
 * two pieces, as happens on real networks because it does not fit one packet.
 */
export async function fetchCertificates(net, address, port, host, { timeoutMs = 8000, prelude = null, groups = [X25519, P256],
  modern = false, small = false, split = false, alpn = ['h2', 'http/1.1'] } = {}) {
  if (modern) groups = MODERN_GROUPS;
  const shares = await keyShares(!modern ? groups : small ? [X25519] : MODERN_SHARES);
  const hello = clientHello(host, groups, shares, modern, alpn);
  const stream = new Stream(await net.connect(address, port, timeoutMs), timeoutMs);
  try {
    if (prelude) await prelude(stream);
    const record = concat(Uint8Array.of(0x16), u16(0x0301), u16(hello.length), hello);
    if (split) {
      await stream.write(record.subarray(0, SEGMENT));
      await pause(40);
      await stream.write(record.subarray(SEGMENT));
    } else await stream.write(record);

    // --- plaintext ServerHello ---
    let plain = new Uint8Array(0), serverHello = null;
    while (!serverHello) {
      const head = await stream.readExact(5);
      const payload = await stream.readExact((head[3] << 8) | head[4]);
      if (head[0] === 0x15) { const alert = String(ALERTS[payload[1]] ?? payload[1]); throw failure(`alert: ${alert}`, { alert }); }
      if (head[0] !== 0x16) throw new Error('unexpected record before ServerHello');
      plain = concat(plain, payload);
      if (plain.length >= 4) {
        const len = (plain[1] << 16) | (plain[2] << 8) | plain[3];
        if (plain.length >= 4 + len) serverHello = plain.subarray(0, 4 + len);
      }
    }
    const sh = newResult();
    parseServerHello(serverHello.subarray(4), sh);
    const out = { certs: [], alpn: null, cipher: cipherName(sh.cipher), group: sh.group === null ? null : groupName(sh.group), groupCode: sh.group,
      serverPublic: null, signatureScheme: null, sct: false, version: 'TLSv1.3' };
    if (sh.version !== 0x0304) {
      if (modern) return { ...out, version: VERSIONS.get(sh.version) ?? 'unknown' };
      throw new Error('server did not negotiate TLS 1.3');
    }
    if (sh.hrr) {
      if (modern) return out;
      throw new Error(`server wants key exchange group ${groupName(sh.group)}`);
    }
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
    out.serverPublic = share.classical(serverPub);

    // --- key schedule ---
    let shared;
    try { shared = await share.derive(serverPub); } catch (err) {
      throw failure(`unusable key share from the server: ${err.message || err.name}`, { groupCode: sh.group });
    }
    const { hash, hashLen, keyLen } = suite;
    const zeros = new Uint8Array(hashLen);
    const early = await hmac(hash, zeros, zeros);
    const derived = await expandLabel(hash, early, 'derived', await digest(hash, new Uint8Array(0)), hashLen);
    const handshakeSecret = await hmac(hash, derived, shared);
    const transcript = await digest(hash, concat(hello, serverHello));
    const serverSecret = await expandLabel(hash, handshakeSecret, 's hs traffic', transcript, hashLen);
    const keyBytes = await expandLabel(hash, serverSecret, 'key', new Uint8Array(0), keyLen);
    const iv = await expandLabel(hash, serverSecret, 'iv', new Uint8Array(0), 12);
    const aes = suite.chacha ? null : await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
    const decrypt = async (nonce, aad, data) => {
      try {
        return aes ? new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, aes, data)) : chacha.open(keyBytes, nonce, data, aad);
      } catch { throw failure("could not decrypt the server's reply: the shared secrets differ", { groupCode: sh.group }); }
    };

    // --- encrypted flight ---
    let seq = 0, pending = new Uint8Array(0);
    for (let records = 0; records < 64; records++) {
      const head = await stream.readExact(5);
      const payload = await stream.readExact((head[3] << 8) | head[4]);
      if (head[0] === 0x14) continue;                                 // compatibility ChangeCipherSpec
      if (head[0] !== 0x17) throw new Error('unexpected record in encrypted flight');
      const nonce = iv.slice();
      for (let i = 0, s = seq++; i < 4; i++, s = Math.floor(s / 256)) nonce[11 - i] ^= s & 255;
      let inner = await decrypt(nonce, head, payload);
      let end = inner.length;
      while (end > 0 && inner[end - 1] === 0) end--;
      const type = inner[end - 1];
      inner = inner.subarray(0, end - 1);
      if (type === 0x15) { const alert = String(ALERTS[inner[1]] ?? inner[1]); throw failure(`alert: ${alert}`, { alert }); }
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
          while (list.left >= 3) {
            out.certs.push(list.vec(3).slice());
            const extras = new Reader(list.vec(2));
            while (extras.left >= 4) { const type = extras.u16(), data = extras.vec(2); if (type === SCT && data.length > 2) out.sct = true; }
          }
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
