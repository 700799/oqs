// Hand-rolled TLS ClientHello prober. Nothing here completes a handshake;
// everything comes from the server's plaintext first flight.
//
// TLS 1.3: we send an *empty* key_share (RFC 8446 section 4.2.8 allows this
// "to request group selection from the server"). A server that supports one
// of the offered groups answers with a HelloRetryRequest naming the group and
// cipher suite it picked, so ML-KEM support is visible without doing ML-KEM.
// TLS <= 1.2: ServerHello, Certificate and ServerKeyExchange are plaintext.

import { ALERTS, SIG_SCHEMES, describeCipher } from './registry.js';
import { Reader, Stream, ascii, concat, equal, fromHex, random, u16, vec } from './bytes.js';

export const HRR_RANDOM = fromHex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c');
const DOWNGRADE_MARKER = fromHex('444f574e47524401');           // "DOWNGRD" 0x01
const REC_ALERT = 0x15, REC_HANDSHAKE = 0x16;
const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$|:/;

export const ext = (type, data) => concat(u16(type), u16(data.length), data);
export const sniExt = (host) => ext(0, vec(concat(Uint8Array.of(0), vec(ascii(host), 2)), 2));
export const sigAlgsExt = (schemes = [...SIG_SCHEMES.keys()]) => ext(13, vec(concat(...schemes.map(u16)), 2));
/** Asks for proof that the certificate is in the public logs (RFC 6962), as browsers do. */
export const SCT = 18;
export const alpnExt = (protocols) => ext(16, vec(concat(...protocols.map((p) => vec(ascii(p), 1))), 2));
export const isIp = (host) => IP_RE.test(host);

/**
 * Serialise a ClientHello record.
 * tls13: add supported_versions=[TLS 1.3] and an empty key_share.
 * extensions=false gives a bare SSLv3-style hello.
 */
export function buildClientHello(host, legacyVersion, ciphers, { groups = null, tls13 = false, extensions = true, alpn = null } = {}) {
  let body = concat(u16(legacyVersion), random(32), vec(tls13 ? random(32) : new Uint8Array(0), 1),
    vec(concat(...ciphers.map(u16)), 2), vec(Uint8Array.of(0), 1));
  if (extensions) {
    const exts = [];
    if (host && !isIp(host)) exts.push(sniExt(host));
    if (groups?.length) exts.push(ext(10, vec(concat(...groups.map(u16)), 2)));
    exts.push(ext(11, vec(Uint8Array.of(0), 1)));            // ec_point_formats: uncompressed
    exts.push(sigAlgsExt());
    if (alpn) exts.push(alpnExt(alpn));
    exts.push(ext(SCT, new Uint8Array(0)));
    if (tls13) {
      exts.push(ext(43, vec(u16(0x0304), 1)));               // supported_versions
      exts.push(ext(45, vec(Uint8Array.of(1), 1)));          // psk_key_exchange_modes
      exts.push(ext(51, vec(new Uint8Array(0), 2)));         // key_share: empty -> server chooses
    } else {
      exts.push(ext(23, new Uint8Array(0)));                 // extended_master_secret
      exts.push(ext(0xff01, Uint8Array.of(0)));              // renegotiation_info
    }
    body = concat(body, vec(concat(...exts), 2));
  }
  const handshake = concat(Uint8Array.of(1), vec(body, 3));
  const recordVersion = legacyVersion > 0x0300 ? 0x0301 : 0x0300;
  return concat(Uint8Array.of(REC_HANDSHAKE), u16(recordVersion), u16(handshake.length), handshake);
}

export function newResult() {
  return { status: 'error', error: null, alert: null, version: null, cipher: null, hrr: false, group: null,
    marker: false, certs: [], kexCurve: null, kexPublic: null, dhBits: null, kexSig: null, alpn: null, sct: false, get ok() { return this.status === 'hello'; } };
}

export function parseServerHello(body, res) {
  const r = new Reader(body);
  res.version = r.u16();
  const serverRandom = r.bytes(32);
  res.hrr = equal(serverRandom, HRR_RANDOM);
  // A TLS 1.3 server that ends up in TLS 1.2 must say so here (RFC 8446 section 4.1.3).
  res.marker = equal(serverRandom.subarray(24), DOWNGRADE_MARKER);
  r.vec(1);
  res.cipher = r.u16();
  r.skip(1);
  if (r.left < 2) return;
  const exts = new Reader(r.vec(2));
  while (exts.left >= 4) {
    const type = exts.u16(), data = exts.vec(2);
    if (type === 43 && data.length >= 2) res.version = (data[0] << 8) | data[1];
    else if (type === 51 && data.length >= 2) res.group = (data[0] << 8) | data[1];
    else if (type === 16 && data.length > 3) res.alpn = String.fromCharCode(...data.subarray(3, 3 + data[2]));
    else if (type === SCT && data.length > 2) res.sct = true;
  }
}

function parseCertificate(body, res) {
  const list = new Reader(new Reader(body).vec(3));
  while (list.left >= 3) res.certs.push(list.vec(3).slice());
}

function parseServerKeyExchange(body, res) {
  const kex = res.cipher == null ? '' : describeCipher(res.cipher).kex;
  try {
    const r = new Reader(body);
    if (kex === 'ECDHE') {
      if (r.u8() !== 3) return;                              // named_curve
      res.kexCurve = r.u16();
      res.kexPublic = r.vec(1).slice();
    } else if (kex === 'DHE') {
      let prime = r.vec(2);
      while (prime.length && prime[0] === 0) prime = prime.subarray(1);
      res.dhBits = prime.length ? prime.length * 8 - (8 - (32 - Math.clz32(prime[0]))) : 0;
      r.vec(2);                                              // g
      res.kexPublic = r.vec(2).slice();                      // Ys
    } else return;
    if (res.version === 0x0303 && r.left >= 2) res.kexSig = r.u16();
  } catch { /* partial parse is fine */ }
}

/** Read records until ServerHello (or, with fullFlight, until ServerHelloDone for TLS <= 1.2). */
export async function readServerFlight(stream, fullFlight = false) {
  const res = newResult();
  let pending = new Uint8Array(0);
  try {
    for (;;) {
      const head = await stream.readExact(5);
      const type = head[0], len = (head[3] << 8) | head[4];
      if (len > 18432) throw new Error('oversized record; not TLS');
      const payload = await stream.readExact(len);
      if (type === REC_ALERT) {
        if (res.ok) return res;
        res.status = 'alert';
        res.alert = ALERTS[payload[1]] ?? `alert_${payload[1]}`;
        return res;
      }
      if (type !== REC_HANDSHAKE) {
        if (res.ok) return res;                              // CCS / encrypted data after a TLS 1.3 ServerHello
        throw new Error(`unexpected record type ${type}; not TLS`);
      }
      pending = concat(pending, payload);
      while (pending.length >= 4) {
        const mlen = (pending[1] << 16) | (pending[2] << 8) | pending[3];
        if (pending.length < 4 + mlen) break;
        const mtype = pending[0], body = pending.subarray(4, 4 + mlen);
        pending = pending.subarray(4 + mlen);
        if (mtype === 2) {
          parseServerHello(body, res);
          res.status = 'hello';
          if (!fullFlight || res.version === 0x0304) return res;
        } else if (mtype === 11) parseCertificate(body, res);
        else if (mtype === 12) parseServerKeyExchange(body, res);
        else if (mtype === 14) return res;
      }
    }
  } catch (err) {
    if (!res.ok) {
      res.error = err instanceof RangeError ? `parse error: ${err.message}` : (err.message || err.name);
    }
    return res;
  }
}

/** Open a TCP connection, optionally run a STARTTLS prelude, send `hello`, parse the reply. */
export async function probe(net, address, port, hello, { timeoutMs = 8000, fullFlight = false, prelude = null, retries = 1 } = {}) {
  let res;
  for (let attempt = 0; attempt <= retries; attempt++) {
    let stream;
    try {
      stream = new Stream(await net.connect(address, port, timeoutMs), timeoutMs);
      if (prelude) await prelude(stream);
      await stream.write(hello);
      res = await readServerFlight(stream, fullFlight);
    } catch (err) {
      res = newResult();
      res.error = err.message || err.name;
    } finally { stream?.close(); }
    // A reset/EOF is a legitimate "no" from many stacks; only retry timeouts.
    if (res.status !== 'error' || res.error !== 'timeout') break;
  }
  return res;
}
