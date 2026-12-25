// SSH probe: read the banner and the server's KEXINIT, then, when the server
// offers an ML-KEM hybrid, complete that key exchange on the same connection.
// SSH servers announce every algorithm they accept in plaintext before any
// key exchange happens (RFC 4253 section 7.1), so one read is a full inventory.
// The exchange proves the announcement: the server signs a hash that covers the
// shared secret, so a valid signature means both sides computed the same one.
// We hang up before logging in; no user name or password is ever sent.

import { Reader, Stream, ascii, concat, latin1, random, u32, vec } from './bytes.js';
import * as mlkem from './mlkem.js';
import { PSEUDO, WEAK } from './ssh-ratings.js';

// OpenSSH 10 client preference order: the first entry the server also lists wins.
export const CLIENT_KEX_ORDER = [
  'mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com',
  'curve25519-sha256', 'curve25519-sha256@libssh.org',
  'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521',
  'diffie-hellman-group-exchange-sha256', 'diffie-hellman-group16-sha512',
  'diffie-hellman-group18-sha512', 'diffie-hellman-group14-sha256',
];
const KEX_NOTES = {
  'mlkem768x25519-sha256': 'X25519 + ML-KEM-768; OpenSSH 10 default',
  'mlkem768nistp256-sha256': 'P-256 + ML-KEM-768',
  'mlkem1024nistp384-sha384': 'P-384 + ML-KEM-1024',
  'sntrup761x25519-sha512': 'X25519 + Streamlined NTRU Prime; OpenSSH 9.0-9.9 default',
  'sntrup761x25519-sha512@openssh.com': 'X25519 + Streamlined NTRU Prime (older name)',
  'sntrup4591761x25519-sha512@tinyssh.org': 'X25519 + an early NTRU Prime version, since withdrawn',
};
const STRICT_KEX = ['kex-strict-s-v00@openssh.com', 'kex-strict-s'];
const PQ_TOKENS = ['mlkem', 'sntrup', 'kyber', 'frodo', 'ntruprime', 'bike', 'hqc'];
const PQ_SIG_TOKENS = ['mldsa', 'ml-dsa', 'dilithium', 'falcon', 'sphincs', 'slh-dsa', 'slhdsa', 'mayo'];
const has = (text, tokens) => tokens.some((t) => text.includes(t));

export function classifyKex(name) {
  const low = name.toLowerCase();
  if (!has(low, PQ_TOKENS)) return 'classical';
  return has(low, ['x25519', 'nistp', 'ecdh', 'p256', 'p384', 'p521']) ? 'pq-hybrid' : 'pq';
}
/** ssh-audit's rating as a word or two, or ''. Vendors append @domain; Kerberos methods (gss-...) a hash. */
function rating(kind, name) {
  const low = name.toLowerCase(), names = [name, low, low.split('@')[0], name.slice(0, Math.max(0, name.lastIndexOf('-'))) + '-*'];
  return WEAK[kind][names.find((n) => Object.hasOwn(WEAK[kind], n))] ?? '';
}
export function kexWeak(name) {
  const low = name.toLowerCase();
  const fallback = low.endsWith('-sha1') ? 'SHA-1' + (low.includes('group1-') ? ' and 1024-bit DH' : '') : /nistp(192|224)$/.test(low) ? 'small curve' : '';
  return rating('kex', name) || fallback;
}
export const classifyHostKey = (name) => (has(name.toLowerCase(), PQ_SIG_TOKENS) ? 'pq' : 'classical');
export const hostKeyWeak = (name) => rating('key', name);

export function cipherInfo(name) {
  const low = name.toLowerCase();
  const weak = /arcfour|rc4/.test(low) ? 'RC4' : low.includes('3des') ? '3DES'
    : rating('enc', name) || (low.split('@')[0].endsWith('-cbc') ? 'CBC mode' : '');
  let bits = low.includes('256') || low.includes('chacha20') ? 256 : low.includes('192') ? 192 : low.includes('128') ? 128 : 0;
  bits = { '3DES': 112, DES: 56 }[weak] || bits || (['RC4', 'Blowfish', 'IDEA'].includes(weak) ? 128 : 0);
  return { name, key_bits: bits, quantum_bits: Math.floor(bits / 2), weak };
}
export const macWeak = (name) => rating('mac', name) || (name.toLowerCase().includes('md5') ? 'MD5' : '');

/** Servers may send free-text lines before the 'SSH-' identification. */
async function readBanner(stream) {
  for (let i = 0; i < 20; i++) {
    let line;
    try { line = await stream.readLine(512); } catch (err) {
      throw err.message === 'oversized line' ? new Error('not SSH (oversized banner)') : err;
    }
    if (line.startsWith('SSH-')) return line;
  }
  throw new Error('not SSH (no identification string)');
}

export function parseKexInit(payload) {
  if (payload[0] !== 20) throw new Error(`expected SSH_MSG_KEXINIT, got message ${payload[0]}`);
  const r = new Reader(payload, 17);
  const lists = [];
  for (let i = 0; i < 10; i++) lists.push(latin1(r.bytes(r.u32())).split(',').filter(Boolean));
  const [kex, host_keys, enc_c2s, enc_s2c, mac_c2s, mac_s2c, , comp_s2c] = lists;
  return { kex, host_keys, enc_c2s, enc_s2c, mac_c2s, mac_s2c, comp_s2c };
}

// ---- ML-KEM key exchange (draft-ietf-sshm-mlkem-hybrid-kex) ----------------
const CLIENT_ID = 'SSH-2.0-qguard_2.0';
/** Methods we can complete: the classical half and its public key size. ML-KEM-768 comes first in both. */
const HYBRIDS = {
  'mlkem768x25519-sha256': [{ name: 'X25519' }, 32],
  'mlkem768nistp256-sha256': [{ name: 'ECDH', namedCurve: 'P-256' }, 65],
};
/** Host key signatures we can check, preferred first. */
const EC = { 'ecdsa-sha2-nistp256': ['P-256', 'SHA-256', 32], 'ecdsa-sha2-nistp384': ['P-384', 'SHA-384', 48], 'ecdsa-sha2-nistp521': ['P-521', 'SHA-512', 66] };
const CHECKABLE = ['ssh-ed25519', ...Object.keys(EC), 'rsa-sha2-512', 'rsa-sha2-256'];
const string = (data) => vec(typeof data === 'string' ? ascii(data) : data, 4);
const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest('SHA-256', data));
const field = (r) => r.bytes(r.u32());
const unsigned = (n) => { let i = 0; while (i < n.length - 1 && n[i] === 0) i++; return n.subarray(i); };
const b64url = (b) => btoa(latin1(b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function packet(payload) {
  const pad = 4 + ((8 - ((payload.length + 9) % 8)) % 8);
  return concat(u32(payload.length + pad + 1), Uint8Array.of(pad), payload, random(pad));
}
async function readPacket(stream) {
  const head = new Reader(await stream.readExact(5));
  const length = head.u32(), pad = head.u8();
  if (length < 2 || length > 65536) throw new Error('bad SSH packet length');
  return (await stream.readExact(length - 1)).slice(0, length - 1 - pad);
}

/** Returns { type, bits, valid } for a host key blob and its signature over `hash`. */
async function checkHostKey(blob, signature, hash) {
  const key = new Reader(blob), sig = new Reader(signature);
  const type = latin1(field(key)), scheme = latin1(field(sig)), raw = field(sig);
  const verify = async (format, data, alg, value) => {
    const pub = await crypto.subtle.importKey(format, data, alg, false, ['verify']);
    return crypto.subtle.verify(alg, pub, value, hash);
  };
  if (type === 'ssh-ed25519') return { type, bits: 256, valid: await verify('raw', field(key), { name: 'Ed25519' }, raw) };
  if (type === 'ssh-rsa') {
    const e = unsigned(field(key)), n = unsigned(field(key));
    const alg = { name: 'RSASSA-PKCS1-v1_5', hash: scheme === 'rsa-sha2-512' ? 'SHA-512' : 'SHA-256' };
    return { type, bits: n.length * 8 - (Math.clz32(n[0]) - 24), valid: await verify('jwk', { kty: 'RSA', n: b64url(n), e: b64url(e) }, alg, raw) };
  }
  if (EC[type]) {
    const [namedCurve, digest, size] = EC[type], rs = new Reader(raw);
    field(key);                                                                        // curve name again
    const part = () => { const v = unsigned(field(rs)); return concat(new Uint8Array(Math.max(0, size - v.length)), v); };
    return { type, bits: Number(type.slice(-3)), valid: await verify('raw', field(key), { name: 'ECDSA', namedCurve, hash: digest }, concat(part(), part())) };
  }
  throw new Error(`unsupported host key type ${type}`);
}

/** Finish the key exchange on `stream`, after both identification strings and the server's KEXINIT. */
async function completeKex(stream, method, hostKeyAlgorithm, banner, serverInit) {
  const [alg, size] = HYBRIDS[method];
  const lists = [method, hostKeyAlgorithm, ...Array(2).fill('aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr,chacha20-poly1305@openssh.com'),
    ...Array(2).fill('hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1'), 'none,zlib@openssh.com', 'none,zlib@openssh.com', '', ''];
  const clientInit = concat(Uint8Array.of(20), random(16), ...lists.map(string), new Uint8Array(5));
  await stream.write(packet(clientInit));
  const kem = mlkem.keygen(768), pair = await crypto.subtle.generateKey(alg, true, ['deriveBits']);
  const sent = concat(kem.publicKey, new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
  await stream.write(packet(concat(Uint8Array.of(30), string(sent))));
  let reply = await readPacket(stream);
  while ([2, 3, 4].includes(reply[0])) reply = await readPacket(stream);               // IGNORE, UNIMPLEMENTED, DEBUG
  if (reply[0] === 1) throw new Error(`server disconnected: ${latin1(field(new Reader(reply, 5))).slice(0, 80)}`);
  if (reply[0] !== 31) throw new Error(`unexpected SSH message ${reply[0]}`);
  const r = new Reader(reply, 1), hostKey = field(r), received = field(r), signature = field(r);
  const ctSize = mlkem.sizes(768).ciphertext;
  if (received.length !== ctSize + size) throw new Error('server key share has the wrong length');
  const peer = await crypto.subtle.importKey('raw', received.subarray(ctSize), alg, false, []);
  const classical = new Uint8Array(await crypto.subtle.deriveBits({ name: alg.name, public: peer }, pair.privateKey, 256));
  const secret = await sha256(concat(mlkem.decapsulate(768, kem.privateKey, received.subarray(0, ctSize)), classical));
  const hash = await sha256(concat(...[CLIENT_ID, banner, clientInit, serverInit, hostKey, sent, received, secret].map(string)));
  return checkHostKey(hostKey, signature, hash);
}

/** Read banner and KEXINIT; call `then(stream, banner, lists, payload)` while the connection is open. */
async function open(net, address, port, timeoutMs, then) {
  const stream = new Stream(await net.connect(address, port, timeoutMs), timeoutMs);
  try {
    const banner = await readBanner(stream);
    const m = /^SSH-([\d.]+)-(.*)$/.exec(banner);
    const info = { banner: banner.trim().slice(0, 200), protocol_version: m ? m[1] : '?', software: (m ? m[2].trim() : banner).slice(0, 120) };
    if (info.protocol_version.startsWith('1.') && info.protocol_version !== '1.99') return { info, lists: null };   // SSH-1 only
    await stream.write(ascii(CLIENT_ID + '\r\n'));
    const payload = await readPacket(stream);
    const lists = parseKexInit(payload);
    return { info, lists, after: await then(stream, banner, lists, payload) };
  } finally { stream.close(); }
}

/**
 * Returns a JSON-friendly description of what the server announced, with
 * pq_handshake = { method, verified, host_key, host_key_bits, error } when an
 * ML-KEM method could be tried. Throws when the server cannot be read at all.
 */
export async function probe(net, address, port, timeoutMs = 8000) {
  let failure = null, wrong = 0;
  const tryKex = async (stream, banner, lists, payload) => {
    const method = Object.keys(HYBRIDS).find((k) => lists.kex.includes(k)), hostKey = CHECKABLE.find((k) => lists.host_keys.includes(k));
    if (!method) return null;
    if (!hostKey) return { method, verified: null, host_key: null, host_key_bits: null, error: 'no host key type this scanner can check' };
    try {
      const { type, bits, valid } = await completeKex(stream, method, hostKey, banner, payload);
      if (valid) return { method, verified: true, host_key: type, host_key_bits: bits, error: null };
      wrong++;
      failure = 'the host key signature does not match: the shared secrets differ';
    } catch (err) { failure = err.message || err.name; }
    return { method, verified: false, host_key: null, host_key_bits: null, error: failure };
  };
  const first = await open(net, address, port, timeoutMs, tryKex);
  const { info, lists } = first;
  if (!lists) return info;
  let pq = first.after;
  // One lost connection is not a broken server: fail three times (twice for a wrong secret) before saying so.
  for (let attempt = 1; attempt < 3 && pq?.verified === false && wrong < 2; attempt++) {
    try { pq = (await open(net, address, port, Math.min(timeoutMs, 5000), tryKex)).after ?? pq; } catch { pq = { ...pq, verified: null }; break; }
  }

  // Either direction can use its own list; a weak entry in one is enough to matter.
  const both = (a, b) => [...a, ...b.filter((x) => !a.includes(x))];
  const names = lists.kex.filter((k) => !PSEUDO.includes(k));
  info.strict_kex = STRICT_KEX.some((k) => lists.kex.includes(k));
  info.kex = names.map((k) => ({ name: k, kind: classifyKex(k), note: KEX_NOTES[k] ?? '', weak: kexWeak(k) }));
  info.host_keys = lists.host_keys.map((k) => ({ name: k, kind: classifyHostKey(k), weak: hostKeyWeak(k) }));
  info.ciphers = both(lists.enc_s2c, lists.enc_c2s).map(cipherInfo);
  info.macs = both(lists.mac_s2c, lists.mac_c2s).map((m) => ({ name: m, weak: macWeak(m) }));
  info.compression = lists.comp_s2c;
  info.modern_client_kex = CLIENT_KEX_ORDER.find((k) => names.includes(k)) ?? names[0] ?? null;
  info.pq_handshake = pq;
  return info;
}
