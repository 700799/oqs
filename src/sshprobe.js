// SSH probe: one connection, read the banner and the server's KEXINIT.
// SSH servers announce every algorithm they accept in plaintext before any
// key exchange happens (RFC 4253 section 7.1), so one read is a full inventory.

import { Reader, Stream, ascii, latin1 } from './bytes.js';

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
};
const PSEUDO = ['ext-info-s', 'ext-info-c', 'kex-strict-s-v00@openssh.com', 'kex-strict-c-v00@openssh.com'];
const PQ_TOKENS = ['mlkem', 'sntrup', 'kyber', 'frodo', 'ntruprime', 'bike', 'hqc'];
const PQ_SIG_TOKENS = ['mldsa', 'ml-dsa', 'dilithium', 'falcon', 'sphincs', 'slh-dsa', 'slhdsa', 'mayo'];
const has = (text, tokens) => tokens.some((t) => text.includes(t));

export function classifyKex(name) {
  const low = name.toLowerCase();
  if (!has(low, PQ_TOKENS)) return 'classical';
  return has(low, ['x25519', 'nistp', 'ecdh', 'p256', 'p384', 'p521']) ? 'pq-hybrid' : 'pq';
}
export function kexWeak(name) {
  const low = name.toLowerCase();
  return low.endsWith('-sha1') ? 'SHA-1' + (low.includes('group1-') ? ' and 1024-bit DH' : '') : '';
}
export const classifyHostKey = (name) => (has(name.toLowerCase(), PQ_SIG_TOKENS) ? 'pq' : 'classical');
export const hostKeyWeak = (name) => ({ 'ssh-dss': 'DSA', 'ssh-rsa': 'RSA with SHA-1' })[name.toLowerCase()] ?? '';

export function cipherInfo(name) {
  const low = name.toLowerCase();
  let bits = low.includes('256') || low.includes('chacha20') ? 256 : low.includes('192') ? 192 : low.includes('128') ? 128 : 0;
  let weak = '';
  if (low === 'none') weak = 'no encryption';
  else if (low.includes('arcfour') || low.includes('rc4')) { weak = 'RC4'; bits ||= 128; }
  else if (low.includes('3des')) { weak = '3DES'; bits = 112; }
  else if (/^(blowfish|cast128|des-)/.test(low)) { weak = 'legacy cipher'; bits ||= 64; }
  else if (low.endsWith('-cbc') || low === 'rijndael-cbc@lysator.liu.se') weak = 'CBC mode';
  return { name, key_bits: bits, quantum_bits: Math.floor(bits / 2), weak };
}
export function macWeak(name) {
  const low = name.toLowerCase();
  return low.includes('md5') ? 'MD5' : low === 'none' ? 'no integrity' : '';
}

/** Servers may send free-text lines before the 'SSH-' identification. */
async function readBanner(stream) {
  for (let i = 0; i < 20; i++) {
    let line;
    try { line = (await stream.readLine(512)).trim(); } catch (err) {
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
  const [kex, host_keys, , enc_s2c, , mac_s2c, , comp_s2c] = lists;
  return { kex, host_keys, enc_s2c, mac_s2c, comp_s2c };
}

/** Returns a JSON-friendly description of what the server announced. Throws on failure. */
export async function probe(net, address, port, timeoutMs = 8000) {
  const stream = new Stream(await net.connect(address, port, timeoutMs), timeoutMs);
  let lists;
  const info = {};
  try {
    const banner = await readBanner(stream);
    const m = /^SSH-([\d.]+)-(.*)$/.exec(banner);
    Object.assign(info, { banner: banner.slice(0, 200), protocol_version: m ? m[1] : '?', software: (m ? m[2].trim() : banner).slice(0, 120) });
    if (info.protocol_version.startsWith('1.') && info.protocol_version !== '1.99') return info;   // SSH-1 only
    await stream.write(ascii('SSH-2.0-pqscan_2.0\r\n'));
    const head = new Reader(await stream.readExact(5));
    const length = head.u32(), pad = head.u8();
    if (length < 2 || length > 65536) throw new Error('bad SSH packet length');
    lists = parseKexInit((await stream.readExact(length - 1)).subarray(0, length - 1 - pad));
  } finally { stream.close(); }

  const names = lists.kex.filter((k) => !PSEUDO.includes(k));
  info.strict_kex = lists.kex.includes('kex-strict-s-v00@openssh.com');
  info.kex = names.map((k) => ({ name: k, kind: classifyKex(k), note: KEX_NOTES[k] ?? '', weak: kexWeak(k) }));
  info.host_keys = lists.host_keys.map((k) => ({ name: k, kind: classifyHostKey(k), weak: hostKeyWeak(k) }));
  info.ciphers = lists.enc_s2c.map(cipherInfo);
  info.macs = lists.mac_s2c.map((m) => ({ name: m, weak: macWeak(m) }));
  info.compression = lists.comp_s2c;
  info.modern_client_kex = CLIENT_KEX_ORDER.find((k) => names.includes(k)) ?? names[0] ?? null;
  return info;
}
