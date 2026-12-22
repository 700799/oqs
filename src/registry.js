import { GROUPS, LEGACY_CURVES, TLS13_CIPHERS, LEGACY_CIPHERS, PQ_OIDS } from './registry-data.js';

export * from './registry-data.js';

export const PQ_KINDS = ['pq-hybrid', 'pq'];
const hex4 = (n) => '0x' + n.toString(16).toUpperCase().padStart(4, '0');
export { hex4 };

export const groupName = (code) => GROUPS.get(code)?.[0] ?? LEGACY_CURVES.get(code) ?? `unknown(${hex4(code)})`;
export const groupKind = (code) => GROUPS.get(code)?.[1] ?? 'classical';
export const cipherName = (code) => TLS13_CIPHERS.get(code) ?? LEGACY_CIPHERS.get(code) ?? `unknown(${hex4(code)})`;

/** Break a cipher suite into the parts that matter for a quantum assessment. */
export function describeCipher(code) {
  const name = cipherName(code);
  const tls13 = TLS13_CIPHERS.has(code);
  let kex, fs;
  if (tls13) [kex, fs] = ['any (negotiated separately)', true];
  else if (name.includes('_ECDHE_')) [kex, fs] = ['ECDHE', true];
  else if (name.includes('_DHE_')) [kex, fs] = ['DHE', true];
  else if (name.includes('_anon_')) [kex, fs] = ['anonymous DH', false];
  else if (name.includes('_ECDH_')) [kex, fs] = ['static ECDH', false];
  else [kex, fs] = ['RSA key transport', false];

  const body = tls13 ? name.slice(4) : name.split('WITH_').pop();
  const algo = body.slice(0, body.lastIndexOf('_'));
  let enc, bits;
  if (name.includes('CHACHA20')) [enc, bits] = ['ChaCha20-Poly1305', 256];
  else if (name.includes('_256_')) [enc, bits] = [tls13 ? 'AES-256-GCM' : algo, 256];
  else if (name.includes('_128_')) [enc, bits] = [algo, 128];
  else if (name.includes('3DES')) [enc, bits] = ['3DES-CBC', 112];
  else if (name.includes('NULL')) [enc, bits] = ['NULL', 0];
  else if (name.includes('DES40') || name.includes('_40_')) [enc, bits] = ['export-grade', 40];
  else if (name.includes('DES')) [enc, bits] = ['DES-CBC', 56];
  else [enc, bits] = ['unknown', 0];

  const weak = [];
  if (name.includes('RC4')) weak.push('RC4');
  if (name.includes('3DES') || name.includes('_DES')) weak.push('DES/3DES');
  if (name.includes('NULL')) weak.push('no encryption');
  if (name.includes('EXPORT')) weak.push('export-grade');
  if (name.includes('_anon_')) weak.push('unauthenticated');
  if (name.endsWith('_MD5')) weak.push('MD5');
  const aead = ['GCM', 'CCM', 'CHACHA20'].some((t) => name.includes(t));
  if (!aead && !weak.length && !tls13) weak.push('CBC mode');

  // Grover's algorithm at most halves the effective key length.
  return { id: hex4(code), name, kex, forward_secrecy: fs, encryption: enc, key_bits: bits,
    quantum_bits: Math.floor(bits / 2), aead, weak };
}

// Composite ML-DSA (draft-ietf-lamps-pq-composite-sigs) lives under id-alg 37..54.
export function pqOidName(dotted) {
  if (PQ_OIDS[dotted]) return PQ_OIDS[dotted];
  const m = /^1\.3\.6\.1\.5\.5\.7\.6\.(\d+)$/.exec(dotted);
  if (m && Number(m[1]) >= 37 && Number(m[1]) <= 54) return `Composite ML-DSA (${dotted})`;
  return null;
}
