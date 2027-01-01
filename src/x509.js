// Minimal X.509 reader: just enough DER to describe a certificate for a
// quantum assessment (key type and size, signature algorithm, names, dates).
// It does not validate signatures or chains.

import { hex, latin1 } from './bytes.js';
import { pqOidName } from './registry.js';

const SIG_NAMES = {
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption', '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption', '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption', '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'ed25519', '1.3.101.113': 'ed448', '1.2.840.10040.4.3': 'dsa-with-sha1',
};
const CURVES = { '1.2.840.10045.3.1.7': ['secp256r1', 256], '1.3.132.0.34': ['secp384r1', 384],
  '1.3.132.0.35': ['secp521r1', 521], '1.3.36.3.3.2.8.1.1.7': ['brainpoolP256r1', 256],
  '1.3.36.3.3.2.8.1.1.11': ['brainpoolP384r1', 384], '1.3.132.0.10': ['secp256k1', 256],
  '1.3.36.3.3.2.8.1.1.13': ['brainpoolP512r1', 512], '1.3.132.0.33': ['secp224r1', 224],
  '1.2.840.10045.3.1.1': ['secp192r1', 192], '1.2.156.10197.1.301': ['SM2', 256] };
const NAME_ATTRS = { '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST' };

/** Read one TLV at `pos`. Returns { tag, start, end, value } with absolute offsets. */
export function tlv(buf, pos) {
  if (pos + 2 > buf.length) throw new RangeError('truncated DER');
  const tag = buf[pos];
  let len = buf[pos + 1], start = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || start + n > buf.length) throw new RangeError('bad DER length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[start + i];
    start += n;
  }
  if (start + len > buf.length) throw new RangeError('truncated DER');
  return { tag, start, end: start + len, value: buf.subarray(start, start + len) };
}
export function children(buf, node) {
  const out = [];
  for (let pos = node.start; pos < node.end;) { const t = tlv(buf, pos); out.push(t); pos = t.end; }
  return out;
}
export function oid(bytes) {
  const parts = [Math.min(2, Math.floor(bytes[0] / 40))];
  parts.push(bytes[0] - parts[0] * 40);
  let value = 0;
  for (const b of bytes.subarray(1)) {
    value = value * 128 + (b & 0x7f);
    if (!(b & 0x80)) { parts.push(value); value = 0; }
  }
  return parts.join('.');
}
const utf8 = new TextDecoder();
const str = (node) => (node.tag === 0x1e   // BMPString
  ? String.fromCharCode(...Array.from({ length: node.value.length >> 1 }, (_, i) => (node.value[2 * i] << 8) | node.value[2 * i + 1]))
  : utf8.decode(node.value));

function parseName(buf, node) {
  const parts = [];
  let cn = null;
  for (const set of children(buf, node)) {
    for (const seq of children(buf, set)) {
      const [type, value] = children(buf, seq);
      const id = oid(type.value), text = str(value);
      if (id === '2.5.4.3') cn = text;
      parts.push(`${NAME_ATTRS[id] ?? id}=${text}`);
    }
  }
  return { text: parts.reverse().join(','), cn };
}
function parseTime(node) {
  const s = latin1(node.value);
  const full = node.tag === 0x17 ? (Number(s.slice(0, 2)) >= 50 ? '19' : '20') + s : s;
  const iso = `${full.slice(0, 4)}-${full.slice(4, 6)}-${full.slice(6, 8)}T${full.slice(8, 10)}:${full.slice(10, 12)}:${full.slice(12, 14) || '00'}+00:00`;
  return Number.isNaN(Date.parse(iso)) ? null : iso;
}

function publicKey(buf, spki) {
  const [alg, bits] = children(buf, spki);
  const [algOid, params] = children(buf, alg);
  const id = oid(algOid.value);
  if (id === '1.2.840.113549.1.1.1' || id === '1.2.840.113549.1.1.10') {
    const rsa = tlv(buf, bits.start + 1);
    let modulus = children(buf, rsa)[0].value;
    while (modulus.length && modulus[0] === 0) modulus = modulus.subarray(1);
    return ['RSA', modulus.length * 8 - (8 - (32 - Math.clz32(modulus[0]))), false];
  }
  if (id === '1.2.840.10045.2.1') {
    const curve = params ? CURVES[oid(params.value)] : null;
    return [`ECDSA ${curve ? curve[0] : 'unknown curve'}`, curve ? curve[1] : null, false];
  }
  if (id === '1.3.101.112') return ['Ed25519', 256, false];
  if (id === '1.3.101.113') return ['Ed448', 456, false];
  if (id === '1.2.840.10040.4.1') return ['DSA', null, false];
  const pq = pqOidName(id);
  return [pq ?? `unknown (${id})`, null, Boolean(pq)];
}

/** Summarise one DER certificate as a JSON-friendly object. */
export async function describe(der) {
  const cert = tlv(der, 0);
  const [tbs, sigAlg] = children(der, cert);
  const fields = children(der, tbs);
  let i = fields[0].tag === 0xa0 ? 1 : 0;
  const serial = fields[i++], innerSig = fields[i++], issuer = fields[i++], validity = fields[i++],
    subject = fields[i++], spki = fields[i++];
  const sigOid = oid(children(der, sigAlg)[0].value);
  const sigPq = pqOidName(sigOid);
  const [keyType, keyBits, keyPq] = publicKey(der, spki);
  const subj = parseName(der, subject), iss = parseName(der, issuer);
  const [notBefore, notAfter] = children(der, validity).map(parseTime);

  const san = [];
  let isCa = false, sct = false;
  const extBlock = fields.slice(i).find((f) => f.tag === 0xa3);
  if (extBlock) {
    for (const extension of children(der, tlv(der, extBlock.start))) {
      const parts = children(der, extension);
      const id = oid(parts[0].value), octets = parts[parts.length - 1];
      if (id === '1.3.6.1.4.1.11129.2.4.2') sct = true;
      try {
        const inner = tlv(der, octets.start);
        if (id === '2.5.29.17') {
          for (const name of children(der, inner)) {
            if (name.tag === 0x82) san.push(latin1(name.value));
            else if (name.tag === 0x87 && name.value.length === 4) san.push(name.value.join('.'));
          }
        } else if (id === '2.5.29.19') {
          const first = children(der, inner)[0];
          isCa = Boolean(first && first.tag === 0x01 && first.value[0]);
        }
      } catch { /* ignore malformed extension */ }
    }
  }
  void innerSig;
  return {
    subject: subj.text, subject_cn: subj.cn, issuer: iss.text, issuer_cn: iss.cn,
    self_signed: hex(subject.value) === hex(issuer.value), is_ca: isCa,
    serial: hex(serial.value).replace(/^0+(?=.)/, ''),
    not_before: notBefore, not_after: notAfter,
    key_type: keyType, key_bits: keyBits, key_post_quantum: keyPq,
    signature_algorithm: sigPq ?? SIG_NAMES[sigOid] ?? `unknown (${sigOid})`, signature_oid: sigOid,
    signature_post_quantum: Boolean(sigPq),
    san: san.slice(0, 50), san_count: san.length, sct,
    sha256: hex(new Uint8Array(await crypto.subtle.digest('SHA-256', der))),
  };
}

export async function describeChain(ders) {
  const out = [];
  for (const der of ders) {
    try { out.push(await describe(der)); } catch (err) { out.push({ error: `could not parse certificate: ${err.message}` }); }
  }
  return out;
}

/** RFC 6125 style match of `host` against the certificate's names. */
export function nameMatches(host, cert) {
  const names = cert.san?.length ? cert.san : (cert.subject_cn ? [cert.subject_cn] : []);
  const h = host.toLowerCase();
  return names.some((n) => {
    const name = n.toLowerCase();
    if (name === h) return true;
    if (!name.startsWith('*.')) return false;
    const dot = h.indexOf('.');
    return dot > 0 && h.slice(dot + 1) === name.slice(2);
  });
}

// Products that open TLS connections to inspect them, by the name they put in the certificates they make up.
// The Python package has the same list in certinfo.py.
const INSPECTORS = [
  ['zscaler', 'Zscaler'], ['fortinet', 'Fortinet'], ['fortigate', 'Fortinet'], ['palo alto', 'Palo Alto Networks'], ['netskope', 'Netskope'],
  ['goskope', 'Netskope'], ['blue coat', 'Blue Coat'], ['cisco umbrella', 'Cisco Umbrella'], ['sophos', 'Sophos'], ['check point', 'Check Point'],
  ['watchguard', 'WatchGuard'], ['sonicwall', 'SonicWall'], ['barracuda', 'Barracuda'], ['forcepoint', 'Forcepoint'], ['websense', 'Forcepoint'],
  ['iboss', 'iboss'], ['securly', 'Securly'], ['lightspeed', 'Lightspeed Systems'], ['cloudflare for teams', 'Cloudflare Gateway'],
  ['gateway ca - cloudflare', 'Cloudflare Gateway'], ['kaspersky', 'Kaspersky'], ['avast', 'Avast'], ['avg web/mail', 'AVG'], ['eset ssl', 'ESET'],
  ['bitdefender', 'Bitdefender'], ['adguard', 'AdGuard'], ['mitmproxy', 'mitmproxy'], ['fiddler', 'Fiddler'], ['charles proxy', 'Charles Proxy'],
  ['portswigger', 'Burp Suite'],
];

/**
 * Did something between the scanner and the site answer in its place? Such a box
 * makes up a certificate for the right name, but cannot put it in the public logs
 * that browsers require of every public certificate authority. `logged`: proof of
 * that came with the handshake. `ownCa`: the site is expected to use a certificate
 * authority of its own, so only a known product counts.
 * Returns { issuer, product } or null.
 */
export function interception(leaf, host, logged, ownCa) {
  if (!leaf || leaf.error || leaf.self_signed || logged || leaf.sct || !nameMatches(host, leaf)) return null;
  const issuer = leaf.issuer.toLowerCase(), product = INSPECTORS.find(([needle]) => issuer.includes(needle))?.[1] ?? null;
  if (!product && (ownCa || Date.parse(leaf.not_after) < Date.now())) return null;
  return { issuer: leaf.issuer_cn || leaf.issuer, product };
}
