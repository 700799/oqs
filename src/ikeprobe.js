// IKEv2 (IPsec VPN) probe over UDP. Needs a runtime with UDP (Node); Cloudflare
// Workers cannot send UDP, so there this probe reports "not available".
//
// Only the unauthenticated IKE_SA_INIT exchange is used (RFC 7296):
// * Post-quantum IKEv2 adds ML-KEM as an *additional* key exchange (ADDKE1,
//   RFC 9370). We offer proposals with and without it and read the choice.
// * Classical groups are enumerated cheaply: a proposal naming one group, sent
//   with a key share for a different group, draws INVALID_KE_PAYLOAD(group)
//   from a gateway that accepts it and NO_PROPOSAL_CHOSEN from one that does not.
// * USE_PPK announces post-quantum preshared keys (RFC 8784).
// Authentication happens in the encrypted IKE_AUTH exchange and is not visible.

import { Reader, concat, equal, hex, latin1, random, u16, u32 } from './bytes.js';

const ENCR = 1, PRF = 2, INTEG = 3, KE = 4, ADDKE1 = 6;
const ENCR_NAMES = { 3: '3DES', 12: 'AES-CBC', 13: 'AES-CTR', 14: 'AES-CCM-8', 16: 'AES-CCM-16', 18: 'AES-GCM-8', 19: 'AES-GCM-12', 20: 'AES-GCM-16', 23: 'CAMELLIA-CBC', 28: 'CHACHA20-POLY1305' };
const PRF_NAMES = { 1: 'HMAC-MD5', 2: 'HMAC-SHA1', 4: 'AES128-XCBC', 5: 'HMAC-SHA2-256', 6: 'HMAC-SHA2-384', 7: 'HMAC-SHA2-512' };
const INTEG_NAMES = { 1: 'HMAC-MD5-96', 2: 'HMAC-SHA1-96', 5: 'AES-XCBC-96', 12: 'HMAC-SHA2-256-128', 13: 'HMAC-SHA2-384-192', 14: 'HMAC-SHA2-512-256' };
export const KE_NAMES = { 1: 'modp768', 2: 'modp1024', 5: 'modp1536', 14: 'modp2048', 15: 'modp3072', 16: 'modp4096', 17: 'modp6144', 18: 'modp8192', 19: 'ecp256', 20: 'ecp384', 21: 'ecp521', 22: 'modp1024s160', 23: 'modp2048s224', 24: 'modp2048s256', 28: 'brainpoolP256r1', 29: 'brainpoolP384r1', 30: 'brainpoolP512r1', 31: 'curve25519', 32: 'curve448', 35: 'ml-kem-512', 36: 'ml-kem-768', 37: 'ml-kem-1024' };
const NAMES = { [ENCR]: ENCR_NAMES, [PRF]: PRF_NAMES, [INTEG]: INTEG_NAMES, [KE]: KE_NAMES, [ADDKE1]: KE_NAMES };
const MLKEM = [36, 37, 35];
const WEAK_GROUPS = [1, 2, 5, 22, 23, 24];   // RFC 8247 section 2.4: MUST NOT or SHOULD NOT
const MODP_BYTES = { 1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512, 22: 128, 23: 256, 24: 256 };
const CURVES = { 19: 'P-256', 20: 'P-384', 21: 'P-521' };
export const CLASSICAL_GROUPS = [31, 19, 20, 21, 32, 14, 15, 16, 24, 23, 5, 2, 22, 1];   // strongest / most common first

const N_INVALID_KE = 17, N_COOKIE = 16390, N_FRAGMENTATION = 16430, N_SIG_HASHES = 16431, N_USE_PPK = 16435, N_INTERMEDIATE = 16438;
const ERROR_NAMES = { 1: 'UNSUPPORTED_CRITICAL_PAYLOAD', 4: 'INVALID_IKE_SPI', 5: 'INVALID_MAJOR_VERSION', 7: 'INVALID_SYNTAX', 14: 'NO_PROPOSAL_CHOSEN', 17: 'INVALID_KE_PAYLOAD', 24: 'AUTHENTICATION_FAILED' };
const HASH_NAMES = { 1: 'SHA1', 2: 'SHA2-256', 3: 'SHA2-384', 4: 'SHA2-512', 5: 'Identity (EdDSA)' };
const VENDOR_IDS = { '882fe56d6fd20dbc2251613b2ebe5beb': 'strongSwan' };
const P_SA = 33, P_KE = 34, P_NONCE = 40, P_NOTIFY = 41, P_VENDOR = 43, P_CERTREQ = 38;
const AEAD = [[20, 256], [20, 128], [28, null], [19, 256], [16, 256]];
const CBC = [[12, 256], [12, 128], [13, 256], [23, 256]];
const PRFS = [7, 6, 5, 2], INTEGS = [14, 13, 12, 2];

/** A syntactically valid public value for `group`. */
export async function keyShare(group) {
  if (group === 31) return random(32);               // every 32-byte string is a valid X25519 public key
  if (group === 32) return random(56);
  if (CURVES[group]) {
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: CURVES[group] }, true, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)).subarray(1);   // bare x||y
  }
  if (MODP_BYTES[group]) return concat(Uint8Array.of(0x3f), random(MODP_BYTES[group] - 1));   // below the prime
  throw new Error(`no key share for group ${group}`);
}
const canShare = (g) => g === 31 || g === 32 || g in CURVES || g in MODP_BYTES;

function transform(type, id, keylen, last) {
  const attrs = keylen ? concat(u16(0x800e), u16(keylen)) : new Uint8Array(0);
  return concat(Uint8Array.of(last ? 0 : 3, 0), u16(8 + attrs.length), Uint8Array.of(type, 0), u16(id), attrs);
}
export function buildProposal(number, { encr, groups, addke = [], integ = true }, last) {
  const items = [...encr.map(([id, k]) => [ENCR, id, k]), ...PRFS.map((id) => [PRF, id, null]),
    ...(integ ? INTEGS.map((id) => [INTEG, id, null]) : []), ...groups.map((id) => [KE, id, null]),
    ...addke.map((id) => [ADDKE1, id, null])];
  const body = concat(...items.map(([t, i, k], n) => transform(t, i, k, n === items.length - 1)));
  return concat(Uint8Array.of(last ? 0 : 2, 0), u16(8 + body.length), Uint8Array.of(number, 1, 0, items.length), body);
}
/** AEAD and non-AEAD ciphers cannot share a proposal (RFC 7296 3.3). */
export function proposals(groups, addke = [], aead = AEAD, cbc = CBC) {
  const out = [];
  if (aead) out.push({ encr: aead, groups, addke, integ: false });
  if (cbc) out.push({ encr: cbc, groups, addke, integ: true });
  return out;
}
const notify = (type, data = new Uint8Array(0)) => [P_NOTIFY, concat(Uint8Array.of(0, 0), u16(type), data)];

export function buildSaInit(spi, nonce, props, keGroup, keData, cookie = null) {
  const sa = concat(...props.map((p, n) => buildProposal(n + 1, p, n === props.length - 1)));
  const chain = [...(cookie ? [notify(N_COOKIE, cookie)] : []),
    [P_SA, sa], [P_KE, concat(u16(keGroup), u16(0), keData)], [P_NONCE, nonce],
    notify(N_FRAGMENTATION), notify(N_INTERMEDIATE), notify(N_USE_PPK)];
  const body = concat(...chain.map(([, data], i) => concat(Uint8Array.of(chain[i + 1]?.[0] ?? 0, 0), u16(4 + data.length), data)));
  return concat(spi, new Uint8Array(8), Uint8Array.of(chain[0][0], 0x20, 34, 0x08), u32(0), u32(28 + body.length), body);
}

/** Decode an IKE_SA_INIT response. Throws if it is not a reply to `spi`. */
export function parseResponse(data, spi) {
  if (data.length < 28 || !equal(data.subarray(0, 8), spi)) throw new Error('not a reply to our request');
  const head = new Reader(data, 16);
  let next = head.u8();
  const version = head.u8(), exchange = head.u8(), flags = head.u8();
  head.u32();
  const length = head.u32();
  const out = { major: version >> 4, transforms: {}, notifies: {}, vendorIds: [], certreq: false, hasSa: false, error: null };
  if (out.major !== 2) return out;
  if (exchange !== 34 || !(flags & 0x20)) throw new Error(`unexpected IKE exchange ${exchange}`);
  const r = new Reader(data.subarray(0, Math.min(data.length, length)), 28);
  while (next && r.left >= 4) {
    const following = r.u8();
    r.u8();
    const body = r.bytes(r.u16() - 4);
    if (next === P_SA) { out.hasSa = true; parseSa(body, out.transforms); }
    else if (next === P_NOTIFY && body.length >= 4) {
      const type = (body[2] << 8) | body[3];
      out.notifies[type] = body.subarray(4 + body[1]);
      if (type < 16384 && out.error === null) out.error = type;
    } else if (next === P_VENDOR) out.vendorIds.push(body);
    else if (next === P_CERTREQ) out.certreq = true;
    next = following;
  }
  return out;
}
function parseSa(body, transforms) {
  // A response carries exactly one proposal: the one the gateway selected.
  if (body.length < 8) return;
  const r = new Reader(body, 8 + body[6]);
  for (let i = 0; i < body[7] && r.left >= 8; i++) {
    r.skip(2);
    const len = r.u16(), type = r.u8();
    r.u8();
    const id = r.u16(), attrs = r.bytes(Math.max(len, 8) - 8);
    transforms[type] = [id, attrs.length >= 4 && attrs[0] === 0x80 && attrs[1] === 0x0e ? (attrs[2] << 8) | attrs[3] : null];
  }
}
export const transformName = (type, id, keylen) => (NAMES[type]?.[id] ?? `id ${id}`) + (keylen ? `-${keylen}` : '');

class Prober {
  constructor(net, address, port, timeoutMs) {
    Object.assign(this, { net, address, port, timeoutMs, packets: 0 });
    this.marker = port === 4500 ? new Uint8Array(4) : new Uint8Array(0);   // non-ESP marker on the NAT-T port
  }
  /** One IKE_SA_INIT round trip; follows COOKIE and (optionally) one INVALID_KE_PAYLOAD. */
  async exchange(props, keGroup, follow = true) {
    let keData = await keyShare(keGroup), cookie = null, reply = null;
    // A busy gateway asks for its cookie back before it does any work. That only counts when the
    // request is otherwise unchanged (RFC 7296 section 2.6), so keep the SPI and the nonce.
    const spi = random(8), nonce = random(32);
    for (let round = 0; round < 4; round++) {
      reply = await this.send(buildSaInit(spi, nonce, props, keGroup, keData, cookie), spi);
      if (!reply || reply.major !== 2) return reply;
      const asked = reply.notifies[N_COOKIE];
      if (asked && !(cookie && equal(asked, cookie))) { cookie = asked; continue; }
      const wanted = reply.notifies[N_INVALID_KE];
      if (follow && wanted?.length >= 2) {
        const group = (wanted[0] << 8) | wanted[1];
        if (group !== keGroup && canShare(group)) { keGroup = group; keData = await keyShare(group); follow = false; continue; }
      }
      return reply;
    }
    return reply;
  }
  async send(packet, spi) {
    for (let attempt = 0; attempt < 3; attempt++) {
      this.packets++;
      let parsed = null;
      const accept = (data) => {
        const body = this.marker.length && data.length > 4 && equal(data.subarray(0, 4), this.marker) ? data.subarray(4) : data;
        try { parsed = parseResponse(body, spi); return true; } catch { return false; }   // ignore stray datagrams
      };
      const got = await this.net.udpExchange(this.address, this.port, concat(this.marker, packet), this.timeoutMs, accept);
      if (got) return parsed;
    }
    return null;
  }
}

function describe(reply) {
  const t = reply.transforms;
  const name = (type) => (t[type] ? transformName(type, ...t[type]) : null);
  const encr = t[ENCR];
  return {
    encryption: name(ENCR), encryption_bits: encr ? encr[1] ?? (encr[0] === 28 ? 256 : encr[0] === 3 ? 112 : null) : null,
    prf: name(PRF), integrity: name(INTEG) ?? (encr ? 'built into AEAD' : null),
    group: name(KE), additional_key_exchange: name(ADDKE1),
  };
}

/** Run the full probe sequence. Throws when nothing answers. */
export async function probe(net, address, port = 500, timeoutMs = 3000) {
  if (!net.supportsUdp) throw new Error('IKEv2 scanning needs UDP, which this hosting platform does not provide');
  const prober = new Prober(net, address, port, timeoutMs);
  const main = await prober.exchange([...proposals(CLASSICAL_GROUPS, MLKEM), ...proposals(CLASSICAL_GROUPS)], 31);
  if (!main) throw new Error(`no IKEv2 answer on UDP ${port} (filtered, not an IPsec gateway, or it only answers known peers)`);
  const info = { ike_version: `IKEv${main.major}`, negotiated: null, groups: [], mlkem: [], ppk: false, intermediate: false,
    fragmentation: false, cert_auth_requested: false, signature_hashes: [], vendor_ids: [], accepts_3des: false, rejection: null };
  if (main.major !== 2) { info.packets = prober.packets; return info; }

  info.ppk = N_USE_PPK in main.notifies;
  info.intermediate = N_INTERMEDIATE in main.notifies;
  info.fragmentation = N_FRAGMENTATION in main.notifies;
  info.cert_auth_requested = main.certreq;
  const hashes = main.notifies[N_SIG_HASHES] ?? new Uint8Array(0);
  for (let i = 0; i + 1 < hashes.length; i += 2) info.signature_hashes.push(HASH_NAMES[(hashes[i] << 8) | hashes[i + 1]] ?? `id ${(hashes[i] << 8) | hashes[i + 1]}`);
  for (const vid of main.vendorIds) {
    const text = latin1(vid);
    info.vendor_ids.push((VENDOR_IDS[hex(vid)] ?? (/^[\x20-\x7e]+$/.test(text) ? text : hex(vid))).slice(0, 60));
  }

  let chosen = 31;
  if (main.hasSa) { info.negotiated = describe(main); chosen = main.transforms[KE]?.[0] ?? 31; }
  else if (main.error !== null) info.rejection = ERROR_NAMES[main.error] ?? `error ${main.error}`;

  // Classical groups: mismatched key share -> INVALID_KE_PAYLOAD(group) means "accepted".
  for (const group of CLASSICAL_GROUPS) {
    const reply = await prober.exchange(proposals([group], [], AEAD, [...CBC, [3, null]]), group === 31 ? 19 : 31, false);
    const wanted = reply?.notifies?.[N_INVALID_KE];
    const ok = reply?.major === 2 && ((wanted?.length >= 2 && ((wanted[0] << 8) | wanted[1]) === group) || reply.transforms[KE]?.[0] === group);
    info.groups.push({ id: group, name: KE_NAMES[group], supported: Boolean(ok), weak: WEAK_GROUPS.includes(group) });
  }
  const supported = info.groups.filter((g) => g.supported).map((g) => g.id);
  if (supported.length && !main.hasSa) chosen = supported[0];

  // ML-KEM as an additional key exchange: needs a complete reply naming the ADDKE1 transform.
  if (supported.length || main.hasSa) {
    const groups = supported.length ? supported : [chosen];
    for (const kem of MLKEM) {
      // Every complete reply leaves a half-open connection behind, and strongSwan ignores an
      // address that has five, so do not ask for what the first exchange has already shown.
      if (main.transforms[ADDKE1]?.[0] === kem) { info.mlkem.push({ id: kem, name: KE_NAMES[kem], supported: true }); continue; }
      const reply = await prober.exchange(proposals(groups, [kem]), chosen);
      info.mlkem.push({ id: kem, name: KE_NAMES[kem], supported: reply?.major === 2 && reply.transforms[ADDKE1]?.[0] === kem });
    }
    const reply = await prober.exchange(proposals(groups, [], null, [[3, null]]), chosen);
    info.accepts_3des = reply?.major === 2 && reply.transforms[ENCR]?.[0] === 3;
    if (!info.negotiated && reply?.hasSa) info.negotiated = describe(reply);
  }
  info.packets = prober.packets;
  return info;
}
