// Scan orchestration: run every probe against one target and collect facts.
// Runtime-neutral: all network access goes through a `net` adapter
// (net-node.js or net-cloudflare.js).

import * as registry from './registry.js';
import * as starttls from './starttls.js';
import * as sshprobe from './sshprobe.js';
import * as ikeprobe from './ikeprobe.js';
import * as x509 from './x509.js';
import { assess, assessIke, assessSsh } from './assess.js';
import { buildClientHello, probe } from './tlsprobe.js';
import * as quicprobe from './quicprobe.js';
import { MODERN_GROUPS, canHandshake, fetchCertificates, isPostQuantumHandshake } from './tls13.js';
import { hex } from './bytes.js';

export const VERSION = '2.4.0';
const ALL_GROUPS = [...registry.GROUPS.keys()];
const isPq = (g) => registry.PQ_KINDS.includes(registry.groupKind(g));
const PQ_GROUPS = ALL_GROUPS.filter(isPq);
const OTHER_GROUPS = ALL_GROUPS.filter((g) => !isPq(g));          // classical and obsolete draft groups
const TLS13_SUITES = [...registry.TLS13_CIPHERS.keys()];
const LEGACY_SUITES = [...registry.LEGACY_CIPHERS.keys()];
const TLS12_CURVES = [...registry.TLS12_CURVES];
const LEGACY_VERSIONS = [0x0300, 0x0301, 0x0302, 0x0303];
// Alerts that mean "understood, and no": repeating the hello cannot change them.
const REFUSALS = ['handshake_failure', 'protocol_version', 'insufficient_security', 'missing_extension', 'unrecognized_name', 'no_application_protocol'];

const TARGET_RE = /^(?:([a-z][a-z0-9+.-]*):\/\/)?(\[[0-9a-f:]+\]|[^/:?#\s]+)(?::(\d{1,5}))?(?:[/?#].*)?$/i;
const HOST_RE = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.?$/i;

// URL scheme -> [protocol, default port]. No scheme means TLS on 443.
const SCHEMES = {
  https: ['tls', 443], http: ['tls', 443], tls: ['tls', 443], ssl: ['tls', 443],
  smtps: ['tls', 465], imaps: ['tls', 993], pop3s: ['tls', 995], ldaps: ['tls', 636], ftps: ['tls', 990],
  ssh: ['ssh', 22], sftp: ['ssh', 22],
  ike: ['ike', 500], ikev2: ['ike', 500], ipsec: ['ike', 500],
  submission: ['smtp', 587],
};
export const DEFAULT_PORTS = { tls: 443, ssh: 22, ike: 500 };
const SERVICE_LABELS = { tls: 'TLS', ssh: 'SSH', ike: 'IKEv2 / IPsec' };
// Ports where TLS services normally live. Anything else needs --any-port, so
// the scanner cannot be used as a general port prober.
const PROTOCOL_PORTS = {
  tls: [443, 465, 563, 636, 853, 989, 990, 992, 993, 995, 1443, 2083, 2087, 2096, 3269, 4433, 4443,
    5061, 5223, 5671, 6443, 6697, 8443, 8883, 9443, 10443],
  ssh: [22, 2222], ike: [500, 4500],
};
for (const [name, [port, ports, label]] of Object.entries(starttls.PROTOCOLS)) {
  SCHEMES[name] = [name, port];
  DEFAULT_PORTS[name] = port;
  SERVICE_LABELS[name] = label;
  PROTOCOL_PORTS[name] = ports;
}

/** Protocol family used for the --protocols switch. */
export const family = (proto) => (proto in starttls.PROTOCOLS ? 'starttls' : proto);
export const portAllowed = (proto, port) => PROTOCOL_PORTS[proto].includes(port);
/** Deny-list entries match the host itself and every subdomain. */
export const denied = (host, denylist) => denylist.some((entry) => host === entry || host.endsWith('.' + entry));

/** 'https://Example.com:8443/path' -> { proto: 'tls', host: 'example.com', port: 8443 }. Throws on bad input. */
export function parseTarget(text) {
  const bad = () => new Error(`not a host name: ${JSON.stringify(text)}`);
  const match = TARGET_RE.exec(String(text).trim());
  if (!match) throw bad();
  const scheme = (match[1] || 'tls').toLowerCase();
  if (!Object.hasOwn(SCHEMES, scheme)) throw new Error(`unsupported scheme ${JSON.stringify(scheme)} in ${JSON.stringify(text)}`);
  const [proto, defaultPort] = SCHEMES[scheme];
  let host = match[2].replace(/^\[|\]$/g, '').toLowerCase().replace(/\.+$/, '');
  const port = Number(match[3] || defaultPort);
  if (!(port > 0 && port < 65536)) throw new Error(`bad port in ${JSON.stringify(text)}`);
  if (host.includes(':')) {
    if (!parseIpv6(host)) throw bad();
  } else {
    if (/[^\x00-\x7f]/.test(host)) {
      try { host = new URL(`http://${host}`).hostname; } catch { throw bad(); }   // IDNA
    }
    if (!HOST_RE.test(host)) throw bad();
  }
  return { proto, host, port };
}

export function targetKey(proto, host, port) {
  let name = host.includes(':') ? `[${host}]` : host;
  if (port !== DEFAULT_PORTS[proto]) name += `:${port}`;
  return proto === 'tls' ? name : `${proto}://${name}`;
}

// ---- address policy -------------------------------------------------------
function parseIpv4(text) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  return parts.every((p) => p <= 255) ? parts : null;
}
/** Returns eight 16-bit groups, or null. */
function parseIpv6(text) {
  let s = text.replace(/%.*$/, '');
  const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (tail) {
    const v4 = parseIpv4(tail[2]);
    if (!v4) return null;
    s = `${tail[1]}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const words = (part) => (part === '' ? [] : part.split(':'));
  const head = words(halves[0]), rest = halves.length === 2 ? words(halves[1]) : [];
  const fill = 8 - head.length - rest.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return null;
  const all = [...head, ...Array(halves.length === 2 ? fill : 0).fill('0'), ...rest];
  if (!all.every((w) => /^[0-9a-f]{1,4}$/i.test(w))) return null;
  return all.map((w) => parseInt(w, 16));
}
const V4_BLOCKED = [   // [network, prefix bits]
  [[0, 0, 0, 0], 8], [[10, 0, 0, 0], 8], [[100, 64, 0, 0], 10], [[127, 0, 0, 0], 8], [[169, 254, 0, 0], 16],
  [[172, 16, 0, 0], 12], [[192, 0, 0, 0], 24], [[192, 0, 2, 0], 24], [[192, 88, 99, 0], 24], [[192, 168, 0, 0], 16],
  [[198, 18, 0, 0], 15], [[198, 51, 100, 0], 24], [[203, 0, 113, 0], 24], [[224, 0, 0, 0], 3],
];
const toInt = (p) => ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
function publicV4(parts) {
  const ip = toInt(parts);
  return !V4_BLOCKED.some(([net, bits]) => (ip >>> (32 - bits)) === (toInt(net) >>> (32 - bits)));
}
/**
 * True only for globally routable addresses (no loopback, RFC 1918, link-local,
 * CGNAT, cloud metadata, multicast, documentation or reserved ranges).
 */
export function isPublicAddress(addr) {
  const v4 = parseIpv4(addr);
  if (v4) return publicV4(v4);
  const v6 = parseIpv6(String(addr));
  if (!v6) return false;
  if (v6.slice(0, 5).every((w) => w === 0) && v6[5] === 0xffff) return publicV4([v6[6] >> 8, v6[6] & 255, v6[7] >> 8, v6[7] & 255]);
  if ((v6[0] & 0xe000) !== 0x2000) return false;                       // only global unicast 2000::/3
  if (v6[0] === 0x2001 && v6[1] < 0x0200) return false;                // 2001::/23 special purpose (Teredo, ...)
  if (v6[0] === 0x2001 && v6[1] === 0x0db8) return false;              // documentation
  if (v6[0] === 0x2002) return false;                                  // 6to4 can wrap private IPv4
  if (v6[0] === 0x3fff && v6[1] < 0x1000) return false;                // documentation 3fff::/20
  return true;
}

const why = (res) => (res.ok ? `server answered with ${registry.VERSIONS.get(res.version) ?? '0x' + (res.version ?? 0).toString(16)}`
  : res.status === 'alert' ? `alert: ${res.alert}` : (res.error || 'no answer'));
const nowIso = () => new Date().toISOString().slice(0, 19) + '+00:00';

const STACK_HINTS = [
  ['cf-ray', null, 'Cloudflare'], ['x-amz-cf-id', null, 'Amazon CloudFront'], ['x-amz-request-id', null, 'Amazon S3'],
  ['x-served-by', 'cache-', 'Fastly'], ['x-akamai-transformed', null, 'Akamai'], ['x-vercel-id', null, 'Vercel'],
  ['x-nf-request-id', null, 'Netlify'], ['x-github-request-id', null, 'GitHub'], ['x-azure-ref', null, 'Azure Front Door'],
  ['x-goog-generation', null, 'Google Cloud Storage'], ['fly-request-id', null, 'Fly.io'],
  ['server', 'cloudflare', 'Cloudflare'], ['server', 'akamaighost', 'Akamai'], ['server', 'cloudfront', 'Amazon CloudFront'],
  ['server', 'awselb', 'AWS Elastic Load Balancing'], ['server', 'gws', 'Google Front End'], ['server', 'gse', 'Google Front End'],
  ['server', 'esf', 'Google Front End'], ['server', 'nginx', 'nginx'], ['server', 'openresty', 'OpenResty (nginx)'],
  ['server', 'apache', 'Apache httpd'], ['server', 'microsoft-iis', 'Microsoft IIS'], ['server', 'litespeed', 'LiteSpeed'],
  ['server', 'caddy', 'Caddy'], ['server', 'envoy', 'Envoy'], ['server', 'varnish', 'Varnish'], ['via', 'varnish', 'Varnish'],
  ['via', 'google', 'Google Front End'], ['server', 'gitlab', 'GitLab Pages'],
];
export function fingerprintStack(headers) {
  const found = [];
  for (const [header, needle, label] of STACK_HINTS) {
    const value = headers[header];
    if (value != null && (needle === null || value.toLowerCase().includes(needle)) && !found.includes(label)) found.push(label);
  }
  return found;
}

export class Scanner {
  constructor(net, { proto = 'tls', host, port, timeoutMs = 8000, allowPrivate = false, ownCa = false, deadlineMs = Infinity, userAgent = `qguard/${VERSION} (TLS configuration check)` }) {
    Object.assign(this, { net, proto, host, port: port || DEFAULT_PORTS[proto], timeoutMs, allowPrivate, ownCa, userAgent });
    this.end = Date.now() + deadlineMs;      // hosting platforms kill a request that takes too long
    this.answered = false;                   // the key exchange part is complete
    this.address = null;
    this.banner = null;
    // Hosting platforms cap outbound connections per request; stay under the cap.
    this.budget = Math.min(net.maxConnections ?? Infinity, 400);
    this.reserve = 9;        // of these, kept for the TLS 1.3 side, which decides more than the old suites
    // Mail servers throttle bursts of connections; go easier on them.
    this.slots = proto in starttls.PROTOCOLS ? 2 : Math.min(net.maxParallel ?? 4, 4);
    this.waiting = [];
    this.alpn = ['h2', 'http/1.1'];    // emptied when the server turns out not to speak HTTP
    this.logged = false;     // proof that the certificate is publicly logged came with a handshake
    this.publicKeys = [];    // every ephemeral Diffie-Hellman value the server sent, to spot reuse
    this.prelude = proto in starttls.PROTOCOLS
      ? async (stream) => { this.banner = (await starttls.upgrade(stream, proto)) || this.banner; } : null;
  }

  // -- low level ------------------------------------------------------------
  late() { return Date.now() > this.end && (this.truncated = this.overdue = true); }
  /** Run `fn` holding one connection slot; null when the connections or the time are spent. */
  async limited(fn) {
    if (this.budget <= 0) { this.truncated = true; return null; }
    if (this.late()) return null;
    this.budget--;
    if (this.slots > 0) this.slots--; else await new Promise((go) => this.waiting.push(go));
    try { return this.late() ? null : await fn(); } finally {
      const next = this.waiting.shift();
      if (next) next(); else this.slots++;
    }
  }
  /**
   * Send one hello. A lost connection is tried once more: some servers say "no"
   * that way, but one dropped packet must not hide a feature that is there.
   */
  async send(hello, fullFlight = false) {
    let res = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      const next = await this.limited(() => probe(this.net, this.address, this.port, hello, { timeoutMs: this.timeoutMs, fullFlight, prelude: this.prelude, retries: 0 }));
      if (!next) break;
      res = next;
      if (res.kexPublic) this.publicKeys.push(hex(res.kexPublic));
      if (res.status !== 'error' || this.budget <= 12) break;
    }
    return res;
  }
  probe13(groups, suites = TLS13_SUITES) {
    return this.send(buildClientHello(this.host, 0x0303, suites, { groups, tls13: true }));
  }
  probeLegacy(version, suites, groups = TLS12_CURVES, full = false) {
    return this.send(buildClientHello(this.host, version, suites, { groups, extensions: version !== 0x0300 }), full);
  }

  // -- probes ---------------------------------------------------------------
  async protocols() {
    const replies = await Promise.all([...LEGACY_VERSIONS.map((v) => this.probeLegacy(v, LEGACY_SUITES)), this.probe13(ALL_GROUPS)]);
    const out = [], raw = {};
    [...LEGACY_VERSIONS, 0x0304].forEach((version, i) => {
      const res = replies[i];
      const ok = Boolean(res?.ok && res.version === version);
      raw[version] = ok;
      out.push({ id: registry.VERSIONS.get(version), supported: ok, detail: ok ? '' : res ? why(res) : 'not probed' });
    });
    return [out, raw];
  }

  /**
   * Which key exchange groups does the server accept? Offer every group with
   * post-quantum ones first, note the group the server names in its
   * HelloRetryRequest, strike it, and repeat until the server declines.
   * The first answer is what a client that offers everything gets; browsers
   * offer less, see modernClient(). `known` is a group that client got: it
   * counts even if a lost connection cuts the enumeration short.
   */
  async tls13(known = null) {
    const supported = [];
    let remaining = [...PQ_GROUPS, ...OTHER_GROUPS];
    while (remaining.length) {
      const res = await this.probe13(remaining);
      if (!(res?.ok && res.version === 0x0304 && remaining.includes(res.group))) break;
      supported.push(res.group);
      remaining = remaining.filter((g) => g !== res.group);
    }
    if (known !== null && !supported.includes(known)) supported.push(known);
    const info = {
      groups: ALL_GROUPS.map((code) => {
        const [name, kind, note] = registry.GROUPS.get(code);
        return { id: '0x' + code.toString(16).toUpperCase().padStart(4, '0'), name, kind, note, supported: supported.includes(code), verified: null };
      }),
      selected_pq_first: null, selected_pq_first_kind: null, selected_classical_first: null, pq_enforced: false,
    };
    const supPq = supported.filter(isPq), supOther = supported.filter((g) => !isPq(g));
    if (supported.length) {
      info.selected_pq_first = registry.groupName(supported[0]);
      info.selected_pq_first_kind = registry.groupKind(supported[0]);
      if (supPq.length && supOther.length) {
        // Classical first: does the server enforce its own (post-quantum) preference?
        const second = await this.probe13([...supOther, ...supPq]);
        if (second?.ok && second.group != null) {
          info.selected_classical_first = registry.groupName(second.group);
          info.pq_enforced = isPq(second.group);
        }
      } else {
        info.selected_classical_first = info.selected_pq_first;
        info.pq_enforced = supPq.length > 0;
      }
    }
    return info;
  }

  /** TLS 1.3 cipher suites: offer everything, strike the winner, repeat. */
  async suites13(tls13) {
    const groups = tls13.groups.filter((g) => g.supported).map((g) => parseInt(g.id, 16)), found = [];
    let suites = [...TLS13_SUITES];
    while (suites.length && groups.length) {
      const res = await this.probe13(groups, suites);
      if (!(res?.ok && suites.includes(res.cipher))) break;
      found.push(registry.describeCipher(res.cipher));
      suites = suites.filter((c) => c !== res.cipher);
    }
    return found;
  }

  /** Enumerate cipher suites and curves at the highest pre-1.3 version. */
  async legacy(version) {
    const info = { version: registry.VERSIONS.get(version), ciphers: [], curves: [], default_curve: null, dh_bits: null,
      kex_signature: null, downgrade_marker: null, ciphers_complete: true };
    let certs = [], remaining = [...LEGACY_SUITES];
    // Platforms with a connection cap get the server's ten favourites, then
    // two short passes over only the broken and the weak suites: one hit in
    // either is what changes the grade.
    const capped = this.budget < 100;
    const flagged = (flags) => (c) => registry.describeCipher(c).weak.some((w) => flags.includes(w));
    const stages = [[10, () => true], [2, flagged(['no encryption', 'export-grade', 'unauthenticated'])], [2, flagged(['RC4', 'DES/3DES', 'MD5'])]];
    let stage = 0, left = stages[0][0];
    for (; remaining.length; left--) {
      if (capped && left <= 0) {
        info.ciphers_complete = false;
        if (++stage >= stages.length) break;
        left = stages[stage][0];
      }
      if (this.budget <= this.reserve) { info.ciphers_complete = false; break; }
      const offer = capped ? remaining.filter(stages[stage][1]) : remaining;
      if (!offer.length) { left = 0; if (stage + 1 >= stages.length) break; continue; }
      const res = await this.probeLegacy(version, offer, undefined, true);
      if (!(res?.ok && res.version === version && offer.includes(res.cipher))) {
        if (capped && stage > 0) { left = 0; continue; }   // nothing in this class; try the next
        break;
      }
      info.ciphers.push(registry.describeCipher(res.cipher));
      remaining = remaining.filter((c) => c !== res.cipher);
      if (!certs.length) certs = res.certs;
      if (res.sct) this.logged = true;
      if (version === 0x0303) info.downgrade_marker = Boolean(info.downgrade_marker || res.marker);
      if (res.kexCurve != null && info.default_curve === null) info.default_curve = registry.groupName(res.kexCurve);
      if (res.dhBits && (info.dh_bits === null || res.dhBits < info.dh_bits)) info.dh_bits = res.dhBits;
      if (res.kexSig != null && info.kex_signature === null) info.kex_signature = registry.SIG_SCHEMES.get(res.kexSig) ?? '0x' + res.kexSig.toString(16).toUpperCase().padStart(4, '0');
    }
    const ecdhe = info.ciphers.filter((c) => c.kex === 'ECDHE').map((c) => parseInt(c.id, 16));
    const found = ecdhe.length ? TLS12_CURVES.filter((g) => registry.groupName(g) === info.default_curve) : [];
    let curves = TLS12_CURVES.filter((g) => !found.includes(g));
    while (ecdhe.length && curves.length && this.budget > this.reserve) {
      const res = await this.probeLegacy(version, ecdhe, curves, true);
      if (!(res?.ok && curves.includes(res.kexCurve))) break;
      found.push(res.kexCurve);
      curves = curves.filter((g) => g !== res.kexCurve);
    }
    info.curves = TLS12_CURVES.filter((g) => found.includes(g)).map(registry.groupName);
    return [info, certs];
  }

  /** One real TLS 1.3 key exchange, far enough to decrypt the server's flight. */
  async exchange(options) {
    // A silent server is tried several times, so do not wait the full time on each.
    const timeoutMs = Math.min(this.timeoutMs, 5000);
    const { alpn } = this;
    let got;
    try {
      got = await this.limited(() => fetchCertificates(this.net, this.address, this.port, this.host, { timeoutMs, prelude: this.prelude, alpn, ...options }));
    } catch (err) {
      if (!alpn.length || err.alert !== 'no_application_protocol') throw err;
      this.alpn = [];                     // a mail server, for example; its own clients do not ask for HTTP
      return this.exchange(options);
    }
    if (!got) throw Object.assign(new Error('connection budget spent'), { unknown: true });
    if (got.serverPublic) this.publicKeys.push(hex(got.serverPublic));
    if (got.sct) this.logged = true;
    return got;
  }

  /**
   * What does a current browser get? Send the ClientHello a browser sends, with
   * real ML-KEM and X25519 key shares. It is larger than one packet, so it goes
   * out in two pieces; servers that read only once, or drop large hellos, fail
   * on that with every current browser. A fault is reported only after four
   * failures and a success of the easier variant, so that a lossy connection is
   * not mistaken for a broken server. Returns [facts, completed exchange or null].
   */
  async modernClient() {
    let last = null;
    const attempt = async (options) => {
      try { return { got: await this.exchange({ modern: true, ...options }) }; } catch (err) {
        last = err;
        const answered = err.groupCode != null || REFUSALS.includes(err.alert);
        return err.unknown || answered ? { err } : null;
      }
    };
    const facts = (outcome, largeHello) => {
      const { got, err } = outcome ?? { err: last };
      const code = got?.groupCode ?? err?.groupCode ?? null;
      return [{ version: got ? got.version.replace('TLSv', 'TLS ') : code === null ? null : 'TLS 1.3',
        group: code === null ? null : registry.groupName(code), kind: code === null ? null : registry.groupKind(code),
        large_hello: err?.unknown ? null : largeHello, error: got ? null : err.message || err.name }, got ?? null];
    };
    const split = { split: true };
    const whole = await attempt(split) ?? await attempt(split);
    if (whole) return facts(whole, 'ok');
    const joined = await attempt({}) ?? await attempt({});
    if (joined) {
      const again = await attempt(split) ?? await attempt(split);
      return again && !again.err?.unknown ? facts(again, 'ok') : facts(joined, again || joined.err?.unknown ? null : 'split');
    }
    const refusal = last;
    const small = await attempt({ small: true }) ?? await attempt({ small: true });
    const askedAgain = small?.got?.version === 'TLSv1.3' && !small.got.certs.length;
    if (askedAgain && refusal.alert) {
      // The easier hello was only asked to try again with another group, so it proves little:
      // a server without a certificate for this name gets that far and then refuses everyone.
      const control = await this.exchange({ groups: [0x001d, 0x0017] }).then(() => null, (err) => err);
      if (control?.unknown) return facts({ err: control }, null);
      if (control?.alert === refusal.alert) return facts({ err: refusal }, 'ok');
    }
    return facts(small, small ? 'size' : null);
  }

  /**
   * Complete an ML-KEM key exchange with one group. Only a repeated failure
   * counts; `failures` is how many the modern client already had with it.
   */
  async verifyGroup(code, failures = 0) {
    let error = null;
    for (let attempt = failures; attempt < 3; attempt++) {
      try { return { got: await this.exchange({ groups: [code] }), verified: true, error: null }; } catch (err) {
        if (err.unknown) return { got: null, verified: null, error: null };
        error = err;
        if (attempt > 0 && (err.alert || err.groupCode != null)) break;      // the server answered, twice: that is final
      }
    }
    return { got: null, verified: false, error: error.message || error.name };
  }

  /**
   * Complete real handshakes with every post-quantum group the server accepts
   * (ML-KEM done here, in mlkem.js), which proves the lattice key exchange works
   * and is not merely advertised. If none succeeds, a classical handshake shows
   * whether ML-KEM is to blame. Any of them decrypts the certificate chain, which
   * TLS 1.3 sends encrypted. Returns [connection, certificates, pq_handshake].
   */
  async handshake(tls13, modern, completed) {
    const conn = { library: 'qguard (WebCrypto, own ML-KEM)' };
    let certs = [];
    const use = (got) => {
      if (certs.length || !got.certs.length) return;
      certs = got.certs;
      Object.assign(conn, { version: got.version, cipher: got.cipher, alpn: got.alpn, group: got.group, signature: got.signatureScheme });
    };
    if (completed) use(completed);
    const codeOf = (g) => parseInt(g.id, 16), supported = tls13.groups.filter((g) => g.supported);
    const able = supported.filter((g) => isPostQuantumHandshake(codeOf(g)));
    const main = able.find((g) => g.name === modern.group) ?? able.find((g) => g.name === tls13.selected_pq_first) ?? able[0];
    const errors = {};
    const verify = async (g) => {
      if (completed?.certs.length && completed.group === g.name) { g.verified = true; return; }
      const out = await this.verifyGroup(codeOf(g), modern.large_hello === 'size' ? 2 : modern.error && modern.group === g.name ? 1 : 0);
      g.verified = out.verified;
      errors[g.name] = out.error;
      if (out.got) use(out.got);
    };
    if (main) await verify(main);
    if (!certs.length) {
      const classical = supported.filter((g) => g.kind === 'classical' && canHandshake(codeOf(g))).map(codeOf);
      try { use(await this.exchange(classical.length ? { groups: classical } : {})); } catch (err) {
        conn.error = err.message || err.name;
        // No handshake worked at all, so the failure says nothing about ML-KEM in particular.
        for (const g of able) g.verified = null;
      }
    }
    if (certs.length) await Promise.all(able.filter((g) => g !== main && this.budget > 14).map(verify));
    return [conn, certs, main ? { group: main.name, verified: main.verified, error: errors[main.name] ?? null } : null];
  }

  /**
   * A name can resolve to several machines, set up differently (IPv4 and IPv6
   * are often served by different software). Ask each of the others which group
   * it gives a current browser. Null when there is only one address.
   */
  async otherAddresses(addrs) {
    const others = addrs.filter((a) => a !== this.address).slice(0, 3);
    if (!others.length || this.budget <= 10) return null;
    const hello = buildClientHello(this.host, 0x0303, TLS13_SUITES, { groups: MODERN_GROUPS, tls13: true });
    return Promise.all(others.map(async (address) => {
      const res = await this.limited(() => probe(this.net, address, this.port, hello, { timeoutMs: Math.min(this.timeoutMs, 5000), prelude: this.prelude }));
      const answered = Boolean(res && (res.ok || res.status === 'alert')), group = res?.ok && res.version === 0x0304 ? res.group : null;
      return { address, answered, group: group === null ? null : registry.groupName(group), kind: group === null ? null : registry.groupKind(group),
        error: group === null ? (res ? why(res) : 'not probed') : null };
    }));
  }

  /** The same question over QUIC, when the site sends browsers there. */
  async http3(http) {
    const offer = /(?:^|[\s,])h3="([^":]*):(\d+)"/.exec(http?.alt_svc ?? '');
    if (!offer || !this.net.supportsUdp) return null;
    const port = Number(offer[2]);
    // Only this host, and only ports a TLS scan may use: the header is the server's to choose.
    if ((offer[1] && offer[1].toLowerCase() !== this.host) || !(port === this.port || portAllowed('tls', port))) return null;
    const { group, error } = await quicprobe.probe(this.net, this.address, port, this.host, MODERN_GROUPS, Math.min(this.timeoutMs, 2000));
    return { port, group: group === null ? null : registry.groupName(group), kind: group === null ? null : registry.groupKind(group), error };
  }

  /** One HEAD request to fingerprint the serving stack. */
  async http() {
    if (!this.net.httpHead) return [null, null];
    let reply = null;
    // The trust check and the HTTP/3 comparison hang on this one request, so a lost connection gets a second try.
    for (let attempt = 0; attempt < 2 && !reply && (!attempt || this.budget > this.reserve); attempt++) {
      try {
        reply = await this.limited(() => this.net.httpHead(this.address, this.port, this.host, this.userAgent, this.timeoutMs));
      } catch { /* try again */ }
    }
    if (!reply) return [null, null];
    const headers = {};
    for (const [key, value] of Object.entries(reply.headers ?? {})) headers[key.toLowerCase()] ??= String(value).trim().slice(0, 300);
    const altSvc = headers['alt-svc'] ?? null;
    const info = reply.status == null ? null : {
      status: reply.status, server: headers.server ?? null, powered_by: headers['x-powered-by'] ?? null, via: headers.via ?? null,
      hsts: headers['strict-transport-security'] ?? null, alt_svc: altSvc,
      http3: Boolean(altSvc && /\bh3(-\d+)?=/.test(altSvc)), stack: fingerprintStack(headers),
    };
    return [info, reply.trust ?? null];
  }

  /**
   * Trust: name, dates and self-signature are always checked here. The chain
   * up to a root CA is checked only where the platform can do it (Node).
   */
  trust(chain, platform) {
    const leaf = chain[0];
    if (!leaf) return { trusted: null, trust_error: null };
    const now = Date.now();
    let problem = null;
    if (leaf.self_signed) problem = 'self-signed certificate';
    else if (Date.parse(leaf.not_after) < now) problem = 'certificate has expired';
    else if (Date.parse(leaf.not_before) > now) problem = 'certificate is not yet valid';
    else if (!x509.nameMatches(this.host, leaf)) problem = `certificate is not valid for ${this.host}`;
    if (problem) return { trusted: false, trust_error: problem };
    if (platform && platform.authorized === false) return { trusted: false, trust_error: platform.error || 'validation failed' };
    return { trusted: platform?.authorized === true ? true : null, trust_error: null };
  }

  // -- driver ---------------------------------------------------------------
  async run() {
    const started = Date.now();
    const result = {
      target: targetKey(this.proto, this.host, this.port), host: this.host, port: this.port, protocol: family(this.proto),
      service: SERVICE_LABELS[this.proto], scanned_at: nowIso(), status: 'error', error: null,
    };
    const done = () => { result.duration_s = Math.round((Date.now() - started) / 100) / 10; return result; };
    if (this.proto === 'ike' && !this.net.supportsUdp) {
      result.error = 'IKEv2 scanning needs UDP, which this hosting platform does not provide. Use the command-line scanner instead.';
      return result;
    }
    let addrs;
    // Asked twice, unless the answer was that there is no such name: resolvers have hiccups.
    try {
      addrs = await this.net.resolve(this.host).catch((err) => { if (err.code === 'ENOTFOUND') throw err; return this.net.resolve(this.host); });
    } catch (err) {
      result.error = `DNS lookup failed: ${err.code || err.message}`;
      return result;
    }
    if (!this.allowPrivate) {
      // Checked on the resolved addresses, and we connect to exactly these,
      // so a public name pointing at an internal IP is refused too.
      addrs = addrs.filter(isPublicAddress);
      if (!addrs.length) {
        result.error = `refused: ${this.host} does not resolve to a public address`;
        result.refused = true;
        return result;
      }
    }
    if (!addrs.length) { result.error = 'DNS lookup failed: no addresses'; return result; }
    result.addresses = addrs;

    if (this.proto === 'ike') {
      result.address = this.address = addrs[0];
      try { result.ike = await ikeprobe.probe(this.net, this.address, this.port, Math.min(this.timeoutMs, 3000)); } catch (err) {
        result.error = err.message || err.name;
        return result;
      }
      result.status = 'ok';
      result.assessment = assessIke(result);
      return done();
    }

    let last = null;
    for (const addr of addrs.slice(0, this.net.maxConnections < 100 ? 2 : 4)) {
      try { (await this.net.connect(addr, this.port, this.timeoutMs)).close(); this.address = addr; break; } catch (err) { last = err; }
      this.budget--;
    }
    this.budget--;
    if (!this.address) {
      result.error = `TCP connection to port ${this.port} failed: ${last?.message || 'no answer'}`;
      return result;
    }
    result.address = this.address;

    if (this.proto === 'ssh') {
      try { result.ssh = await sshprobe.probe(this.net, this.address, this.port, this.timeoutMs); } catch (err) {
        result.error = `SSH probe failed: ${err.message || err.name}`;
        return result;
      }
      result.status = 'ok';
      result.assessment = assessSsh(result);
      return done();
    }

    const [protocols, raw] = await this.protocols();
    result.protocols = protocols;
    const slow = () => { result.status = 'error'; result.error = 'The server answered too slowly to finish the scan in time'; return done(); };
    if (this.overdue) return slow();
    if (!Object.values(raw).some(Boolean)) {
      result.error = `No TLS handshake succeeded (${[...new Set(protocols.map((p) => p.detail))].sort().join('; ')})`;
      return result;
    }
    result.status = 'ok';

    const top = [...LEGACY_VERSIONS].reverse().find((v) => raw[v]);
    const modern = async () => {
      const [client, completed] = await this.modernClient();
      if (client.version === 'TLS 1.3' && !raw[0x0304]) Object.assign(protocols.at(-1), { supported: raw[0x0304] = true, detail: '' });
      this.answered = !this.overdue;
      if (!raw[0x0304]) return [client, null, { library: 'qguard (WebCrypto, own ML-KEM)' }, [], null];
      if (client.large_hello !== 'ok') this.reserve += 6;      // the faulty key exchange still has to be confirmed
      const info = await this.tls13(ALL_GROUPS.find((g) => registry.groupName(g) === client.group) ?? null);
      // The handshake comes before the cipher suites: with a connection cap it matters more.
      const shaken = await this.handshake(info, client, completed);
      this.answered = !this.overdue;
      info.ciphers = await this.suites13(info);
      return [client, info, ...shaken];
    };
    const web = async () => {
      if (this.proto !== 'tls') return [null, null, null];
      const [info, trust] = await this.http();
      return [info, trust, await this.http3(info)];
    };
    const [[client, tls13, conn, ders, pqHandshake], legacy, [http, platform, http3], others] = await Promise.all([
      modern(),
      top ? this.legacy(top) : [null, []],
      web(),
      this.otherAddresses(addrs),
    ]);
    if (!this.answered) return slow();       // half an answer about the key exchange could be a wrong one
    if (tls13) tls13.pq_handshake = pqHandshake;
    result.modern_client = client;
    result.tls13 = tls13;
    result.tls12 = legacy[0];
    const certs = ders.length ? ders : legacy[1];
    if (!ders.length && certs.length) delete conn.error;
    if (!conn.version && legacy[0]?.ciphers.length) Object.assign(conn, { version: legacy[0].version, cipher: legacy[0].ciphers[0].name });
    const chain = await x509.describeChain(certs);
    result.connection = conn;
    result.certificate = { chain, ...this.trust(chain, platform), source: ders.length ? 'handshake' : certs.length ? 'TLS 1.2 flight' : null,
      interception: x509.interception(chain[0], this.host, this.logged, this.ownCa || !isPublicAddress(this.address)) };
    result.http = http;
    result.http3 = http3;
    result.other_addresses = others;
    // Two connections with the same "ephemeral" key: it was not thrown away after the first.
    result.key_reuse = this.publicKeys.length < 2 ? null : new Set(this.publicKeys).size < this.publicKeys.length;
    result.banner = this.banner;
    if (this.truncated) result.truncated = true;
    result.assessment = assess(result);
    return done();
  }
}

/** Scan one target. Never throws: failures come back as { status: 'error' }. */
export async function scan(net, target, options = {}) {
  const { proto, host, port } = parseTarget(target);
  try {
    return await new Scanner(net, { ...options, proto, host, port }).run();
  } catch (err) {   // never let one host abort a batch
    return { target: targetKey(proto, host, port), host, port, status: 'error', protocol: family(proto), service: SERVICE_LABELS[proto],
      scanned_at: nowIso(), error: `scanner error: ${err.name}: ${err.message}` };
  }
}
